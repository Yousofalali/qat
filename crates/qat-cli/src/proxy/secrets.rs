//! Files inside the workspace that usually hold passwords or keys.
//!
//! `--auto-scope` binds a call to the workspace, but a project often keeps an
//! `.env` or a private key right there. A call that names such a file, or a
//! filter that aims at such files, is refused.
//!
//! This looks at names, never into files. A search over the whole project can
//! still show a line of such a file, and a secret in a file with an ordinary
//! name is not recognised.

use std::path::Path;

use serde_json::Value;

use super::{
    canonical_or_lexical, classify_tool, is_path_argument_key, normalized_key, percent_decode,
    resolve_call_fs_path, strip_workspace_prefix, ToolClass, MAX_ARGUMENT_DEPTH,
};

/// Folders whose whole content is closed.
const FOLDERS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".gcloud",
    ".password-store",
    ".secrets",
    "keychains",
    "keyrings",
];

/// Endings of files with settings or plain data. `secrets.ts` is a program.
const DATA: &[&str] = &[
    "",
    "json",
    "jsonc",
    "json5",
    "yaml",
    "yml",
    "toml",
    "txt",
    "ini",
    "xml",
    "cfg",
    "conf",
    "config",
    "cnf",
    "properties",
    "csv",
    "env",
    "plist",
    "db",
    "dat",
    "bin",
    "enc",
];

/// Names a filter is tried on: does it reach secrets and nothing ordinary?
const SAMPLES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.production",
    "prod.env",
    ".envrc",
    ".dev.vars",
    "prod.tfvars",
    "terraform.tfstate",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "server.pem",
    "server.key",
    "private.key",
    "cert.p12",
    "cert.pfx",
    "app.jks",
    "app.keystore",
    "vault.kdbx",
    "login.ppk",
    "home.ovpn",
    "sign.p8",
    "secret.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "secrets.toml",
    "credentials",
    "credentials.json",
    "passwords.txt",
    "service-account.json",
    "serviceaccountkey.json",
    "client_secret.json",
    "auth.json",
    "token.json",
    ".npmrc",
    ".netrc",
    "_netrc",
    ".pgpass",
    ".pypirc",
    ".git-credentials",
    ".htpasswd",
    ".my.cnf",
    "key4.db",
    "logins.json",
    "cookies.sqlite",
    "wallet.dat",
];

const ORDINARY: &[&str] = &[
    "main.ts",
    "auth.ts",
    "token.ts",
    "login.ts",
    "keys.ts",
    "index.js",
    "app.jsx",
    "app.tsx",
    "main.py",
    "lib.rs",
    "main.go",
    "app.java",
    "main.c",
    "main.cpp",
    "util.h",
    "style.css",
    "index.html",
    "readme.md",
    "notes.txt",
    "app.json",
    "data.json",
    "package.json",
    "tsconfig.json",
    "config.yml",
    "config.yaml",
    "settings.toml",
    "app.cfg",
    "app.ini",
    "app.conf",
    "my.cnf",
    "build.sh",
    "makefile",
    "dockerfile",
    "license",
    "data.csv",
    "feed.xml",
    "query.sql",
    "app.log",
    "app.db",
    "data.dat",
    "data.sqlite",
    "image.png",
];

const ORDINARY_FOLDERS: &[&str] = &[
    "src",
    "docs",
    "lib",
    "app",
    "test",
    "node_modules",
    ".github",
    ".vscode",
];

/// How the strings of a field are read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// A file or folder, whatever it is called.
    Path,
    /// A filter for file names.
    Filter,
    /// File endings, with or without the dot.
    Endings,
    /// Something to look for, or something to leave out.
    Text,
    /// Unknown: only what has the shape of a file name counts.
    Open,
}

/// `pattern` is a text to look for in one tool and a file filter in the next.
/// No text pattern can start with `*`. A tool for finding files takes a filter,
/// but a plain word there can still be a text to look for.
fn pattern_is_a_filter(tool: &str, value: &Value) -> bool {
    let tool = normalized_key(tool);
    let finds_files = ["searchfile", "findfile", "listfile", "glob"]
        .iter()
        .any(|word| tool.contains(word));
    let is_filter = |value: &Value| {
        value.as_str().is_some_and(|text| {
            text.trim_start_matches(['!', ' ', '{']).starts_with('*')
                || finds_files
                    && !text.contains('\\')
                    && (text.contains(['.', '*', '?', '/']) || text.starts_with("id_"))
        })
    };
    is_filter(value)
        || value
            .as_array()
            .is_some_and(|items| items.iter().any(is_filter))
}

fn reading_of(key: &str, tool: ToolClass) -> Reading {
    let key = normalized_key(key);
    let has = |words: &[&str]| words.iter().any(|word| key.contains(word));
    if has(&["exclude", "ignore", "skip", "omit"]) {
        Reading::Text
    } else if matches!(key.as_str(), "ext" | "exts")
        || has(&["extension", "filetype", "fileending"])
    {
        Reading::Endings
    } else if has(&[
        "glob",
        "include",
        "mask",
        "filepattern",
        "filenamepattern",
        "pathpattern",
        "namepattern",
        "filefilter",
        "pathfilter",
        "namefilter",
    ]) || matches!(key.as_str(), "pattern" | "patterns") && tool == ToolClass::Read
    {
        Reading::Filter
    } else if is_path_argument_key(&key) || has(&["file", "path", "folder", "director"]) {
        Reading::Path
    } else if key == "q"
        || has(&[
            "query",
            "pattern",
            "regex",
            "text",
            "content",
            "message",
            "search",
            "prompt",
            "description",
            "comment",
            "title",
            "body",
            "question",
        ])
    {
        Reading::Text
    } else {
        Reading::Open
    }
}

/// The first part of the call that names a file with secrets, or a filter that
/// aims at such files.
pub(super) fn secret_in_call(workspace: &Path, tool: &str, arguments: &Value) -> Option<String> {
    let class = classify_tool(tool).0;
    let mut stack = vec![(arguments, Reading::Open, 0usize)];
    while let Some((value, reading, depth)) = stack.pop() {
        if depth > MAX_ARGUMENT_DEPTH {
            continue;
        }
        match value {
            Value::Object(map) => {
                for (key, item) in map {
                    // `{"files": {".env": true}}`: a key can be the name.
                    if reading != Reading::Text
                        && key.contains(['.', '/', '\\'])
                        && names_a_secret(workspace, key)
                    {
                        return Some(key.clone());
                    }
                    let mut reading = reading_of(key, class);
                    if reading == Reading::Text
                        && matches!(normalized_key(key).as_str(), "pattern" | "patterns")
                        && pattern_is_a_filter(tool, item)
                    {
                        reading = Reading::Filter;
                    }
                    stack.push((item, reading, depth + 1));
                }
            }
            Value::Array(items) => {
                stack.extend(items.iter().map(|item| (item, reading, depth + 1)));
            }
            Value::String(text) if is_closed(workspace, text.trim(), reading) => {
                return Some(text.trim().to_string());
            }
            _ => {}
        }
    }
    None
}

fn is_closed(workspace: &Path, text: &str, reading: Reading) -> bool {
    if text.is_empty() {
        return false;
    }
    match reading {
        Reading::Text => false,
        Reading::Endings => text
            .split([',', ';', '|', ' '])
            .filter(|ending| !ending.is_empty())
            .any(|ending| {
                let ending = ending.trim_start_matches('*').trim_start_matches('.');
                names_a_secret(workspace, &format!("x.{ending}")) || ending == "env"
            }),
        Reading::Filter => aims_at_secrets(text),
        Reading::Path => names_a_secret(workspace, text),
        Reading::Open => {
            !text.contains(char::is_whitespace)
                && (text.contains(['.', '/', '\\']) || text.starts_with("id_"))
                && names_a_secret(workspace, text)
        }
    }
}

/// Every way a tool may read this text as one or more file names.
fn names_a_secret(workspace: &Path, text: &str) -> bool {
    let mut current = text.replace('\\', "/");
    // The path itself is decoded up to 16 times; one more look at the result.
    for _ in 0..=16 {
        let address = current.split_once("://");
        if address.is_some_and(|(scheme, _)| {
            matches!(
                scheme.to_ascii_lowercase().as_str(),
                "http" | "https" | "ws" | "wss"
            )
        }) {
            return false;
        }
        let path = address.map_or(current.as_str(), |(_, rest)| rest);
        let mut names = vec![path];
        names.extend(path.split(['?', '#']).next());
        names.extend(path.split([',', ';', '|', '\n', '\r', '\t']));
        if names.iter().any(|name| is_secret_place(workspace, name))
            || path.contains(['*', '?', '[', '{']) && aims_at_secrets(path)
        {
            return true;
        }
        match percent_decode(&current).map(|next| next.replace('\\', "/")) {
            Some(next) if next != current => current = next,
            _ => return false,
        }
    }
    true
}

/// The name as written, and the file it leads to when it is a link or a short
/// name of Windows.
fn is_secret_place(workspace: &Path, name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    let root = canonical_or_lexical(workspace);
    let resolved = resolve_call_fs_path(&root, name);
    let is_folder = resolved.as_deref().is_some_and(Path::is_dir);
    let inside = resolved
        .as_deref()
        .and_then(|path| strip_workspace_prefix(path, &root))
        .map(|path| path.to_string_lossy().into_owned());
    if inside
        .as_deref()
        .is_some_and(|path| holds_secrets(path, is_folder))
    {
        return true;
    }
    // An absolute name begins with the folders above the workspace, and those
    // say nothing about the file.
    let last = name.trim_end_matches('/').rsplit('/').next();
    let written = if Path::new(name).is_absolute() || name.starts_with('/') {
        last.unwrap_or_default()
    } else {
        name
    };
    holds_secrets(written, is_folder)
}

/// Does a file with this name usually hold passwords or keys? For a folder:
/// is everything in it closed?
fn holds_secrets(path: &str, is_folder: bool) -> bool {
    let lower = path.replace('\\', "/").to_lowercase();
    let mut parts: Vec<&str> = Vec::new();
    for part in lower.split('/') {
        // Windows drops dots and blanks at the end and opens `x::$DATA` as `x`.
        let part = part.split(':').next().unwrap_or_default();
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part.trim_end_matches(['.', ' ']).trim_start()),
        }
    }
    if is_folder {
        return is_closed_folder(&parts);
    }
    let Some((name, folders)) = parts.split_last() else {
        return false;
    };
    if name.ends_with(".pub") {
        return false;
    }
    let mut name = name.trim_matches('#');
    loop {
        if is_secret_name(name, folders) {
            return true;
        }
        let shorter = [
            "~", ".bak", ".old", ".orig", ".copy", ".save", ".backup", ".swp", ".swo", ".tmp",
            ".gz", ".txt", ".1", ".2",
        ]
        .iter()
        .find_map(|ending| name.strip_suffix(ending));
        match shorter {
            Some(shorter) if !shorter.is_empty() => name = shorter,
            _ => break,
        }
    }
    is_closed_folder(folders)
}

fn is_closed_folder(folders: &[&str]) -> bool {
    folders.iter().any(|folder| FOLDERS.contains(folder))
        || folders.windows(2).any(|pair| pair == [".config", "gcloud"])
}

fn is_secret_name(name: &str, folders: &[&str]) -> bool {
    let is_example = name.split(['.', '-', '_', ' ']).any(|word| {
        matches!(
            word,
            "example"
                | "examples"
                | "sample"
                | "samples"
                | "template"
                | "dist"
                | "defaults"
                | "schema"
        )
    });
    let is_public = matches!(
        name,
        "cacert.pem"
            | "chain.pem"
            | "fullchain.pem"
            | "public.pem"
            | "public.key"
            | "debug.keystore"
    );
    if is_example || is_public {
        return false;
    }
    let (stem, ending) = match name.rsplit_once('.') {
        Some((stem, ending)) if !stem.is_empty() => (stem, ending),
        _ => (name, ""),
    };
    let is_data = DATA.contains(&ending);
    let env = name
        .strip_prefix(".env")
        .is_some_and(|rest| !rest.starts_with(|ch: char| ch.is_alphanumeric()))
        || name.ends_with(".env")
        || name.contains(".env.") && is_data
        || name == ".envrc"
        || name.starts_with(".dev.vars");
    let ending_of_a_key = matches!(
        ending,
        "pem"
            | "key"
            | "p8"
            | "p12"
            | "pfx"
            | "jks"
            | "keystore"
            | "kdbx"
            | "ppk"
            | "ovpn"
            | "tfstate"
            | "tfvars"
            | "agekey"
            | "publishsettings"
            | "kubeconfig"
    ) || name.contains(".tfvars.")
        || name.contains(".tfstate.");
    let known = matches!(
        name,
        ".npmrc"
            | ".netrc"
            | "_netrc"
            | ".pgpass"
            | ".my.cnf"
            | ".pypirc"
            | ".s3cfg"
            | ".boto"
            | ".git-credentials"
            | ".htpasswd"
            | ".vault-token"
            | ".vault_pass"
            | ".dockercfg"
            | ".token"
            | "token.txt"
            | "token.json"
            | "auth.json"
            | "wp-config.php"
            | "env.php"
            | "key.properties"
            | "keystore.properties"
            | "local.properties"
            | "sentry.properties"
            | ".sentryclirc"
            | ".databrickscfg"
            | "kaggle.json"
            | ".terraformrc"
            | "terraform.rc"
            | "pgpass.conf"
            | "local.settings.json"
            | "key4.db"
            | "logins.json"
            | "cookies"
            | "cookies.sqlite"
            | "login data"
            | "local state"
            | "wallet.dat"
            | "ntuser.dat"
    ) || name.starts_with('.') && name.ends_with("_history");
    let last_folder = folders.last().copied().unwrap_or_default();
    let in_folder = last_folder == ".git" && name == "config"
        || last_folder == ".docker" && name == "config.json"
        || last_folder == ".m2" && name == "settings.xml"
        || folders.ends_with(&["sites", "default"]) && name == "settings.php"
        || matches!(last_folder, "secrets" | "credentials") && is_data;
    let key_of_a_person = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
        .iter()
        .any(|start| name.trim_start_matches('.').starts_with(start));
    let letters: String = stem.chars().filter(|ch| ch.is_alphanumeric()).collect();
    let telling = [
        "secret",
        "credential",
        "kubeconfig",
        "adminsdk",
        "privatekey",
        "accesskey",
        "apikey",
        "signingkey",
        "sshkey",
    ]
    .iter()
    .any(|word| letters.contains(word) && !letters.contains("secretlint"))
        || letters.contains("serviceaccount") && (ending == "json" || letters.contains("key"))
        || !letters.contains("forgot")
            && !letters.contains("reset")
            && ["password", "passwords", "passwd"]
                .iter()
                .any(|word| letters.ends_with(word));
    env || ending_of_a_key
        || known
        || in_folder
        || key_of_a_person
        || telling && is_data
        || is_short_name(name)
}

/// `ENV~1`: the second name Windows gives to a file. It hides the real one.
fn is_short_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default();
    stem.rsplit_once('~').is_some_and(|(start, number)| {
        (1..=6).contains(&start.chars().count())
            && !number.is_empty()
            && number.chars().all(|ch| ch.is_ascii_digit())
    })
}

/// Does this filter reach files with secrets, but nothing ordinary?
fn aims_at_secrets(filter: &str) -> bool {
    let filter = filter.to_lowercase();
    let mut all = Vec::new();
    if !alternatives(&filter, &mut all) {
        return true;
    }
    all.iter()
        .flat_map(|one| one.split([',', ';', '|', ' ', '\n', '\r', '\t']))
        .filter(|one| !one.is_empty() && (!one.starts_with('!') || one.starts_with("!(")))
        .any(|one| {
            // A backslash separates folders or takes the meaning from a sign.
            ["@(", "+(", "?(", "*(", "!("]
                .iter()
                .any(|group| one.contains(group))
                || one_aims_at_secrets(&one.replace('\\', "/"))
                || one.contains('\\') && one_aims_at_secrets(&one.replace('\\', ""))
        })
}

fn one_aims_at_secrets(filter: &str) -> bool {
    let parts: Vec<&str> = filter
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    let Some((name, folders)) = parts.split_last() else {
        return false;
    };
    let only = |part: &str, closed: &[&str], open: &[&str]| {
        closed.iter().any(|sample| matches_filter(part, sample))
            && !open.iter().any(|sample| matches_filter(part, sample))
    };
    only(name, SAMPLES, ORDINARY)
        || !name.contains(['*', '?', '[']) && holds_secrets(filter, false)
        || parts
            .iter()
            .any(|part| only(part, FOLDERS, ORDINARY_FOLDERS))
        || folders
            .last()
            .is_some_and(|folder| matches!(*folder, "secrets" | "credentials"))
            && !ORDINARY
                .iter()
                .any(|sample| sample.ends_with(".ts") && matches_filter(name, sample))
}

/// Writes out `{a,b}`. False when there are too many ways to read it.
fn alternatives(filter: &str, all: &mut Vec<String>) -> bool {
    let mut open = vec![filter.to_string()];
    while let Some(one) = open.pop() {
        if all.len() + open.len() > 256 {
            return false;
        }
        // The innermost pair first: no brace between its two ends.
        let pair = one.find('}').and_then(|end| {
            let start = one[..end].rfind('{')?;
            Some((start, end))
        });
        match pair {
            Some((start, end)) => open.extend(
                one[start + 1..end]
                    .split(',')
                    .map(|choice| format!("{}{choice}{}", &one[..start], &one[end + 1..])),
            ),
            None => all.push(one),
        }
    }
    true
}

/// `*`, `?` and `[a-z]` within one part of a path.
fn matches_filter(filter: &str, text: &str) -> bool {
    enum Sign {
        Any,
        One(Box<dyn Fn(char) -> bool>),
    }
    let mut signs = Vec::new();
    let mut rest = filter.chars();
    while let Some(ch) = rest.next() {
        let sign = match ch {
            '*' => Sign::Any,
            '?' => Sign::One(Box::new(|_| true)),
            '[' if rest.as_str().contains(']') => {
                let mut set: Vec<char> = Vec::new();
                for ch in rest.by_ref() {
                    if ch == ']' && !set.is_empty() {
                        break;
                    }
                    set.push(ch);
                }
                let not = matches!(set.first(), Some('!' | '^'));
                if not {
                    set.remove(0);
                }
                Sign::One(Box::new(move |ch| {
                    let within = set.contains(&ch)
                        || set
                            .windows(3)
                            .any(|range| range[1] == '-' && (range[0]..=range[2]).contains(&ch));
                    within != not
                }))
            }
            _ => Sign::One(Box::new(move |other| other == ch)),
        };
        signs.push(sign);
    }
    let text: Vec<char> = text.chars().collect();
    // `reached[at]`: the signs so far can end before `text[at]`.
    let mut reached = vec![false; text.len() + 1];
    reached[0] = true;
    for sign in &signs {
        let mut next = vec![false; text.len() + 1];
        match sign {
            Sign::Any => {
                let mut before = false;
                for at in 0..=text.len() {
                    before |= reached[at];
                    next[at] = before;
                }
            }
            Sign::One(fits) => {
                for at in 0..text.len() {
                    next[at + 1] = reached[at] && fits(text[at]);
                }
            }
        }
        reached = next;
    }
    reached[text.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn refused(tool: &str, arguments: Value) -> bool {
        let workspace = tempfile::tempdir().expect("temp dir");
        secret_in_call(workspace.path(), tool, &arguments).is_some()
    }

    #[test]
    fn samples_are_closed_and_ordinary_names_are_open() {
        for name in SAMPLES {
            assert!(holds_secrets(name, false), "{name}");
        }
        for name in ORDINARY {
            assert!(!holds_secrets(name, false), "{name}");
        }
    }

    #[test]
    fn names_of_secret_files_are_recognised_in_every_spelling() {
        for name in [
            ".ENV",
            "./.env",
            "a/../.env",
            ".env.",
            ".env::$DATA",
            ".env-production",
            ".env~",
            ".env.bak.old",
            "%2eenv",
            "%252eenv",
            "config\\secrets.json",
            "config/secrets.json.gz",
            "deploy/secrets/db_url",
            "serviceAccountKey.json",
            "terraform.tfvars",
            "prod.auto.tfvars.json",
            ".id_rsa.swp",
            "id_rsa.bak",
            "#.env#",
            ".aws/anything",
            ".git/config",
            "ENV~1",
            "android/key.properties",
            "local.properties",
            ".sentryclirc",
            ".m2/settings.xml",
            "web/sites/default/settings.php",
            "app/etc/env.php",
            "kubeconfig.yaml",
            "admin.kubeconfig",
            "kubeconfig",
            "service-account.json",
            "file:///w/.env?x",
            "a.md,.env",
            ".e*",
            "[.]env",
        ] {
            assert!(refused("read_file", json!({ "path": name })), "{name}");
        }
        for name in [
            "src/secrets.ts",
            "src/credentials.rs",
            "src/secrets/manager.py",
            ".env.example",
            "config/secrets.schema.json",
            "docs/environment.md",
            "next-env.d.ts",
            "id_rsa.pub",
            "package.json",
            "src/tokens.json",
            "templates/serviceaccount.yaml",
            "res/layout/activity_forgot_password.xml",
            "certs/cacert.pem",
            ".secretlintrc.json",
            "config/settings.php",
            "docs/api keys.md",
            "notes.txt",
            "app/(auth)/[id]/page.tsx",
        ] {
            assert!(!refused("read_file", json!({ "path": name })), "{name}");
        }
    }

    #[test]
    fn a_filter_may_not_aim_at_secret_files() {
        for filter in [
            "*.pem",
            "**/*.key",
            "{*.ts,.env}",
            "*.ts,*.pem",
            ".env*",
            ".*",
            "*secret*",
            "id_*",
            ".ssh/*",
            "**/.aws/**",
            "config/secrets.json",
            "[!a-z]env",
            "@(.env|x)",
        ] {
            assert!(
                refused("grep", json!({"pattern": "x", "path": ".", "glob": filter})),
                "{filter}"
            );
        }
        for filter in [
            "*",
            "**/*",
            "*.ts",
            "*.{ts,tsx}",
            "**/*.json",
            "src/**/*.rs",
            "!.env",
            "!**/*.pem",
            "*auth*",
            "*.y?ml",
        ] {
            assert!(
                !refused("grep", json!({"pattern": "x", "path": ".", "glob": filter})),
                "{filter}"
            );
        }
        assert!(refused(
            "grep",
            json!({"pattern": "x", "extensions": ["pem"]})
        ));
        assert!(refused("read_files", json!({"pattern": "*.pem"})));
        // `search_files` of the common file server takes a file filter here.
        for filter in ["*.pem", "**/.env", ".env", "id_rsa"] {
            assert!(
                refused("search_files", json!({"path": ".", "pattern": filter})),
                "{filter}"
            );
        }
        assert!(refused("grep", json!({"patterns": ["x", "*.pem"]})));
        for text in ["*.rs", "credentials", "\\.env"] {
            assert!(
                !refused("search_files", json!({"path": ".", "pattern": text})),
                "{text}"
            );
        }
        assert!(!refused(
            "grep",
            json!({"pattern": "credentials", "path": "src"})
        ));
        assert!(!refused(
            "grep",
            json!({"pattern": "\\.env", "exclude": ".env"})
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_does_not_hide_a_secret_file() {
        let workspace = tempfile::tempdir().expect("temp dir");
        std::fs::write(workspace.path().join(".env"), "A=1").expect("write");
        std::os::unix::fs::symlink(
            workspace.path().join(".env"),
            workspace.path().join("notes.md"),
        )
        .expect("link");
        let call = json!({"path": "notes.md"});
        assert!(secret_in_call(workspace.path(), "read_file", &call).is_some());
    }
}
