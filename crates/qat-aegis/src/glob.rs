//! Minimal, deterministic path glob matching for Aegis policy rules.
//!
//! Supported syntax:
//! * `*` — any run of characters within one path segment
//! * `?` — one character within one path segment
//! * `**` — zero or more whole path segments
//!
//! Paths and patterns are normalised to `/` separators. Matching is
//! case-insensitive on Windows because the filesystem is, and case-sensitive
//! elsewhere.

/// Normalise a relative path for matching.
pub fn normalize(path: &str) -> String {
    path.replace('\\', "/")
        .trim_start_matches("./")
        .trim_end_matches('/')
        .to_string()
}

fn fold_with(value: &str, case_insensitive: bool) -> String {
    if case_insensitive {
        value.to_ascii_lowercase()
    } else {
        value.to_string()
    }
}

fn segment_matches(pattern: &[u8], text: &[u8]) -> bool {
    let mut dp = vec![vec![false; text.len() + 1]; pattern.len() + 1];
    dp[0][0] = true;
    for i in 1..=pattern.len() {
        if pattern[i - 1] == b'*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=pattern.len() {
        for j in 1..=text.len() {
            dp[i][j] = match pattern[i - 1] {
                b'*' => dp[i - 1][j] || dp[i][j - 1],
                b'?' => dp[i - 1][j - 1],
                c => c == text[j - 1] && dp[i - 1][j - 1],
            };
        }
    }
    dp[pattern.len()][text.len()]
}

fn segments_match(pattern: &[&str], path: &[&str]) -> bool {
    // Dynamic programming over (pattern segment, path segment). A recursive
    // implementation is exponential on repeated `**` segments; a hostile
    // bundle must not be able to turn verification into a CPU denial of
    // service. Time and space are O(pattern segments * path segments).
    let p_len = pattern.len();
    let s_len = path.len();
    let mut dp = vec![vec![false; s_len + 1]; p_len + 1];
    dp[p_len][s_len] = true;
    for i in (0..p_len).rev() {
        for j in (0..=s_len).rev() {
            dp[i][j] = if pattern[i] == "**" {
                dp[i + 1][j] || (j < s_len && dp[i][j + 1])
            } else {
                j < s_len
                    && segment_matches(pattern[i].as_bytes(), path[j].as_bytes())
                    && dp[i + 1][j + 1]
            };
        }
    }
    dp[0][0]
}

/// True when `path` matches `pattern`.
pub fn matches(pattern: &str, path: &str) -> bool {
    matches_with(pattern, path, cfg!(windows))
}

/// True when `path` matches `pattern`, using explicit case semantics. The
/// verifier chooses this from the recorded producer backend, not the verifier
/// host, so a Windows bundle verifies identically on Linux.
pub fn matches_with(pattern: &str, path: &str, case_insensitive: bool) -> bool {
    let pattern = fold_with(&normalize(pattern), case_insensitive);
    let path = fold_with(&normalize(path), case_insensitive);
    if path.starts_with('/')
        || path
            .split('/')
            .any(|segment| segment == ".." || segment == ".")
    {
        return false;
    }
    let p: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let s: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if p.is_empty() {
        return s.is_empty();
    }
    segments_match(&p, &s)
}

/// True when any pattern matches `path`.
pub fn matches_any<'a, I>(patterns: I, path: &str) -> bool
where
    I: IntoIterator<Item = &'a String>,
{
    patterns.into_iter().any(|pattern| matches(pattern, path))
}

/// Like [`matches_any`], with explicit case semantics.
pub fn matches_any_with<'a, I>(patterns: I, path: &str, case_insensitive: bool) -> bool
where
    I: IntoIterator<Item = &'a String>,
{
    patterns
        .into_iter()
        .any(|pattern| matches_with(pattern, path, case_insensitive))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn star_stays_inside_a_segment() {
        assert!(matches("src/*.rs", "src/lib.rs"));
        assert!(!matches("src/*.rs", "src/nested/lib.rs"));
        assert!(matches("src/?.rs", "src/a.rs"));
        assert!(!matches("src/?.rs", "src/ab.rs"));
    }

    #[test]
    fn double_star_matches_zero_or_more_segments() {
        assert!(matches("**/.env", ".env"));
        assert!(matches("**/.env", "apps/web/.env"));
        assert!(matches("src/**", "src/a.rs"));
        assert!(matches("src/**", "src/deep/a.rs"));
        assert!(matches("**/target/**", "target/debug/x"));
        assert!(matches("**/target/**", "a/target/debug/x"));
        assert!(!matches("**/target/**", "src/targetfile/x"));
    }

    #[test]
    fn extension_and_dotfile_patterns() {
        assert!(matches("**/*.pem", "certs/server.pem"));
        assert!(matches("**/.env.*", "apps/api/.env.local"));
        assert!(!matches("**/.env.*", "apps/api/.env"));
    }

    #[test]
    fn windows_separators_are_normalised() {
        assert!(matches("src/**", r"src\main.rs"));
    }

    #[test]
    fn repeated_double_star_is_bounded() {
        let pattern = format!("{}x", "**/".repeat(20));
        let path = vec!["a"; 30].join("/");
        assert!(!matches(&pattern, &path));
        assert!(matches("**/src/**", "a/b/c/src/lib.rs"));
    }

    #[test]
    fn empty_segments_do_not_widen_a_pattern() {
        assert!(!matches("src/*", "src/a/b"));
        assert!(matches("README.md", "./README.md"));
    }
}
