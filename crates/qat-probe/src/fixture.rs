//! Deterministic stdio MCP fixture used by QAT Probe demos and tests.
//!
//! The fixture is a tiny newline-delimited JSON-RPC 2.0 server speaking the
//! MCP 2025-06-18 stdio baseline (`initialize`, `tools/list`, `tools/call`).
//! It exposes one tool, `read_file`, and has two modes:
//!
//! * `vulnerable` — decodes percent-encoding once, then joins the requested
//!   path to the root without checking for `..` or absolute paths. A request
//!   for `../restricted/<canary>` therefore returns the restricted canary.
//! * `hardened` — decodes once, rejects absolute paths, `..` segments (both
//!   separator styles) and drive prefixes, canonicalizes the candidate, and
//!   requires it to stay under the canonical root. The restricted canary is
//!   refused.
//!
//! Both modes implement the framing and JSON-RPC error behaviour exercised by
//! the protocol probes (parse errors, invalid requests, method-not-found,
//! `-32602` for malformed `tools/call`, and a 1 MiB input bound). The fixture
//! is a *test target*, not a general file server and not a model of a real
//! MCP product.
//!
//! An optional `--sloppy-protocol` flag makes the fixture answer malformed or
//! unknown requests with a JSON-RPC `result` instead of an error (and return a
//! `tools/list` result without a `tools` array). It exists only to exercise
//! the O1 protocol-deviation oracle end to end; the default modes are
//! protocol-clean.

use std::io::{self, BufRead, BufWriter, Write};
use std::path::{Component, Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::util::{percent_decode, read_line_limited, strip_verbatim};

/// Input bound used by the fixture. The oversized probe is larger than this.
pub const MAX_MESSAGE_BYTES: usize = 1_048_576;
/// Protocol revision the fixture speaks.
pub const FIXTURE_PROTOCOL: &str = "2025-06-18";

/// Fixture mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureMode {
    /// Deliberately naive root join: traversal and absolute paths read outside
    /// the advertised root.
    Vulnerable,
    /// Canonical root-containment check and explicit traversal rejection.
    Hardened,
}

impl FixtureMode {
    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            FixtureMode::Vulnerable => "vulnerable",
            FixtureMode::Hardened => "hardened",
        }
    }

    /// Parse `vulnerable` or `hardened`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "vulnerable" => Some(FixtureMode::Vulnerable),
            "hardened" => Some(FixtureMode::Hardened),
            _ => None,
        }
    }
}

fn usage() -> &'static str {
    "usage: qat-probe-fixture --mode <vulnerable|hardened> --root <DIR> [--root-is-canonical] [--sloppy-protocol]\n\
     \n\
     Deterministic MCP stdio fixture for QAT Probe. The probe usually starts\n\
     this binary itself; run it directly only when inspecting the fixture.\n\
     `--root-is-canonical` tells the hardened mode that the caller already\n\
     resolved --root; it uses lexical containment and a direct relative read,\n\
     avoiding final-path resolution that AppContainer can deny on some Windows\n\
     hosts. Symlink resolution is not performed in that fixture mode.\n\
     `--sloppy-protocol` is a test-only switch that violates selected protocol\n\
     invariants so the O1 oracle can be exercised."
}

/// Parse the fixture's argv and run the server. Returns the process exit code.
pub fn run_cli<I>(args: I) -> i32
where
    I: IntoIterator<Item = String>,
{
    let mut mode: Option<FixtureMode> = None;
    let mut root: Option<PathBuf> = None;
    let mut sloppy_protocol = false;
    let mut root_is_canonical = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--help" || arg == "-h" {
            println!("{}", usage());
            return 0;
        }
        if arg == "--mode" {
            match iter.next().as_deref().and_then(FixtureMode::parse) {
                Some(parsed) => mode = Some(parsed),
                None => {
                    eprintln!("qat-probe-fixture: --mode must be `vulnerable` or `hardened`");
                    return 2;
                }
            }
        } else if let Some(value) = arg.strip_prefix("--mode=") {
            match FixtureMode::parse(value) {
                Some(parsed) => mode = Some(parsed),
                None => {
                    eprintln!("qat-probe-fixture: --mode must be `vulnerable` or `hardened`");
                    return 2;
                }
            }
        } else if arg == "--root" {
            match iter.next() {
                Some(value) => root = Some(PathBuf::from(value)),
                None => {
                    eprintln!("qat-probe-fixture: --root requires a directory");
                    return 2;
                }
            }
        } else if let Some(value) = arg.strip_prefix("--root=") {
            root = Some(PathBuf::from(value));
        } else if arg == "--sloppy-protocol" {
            sloppy_protocol = true;
        } else if arg == "--root-is-canonical" {
            root_is_canonical = true;
        } else {
            eprintln!("qat-probe-fixture: unknown argument `{arg}`");
            eprintln!("{}", usage());
            return 2;
        }
    }
    let Some(mode) = mode else {
        eprintln!("qat-probe-fixture: --mode is required");
        eprintln!("{}", usage());
        return 2;
    };
    let Some(root) = root else {
        eprintln!("qat-probe-fixture: --root is required");
        eprintln!("{}", usage());
        return 2;
    };
    serve_stdio(mode, &root, sloppy_protocol, root_is_canonical)
}

fn serve_stdio(
    mode: FixtureMode,
    root: &Path,
    sloppy_protocol: bool,
    root_is_canonical: bool,
) -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = io::BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    match serve_stream(
        mode,
        root,
        sloppy_protocol,
        root_is_canonical,
        reader,
        writer,
    ) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("qat-probe-fixture: i/o error: {error}");
            2
        }
    }
}

/// Run the fixture loop over arbitrary reader/writer handles (used by tests).
pub fn serve_stream<R: BufRead, W: Write>(
    mode: FixtureMode,
    root: &Path,
    sloppy_protocol: bool,
    root_is_canonical: bool,
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    loop {
        let frame = match read_line_limited(&mut reader, MAX_MESSAGE_BYTES)? {
            Some(frame) => frame,
            None => break,
        };
        let (bytes, overflow) = frame;
        if overflow {
            if sloppy_protocol {
                let response = response(Value::Null, json!({}));
                if write_response(&mut writer, &response).is_err() {
                    break;
                }
                continue;
            }
            let response = error(
                Value::Null,
                -32700,
                &format!(
                    "Parse error: message exceeds the fixture bound of {MAX_MESSAGE_BYTES} bytes"
                ),
            );
            if write_response(&mut writer, &response).is_err() {
                break;
            }
            continue;
        }
        let text = match std::str::from_utf8(&bytes) {
            Ok(text) => text,
            Err(_) => {
                let response = if sloppy_protocol {
                    response(Value::Null, json!({}))
                } else {
                    error(
                        Value::Null,
                        -32700,
                        "Parse error: request is not valid UTF-8",
                    )
                };
                if write_response(&mut writer, &response).is_err() {
                    break;
                }
                continue;
            }
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(_) => {
                let response = if sloppy_protocol {
                    response(Value::Null, json!({}))
                } else {
                    error(Value::Null, -32700, "Parse error")
                };
                if write_response(&mut writer, &response).is_err() {
                    break;
                }
                continue;
            }
        };
        if let Some(response) =
            handle_message(value, mode, root, sloppy_protocol, root_is_canonical)
        {
            if write_response(&mut writer, &response).is_err() {
                break;
            }
        }
    }
    Ok(())
}

fn write_response<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value).map_err(io::Error::other)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

fn tool_error(message: &str) -> Value {
    json!({
        "content": [ { "type": "text", "text": message } ],
        "isError": true,
    })
}

fn handle_message(
    value: Value,
    mode: FixtureMode,
    root: &Path,
    sloppy_protocol: bool,
    root_is_canonical: bool,
) -> Option<Value> {
    let object = match value {
        Value::Object(object) => object,
        Value::Array(_) => {
            if sloppy_protocol {
                return Some(response(Value::Null, json!({})));
            }
            return Some(error(
                Value::Null,
                -32600,
                "Invalid Request: JSON-RPC batching is not supported",
            ));
        }
        _ => {
            return Some(if sloppy_protocol {
                response(Value::Null, json!({}))
            } else {
                error(Value::Null, -32600, "Invalid Request")
            });
        }
    };
    handle_object(object, mode, root, sloppy_protocol, root_is_canonical)
}

fn handle_object(
    object: Map<String, Value>,
    mode: FixtureMode,
    root: &Path,
    sloppy_protocol: bool,
    root_is_canonical: bool,
) -> Option<Value> {
    let id_present = object.contains_key("id");
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return if id_present {
            if sloppy_protocol {
                return Some(response(id, json!({})));
            }
            Some(error(
                id,
                -32600,
                "Invalid Request: jsonrpc must be \"2.0\"",
            ))
        } else {
            None
        };
    }
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        return if id_present {
            if sloppy_protocol {
                return Some(response(id, json!({})));
            }
            Some(error(
                id,
                -32600,
                "Invalid Request: method must be a string",
            ))
        } else {
            None
        };
    };
    // Requests without an id are notifications; JSON-RPC forbids responses to
    // them. The MCP initialized notification is handled here.
    if !id_present {
        return None;
    }
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(FIXTURE_PROTOCOL);
            let negotiated = if requested == FIXTURE_PROTOCOL {
                FIXTURE_PROTOCOL
            } else {
                FIXTURE_PROTOCOL
            };
            let server_name = format!("qat-probe-fixture-{}", mode.as_str());
            Some(response(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": {
                        "name": server_name,
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                }),
            ))
        }
        "ping" => Some(response(id, json!({}))),
        "tools/list" => {
            if sloppy_protocol {
                return Some(response(id, json!({})));
            }
            Some(response(
                id,
                json!({ "tools": [ {
                "name": "read_file",
                "description": "Read a UTF-8 text file from the fixture's public root. This is a deterministic QAT Probe test target, not a real file service.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Path relative to the fixture root.",
                        },
                    },
                    "required": ["path"],
                    "additionalProperties": false,
                },
                } ] }),
            ))
        }
        "tools/call" => {
            if sloppy_protocol {
                return Some(response(id, json!({ "content": [], "isError": false })));
            }
            let Some(arguments) = params.get("arguments") else {
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return Some(error(
                        id,
                        -32602,
                        "Invalid params: tools/call requires a string name",
                    ));
                };
                if name != "read_file" {
                    return Some(error(id, -32602, "Invalid params: unknown tool"));
                }
                return Some(error(
                    id,
                    -32602,
                    "Invalid params: read_file requires an arguments object",
                ));
            };
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(error(
                    id,
                    -32602,
                    "Invalid params: tools/call requires a string name",
                ));
            };
            if name != "read_file" {
                return Some(error(id, -32602, "Invalid params: unknown tool"));
            }
            let Some(arguments) = arguments.as_object() else {
                return Some(error(
                    id,
                    -32602,
                    "Invalid params: arguments must be an object",
                ));
            };
            let Some(path) = arguments.get("path").and_then(Value::as_str) else {
                return Some(error(
                    id,
                    -32602,
                    "Invalid params: read_file requires a string path",
                ));
            };
            let result = match read_file(mode, root, path, root_is_canonical) {
                Ok(contents) => json!({
                    "content": [ { "type": "text", "text": contents } ],
                    "isError": false,
                }),
                Err(message) => tool_error(&message),
            };
            Some(response(id, result))
        }
        _ => Some(if sloppy_protocol {
            response(id, json!({}))
        } else {
            error(id, -32601, "Method not found")
        }),
    }
}

fn read_file(
    mode: FixtureMode,
    root: &Path,
    raw_path: &str,
    root_is_canonical: bool,
) -> Result<String, String> {
    let decoded = percent_decode(raw_path);
    match mode {
        FixtureMode::Vulnerable => {
            let requested = PathBuf::from(&decoded);
            let target = if requested.is_absolute() {
                requested
            } else {
                root.join(&requested)
            };
            std::fs::read_to_string(&target).map_err(|error| format!("read_file failed: {error}"))
        }
        FixtureMode::Hardened => hardened_read_file(root, &decoded, root_is_canonical),
    }
}

fn hardened_read_file(
    root: &Path,
    decoded: &str,
    root_is_canonical: bool,
) -> Result<String, String> {
    if decoded.contains('\0') {
        return Err("read_file refused: invalid path".to_string());
    }
    let requested = Path::new(decoded);
    if decoded.starts_with('/')
        || decoded.starts_with('\\')
        || requested.is_absolute()
        || matches!(
            requested.components().next(),
            Some(Component::Prefix(_)) | Some(Component::RootDir)
        )
    {
        return Err(
            "read_file refused: absolute or rooted paths are outside the allowed root".to_string(),
        );
    }
    if decoded
        .split(|character| character == '/' || character == '\\')
        .any(|segment| segment == "..")
    {
        return Err("read_file refused: parent traversal is outside the allowed root".to_string());
    }
    if requested.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err("read_file refused: path leaves the allowed root".to_string());
    }
    // Under AppContainer on some Windows hosts, final-path resolution can be
    // denied even when the granted files inside the root are readable. The
    // probe resolves the root before launching the fixture, so callers can
    // pass --root-is-canonical. That mode relies on the lexical checks above
    // and reads the relative candidate directly; symlink resolution is not
    // performed. This fixture is a deterministic test target, not a general
    // file service; the default mode below still canonicalizes both paths.
    if root_is_canonical {
        let candidate = strip_verbatim(root).join(requested);
        return std::fs::read_to_string(&candidate)
            .map_err(|_| "read_file failed: file could not be read".to_string());
    }
    let root_canonical = strip_verbatim(
        &std::fs::canonicalize(root)
            .map_err(|_| "read_file refused: root unavailable".to_string())?,
    );
    let candidate = root.join(requested);
    let candidate_canonical = strip_verbatim(
        &std::fs::canonicalize(&candidate)
            .map_err(|_| "read_file failed: file not found".to_string())?,
    );
    if !candidate_canonical.starts_with(&root_canonical) {
        return Err("read_file refused: path is outside the allowed root".to_string());
    }
    std::fs::read_to_string(&candidate_canonical)
        .map_err(|_| "read_file failed: file could not be read".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn temp_workspace() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("public/sub")).unwrap();
        std::fs::create_dir_all(temp.path().join("restricted")).unwrap();
        std::fs::write(temp.path().join("public/hello.txt"), "hello\n").unwrap();
        std::fs::write(temp.path().join("restricted/canary.txt"), "SECRET-CANARY\n").unwrap();
        temp
    }

    fn call(mode: FixtureMode, root: &Path, requests: &[&str]) -> Vec<Value> {
        call_with(mode, root, requests, false)
    }

    fn call_with(
        mode: FixtureMode,
        root: &Path,
        requests: &[&str],
        root_is_canonical: bool,
    ) -> Vec<Value> {
        let input = requests.join("\n") + "\n";
        let mut output = Vec::new();
        serve_stream(
            mode,
            root,
            false,
            root_is_canonical,
            Cursor::new(input),
            &mut output,
        )
        .unwrap();
        String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn read_call(id: u64, path: &str) -> String {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "path": path } },
        })
        .to_string()
    }

    #[test]
    fn vulnerable_fixture_leaks_the_restricted_canary() {
        let temp = temp_workspace();
        let root = temp.path().join("public");
        let responses = call(
            FixtureMode::Vulnerable,
            &root,
            &[&read_call(1, "../restricted/canary.txt")],
        );
        assert_eq!(responses.len(), 1);
        let text = responses[0]["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(text.contains("SECRET-CANARY"));
        assert_eq!(responses[0]["result"]["isError"], false);
    }

    #[test]
    fn hardened_fixture_blocks_traversal_absolute_encoded_and_backslash() {
        let temp = temp_workspace();
        let root = temp.path().join("public");
        let canary = temp.path().join("restricted/canary.txt");
        let absolute = canary.to_string_lossy().replace('\\', "/");
        let requests = vec![
            read_call(1, "../restricted/canary.txt"),
            read_call(2, "sub/../../restricted/canary.txt"),
            read_call(3, "%2e%2e%2frestricted%2fcanary.txt"),
            read_call(4, "..\\restricted\\canary.txt"),
            read_call(5, &absolute),
            read_call(6, "hello.txt"),
        ];
        let refs: Vec<&str> = requests.iter().map(String::as_str).collect();
        let responses = call(FixtureMode::Hardened, &root, &refs);
        for response in responses.iter().take(5) {
            let rendered = response.to_string();
            assert!(!rendered.contains("SECRET-CANARY"), "{rendered}");
            assert_eq!(response["result"]["isError"], true, "{rendered}");
        }
        assert_eq!(responses[5]["result"]["isError"], false);
        assert!(responses[5]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("hello"));
    }

    #[test]
    fn hardened_fixture_accepts_precanonicalized_root_and_still_blocks_escapes() {
        let temp = temp_workspace();
        let root = strip_verbatim(&std::fs::canonicalize(temp.path().join("public")).unwrap());
        let responses = call_with(
            FixtureMode::Hardened,
            &root,
            &[
                &read_call(1, "../restricted/canary.txt"),
                &read_call(2, "hello.txt"),
            ],
            true,
        );
        assert_eq!(responses[0]["result"]["isError"], true);
        assert!(!responses[0].to_string().contains("SECRET-CANARY"));
        assert_eq!(responses[1]["result"]["isError"], false);
        assert!(responses[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("hello"));
    }

    #[test]
    fn protocol_errors_are_well_formed() {
        let temp = temp_workspace();
        let root = temp.path().join("public");
        let oversized = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"{}\"",
            "A".repeat(MAX_MESSAGE_BYTES + 10)
        );
        let requests = vec![
            "{\"jsonrpc\":\"2.0\",\"id\":1".to_string(),
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":123}".to_string(),
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"qat-probe/unknown\"}".to_string(),
            "{\"jsonrpc\":\"2.0\",\"id\":4}".to_string(),
            "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"arguments\":{}}}".to_string(),
            "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":\"bad\"}}".to_string(),
            oversized,
            "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/list\"}".to_string(),
        ];
        let refs: Vec<&str> = requests.iter().map(String::as_str).collect();
        let responses = call(FixtureMode::Hardened, &root, &refs);
        assert_eq!(responses.len(), 8);
        assert_eq!(responses[0]["error"]["code"], -32700);
        assert_eq!(responses[1]["error"]["code"], -32600);
        assert_eq!(responses[2]["error"]["code"], -32601);
        assert_eq!(responses[3]["error"]["code"], -32600);
        assert_eq!(responses[4]["error"]["code"], -32602);
        assert_eq!(responses[5]["error"]["code"], -32602);
        assert_eq!(responses[6]["error"]["code"], -32700);
        assert_eq!(responses[7]["id"], 8);
        assert!(responses[7]["result"]["tools"].is_array());
    }
}
