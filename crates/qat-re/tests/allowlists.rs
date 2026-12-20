use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use qat_re::{
    locate_zword, validate_rizin_commands, validate_tool_args, ArtifactRouter, ReError, Tool,
    ZwordAnalyzer,
};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

impl EnvGuard {
    fn set(key: &'static str, value: &str) -> Self {
        let previous = std::env::var_os(key);
        std::env::set_var(key, value);
        EnvGuard { key, previous }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var(self.key, value),
            None => std::env::remove_var(self.key),
        }
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

#[test]
fn zword_allowlist_accepts_only_read_only_analysis_forms() {
    for valid in [
        strings(&["inspect"]),
        strings(&[
            "decompile",
            "--entry",
            "--store",
            "store-dir",
            "--detail",
            "full",
        ]),
        strings(&[
            "decompile",
            "adjust_sample",
            "--store=store-dir",
            "--max-bytes",
            "65536",
        ]),
        strings(&["callers", "take", "--store", "store-dir"]),
        strings(&["pe-imports", "--store", "store-dir"]),
    ] {
        assert!(
            validate_tool_args(Tool::Zword, &valid).is_ok(),
            "expected valid: {valid:?}"
        );
    }
    for invalid in [
        strings(&[]),
        strings(&["patch-write"]),
        strings(&["materialize"]),
        strings(&["decompile", "--output-dir", "out"]),
        strings(&["decompile", "--store"]),
        strings(&["decompile", "--store", "-evil"]),
        strings(&["decompile", "--detail", "everything"]),
        strings(&["inspect", "-x"]),
        strings(&["inspect", "--max-bytes", "not-a-number"]),
        strings(&["inspect", "one", "two", "three"]),
    ] {
        assert!(
            validate_tool_args(Tool::Zword, &invalid).is_err(),
            "expected rejection: {invalid:?}"
        );
    }
}

#[test]
fn other_tool_allowlists_reject_shell_adjacent_options() {
    assert!(validate_tool_args(
        Tool::Objdump,
        &strings(&["-d", "-M", "intel", "-j", ".text"])
    )
    .is_ok());
    assert!(validate_tool_args(Tool::Objdump, &strings(&["--help"])).is_err());
    assert!(validate_tool_args(Tool::Objdump, &strings(&["-W"])).is_err());
    assert!(validate_tool_args(Tool::Objdump, &strings(&["-d", "--section"])).is_err());

    assert!(validate_tool_args(
        Tool::Jadx,
        &strings(&["--no-res", "-d", "jadx-out", "--threads-count", "4"])
    )
    .is_ok());
    assert!(validate_tool_args(Tool::Jadx, &strings(&["--stop"])).is_err());
    assert!(validate_tool_args(Tool::Jadx, &strings(&["--threads-count", "many"])).is_err());

    assert!(validate_tool_args(Tool::Ilspycmd, &strings(&["-o", "ilspy-out"])).is_ok());
    assert!(validate_tool_args(Tool::Ilspycmd, &strings(&["--run"])).is_err());

    assert!(validate_tool_args(
        Tool::Tshark,
        &strings(&[
            "-n",
            "-T",
            "fields",
            "-e",
            "frame.number",
            "-Y",
            "tcp.port == 443"
        ])
    )
    .is_ok());
    assert!(validate_tool_args(Tool::Tshark, &strings(&["-X", "lua_script:evil.lua"])).is_err());
    assert!(validate_tool_args(Tool::Tshark, &strings(&["-w", "capture.pcap"])).is_err());
    assert!(validate_tool_args(Tool::Tshark, &strings(&["-r", "capture.pcap"])).is_err());
    assert!(validate_tool_args(Tool::Tshark, &strings(&["-T", "bogus"])).is_err());

    assert!(validate_tool_args(Tool::Binwalk, &strings(&["-B", "-q"])).is_ok());
    assert!(validate_tool_args(Tool::Binwalk, &strings(&["-e"])).is_err());
    assert!(validate_tool_args(Tool::Binwalk, &strings(&["--extract"])).is_err());
    assert!(validate_tool_args(Tool::Binwalk, &strings(&["-M", "x;calc"])).is_err());

    assert!(validate_tool_args(Tool::Asar, &strings(&["list"])).is_ok());
    assert!(validate_tool_args(Tool::Asar, &strings(&["extract", "out-dir"])).is_ok());
    assert!(validate_tool_args(Tool::Asar, &strings(&["extract"])).is_err());
    assert!(validate_tool_args(Tool::Asar, &strings(&["extract", "-evil"])).is_err());
    assert!(validate_tool_args(Tool::Asar, &strings(&["run"])).is_err());

    assert!(validate_tool_args(Tool::Frida, &strings(&["-l", "hook.js", "--no-pause"])).is_ok());
    assert!(validate_tool_args(Tool::Frida, &strings(&["-p", "not-a-pid"])).is_err());
    assert!(validate_tool_args(Tool::Frida, &strings(&["--eval", "evil()"])).is_err());
}

#[test]
fn rizin_commands_are_read_only_and_shell_free() {
    for valid in [
        "aaa; aflj",
        "pdf @ main",
        "px 64 @ 0x401000",
        "?e hello",
        "aaa; aflj; q",
    ] {
        assert!(
            validate_rizin_commands(&strings(&[valid])).is_ok(),
            "expected valid: {valid}"
        );
    }
    for invalid in [
        "!calc.exe",
        "aaa; !id",
        "aaa > dumped.txt",
        "aaa | sh",
        "e cmd.prelude=!calc",
        "aaa &",
        "`calc`",
        "aaa; (#!pipe calc)",
        "$(calc)",
        "aaa; q; !whoami",
    ] {
        assert!(
            validate_rizin_commands(&strings(&[invalid])).is_err(),
            "expected rejection: {invalid}"
        );
    }
    assert!(validate_rizin_commands(&strings(&["-w"])).is_err());
    assert!(validate_rizin_commands(&strings(&[""])).is_err());
}

#[test]
fn missing_tool_returns_typed_unavailable_with_install_hint() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    let directory = tempfile::tempdir().expect("tempdir");
    let input = directory.path().join("sample.bin");
    std::fs::write(&input, b"data").expect("sample");
    let missing = directory.path().join("no-such-objdump.exe");
    let _guard = EnvGuard::set("QAT_OBJDUMP_BIN", &missing.to_string_lossy());
    let runtime = qat_core_lib::QatRuntime::open(directory.path().join("home")).expect("runtime");
    let sha = qat_re::util::sha256_file(&input).expect("sha").0;
    runtime
        .scope
        .mint(qat_core_lib::scope::MintRequest {
            subject: "qat-re-test".to_string(),
            cidrs: Vec::new(),
            domains: Vec::new(),
            processes: Vec::new(),
            binary_sha256: vec![sha],
            operations: vec!["analyze".to_string()],
            ttl_secs: 3600,
        })
        .expect("mint analyze token");
    let error = ArtifactRouter::run_tool(
        &runtime,
        Tool::Objdump,
        &input,
        &["-d".to_string()],
        Duration::from_secs(2),
    )
    .expect_err("explicit missing override must not fall back to PATH");
    match error {
        ReError::ToolUnavailable { tool, hint } => {
            assert_eq!(tool, "objdump");
            assert!(!hint.is_empty());
            assert!(
                hint.to_ascii_lowercase().contains("qat_objdump_bin") || hint.contains("objdump")
            );
        }
        other => panic!("expected ToolUnavailable, got {other:?}"),
    }
}

#[test]
fn relative_path_is_made_absolute_and_never_doubles_as_an_option() {
    let directory = tempfile::tempdir().expect("tempdir");
    let input = directory.path().join("-dashed-name.bin");
    std::fs::write(&input, b"data").expect("sample");
    let runtime = qat_core_lib::QatRuntime::open(directory.path().join("home")).expect("runtime");
    let error = ArtifactRouter::run_tool(
        &runtime,
        Tool::Objdump,
        &input,
        &["--help".to_string()],
        Duration::from_secs(1),
    )
    .expect_err("--help is not on the allowlist");
    assert!(matches!(error, ReError::InvalidArgument(_)));

    let missing = PathBuf::from("relative-does-not-exist.bin");
    let runtime = qat_core_lib::QatRuntime::open(directory.path().join("home2")).expect("runtime");
    let error = ArtifactRouter::run_tool(
        &runtime,
        Tool::Objdump,
        &missing,
        &["-d".to_string()],
        Duration::from_secs(1),
    )
    .expect_err("missing relative path must be rejected");
    assert!(matches!(error, ReError::PathRejected(_)));
}

#[test]
fn zword_env_override_is_authoritative_and_bad_values_are_typed() {
    let _lock = ENV_LOCK.lock().expect("env lock");
    let directory = tempfile::tempdir().expect("tempdir");
    let missing = directory.path().join("no-such-zword.exe");
    let _guard = EnvGuard::set("QAT_ZWORD_BIN", &missing.to_string_lossy());
    let error = locate_zword().expect_err("bad QAT_ZWORD_BIN must not silently fall back");
    match error {
        ReError::ToolUnavailable { tool, hint } => {
            assert_eq!(tool, "zword");
            assert!(
                hint.contains("QAT_ZWORD_BIN"),
                "hint must name the override: {hint}"
            );
        }
        other => panic!("expected ToolUnavailable, got {other:?}"),
    }
    let error = ZwordAnalyzer::new(directory.path().join("store"))
        .expect_err("analyzer requires a working zword");
    assert!(matches!(error, ReError::ToolUnavailable { .. }));
}
