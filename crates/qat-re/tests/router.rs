use std::path::{Path, PathBuf};
use std::time::Duration;

use std::sync::Arc;

use qat_core_lib::QatRuntime;
use qat_re::{ArtifactKind, ArtifactRouter, ReEngine, ReError, Tool};

fn write_file(name: &str, bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(name);
    std::fs::write(&path, bytes).expect("write fixture");
    (directory, path)
}

fn pe_bytes(dotnet: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x400];
    bytes[0..2].copy_from_slice(b"MZ");
    let pe_offset = 0x80usize;
    bytes[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
    bytes[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
    let optional = pe_offset + 24;
    bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    let count_offset = optional + 108;
    bytes[count_offset..count_offset + 4].copy_from_slice(&16u32.to_le_bytes());
    if dotnet {
        let descriptor = optional + 112 + 14 * 8;
        bytes[descriptor..descriptor + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[descriptor + 4..descriptor + 8].copy_from_slice(&0x48u32.to_le_bytes());
    }
    bytes
}

fn asar_bytes() -> Vec<u8> {
    let json = br#"{"files":{}}"#;
    let padded = (json.len() + 3) & !3;
    let header_size = (8 + padded) as u32;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes.extend_from_slice(&header_size.to_le_bytes());
    bytes.extend_from_slice(&(header_size - 4).to_le_bytes());
    bytes.extend_from_slice(&(json.len() as u32).to_le_bytes());
    bytes.extend_from_slice(json);
    bytes.resize(8 + header_size as usize, 0);
    bytes.extend_from_slice(&[0u8; 16]);
    bytes
}

fn zip_bytes(names: &[&str]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut central = Vec::new();
    for name in names {
        let offset = bytes.len() as u32;
        bytes.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        bytes.extend_from_slice(&20u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(name.as_bytes());

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let directory_offset = bytes.len() as u32;
    let directory_size = central.len() as u32;
    bytes.extend_from_slice(&central);
    bytes.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&(names.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&(names.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&directory_size.to_le_bytes());
    bytes.extend_from_slice(&directory_offset.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

fn step_tools(plan: &qat_re::ArtifactPlan) -> Vec<Tool> {
    plan.steps.iter().map(|step| step.tool).collect()
}

#[test]
fn detects_every_leanrea_family() {
    let (_pe_dir, pe) = write_file("native.exe", &pe_bytes(false));
    assert_eq!(ArtifactRouter::detect(&pe).unwrap(), ArtifactKind::Pe);

    let (_dotnet_dir, dotnet) = write_file("managed.dll", &pe_bytes(true));
    assert_eq!(
        ArtifactRouter::detect(&dotnet).unwrap(),
        ArtifactKind::DotNet
    );

    let (_elf_dir, elf) = write_file("libsample.so", b"\x7fELF\x02\x01\x01\x00rest");
    assert_eq!(ArtifactRouter::detect(&elf).unwrap(), ArtifactKind::Elf);

    let (_macho_dir, macho) = write_file("sample.dylib", &[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]);
    assert_eq!(ArtifactRouter::detect(&macho).unwrap(), ArtifactKind::MachO);

    let (_wasm_dir, wasm) = write_file("module.wasm", b"\0asm\x01\0\0\0");
    assert_eq!(ArtifactRouter::detect(&wasm).unwrap(), ArtifactKind::Wasm);

    let (_apk_dir, apk) = write_file(
        "application.apk",
        &zip_bytes(&["AndroidManifest.xml", "classes.dex", "resources.arsc"]),
    );
    assert_eq!(ArtifactRouter::detect(&apk).unwrap(), ArtifactKind::Apk);

    let (_asar_dir, asar) = write_file("app.asar", &asar_bytes());
    assert_eq!(ArtifactRouter::detect(&asar).unwrap(), ArtifactKind::Asar);

    let (_pcap_dir, pcap) = write_file("capture.pcap", &[0xd4, 0xc3, 0xb2, 0xa1, 0, 0, 0, 0]);
    assert_eq!(ArtifactRouter::detect(&pcap).unwrap(), ArtifactKind::Pcap);

    let (_fw_dir, firmware) = write_file("flash.bin", &[0xde, 0xad, 0xbe, 0xef, 1, 2, 3]);
    assert_eq!(
        ArtifactRouter::detect(&firmware).unwrap(),
        ArtifactKind::Firmware
    );

    let (_im4p_dir, im4p) = write_file("payload.unknown", b"IM4P\x00\x00\x00\x00");
    assert_eq!(
        ArtifactRouter::detect(&im4p).unwrap(),
        ArtifactKind::Firmware
    );

    let (_unknown_dir, unknown) = write_file("mystery.dat", b"not a known format at all");
    assert_eq!(
        ArtifactRouter::detect(&unknown).unwrap(),
        ArtifactKind::Unknown
    );
}

#[test]
fn detects_electron_directory_and_launcher() {
    let directory = tempfile::tempdir().expect("tempdir");
    let resources = directory.path().join("resources");
    std::fs::create_dir_all(&resources).expect("resources dir");
    std::fs::write(resources.join("app.asar"), asar_bytes()).expect("asar");
    assert_eq!(
        ArtifactRouter::detect(directory.path()).unwrap(),
        ArtifactKind::Electron
    );

    let launcher = directory.path().join("electron-app.exe");
    let mut bytes = pe_bytes(false);
    bytes.extend_from_slice(b"...resources\\app.asar...");
    std::fs::write(&launcher, bytes).expect("launcher");
    assert_eq!(
        ArtifactRouter::detect(&launcher).unwrap(),
        ArtifactKind::Electron
    );
}

#[test]
fn plans_cover_the_leanrea_routing_matrix() {
    let (pe_dir, pe) = write_file("native.exe", &pe_bytes(false));
    let plan = ArtifactRouter::plan(&pe).expect("pe plan");
    assert_eq!(plan.kind, ArtifactKind::Pe);
    let tools = step_tools(&plan);
    assert_eq!(tools, vec![Tool::Zword, Tool::Objdump, Tool::Rizin]);
    assert!(plan
        .steps
        .iter()
        .any(|step| step.tool == Tool::Zword && step.required && step.args == vec!["inspect"]));
    assert_eq!(plan.steps.len(), 3);
    drop(pe_dir);

    let (_dotnet_dir, dotnet) = write_file("managed.dll", &pe_bytes(true));
    let plan = ArtifactRouter::plan(&dotnet).expect("dotnet plan");
    assert_eq!(plan.kind, ArtifactKind::DotNet);
    assert!(step_tools(&plan).contains(&Tool::Ilspycmd));
    assert!(step_tools(&plan).contains(&Tool::Zword));

    let (_wasm_dir, wasm) = write_file("module.wasm", b"\0asm\x01\0\0\0");
    let plan = ArtifactRouter::plan(&wasm).expect("wasm plan");
    assert_eq!(plan.kind, ArtifactKind::Wasm);
    assert!(step_tools(&plan).contains(&Tool::Zword));

    let (_apk_dir, apk) = write_file("application.apk", &zip_bytes(&["AndroidManifest.xml"]));
    let plan = ArtifactRouter::plan(&apk).expect("apk plan");
    assert_eq!(plan.kind, ArtifactKind::Apk);
    assert!(step_tools(&plan).contains(&Tool::Jadx));
    assert!(step_tools(&plan).contains(&Tool::Zword));

    let (_asar_dir, asar) = write_file("app.asar", &asar_bytes());
    let plan = ArtifactRouter::plan(&asar).expect("asar plan");
    assert_eq!(plan.kind, ArtifactKind::Asar);
    assert_eq!(step_tools(&plan)[0], Tool::Asar);

    let (_pcap_dir, pcap) = write_file("capture.pcap", &[0xd4, 0xc3, 0xb2, 0xa1, 0, 0, 0, 0]);
    let plan = ArtifactRouter::plan(&pcap).expect("pcap plan");
    assert_eq!(plan.kind, ArtifactKind::Pcap);
    assert_eq!(plan.steps[0].tool, Tool::Tshark);
    assert!(plan.steps[0].required);

    let (_fw_dir, firmware) = write_file("flash.bin", &[0xde, 0xad, 0xbe, 0xef]);
    let plan = ArtifactRouter::plan(&firmware).expect("firmware plan");
    assert_eq!(plan.kind, ArtifactKind::Firmware);
    assert_eq!(plan.steps[0].tool, Tool::Binwalk);
    assert!(plan.steps.iter().any(|step| step.tool == Tool::Zword));

    let electron = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(electron.path().join("resources")).expect("resources");
    std::fs::write(electron.path().join("resources/app.asar"), asar_bytes()).expect("asar");
    let plan = ArtifactRouter::plan(electron.path()).expect("electron plan");
    assert_eq!(plan.kind, ArtifactKind::Electron);
    assert_eq!(plan.steps[0].tool, Tool::Asar);
    assert!(plan.steps.iter().any(|step| step.tool == Tool::Zword));

    let (_unknown_dir, unknown) = write_file("mystery.dat", b"not a known format at all");
    let plan = ArtifactRouter::plan(&unknown).expect("unknown plan");
    assert_eq!(plan.kind, ArtifactKind::Unknown);
    assert_eq!(plan.steps[0].tool, Tool::Binwalk);
}

#[test]
fn available_tools_lists_the_nine_matrix_tools() {
    let statuses = ArtifactRouter::available_tools();
    let names: Vec<&str> = statuses.iter().map(|status| status.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["zword", "objdump", "jadx", "ilspycmd", "asar", "tshark", "binwalk", "frida", "rizin"]
    );
    for status in &statuses {
        assert!(
            !status.install_hint.is_empty(),
            "{} has a hint",
            status.name
        );
        if status.available {
            assert!(status.path.as_ref().is_some_and(|path| path.is_file()));
        } else {
            assert!(status.path.is_none());
            assert!(status.version.is_none());
        }
    }
    if let Ok(zword) = qat_re::locate_zword() {
        let status = statuses
            .iter()
            .find(|status| status.tool == Tool::Zword)
            .expect("zword status");
        assert!(status.available);
        assert_eq!(status.path.as_deref(), Some(zword.as_path()));
        assert!(status
            .version
            .as_deref()
            .is_some_and(|version| version.starts_with("zword")));
    }
}

#[test]
fn run_tool_without_analyze_scope_is_denied() {
    let directory = tempfile::tempdir().expect("tempdir");
    let input = directory.path().join("sample.bin");
    std::fs::write(&input, b"data").expect("sample");
    let runtime = qat_core_lib::QatRuntime::open(directory.path().join("home")).expect("runtime");
    let error = ArtifactRouter::run_tool(
        &runtime,
        Tool::Objdump,
        &input,
        &["-d".to_string()],
        Duration::from_secs(1),
    )
    .expect_err("unscoped run_tool must be denied");
    assert!(matches!(error, ReError::ScopeDenied(_)), "error={error:?}");
}

#[test]
fn analyze_without_scope_is_denied_before_tool_lookup() {
    let directory = tempfile::tempdir().expect("tempdir");
    let input = directory.path().join("sample.bin");
    std::fs::write(&input, b"data").expect("sample");
    let runtime = Arc::new(QatRuntime::open(directory.path().join("home")).expect("runtime"));
    let engine = ReEngine::new(runtime);
    let error = engine
        .analyze(&input, None)
        .expect_err("unscoped analyze must be denied");
    assert!(matches!(error, ReError::ScopeDenied(_)), "error={error:?}");
}

#[test]
fn run_tool_rejects_missing_files_and_bad_arguments_before_spawning() {
    let missing = Path::new("definitely-not-a-present-artifact.bin");
    let runtime_dir = tempfile::tempdir().expect("tempdir");
    let runtime = qat_core_lib::QatRuntime::open(runtime_dir.path()).expect("runtime");
    let error = ArtifactRouter::run_tool(
        &runtime,
        Tool::Objdump,
        missing,
        &["-d".to_string()],
        Duration::from_secs(1),
    )
    .expect_err("missing file must be rejected");
    assert!(matches!(error, ReError::PathRejected(_)), "error={error:?}");

    let error = ArtifactRouter::run_tool(
        &runtime,
        Tool::Tshark,
        missing,
        &["-X".to_string(), "lua_script:evil.lua".to_string()],
        Duration::from_secs(1),
    )
    .expect_err("disallowed argument must be rejected before path checks");
    assert!(
        matches!(error, ReError::InvalidArgument(_)),
        "error={error:?}"
    );
}

#[test]
fn artifact_kind_round_trips_through_serde() {
    let kinds = [
        ArtifactKind::Pe,
        ArtifactKind::Elf,
        ArtifactKind::MachO,
        ArtifactKind::Wasm,
        ArtifactKind::Apk,
        ArtifactKind::Asar,
        ArtifactKind::DotNet,
        ArtifactKind::Pcap,
        ArtifactKind::Firmware,
        ArtifactKind::Electron,
        ArtifactKind::Unknown,
    ];
    for kind in kinds {
        let text = serde_json::to_string(&kind).expect("serialize");
        let parsed: ArtifactKind = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(kind, parsed);
        assert_eq!(kind.as_str(), text.trim_matches('"'));
    }
    assert_eq!(
        serde_json::to_string(&ArtifactKind::MachO).unwrap(),
        "\"macho\""
    );
    assert_eq!(
        serde_json::to_string(&ArtifactKind::DotNet).unwrap(),
        "\"dotnet\""
    );
}
