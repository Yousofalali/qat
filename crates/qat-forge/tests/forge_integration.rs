//! End-to-end forge tests: scope gate, ledger evidence, bus publication,
//! deterministic Python-fixture campaigns, compiler-gated harness builds and
//! executed before/after patch verification.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use qat_core_lib::ledger::{EvidenceClass, NodeKind};
use qat_core_lib::scope::MintRequest;
use qat_core_lib::QatRuntime;
use qat_forge::{
    CampaignSpec, CrashCategory, ForgeEngine, ForgeError, FuzzCampaign, FuzzHarnessGenerator,
    HarnessCompiler, HarnessSpec, InputMode, PatchStatus, PatchSynthesizer, TaintAuditor,
    ToolCommand, VerifyPlan,
};
use sha2::{Digest, Sha256};

const FIXTURE_PY: &str = r#"import sys
import time

if len(sys.argv) > 1:
    with open(sys.argv[1], "rb") as handle:
        data = handle.read()
else:
    data = sys.stdin.buffer.read()

if b"QAT_SLEEP" in data:
    time.sleep(10)
if b"QAT_PLANTED" in data:
    raise RuntimeError("planted crash: marker reached")
sys.stdout.write("ok %d\n" % len(data))
"#;

const PATCH_TARGET_C: &str = r#"#include <stdio.h>
#include <string.h>
#include <stdlib.h>

struct box {
    char buf[8];
    char guard[8];
};

int main(void) {
    struct box b;
    char input[64];
    memset(&b, 0, sizeof(b));
    if (fgets(input, (int)sizeof(input), stdin) == NULL) {
        return 0;
    }
    input[strcspn(input, "\r\n")] = '\0';
    strcpy(b.buf, input);
    if (b.guard[0] != '\0') {
        abort();
    }
    return 0;
}
"#;

const HARNESS_TARGET_C: &str = r#"#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int qat_target(const uint8_t *data, size_t size) {
    static const char marker[] = "QAT_PLANTED";
    const size_t marker_len = sizeof(marker) - 1u;
    size_t index;
    if (size < marker_len) {
        return 0;
    }
    for (index = 0; index + marker_len <= size; index += 1u) {
        if (memcmp(data + index, marker, marker_len) == 0) {
            fputs("planted crash: marker reached\n", stderr);
            fputs("  #0 0x0 in qat_target /src/target.c:11\n", stderr);
            exit(86);
        }
    }
    return 0;
}
"#;

const ORACLE_PY: &str = r#"import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8", errors="replace") as handle:
    text = handle.read()
if "strcpy(" in text:
    sys.stderr.write("CRASH: unsafe strcpy sink remains\n")
    raise SystemExit(1)
sys.stdout.write("CLEAN\n")
"#;

const BAD_ORACLE_PY: &str = r#"import sys
sys.stderr.write("CRASH: still vulnerable\n")
raise SystemExit(1)
"#;

fn open_runtime(root: &Path) -> Arc<QatRuntime> {
    std::env::set_var("QAT_FORCE_LOCAL", "1");
    Arc::new(QatRuntime::open(root.join("runtime")).expect("runtime opens"))
}

fn write_fixture(directory: &Path) -> PathBuf {
    let path = directory.join("fixture.py");
    std::fs::write(&path, FIXTURE_PY).expect("write fixture");
    path
}

fn python_command() -> String {
    for candidate in ["python", "python3"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
        {
            return candidate.to_string();
        }
    }
    panic!("no Python interpreter is available to run the verification oracle");
}

fn sha256_of_file(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("read file for digest");
    hex::encode(Sha256::digest(&bytes))
}

#[test]
fn engine_campaign_scope_ledger_and_bus_wiring() {
    let directory = tempfile::tempdir().expect("tempdir");
    let runtime = open_runtime(directory.path());
    let fixture = write_fixture(directory.path());
    let engine = ForgeEngine::new(runtime.clone());
    let spec = CampaignSpec::for_stdin(&fixture)
        .with_seeds(vec![b"QAT_PLANTED".to_vec()])
        .with_iterations(1)
        .with_seed(7)
        .with_timeout_ms(20000);

    // Default deny: no token, no execution, no ledger record.
    let denied = engine
        .run_campaign(&spec)
        .expect_err("the default scope must deny fuzzing");
    assert!(
        matches!(denied, ForgeError::Scope(_)),
        "unexpected: {denied:?}"
    );
    assert_eq!(
        runtime.count_kind(NodeKind::Vulnerability).expect("count"),
        0
    );

    // Triage through the engine is pure and needs no capability.
    let triaged = engine.triage(
        "AddressSanitizer: heap-buffer-overflow on address 0x1\n    #0 0x2 in copy /src/a.c:9:1\n",
    );
    assert_eq!(triaged.category, CrashCategory::AccessViolation);
    assert_eq!(triaged.frames[0], "copy @ a.c:9");

    // Grant `fuzz` for the target file name.
    let file_name = fixture
        .file_name()
        .and_then(|name| name.to_str())
        .expect("fixture name")
        .to_string();
    let token = runtime
        .scope
        .mint(MintRequest {
            subject: "forge-integration".to_string(),
            cidrs: Vec::new(),
            domains: Vec::new(),
            processes: vec![file_name],
            binary_sha256: Vec::new(),
            operations: vec!["fuzz".to_string()],
            ttl_secs: 3600,
        })
        .expect("mint process token");
    assert!(!token.id.is_empty());

    let mut subscriber = runtime.bus.subscribe();
    let report = engine.run_campaign(&spec).expect("authorized campaign");
    assert_eq!(report.unique_crashes, 1);
    assert_eq!(report.iterations_completed, 1);
    assert_eq!(report.executions, 2, "one iteration plus one replay");
    assert_eq!(report.crashes.len(), 1);
    let crash = &report.crashes[0];
    assert_eq!(crash.iteration, 0);
    assert_eq!(crash.input, b"QAT_PLANTED".to_vec());
    assert_eq!(crash.exit_code, Some(1));
    assert!(!crash.timed_out);
    assert!(crash.verified, "replay must confirm the same fault");
    assert_eq!(crash.signature.category, CrashCategory::NonZeroExit);
    assert_eq!(
        crash.signature.summary,
        "RuntimeError: planted crash: marker reached"
    );
    assert_eq!(crash.signature.frames[0], "<module> @ fixture.py:13");
    assert!(crash.stderr.contains("RuntimeError: planted crash"));
    assert_eq!(crash.stderr_sha256.len(), 64);
    assert_eq!(report.target_sha256, sha256_of_file(&fixture));

    let outcome = engine.record_crash(&report).expect("record crash");
    assert_eq!(outcome.node_ids.len(), 1);
    assert_eq!(outcome.verified_crashes, 1);
    assert_eq!(outcome.skipped_existing, 0);
    let sequence = outcome.event_sequence.expect("bus event sequence");
    assert!(sequence >= 1);

    // Local bus frame on the exact verified-crash topic.
    let raw = subscriber.try_recv().expect("verified event on local bus");
    let frame = qat_core_lib::mesh::decode_frame(&raw).expect("frame decodes");
    assert_eq!(frame.topic, "qat.forge.crash.verified");
    let payload: serde_json::Value = serde_json::from_slice(&frame.payload).expect("json payload");
    assert_eq!(
        payload["schema"].as_str(),
        Some("qat.forge.crash.verified/v1")
    );
    assert_eq!(
        payload["target_sha256"].as_str(),
        Some(report.target_sha256.as_str())
    );
    assert_eq!(
        payload["crashes"][0]["signature_hash"].as_str(),
        Some(crash.signature.hash.as_str())
    );
    assert_eq!(
        payload["crashes"][0]["node_id"].as_str(),
        Some(outcome.node_ids[0].as_str())
    );
    assert_eq!(
        payload["crashes"][0]["evidence_class"].as_str(),
        Some("observed")
    );
    assert!(payload["ledger_head"].is_string());
    let typed_event: qat_forge::CrashVerifiedEvent =
        serde_json::from_slice(&frame.payload).expect("typed verified event");
    assert_eq!(typed_event.schema, "qat.forge.crash.verified/v1");
    assert_eq!(typed_event.crashes[0].node_id, outcome.node_ids[0]);
    assert_eq!(typed_event.crashes[0].evidence_class, "observed");
    assert_eq!(typed_event.campaign_digest, report.digest);
    let report_round_trip: qat_forge::CampaignReport =
        serde_json::from_str(&serde_json::to_string(&report).expect("serialize report"))
            .expect("deserialize report");
    assert_eq!(report_round_trip, report);
    let signature_round_trip: qat_forge::CrashSignature = serde_json::from_str(
        &serde_json::to_string(&crash.signature).expect("serialize signature"),
    )
    .expect("deserialize signature");
    assert_eq!(signature_round_trip, crash.signature);

    // Ledger node: Vulnerability, Observed because replay matched.
    let snapshot = runtime.ledger.checkout("").expect("checkout");
    let vulnerabilities: Vec<_> = snapshot
        .nodes
        .values()
        .filter(|node| node.kind == NodeKind::Vulnerability)
        .collect();
    assert_eq!(vulnerabilities.len(), 1);
    let node = vulnerabilities[0];
    assert_eq!(node.evidence, EvidenceClass::Observed);
    assert_eq!(node.id, outcome.node_ids[0]);
    assert_eq!(
        node.attributes["signature_hash"].as_str(),
        Some(crash.signature.hash.as_str())
    );
    assert_eq!(
        node.attributes["input_sha256"].as_str(),
        Some(crash.input_sha256.as_str())
    );
    assert_eq!(node.attributes["verified"].as_bool(), Some(true));
    assert_eq!(node.attributes["category"].as_str(), Some("non_zero_exit"));
    assert_eq!(node.attributes["evidence_class"].as_str(), Some("observed"));
    assert_eq!(
        node.attributes["input_hex"].as_str(),
        Some(hex::encode(b"QAT_PLANTED").as_str())
    );
    assert!(runtime.ledger.verify().expect("verify").valid);

    // Recording is idempotent: no duplicate node and no duplicate bus event.
    let second = engine.record_crash(&report).expect("record again");
    assert!(second.node_ids.is_empty());
    assert_eq!(second.skipped_existing, 1);
    assert_eq!(second.event_sequence, None);
    assert!(subscriber.try_recv().is_err(), "no duplicate bus event");
    assert_eq!(
        runtime.count_kind(NodeKind::Vulnerability).expect("count"),
        1
    );

    // A fresh runtime whose only grant is the target's SHA-256 also authorizes.
    let directory2 = tempfile::tempdir().expect("tempdir");
    let runtime2 = open_runtime(directory2.path());
    let fixture2 = write_fixture(directory2.path());
    let engine2 = ForgeEngine::new(runtime2.clone());
    runtime2
        .scope
        .mint(MintRequest {
            subject: "forge-sha".to_string(),
            cidrs: Vec::new(),
            domains: Vec::new(),
            processes: Vec::new(),
            binary_sha256: vec![sha256_of_file(&fixture2)],
            operations: vec!["fuzz".to_string()],
            ttl_secs: 3600,
        })
        .expect("mint sha token");
    let spec2 = CampaignSpec::for_stdin(&fixture2)
        .with_seeds(vec![b"QAT_PLANTED".to_vec()])
        .with_iterations(1)
        .with_seed(7)
        .with_timeout_ms(20000);
    let report2 = engine2
        .run_campaign(&spec2)
        .expect("sha grant authorizes the campaign");
    assert_eq!(report2.unique_crashes, 1);
    assert!(report2.crashes[0].verified);
    engine2.record_crash(&report2).expect("record sha campaign");
    assert!(runtime2.ledger.verify().expect("verify").valid);
}

#[test]
fn audit_records_inferred_vulnerability_nodes_idempotently() {
    let directory = tempfile::tempdir().expect("tempdir");
    let runtime = open_runtime(directory.path());
    let engine = ForgeEngine::new(runtime.clone());
    let source =
        "void copy(int argc, char **argv) {\n    char buf[64];\n    strcpy(buf, argv[1]);\n}\n";
    let path = directory.path().join("vulnerable.c");
    std::fs::write(&path, source).expect("write source");

    let report = engine.audit(&path).expect("audit");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].line, 3);
    assert_eq!(report.findings[0].sink, "strcpy");
    assert_eq!(report.findings[0].file, "vulnerable.c");
    assert_eq!(
        report.sha256,
        hex::encode(Sha256::digest(source.as_bytes()))
    );
    assert!(!report.coverage.complete);
    assert_eq!(report.coverage.scope, "intraprocedural");
    let taint_round_trip: qat_forge::TaintReport =
        serde_json::from_str(&serde_json::to_string(&report).expect("serialize taint report"))
            .expect("deserialize taint report");
    assert_eq!(taint_round_trip, report);

    let snapshot = runtime.ledger.checkout("").expect("checkout");
    let vulnerabilities: Vec<_> = snapshot
        .nodes
        .values()
        .filter(|node| node.kind == NodeKind::Vulnerability)
        .collect();
    assert_eq!(vulnerabilities.len(), 1);
    let node = vulnerabilities[0];
    assert_eq!(node.evidence, EvidenceClass::Inferred);
    assert_eq!(node.attributes["line"].as_u64(), Some(3));
    assert_eq!(node.attributes["sink"].as_str(), Some("strcpy"));
    assert_eq!(node.attributes["source"].as_str(), Some("argv"));
    assert_eq!(node.attributes["file"].as_str(), Some("vulnerable.c"));
    assert_eq!(node.attributes["evidence_class"].as_str(), Some("inferred"));
    assert_eq!(node.label, "forge-taint:strcpy:argv@vulnerable.c:3");

    // A second audit of the same bytes does not append duplicate evidence.
    let again = engine.audit(&path).expect("audit again");
    assert_eq!(again.findings.len(), 1);
    assert_eq!(
        runtime.count_kind(NodeKind::Vulnerability).expect("count"),
        1
    );
    assert!(runtime.ledger.verify().expect("verify").valid);
}

#[test]
fn deterministic_python_fixture_campaign_is_reproducible() {
    let directory = tempfile::tempdir().expect("tempdir");
    let fixture = write_fixture(directory.path());
    let spec = CampaignSpec::for_stdin(&fixture)
        .with_seeds(vec![b"QAT_PLANTED".to_vec()])
        .with_iterations(6)
        .with_seed(0x00AB_CDEF)
        .with_timeout_ms(20000)
        .with_dictionary(vec!["QAT".to_string(), "PLANTED".to_string()]);

    let first = FuzzCampaign::run(&spec).expect("first campaign");
    let second = FuzzCampaign::run(&spec).expect("second campaign");
    assert!(first.unique_crashes >= 1);
    assert!(first.crashes[0].verified);
    assert_eq!(first.iterations_completed, 6);
    assert_eq!(first.timeouts, 0);
    assert_eq!(
        first.digest, second.digest,
        "same seed must give the same run"
    );
    assert_eq!(first.executions, second.executions);
    assert_eq!(first.unique_crashes, second.unique_crashes);
    assert_eq!(first.duplicate_crashes, second.duplicate_crashes);
    let left = &first.crashes[0];
    let right = &second.crashes[0];
    assert_eq!(left.input, right.input);
    assert_eq!(left.iteration, right.iteration);
    assert_eq!(left.signature.hash, right.signature.hash);
    assert_eq!(left.verified, right.verified);
}

#[test]
fn campaign_supports_file_arg_delivery_and_timeout_capture() {
    let directory = tempfile::tempdir().expect("tempdir");
    let fixture = write_fixture(directory.path());

    let file_spec = CampaignSpec::for_file_arg(&fixture)
        .with_seeds(vec![b"QAT_PLANTED".to_vec()])
        .with_iterations(1)
        .with_seed(3)
        .with_timeout_ms(20000);
    assert_eq!(file_spec.input_mode, InputMode::FileArg);
    let file_report = FuzzCampaign::run(&file_spec).expect("file-arg campaign");
    assert_eq!(file_report.unique_crashes, 1);
    assert_eq!(file_report.crashes[0].input, b"QAT_PLANTED".to_vec());
    assert!(file_report.crashes[0].verified);
    assert_eq!(
        file_report.crashes[0].signature.category,
        CrashCategory::NonZeroExit
    );

    let timeout_spec = CampaignSpec::for_stdin(&fixture)
        .with_seeds(vec![b"QAT_SLEEP".to_vec()])
        .with_iterations(1)
        .with_seed(3)
        .with_timeout_ms(150);
    let timeout_report = FuzzCampaign::run(&timeout_spec).expect("timeout campaign");
    assert_eq!(timeout_report.crashes.len(), 1);
    let crash = &timeout_report.crashes[0];
    assert!(crash.timed_out);
    assert_eq!(crash.signature.category, CrashCategory::Timeout);
    assert_eq!(crash.signature.summary, "timed out before completion");
    assert!(
        crash.verified,
        "a deterministic timeout replays as the same fault"
    );
    assert!(timeout_report.timeouts >= 1);
}

#[test]
fn harness_compile_and_mutation_campaign_find_planted_crash() {
    let Some(compiler) = HarnessCompiler::detect() else {
        eprintln!("no C compiler detected; compiled harness test skipped");
        return;
    };
    let directory = tempfile::tempdir().expect("tempdir");
    let target_source = directory.path().join("target.c");
    std::fs::write(&target_source, HARNESS_TARGET_C).expect("write target");

    let generated = FuzzHarnessGenerator::generate(&HarnessSpec {
        target_name: "qat_target".to_string(),
        input_mode: InputMode::Stdin,
        max_len: 64,
        dictionary: vec!["QAT_PLANTED".to_string()],
    })
    .expect("generate harness")
    .with_target_source(target_source);
    assert!(generated
        .source()
        .contains("extern int qat_target(const uint8_t *data, size_t size);"));

    let executable = directory.path().join(if cfg!(windows) {
        "qat_fuzz_harness.exe"
    } else {
        "qat_fuzz_harness"
    });
    let compiled = compiler
        .compile(&generated, &executable)
        .expect("compile harness");
    assert!(compiled.path.is_file());
    assert_eq!(compiled.compiler, compiler.kind());

    let spec = CampaignSpec::for_stdin(&executable)
        .with_seeds(vec![b"QAT".to_vec()])
        .with_dictionary(vec!["QAT_PLANTED".to_string()])
        .with_iterations(250)
        .with_seed(0x00C0_FFEE)
        .with_timeout_ms(5000);
    let report = FuzzCampaign::run(&spec).expect("campaign over compiled harness");
    assert!(
        !report.crashes.is_empty(),
        "dictionary mutation should reach the planted marker (digest {})",
        report.digest
    );
    let crash = &report.crashes[0];
    assert!(crash
        .input
        .windows(b"QAT_PLANTED".len())
        .any(|window| window == b"QAT_PLANTED"));
    assert!(crash.verified, "replay must match the crash signature");
    assert_eq!(crash.exit_code, Some(86));
    assert_eq!(crash.signature.category, CrashCategory::NonZeroExit);
    assert_eq!(crash.signature.summary, "planted crash: marker reached");
    assert_eq!(crash.signature.frames[0], "qat_target @ target.c:11");
    assert!(
        crash.iteration > 0,
        "the planted crash must come from mutation"
    );
}

#[test]
fn patch_verification_runs_real_before_and_after_commands() {
    let directory = tempfile::tempdir().expect("tempdir");
    let runtime = open_runtime(directory.path());
    let engine = ForgeEngine::new(runtime.clone());
    let source =
        "void copy(int argc, char **argv) {\n    char buf[64];\n    strcpy(buf, argv[1]);\n}\n";
    let report = TaintAuditor::audit_source(source, "target.c");
    let finding = &report.findings[0];
    let proposal = engine
        .synthesize_patch(source, finding)
        .expect("synthesize");
    assert!(proposal.patched.contains("snprintf("));

    let oracle = directory.path().join("oracle.py");
    std::fs::write(&oracle, ORACLE_PY).expect("write oracle");
    let python = python_command();
    let plan = VerifyPlan::new(Vec::new(), 20000).with_run(ToolCommand::new(
        python.clone(),
        vec![oracle.to_string_lossy().to_string(), "{source}".to_string()],
    ));
    let verification = engine.verify_patch(&proposal, &plan).expect("verify");
    assert_eq!(
        verification.status,
        PatchStatus::Verified,
        "detail: {} checks: {:?}",
        verification.detail,
        verification.checks
    );
    let before = verification.before.as_ref().expect("baseline ran");
    let after = verification.after.as_ref().expect("patched ran");
    assert!(before.crashed());
    assert!(!after.crashed());
    assert_eq!(after.exit_code, Some(0));
    assert!(verification
        .checks
        .iter()
        .any(|check| check == "diff_applies=true"));
    assert!(verification.is_verified());
    let proposal_round_trip: qat_forge::PatchProposal =
        serde_json::from_str(&serde_json::to_string(&proposal).expect("serialize proposal"))
            .expect("deserialize proposal");
    assert_eq!(proposal_round_trip, proposal);
    let verification_round_trip: qat_forge::PatchVerification = serde_json::from_str(
        &serde_json::to_string(&verification).expect("serialize verification"),
    )
    .expect("deserialize verification");
    assert_eq!(verification_round_trip, verification);

    // An oracle that still reports the defect on both sides must yield Failed.
    let bad_oracle = directory.path().join("bad_oracle.py");
    std::fs::write(&bad_oracle, BAD_ORACLE_PY).expect("write bad oracle");
    let bad_plan = VerifyPlan::new(Vec::new(), 20000).with_run(ToolCommand::new(
        python,
        vec![
            bad_oracle.to_string_lossy().to_string(),
            "{source}".to_string(),
        ],
    ));
    let bad = engine
        .verify_patch(&proposal, &bad_plan)
        .expect("verify bad");
    assert_eq!(bad.status, PatchStatus::Failed);
    assert!(bad.after.as_ref().map(|run| run.crashed()).unwrap_or(false));

    // A verified patch is recorded as an Observed Patch node, idempotently.
    let node = engine
        .record_patch(&proposal, Some(&verification))
        .expect("record patch");
    assert_eq!(node.kind, NodeKind::Patch);
    assert_eq!(node.evidence, EvidenceClass::Observed);
    assert_eq!(
        node.attributes["verification_status"].as_str(),
        Some("verified")
    );
    assert_eq!(node.attributes["verified"].as_bool(), Some(true));
    let again = engine
        .record_patch(&proposal, Some(&verification))
        .expect("record patch again");
    assert_eq!(again.id, node.id, "patch recording is idempotent");
    let snapshot = runtime.ledger.checkout("").expect("checkout");
    assert_eq!(
        snapshot
            .nodes
            .values()
            .filter(|entry| entry.kind == NodeKind::Patch)
            .count(),
        1
    );
    assert!(runtime.ledger.verify().expect("verify").valid);
}

#[test]
fn patch_verification_compiles_and_runs_c_source_when_compiler_available() {
    let Some(compiler) = HarnessCompiler::detect() else {
        eprintln!("no C compiler detected; compiled patch verification skipped");
        return;
    };
    let source = PATCH_TARGET_C;
    let report = TaintAuditor::audit_source(source, "target.c");
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.sink == "strcpy")
        .expect("strcpy finding");
    assert_eq!(finding.source, "fgets");
    let proposal = PatchSynthesizer::synthesize(source, finding).expect("synthesize");
    assert!(proposal
        .patched
        .contains("snprintf(b.buf, sizeof(b.buf), \"%s\", input)"));

    let overflowing = b"AAAAAAAAAAAAAAAAAAAA\n".to_vec();
    let plan = VerifyPlan::new(overflowing, 20000)
        .with_build(compiler.tool_command("{source}", "{output}"))
        .with_run(ToolCommand::new("{binary}", Vec::new()));
    let verification = PatchSynthesizer::verify_patch(&proposal, &plan).expect("verify");
    assert_eq!(
        verification.status,
        PatchStatus::Verified,
        "detail: {} checks: {:?} after stderr: {:?}",
        verification.detail,
        verification.checks,
        verification.after.as_ref().map(|run| run.stderr.clone())
    );
    let before = verification.before.as_ref().expect("baseline ran");
    let after = verification.after.as_ref().expect("patched ran");
    assert!(before.crashed(), "the original program must crash");
    assert_eq!(after.exit_code, Some(0), "stderr: {}", after.stderr);

    // A baseline that does not reproduce the defect cannot verify a patch.
    let weak_plan = VerifyPlan::new(b"hi\n".to_vec(), 20000)
        .with_build(compiler.tool_command("{source}", "{output}"))
        .with_run(ToolCommand::new("{binary}", Vec::new()));
    let weak = PatchSynthesizer::verify_patch(&proposal, &weak_plan).expect("verify weak");
    assert_eq!(weak.status, PatchStatus::Inconclusive, "{}", weak.detail);
}
