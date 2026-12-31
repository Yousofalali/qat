//! Compiler matrix test: exercise every detected compiler (including MSVC
//! through vcvars) on a real harness build and on executed patch verification.

use qat_forge::{
    FuzzHarnessGenerator, HarnessCompiler, HarnessSpec, InputMode, PatchStatus, PatchSynthesizer,
    TaintAuditor, ToolCommand, VerifyPlan,
};

const TARGET: &str = r#"#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
int qat_target(const uint8_t *data, size_t size) {
    if (size >= 8 && memcmp(data, "QATCRASH", 8) == 0) abort();
    return 0;
}
"#;

const PATCH_SOURCE: &str = r#"#include <stdio.h>
#include <string.h>
#include <stdlib.h>
struct box { char buf[8]; char guard[8]; };
int main(void) {
    struct box b;
    char input[64];
    memset(&b, 0, sizeof(b));
    if (fgets(input, (int)sizeof(input), stdin) == NULL) return 0;
    input[strcspn(input, "\r\n")] = '\0';
    strcpy(b.buf, input);
    if (b.guard[0] != '\0') abort();
    return 0;
}
"#;

#[test]
fn every_detected_compiler_builds_harness_and_verifies_patch() {
    let compilers = HarnessCompiler::detect_all();
    eprintln!(
        "detected compilers: {:?}",
        compilers.iter().map(|c| c.kind()).collect::<Vec<_>>()
    );
    if compilers.is_empty() {
        eprintln!("no C compiler detected; compiler matrix test skipped");
        return;
    }
    for compiler in &compilers {
        let directory = tempfile::tempdir().expect("tempdir");
        let target_source = directory.path().join("target.c");
        std::fs::write(&target_source, TARGET).expect("write target");
        let generated = FuzzHarnessGenerator::generate(&HarnessSpec {
            target_name: "qat_target".to_string(),
            input_mode: InputMode::Stdin,
            max_len: 64,
            dictionary: Vec::new(),
        })
        .expect("generate")
        .with_target_source(target_source);
        let exe = directory.path().join(if cfg!(windows) {
            "probe_harness.exe"
        } else {
            "probe_harness"
        });
        compiler.compile(&generated, &exe).unwrap_or_else(|error| {
            panic!("{:?} harness compile failed: {error}", compiler.kind())
        });
        assert!(exe.is_file(), "{:?} produced no binary", compiler.kind());

        let finding = TaintAuditor::audit_source(PATCH_SOURCE, "target.c")
            .findings
            .into_iter()
            .find(|finding| finding.sink == "strcpy")
            .expect("strcpy finding");
        let proposal = PatchSynthesizer::synthesize(PATCH_SOURCE, &finding).expect("synthesize");
        let plan = VerifyPlan::new(b"AAAAAAAAAAAAAAAAAAAA\n".to_vec(), 5000)
            .with_build(compiler.tool_command("{source}", "{output}"))
            .with_run(ToolCommand::new("{binary}", Vec::new()));
        let verification = PatchSynthesizer::verify_patch(&proposal, &plan)
            .unwrap_or_else(|error| panic!("{:?} verify error: {error}", compiler.kind()));
        assert_eq!(
            verification.status,
            PatchStatus::Verified,
            "{:?} verification: {} / {:?}",
            compiler.kind(),
            verification.detail,
            verification.checks
        );
    }
}
