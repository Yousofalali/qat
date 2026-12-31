//! Deterministic QAT Probe MCP fixture binary.
//!
//! ```text
//! qat-probe-fixture --mode <vulnerable|hardened> --root <DIR>
//! ```

fn main() -> std::process::ExitCode {
    let code = qat_probe::fixture::run_cli(std::env::args().skip(1));
    std::process::ExitCode::from(code as u8)
}
