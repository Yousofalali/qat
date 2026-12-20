//! Deterministic seeded fuzz campaign runner.
//!
//! The runner mutates a seed corpus with a small, fully specified PRNG
//! (SplitMix64) and a fixed mutation portfolio: bit flips, byte replacement,
//! arithmetic, insert/delete, dictionary insertion/overwrite and chunk
//! duplication. Every input is executed against the target with a wall-clock
//! timeout; crashes are captured with the exact input bytes, exit code and
//! captured output, deduplicated by [`CrashSignature`], and then each unique
//! fault is replayed once to establish whether it reproduces.
//!
//! Determinism: the PRNG stream depends only on [`CampaignSpec::seed`], the
//! iteration count and the target's behaviour (crash or not), never on
//! timestamps. `CampaignReport::digest` commits to the deterministic part of
//! the run so two campaigns can be compared without comparing wall-clock
//! fields.
//!
//! Targets may be native executables or Python scripts (`.py`). A Python
//! target is launched with the interpreter named by `QAT_PYTHON`, falling
//! back to `python` then `python3`; the input file path or stdin bytes are
//! delivered exactly as for a native executable. This keeps the fixture
//! runner in the default test path while the same code drives compiled C
//! harnesses.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::ForgeError;
use crate::harness::InputMode;
use crate::process::{run_process, ProcessOutput};
use crate::triage::{CrashEvidence, CrashSignature, CrashTriage};
use crate::util::{now_us, sha256_file, sha256_hex};

/// Hard ceiling on any mutated input.
pub const MAX_MUTATION_LEN: usize = 4096;
/// Maximum number of retained corpus entries beyond the initial seeds.
const CORPUS_LIMIT: usize = 128;

/// Parameters for one fuzz campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignSpec {
    /// Target executable or Python script to run.
    pub target: PathBuf,
    /// Input delivery: stdin bytes or a file path appended to the arguments.
    pub input_mode: InputMode,
    /// Initial seed inputs. An empty list is treated as a single empty seed.
    pub seeds: Vec<Vec<u8>>,
    /// Maximum number of inputs (seed executions included) to run.
    pub iterations: usize,
    /// PRNG seed; identical seeds reproduce the identical mutation stream.
    pub seed: u64,
    /// Per-execution timeout in milliseconds (must be non-zero).
    pub timeout_ms: u64,
    /// Dictionary tokens considered by the dictionary mutations.
    pub dictionary: Vec<String>,
}

impl CampaignSpec {
    /// Build a specification with deterministic defaults: 256 iterations,
    /// 1500 ms per execution and a fixed seed. Adjust with the builder
    /// methods below.
    pub fn new(target: impl Into<PathBuf>, input_mode: InputMode) -> Self {
        CampaignSpec {
            target: target.into(),
            input_mode,
            seeds: vec![b"QAT".to_vec()],
            iterations: 256,
            seed: 0x0051_4154_464F_5247,
            timeout_ms: 1500,
            dictionary: Vec::new(),
        }
    }

    /// Convenience constructor for stdin-delivered targets.
    pub fn for_stdin(target: impl Into<PathBuf>) -> Self {
        Self::new(target, InputMode::Stdin)
    }

    /// Convenience constructor for targets that read an input file argument.
    pub fn for_file_arg(target: impl Into<PathBuf>) -> Self {
        Self::new(target, InputMode::FileArg)
    }

    /// Replace the seed corpus.
    pub fn with_seeds(mut self, seeds: Vec<Vec<u8>>) -> Self {
        self.seeds = seeds;
        self
    }

    /// Replace the iteration budget.
    pub fn with_iterations(mut self, iterations: usize) -> Self {
        self.iterations = iterations;
        self
    }

    /// Replace the PRNG seed.
    pub fn with_seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    /// Replace the per-execution timeout.
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    /// Replace the dictionary tokens.
    pub fn with_dictionary(mut self, dictionary: Vec<String>) -> Self {
        self.dictionary = dictionary;
        self
    }
}

impl From<&CampaignSpec> for CampaignSpec {
    fn from(spec: &CampaignSpec) -> Self {
        spec.clone()
    }
}

/// One distinct crash observed by a campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashRecord {
    /// Iteration that first produced this fault.
    pub iteration: usize,
    /// Exact input bytes that produced the fault.
    pub input: Vec<u8>,
    /// Lowercase SHA-256 of [`CrashRecord::input`].
    pub input_sha256: String,
    /// Exit code of the first observation.
    pub exit_code: Option<i32>,
    /// Whether the first observation timed out.
    pub timed_out: bool,
    /// Captured stdout of the first observation.
    pub stdout: String,
    /// Captured stderr of the first observation.
    pub stderr: String,
    /// SHA-256 of the captured stdout bytes.
    pub stdout_sha256: String,
    /// SHA-256 of the captured stderr bytes.
    pub stderr_sha256: String,
    /// Normalised signature of the first observation.
    pub signature: CrashSignature,
    /// How many times this fault was seen during the campaign loop.
    pub occurrences: u32,
    /// True when an independent replay reproduced the same fault.
    pub verified: bool,
    /// Exit code of the replay, when performed.
    pub replay_exit_code: Option<i32>,
    /// Whether the replay timed out.
    pub replay_timed_out: bool,
    /// Signature observed during replay, when the replay crashed.
    pub replay_signature: Option<CrashSignature>,
}

/// Complete, serializable result of a fuzz campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignReport {
    /// Specification that produced this report (includes target path and seed).
    pub spec: CampaignSpec,
    /// Lowercase SHA-256 of the target file's exact bytes.
    pub target_sha256: String,
    /// Campaign start in UTC Unix microseconds.
    pub started_at_us: i64,
    /// Campaign finish in UTC Unix microseconds.
    pub finished_at_us: i64,
    /// Wall-clock duration in milliseconds.
    pub elapsed_ms: u64,
    /// Requested iteration budget.
    pub iterations_requested: usize,
    /// Iterations actually completed (less when a time limit stopped the run).
    pub iterations_completed: usize,
    /// Total target processes launched, including replay executions.
    pub executions: usize,
    /// Total executions that hit the per-execution timeout.
    pub timeouts: usize,
    /// Number of distinct crash signatures.
    pub unique_crashes: usize,
    /// Number of crash observations that collided with an existing signature.
    pub duplicate_crashes: usize,
    /// Number of inputs retained in the mutated corpus at the end of the run.
    pub corpus_size: usize,
    /// Distinct crashes in first-observed order.
    pub crashes: Vec<CrashRecord>,
    /// Deterministic digest over target hash, seed, counts and crashes.
    pub digest: String,
}

impl CampaignReport {
    /// Iterate over crashes that reproduced with the same fault on replay.
    pub fn verified_crashes(&self) -> impl Iterator<Item = &CrashRecord> {
        self.crashes.iter().filter(|crash| crash.verified)
    }

    /// True when at least one crash was independently replayed and matched.
    pub fn has_verified_crashes(&self) -> bool {
        self.verified_crashes().next().is_some()
    }
}

/// Stateless campaign runner. `FuzzCampaign::run(&spec)` is the entry point.
#[derive(Debug, Clone, Copy, Default)]
pub struct FuzzCampaign;

impl FuzzCampaign {
    /// Run `spec` to completion (bounded by `iterations` and the per-execution
    /// timeout).
    pub fn run(spec: &CampaignSpec) -> Result<CampaignReport, ForgeError> {
        Self::run_with_limits(spec, None)
    }

    /// Run `spec`, additionally stopping the mutation loop once
    /// `max_total_ms` of wall-clock time has elapsed. Replay verification of
    /// crashes already found still runs so verification status is never left
    /// half-set; that work is reflected in `executions`.
    pub fn run_with_limits(
        spec: &CampaignSpec,
        max_total_ms: Option<u64>,
    ) -> Result<CampaignReport, ForgeError> {
        if spec.timeout_ms == 0 {
            return Err(ForgeError::InvalidCampaign(
                "timeout_ms must be greater than zero".to_string(),
            ));
        }
        let metadata = std::fs::metadata(&spec.target).map_err(|error| {
            ForgeError::InvalidCampaign(format!(
                "target {} is not readable: {error}",
                spec.target.display()
            ))
        })?;
        if !metadata.is_file() {
            return Err(ForgeError::InvalidCampaign(format!(
                "target {} is not a regular file",
                spec.target.display()
            )));
        }
        let target_sha256 = sha256_file(&spec.target)?;
        let launch = resolve_launch(&spec.target)?;
        let scratch = tempfile::tempdir()?;
        let input_file = scratch.path().join("qat-input.bin");
        let timeout = Duration::from_millis(spec.timeout_ms);

        let seeds: Vec<Vec<u8>> = if spec.seeds.is_empty() {
            vec![Vec::new()]
        } else {
            spec.seeds.clone()
        };
        let mut corpus: Vec<Vec<u8>> = seeds.clone();
        let mut dictionary: Vec<Vec<u8>> = spec
            .dictionary
            .iter()
            .filter(|token| !token.is_empty())
            .map(|token| token.as_bytes().to_vec())
            .collect();
        dictionary.sort();
        dictionary.dedup();

        let mut rng = SplitMix64::new(spec.seed ^ 0xA076_1D64_78BD_642F);
        let mut crashes: Vec<CrashRecord> = Vec::new();
        let mut duplicate_crashes = 0usize;
        let mut timeouts = 0usize;
        let mut executions = 0usize;
        let mut iterations_completed = 0usize;
        let started_at_us = now_us();
        let started = Instant::now();

        for iteration in 0..spec.iterations {
            if let Some(limit) = max_total_ms {
                if started.elapsed().as_millis() as u64 >= limit {
                    break;
                }
            }
            let input = if iteration < spec.seeds.len() {
                spec.seeds[iteration].clone()
            } else {
                mutate_input(&mut rng, &corpus, &seeds, &dictionary, MAX_MUTATION_LEN)
            };
            let outcome = execute_once(&launch, spec.input_mode, &input, timeout, &input_file)?;
            executions += 1;
            iterations_completed += 1;
            if outcome.timed_out {
                timeouts += 1;
            }
            if outcome.crashed() {
                let stdout = String::from_utf8_lossy(&outcome.stdout).to_string();
                let stderr = String::from_utf8_lossy(&outcome.stderr).to_string();
                let input_sha256 = sha256_hex(&input);
                let evidence = CrashEvidence {
                    exit_code: outcome.exit_code,
                    timed_out: outcome.timed_out,
                    stdout: stdout.clone(),
                    stderr: stderr.clone(),
                    input_sha256: Some(input_sha256.clone()),
                };
                let signature = CrashTriage::classify(&evidence);
                if let Some(existing) = crashes
                    .iter_mut()
                    .find(|record| record.signature.same_fault(&signature))
                {
                    existing.occurrences = existing.occurrences.saturating_add(1);
                    duplicate_crashes += 1;
                } else {
                    crashes.push(CrashRecord {
                        iteration,
                        input: input.clone(),
                        input_sha256,
                        exit_code: outcome.exit_code,
                        timed_out: outcome.timed_out,
                        stdout_sha256: sha256_hex(stdout.as_bytes()),
                        stderr_sha256: sha256_hex(stderr.as_bytes()),
                        stdout,
                        stderr,
                        signature,
                        occurrences: 1,
                        verified: false,
                        replay_exit_code: None,
                        replay_timed_out: false,
                        replay_signature: None,
                    });
                }
            } else if corpus.len() < CORPUS_LIMIT && !input.is_empty() {
                corpus.push(input);
            }
        }

        // Independent replay of every distinct crash: one extra execution per
        // signature, using the exact original bytes.
        for record in crashes.iter_mut() {
            let replay = execute_once(
                &launch,
                spec.input_mode,
                &record.input,
                timeout,
                &input_file,
            )?;
            executions += 1;
            if replay.timed_out {
                timeouts += 1;
            }
            let replay_signature = if replay.crashed() {
                let evidence = CrashEvidence {
                    exit_code: replay.exit_code,
                    timed_out: replay.timed_out,
                    stdout: String::from_utf8_lossy(&replay.stdout).to_string(),
                    stderr: String::from_utf8_lossy(&replay.stderr).to_string(),
                    input_sha256: Some(record.input_sha256.clone()),
                };
                Some(CrashTriage::classify(&evidence))
            } else {
                None
            };
            record.verified = replay_signature
                .as_ref()
                .map(|signature| signature.same_fault(&record.signature))
                .unwrap_or(false);
            record.replay_exit_code = replay.exit_code;
            record.replay_timed_out = replay.timed_out;
            record.replay_signature = replay_signature;
        }

        let finished_at_us = now_us();
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let digest = campaign_digest(
            spec,
            &target_sha256,
            iterations_completed,
            executions,
            &crashes,
        );
        let unique_crashes = crashes.len();
        Ok(CampaignReport {
            spec: spec.clone(),
            target_sha256,
            started_at_us,
            finished_at_us,
            elapsed_ms,
            iterations_requested: spec.iterations,
            iterations_completed,
            executions,
            timeouts,
            unique_crashes,
            duplicate_crashes,
            corpus_size: corpus.len(),
            crashes,
            digest,
        })
    }
}

// ---------------------------------------------------------------------------
// PRNG and mutation portfolio
// ---------------------------------------------------------------------------

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        SplitMix64 { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        value ^ (value >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() % bound as u64) as usize
    }
}

fn mutate_input(
    rng: &mut SplitMix64,
    corpus: &[Vec<u8>],
    seeds: &[Vec<u8>],
    dictionary: &[Vec<u8>],
    max_len: usize,
) -> Vec<u8> {
    let parent = if rng.below(8) == 0 {
        seeds[rng.below(seeds.len())].clone()
    } else {
        corpus[rng.below(corpus.len())].clone()
    };
    let mut input = parent;
    let mutation_count = 1 + rng.below(4);
    for _ in 0..mutation_count {
        mutate_once(&mut input, rng, dictionary, max_len);
    }
    if input.len() > max_len {
        input.truncate(max_len);
    }
    input
}

fn mutate_once(input: &mut Vec<u8>, rng: &mut SplitMix64, dictionary: &[Vec<u8>], max_len: usize) {
    match rng.below(8) {
        0 => {
            // Single bit flip.
            if !input.is_empty() {
                let index = rng.below(input.len());
                input[index] ^= 1u8 << rng.below(8);
            }
        }
        1 => {
            // Random byte replacement.
            if !input.is_empty() {
                let index = rng.below(input.len());
                input[index] = rng.next_u64() as u8;
            }
        }
        2 => {
            // Arithmetic add/subtract on one byte.
            if !input.is_empty() {
                let index = rng.below(input.len());
                let delta = (1 + rng.below(35)) as u8;
                if rng.below(2) == 0 {
                    input[index] = input[index].wrapping_add(delta);
                } else {
                    input[index] = input[index].wrapping_sub(delta);
                }
            }
        }
        3 => {
            // Insert one random byte.
            if input.len() < max_len {
                let index = rng.below(input.len() + 1);
                input.insert(index, rng.next_u64() as u8);
            }
        }
        4 => {
            // Delete a short range.
            if !input.is_empty() {
                let index = rng.below(input.len());
                let max_remove = (input.len() - index).min(8);
                let count = 1 + rng.below(max_remove);
                input.drain(index..index + count);
            }
        }
        5 => {
            // Insert a dictionary token.
            if !dictionary.is_empty() {
                let token = &dictionary[rng.below(dictionary.len())];
                if !token.is_empty() && input.len() + token.len() <= max_len {
                    let index = rng.below(input.len() + 1);
                    input.splice(index..index, token.iter().copied());
                }
            }
        }
        6 => {
            // Overwrite a range with a dictionary token.
            if !dictionary.is_empty() && !input.is_empty() {
                let token = &dictionary[rng.below(dictionary.len())];
                if !token.is_empty() && token.len() <= input.len() {
                    let index = rng.below(input.len() - token.len() + 1);
                    input[index..index + token.len()].copy_from_slice(token);
                }
            }
        }
        _ => {
            // Duplicate a short chunk.
            if !input.is_empty() && input.len() < max_len {
                let start = rng.below(input.len());
                let room = (input.len() - start).min(16).min(max_len - input.len());
                if room > 0 {
                    let chunk_len = 1 + rng.below(room);
                    let chunk: Vec<u8> = input[start..start + chunk_len].to_vec();
                    let index = rng.below(input.len() + 1);
                    input.splice(index..index, chunk);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Target resolution and execution
// ---------------------------------------------------------------------------

struct Launch {
    program: PathBuf,
    prefix_args: Vec<OsString>,
}

fn resolve_launch(target: &Path) -> Result<Launch, ForgeError> {
    let is_python = target
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.eq_ignore_ascii_case("py"))
        .unwrap_or(false);
    if is_python {
        let python = find_python()?;
        return Ok(Launch {
            program: python,
            prefix_args: vec![target.as_os_str().to_owned()],
        });
    }
    Ok(Launch {
        program: target.to_path_buf(),
        prefix_args: Vec::new(),
    })
}

fn find_python() -> Result<PathBuf, ForgeError> {
    if let Some(explicit) = std::env::var_os("QAT_PYTHON") {
        if !explicit.is_empty() {
            let candidate = PathBuf::from(explicit);
            if command_works(&candidate) {
                return Ok(candidate);
            }
        }
    }
    for candidate in ["python", "python3"] {
        let path = PathBuf::from(candidate);
        if command_works(&path) {
            return Ok(path);
        }
    }
    Err(ForgeError::TargetLaunch(
        "no Python interpreter found for a .py target; set QAT_PYTHON to an interpreter path"
            .to_string(),
    ))
}

fn command_works(program: &Path) -> bool {
    Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn execute_once(
    launch: &Launch,
    input_mode: InputMode,
    input: &[u8],
    timeout: Duration,
    input_file: &Path,
) -> Result<ProcessOutput, ForgeError> {
    let mut arguments: Vec<OsString> = launch.prefix_args.clone();
    match input_mode {
        InputMode::Stdin => {
            let output = run_process(&launch.program, &arguments, None, &[], Some(input), timeout)?;
            Ok(output)
        }
        InputMode::FileArg => {
            std::fs::write(input_file, input)?;
            arguments.push(input_file.as_os_str().to_owned());
            let output = run_process(&launch.program, &arguments, None, &[], None, timeout)?;
            Ok(output)
        }
    }
}

fn campaign_digest(
    spec: &CampaignSpec,
    target_sha256: &str,
    iterations_completed: usize,
    executions: usize,
    crashes: &[CrashRecord],
) -> String {
    let mut material = String::from("qat-forge-campaign-v1\n");
    material.push_str(&format!("target_sha256={target_sha256}\n"));
    material.push_str(&format!("seed={}\n", spec.seed));
    material.push_str(&format!("iterations_completed={iterations_completed}\n"));
    material.push_str(&format!("executions={executions}\n"));
    for crash in crashes {
        material.push_str(&format!(
            "crash:{}:{}:{}:{}:{}:{}:{}\n",
            crash.iteration,
            crash.input_sha256,
            crash.signature.hash,
            crash
                .exit_code
                .map(|code| code.to_string())
                .unwrap_or_else(|| "signal".to_string()),
            crash.timed_out,
            crash.verified,
            crash.occurrences
        ));
    }
    sha256_hex(material.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_is_deterministic_and_seed_sensitive() {
        let mut first = SplitMix64::new(42);
        let mut second = SplitMix64::new(42);
        let mut other = SplitMix64::new(43);
        for _ in 0..16 {
            assert_eq!(first.next_u64(), second.next_u64());
        }
        assert_ne!(first.next_u64(), other.next_u64());
    }

    #[test]
    fn mutation_stream_depends_only_on_seed_and_inputs() {
        let seeds = vec![b"seed-one".to_vec(), b"seed-two".to_vec()];
        let corpus = seeds.clone();
        let dictionary = vec![b"MAGIC".to_vec(), b"QAT".to_vec()];
        let mut first_rng = SplitMix64::new(0x1234);
        let mut second_rng = SplitMix64::new(0x1234);
        for _ in 0..64 {
            let left = mutate_input(
                &mut first_rng,
                &corpus,
                &seeds,
                &dictionary,
                MAX_MUTATION_LEN,
            );
            let right = mutate_input(
                &mut second_rng,
                &corpus,
                &seeds,
                &dictionary,
                MAX_MUTATION_LEN,
            );
            assert_eq!(left, right);
            assert!(left.len() <= MAX_MUTATION_LEN);
        }
    }

    #[test]
    fn campaign_spec_builder_sets_defaults_and_overrides() {
        let spec = CampaignSpec::for_stdin("target.exe")
            .with_seeds(vec![b"A".to_vec()])
            .with_iterations(7)
            .with_seed(99)
            .with_timeout_ms(250)
            .with_dictionary(vec!["MAGIC".to_string()]);
        assert_eq!(spec.target, PathBuf::from("target.exe"));
        assert_eq!(spec.input_mode, InputMode::Stdin);
        assert_eq!(spec.iterations, 7);
        assert_eq!(spec.seed, 99);
        assert_eq!(spec.timeout_ms, 250);
        assert_eq!(spec.dictionary, vec!["MAGIC".to_string()]);
        assert_eq!(spec.seeds, vec![b"A".to_vec()]);
    }
}
