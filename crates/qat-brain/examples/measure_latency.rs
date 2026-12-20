//! Measured in-process latency harness for the T0 decision core.
//!
//! Run in release mode:
//!
//! ```text
//! cargo run --release -p qat-brain --example measure_latency -- fixtures/allow.json
//! ```
//!
//! The program performs warmup, then times `decide` (parsed request, decision
//! only) and `decide_json` (JSON parse + decision) over a fixed iteration
//! count. It prints one JSON object containing host, UTC timestamp, iteration
//! count and nanosecond statistics. Publish a latency figure only from such a
//! recorded run.

use std::env;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use chrono::{SecondsFormat, Utc};
use qat_brain::{decide, decide_json, DecisionRequest};
use serde_json::json;

const WARMUP: usize = 2_000;
const ITERATIONS: usize = 20_000;

struct Stats {
    min_ns: u64,
    median_ns: u64,
    mean_ns: f64,
    p95_ns: u64,
    p99_ns: u64,
    max_ns: u64,
}

fn summarize(mut samples: Vec<u64>) -> Stats {
    assert!(!samples.is_empty());
    samples.sort_unstable();
    let count = samples.len();
    let sum: u128 = samples.iter().map(|value| u128::from(*value)).sum();
    Stats {
        min_ns: samples[0],
        median_ns: samples[count / 2],
        mean_ns: sum as f64 / count as f64,
        p95_ns: samples[(count * 95 / 100).min(count - 1)],
        p99_ns: samples[(count * 99 / 100).min(count - 1)],
        max_ns: *samples.last().expect("non-empty"),
    }
}

fn stats_json(stats: &Stats, iterations: usize, elapsed_ns: u128) -> serde_json::Value {
    json!({
        "iterations": iterations,
        "elapsed_ns": elapsed_ns,
        "per_decision_ns": {
            "min": stats.min_ns,
            "median": stats.median_ns,
            "mean": stats.mean_ns,
            "p95": stats.p95_ns,
            "p99": stats.p99_ns,
            "max": stats.max_ns,
        }
    })
}

fn main() {
    let fixture = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/allow.json"));
    let raw = std::fs::read_to_string(&fixture)
        .unwrap_or_else(|error| panic!("reading {}: {error}", fixture.display()));
    let request: DecisionRequest =
        serde_json::from_str(&raw).expect("fixture must be a valid decision request");

    // Warm up caches and branch predictors before timing.
    for _ in 0..WARMUP {
        black_box(decide(black_box(&request)));
        black_box(decide_json(black_box(&raw)).expect("warmup decision"));
    }

    let mut request_samples = Vec::with_capacity(ITERATIONS);
    let mut total_request_ns = 0u128;
    for _ in 0..ITERATIONS {
        let started = Instant::now();
        black_box(decide(black_box(&request)));
        let elapsed = started.elapsed().as_nanos();
        total_request_ns += elapsed;
        request_samples.push(elapsed as u64);
    }

    let mut json_samples = Vec::with_capacity(ITERATIONS);
    let mut total_json_ns = 0u128;
    for _ in 0..ITERATIONS {
        let started = Instant::now();
        black_box(decide_json(black_box(&raw)).expect("timed decision"));
        let elapsed = started.elapsed().as_nanos();
        total_json_ns += elapsed;
        json_samples.push(elapsed as u64);
    }

    let request_stats = summarize(request_samples);
    let json_stats = summarize(json_samples);
    let decision = decide(&request);
    let measured_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let hostname = env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string());
    let measured_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);

    let report = json!({
        "harness": "qat-brain/examples/measure_latency.rs",
        "tier": qat_brain::TIER,
        "policy_version": qat_brain::POLICY_VERSION,
        "crate_version": env!("CARGO_PKG_VERSION"),
        "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "host": {
            "hostname": hostname,
            "os": env::consts::OS,
            "arch": env::consts::ARCH,
            "family": env::consts::FAMILY,
        },
        "measured_at_utc": measured_at,
        "measured_at_unix": measured_at_unix,
        "fixture": fixture.display().to_string(),
        "warmup_iterations": WARMUP,
        "verdict": decision.verdict.as_str(),
        "decision_hash": decision.decision_hash,
        "decide_parsed_request": stats_json(&request_stats, ITERATIONS, total_request_ns),
        "decide_json_parse_plus_decide": stats_json(&json_stats, ITERATIONS, total_json_ns),
        "note": "Per-decision timing excludes fixture file I/O. Values are nanoseconds on this host and run only.",
    });

    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("latency report serializes")
    );
}
