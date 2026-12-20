//! One call that detects an evidence format and verifies it.
//!
//! Supported inputs are a QAT Sijill proof (`qat-sijill/1`) and a Tracekit
//! bundle (`tracekit.bundle.v2`). The report says whether verification
//! succeeded and, separately, which of four claims the check established:
//! who signed, whether the key was pinned, whether the log is complete, and
//! whether time was externally witnessed.
//!
//! A successful check does not establish every claim. A Sijill proof carries
//! the ledger key inside the proof, records signer-written times, and is a
//! snapshot rather than a finished log. A Tracekit bundle pins the log key
//! through the caller's trust config; an open run is not a complete log; a
//! checkpoint time is externally witnessed only when a pinned witness
//! cosigned it.

#![forbid(unsafe_code)]

use serde::Serialize;
use serde_json::Value;

/// Report schema tag.
pub const REPORT_SCHEMA: &str = "qat-evidence-report/1";

/// Caller-supplied trust material. Neither field is read from the evidence.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options<'a> {
    /// Tracekit trust config JSON. Required to verify a Tracekit bundle.
    pub trust: Option<&'a [u8]>,
    /// Expected QAT ledger public key, 64 lowercase hex characters.
    /// When absent, a self-consistent proof is not verified and the key is
    /// reported as not pinned.
    pub pinned_key: Option<&'a str>,
}

/// Whether one claim was established by this check.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Claim {
    pub established: bool,
    /// The established value, when there is one: a key, a log origin, or a
    /// witness summary. `None` when the claim was not established.
    pub value: Option<String>,
    pub detail: String,
}

/// The four claims the interface reports separately from the verdict.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Established {
    pub signer: Claim,
    pub key_pinned: Claim,
    pub log_complete: Claim,
    pub time_externally_witnessed: Claim,
}

/// Outcome of [`verify`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Report {
    pub schema: &'static str,
    /// Detected format, or `None` when the bytes match no supported format.
    pub format: Option<&'static str>,
    /// `verified`, `failed`, `unverifiable`, or `unknown`.
    pub verdict: &'static str,
    pub detail: String,
    pub established: Established,
}

impl Report {
    /// Process exit code: 0 verified, 1 failed, 2 otherwise.
    pub fn exit_code(&self) -> i32 {
        match self.verdict {
            "verified" => 0,
            "failed" => 1,
            "unverifiable" | "unknown" => 2,
            _ => 2,
        }
    }
}

/// Detect the format of `evidence` and verify it.
pub fn verify(evidence: &[u8], options: &Options<'_>) -> Report {
    match detect(evidence) {
        Format::QatSijill => verify_qat(evidence, options),
        Format::Tracekit => verify_tracekit(evidence, options),
        Format::Unknown => {
            unknown("input is neither a qat-sijill/1 proof nor a tracekit.bundle.v2 bundle")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    QatSijill,
    Tracekit,
    Unknown,
}

fn detect(evidence: &[u8]) -> Format {
    if evidence.starts_with(b"PK\x03\x04") || evidence.starts_with(b"PK\x05\x06") {
        return Format::Tracekit;
    }
    let Ok(text) = std::str::from_utf8(evidence) else {
        return Format::Unknown;
    };
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Format::Unknown;
    };
    match value.get("format").and_then(Value::as_str) {
        Some("qat-sijill/1") => Format::QatSijill,
        Some("tracekit.bundle.v2") => Format::Tracekit,
        _ => Format::Unknown,
    }
}

fn verify_qat(evidence: &[u8], options: &Options<'_>) -> Report {
    let text = match std::str::from_utf8(evidence) {
        Ok(text) => text,
        Err(_) => {
            return failed(
                "qat-sijill/1",
                "proof is not UTF-8",
                unestablished_qat(None),
            );
        }
    };
    let inspected = qat_verify_wasm::inspect_json(text);
    let embedded = inspected.ledger_public_key.clone();
    if !inspected.self_consistent {
        let detail = inspected
            .error
            .unwrap_or_else(|| "sijill proof verification failed".to_string());
        return failed(
            "qat-sijill/1",
            &detail,
            unestablished_qat(embedded.as_deref()),
        );
    }

    let pin = pin_claim(embedded.as_deref(), options.pinned_key);
    if options.pinned_key.is_none() {
        let mut established = qat_verified_claims(embedded.as_deref().unwrap_or(""));
        established.key_pinned = pin;
        return Report {
            schema: REPORT_SCHEMA,
            format: Some("qat-sijill/1"),
            verdict: "unverifiable",
            detail: "unpinned proof is not verified; pin the ledger public key".to_string(),
            established,
        };
    }
    if !pin.established {
        let mut established = qat_verified_claims(embedded.as_deref().unwrap_or(""));
        established.key_pinned = pin.clone();
        return failed("qat-sijill/1", &pin.detail, established);
    }

    let key = embedded.unwrap_or_default();
    let mut established = qat_verified_claims(&key);
    established.key_pinned = pin;
    Report {
        schema: REPORT_SCHEMA,
        format: Some("qat-sijill/1"),
        verdict: "verified",
        detail: "the snapshot, record chain, and bundle signature verify".to_string(),
        established,
    }
}

fn qat_verified_claims(key: &str) -> Established {
    Established {
        signer: Claim {
            established: true,
            value: Some(key.to_string()),
            detail: "records and the bundle signature verify under the ledger key embedded in the proof".to_string(),
        },
        key_pinned: Claim {
            established: false,
            value: None,
            detail: "the proof carries its own ledger key; no expected key was supplied, so the key is not pinned".to_string(),
        },
        log_complete: Claim {
            established: false,
            value: None,
            detail: "a valid proof shows the included snapshot is internally consistent; it does not show that the ledger has no later records".to_string(),
        },
        time_externally_witnessed: Claim {
            established: false,
            value: None,
            detail: "issued_at_us and record times are written by the signer and are not covered by an external timestamp authority".to_string(),
        },
    }
}

fn unestablished_qat(embedded: Option<&str>) -> Established {
    let signer_detail = match embedded {
        Some(key) => format!(
            "the proof names ledger key {key}, and verification did not establish that this key signed the proof"
        ),
        None => "verification did not establish a signing key".to_string(),
    };
    Established {
        signer: Claim {
            established: false,
            value: None,
            detail: signer_detail,
        },
        key_pinned: Claim {
            established: false,
            value: None,
            detail: "the key is not pinned".to_string(),
        },
        log_complete: Claim {
            established: false,
            value: None,
            detail: "a valid proof shows the included snapshot is internally consistent; it does not show that the ledger has no later records".to_string(),
        },
        time_externally_witnessed: Claim {
            established: false,
            value: None,
            detail: "issued_at_us and record times are written by the signer and are not covered by an external timestamp authority".to_string(),
        },
    }
}

fn pin_claim(embedded: Option<&str>, pinned: Option<&str>) -> Claim {
    match (embedded, pinned) {
        (_, None) => Claim {
            established: false,
            value: None,
            detail: "the proof carries its own ledger key; no expected key was supplied, so the key is not pinned".to_string(),
        },
        (Some(embedded), Some(expected)) if embedded == expected && is_key_hex(expected) => Claim {
            established: true,
            value: Some(expected.to_string()),
            detail: "the embedded ledger key equals the key supplied by the caller".to_string(),
        },
        (Some(_), Some(expected)) if !is_key_hex(expected) => Claim {
            established: false,
            value: None,
            detail: "the pinned key is not 64 lowercase hex characters".to_string(),
        },
        _ => Claim {
            established: false,
            value: None,
            detail: "embedded ledger key does not equal the pinned key".to_string(),
        },
    }
}

fn is_key_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn verify_tracekit(evidence: &[u8], options: &Options<'_>) -> Report {
    let Some(trust) = options.trust else {
        return Report {
            schema: REPORT_SCHEMA,
            format: Some("tracekit.bundle.v2"),
            verdict: "unverifiable",
            detail: "Tracekit verification needs a trust config that pins the log key".to_string(),
            established: unestablished_tracekit(
                "no trust config was supplied, so the signer was not checked",
                "no trust config was supplied, so the log key was not pinned",
            ),
        };
    };

    let checked = qat_tracekit_verify::verify(evidence, trust);
    if checked.integrity.starts_with("UNVERIFIABLE") || checked.exit_code == 2 {
        return Report {
            schema: REPORT_SCHEMA,
            format: Some("tracekit.bundle.v2"),
            verdict: "unverifiable",
            detail: checked.integrity,
            established: unestablished_tracekit(
                "the bundle was not verified, so the signer was not established",
                "the bundle was not verified, so the log key pin was not established",
            ),
        };
    }

    let checkpoint = check(&checked, "checkpoint");
    let signatures = check(&checked, "signatures");
    let inclusion = check(&checked, "inclusion");
    let quorum = check(&checked, "witness quorum");
    let origin = checkpoint
        .filter(|item| item.status == "pass")
        .map(|item| item.detail.clone());
    let cosignatures = quorum.and_then(|item| pinned_cosignature_count(&item.detail));
    let witnessed = checked.exit_code == 0
        && quorum.is_some_and(|item| item.status == "pass")
        && cosignatures.is_some_and(|count| count > 0);
    let closed = checked.integrity == "VERIFIED";
    let verified = checked.exit_code == 0;

    let signer = if verified && signatures.is_some_and(|item| item.status == "pass") {
        Claim {
            established: true,
            value: origin.clone(),
            detail: "every record verifies under a key the log declared, and the checkpoint names the log".to_string(),
        }
    } else {
        Claim {
            established: false,
            value: None,
            detail: signatures
                .map(|item| item.detail.clone())
                .unwrap_or_else(|| "record signatures were not established".to_string()),
        }
    };

    let key_pinned = if checkpoint.is_some_and(|item| item.status == "pass") {
        Claim {
            established: true,
            value: origin.clone(),
            detail: "the checkpoint verifies under a log key pinned in the trust config"
                .to_string(),
        }
    } else {
        Claim {
            established: false,
            value: None,
            detail: checkpoint
                .map(|item| item.detail.clone())
                .unwrap_or_else(|| {
                    "the checkpoint was not verified under a pinned log key".to_string()
                }),
        }
    };

    let log_complete = if verified && closed && inclusion.is_some_and(|item| item.status == "pass")
    {
        Claim {
            established: true,
            value: None,
            detail: "each run ends in run.final and its first and last records are included in the checkpointed tree; this does not show that the signer recorded every action".to_string(),
        }
    } else if verified {
        Claim {
            established: false,
            value: None,
            detail: format!(
                "the bundle verifies as {}, so the log is not complete",
                checked.integrity
            ),
        }
    } else {
        Claim {
            established: false,
            value: None,
            detail: "verification failed, so log completeness was not established".to_string(),
        }
    };

    let time_externally_witnessed = if witnessed {
        Claim {
            established: true,
            value: quorum.map(|item| item.detail.clone()),
            detail: "a pinned witness cosigned the checkpoint; record times inside the log remain signer-written".to_string(),
        }
    } else {
        Claim {
            established: false,
            value: None,
            detail: "no pinned witness cosignature was established for this checkpoint".to_string(),
        }
    };

    let established = Established {
        signer,
        key_pinned,
        log_complete,
        time_externally_witnessed,
    };

    if verified {
        Report {
            schema: REPORT_SCHEMA,
            format: Some("tracekit.bundle.v2"),
            verdict: "verified",
            detail: checked.integrity,
            established,
        }
    } else {
        let detail = checked
            .checks
            .iter()
            .find(|item| item.status == "fail")
            .map(|item| format!("{}: {}", item.check, item.detail))
            .unwrap_or(checked.integrity);
        failed("tracekit.bundle.v2", &detail, established)
    }
}

fn check<'a>(
    report: &'a qat_tracekit_verify::Report,
    name: &str,
) -> Option<&'a qat_tracekit_verify::verify::Check> {
    report.checks.iter().find(|item| item.check == name)
}

fn pinned_cosignature_count(detail: &str) -> Option<u64> {
    let digits: String = detail
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn unestablished_tracekit(signer: &str, pin: &str) -> Established {
    Established {
        signer: Claim {
            established: false,
            value: None,
            detail: signer.to_string(),
        },
        key_pinned: Claim {
            established: false,
            value: None,
            detail: pin.to_string(),
        },
        log_complete: Claim {
            established: false,
            value: None,
            detail: "log completeness was not established".to_string(),
        },
        time_externally_witnessed: Claim {
            established: false,
            value: None,
            detail: "no pinned witness cosignature was established for this checkpoint".to_string(),
        },
    }
}

fn failed(format: &'static str, detail: &str, established: Established) -> Report {
    Report {
        schema: REPORT_SCHEMA,
        format: Some(format),
        verdict: "failed",
        detail: detail.to_string(),
        established,
    }
}

fn unknown(detail: &str) -> Report {
    Report {
        schema: REPORT_SCHEMA,
        format: None,
        verdict: "unknown",
        detail: detail.to_string(),
        established: Established {
            signer: Claim {
                established: false,
                value: None,
                detail: "format was not recognised, so the signer was not established".to_string(),
            },
            key_pinned: Claim {
                established: false,
                value: None,
                detail: "format was not recognised, so no key pin was checked".to_string(),
            },
            log_complete: Claim {
                established: false,
                value: None,
                detail: "format was not recognised, so log completeness was not checked"
                    .to_string(),
            },
            time_externally_witnessed: Claim {
                established: false,
                value: None,
                detail: "format was not recognised, so external time was not checked".to_string(),
            },
        },
    }
}
