//! The dynamic taint lattice and the egress decision.
//!
//! A label is a pair from two finite chains:
//!
//! * confidentiality: `PUBLIC < INTERNAL < SECRET` (joined with `max`);
//! * integrity: `UNTRUSTED_EXTERNAL < TRUSTED` in the *trust* order, joined
//!   with `min` (untrusted dominates).
//!
//! As a taint lattice the security order points towards more taint:
//! `PUBLIC/TRUSTED` is bottom, `SECRET/UNTRUSTED_EXTERNAL` is top. The join
//! (`Taint::join`) is the least upper bound in that order, so information from
//! several predecessors only ever loses confidentiality or integrity; it never
//! gains either merely because two paths were combined.
//!
//! This module is deliberately independent of proof parsing. The rule that
//! turns proof fields into an initial label lives in [`crate::labels`].

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// How widely a value may be disclosed.
///
/// Variants are ordered from least to most confidential; `join` takes the
/// maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Confidentiality {
    /// Public information. An unlabelled proof record is never assumed public.
    Public,
    /// Organisation-internal information.
    Internal,
    /// Data whose disclosure to an external party is a violation.
    Secret,
}

impl Confidentiality {
    /// Stable uppercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Confidentiality::Public => "PUBLIC",
            Confidentiality::Internal => "INTERNAL",
            Confidentiality::Secret => "SECRET",
        }
    }
}

impl fmt::Display for Confidentiality {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Confidentiality {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input.trim().to_ascii_lowercase().as_str() {
            "public" => Ok(Confidentiality::Public),
            "internal" => Ok(Confidentiality::Internal),
            "secret" | "confidential" | "restricted" => Ok(Confidentiality::Secret),
            _ => Err(format!(
                "unknown confidentiality label {input:?}; expected PUBLIC, INTERNAL or SECRET"
            )),
        }
    }
}

/// Whether a value may be trusted to have come from a trusted source.
///
/// This is ordered by *trust*: `UntrustedExternal < Trusted`. In the taint
/// lattice the less-trusted value is the more restrictive label, so `join`
/// takes the minimum (`min`). `UNTRUSTED_EXTERNAL` is a provenance hint, not a
/// verdict about whether the data is factually wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Integrity {
    /// Data that crossed an untrusted external boundary (or is not observed).
    UntrustedExternal,
    /// Data whose source this rule set treats as trusted.
    Trusted,
}

impl Integrity {
    /// Stable uppercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Integrity::UntrustedExternal => "UNTRUSTED_EXTERNAL",
            Integrity::Trusted => "TRUSTED",
        }
    }
}

impl fmt::Display for Integrity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Integrity {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let normal = input.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match normal.as_str() {
            "trusted" => Ok(Integrity::Trusted),
            "untrusted_external" | "external" | "untrusted" | "external_untrusted" => {
                Ok(Integrity::UntrustedExternal)
            }
            _ => Err(format!(
                "unknown integrity label {input:?}; expected TRUSTED or UNTRUSTED_EXTERNAL"
            )),
        }
    }
}

/// A composite confidentiality × integrity label.
///
/// The security order is the product order with integrity reversed:
/// `a <= b` iff `a.confidentiality <= b.confidentiality` and
/// `a.integrity >= b.integrity` (trust order). Equivalently,
/// `a <= b` iff `a.join(b) == b`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Taint {
    /// Disclosure class.
    pub confidentiality: Confidentiality,
    /// Provenance trust class.
    pub integrity: Integrity,
}

impl Taint {
    /// Construct a label from its dimensions.
    pub const fn new(confidentiality: Confidentiality, integrity: Integrity) -> Self {
        Self {
            confidentiality,
            integrity,
        }
    }

    /// The least tainted label: `PUBLIC/TRUSTED`.
    pub const fn bottom() -> Self {
        Self::new(Confidentiality::Public, Integrity::Trusted)
    }

    /// The most tainted label: `SECRET/UNTRUSTED_EXTERNAL`.
    pub const fn top() -> Self {
        Self::new(Confidentiality::Secret, Integrity::UntrustedExternal)
    }

    /// Least upper bound: maximum confidentiality, minimum integrity.
    pub fn join(self, other: Self) -> Self {
        Self {
            confidentiality: self.confidentiality.max(other.confidentiality),
            integrity: self.integrity.min(other.integrity),
        }
    }

    /// Greatest lower bound: minimum confidentiality, maximum integrity.
    pub fn meet(self, other: Self) -> Self {
        Self {
            confidentiality: self.confidentiality.min(other.confidentiality),
            integrity: self.integrity.max(other.integrity),
        }
    }

    /// Whether this is the top of the taint lattice
    /// (`SECRET/UNTRUSTED_EXTERNAL`).
    pub const fn is_top(self) -> bool {
        matches!(
            (self.confidentiality, self.integrity),
            (Confidentiality::Secret, Integrity::UntrustedExternal)
        )
    }

    /// Whether this is the least tainted label.
    pub fn is_bottom(self) -> bool {
        self == Self::bottom()
    }

    /// The confused-deputy condition: SECRET data at an UNTRUSTED_EXTERNAL sink.
    ///
    /// This is a property of the label alone. Whether the node is an egress
    /// sink is decided by [`TaintDecision::evaluate`].
    pub const fn reaches_untrusted_egress(self) -> bool {
        self.is_top()
    }
}

impl PartialOrd for Taint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        let confidentiality = self.confidentiality.cmp(&other.confidentiality);
        // Trust order is reversed in the taint order: less trust means more taint.
        let integrity = other.integrity.cmp(&self.integrity);
        match (confidentiality, integrity) {
            (Ordering::Equal, Ordering::Equal) => Some(Ordering::Equal),
            (Ordering::Less | Ordering::Equal, Ordering::Less | Ordering::Equal) => {
                Some(Ordering::Less)
            }
            (Ordering::Greater | Ordering::Equal, Ordering::Greater | Ordering::Equal) => {
                Some(Ordering::Greater)
            }
            _ => None,
        }
    }
}

impl fmt::Display for Taint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.confidentiality, self.integrity)
    }
}

/// The rule applied when SECRET data reaches an egress sink with untrusted integrity.
pub const CONFUSED_DEPUTY_RULE: &str =
    "SECRET confidentiality reaches an UNTRUSTED_EXTERNAL egress sink; blocked (confused-deputy rule)";

/// The rule applied to an egress sink whose joined taint is not top.
pub const ALLOWED_EGRESS_RULE: &str =
    "egress allowed: joined taint is not SECRET/UNTRUSTED_EXTERNAL";

/// The rule applied when a caller evaluates a node that is not an egress sink.
pub const NON_EGRESS_RULE: &str = "not an egress sink; allowed";

/// The result of evaluating one candidate egress sink.
///
/// `taint` is the sink's *effective* (joined, propagated) label. `blocked` is
/// true exactly when `is_egress` is true and the taint is the lattice top
/// (`SECRET` × `UNTRUSTED_EXTERNAL`). `rule` records the human-readable reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintDecision {
    /// Content id of the sink node.
    pub sink_id: String,
    /// One-based position of the sink record in the ordered proof records.
    pub sink_record: usize,
    /// Human-readable sink label.
    pub sink_label: String,
    /// Whether the node was flagged as an egress sink.
    pub is_egress: bool,
    /// Effective taint at the sink (local label joined with all ancestors).
    pub taint: Taint,
    /// Whether the flow is blocked.
    pub blocked: bool,
    /// Human-readable rule that produced `blocked`.
    pub rule: String,
}

impl TaintDecision {
    /// Evaluate a sink.
    ///
    /// `blocked` is `is_egress && taint == SECRET/UNTRUSTED_EXTERNAL`. Passing a
    /// non-egress node always allows, even if its label is top: the blocking
    /// rule is specifically about egress.
    pub fn evaluate(
        sink_id: impl Into<String>,
        sink_record: usize,
        sink_label: impl Into<String>,
        taint: Taint,
        is_egress: bool,
    ) -> Self {
        let blocked = is_egress && taint.reaches_untrusted_egress();
        let rule = if blocked {
            CONFUSED_DEPUTY_RULE
        } else if is_egress {
            ALLOWED_EGRESS_RULE
        } else {
            NON_EGRESS_RULE
        };
        Self {
            sink_id: sink_id.into(),
            sink_record,
            sink_label: sink_label.into(),
            is_egress,
            taint,
            blocked,
            rule: rule.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_taints() -> Vec<Taint> {
        let mut labels = Vec::new();
        for confidentiality in [
            Confidentiality::Public,
            Confidentiality::Internal,
            Confidentiality::Secret,
        ] {
            for integrity in [Integrity::Trusted, Integrity::UntrustedExternal] {
                labels.push(Taint::new(confidentiality, integrity));
            }
        }
        labels
    }

    #[test]
    fn join_is_commutative_associative_and_idempotent() {
        let labels = all_taints();
        for a in &labels {
            assert_eq!(a.join(*a), *a);
            for b in &labels {
                assert_eq!(a.join(*b), b.join(*a));
                for c in &labels {
                    assert_eq!(a.join(*b).join(*c), a.join(b.join(*c)));
                }
            }
        }
    }

    #[test]
    fn bottom_is_identity_and_top_is_absorbing() {
        for label in all_taints() {
            assert_eq!(label.join(Taint::bottom()), label);
            assert_eq!(label.join(Taint::top()), Taint::top());
            assert_eq!(label.meet(Taint::top()), label);
            assert_eq!(label.meet(Taint::bottom()), Taint::bottom());
        }
    }

    #[test]
    fn join_is_least_upper_bound_and_monotone() {
        let labels = all_taints();
        for a in &labels {
            for b in &labels {
                let joined = a.join(*b);
                assert!(a <= &joined, "{a} <= {joined}");
                assert!(b <= &joined, "{b} <= {joined}");
                let upper = joined;
                for candidate in &labels {
                    if a <= candidate && b <= candidate {
                        assert!(upper <= *candidate);
                    }
                }
            }
        }
        for a in &labels {
            for b in &labels {
                if a <= b {
                    for c in &labels {
                        assert!(a.join(*c) <= b.join(*c), "join must be monotone");
                    }
                }
            }
        }
    }

    #[test]
    fn dimensions_join_in_opposite_directions() {
        let trusted_secret = Taint::new(Confidentiality::Secret, Integrity::Trusted);
        let untrusted_public = Taint::new(Confidentiality::Public, Integrity::UntrustedExternal);
        assert_eq!(trusted_secret.join(untrusted_public), Taint::top());
        assert_eq!(
            Taint::new(Confidentiality::Internal, Integrity::Trusted)
                .join(Taint::new(Confidentiality::Public, Integrity::Trusted)),
            Taint::new(Confidentiality::Internal, Integrity::Trusted)
        );
    }

    #[test]
    fn decision_blocks_only_secret_at_untrusted_egress() {
        let blocked = TaintDecision::evaluate("sink", 9, "upload", Taint::top(), true);
        assert!(blocked.blocked);
        assert_eq!(blocked.rule, CONFUSED_DEPUTY_RULE);

        let not_secret = TaintDecision::evaluate(
            "sink",
            9,
            "upload",
            Taint::new(Confidentiality::Internal, Integrity::UntrustedExternal),
            true,
        );
        assert!(!not_secret.blocked);
        assert_eq!(not_secret.rule, ALLOWED_EGRESS_RULE);

        let not_egress = TaintDecision::evaluate("ordinary", 9, "merge", Taint::top(), false);
        assert!(!not_egress.blocked);
        assert_eq!(not_egress.rule, NON_EGRESS_RULE);
    }
}
