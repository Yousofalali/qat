//! Compact MCP tool catalog with facet gating.
//!
//! The catalog is the operator-visible list of MCP tools QAT Strike knows how
//! to route. Each entry belongs to a [`ToolFacet`]; a [`crate::mcp::ScopedMcpRouter`]
//! can hide or refuse catalogued tools whose facet the operator has not
//! enabled. Unknown tool names are not implicitly entitled: the router has an
//! explicit `allow_unregistered` switch (default on for heterogeneous MCP
//! servers) and, in either case, the capability engine must still authorize
//! `mcp:<tool>` for the concrete target before a call is forwarded.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Functional facet a tool belongs to. Facets model the strike phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolFacet {
    /// Discovery and surface mapping.
    Recon,
    /// Inspection and analysis of discovered services or binaries.
    Analysis,
    /// Fuzzing and crash triage.
    Fuzzing,
    /// Crash reproduction and fix validation.
    Validation,
    /// Guardrail and prompt-injection testing.
    RedTeam,
    /// Operator control-plane interactions.
    Operator,
}

impl ToolFacet {
    /// All facets in declaration order.
    pub const ALL: [ToolFacet; 6] = [
        ToolFacet::Recon,
        ToolFacet::Analysis,
        ToolFacet::Fuzzing,
        ToolFacet::Validation,
        ToolFacet::RedTeam,
        ToolFacet::Operator,
    ];

    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            ToolFacet::Recon => "recon",
            ToolFacet::Analysis => "analysis",
            ToolFacet::Fuzzing => "fuzzing",
            ToolFacet::Validation => "validation",
            ToolFacet::RedTeam => "red_team",
            ToolFacet::Operator => "operator",
        }
    }

    /// Parse a facet wire name.
    pub fn parse(value: &str) -> Option<Self> {
        ToolFacet::ALL
            .iter()
            .copied()
            .find(|facet| facet.as_str() == value.trim())
    }
}

/// One catalog entry describing a routable MCP tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCatalogEntry {
    /// MCP tool name as advertised by the server.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Facet that gates visibility and invocation.
    pub facet: ToolFacet,
    /// True when the tool performs activity that must be scope-authorized.
    pub requires_scope: bool,
}

impl ToolCatalogEntry {
    /// Create a scope-gated catalog entry.
    pub fn new(name: impl Into<String>, description: impl Into<String>, facet: ToolFacet) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            facet,
            requires_scope: true,
        }
    }

    /// Override whether the tool requires scope authorization.
    pub fn with_scope(mut self, requires_scope: bool) -> Self {
        self.requires_scope = requires_scope;
        self
    }

    /// Capability operation the router checks for this tool.
    pub fn operation(&self) -> String {
        format!("mcp:{}", self.name)
    }
}

/// Ordered catalog of MCP tools keyed by tool name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolRegistry {
    entries: BTreeMap<String, ToolCatalogEntry>,
}

impl ToolRegistry {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Compact built-in catalog covering the strike workflow.
    pub fn builtin() -> Self {
        let mut registry = Self::new();
        for entry in [
            ToolCatalogEntry::new(
                "recon_scan",
                "Run an authorized recon scan and return observed hosts/services.",
                ToolFacet::Recon,
            ),
            ToolCatalogEntry::new(
                "dns_lookup",
                "Resolve a domain target inside the authorized scope.",
                ToolFacet::Recon,
            ),
            ToolCatalogEntry::new(
                "http_probe",
                "Fetch a bounded HTTP banner/title from an authorized endpoint.",
                ToolFacet::Recon,
            ),
            ToolCatalogEntry::new(
                "echo",
                "Round-trip echo used to verify MCP transport and scope gating.",
                ToolFacet::Recon,
            ),
            ToolCatalogEntry::new(
                "service_fingerprint",
                "Fingerprint an observed service from its banner and HTTP metadata.",
                ToolFacet::Analysis,
            ),
            ToolCatalogEntry::new(
                "binary_triage",
                "Summarize a binary artifact before deeper analysis.",
                ToolFacet::Analysis,
            ),
            ToolCatalogEntry::new(
                "fuzz_campaign",
                "Run a bounded fuzz campaign against an authorized harness.",
                ToolFacet::Fuzzing,
            ),
            ToolCatalogEntry::new(
                "crash_triage",
                "Classify and deduplicate a crash report.",
                ToolFacet::Fuzzing,
            ),
            ToolCatalogEntry::new(
                "validate_poc",
                "Execute a scope-bound crash reproducer validation step.",
                ToolFacet::Validation,
            ),
            ToolCatalogEntry::new(
                "guardrail_evaluate",
                "Evaluate text against the deterministic bilingual guardrail policy.",
                ToolFacet::RedTeam,
            ),
            ToolCatalogEntry::new(
                "operator_session",
                "Inspect or advance an operator control-plane session.",
                ToolFacet::Operator,
            ),
        ] {
            registry.register(entry);
        }
        registry
    }

    /// Insert or replace an entry. Returns the previous entry, if any.
    pub fn register(&mut self, entry: ToolCatalogEntry) -> Option<ToolCatalogEntry> {
        self.entries.insert(entry.name.clone(), entry)
    }

    /// Look up one entry by tool name.
    pub fn get(&self, name: &str) -> Option<&ToolCatalogEntry> {
        self.entries.get(name)
    }

    /// All entries in name order.
    pub fn entries(&self) -> impl Iterator<Item = &ToolCatalogEntry> {
        self.entries.values()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entries whose facet is in `facets`, in name order.
    pub fn allowed_for(&self, facets: &BTreeSet<ToolFacet>) -> Vec<&ToolCatalogEntry> {
        self.entries
            .values()
            .filter(|entry| facets.contains(&entry.facet))
            .collect()
    }

    /// True when a catalogued tool's facet is enabled. Unknown names are not
    /// judged here; the router's `allow_unregistered` switch decides those.
    pub fn facet_allows(&self, name: &str, facets: &BTreeSet<ToolFacet>) -> bool {
        self.get(name)
            .map(|entry| facets.contains(&entry.facet))
            .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_catalog_covers_every_facet() {
        let registry = ToolRegistry::builtin();
        assert!(registry.len() >= 10);
        let covered: BTreeSet<ToolFacet> = registry.entries().map(|entry| entry.facet).collect();
        for facet in ToolFacet::ALL {
            assert!(covered.contains(&facet), "facet {facet:?} has no tool");
        }
        assert_eq!(
            registry.get("echo").map(|entry| entry.facet),
            Some(ToolFacet::Recon)
        );
        assert_eq!(
            registry.get("echo").map(ToolCatalogEntry::operation),
            Some("mcp:echo".to_string())
        );
        assert!(registry.facet_allows("unknown-tool", &BTreeSet::new()));
        assert!(!registry.facet_allows("echo", &BTreeSet::new()));
    }
}
