//! `ReEngine`: the evidence-producing façade that combines zword inspection and
//! decompilation with ledger records and bus notifications.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use qat_core_lib::scope::ScopeTarget;
use qat_core_lib::QatRuntime;
use qat_ledger::{EvidenceClass, NodeDraft, NodeKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::artifact::{ArtifactKind, ArtifactRouter};
use crate::dynamic::DynamicBridge;
use crate::error::ReError;
use crate::util;
use crate::zword::{Decompilation, EntryPoint, SegmentSummary, ZwordAnalyzer};

/// Event topic published for every completed analysis.
pub const ANALYZED_TOPIC: &str = "qat.re.analyzed";
/// Schema identifier of [`BinaryReport`].
pub const BINARY_REPORT_SCHEMA: &str = "qat.re.binary.v1";
/// Schema identifier of [`ReReport`].
pub const RE_REPORT_SCHEMA: &str = "qat.re.report.v1";

/// Observed file facts and zword image metadata for one artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryReport {
    /// Schema identifier (`qat.re.binary.v1`).
    pub schema: String,
    /// UTC instant when this report was built (RFC 3339).
    pub observed_utc: String,
    /// Absolute input path.
    pub path: String,
    /// File name used as the ledger node label.
    pub file_name: Option<String>,
    /// Lowercase SHA-256 of the input bytes (streamed).
    pub sha256: String,
    /// File length in bytes.
    pub size: u64,
    /// Artifact family from [`ArtifactRouter::detect`].
    pub kind: ArtifactKind,
    /// Image format reported by zword (`pe`, `elf`, `macho`, ...).
    pub format: Option<String>,
    /// Architecture reported by zword.
    pub architecture: Option<String>,
    /// Primary image entry address when reported.
    pub entry: Option<String>,
    /// Entry points reported by zword (`image_entry`, `user_entry`, ...).
    pub entries: Vec<EntryPoint>,
    /// Imports obtained from zword's import tables (bounded to 48 rows).
    pub imports: Vec<String>,
    /// True when zword's import listing reported more rows.
    pub imports_truncated: bool,
    /// Segment/section summary reported by zword.
    pub segments: Vec<SegmentSummary>,
    /// Binary id assigned by zword's store (same as SHA-256 for thin files).
    pub zword_binary_id: Option<String>,
    /// zword version line captured by the analyzer.
    pub zword_version: Option<String>,
    /// Top-level status when zword `inspect` returned one (`unsupported`, ...).
    pub zword_status: Option<String>,
    /// Provenance line assembled from zword fields and the observed digest.
    pub evidence: String,
}

/// Ledger records appended for one analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerRefs {
    /// BLAKE3 content id of the `Binary` node.
    pub binary_node_id: String,
    /// BLAKE3 content id of the `Symbol` node.
    pub symbol_node_id: String,
    /// Ledger head after both nodes were appended.
    pub ledger_head: Option<String>,
}

/// Bus publication for one analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRef {
    /// Topic (`qat.re.analyzed`).
    pub topic: String,
    /// Sequence number returned by the local bus.
    pub sequence: u64,
}

/// Complete analysis report returned by [`ReEngine::analyze`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReReport {
    /// Schema identifier (`qat.re.report.v1`).
    pub schema: String,
    /// UTC instant when the analysis was recorded.
    pub observed_utc: String,
    /// Observed file facts and zword metadata.
    pub binary: BinaryReport,
    /// Verbatim zword decompilation plus CFG and call graph.
    pub decompilation: Decompilation,
    /// Ledger nodes created for this report.
    pub ledger: LedgerRefs,
    /// Bus event published for this report.
    pub event: EventRef,
}

/// Static reverse-engineering engine bound to the shared QAT runtime.
pub struct ReEngine {
    runtime: Arc<QatRuntime>,
    store_dir: PathBuf,
}

impl ReEngine {
    /// Create an engine whose zword store lives at `<data_dir>/re/zword-store`.
    pub fn new(runtime: Arc<QatRuntime>) -> Self {
        let store_dir = runtime.data_dir.join("re").join("zword-store");
        ReEngine { runtime, store_dir }
    }

    /// Create an engine with an explicit zword store directory.
    pub fn with_store_dir(runtime: Arc<QatRuntime>, store_dir: impl Into<PathBuf>) -> Self {
        ReEngine {
            runtime,
            store_dir: store_dir.into(),
        }
    }

    /// Runtime used for the ledger, bus, scope, and data directory.
    pub fn runtime(&self) -> &Arc<QatRuntime> {
        &self.runtime
    }

    /// Writable zword store used by this engine.
    pub fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    /// Locate zword and open an analyzer bound to this engine's store.
    pub fn zword(&self) -> Result<ZwordAnalyzer, ReError> {
        ZwordAnalyzer::new(&self.store_dir)
    }

    /// Scope-gated dynamic bridge sharing this runtime.
    pub fn dynamic(&self) -> DynamicBridge {
        DynamicBridge::new(Arc::clone(&self.runtime))
    }

    /// Inspect an artifact: streamed SHA-256, size, detected kind, zword image
    /// metadata, entry points, and bounded imports.
    pub fn inspect(&self, path: &Path) -> Result<BinaryReport, ReError> {
        let snapshot = self.snapshot_authorized(path)?;
        let analyzer = self.zword()?;
        self.inspect_snapshot(&analyzer, &snapshot)
    }

    fn snapshot_authorized(&self, path: &Path) -> Result<util::InputSnapshot, ReError> {
        let snapshot = util::snapshot_input(path)?;
        self.runtime.authorize(
            "analyze",
            ScopeTarget::BinarySha256(snapshot.sha256.clone()),
        )?;
        Ok(snapshot)
    }

    fn inspect_snapshot(
        &self,
        analyzer: &ZwordAnalyzer,
        snapshot: &util::InputSnapshot,
    ) -> Result<BinaryReport, ReError> {
        let absolute = snapshot.original.clone();
        let analyzed = snapshot.path.clone();
        let sha256 = snapshot.sha256.clone();
        let size = snapshot.size;
        let kind = ArtifactRouter::detect(&analyzed)?;
        let inspected = analyzer.inspect(&analyzed)?;

        let mut imports = Vec::new();
        let mut imports_truncated = false;
        let mut zword_binary_id = None;
        let mut import_note = String::new();
        if matches!(
            kind,
            ArtifactKind::Pe | ArtifactKind::DotNet | ArtifactKind::Elf | ArtifactKind::MachO
        ) {
            match analyzer.import_file(&analyzed) {
                Ok(imported) => {
                    zword_binary_id = Some(imported.binary_id.clone());
                    let listing = if matches!(kind, ArtifactKind::Pe | ArtifactKind::DotNet) {
                        analyzer.pe_imports(&imported.binary_id, 48)
                    } else {
                        analyzer.import_symbols(&imported.binary_id, 48)
                    };
                    match listing {
                        Ok(listing) => {
                            imports = listing.names;
                            imports_truncated = listing.truncated;
                            import_note = format!("imports_status={}", listing.status);
                        }
                        Err(error) => {
                            import_note = format!(
                                "imports=unavailable({})",
                                util::excerpt(&error.to_string(), 160)
                            );
                        }
                    }
                }
                Err(error) => {
                    import_note = format!(
                        "imports=unavailable({})",
                        util::excerpt(&error.to_string(), 160)
                    );
                }
            }
        }

        let observed_utc = util::now_utc();
        let mut evidence = vec![
            format!("tool=zword {}", analyzer.version()),
            format!(
                "inspect_status={}",
                inspected.status.as_deref().unwrap_or("not reported")
            ),
            format!("observed_sha256={sha256}"),
            format!("size={size}"),
            format!("kind={kind}"),
        ];
        if let Some(format) = &inspected.format {
            evidence.push(format!("format={format}"));
        }
        if let Some(architecture) = &inspected.architecture {
            evidence.push(format!("architecture={architecture}"));
        }
        evidence.push(format!("entries={}", inspected.entries.len()));
        if let Some(binary_id) = &zword_binary_id {
            evidence.push(format!("zword_binary_id={binary_id}"));
        }
        if !import_note.is_empty() {
            evidence.push(import_note);
        }
        if let Some(message) = &inspected.message {
            evidence.push(format!("message={}", util::excerpt(message, 240)));
        }

        Ok(BinaryReport {
            schema: BINARY_REPORT_SCHEMA.to_string(),
            observed_utc,
            path: absolute.to_string_lossy().into_owned(),
            file_name: absolute
                .file_name()
                .map(|name| name.to_string_lossy().into_owned()),
            sha256,
            size,
            kind,
            format: inspected.format,
            architecture: inspected.architecture,
            entry: inspected.entry,
            entries: inspected.entries,
            imports,
            imports_truncated,
            segments: inspected.segments,
            zword_binary_id,
            zword_version: Some(analyzer.version().to_string()),
            zword_status: inspected.status,
            evidence: evidence.join("; "),
        })
    }

    /// Inspect and decompile, append `Binary` and `Symbol` ledger nodes, and
    /// publish `qat.re.analyzed` on the local bus.
    ///
    /// `function` is a zword name or `0x` address; `None` decompiles the image
    /// entry (`--entry`). The zword status and pseudocode are carried verbatim.
    pub fn analyze(&self, path: &Path, function: Option<&str>) -> Result<ReReport, ReError> {
        let snapshot = self.snapshot_authorized(path)?;
        let analyzer = self.zword()?;
        let binary = self.inspect_snapshot(&analyzer, &snapshot)?;
        let decompilation = analyzer.decompile(&snapshot.path, function)?;
        let observed_utc = util::now_utc();

        let binary_label = binary
            .file_name
            .clone()
            .unwrap_or_else(|| binary.sha256.clone());
        let binary_draft = NodeDraft {
            kind: NodeKind::Binary,
            label: binary_label,
            attributes: binary_attributes(&binary),
            evidence: EvidenceClass::Observed,
            parents: Vec::new(),
            created_at_us: None,
        };
        let binary_node = self.runtime.ledger.append_node(binary_draft)?;

        let requested = function
            .map(str::trim)
            .filter(|selector| !selector.is_empty())
            .map(str::to_string);
        let symbol_label = decompilation
            .function
            .clone()
            .or_else(|| decompilation.address.clone())
            .or_else(|| requested.clone())
            .unwrap_or_else(|| "entry".to_string());
        let symbol_draft = NodeDraft {
            kind: NodeKind::Symbol,
            label: symbol_label,
            attributes: symbol_attributes(&binary, &decompilation, &binary_node.id, &observed_utc),
            evidence: EvidenceClass::Inferred,
            parents: vec![binary_node.id.clone()],
            created_at_us: None,
        };
        let symbol_node = self.runtime.ledger.append_node(symbol_draft)?;
        let ledger_head = self.runtime.ledger.head()?;

        let event_payload = json!({
            "schema": "qat.re.analyzed.v1",
            "observed_utc": observed_utc,
            "binary_sha256": binary.sha256,
            "artifact_kind": binary.kind,
            "architecture": binary.architecture,
            "binary_node_id": binary_node.id,
            "symbol_node_id": symbol_node.id,
            "function": decompilation.function,
            "address": decompilation.address,
            "status": decompilation.status,
            "artifact_id": decompilation.artifact_id,
            "line_count": decompilation.line_count,
            "partial": decompilation.partial,
            "ledger_head": ledger_head,
        });
        let sequence = self.runtime.record_event(ANALYZED_TOPIC, &event_payload)?;

        Ok(ReReport {
            schema: RE_REPORT_SCHEMA.to_string(),
            observed_utc,
            binary,
            decompilation,
            ledger: LedgerRefs {
                binary_node_id: binary_node.id,
                symbol_node_id: symbol_node.id,
                ledger_head,
            },
            event: EventRef {
                topic: ANALYZED_TOPIC.to_string(),
                sequence,
            },
        })
    }
}

fn binary_attributes(binary: &BinaryReport) -> BTreeMap<String, Value> {
    let mut attributes = BTreeMap::new();
    attributes.insert("schema".to_string(), json!(BINARY_REPORT_SCHEMA));
    attributes.insert("observed_utc".to_string(), json!(binary.observed_utc));
    attributes.insert("sha256".to_string(), json!(binary.sha256));
    attributes.insert("path".to_string(), json!(binary.path));
    attributes.insert("size".to_string(), json!(binary.size));
    attributes.insert("artifact_kind".to_string(), json!(binary.kind));
    attributes.insert("format".to_string(), json!(binary.format));
    attributes.insert("architecture".to_string(), json!(binary.architecture));
    attributes.insert("entry".to_string(), json!(binary.entry));
    attributes.insert("entries".to_string(), json!(binary.entries));
    attributes.insert("imports".to_string(), json!(binary.imports));
    attributes.insert(
        "imports_truncated".to_string(),
        json!(binary.imports_truncated),
    );
    attributes.insert("segments".to_string(), json!(binary.segments));
    attributes.insert("zword_binary_id".to_string(), json!(binary.zword_binary_id));
    attributes.insert("zword_version".to_string(), json!(binary.zword_version));
    attributes.insert("zword_status".to_string(), json!(binary.zword_status));
    attributes.insert("evidence".to_string(), json!(binary.evidence));
    attributes
}

fn symbol_attributes(
    binary: &BinaryReport,
    decompilation: &Decompilation,
    binary_node_id: &str,
    observed_utc: &str,
) -> BTreeMap<String, Value> {
    let mut attributes = BTreeMap::new();
    attributes.insert("schema".to_string(), json!("qat.re.symbol.v1"));
    attributes.insert("observed_utc".to_string(), json!(observed_utc));
    attributes.insert("binary_sha256".to_string(), json!(binary.sha256));
    attributes.insert("binary_node_id".to_string(), json!(binary_node_id));
    attributes.insert("function".to_string(), json!(decompilation.function));
    attributes.insert("address".to_string(), json!(decompilation.address));
    attributes.insert("status".to_string(), json!(decompilation.status));
    attributes.insert(
        "pseudocode_status".to_string(),
        json!(decompilation.pseudocode_status),
    );
    attributes.insert("ir_status".to_string(), json!(decompilation.ir_status));
    attributes.insert(
        "graph_status".to_string(),
        json!(decompilation.graph_status),
    );
    attributes.insert(
        "analysis_status".to_string(),
        json!(decompilation.analysis_status),
    );
    attributes.insert("artifact_id".to_string(), json!(decompilation.artifact_id));
    attributes.insert(
        "graph_artifact_id".to_string(),
        json!(decompilation.graph_artifact_id),
    );
    attributes.insert("line_count".to_string(), json!(decompilation.line_count));
    attributes.insert("partial".to_string(), json!(decompilation.partial));
    attributes.insert("confidence".to_string(), json!(decompilation.confidence));
    if !decompilation.pseudocode.is_empty() {
        attributes.insert(
            "pseudocode_sha256".to_string(),
            json!(util::sha256_hex(decompilation.pseudocode.as_bytes())),
        );
    }
    attributes.insert(
        "cfg_blocks".to_string(),
        json!(decompilation.cfg.blocks.len()),
    );
    attributes.insert(
        "call_edges".to_string(),
        json!(decompilation.call_graph.edges.len()),
    );
    let mut call_nodes = decompilation.call_graph.nodes.clone();
    call_nodes.truncate(64);
    attributes.insert("call_graph_nodes".to_string(), json!(call_nodes));
    attributes.insert("evidence".to_string(), json!(decompilation.evidence));
    attributes
}
