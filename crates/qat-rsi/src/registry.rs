//! Live hot-swappable tool registry.
//!
//! Mount and swap are lock-brief and atomic from the registry's point of view:
//! a candidate component is compiled and sandbox-tested *before* it becomes
//! visible; a successful mount swaps the `Arc<MountedTool>` under a write lock.
//! Invocations clone the `Arc` under a read lock and then run without holding
//! the lock, so in-flight calls keep using the old component while new calls
//! immediately see the new version. No engine or process restart is involved.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use wasmtime::component::Component;

use crate::builder::BuiltTool;
use crate::error::RsiError;
use crate::operations::{validate_tool_name, validate_version, TestCase};
use crate::runtime::{InvocationReport, SandboxConfig, WasmToolRuntime};
use crate::skill::SkillArtifact;
use crate::util::{blake3_hex, now_us, sha256_hex};

/// Public metadata for a mounted tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDescriptor {
    /// Registry key (`[a-z][a-z0-9_-]{0,47}`).
    pub name: String,
    /// Tool version string.
    pub version: String,
    /// Monotonic mount generation assigned when this version became visible.
    pub generation: u64,
    /// SHA-256 of the compiled component.
    pub wasm_sha256: String,
    /// BLAKE3 of the compiled component.
    pub wasm_blake3: String,
    /// Component size in bytes.
    pub wasm_bytes: usize,
    /// SHA-256 of the Rust source that produced the component.
    pub source_sha256: String,
    /// Mount time, microseconds since the Unix epoch.
    pub mounted_at_us: i64,
    /// Number of sandbox assertions that passed before the mount.
    pub tests_passed: usize,
    /// Number of sandbox cases executed before the mount.
    #[serde(default)]
    pub tests_total: usize,
}

/// Evidence that the candidate passed the deterministic sandbox before mount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxReport {
    /// Number of test cases executed.
    pub cases: usize,
    /// Number of test cases whose output matched exactly.
    pub passed: usize,
    /// Largest fuel consumption observed across the test cases.
    pub max_fuel_consumed: u64,
    /// Total wall time across all test cases, microseconds.
    pub total_elapsed_us: u64,
}

/// Result of a successful mount or hot-swap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountOutcome {
    /// Descriptor of the version that became visible.
    pub descriptor: ToolDescriptor,
    /// True when a previous version with the same name was replaced.
    pub replaced: bool,
    /// Sandbox evidence collected before the swap.
    pub sandbox: SandboxReport,
}

struct MountedTool {
    descriptor: ToolDescriptor,
    component: Component,
    wasm: Arc<Vec<u8>>,
    source: Option<String>,
    test_cases: Vec<TestCase>,
}

/// Thread-safe registry of live Wasm tools keyed by tool name.
pub struct HotToolRegistry {
    runtime: Arc<WasmToolRuntime>,
    tools: RwLock<HashMap<String, Arc<MountedTool>>>,
    generation: AtomicU64,
}

impl HotToolRegistry {
    /// Create an empty registry with a fresh sandbox runtime.
    pub fn new(config: SandboxConfig) -> Result<Self, RsiError> {
        let runtime = Arc::new(WasmToolRuntime::new(config)?);
        Ok(Self::with_runtime(runtime))
    }

    /// Create an empty registry over an existing runtime.
    pub fn with_runtime(runtime: Arc<WasmToolRuntime>) -> Self {
        Self {
            runtime,
            tools: RwLock::new(HashMap::new()),
            generation: AtomicU64::new(0),
        }
    }

    /// The shared sandbox runtime.
    pub fn runtime(&self) -> &Arc<WasmToolRuntime> {
        &self.runtime
    }

    fn lock_read(
        &self,
    ) -> Result<std::sync::RwLockReadGuard<'_, HashMap<String, Arc<MountedTool>>>, RsiError> {
        self.tools
            .read()
            .map_err(|_| RsiError::Sandbox("tool registry read lock poisoned".to_string()))
    }

    fn lock_write(
        &self,
    ) -> Result<std::sync::RwLockWriteGuard<'_, HashMap<String, Arc<MountedTool>>>, RsiError> {
        self.tools
            .write()
            .map_err(|_| RsiError::Sandbox("tool registry write lock poisoned".to_string()))
    }

    fn candidate_from_built(built: &BuiltTool) -> Result<SkillArtifact, RsiError> {
        Ok(SkillArtifact {
            tool_name: built.tool_name.clone(),
            version: built.version.clone(),
            wasm: built.wasm.clone(),
            source: Some(built.source.clone()),
            test_cases: Vec::new(),
        })
    }

    /// Compile, sandbox-test and mount a freshly built tool. If a tool with
    /// the same name is already mounted, this is a hot-swap.
    ///
    /// Nothing becomes visible unless **every** test case matches exactly.
    pub fn mount_built(
        &self,
        built: &BuiltTool,
        test_cases: &[TestCase],
    ) -> Result<MountOutcome, RsiError> {
        validate_tool_name(&built.tool_name)?;
        validate_version(&built.version)?;
        let artifact = Self::candidate_from_built(built)?;
        self.mount_artifact(&artifact, test_cases)
    }

    /// Compile, sandbox-test and mount raw component bytes. Useful for tests
    /// and for callers that already have a verified component.
    pub fn mount_wasm(
        &self,
        tool_name: &str,
        version: &str,
        wasm: Vec<u8>,
        source: Option<String>,
        test_cases: &[TestCase],
    ) -> Result<MountOutcome, RsiError> {
        validate_tool_name(tool_name)?;
        validate_version(version)?;
        let artifact = SkillArtifact {
            tool_name: tool_name.to_string(),
            version: version.to_string(),
            wasm,
            source,
            test_cases: Vec::new(),
        };
        self.mount_artifact(&artifact, test_cases)
    }

    fn mount_artifact(
        &self,
        artifact: &SkillArtifact,
        test_cases: &[TestCase],
    ) -> Result<MountOutcome, RsiError> {
        validate_tool_name(&artifact.tool_name)?;
        validate_version(&artifact.version)?;
        if test_cases.is_empty() {
            return Err(RsiError::Sandbox(format!(
                "refusing to mount tool `{}` without at least one sandbox test case",
                artifact.tool_name
            )));
        }

        // Validate + compile the candidate before touching the live map.
        let component = self.runtime.compile(&artifact.wasm).map_err(|error| {
            RsiError::Sandbox(format!(
                "candidate `{}` version `{}` failed component validation: {error}",
                artifact.tool_name, artifact.version
            ))
        })?;

        // Sandbox the candidate against the host-derived expectations.
        let mut passed = 0usize;
        let mut max_fuel_consumed = 0u64;
        let mut total_elapsed_us = 0u64;
        for (index, case) in test_cases.iter().enumerate() {
            let report = self
                .runtime
                .invoke(&component, &case.input)
                .map_err(|error| {
                    RsiError::Sandbox(format!(
                        "sandbox test {} of {} failed to run for `{}` version `{}` (input {}): {}",
                        index + 1,
                        test_cases.len(),
                        artifact.tool_name,
                        artifact.version,
                        preview(&case.input),
                        error
                    ))
                })?;
            if report.output != case.expected {
                return Err(RsiError::Sandbox(format!(
                    "sandbox test {} of {} failed for `{}` version `{}`: input {} produced {}, expected {}",
                    index + 1,
                    test_cases.len(),
                    artifact.tool_name,
                    artifact.version,
                    preview(&case.input),
                    preview(&report.output),
                    preview(&case.expected)
                )));
            }
            passed += 1;
            max_fuel_consumed = max_fuel_consumed.max(report.fuel_consumed);
            total_elapsed_us = total_elapsed_us.saturating_add(report.elapsed_us);
        }

        // All tests passed: publish atomically and assign the generation while
        // holding the write lock so visibility order matches generation order.
        let mounted_at_us = now_us();
        let mut guard = self.lock_write()?;
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let descriptor = ToolDescriptor {
            name: artifact.tool_name.clone(),
            version: artifact.version.clone(),
            generation,
            wasm_sha256: sha256_hex(&artifact.wasm),
            wasm_blake3: blake3_hex(&artifact.wasm),
            wasm_bytes: artifact.wasm.len(),
            source_sha256: sha256_hex(artifact.source.as_deref().unwrap_or("").as_bytes()),
            mounted_at_us,
            tests_passed: passed,
            tests_total: test_cases.len(),
        };
        let replaced = guard
            .insert(
                artifact.tool_name.clone(),
                Arc::new(MountedTool {
                    descriptor: descriptor.clone(),
                    component,
                    wasm: Arc::new(artifact.wasm.clone()),
                    source: artifact.source.clone(),
                    test_cases: test_cases.to_vec(),
                }),
            )
            .is_some();
        drop(guard);

        Ok(MountOutcome {
            descriptor,
            replaced,
            sandbox: SandboxReport {
                cases: test_cases.len(),
                passed,
                max_fuel_consumed,
                total_elapsed_us,
            },
        })
    }

    /// Invoke a mounted tool by name and return the full report plus the
    /// descriptor of the version that served the call.
    ///
    /// The registry read lock is released before the guest runs, so a
    /// concurrent hot-swap never waits on an in-flight invocation.
    pub fn invoke_report(
        &self,
        name: &str,
        input: &str,
    ) -> Result<(InvocationReport, ToolDescriptor), RsiError> {
        let mounted = {
            let guard = self.lock_read()?;
            guard
                .get(name)
                .cloned()
                .ok_or_else(|| RsiError::UnknownTool(name.to_string()))?
        };
        let report = self.runtime.invoke(&mounted.component, input)?;
        Ok((report, mounted.descriptor.clone()))
    }

    /// Invoke a mounted tool by name and return its output string.
    pub fn invoke(&self, name: &str, input: &str) -> Result<String, RsiError> {
        self.invoke_report(name, input)
            .map(|(report, _)| report.output)
    }

    /// Descriptor of the currently mounted version, if any.
    pub fn descriptor(&self, name: &str) -> Option<ToolDescriptor> {
        self.tools
            .read()
            .ok()
            .and_then(|guard| guard.get(name).map(|tool| tool.descriptor.clone()))
    }

    /// Descriptors of every mounted tool, sorted by name.
    pub fn list(&self) -> Vec<ToolDescriptor> {
        let mut descriptors: Vec<ToolDescriptor> = self
            .tools
            .read()
            .map(|guard| guard.values().map(|tool| tool.descriptor.clone()).collect())
            .unwrap_or_default();
        descriptors.sort_by(|left, right| left.name.cmp(&right.name));
        descriptors
    }

    /// True when a tool with this name is mounted.
    pub fn contains(&self, name: &str) -> bool {
        self.tools
            .read()
            .map(|guard| guard.contains_key(name))
            .unwrap_or(false)
    }

    /// Number of mounted tools.
    pub fn len(&self) -> usize {
        self.tools.read().map(|guard| guard.len()).unwrap_or(0)
    }

    /// True when no tools are mounted.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Remove a tool, returning the descriptor of the version that was live.
    pub fn unmount(&self, name: &str) -> Result<ToolDescriptor, RsiError> {
        let mut guard = self.lock_write()?;
        guard
            .remove(name)
            .map(|mounted| mounted.descriptor.clone())
            .ok_or_else(|| RsiError::UnknownTool(name.to_string()))
    }

    /// Clone the artifact (component bytes, optional source, sandbox cases) of
    /// the live version for skill distillation.
    pub fn artifact(&self, name: &str) -> Result<SkillArtifact, RsiError> {
        let mounted = {
            let guard = self.lock_read()?;
            guard
                .get(name)
                .cloned()
                .ok_or_else(|| RsiError::UnknownTool(name.to_string()))?
        };
        Ok(SkillArtifact {
            tool_name: mounted.descriptor.name.clone(),
            version: mounted.descriptor.version.clone(),
            wasm: mounted.wasm.as_ref().clone(),
            source: mounted.source.clone(),
            test_cases: mounted.test_cases.clone(),
        })
    }
}

fn preview(text: &str) -> String {
    const LIMIT: usize = 160;
    let mut out = String::new();
    for (index, character) in text.chars().enumerate() {
        if index >= LIMIT {
            out.push('…');
            break;
        }
        match character {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    serde_json::to_string(&out).unwrap_or_else(|_| "\"?\"".to_string())
}
