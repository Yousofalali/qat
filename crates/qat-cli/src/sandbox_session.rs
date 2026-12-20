//! Spawn the proxy's MCP server under the sandbox policy derived from the
//! gate's workspace and scope, and record the policy plus kernel denials.

use std::ffi::OsString;
use std::io;
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};

use anyhow::{anyhow, Context, Result};
use qat_core_lib::ledger::{EvidenceClass, NodeDraft, NodeKind};
use qat_core_lib::QatRuntime;
use qat_sandbox::{
    spawn, DenialEvent, GrantScope, Requirement, SandboxPolicy, SandboxedChild, SpawnSpec,
};
use serde_json::json;

use crate::proxy::{Gate, ProxyArgs, SandboxMode};

/// Either an unconfined `std` child or a confined sandbox child.
pub enum ProxyChild {
    /// `--sandbox off`, or a platform path that did not request confinement.
    Plain(std::process::Child),
    /// Child started by `qat-sandbox`.
    Confined(SandboxedChild),
}

impl ProxyChild {
    /// Take the child's stdin pipe.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        match self {
            Self::Plain(child) => child.stdin.take(),
            Self::Confined(child) => child.take_stdin(),
        }
    }

    /// Take the child's stdout pipe.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        match self {
            Self::Plain(child) => child.stdout.take(),
            Self::Confined(child) => child.take_stdout(),
        }
    }

    /// Take the child's stderr pipe.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        match self {
            Self::Plain(child) => child.stderr.take(),
            Self::Confined(child) => child.take_stderr(),
        }
    }

    /// Wait for the child to exit.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::Plain(child) => child.wait(),
            Self::Confined(child) => child.wait(),
        }
    }

    /// Drain kernel denial events observed since the last call.
    pub fn drain_events(&mut self) -> Vec<DenialEvent> {
        match self {
            Self::Plain(_) => Vec::new(),
            Self::Confined(child) => child.drain_events(),
        }
    }
}

fn grant_from_gate(gate: &Gate) -> Option<GrantScope> {
    gate.scope().map(|scope| GrantScope {
        allowed_operations: scope.allowed_operations.clone(),
        allowed_domains: scope.allowed_domains.clone(),
        allowed_cidrs: scope.allowed_cidrs.clone(),
    })
}

/// Start the MCP server. Records the session policy on the ledger.
pub fn spawn_proxy_child(
    args: &ProxyArgs,
    gate: &Gate,
    runtime: &QatRuntime,
    session_id: &str,
) -> Result<ProxyChild> {
    if args.sandbox == SandboxMode::Off {
        let child = Command::new(&args.command[0])
            .args(&args.command[1..])
            .env_remove("QAT_HOME")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawning MCP server `{}`", args.command.join(" ")))?;
        record_unenforced(runtime, session_id, "off", "operator passed --sandbox off")?;
        eprintln!("qat proxy: sandbox off enforced=false backend=unconfined");
        return Ok(ProxyChild::Plain(child));
    }

    let program = OsString::from(&args.command[0]);
    let server_args: Vec<OsString> = args.command[1..].iter().map(OsString::from).collect();
    let grant = grant_from_gate(gate);
    let policy = SandboxPolicy::derive(
        gate.workspace_root(),
        grant.as_ref(),
        &program,
        &server_args,
    )
    .map_err(|error| anyhow!("{error}"))?;
    let mut spec = SpawnSpec::new(&program, &server_args, policy.clone());
    spec.requirement = match args.sandbox {
        SandboxMode::Required => Requirement::Required,
        SandboxMode::Auto | SandboxMode::Off => Requirement::BestEffort,
    };
    spec.prefer_bpf = true;
    let child = spawn(&spec).map_err(|error| anyhow!("{error}"))?;
    record_policy(runtime, session_id, &policy, child.report())?;
    eprintln!(
        "qat proxy: sandbox {} enforced={} backend={} policy={}",
        match args.sandbox {
            SandboxMode::Auto => "auto",
            SandboxMode::Required => "required",
            SandboxMode::Off => "off",
        },
        child.report().enforced,
        child.report().backend.as_str(),
        child.report().policy_id
    );
    Ok(ProxyChild::Confined(child))
}

fn record_policy(
    runtime: &QatRuntime,
    session_id: &str,
    policy: &SandboxPolicy,
    report: &qat_sandbox::ConfinementReport,
) -> Result<()> {
    let mut attributes = std::collections::BTreeMap::new();
    attributes.insert("component".to_string(), json!("qat-proxy"));
    attributes.insert("kind".to_string(), json!("sandbox_policy"));
    attributes.insert("session_id".to_string(), json!(session_id));
    attributes.insert("policy_id".to_string(), json!(report.policy_id));
    attributes.insert("enforced".to_string(), json!(report.enforced));
    attributes.insert("backend".to_string(), json!(report.backend.as_str()));
    attributes.insert(
        "denial_reporting".to_string(),
        json!(report.denial_reporting),
    );
    attributes.insert("landlock_abi".to_string(), json!(report.landlock_abi));
    attributes.insert("seccomp".to_string(), json!(report.seccomp));
    attributes.insert("bpf_lsm".to_string(), json!(report.bpf_lsm));
    attributes.insert("policy".to_string(), json!(policy));
    attributes.insert("notes".to_string(), json!(report.notes));
    let draft = NodeDraft {
        kind: NodeKind::OperatorDecision,
        label: format!(
            "sandbox {} {}",
            report.backend.as_str(),
            if report.enforced {
                "enforced"
            } else {
                "unenforced"
            }
        ),
        attributes,
        evidence: EvidenceClass::Observed,
        parents: Vec::new(),
        created_at_us: None,
    };
    runtime
        .ledger
        .append_node(draft)
        .map_err(|error| anyhow!("recording sandbox policy: {error}"))?;
    Ok(())
}

fn record_unenforced(
    runtime: &QatRuntime,
    session_id: &str,
    mode: &str,
    reason: &str,
) -> Result<()> {
    let mut attributes = std::collections::BTreeMap::new();
    attributes.insert("component".to_string(), json!("qat-proxy"));
    attributes.insert("kind".to_string(), json!("sandbox_policy"));
    attributes.insert("session_id".to_string(), json!(session_id));
    attributes.insert("enforced".to_string(), json!(false));
    attributes.insert("backend".to_string(), json!("unconfined"));
    attributes.insert("mode".to_string(), json!(mode));
    attributes.insert("denial_reporting".to_string(), json!(false));
    attributes.insert("notes".to_string(), json!([reason]));
    let draft = NodeDraft {
        kind: NodeKind::OperatorDecision,
        label: "sandbox unconfined unenforced".to_string(),
        attributes,
        evidence: EvidenceClass::Observed,
        parents: Vec::new(),
        created_at_us: None,
    };
    runtime
        .ledger
        .append_node(draft)
        .map_err(|error| anyhow!("recording sandbox policy: {error}"))?;
    Ok(())
}

/// Append every kernel-denied operation observed for this child.
pub fn record_denials(
    runtime: &QatRuntime,
    session_id: &str,
    child: &mut ProxyChild,
) -> Result<()> {
    for event in child.drain_events() {
        if !event.denied {
            continue;
        }
        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert("component".to_string(), json!("qat-proxy"));
        attributes.insert("kind".to_string(), json!("sandbox_denial"));
        attributes.insert("session_id".to_string(), json!(session_id));
        attributes.insert("operation".to_string(), json!(event.operation));
        attributes.insert("target".to_string(), json!(event.target));
        attributes.insert("pid".to_string(), json!(event.pid));
        attributes.insert("backend".to_string(), json!(event.backend));
        attributes.insert("mechanism".to_string(), json!(event.mechanism));
        attributes.insert("enforced".to_string(), json!(true));
        let draft = NodeDraft {
            kind: NodeKind::OperatorDecision,
            label: format!("sandbox denied {:?}", event.operation),
            attributes,
            evidence: EvidenceClass::Observed,
            parents: Vec::new(),
            created_at_us: None,
        };
        runtime
            .ledger
            .append_node(draft)
            .map_err(|error| anyhow!("recording sandbox denial: {error}"))?;
    }
    Ok(())
}
