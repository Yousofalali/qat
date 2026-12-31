//! Authenticated operator control plane over loopback HTTP.
//!
//! This is **operator control, not an implant**: [`BeaconBroker`] stores
//! operator-authored work requests for operator-registered sessions, hands them
//! out on poll, and records completions and a full audit trail. It never
//! delivers code, spawns processes, or accepts commands from the network; the
//! only accepted action names come from a fixed operator allowlist and the
//! broker has no execution path at all. An executor that consumes a task must
//! re-authorize the action through the capability engine itself.
//!
//! [`ControlPlane`] exposes the broker on a loopback HTTP listener:
//!
//! | Method | Path             | Credential        | Purpose                         |
//! |--------|------------------|-------------------|---------------------------------|
//! | POST   | `/v1/register`   | operator bearer   | create a session + session token |
//! | POST   | `/v1/tasks`      | operator bearer   | enqueue an operator work item  |
//! | GET    | `/v1/sessions`   | operator bearer   | list sessions                  |
//! | GET    | `/v1/tasks`      | operator bearer   | list tasks for a session       |
//! | GET    | `/v1/audit`      | operator bearer   | read the audit trail           |
//! | POST   | `/v1/poll`       | session bearer    | fetch delivered work items     |
//! | POST   | `/v1/complete`   | session bearer    | report a task completion       |
//! | GET    | `/healthz`       | none              | liveness and session count     |
//!
//! The operator token is supplied to [`ControlPlane::start`]. Registering a
//! session returns a fresh 256-bit per-session bearer token exactly once; only
//! its SHA-256 is retained. Session leases expire, every attempt (including
//! rejected bearer tokens) is audited, and non-loopback bind addresses are
//! refused.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::error::StrikeError;
use crate::util::{format_utc, now_us, one_line, random_hex, sha256_hex};

/// Upper bound on one HTTP request head (request line + headers).
pub const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;
/// Upper bound on one HTTP request body.
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
/// Deadline for reading one complete HTTP request.
pub const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum session lease accepted by the broker.
pub const MAX_SESSION_TTL_SECS: i64 = 86_400;
/// Default bind address of the operator control plane: loopback only, with an
/// ephemeral port chosen by the OS.
pub const DEFAULT_BIND: &str = "127.0.0.1:0";

/// Actions an operator may enqueue. The broker only stores these labels; it
/// has no code path that executes them.
pub const OPERATOR_ACTIONS: &[&str] = &[
    "recon.request",
    "plan.request",
    "validation.request",
    "redteam.request",
    "status.request",
    "ack",
];

/// Bounds applied by [`BeaconBroker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlLimits {
    /// Maximum live sessions.
    pub max_sessions: usize,
    /// Maximum queued or delivered tasks per session.
    pub max_tasks_per_session: usize,
    /// Maximum tasks handed out by one poll.
    pub max_tasks_per_poll: usize,
    /// Maximum completion output size in bytes.
    pub max_output_bytes: usize,
    /// Maximum session lease in seconds.
    pub max_ttl_secs: i64,
    /// Number of most-recent audit entries retained.
    pub max_audit_entries: usize,
}

impl Default for ControlLimits {
    fn default() -> Self {
        Self {
            max_sessions: 1_024,
            max_tasks_per_session: 64,
            max_tasks_per_poll: 8,
            max_output_bytes: 64 * 1024,
            max_ttl_secs: MAX_SESSION_TTL_SECS,
            max_audit_entries: 100_000,
        }
    }
}

/// One operator-registered session (never includes the session secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// Opaque session identifier.
    pub session_id: String,
    /// Operator name that registered the session.
    pub operator: String,
    /// Optional operator-supplied label.
    pub label: Option<String>,
    /// Creation time in Unix microseconds.
    pub created_at_us: i64,
    /// Exclusive lease expiry in Unix microseconds.
    pub expires_at_us: i64,
    /// Last successful poll time in Unix microseconds.
    pub last_seen_at_us: Option<i64>,
    /// Number of successful polls.
    pub poll_count: u64,
    /// Number of completed tasks.
    pub completed_count: u64,
}

/// Result of registering a session. The bearer token is returned only here
/// and is never stored in clear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredSession {
    /// Public session metadata.
    pub session: Session,
    /// Random per-session bearer token (256 bits, hexadecimal).
    pub session_token: String,
    /// Suggested poll interval in milliseconds.
    pub poll_interval_ms: u64,
}

/// Lifecycle state of an operator work item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    /// Waiting to be delivered by the next poll.
    Queued,
    /// Returned by a poll and awaiting completion.
    Delivered,
    /// Completed successfully by the session.
    Completed,
    /// Completed with a reported failure.
    Failed,
}

/// Terminal status a session reports on completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletionStatus {
    /// The operator task finished successfully.
    Completed,
    /// The operator task failed.
    Failed,
}

/// An operator-authored work item stored by the broker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OperatorTask {
    /// Opaque task identifier.
    pub task_id: String,
    /// Session the task is addressed to.
    pub session_id: String,
    /// Allowlisted operator action name.
    pub action: String,
    /// Optional target expression supplied by the operator.
    pub target: Option<String>,
    /// Structured parameters supplied by the operator.
    pub parameters: Value,
    /// Creation time in Unix microseconds.
    pub created_at_us: i64,
    /// First delivery time in Unix microseconds.
    pub delivered_at_us: Option<i64>,
    /// Completion time in Unix microseconds.
    pub completed_at_us: Option<i64>,
    /// Current lifecycle state.
    pub state: TaskState,
}

/// Response to a successful poll.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PollResponse {
    /// Session that polled.
    pub session_id: String,
    /// Server time of the poll in Unix microseconds.
    pub now_us: i64,
    /// Lease expiry in Unix microseconds.
    pub expires_at_us: i64,
    /// Number of successful polls so far.
    pub poll_count: u64,
    /// Newly delivered tasks (at most `max_tasks_per_poll`).
    pub tasks: Vec<OperatorTask>,
}

/// Completion reported by a session for one delivered task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskCompletion {
    /// Task that was completed.
    pub task_id: String,
    /// Session that reported the completion.
    pub session_id: String,
    /// Terminal status.
    pub status: CompletionStatus,
    /// Bounded textual output supplied by the session.
    pub output: String,
    /// Completion time in Unix microseconds.
    pub completed_at_us: i64,
}

/// One immutable audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonic sequence number (within the process).
    pub sequence: u64,
    /// Event time in Unix microseconds.
    pub at_us: i64,
    /// Event time as RFC 3339 UTC.
    pub utc: String,
    /// Event name, e.g. `session.registered`, `task.completed`, `auth.failed`.
    pub event: String,
    /// Authenticated actor, when known.
    pub actor: Option<String>,
    /// Related session, when known.
    pub session_id: Option<String>,
    /// Remote peer (IP:port) of the request that caused the event.
    pub remote: String,
    /// Non-secret detail string.
    pub detail: String,
}

struct BrokerState {
    sessions: BTreeMap<String, Session>,
    session_tokens: BTreeMap<String, String>,
    tasks: BTreeMap<String, OperatorTask>,
    queues: BTreeMap<String, VecDeque<String>>,
    completions: BTreeMap<String, TaskCompletion>,
    audit: VecDeque<AuditEntry>,
    next_audit_sequence: u64,
}

/// In-memory, authenticated operator control state. All mutating methods lock
/// the state for a short, non-async critical section.
pub struct BeaconBroker {
    operator_token_hash: String,
    state: Mutex<BrokerState>,
    limits: ControlLimits,
}

impl BeaconBroker {
    /// Create a broker protected by `auth_token` (the operator bearer token).
    pub fn new(auth_token: impl Into<String>) -> Result<Self, StrikeError> {
        Self::with_limits(auth_token, ControlLimits::default())
    }

    /// Create a broker with explicit bounds.
    pub fn with_limits(
        auth_token: impl Into<String>,
        limits: ControlLimits,
    ) -> Result<Self, StrikeError> {
        let auth_token = auth_token.into();
        if auth_token.trim().is_empty() {
            return Err(StrikeError::Control(
                "operator bearer token must not be empty".to_string(),
            ));
        }
        if limits.max_sessions == 0
            || limits.max_tasks_per_session == 0
            || limits.max_tasks_per_poll == 0
            || limits.max_audit_entries == 0
            || limits.max_ttl_secs <= 0
        {
            return Err(StrikeError::Control(
                "control limits must all be greater than zero".to_string(),
            ));
        }
        Ok(Self {
            operator_token_hash: sha256_hex(auth_token.as_bytes()),
            state: Mutex::new(BrokerState {
                sessions: BTreeMap::new(),
                session_tokens: BTreeMap::new(),
                tasks: BTreeMap::new(),
                queues: BTreeMap::new(),
                completions: BTreeMap::new(),
                audit: VecDeque::new(),
                next_audit_sequence: 0,
            }),
            limits,
        })
    }

    /// Effective limits.
    pub fn limits(&self) -> &ControlLimits {
        &self.limits
    }

    /// Constant-time check of the operator bearer token.
    pub fn check_operator(&self, token: &str) -> bool {
        let candidate = sha256_hex(token.as_bytes());
        constant_time_eq(candidate.as_bytes(), self.operator_token_hash.as_bytes())
    }

    /// Append an audit entry. Never include secret material in `detail`.
    pub fn record_audit(
        &self,
        event: &str,
        actor: Option<&str>,
        session_id: Option<&str>,
        remote: &str,
        detail: impl Into<String>,
    ) {
        if let Ok(mut state) = self.state.lock() {
            push_audit(
                &mut state,
                &self.limits,
                event,
                actor,
                session_id,
                remote,
                detail,
            );
        }
    }

    /// Register a new session. The returned token is the only copy of the
    /// session secret; only its SHA-256 is stored.
    pub fn register_session(
        &self,
        operator: &str,
        label: Option<&str>,
        ttl_secs: i64,
        remote: &str,
    ) -> Result<RegisteredSession, StrikeError> {
        let operator = one_line(operator, 128);
        if operator.is_empty() {
            return Err(StrikeError::Control(
                "operator name must not be empty".to_string(),
            ));
        }
        if ttl_secs <= 0 || ttl_secs > self.limits.max_ttl_secs {
            return Err(StrikeError::Control(format!(
                "session ttl must be between 1 and {} seconds",
                self.limits.max_ttl_secs
            )));
        }
        let label = label
            .map(|value| one_line(value, 128))
            .filter(|value| !value.is_empty());
        let now = now_us();
        let mut state = self
            .state
            .lock()
            .map_err(|_| StrikeError::Control("broker lock poisoned".to_string()))?;
        purge_expired(&mut state, now);
        if state.sessions.len() >= self.limits.max_sessions {
            return Err(StrikeError::Control(format!(
                "session limit of {} reached",
                self.limits.max_sessions
            )));
        }

        let session_id = format!("sess-{}", random_hex(8));
        let session_token = random_hex(32);
        let session = Session {
            session_id: session_id.clone(),
            operator: operator.clone(),
            label: label.clone(),
            created_at_us: now,
            expires_at_us: now.saturating_add(ttl_secs.saturating_mul(1_000_000)),
            last_seen_at_us: None,
            poll_count: 0,
            completed_count: 0,
        };
        state
            .session_tokens
            .insert(sha256_hex(session_token.as_bytes()), session_id.clone());
        state.sessions.insert(session_id.clone(), session.clone());
        state.queues.entry(session_id.clone()).or_default();
        push_audit(
            &mut state,
            &self.limits,
            "session.registered",
            Some(&operator),
            Some(&session_id),
            remote,
            format!("ttl_secs={ttl_secs}"),
        );
        Ok(RegisteredSession {
            session,
            session_token,
            poll_interval_ms: 1_000,
        })
    }

    /// Resolve a session bearer token to its public session record. Expired
    /// sessions are still returned here so callers can answer 410 Gone rather
    /// than 401 Unauthorized.
    pub fn session_for_token(&self, token: &str) -> Option<Session> {
        if token.is_empty() {
            return None;
        }
        let token_hash = sha256_hex(token.as_bytes());
        let state = self.state.lock().ok()?;
        let session_id = state.session_tokens.get(&token_hash)?;
        state.sessions.get(session_id).cloned()
    }

    /// List all sessions in id order.
    pub fn sessions(&self) -> Vec<Session> {
        self.state
            .lock()
            .map(|state| state.sessions.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Look up the tasks of one session, in creation order.
    pub fn tasks(&self, session_id: &str) -> Vec<OperatorTask> {
        self.state
            .lock()
            .map(|state| {
                state
                    .tasks
                    .values()
                    .filter(|task| task.session_id == session_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Look up one task by id.
    pub fn task(&self, task_id: &str) -> Option<OperatorTask> {
        self.state.lock().ok()?.tasks.get(task_id).cloned()
    }

    /// Look up a recorded completion.
    pub fn completion(&self, task_id: &str) -> Option<TaskCompletion> {
        self.state.lock().ok()?.completions.get(task_id).cloned()
    }

    /// Enqueue an operator work item for a live session.
    pub fn enqueue_task(
        &self,
        session_id: &str,
        action: &str,
        target: Option<&str>,
        parameters: Value,
        remote: &str,
    ) -> Result<OperatorTask, StrikeError> {
        if !OPERATOR_ACTIONS.contains(&action) {
            return Err(StrikeError::Control(format!(
                "action `{action}` is not in the operator action allowlist"
            )));
        }
        if !parameters.is_object() && !parameters.is_null() {
            return Err(StrikeError::Control(
                "task parameters must be a JSON object".to_string(),
            ));
        }
        if serde_json::to_vec(&parameters)?.len() > 16 * 1024 {
            return Err(StrikeError::Control(
                "task parameters exceed 16 KiB".to_string(),
            ));
        }
        let target = target
            .map(|value| one_line(value, 512))
            .filter(|value| !value.is_empty());
        let now = now_us();
        let mut state = self
            .state
            .lock()
            .map_err(|_| StrikeError::Control("broker lock poisoned".to_string()))?;
        purge_expired(&mut state, now);
        let Some(session) = state.sessions.get(session_id).cloned() else {
            return Err(StrikeError::SessionUnavailable);
        };
        if now >= session.expires_at_us {
            return Err(StrikeError::SessionUnavailable);
        }
        let outstanding = state
            .tasks
            .values()
            .filter(|task| {
                task.session_id == session_id
                    && matches!(task.state, TaskState::Queued | TaskState::Delivered)
            })
            .count();
        if outstanding >= self.limits.max_tasks_per_session {
            return Err(StrikeError::Control(format!(
                "session task queue is full ({} outstanding)",
                self.limits.max_tasks_per_session
            )));
        }
        let task_id = format!("task-{}", random_hex(8));
        let task = OperatorTask {
            task_id: task_id.clone(),
            session_id: session_id.to_string(),
            action: action.to_string(),
            target,
            parameters,
            created_at_us: now,
            delivered_at_us: None,
            completed_at_us: None,
            state: TaskState::Queued,
        };
        state
            .queues
            .entry(session_id.to_string())
            .or_default()
            .push_back(task_id.clone());
        state.tasks.insert(task_id.clone(), task.clone());
        push_audit(
            &mut state,
            &self.limits,
            "task.enqueued",
            Some(&session.operator),
            Some(session_id),
            remote,
            format!("task={} action={action}", task.task_id),
        );
        Ok(task)
    }

    /// Authenticate a session token and deliver queued tasks.
    pub fn poll(&self, session_token: &str, remote: &str) -> Result<PollResponse, StrikeError> {
        if session_token.is_empty() {
            return Err(StrikeError::InvalidToken);
        }
        let token_hash = sha256_hex(session_token.as_bytes());
        let now = now_us();
        let mut state = self
            .state
            .lock()
            .map_err(|_| StrikeError::Control("broker lock poisoned".to_string()))?;
        let Some(session_id) = state.session_tokens.get(&token_hash).cloned() else {
            return Err(StrikeError::InvalidToken);
        };
        let Some(session) = state.sessions.get(&session_id).cloned() else {
            return Err(StrikeError::SessionUnavailable);
        };
        if now >= session.expires_at_us {
            push_audit(
                &mut state,
                &self.limits,
                "session.expired",
                Some(&session.operator),
                Some(&session_id),
                remote,
                "poll after lease expiry",
            );
            return Err(StrikeError::SessionUnavailable);
        }
        let task_ids: Vec<String> = {
            let queue = state.queues.entry(session_id.clone()).or_default();
            let take = self.limits.max_tasks_per_poll.min(queue.len());
            queue.drain(..take).collect()
        };
        let mut delivered: Vec<OperatorTask> = Vec::new();
        for task_id in task_ids {
            if let Some(task) = state.tasks.get_mut(&task_id) {
                task.state = TaskState::Delivered;
                task.delivered_at_us = Some(now);
                delivered.push(task.clone());
            }
        }
        let poll_count = {
            let session = state
                .sessions
                .get_mut(&session_id)
                .ok_or(StrikeError::SessionUnavailable)?;
            session.last_seen_at_us = Some(now);
            session.poll_count = session.poll_count.saturating_add(1);
            session.poll_count
        };
        push_audit(
            &mut state,
            &self.limits,
            "session.polled",
            Some(&session.operator),
            Some(&session_id),
            remote,
            format!("delivered={}", delivered.len()),
        );
        Ok(PollResponse {
            session_id,
            now_us: now,
            expires_at_us: session.expires_at_us,
            poll_count,
            tasks: delivered,
        })
    }

    /// Record the completion of a delivered task.
    pub fn complete(
        &self,
        session_token: &str,
        task_id: &str,
        status: CompletionStatus,
        output: &str,
        remote: &str,
    ) -> Result<TaskCompletion, StrikeError> {
        if session_token.is_empty() {
            return Err(StrikeError::InvalidToken);
        }
        if output.len() > self.limits.max_output_bytes {
            return Err(StrikeError::Control(format!(
                "completion output is {} bytes; limit is {}",
                output.len(),
                self.limits.max_output_bytes
            )));
        }
        let token_hash = sha256_hex(session_token.as_bytes());
        let now = now_us();
        let mut state = self
            .state
            .lock()
            .map_err(|_| StrikeError::Control("broker lock poisoned".to_string()))?;
        let Some(session_id) = state.session_tokens.get(&token_hash).cloned() else {
            return Err(StrikeError::InvalidToken);
        };
        let Some(session) = state.sessions.get(&session_id).cloned() else {
            return Err(StrikeError::SessionUnavailable);
        };
        if now >= session.expires_at_us {
            return Err(StrikeError::SessionUnavailable);
        }
        let Some(task) = state.tasks.get(task_id).cloned() else {
            return Err(StrikeError::Control(format!("unknown task `{task_id}`")));
        };
        if task.session_id != session_id {
            return Err(StrikeError::Control(format!(
                "task `{task_id}` does not belong to this session"
            )));
        }
        let target_state = match status {
            CompletionStatus::Completed => TaskState::Completed,
            CompletionStatus::Failed => TaskState::Failed,
        };
        if matches!(task.state, TaskState::Completed | TaskState::Failed) {
            if let Some(existing) = state.completions.get(task_id) {
                if existing.status == status {
                    return Ok(existing.clone());
                }
            }
            return Err(StrikeError::Control(format!(
                "task `{task_id}` is already finished"
            )));
        }
        if task.state != TaskState::Delivered {
            return Err(StrikeError::Control(format!(
                "task `{task_id}` must be delivered by a poll before completion"
            )));
        }
        let completion = TaskCompletion {
            task_id: task_id.to_string(),
            session_id: session_id.clone(),
            status,
            output: output.to_string(),
            completed_at_us: now,
        };
        if let Some(task) = state.tasks.get_mut(task_id) {
            task.state = target_state;
            task.completed_at_us = Some(now);
        }
        state
            .completions
            .insert(task_id.to_string(), completion.clone());
        if let Some(session) = state.sessions.get_mut(&session_id) {
            session.completed_count = session.completed_count.saturating_add(1);
        }
        push_audit(
            &mut state,
            &self.limits,
            "task.completed",
            Some(&session.operator),
            Some(&session_id),
            remote,
            format!(
                "task={task_id} status={} output_bytes={}",
                match status {
                    CompletionStatus::Completed => "completed",
                    CompletionStatus::Failed => "failed",
                },
                output.len()
            ),
        );
        Ok(completion)
    }

    /// All audit entries in sequence order.
    pub fn audit(&self) -> Vec<AuditEntry> {
        self.state
            .lock()
            .map(|state| state.audit.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// The most recent `limit` audit entries in sequence order.
    pub fn audit_tail(&self, limit: usize) -> Vec<AuditEntry> {
        self.state
            .lock()
            .map(|state| {
                let skip = state.audit.len().saturating_sub(limit);
                state.audit.iter().skip(skip).cloned().collect()
            })
            .unwrap_or_default()
    }
}

impl std::fmt::Debug for BeaconBroker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sessions = self.sessions().len();
        let audit = self.audit().len();
        formatter
            .debug_struct("BeaconBroker")
            .field("sessions", &sessions)
            .field("audit_entries", &audit)
            .finish()
    }
}

fn push_audit(
    state: &mut BrokerState,
    limits: &ControlLimits,
    event: &str,
    actor: Option<&str>,
    session_id: Option<&str>,
    remote: &str,
    detail: impl Into<String>,
) {
    state.next_audit_sequence = state.next_audit_sequence.saturating_add(1);
    let at_us = now_us();
    let entry = AuditEntry {
        sequence: state.next_audit_sequence,
        at_us,
        utc: format_utc(at_us),
        event: event.to_string(),
        actor: actor.map(str::to_string),
        session_id: session_id.map(str::to_string),
        remote: one_line(remote, 128),
        detail: one_line(&detail.into(), 512),
    };
    state.audit.push_back(entry);
    while state.audit.len() > limits.max_audit_entries {
        state.audit.pop_front();
    }
}

fn purge_expired(state: &mut BrokerState, now: i64) {
    let expired: Vec<String> = state
        .sessions
        .iter()
        .filter(|(_, session)| now >= session.expires_at_us)
        .map(|(id, _)| id.clone())
        .collect();
    if expired.is_empty() {
        return;
    }
    let expired_set: std::collections::BTreeSet<String> = expired.iter().cloned().collect();
    state.sessions.retain(|id, _| !expired_set.contains(id));
    state
        .session_tokens
        .retain(|_, id| !expired_set.contains(id));
    state.queues.retain(|id, _| !expired_set.contains(id));
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

/// Loopback HTTP listener exposing a [`BeaconBroker`].
pub struct ControlPlane {
    broker: Arc<BeaconBroker>,
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    join: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ControlPlane {
    /// Bind and start the control plane. Only loopback addresses are accepted.
    pub async fn start(
        bind: SocketAddr,
        auth_token: impl Into<String>,
    ) -> Result<Self, StrikeError> {
        if !bind.ip().is_loopback() {
            return Err(StrikeError::NonLoopbackBind(bind.to_string()));
        }
        let broker = Arc::new(BeaconBroker::new(auth_token)?);
        Self::start_with_broker(bind, broker).await
    }

    /// Start the control plane on the default loopback bind address
    /// ([`DEFAULT_BIND`], an ephemeral port on `127.0.0.1`).
    pub async fn start_loopback(auth_token: impl Into<String>) -> Result<Self, StrikeError> {
        let bind: SocketAddr = DEFAULT_BIND.parse().map_err(|error| {
            StrikeError::Control(format!("invalid default bind address: {error}"))
        })?;
        Self::start(bind, auth_token).await
    }

    /// Start the control plane around an existing broker (for sharing state
    /// with an in-process operator console).
    pub async fn start_with_broker(
        bind: SocketAddr,
        broker: Arc<BeaconBroker>,
    ) -> Result<Self, StrikeError> {
        if !bind.ip().is_loopback() {
            return Err(StrikeError::NonLoopbackBind(bind.to_string()));
        }
        let listener = TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let (shutdown, mut shutdown_rx) = watch::channel(false);
        let server_broker = Arc::clone(&broker);
        let join = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let broker = Arc::clone(&server_broker);
                                tokio::spawn(async move {
                                    let _ = serve_connection(stream, peer, broker).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                }
            }
        });
        Ok(Self {
            broker,
            addr,
            shutdown,
            join: Mutex::new(Some(join)),
        })
    }

    /// Bound address (useful when binding port 0 in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Shared broker state.
    pub fn broker(&self) -> &Arc<BeaconBroker> {
        &self.broker
    }

    /// Stop the accept loop and wait for it to finish.
    pub async fn shutdown(&self) {
        let _ = self.shutdown.send(true);
        let handle = self.join.lock().ok().and_then(|mut guard| guard.take());
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }
}

impl Drop for ControlPlane {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Ok(mut guard) = self.join.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct HttpError {
    status: u16,
    message: String,
}

impl HttpError {
    fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

async fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpError> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut scratch = [0u8; 4_096];
    let header_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() > MAX_REQUEST_HEADER_BYTES {
            return Err(HttpError::new(431, "request headers are too large"));
        }
        let read = tokio::time::timeout(HTTP_READ_TIMEOUT, stream.read(&mut scratch))
            .await
            .map_err(|_| HttpError::new(408, "timed out while reading request headers"))?
            .map_err(|error| HttpError::new(400, format!("failed to read request: {error}")))?;
        if read == 0 {
            return Err(HttpError::new(
                400,
                "connection closed before a complete request arrived",
            ));
        }
        buffer.extend_from_slice(&scratch[..read]);
    };
    if header_end > MAX_REQUEST_HEADER_BYTES {
        return Err(HttpError::new(431, "request headers are too large"));
    }
    let head = std::str::from_utf8(&buffer[..header_end])
        .map_err(|_| HttpError::new(400, "request headers are not valid UTF-8"))?;
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| HttpError::new(400, "missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpError::new(400, "missing HTTP method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| HttpError::new(400, "missing request target"))?;
    let version = parts
        .next()
        .ok_or_else(|| HttpError::new(400, "missing HTTP version"))?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(HttpError::new(400, "malformed request line"));
    }
    if !target.starts_with('/') {
        return Err(HttpError::new(
            400,
            "request target must be an origin-form path",
        ));
    }
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| HttpError::new(400, "malformed header line"))?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err(HttpError::new(400, "empty header name"));
        }
        headers.insert(name, value.trim().to_string());
    }
    if headers.contains_key("transfer-encoding") {
        return Err(HttpError::new(
            400,
            "chunked request bodies are not supported",
        ));
    }
    let content_length = match headers.get("content-length") {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| HttpError::new(400, "invalid Content-Length"))?,
        None => 0,
    };
    if content_length > MAX_REQUEST_BODY_BYTES {
        return Err(HttpError::new(413, "request body is too large"));
    }
    let body_start = header_end + 4;
    let already = buffer.len().saturating_sub(body_start);
    if already > content_length {
        return Err(HttpError::new(400, "request body exceeds Content-Length"));
    }
    let mut body = buffer[body_start..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let mut chunk = vec![0u8; remaining.min(8_192)];
        let read = tokio::time::timeout(HTTP_READ_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| HttpError::new(408, "timed out while reading request body"))?
            .map_err(|error| {
                HttpError::new(400, format!("failed to read request body: {error}"))
            })?;
        if read == 0 {
            return Err(HttpError::new(400, "request body ended early"));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Ok(HttpRequest {
        method,
        path: path.to_string(),
        query: query.to_string(),
        headers,
        body,
    })
}

fn bearer_token(headers: &BTreeMap<String, String>) -> Option<&str> {
    let value = headers.get("authorization")?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

fn query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then_some(value)
    })
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &HttpRequest) -> Result<T, StrikeError> {
    serde_json::from_slice(&request.body)
        .map_err(|error| StrikeError::Control(format!("invalid JSON request body: {error}")))
}

async fn write_json_response(stream: &mut TcpStream, status: u16, body: &Value) {
    let payload = serde_json::to_vec(body)
        .unwrap_or_else(|_| b"{\"error\":\"response encoding failed\"}".to_vec());
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&payload).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

fn status_for_error(error: &StrikeError) -> u16 {
    match error {
        StrikeError::InvalidToken => 401,
        StrikeError::SessionUnavailable => 410,
        StrikeError::InvalidInput(_) | StrikeError::Control(_) | StrikeError::Json(_) => 400,
        _ => 500,
    }
}

#[derive(Debug, Deserialize)]
struct RegisterBody {
    operator: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    ttl_secs: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct TaskBody {
    session_id: String,
    action: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    parameters: Value,
}

#[derive(Debug, Default, Deserialize)]
struct PollBody {
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CompleteBody {
    task_id: String,
    status: CompletionStatus,
    #[serde(default)]
    output: Option<String>,
}

async fn serve_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    broker: Arc<BeaconBroker>,
) -> Result<(), StrikeError> {
    let remote = peer.to_string();
    let request = match read_request(&mut stream).await {
        Ok(request) => request,
        Err(error) => {
            write_json_response(
                &mut stream,
                error.status,
                &json!({"error": error.message, "status": error.status}),
            )
            .await;
            return Ok(());
        }
    };

    let (status, body) = dispatch(&request, &remote, &broker).await;
    write_json_response(&mut stream, status, &body).await;
    Ok(())
}

fn unauthorized(broker: &BeaconBroker, remote: &str, path: &str, detail: &str) -> (u16, Value) {
    broker.record_audit(
        "auth.failed",
        None,
        None,
        remote,
        format!("path={path} {detail}"),
    );
    (
        401,
        json!({"error": "invalid or missing bearer token", "status": 401}),
    )
}

async fn dispatch(request: &HttpRequest, remote: &str, broker: &BeaconBroker) -> (u16, Value) {
    let known_paths = [
        "/healthz",
        "/v1/register",
        "/v1/tasks",
        "/v1/sessions",
        "/v1/audit",
        "/v1/poll",
        "/v1/complete",
    ];
    if !known_paths.contains(&request.path.as_str()) {
        return (
            404,
            json!({"error": "not found", "path": request.path, "status": 404}),
        );
    }

    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/healthz") => (
            200,
            json!({
                "status": "ok",
                "service": "qat-strike-control",
                "sessions": broker.sessions().len(),
            }),
        ),
        ("POST", "/v1/register") => {
            let Some(token) = bearer_token(&request.headers) else {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "missing operator bearer token",
                );
            };
            if !broker.check_operator(token) {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "operator bearer token rejected",
                );
            }
            let payload: RegisterBody = match json_body(request) {
                Ok(payload) => payload,
                Err(error) => return (400, json!({"error": error.to_string(), "status": 400})),
            };
            let ttl_secs = payload.ttl_secs.unwrap_or(600);
            match broker.register_session(
                &payload.operator,
                payload.label.as_deref(),
                ttl_secs,
                remote,
            ) {
                Ok(registered) => (201, json!(registered)),
                Err(error) => (
                    status_for_error(&error),
                    json!({"error": error.to_string(), "status": status_for_error(&error)}),
                ),
            }
        }
        ("POST", "/v1/tasks") => {
            let Some(token) = bearer_token(&request.headers) else {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "missing operator bearer token",
                );
            };
            if !broker.check_operator(token) {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "operator bearer token rejected",
                );
            }
            let payload: TaskBody = match json_body(request) {
                Ok(payload) => payload,
                Err(error) => return (400, json!({"error": error.to_string(), "status": 400})),
            };
            match broker.enqueue_task(
                &payload.session_id,
                &payload.action,
                payload.target.as_deref(),
                payload.parameters,
                remote,
            ) {
                Ok(task) => (201, json!(task)),
                Err(error) => {
                    let status = status_for_error(&error);
                    (
                        status,
                        json!({"error": error.to_string(), "status": status}),
                    )
                }
            }
        }
        ("GET", "/v1/sessions") => {
            let Some(token) = bearer_token(&request.headers) else {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "missing operator bearer token",
                );
            };
            if !broker.check_operator(token) {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "operator bearer token rejected",
                );
            }
            (200, json!({"sessions": broker.sessions()}))
        }
        ("GET", "/v1/tasks") => {
            let Some(token) = bearer_token(&request.headers) else {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "missing operator bearer token",
                );
            };
            if !broker.check_operator(token) {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "operator bearer token rejected",
                );
            }
            let Some(session_id) = query_param(&request.query, "session_id") else {
                return (
                    400,
                    json!({"error": "query parameter `session_id` is required", "status": 400}),
                );
            };
            (200, json!({"tasks": broker.tasks(session_id)}))
        }
        ("GET", "/v1/audit") => {
            let Some(token) = bearer_token(&request.headers) else {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "missing operator bearer token",
                );
            };
            if !broker.check_operator(token) {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "operator bearer token rejected",
                );
            }
            let limit = query_param(&request.query, "limit")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(200)
                .clamp(1, 1_000);
            (200, json!({"audit": broker.audit_tail(limit)}))
        }
        ("POST", "/v1/poll") => {
            let Some(token) = bearer_token(&request.headers) else {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "missing session bearer token",
                );
            };
            let Some(session) = broker.session_for_token(token) else {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "session bearer token rejected",
                );
            };
            let body: PollBody = if request.body.is_empty() {
                PollBody::default()
            } else {
                match json_body(request) {
                    Ok(body) => body,
                    Err(error) => return (400, json!({"error": error.to_string(), "status": 400})),
                }
            };
            if let Some(requested) = body.session_id.as_deref() {
                if requested != session.session_id {
                    broker.record_audit(
                        "auth.failed",
                        Some(&session.operator),
                        Some(&session.session_id),
                        remote,
                        format!("path={} session mismatch", request.path),
                    );
                    return (
                        403,
                        json!({"error": "session_id does not match bearer token", "status": 403}),
                    );
                }
            }
            match broker.poll(token, remote) {
                Ok(response) => (200, json!(response)),
                Err(error) => {
                    let status = status_for_error(&error);
                    (
                        status,
                        json!({"error": error.to_string(), "status": status}),
                    )
                }
            }
        }
        ("POST", "/v1/complete") => {
            let Some(token) = bearer_token(&request.headers) else {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "missing session bearer token",
                );
            };
            if broker.session_for_token(token).is_none() {
                return unauthorized(
                    broker,
                    remote,
                    &request.path,
                    "session bearer token rejected",
                );
            }
            let payload: CompleteBody = match json_body(request) {
                Ok(payload) => payload,
                Err(error) => return (400, json!({"error": error.to_string(), "status": 400})),
            };
            match broker.complete(
                token,
                &payload.task_id,
                payload.status,
                payload.output.as_deref().unwrap_or(""),
                remote,
            ) {
                Ok(completion) => (200, json!(completion)),
                Err(error) => {
                    let status = status_for_error(&error);
                    (
                        status,
                        json!({"error": error.to_string(), "status": status}),
                    )
                }
            }
        }
        _ => (
            405,
            json!({"error": "method not allowed for this path", "status": 405}),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn broker() -> BeaconBroker {
        BeaconBroker::new("operator-token-for-unit-tests-0123456789").expect("broker")
    }

    #[test]
    fn broker_requires_valid_bearer_and_tracks_completion() {
        let broker = broker();
        assert!(broker.check_operator("operator-token-for-unit-tests-0123456789"));
        assert!(!broker.check_operator("wrong"));
        let registered = broker
            .register_session("analyst", Some("unit"), 600, "127.0.0.1:1")
            .expect("register");
        assert_eq!(registered.session.session_id, registered.session.session_id);
        assert_eq!(registered.session_token.len(), 64);
        let session = broker
            .session_for_token(&registered.session_token)
            .expect("token resolves");
        assert_eq!(session.operator, "analyst");

        let task = broker
            .enqueue_task(
                &registered.session.session_id,
                "recon.request",
                Some("127.0.0.1"),
                json!({"ports": [80]}),
                "127.0.0.1:2",
            )
            .expect("enqueue");
        assert_eq!(task.state, TaskState::Queued);

        let polled = broker
            .poll(&registered.session_token, "127.0.0.1:3")
            .expect("poll");
        assert_eq!(polled.tasks.len(), 1);
        assert_eq!(polled.tasks[0].state, TaskState::Delivered);

        let completion = broker
            .complete(
                &registered.session_token,
                &task.task_id,
                CompletionStatus::Completed,
                "done",
                "127.0.0.1:4",
            )
            .expect("complete");
        assert_eq!(completion.status, CompletionStatus::Completed);
        assert_eq!(
            broker.task(&task.task_id).expect("task").state,
            TaskState::Completed
        );
        assert!(broker
            .audit()
            .iter()
            .any(|entry| entry.event == "task.completed"));
        assert!(broker
            .complete(
                &registered.session_token,
                &task.task_id,
                CompletionStatus::Completed,
                "done",
                "127.0.0.1:4"
            )
            .is_ok());
    }

    #[test]
    fn invalid_actions_and_unknown_tokens_are_rejected() {
        let broker = broker();
        assert!(broker.poll("not-a-token", "127.0.0.1:1").is_err());
        let registered = broker
            .register_session("analyst", None, 60, "127.0.0.1:1")
            .expect("register");
        let rejected = broker.enqueue_task(
            &registered.session.session_id,
            "shell.exec",
            None,
            json!({}),
            "127.0.0.1:1",
        );
        assert!(rejected.is_err());
        let rejected = broker.enqueue_task(
            &registered.session.session_id,
            "recon.request",
            None,
            json!({}),
            "127.0.0.1:1",
        );
        assert!(rejected.is_ok());
    }

    #[test]
    fn audit_ring_and_helpers_behave() {
        let broker = broker();
        broker.record_audit("probe", None, None, "127.0.0.1:1", "one");
        broker.record_audit("probe", None, None, "127.0.0.1:1", "two");
        let audit = broker.audit_tail(1);
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].detail, "two");
        assert_eq!(audit[0].sequence, 2);
        assert!(query_param("limit=5&x=1", "limit") == Some("5"));
        assert!(query_param("x=1", "limit").is_none());
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
