//! What the operator sees: the nine-state HUD model and its aggregation rule.
//!
//! Ported from jarvis's `JarvisState` and `aggregateState`: a pending decision
//! outranks live work, live work outranks setup, and everything else (including
//! per-run `success`/`error` and link state) is ambient and never masks the
//! active run. The human-facing words are the HUD labels from the same source.

use serde::{Deserialize, Serialize};

/// The single source of truth for what the HUD is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HudState {
    /// Ready, nothing running.
    #[default]
    Idle,
    /// Wake word or hotkey: the reactor follows the microphone level.
    Listening,
    /// Speech is being turned into text.
    Transcribing,
    /// A transcript exists and the run is being created.
    Processing,
    /// A run is live and tools are firing.
    Working,
    /// The agent stopped mid-task and wants a decision.
    Awaiting,
    /// The run finished cleanly.
    Success,
    /// The run failed, or a connection did.
    Error,
    /// The link to the engine is gone.
    Disconnected,
}

impl HudState {
    /// Short, plain, uppercase word under the reactor.
    pub fn label(&self) -> &'static str {
        match self {
            HudState::Idle => "STANDING BY",
            HudState::Listening => "LISTENING",
            HudState::Transcribing => "TRANSCRIBING",
            HudState::Processing => "PROCESSING",
            HudState::Working => "WORKING",
            HudState::Awaiting => "AWAITING YOU",
            HudState::Success => "COMPLETE",
            HudState::Error => "FAULT",
            HudState::Disconnected => "NO LINK",
        }
    }

    /// Stable snake_case machine name (matches the serde representation).
    pub fn as_str(&self) -> &'static str {
        match self {
            HudState::Idle => "idle",
            HudState::Listening => "listening",
            HudState::Transcribing => "transcribing",
            HudState::Processing => "processing",
            HudState::Working => "working",
            HudState::Awaiting => "awaiting",
            HudState::Success => "success",
            HudState::Error => "error",
            HudState::Disconnected => "disconnected",
        }
    }

    /// True while work is in flight in some form (jarvis `isLive`).
    pub fn is_live(&self) -> bool {
        matches!(
            self,
            HudState::Processing | HudState::Working | HudState::Listening | HudState::Transcribing
        )
    }

    /// True while a run is in flight, including stopped on a question
    /// (jarvis `isRunning`).
    pub fn is_running(&self) -> bool {
        matches!(
            self,
            HudState::Processing | HudState::Working | HudState::Awaiting
        )
    }

    /// Aggregate a roster with jarvis's precedence: awaiting > working >
    /// processing > idle. Every other state is ambient and does not outrank
    /// a live run; an empty roster aggregates to [`HudState::Idle`].
    pub fn aggregate_state(states: &[HudState]) -> HudState {
        aggregate_state(states)
    }
}

impl std::fmt::Display for HudState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Aggregate a roster with jarvis's precedence: awaiting > working >
/// processing > idle.
///
/// * any `Awaiting` wins immediately;
/// * otherwise any `Working` wins;
/// * otherwise any `Processing` wins;
/// * otherwise `Idle` (including for an empty slice).
///
/// `Listening`, `Transcribing`, `Success`, `Error` and `Disconnected` are
/// ambient/status states and do not participate in the ordering. This mirrors
/// `aggregateState` in jarvis's `task_run.dart`.
pub fn aggregate_state(states: &[HudState]) -> HudState {
    let mut saw_working = false;
    let mut saw_processing = false;
    for state in states {
        match state {
            HudState::Awaiting => return HudState::Awaiting,
            HudState::Working => saw_working = true,
            HudState::Processing => saw_processing = true,
            _ => {}
        }
    }
    if saw_working {
        HudState::Working
    } else if saw_processing {
        HudState::Processing
    } else {
        HudState::Idle
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_roster_is_idle() {
        assert_eq!(aggregate_state(&[]), HudState::Idle);
    }

    #[test]
    fn awaiting_wins_over_everything() {
        let roster = [
            HudState::Idle,
            HudState::Working,
            HudState::Processing,
            HudState::Awaiting,
            HudState::Error,
        ];
        assert_eq!(aggregate_state(&roster), HudState::Awaiting);
        assert_eq!(HudState::aggregate_state(&roster), HudState::Awaiting);
    }

    #[test]
    fn working_wins_over_processing() {
        let roster = [HudState::Processing, HudState::Working, HudState::Success];
        assert_eq!(aggregate_state(&roster), HudState::Working);
    }

    #[test]
    fn processing_wins_over_idle_and_ambient_states() {
        let roster = [
            HudState::Idle,
            HudState::Listening,
            HudState::Transcribing,
            HudState::Processing,
            HudState::Disconnected,
        ];
        assert_eq!(aggregate_state(&roster), HudState::Processing);
    }

    #[test]
    fn ambient_states_alone_aggregate_to_idle() {
        let roster = [
            HudState::Idle,
            HudState::Success,
            HudState::Error,
            HudState::Disconnected,
        ];
        assert_eq!(aggregate_state(&roster), HudState::Idle);
    }

    #[test]
    fn every_state_has_a_distinct_non_empty_label() {
        let all = [
            HudState::Idle,
            HudState::Listening,
            HudState::Transcribing,
            HudState::Processing,
            HudState::Working,
            HudState::Awaiting,
            HudState::Success,
            HudState::Error,
            HudState::Disconnected,
        ];
        let mut labels: Vec<&str> = all.iter().map(HudState::label).collect();
        assert!(labels.iter().all(|label| !label.is_empty()));
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), all.len());

        let mut names: Vec<&str> = all.iter().map(HudState::as_str).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len());
    }

    #[test]
    fn json_round_trip_uses_snake_case() {
        let state = HudState::Awaiting;
        let json = serde_json::to_string(&state).expect("serialize");
        assert_eq!(json, "\"awaiting\"");
        let back: HudState = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, state);
    }

    #[test]
    fn live_and_running_flags_match_the_jarvis_model() {
        assert!(HudState::Working.is_live());
        assert!(HudState::Awaiting.is_running());
        assert!(!HudState::Awaiting.is_live());
        assert!(!HudState::Success.is_running());
        assert!(!HudState::Idle.is_live());
    }
}
