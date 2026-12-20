//! Runtime-bound HUD facade.
//!
//! The standalone functions and state machines in this crate do not need the
//! shared QAT runtime. [`HudEngine`] adds the Wave 2 engine binding: it holds
//! the `Arc<QatRuntime>` and publishes HUD telemetry on the local bus
//! (`qat.hud.state`, `qat.hud.killswitch`, `qat.hud.capture`, `qat.hud.uia`).
//!
//! Capture payloads carry metadata and the SHA-256 digest only — never raw
//! screen pixels. UIA payloads are the already-redacted [`UiaSnapshot`] DTO.

use std::sync::Arc;

use qat_core_lib::QatRuntime;
use serde_json::json;

use crate::{
    capture_primary, capture_uia_tree, CaptureFrame, HudError, HudState, KillSwitchEvent,
    UiaSnapshot,
};

/// HUD operations bound to the shared QAT runtime.
#[derive(Clone)]
pub struct HudEngine {
    runtime: Arc<QatRuntime>,
}

impl HudEngine {
    /// Bind a HUD engine to the process-wide runtime.
    pub fn new(runtime: Arc<QatRuntime>) -> Self {
        Self { runtime }
    }

    /// The runtime this engine publishes through.
    pub fn runtime(&self) -> &Arc<QatRuntime> {
        &self.runtime
    }

    /// Publish the operator-visible HUD state on `qat.hud.state`.
    pub fn publish_state(&self, state: HudState) -> Result<u64, HudError> {
        let payload = json!({
            "state": state.as_str(),
            "label": state.label(),
        });
        self.publish("qat.hud.state", &payload)
    }

    /// Publish a completed double-Esc event on `qat.hud.killswitch`.
    pub fn publish_kill(&self, event: &KillSwitchEvent) -> Result<u64, HudError> {
        self.publish("qat.hud.killswitch", event)
    }

    /// Publish capture metadata and the frame digest on `qat.hud.capture`.
    ///
    /// The raw BGRA pixels stay local; only geometry, timestamp and SHA-256
    /// cross the bus.
    pub fn publish_capture(&self, frame: &CaptureFrame) -> Result<u64, HudError> {
        let payload = json!({
            "sha256": frame.sha256_hex(),
            "width": frame.width,
            "height": frame.height,
            "stride": frame.stride,
            "captured_at_us": frame.captured_at_us,
            "bytes": frame.bgra.len(),
        });
        self.publish("qat.hud.capture", &payload)
    }

    /// Publish a redacted UIA snapshot on `qat.hud.uia`.
    pub fn publish_uia(&self, snapshot: &UiaSnapshot) -> Result<u64, HudError> {
        self.publish("qat.hud.uia", snapshot)
    }

    /// Capture the primary screen and publish its metadata/digest.
    pub fn capture_and_publish(&self) -> Result<CaptureFrame, HudError> {
        let frame = capture_primary()?;
        self.publish_capture(&frame)?;
        Ok(frame)
    }

    /// Snapshot the foreground UI Automation tree and publish it.
    pub fn uia_and_publish(&self, max_nodes: usize) -> Result<UiaSnapshot, HudError> {
        let snapshot = capture_uia_tree(max_nodes)?;
        self.publish_uia(&snapshot)?;
        Ok(snapshot)
    }

    fn publish<T: serde::Serialize>(&self, topic: &str, payload: &T) -> Result<u64, HudError> {
        self.runtime
            .record_event(topic, payload)
            .map_err(|error| HudError::Runtime(format!("{topic}: {error}")))
    }
}

impl std::fmt::Debug for HudEngine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HudEngine")
            .field("data_dir", &self.runtime.data_dir)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qat_core_lib::mesh::decode_frame;

    /// Serialize the engine tests: they toggle `QAT_FORCE_LOCAL` for the open.
    fn runtime_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn local_runtime() -> (tempfile::TempDir, Arc<QatRuntime>) {
        std::env::set_var("QAT_FORCE_LOCAL", "1");
        let directory = tempfile::tempdir().expect("tempdir");
        let runtime = QatRuntime::open(directory.path()).expect("runtime opens");
        (directory, Arc::new(runtime))
    }

    fn next_payload(
        receiver: &mut tokio::sync::broadcast::Receiver<bytes::Bytes>,
    ) -> (String, serde_json::Value) {
        let raw = receiver.try_recv().expect("broadcast frame");
        let frame = decode_frame(&raw).expect("mesh frame decodes");
        let payload = serde_json::from_slice(&frame.payload).expect("json payload");
        (frame.topic, payload)
    }

    #[test]
    fn state_and_kill_events_reach_the_bus() {
        let _guard = runtime_lock();
        let (_directory, runtime) = local_runtime();
        let mut subscriber = runtime.bus.subscribe();
        let engine = HudEngine::new(Arc::clone(&runtime));

        let sequence = engine
            .publish_state(HudState::Awaiting)
            .expect("publish state");
        assert!(sequence >= 1);
        let (topic, payload) = next_payload(&mut subscriber);
        assert_eq!(topic, "qat.hud.state");
        assert_eq!(payload["state"], "awaiting");
        assert_eq!(payload["label"], "AWAITING YOU");

        let event = KillSwitchEvent {
            generation: 1,
            at_ms: 900,
            window_ms: 900,
        };
        engine.publish_kill(&event).expect("publish kill");
        let (topic, payload) = next_payload(&mut subscriber);
        assert_eq!(topic, "qat.hud.killswitch");
        assert_eq!(payload["generation"], 1);
        assert_eq!(payload["window_ms"], 900);

        std::env::remove_var("QAT_FORCE_LOCAL");
    }

    #[test]
    fn capture_publication_carries_the_digest_but_not_pixels() {
        let _guard = runtime_lock();
        let (_directory, runtime) = local_runtime();
        let mut subscriber = runtime.bus.subscribe();
        let engine = HudEngine::new(Arc::clone(&runtime));
        let frame = CaptureFrame {
            width: 2,
            height: 1,
            stride: 8,
            captured_at_us: 42,
            bgra: vec![1, 2, 3, 255, 4, 5, 6, 255],
        };
        engine.publish_capture(&frame).expect("publish capture");
        let (topic, payload) = next_payload(&mut subscriber);
        assert_eq!(topic, "qat.hud.capture");
        assert_eq!(payload["sha256"], frame.sha256_hex());
        assert_eq!(payload["width"], 2);
        assert_eq!(payload["height"], 1);
        assert_eq!(payload["bytes"], 8);
        assert!(payload.get("bgra").is_none(), "pixels must stay local");
        std::env::remove_var("QAT_FORCE_LOCAL");
    }

    #[test]
    fn uia_snapshot_is_published_already_redacted() {
        let _guard = runtime_lock();
        let (_directory, runtime) = local_runtime();
        let mut subscriber = runtime.bus.subscribe();
        let engine = HudEngine::new(Arc::clone(&runtime));
        let snapshot = UiaSnapshot {
            foreground_title: "QAT".to_string(),
            elements: vec![crate::UiaElement {
                role: "field".to_string(),
                name: "Password".to_string(),
                automation_id: "pwd".to_string(),
                value: None,
                bounds: [1, 2, 3, 4],
                enabled: true,
                focused: true,
                is_password: true,
            }],
            truncated: false,
        };
        engine.publish_uia(&snapshot).expect("publish uia");
        let (topic, payload) = next_payload(&mut subscriber);
        assert_eq!(topic, "qat.hud.uia");
        assert_eq!(payload["elements"][0]["is_password"], true);
        assert!(payload["elements"][0]["value"].is_null());
        assert_eq!(payload["foreground_title"], "QAT");
        std::env::remove_var("QAT_FORCE_LOCAL");
    }
}
