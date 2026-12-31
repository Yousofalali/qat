//! The double-Esc kill switch: a pure timing machine plus a real low-level
//! Windows keyboard hook on a dedicated message-loop thread.
//!
//! Two Escape key-downs within [`DOUBLE_ESC_WINDOW_MS`] (900 ms) increment the
//! generation and set the trigger flag. Auto-repeat from one held Escape is
//! filtered in the hook by tracking the key-down/up edge, and the hook is
//! installed only for the lifetime of [`KillSwitchHandle`].

use serde::{Deserialize, Serialize};

#[cfg(not(windows))]
use crate::HudError;

/// Window within which the second Escape must arrive.
pub const DOUBLE_ESC_WINDOW_MS: u64 = 900;
/// Windows virtual-key code for Escape (`VK_ESCAPE`).
pub const VK_ESCAPE_CODE: u32 = 0x1B;

/// Emitted when the second Escape completes the double-tap gesture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchEvent {
    /// Monotonic trigger generation after this event (starts at 1).
    pub generation: u64,
    /// Timestamp of the triggering key-down, in the same clock the machine was fed.
    pub at_ms: u64,
    /// The configured double-tap window.
    pub window_ms: u64,
}

/// Pure double-Esc detector. Feed it key-down events (virtual-key code and a
/// millisecond timestamp from any monotonic clock) and it returns an event only
/// when the gesture completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchMachine {
    window_ms: u64,
    armed_at_ms: Option<u64>,
    generation: u64,
    triggered: bool,
}

impl Default for KillSwitchMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl KillSwitchMachine {
    /// The production machine: 900 ms window.
    pub fn new() -> Self {
        Self::with_window(DOUBLE_ESC_WINDOW_MS)
    }

    /// A machine with an explicit window (useful for timing tests).
    pub fn with_window(window_ms: u64) -> Self {
        Self {
            window_ms,
            armed_at_ms: None,
            generation: 0,
            triggered: false,
        }
    }

    /// Configured double-tap window in milliseconds.
    pub fn window_ms(&self) -> u64 {
        self.window_ms
    }

    /// True after the first Escape and before the window expires or the second
    /// Escape arrives.
    pub fn armed(&self) -> bool {
        self.armed_at_ms.is_some()
    }

    /// Trigger generation; increments once per completed double-Escape.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// True once a double-Escape has fired; cleared by [`KillSwitchMachine::reset`].
    pub fn triggered(&self) -> bool {
        self.triggered
    }

    /// Timestamp of the first Escape currently arming the gesture.
    pub fn armed_at_ms(&self) -> Option<u64> {
        self.armed_at_ms
    }

    /// Feed one key-down. Non-Escape keys are ignored. Returns an event only
    /// when the second Escape arrives within the configured window.
    ///
    /// A second Escape outside the window, or with a backwards timestamp,
    /// starts a new gesture from that press instead of triggering. The clock is
    /// caller-supplied; the machine never reads the system clock.
    pub fn feed_key(&mut self, vk: u32, timestamp_ms: u64) -> Option<KillSwitchEvent> {
        if vk != VK_ESCAPE_CODE {
            return None;
        }
        match self.armed_at_ms {
            Some(first) if timestamp_ms >= first && timestamp_ms - first <= self.window_ms => {
                self.armed_at_ms = None;
                self.generation = self.generation.saturating_add(1);
                self.triggered = true;
                Some(KillSwitchEvent {
                    generation: self.generation,
                    at_ms: timestamp_ms,
                    window_ms: self.window_ms,
                })
            }
            _ => {
                // First tap, an expired first tap, or a backwards clock: this
                // press becomes the new first Escape of the gesture.
                self.armed_at_ms = Some(timestamp_ms);
                None
            }
        }
    }

    /// Disarm the gesture and clear the trigger flag. The generation counter is
    /// monotonic and is deliberately not reset.
    pub fn reset(&mut self) {
        self.armed_at_ms = None;
        self.triggered = false;
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::mpsc::{self, SyncSender};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Instant;

    use windows::Win32::Foundation::{HINSTANCE, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE;
    use windows::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, DispatchMessageW, GetMessageW, PeekMessageW, PostThreadMessageW,
        SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx, KBDLLHOOKSTRUCT, MSG,
        PM_NOREMOVE, WH_KEYBOARD_LL, WM_KEYDOWN, WM_KEYUP, WM_QUIT, WM_SYSKEYDOWN, WM_SYSKEYUP,
    };

    use super::{KillSwitchMachine, VK_ESCAPE_CODE};
    use crate::HudError;

    thread_local! {
        static HOOK_SHARED: RefCell<Option<Arc<HookShared>>> = const { RefCell::new(None) };
    }

    struct HookShared {
        machine: Mutex<KillSwitchMachine>,
        escape_down: AtomicBool,
        epoch: Instant,
    }

    impl HookShared {
        fn new() -> Self {
            Self {
                machine: Mutex::new(KillSwitchMachine::new()),
                escape_down: AtomicBool::new(false),
                epoch: Instant::now(),
            }
        }

        fn now_ms(&self) -> u64 {
            self.epoch.elapsed().as_millis() as u64
        }

        fn lock_machine(&self) -> std::sync::MutexGuard<'_, KillSwitchMachine> {
            self.machine
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        }
    }

    /// Handle to an installed `WH_KEYBOARD_LL` hook.
    ///
    /// The hook lives on its own message-loop thread. Dropping the handle (or
    /// calling [`KillSwitchHandle::uninstall`]) posts `WM_QUIT` to that thread,
    /// joins it, and unhooks on the installing thread.
    pub struct KillSwitchHandle {
        shared: Arc<HookShared>,
        thread: Mutex<Option<JoinHandle<()>>>,
        thread_id: AtomicU32,
    }

    // SAFETY: the handle only owns a join handle, atomics and an `Arc` of
    // mutex/atomic state; the Win32 hook itself is owned by the worker thread.
    unsafe impl Send for KillSwitchHandle {}
    unsafe impl Sync for KillSwitchHandle {}

    impl KillSwitchHandle {
        /// Install a real `WH_KEYBOARD_LL` hook on a dedicated message-loop
        /// thread. Returns only after the hook is installed and the thread's
        /// message queue exists.
        pub fn install() -> Result<Self, HudError> {
            let shared = Arc::new(HookShared::new());
            let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<u32, String>>(1);
            let thread_shared = Arc::clone(&shared);
            let join = std::thread::Builder::new()
                .name("qat-hud-killswitch".to_string())
                .spawn(move || hook_thread(thread_shared, ready_tx))
                .map_err(|error| {
                    HudError::KillSwitch(format!("could not spawn hook thread: {error}"))
                })?;
            match ready_rx.recv() {
                Ok(Ok(thread_id)) => Ok(Self {
                    shared,
                    thread: Mutex::new(Some(join)),
                    thread_id: AtomicU32::new(thread_id),
                }),
                Ok(Err(message)) => {
                    let _ = join.join();
                    Err(HudError::KillSwitch(message))
                }
                Err(error) => {
                    let _ = join.join();
                    Err(HudError::KillSwitch(format!(
                        "hook thread exited before reporting readiness: {error}"
                    )))
                }
            }
        }

        /// Monotonic trigger generation (increments once per double-Escape).
        pub fn generation(&self) -> u64 {
            self.shared.lock_machine().generation()
        }

        /// True once a double-Escape has fired and until [`Self::reset`].
        pub fn triggered(&self) -> bool {
            self.shared.lock_machine().triggered()
        }

        /// True after the first Escape of the current gesture.
        pub fn armed(&self) -> bool {
            self.shared.lock_machine().armed()
        }

        /// Disarm the gesture and clear the trigger flag; the generation is
        /// monotonic and is not reset.
        pub fn reset(&self) {
            self.shared.lock_machine().reset();
            self.shared.escape_down.store(false, Ordering::SeqCst);
        }

        /// Remove the hook and join its thread. Idempotent; safe to call from a
        /// `Drop` implementation and from any thread.
        pub fn uninstall(&self) -> Result<(), HudError> {
            let join = {
                let mut guard = self
                    .thread
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.take()
            };
            let Some(join) = join else {
                return Ok(());
            };
            let thread_id = self.thread_id.swap(0, Ordering::SeqCst);
            if thread_id != 0 {
                // The thread created its message queue before publishing its id.
                unsafe {
                    let _ = PostThreadMessageW(thread_id, WM_QUIT, WPARAM(0), LPARAM(0));
                }
            }
            match join.join() {
                Ok(()) => Ok(()),
                Err(_) => Err(HudError::KillSwitch(
                    "hook thread panicked during uninstall".to_string(),
                )),
            }
        }
    }

    impl Drop for KillSwitchHandle {
        fn drop(&mut self) {
            let _ = self.uninstall();
        }
    }

    fn hook_thread(shared: Arc<HookShared>, ready: SyncSender<Result<u32, String>>) {
        unsafe {
            let module = match GetModuleHandleW(None) {
                Ok(module) => module,
                Err(error) => {
                    let _ = ready.send(Err(format!("GetModuleHandleW failed: {error}")));
                    return;
                }
            };
            HOOK_SHARED.with(|cell| *cell.borrow_mut() = Some(Arc::clone(&shared)));
            let hook = match SetWindowsHookExW(
                WH_KEYBOARD_LL,
                Some(keyboard_hook_proc),
                Some(HINSTANCE::from(module)),
                0,
            ) {
                Ok(hook) => hook,
                Err(error) => {
                    HOOK_SHARED.with(|cell| *cell.borrow_mut() = None);
                    let _ = ready.send(Err(format!(
                        "SetWindowsHookExW(WH_KEYBOARD_LL) failed: {error}"
                    )));
                    return;
                }
            };
            // Create this thread's message queue before anyone can post to it.
            let mut message = MSG::default();
            let _ = PeekMessageW(&mut message, None, 0, 0, PM_NOREMOVE);
            let thread_id = GetCurrentThreadId();
            if ready.send(Ok(thread_id)).is_err() {
                let _ = UnhookWindowsHookEx(hook);
                HOOK_SHARED.with(|cell| *cell.borrow_mut() = None);
                return;
            }
            loop {
                let result = GetMessageW(&mut message, None, 0, 0);
                if result.0 == 0 || result.0 == -1 {
                    break;
                }
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            let _ = UnhookWindowsHookEx(hook);
            HOOK_SHARED.with(|cell| *cell.borrow_mut() = None);
        }
    }

    unsafe extern "system" fn keyboard_hook_proc(
        code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if code >= 0 {
            let shared = HOOK_SHARED.with(|cell| cell.borrow().clone());
            if let Some(shared) = shared {
                let keyboard = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
                if keyboard.vkCode == VK_ESCAPE_CODE {
                    let message = wparam.0 as u32;
                    let down = message == WM_KEYDOWN || message == WM_SYSKEYDOWN;
                    let up = message == WM_KEYUP || message == WM_SYSKEYUP;
                    if down {
                        // Auto-repeat from a held Escape produces repeated
                        // key-downs; only the first edge counts as one tap.
                        if !shared.escape_down.swap(true, Ordering::SeqCst) {
                            let timestamp = shared.now_ms();
                            let _ = shared
                                .lock_machine()
                                .feed_key(VK_ESCAPE.0 as u32, timestamp);
                        }
                    } else if up {
                        shared.escape_down.store(false, Ordering::SeqCst);
                    }
                }
            }
        }
        unsafe { CallNextHookEx(None, code, wparam, lparam) }
    }
}

#[cfg(windows)]
pub use windows_impl::KillSwitchHandle;

#[cfg(not(windows))]
/// Non-Windows stand-in: installation fails closed with [`HudError::Unsupported`].
#[allow(dead_code)]
pub struct KillSwitchHandle {
    _private: (),
}

#[cfg(not(windows))]
impl KillSwitchHandle {
    /// Windows only.
    pub fn install() -> Result<Self, HudError> {
        Err(HudError::Unsupported(
            "WH_KEYBOARD_LL hook installation requires Windows".to_string(),
        ))
    }

    /// Always zero on non-Windows.
    pub fn generation(&self) -> u64 {
        0
    }

    /// Always false on non-Windows.
    pub fn triggered(&self) -> bool {
        false
    }

    /// Always false on non-Windows.
    pub fn armed(&self) -> bool {
        false
    }

    /// No-op on non-Windows.
    pub fn reset(&self) {}

    /// No-op on non-Windows.
    pub fn uninstall(&self) -> Result<(), HudError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_escape_arms_but_does_not_trigger() {
        let mut machine = KillSwitchMachine::new();
        assert!(!machine.armed());
        assert_eq!(machine.feed_key(VK_ESCAPE_CODE, 1_000), None);
        assert!(machine.armed());
        assert!(!machine.triggered());
        assert_eq!(machine.generation(), 0);
    }

    #[test]
    fn two_escapes_inside_window_trigger_once() {
        let mut machine = KillSwitchMachine::new();
        assert_eq!(machine.feed_key(VK_ESCAPE_CODE, 10_000), None);
        let event = machine
            .feed_key(VK_ESCAPE_CODE, 10_899)
            .expect("second escape inside 900 ms triggers");
        assert_eq!(event.generation, 1);
        assert_eq!(event.at_ms, 10_899);
        assert_eq!(event.window_ms, DOUBLE_ESC_WINDOW_MS);
        assert!(machine.triggered());
        assert!(!machine.armed());
        assert_eq!(machine.generation(), 1);
    }

    #[test]
    fn boundary_is_inclusive_at_exactly_the_window() {
        let mut machine = KillSwitchMachine::new();
        assert_eq!(machine.feed_key(VK_ESCAPE_CODE, 0), None);
        let event = machine
            .feed_key(VK_ESCAPE_CODE, DOUBLE_ESC_WINDOW_MS)
            .expect("exactly 900 ms is inside the window");
        assert_eq!(event.generation, 1);
    }

    #[test]
    fn second_escape_one_millisecond_late_rearms_instead_of_triggering() {
        let mut machine = KillSwitchMachine::new();
        assert_eq!(machine.feed_key(VK_ESCAPE_CODE, 0), None);
        assert_eq!(
            machine.feed_key(VK_ESCAPE_CODE, DOUBLE_ESC_WINDOW_MS + 1),
            None
        );
        assert!(!machine.triggered());
        assert!(machine.armed());
        assert_eq!(machine.armed_at_ms(), Some(DOUBLE_ESC_WINDOW_MS + 1));
        let event = machine
            .feed_key(VK_ESCAPE_CODE, DOUBLE_ESC_WINDOW_MS + 500)
            .expect("the late press began a fresh gesture");
        assert_eq!(event.generation, 1);
    }

    #[test]
    fn other_keys_are_ignored_and_do_not_disarm() {
        let mut machine = KillSwitchMachine::new();
        assert_eq!(machine.feed_key(VK_ESCAPE_CODE, 100), None);
        assert_eq!(machine.feed_key(0x41, 150), None); // 'A'
        assert_eq!(machine.feed_key(0x0D, 160), None); // Enter
        assert!(machine.armed());
        assert!(machine.feed_key(VK_ESCAPE_CODE, 250).is_some());
    }

    #[test]
    fn released_gesture_needs_two_fresh_taps() {
        let mut machine = KillSwitchMachine::new();
        assert!(machine.feed_key(VK_ESCAPE_CODE, 0).is_none());
        assert!(machine.feed_key(VK_ESCAPE_CODE, 100).is_some());
        // The trigger flag is sticky until `reset`; a new first tap only arms.
        assert!(machine.triggered());
        assert!(machine.feed_key(VK_ESCAPE_CODE, 200).is_none());
        assert!(machine.armed());
        assert!(!machine.armed_at_ms().is_some_and(|first| first < 200));
        assert!(machine.feed_key(VK_ESCAPE_CODE, 300).is_some());
        assert_eq!(machine.generation(), 2);
    }

    #[test]
    fn reset_disarms_and_clears_trigger_but_keeps_generation() {
        let mut machine = KillSwitchMachine::new();
        assert!(machine.feed_key(VK_ESCAPE_CODE, 0).is_none());
        assert!(machine.feed_key(VK_ESCAPE_CODE, 50).is_some());
        machine.reset();
        assert!(!machine.triggered());
        assert!(!machine.armed());
        assert_eq!(machine.generation(), 1);
        assert!(machine.feed_key(VK_ESCAPE_CODE, 400).is_none());
        assert!(machine.feed_key(VK_ESCAPE_CODE, 450).is_some());
        assert_eq!(machine.generation(), 2);
    }

    #[test]
    fn backwards_timestamps_start_a_new_gesture() {
        let mut machine = KillSwitchMachine::new();
        assert!(machine.feed_key(VK_ESCAPE_CODE, 5_000).is_none());
        assert!(machine.feed_key(VK_ESCAPE_CODE, 4_000).is_none());
        assert!(machine.armed());
        assert!(machine.feed_key(VK_ESCAPE_CODE, 4_500).is_some());
    }

    #[test]
    fn custom_window_is_honoured() {
        let mut machine = KillSwitchMachine::with_window(40);
        assert_eq!(machine.window_ms(), 40);
        assert!(machine.feed_key(VK_ESCAPE_CODE, 0).is_none());
        assert!(machine.feed_key(VK_ESCAPE_CODE, 41).is_none());
        assert!(machine.feed_key(VK_ESCAPE_CODE, 70).is_some());
    }

    #[test]
    fn event_serializes_as_json() {
        let mut machine = KillSwitchMachine::new();
        assert!(machine.feed_key(VK_ESCAPE_CODE, 10).is_none());
        let event = machine.feed_key(VK_ESCAPE_CODE, 20).expect("trigger");
        let json = serde_json::to_string(&event).expect("serialize");
        let back: KillSwitchEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, event);
    }
}
