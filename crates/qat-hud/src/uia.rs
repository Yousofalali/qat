//! UI Automation snapshot of the foreground window.
//!
//! The Windows implementation walks the Control View with one cache request
//! (bounding rectangle, control type, name, automation id, enabled, password,
//! keyboard focus) so each node costs one cross-process round trip instead of
//! many. Field values are read live, only for non-password edit/combo controls,
//! and are clipped to [`MAX_UIA_VALUE_CHARS`]. Password values never leave the
//! API: the read is skipped for `IsPassword` elements, their subtrees are not
//! traversed, and the final value passes through [`redact_password_value`].

use serde::{Deserialize, Serialize};

use crate::HudError;

/// Longest field value returned in an element (matches open-skydive's table).
pub const MAX_UIA_VALUE_CHARS: usize = 200;
/// Longest element name returned.
pub const MAX_UIA_NAME_CHARS: usize = 512;
/// Longest automation id returned.
pub const MAX_UIA_AUTOMATION_ID_CHARS: usize = 256;

/// UIA control-type ids used by the role normalizer.
pub mod control_id {
    /// `UIA_ButtonControlTypeId`.
    pub const BUTTON: i32 = 50_000;
    /// `UIA_CheckBoxControlTypeId`.
    pub const CHECK_BOX: i32 = 50_002;
    /// `UIA_ComboBoxControlTypeId`.
    pub const COMBO_BOX: i32 = 50_003;
    /// `UIA_EditControlTypeId`.
    pub const EDIT: i32 = 50_004;
    /// `UIA_HyperlinkControlTypeId`.
    pub const HYPERLINK: i32 = 50_005;
    /// `UIA_ImageControlTypeId`.
    pub const IMAGE: i32 = 50_006;
    /// `UIA_ListItemControlTypeId`.
    pub const LIST_ITEM: i32 = 50_007;
    /// `UIA_MenuItemControlTypeId`.
    pub const MENU_ITEM: i32 = 50_011;
    /// `UIA_RadioButtonControlTypeId`.
    pub const RADIO_BUTTON: i32 = 50_013;
    /// `UIA_SliderControlTypeId`.
    pub const SLIDER: i32 = 50_015;
    /// `UIA_SpinnerControlTypeId`.
    pub const SPINNER: i32 = 50_016;
    /// `UIA_TabItemControlTypeId`.
    pub const TAB_ITEM: i32 = 50_019;
    /// `UIA_TextControlTypeId`.
    pub const TEXT: i32 = 50_020;
    /// `UIA_TreeItemControlTypeId`.
    pub const TREE_ITEM: i32 = 50_024;
    /// `UIA_DataItemControlTypeId`.
    pub const DATA_ITEM: i32 = 50_029;
    /// `UIA_DocumentControlTypeId`.
    pub const DOCUMENT: i32 = 50_030;
    /// `UIA_SplitButtonControlTypeId`.
    pub const SPLIT_BUTTON: i32 = 50_031;
    /// `UIA_WindowControlTypeId`.
    pub const WINDOW: i32 = 50_032;
}

/// One node of the foreground window's accessibility tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiaElement {
    /// Normalized role (`button`, `field`, `link`, `tab`, `menuitem`, `cell`,
    /// `row`, `checkbox`, `radio`, `combobox`, `slider`, `text`, `image`,
    /// `window`, or `group`).
    pub role: String,
    /// Accessible name.
    pub name: String,
    /// Automation id (may be empty).
    pub automation_id: String,
    /// Current value for edit/combo controls; always `None` for password
    /// fields and for other control types.
    pub value: Option<String>,
    /// Screen bounds `[left, top, width, height]` in physical pixels.
    pub bounds: [i32; 4],
    /// `IsEnabled`.
    pub enabled: bool,
    /// `HasKeyboardFocus`.
    pub focused: bool,
    /// `IsPassword` (the value is redacted even if a provider misbehaves).
    pub is_password: bool,
}

/// Foreground window snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiaSnapshot {
    /// Title bar text of the foreground window (empty when there is none).
    pub foreground_title: String,
    /// Depth-first Control View elements, root included, capped by `max_nodes`.
    pub elements: Vec<UiaElement>,
    /// True when the tree held more nodes than the caller's cap.
    pub truncated: bool,
}

/// Normalize a UIA control-type id into the role vocabulary used by the HUD.
pub fn role_from_control_type_id(control_type: i32) -> &'static str {
    use control_id::*;
    match control_type {
        BUTTON | SPLIT_BUTTON => "button",
        EDIT | DOCUMENT => "field",
        HYPERLINK => "link",
        TAB_ITEM => "tab",
        MENU_ITEM => "menuitem",
        DATA_ITEM => "cell",
        LIST_ITEM | TREE_ITEM => "row",
        CHECK_BOX => "checkbox",
        RADIO_BUTTON => "radio",
        COMBO_BOX => "combobox",
        SLIDER | SPINNER => "slider",
        TEXT => "text",
        IMAGE => "image",
        WINDOW => "window",
        _ => "group",
    }
}

/// Whether the value of this control may be read for the snapshot: edit and
/// combo controls only, never a password field or anything under one.
pub fn should_read_value(control_type: i32, is_password: bool) -> bool {
    !is_password && matches!(control_type, control_id::EDIT | control_id::COMBO_BOX)
}

/// Clip a field value to [`MAX_UIA_VALUE_CHARS`] characters.
pub fn clip_value(value: &str) -> String {
    value.chars().take(MAX_UIA_VALUE_CHARS).collect()
}

/// Final redaction gate for any element value. Password elements always yield
/// `None`; other values are clipped. The Windows reader also skips the read
/// entirely for password elements, so this is defence in depth.
pub fn redact_password_value(is_password: bool, value: Option<&str>) -> Option<String> {
    if is_password {
        None
    } else {
        value.map(clip_value)
    }
}

/// Capture the foreground window's UI Automation tree.
///
/// `max_nodes` is the hard cap on returned elements; when the tree holds more
/// nodes, [`UiaSnapshot::truncated`] is set. Password values are always
/// redacted before they cross this API.
#[cfg(windows)]
pub fn capture_uia_tree(max_nodes: usize) -> Result<UiaSnapshot, HudError> {
    windows_impl::capture(max_nodes)
}

/// UI Automation is implemented on Windows only; other platforms fail closed.
#[cfg(not(windows))]
pub fn capture_uia_tree(_max_nodes: usize) -> Result<UiaSnapshot, HudError> {
    Err(HudError::Unsupported(
        "UI Automation capture requires Windows".to_string(),
    ))
}

/// Probe whether UI Automation can be created and the root element read.
#[cfg(windows)]
pub(crate) fn probe_uia() -> bool {
    windows_impl::probe()
}

#[cfg(not(windows))]
pub(crate) fn probe_uia() -> bool {
    false
}

#[cfg(windows)]
mod windows_impl {
    use uiautomation::core::UICacheRequest;
    use uiautomation::patterns::UIValuePattern;
    use uiautomation::types::{Handle as UiaHandle, UIProperty};
    use uiautomation::{UIAutomation, UIElement};

    use super::{
        redact_password_value, role_from_control_type_id, should_read_value, UiaElement,
        UiaSnapshot, MAX_UIA_AUTOMATION_ID_CHARS, MAX_UIA_NAME_CHARS,
    };
    use crate::HudError;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowTextLengthW, GetWindowTextW,
    };

    fn uia_error(error: uiautomation::Error) -> HudError {
        HudError::Uia(error.to_string())
    }

    /// `UIAutomation::new` initializes COM as MTA; when the calling thread is
    /// already in another apartment, fall back to using the existing COM state.
    fn new_automation() -> Result<UIAutomation, HudError> {
        match UIAutomation::new() {
            Ok(automation) => Ok(automation),
            Err(first) => UIAutomation::new_direct().map_err(|second| {
                HudError::Uia(format!(
                    "COM initialization failed ({first}); direct UIA creation also failed ({second})"
                ))
            }),
        }
    }

    fn build_cache(automation: &UIAutomation) -> Result<UICacheRequest, HudError> {
        let cache = automation.create_cache_request().map_err(uia_error)?;
        let properties = [
            UIProperty::BoundingRectangle,
            UIProperty::ControlType,
            UIProperty::Name,
            UIProperty::AutomationId,
            UIProperty::IsEnabled,
            UIProperty::IsPassword,
            UIProperty::HasKeyboardFocus,
        ];
        for property in properties {
            cache.add_property(property).map_err(uia_error)?;
        }
        Ok(cache)
    }

    fn window_title(hwnd: HWND) -> String {
        unsafe {
            let length = GetWindowTextLengthW(hwnd);
            if length <= 0 {
                return String::new();
            }
            let mut buffer = vec![0u16; length as usize + 1];
            let written = GetWindowTextW(hwnd, &mut buffer);
            if written <= 0 {
                return String::new();
            }
            let text = String::from_utf16_lossy(&buffer[..written as usize]);
            text.chars().take(MAX_UIA_NAME_CHARS).collect()
        }
    }

    fn describe(element: &UIElement) -> UiaElement {
        let control = element.get_cached_control_type().ok();
        let control_type = control.map(|value| value as i32).unwrap_or(-1);
        let password_probe = element.is_cached_password();
        let is_password = matches!(&password_probe, Ok(true));
        let password_confirmed_clear = matches!(&password_probe, Ok(false));

        // Read the value only when the provider says this is not a password
        // field and the control type is one whose value is meaningful. On any
        // uncertainty the value is simply not read (None).
        let raw_value = if password_confirmed_clear && should_read_value(control_type, is_password)
        {
            element
                .get_pattern::<UIValuePattern>()
                .ok()
                .and_then(|pattern| pattern.get_value().ok())
        } else {
            None
        };
        let value = redact_password_value(is_password, raw_value.as_deref());

        let name = element
            .get_cached_name()
            .map(|text| text.chars().take(MAX_UIA_NAME_CHARS).collect())
            .unwrap_or_default();
        let automation_id = element
            .get_cached_automation_id()
            .map(|text| text.chars().take(MAX_UIA_AUTOMATION_ID_CHARS).collect())
            .unwrap_or_default();
        let bounds = match element.get_cached_bounding_rectangle() {
            Ok(rect) => {
                let left = rect.get_left();
                let top = rect.get_top();
                [
                    left,
                    top,
                    rect.get_right().saturating_sub(left),
                    rect.get_bottom().saturating_sub(top),
                ]
            }
            Err(_) => [0, 0, 0, 0],
        };
        UiaElement {
            role: role_from_control_type_id(control_type).to_string(),
            name,
            automation_id,
            value,
            bounds,
            enabled: element.is_cached_enabled().unwrap_or(false),
            focused: element.has_cached_keyboard_focus().unwrap_or(false),
            is_password,
        }
    }

    pub(super) fn capture(max_nodes: usize) -> Result<UiaSnapshot, HudError> {
        let automation = new_automation()?;
        let cache = build_cache(&automation)?;
        let walker = automation.get_control_view_walker().map_err(uia_error)?;

        let hwnd = unsafe { GetForegroundWindow() };
        let has_window = !hwnd.0.is_null();
        let foreground_title = if has_window {
            window_title(hwnd)
        } else {
            String::new()
        };
        let window_root = if has_window {
            // `uiautomation` links against windows 0.101, so bridge the HWND by
            // raw handle value instead of relying on a `From` impl across crate
            // versions.
            let uia_handle = UiaHandle::from(hwnd.0 as isize);
            automation
                .element_from_handle_build_cache(uia_handle, &cache)
                .ok()
        } else {
            None
        };
        let root = match window_root {
            Some(root) => root,
            None => automation
                .get_root_element_build_cache(&cache)
                .map_err(uia_error)?,
        };

        let mut elements = Vec::new();
        let mut stack = vec![root];
        let mut truncated = false;
        while let Some(element) = stack.pop() {
            if elements.len() >= max_nodes {
                truncated = true;
                break;
            }
            let entry = describe(&element);
            let is_password = entry.is_password;
            elements.push(entry);
            if !is_password {
                if let Some(children) = walker.get_children_build_cache(&element, &cache) {
                    for child in children.into_iter().rev() {
                        stack.push(child);
                    }
                }
            }
        }
        Ok(UiaSnapshot {
            foreground_title,
            elements,
            truncated,
        })
    }

    pub(super) fn probe() -> bool {
        match new_automation() {
            Ok(automation) => automation.get_root_element().is_ok(),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_mapping_matches_the_open_skydive_vocabulary() {
        assert_eq!(role_from_control_type_id(control_id::BUTTON), "button");
        assert_eq!(
            role_from_control_type_id(control_id::SPLIT_BUTTON),
            "button"
        );
        assert_eq!(role_from_control_type_id(control_id::EDIT), "field");
        assert_eq!(role_from_control_type_id(control_id::DOCUMENT), "field");
        assert_eq!(role_from_control_type_id(control_id::HYPERLINK), "link");
        assert_eq!(role_from_control_type_id(control_id::TAB_ITEM), "tab");
        assert_eq!(role_from_control_type_id(control_id::MENU_ITEM), "menuitem");
        assert_eq!(role_from_control_type_id(control_id::DATA_ITEM), "cell");
        assert_eq!(role_from_control_type_id(control_id::LIST_ITEM), "row");
        assert_eq!(role_from_control_type_id(control_id::TREE_ITEM), "row");
        assert_eq!(role_from_control_type_id(control_id::CHECK_BOX), "checkbox");
        assert_eq!(role_from_control_type_id(control_id::RADIO_BUTTON), "radio");
        assert_eq!(role_from_control_type_id(control_id::COMBO_BOX), "combobox");
        assert_eq!(role_from_control_type_id(control_id::SLIDER), "slider");
        assert_eq!(role_from_control_type_id(control_id::SPINNER), "slider");
        assert_eq!(role_from_control_type_id(control_id::TEXT), "text");
        assert_eq!(role_from_control_type_id(control_id::IMAGE), "image");
        assert_eq!(role_from_control_type_id(control_id::WINDOW), "window");
        assert_eq!(role_from_control_type_id(999_999), "group");
    }

    #[test]
    fn values_are_read_only_for_edit_and_combo_controls() {
        assert!(should_read_value(control_id::EDIT, false));
        assert!(should_read_value(control_id::COMBO_BOX, false));
        assert!(!should_read_value(control_id::EDIT, true));
        assert!(!should_read_value(control_id::COMBO_BOX, true));
        assert!(!should_read_value(control_id::TEXT, false));
        assert!(!should_read_value(control_id::DOCUMENT, false));
        assert!(!should_read_value(control_id::BUTTON, false));
    }

    #[test]
    fn password_values_are_always_redacted_at_the_api_boundary() {
        let leaked: Option<String> = Some("hunter2".to_string());
        assert_eq!(
            redact_password_value(true, leaked.as_deref()),
            None,
            "a password element must never carry a value"
        );
        assert_eq!(
            redact_password_value(false, leaked.as_deref()),
            Some("hunter2".to_string())
        );
        assert_eq!(redact_password_value(false, None), None);
        assert_eq!(redact_password_value(true, None), None);
    }

    #[test]
    fn value_clipping_counts_characters_not_bytes() {
        let long = "a".repeat(MAX_UIA_VALUE_CHARS + 50);
        assert_eq!(clip_value(&long).chars().count(), MAX_UIA_VALUE_CHARS);

        let unicode = "ق".repeat(MAX_UIA_VALUE_CHARS + 10);
        let clipped = clip_value(&unicode);
        assert_eq!(clipped.chars().count(), MAX_UIA_VALUE_CHARS);
        assert!(clipped.starts_with('ق'));

        assert_eq!(clip_value("short"), "short");
    }

    #[test]
    fn snapshot_serializes_with_the_contract_field_names() {
        let snapshot = UiaSnapshot {
            foreground_title: "Untitled - Notepad".to_string(),
            elements: vec![UiaElement {
                role: "field".to_string(),
                name: "Password".to_string(),
                automation_id: "pwd".to_string(),
                value: None,
                bounds: [10, 20, 300, 24],
                enabled: true,
                focused: true,
                is_password: true,
            }],
            truncated: true,
        };
        let value = serde_json::to_value(&snapshot).expect("serialize");
        assert_eq!(value["foreground_title"], "Untitled - Notepad");
        assert_eq!(value["truncated"], true);
        let element = &value["elements"][0];
        assert_eq!(element["role"], "field");
        assert_eq!(element["automation_id"], "pwd");
        assert_eq!(element["value"], serde_json::Value::Null);
        assert_eq!(element["is_password"], true);
        assert_eq!(element["bounds"], serde_json::json!([10, 20, 300, 24]));
        let back: UiaSnapshot = serde_json::from_value(value).expect("deserialize");
        assert_eq!(back, snapshot);
    }
}
