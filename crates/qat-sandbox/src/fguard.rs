//! Small filesystem-safety primitives used by effect-commit engines.
//!
//! These live in `qat-sandbox` because they use platform FFI and the effect
//! crate deliberately forbids `unsafe`. Both helpers are conservative:
//! callers must treat an error as a refusal, never as "safe".

use std::path::Path;

/// An open handle that prevents a directory from being renamed or deleted
/// while it is held (Windows only; a no-op on other platforms).
pub struct DirectoryLock {
    #[cfg(windows)]
    _handle: std::os::windows::io::OwnedHandle,
}

/// Return the name of the first non-default NTFS alternate data stream on
/// `path`, if any. Returns `Ok(None)` when only the default `::$DATA` stream
/// exists (and on non-Windows platforms).
#[cfg(windows)]
pub fn first_alternate_stream(path: &Path) -> Result<Option<String>, String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
        WIN32_FIND_STREAM_DATA,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut data: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
    let handle = unsafe {
        FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            &mut data as *mut _ as *mut c_void,
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "cannot enumerate NTFS streams for {}",
            path.display()
        ));
    }
    let mut first = true;
    let mut result = None;
    loop {
        if !first {
            let found = unsafe { FindNextStreamW(handle, &mut data as *mut _ as *mut c_void) };
            if found == 0 {
                break;
            }
        }
        first = false;
        let end = data
            .cStreamName
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(data.cStreamName.len());
        let name = String::from_utf16_lossy(&data.cStreamName[..end]);
        if !name.eq_ignore_ascii_case("::$DATA") {
            result = Some(name);
            break;
        }
    }
    unsafe {
        FindClose(handle);
    }
    Ok(result)
}

/// Non-Windows platforms have no NTFS alternate data streams.
#[cfg(not(windows))]
pub fn first_alternate_stream(_path: &Path) -> Result<Option<String>, String> {
    Ok(None)
}

/// Open a directory with share mode `READ | WRITE` (not `DELETE`) and hold
/// the handle. While held, another process cannot rename, delete or replace
/// this directory; a failed open is an error and callers must fail closed.
#[cfg(windows)]
pub fn lock_directory_no_delete(directory: &Path) -> Result<DirectoryLock, String> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide: Vec<u16> = directory
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(format!(
            "cannot lock directory {} without delete sharing",
            directory.display()
        ));
    }
    // SAFETY: CreateFileW returned a valid owned handle.
    let handle: OwnedHandle = unsafe { FromRawHandle::from_raw_handle(raw as _) };
    Ok(DirectoryLock { _handle: handle })
}

/// Non-Windows platforms currently have no equivalent delete-sharing lock.
/// Callers must still re-check ancestors and document the residual race.
#[cfg(not(windows))]
pub fn lock_directory_no_delete(_directory: &Path) -> Result<DirectoryLock, String> {
    Ok(DirectoryLock {})
}
