#![no_std]
#![no_main]
//! QAT RSI tool template — minimal, dependency-free guest for `qat:tool/tool`.
//!
//! The template builds with plain `cargo build --target wasm32-wasip2 --release`
//! and produces a component that exports exactly `run: func(input: string) -> string`.
//! It is deliberately `#![no_std]` with its own bump allocator and panic trap:
//! the resulting component imports nothing, so the QAT host can instantiate it
//! without a WASI context and with no ambient capabilities.
//!
//! `qat-rsi`'s `TemplateSynthesizer` replaces the body of `run` (and may add
//! private helper functions) while keeping this ABI scaffolding byte-for-byte
//! intact. The default implementation echoes its input.
//!
//! SPDX-License-Identifier: Apache-2.0. The template and tool components
//! generated from it are distributed under the Apache License 2.0; see the
//! QAT project license (`qat/Cargo.toml`, `license.workspace = true`).

extern crate alloc;

use alloc::string::String;
use core::alloc::{GlobalAlloc, Layout};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Fixed guest heap. Every invocation gets a fresh instance and a fresh bump
/// cursor, so allocation is deterministic and freed memory is never reused
/// within one call. The host additionally caps linear memory.
const HEAP_BYTES: usize = 2 * 1024 * 1024;
static mut HEAP: [u8; HEAP_BYTES] = [0; HEAP_BYTES];
static HEAP_NEXT: AtomicUsize = AtomicUsize::new(0);

/// Deterministic bump allocator over the static heap above.
struct BumpAllocator;

unsafe impl GlobalAlloc for BumpAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let base = core::ptr::addr_of_mut!(HEAP) as *mut u8;
        let mut current = HEAP_NEXT.load(Ordering::Relaxed);
        loop {
            let align = layout.align().max(1);
            let aligned = match current.checked_add(align - 1) {
                Some(value) => value & !(align - 1),
                None => return core::ptr::null_mut(),
            };
            let end = match aligned.checked_add(layout.size()) {
                Some(value) => value,
                None => return core::ptr::null_mut(),
            };
            if end > HEAP_BYTES {
                return core::ptr::null_mut();
            }
            match HEAP_NEXT.compare_exchange_weak(current, end, Ordering::SeqCst, Ordering::Relaxed)
            {
                Ok(_) => return base.add(aligned),
                Err(actual) => current = actual,
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOCATOR: BumpAllocator = BumpAllocator;

/// Component-model canonical ABI allocator hook.
///
/// `wasm32-wasip2` guests are expected to export `cabi_realloc`; the standard
/// library provides it for `std` builds, while a `#![no_std]` guest must
/// provide its own. Returning `null` on exhaustion makes the host trap cleanly
/// instead of corrupting memory.
#[no_mangle]
pub unsafe extern "C" fn cabi_realloc(
    old_ptr: *mut u8,
    old_len: usize,
    align: usize,
    new_len: usize,
) -> *mut u8 {
    if new_len == 0 {
        return core::ptr::null_mut();
    }
    let align = align.max(1);
    let layout = match Layout::from_size_align(new_len, align) {
        Ok(layout) => layout,
        Err(_) => return core::ptr::null_mut(),
    };
    if old_ptr.is_null() || old_len == 0 {
        return alloc::alloc::alloc(layout);
    }
    let old_layout = match Layout::from_size_align(old_len, align) {
        Ok(layout) => layout,
        Err(_) => return core::ptr::null_mut(),
    };
    alloc::alloc::realloc(old_ptr, old_layout, new_len)
}

/// Memory intrinsics emitted by LLVM for slice copies, comparisons and zeroing.
///
/// With `std` these come from wasi-libc; a `#![no_std]` guest must supply
/// them. Volatile accesses prevent LLVM from recognizing the byte loops as
/// calls to the very functions being defined.
#[no_mangle]
pub unsafe extern "C" fn memcpy(
    dest: *mut core::ffi::c_void,
    src: *const core::ffi::c_void,
    count: usize,
) -> *mut core::ffi::c_void {
    let dest = dest as *mut u8;
    let src = src as *const u8;
    let mut index = 0;
    while index < count {
        unsafe {
            core::ptr::write_volatile(dest.add(index), core::ptr::read_volatile(src.add(index)));
        }
        index += 1;
    }
    dest as *mut core::ffi::c_void
}

#[no_mangle]
pub unsafe extern "C" fn memmove(
    dest: *mut core::ffi::c_void,
    src: *const core::ffi::c_void,
    count: usize,
) -> *mut core::ffi::c_void {
    let dest = dest as *mut u8;
    let src = src as *const u8;
    let dest_address = dest as usize;
    let src_address = src as usize;
    if dest_address < src_address || dest_address >= src_address.saturating_add(count) {
        let mut index = 0;
        while index < count {
            unsafe {
                core::ptr::write_volatile(
                    dest.add(index),
                    core::ptr::read_volatile(src.add(index)),
                );
            }
            index += 1;
        }
    } else {
        let mut index = count;
        while index > 0 {
            index -= 1;
            unsafe {
                core::ptr::write_volatile(
                    dest.add(index),
                    core::ptr::read_volatile(src.add(index)),
                );
            }
        }
    }
    dest as *mut core::ffi::c_void
}

#[no_mangle]
pub unsafe extern "C" fn memset(
    dest: *mut core::ffi::c_void,
    value: i32,
    count: usize,
) -> *mut core::ffi::c_void {
    let dest = dest as *mut u8;
    let byte = value as u8;
    let mut index = 0;
    while index < count {
        unsafe {
            core::ptr::write_volatile(dest.add(index), byte);
        }
        index += 1;
    }
    dest as *mut core::ffi::c_void
}

#[no_mangle]
pub unsafe extern "C" fn memcmp(
    left: *const core::ffi::c_void,
    right: *const core::ffi::c_void,
    count: usize,
) -> i32 {
    let left = left as *const u8;
    let right = right as *const u8;
    let mut index = 0;
    while index < count {
        let left_byte = unsafe { core::ptr::read_volatile(left.add(index)) };
        let right_byte = unsafe { core::ptr::read_volatile(right.add(index)) };
        if left_byte != right_byte {
            return if left_byte < right_byte { -1 } else { 1 };
        }
        index += 1;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn bcmp(
    left: *const core::ffi::c_void,
    right: *const core::ffi::c_void,
    count: usize,
) -> i32 {
    unsafe { memcmp(left, right, count) }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

wit_bindgen::generate!({
    path: "wit/tool.wit",
    world: "tool",
});

// ==== QAT:TOOL-BODY:BEGIN ====
struct Tool;

impl Guest for Tool {
    fn run(input: String) -> String {
        input
    }
}

export!(Tool);
// ==== QAT:TOOL-BODY:END ====
