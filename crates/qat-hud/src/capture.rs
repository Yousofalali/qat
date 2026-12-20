//! Primary-screen capture: a BGRA frame taken from the Windows GDI desktop, plus
//! pure helpers for pixel access, area-averaged luminance thumbnails and hashing.
//!
//! The GDI resources (screen DC, memory DC, top-down DIB section and its
//! selection) are owned by a drop guard and released on every error path.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::HudError;

/// Upper bound for a caller-requested luminance thumbnail (16 megapixels).
/// Larger requests return an empty vector rather than attempting a huge
/// allocation.
pub const MAX_THUMBNAIL_PIXELS: usize = 16 * 1024 * 1024;

/// One captured primary-screen frame in top-down BGRA order.
///
/// `bgra` has `height` rows of `stride` bytes; each pixel is
/// `[blue, green, red, alpha]` with alpha forced to 255 by [`capture_primary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureFrame {
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Bytes per row (`width * 4` for frames produced by this crate).
    pub stride: u32,
    /// Capture timestamp in microseconds since the Unix epoch.
    pub captured_at_us: u64,
    /// Top-down BGRA pixel buffer.
    pub bgra: Vec<u8>,
}

impl CaptureFrame {
    /// The BGRA pixel at `(x, y)`, or `None` when it lies outside the frame or
    /// the buffer is too short for the advertised geometry.
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        if self.stride < self.width.saturating_mul(4) {
            return None;
        }
        let offset = (y as usize)
            .checked_mul(self.stride as usize)?
            .checked_add((x as usize).checked_mul(4)?)?;
        let bytes = self.bgra.get(offset..offset.checked_add(4)?)?;
        Some([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    /// Area-averaged luminance thumbnail of `width` x `height` bytes (row-major,
    /// Rec. 601 luma). Zero dimensions yield an empty vector; so does a
    /// malformed frame or a request above [`MAX_THUMBNAIL_PIXELS`].
    pub fn luma_thumbnail(&self, width: u32, height: u32) -> Vec<u8> {
        if width == 0 || height == 0 || self.width == 0 || self.height == 0 {
            return Vec::new();
        }
        let Some(total) = (width as usize).checked_mul(height as usize) else {
            return Vec::new();
        };
        if total > MAX_THUMBNAIL_PIXELS {
            return Vec::new();
        }
        let mut out = vec![0u8; total];
        for ty in 0..height {
            let sy0 = ((ty as u64 * self.height as u64) / height as u64) as u32;
            let sy1 = (((ty as u64 + 1) * self.height as u64) / height as u64) as u32;
            let sy1 = sy1.max(sy0.saturating_add(1)).min(self.height);
            for tx in 0..width {
                let sx0 = ((tx as u64 * self.width as u64) / width as u64) as u32;
                let sx1 = (((tx as u64 + 1) * self.width as u64) / width as u64) as u32;
                let sx1 = sx1.max(sx0.saturating_add(1)).min(self.width);
                let mut sum: u32 = 0;
                let mut count: u32 = 0;
                for y in sy0..sy1 {
                    for x in sx0..sx1 {
                        if let Some([blue, green, red, _]) = self.pixel(x, y) {
                            let luma =
                                (77 * red as u32 + 150 * green as u32 + 29 * blue as u32 + 128)
                                    >> 8;
                            sum += luma;
                            count += 1;
                        }
                    }
                }
                out[(ty as usize) * (width as usize) + tx as usize] =
                    sum.checked_div(count).unwrap_or(0) as u8;
            }
        }
        out
    }

    /// Lower-case hex SHA-256 of the raw BGRA buffer.
    pub fn sha256_hex(&self) -> String {
        let digest = Sha256::digest(&self.bgra);
        let mut out = String::with_capacity(64);
        for byte in digest {
            // Writing to a String is infallible.
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    /// Check the frame geometry against its buffer length. Capture frames are
    /// always consistent; this is for frames decoded from JSON.
    pub fn validate(&self) -> Result<(), HudError> {
        let expected = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|pixels| pixels.checked_mul(4))
            .ok_or_else(|| HudError::InvalidArgument("frame geometry overflows".to_string()))?;
        if self.width == 0 || self.height == 0 {
            return Err(HudError::InvalidArgument(
                "frame dimensions must be non-zero".to_string(),
            ));
        }
        if (self.stride as usize) < (self.width as usize) * 4 {
            return Err(HudError::InvalidArgument(format!(
                "stride {} is smaller than the row width {}",
                self.stride,
                self.width * 4
            )));
        }
        let needed = (self.stride as usize)
            .checked_mul(self.height as usize)
            .ok_or_else(|| HudError::InvalidArgument("frame size overflows".to_string()))?;
        if self.bgra.len() < needed || expected == 0 {
            return Err(HudError::InvalidArgument(format!(
                "pixel buffer is {} bytes, expected at least {needed}",
                self.bgra.len()
            )));
        }
        Ok(())
    }
}

/// Capture the primary display with GDI (`BitBlt` from the screen DC into a
/// top-down 32-bit DIB section). The calling thread is temporarily switched to
/// per-monitor-v2 DPI awareness and restored afterwards.
#[cfg(windows)]
pub fn capture_primary() -> Result<CaptureFrame, HudError> {
    windows_impl::capture_primary()
}

/// Capture is implemented on Windows only; other platforms fail closed.
#[cfg(not(windows))]
pub fn capture_primary() -> Result<CaptureFrame, HudError> {
    Err(HudError::Unsupported(
        "GDI primary-screen capture requires Windows".to_string(),
    ))
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::null_mut;

    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, GetDC,
        ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS,
        HBITMAP, HDC, HGDIOBJ, ROP_CODE, SRCCOPY,
    };
    use windows::Win32::UI::HiDpi::{
        SetThreadDpiAwarenessContext, DPI_AWARENESS_CONTEXT,
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

    use super::{CaptureFrame, HudError};

    struct DpiGuard(DPI_AWARENESS_CONTEXT);

    impl DpiGuard {
        fn enter() -> Option<Self> {
            let previous =
                unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
            if previous.0.is_null() {
                None
            } else {
                Some(Self(previous))
            }
        }
    }

    impl Drop for DpiGuard {
        fn drop(&mut self) {
            unsafe {
                SetThreadDpiAwarenessContext(self.0);
            }
        }
    }

    /// Owns the screen DC, the memory DC and the selected top-down DIB section.
    struct ScreenDib {
        screen: HDC,
        dc: HDC,
        bitmap: HBITMAP,
        previous: HGDIOBJ,
        bits: *mut u8,
        len: usize,
        width: u32,
        height: u32,
    }

    impl ScreenDib {
        fn new(width: u32, height: u32) -> Result<Self, HudError> {
            let len = (width as usize)
                .checked_mul(height as usize)
                .and_then(|pixels| pixels.checked_mul(4))
                .filter(|len| *len > 0 && *len <= i32::MAX as usize)
                .ok_or_else(|| {
                    HudError::InvalidArgument(format!("invalid DIB size {width}x{height}"))
                })?;
            let info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width as i32,
                    biHeight: -(height as i32),
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    biSizeImage: 0,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                },
                bmiColors: Default::default(),
            };
            unsafe {
                let screen = GetDC(None);
                if screen.0.is_null() {
                    return Err(crate::sys::context("GetDC(screen)"));
                }
                let dc = CreateCompatibleDC(Some(screen));
                if dc.0.is_null() {
                    let error = crate::sys::context("CreateCompatibleDC");
                    let _ = ReleaseDC(None, screen);
                    return Err(error);
                }
                let mut bits: *mut c_void = null_mut();
                let bitmap =
                    match CreateDIBSection(Some(screen), &info, DIB_RGB_COLORS, &mut bits, None, 0)
                    {
                        Ok(bitmap) => bitmap,
                        Err(error) => {
                            let _ = DeleteDC(dc);
                            let _ = ReleaseDC(None, screen);
                            return Err(HudError::Windows(format!(
                                "CreateDIBSection failed: {error}"
                            )));
                        }
                    };
                if bitmap.0.is_null() || bits.is_null() {
                    let error = crate::sys::context("CreateDIBSection returned a null surface");
                    if !bitmap.0.is_null() {
                        let _ = DeleteObject(HGDIOBJ(bitmap.0));
                    }
                    let _ = DeleteDC(dc);
                    let _ = ReleaseDC(None, screen);
                    return Err(error);
                }
                let previous = SelectObject(dc, HGDIOBJ(bitmap.0));
                if previous.0.is_null() {
                    let error = crate::sys::context("SelectObject(DIB)");
                    let _ = DeleteObject(HGDIOBJ(bitmap.0));
                    let _ = DeleteDC(dc);
                    let _ = ReleaseDC(None, screen);
                    return Err(error);
                }
                Ok(Self {
                    screen,
                    dc,
                    bitmap,
                    previous,
                    bits: bits.cast::<u8>(),
                    len,
                    width,
                    height,
                })
            }
        }

        fn blit(&self) -> Result<(), HudError> {
            let rop = ROP_CODE(SRCCOPY.0 | CAPTUREBLT.0);
            unsafe {
                if let Err(error) = BitBlt(
                    self.dc,
                    0,
                    0,
                    self.width as i32,
                    self.height as i32,
                    Some(self.screen),
                    0,
                    0,
                    rop,
                ) {
                    return Err(HudError::Windows(format!(
                        "BitBlt({}x{}) failed: {error}",
                        self.width, self.height
                    )));
                }
                if !GdiFlush().as_bool() {
                    return Err(crate::sys::context("GdiFlush"));
                }
            }
            Ok(())
        }

        fn pixels(&self) -> Vec<u8> {
            // SAFETY: `bits` points to `len` writable DIB bytes owned by this
            // struct and valid until it is dropped.
            let bytes = unsafe { std::slice::from_raw_parts(self.bits, self.len) };
            bytes.to_vec()
        }
    }

    impl Drop for ScreenDib {
        fn drop(&mut self) {
            unsafe {
                if !self.previous.0.is_null() {
                    let _ = SelectObject(self.dc, self.previous);
                }
                if !self.bitmap.0.is_null() {
                    let _ = DeleteObject(HGDIOBJ(self.bitmap.0));
                }
                if !self.dc.0.is_null() {
                    let _ = DeleteDC(self.dc);
                }
                if !self.screen.0.is_null() {
                    let _ = ReleaseDC(None, self.screen);
                }
            }
        }
    }

    pub(super) fn capture_primary() -> Result<CaptureFrame, HudError> {
        let _dpi = DpiGuard::enter();
        let width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
        let height = unsafe { GetSystemMetrics(SM_CYSCREEN) };
        if width <= 0 || height <= 0 {
            return Err(HudError::Windows(format!(
                "GetSystemMetrics(SM_CXSCREEN/SM_CYSCREEN) returned {width}x{height}"
            )));
        }
        let width = width as u32;
        let height = height as u32;
        let dib = ScreenDib::new(width, height)?;
        dib.blit()?;
        let mut bgra = dib.pixels();
        // GDI leaves the alpha byte undefined; a captured desktop pixel is opaque.
        for pixel in bgra.as_chunks_mut::<4>().0 {
            pixel[3] = 255;
        }
        let captured_at_us = crate::sys::now_us();
        Ok(CaptureFrame {
            width,
            height,
            stride: width.saturating_mul(4),
            captured_at_us,
            bgra,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame() -> CaptureFrame {
        // 2x2 BGRA: red, green, blue, white.
        CaptureFrame {
            width: 2,
            height: 2,
            stride: 8,
            captured_at_us: 42,
            bgra: vec![
                0, 0, 255, 255, // red
                0, 255, 0, 255, // green
                255, 0, 0, 255, // blue
                255, 255, 255, 255, // white
            ],
        }
    }

    #[test]
    fn pixel_access_stays_in_bounds() {
        let frame = frame();
        assert_eq!(frame.pixel(0, 0), Some([0, 0, 255, 255]));
        assert_eq!(frame.pixel(1, 0), Some([0, 255, 0, 255]));
        assert_eq!(frame.pixel(0, 1), Some([255, 0, 0, 255]));
        assert_eq!(frame.pixel(1, 1), Some([255, 255, 255, 255]));
        assert_eq!(frame.pixel(2, 0), None);
        assert_eq!(frame.pixel(0, 2), None);
    }

    #[test]
    fn pixel_access_respects_stride_and_short_buffers() {
        let padded = CaptureFrame {
            width: 1,
            height: 2,
            stride: 8,
            captured_at_us: 0,
            bgra: vec![
                1, 2, 3, 255, 9, 9, 9, 9, // row 0 plus 4 bytes of padding
                4, 5, 6, 255, 9, 9, 9, 9, // row 1 plus 4 bytes of padding
            ],
        };
        assert_eq!(padded.pixel(0, 0), Some([1, 2, 3, 255]));
        assert_eq!(padded.pixel(0, 1), Some([4, 5, 6, 255]));
        assert_eq!(padded.pixel(1, 0), None);

        let short = CaptureFrame {
            width: 2,
            height: 2,
            stride: 8,
            captured_at_us: 0,
            bgra: vec![0; 8],
        };
        assert_eq!(short.pixel(1, 0), Some([0, 0, 0, 0]));
        assert_eq!(short.pixel(0, 1), None);
    }

    #[test]
    fn thumbnail_has_requested_geometry() {
        let frame = frame();
        let thumb = frame.luma_thumbnail(2, 2);
        assert_eq!(thumb.len(), 4);
        // Rec. 601 integer luma: red ~= 76, green ~= 150, blue ~= 29, white 255.
        assert_eq!(thumb[0], ((77 * 255 + 128) >> 8) as u8);
        assert_eq!(thumb[1], ((150 * 255 + 128) >> 8) as u8);
        assert_eq!(thumb[2], ((29 * 255 + 128) >> 8) as u8);
        assert_eq!(thumb[3], 255);
    }

    #[test]
    fn thumbnail_downscales_by_area_average() {
        let frame = frame();
        let thumb = frame.luma_thumbnail(1, 1);
        assert_eq!(thumb.len(), 1);
        let expected =
            (((77 * 255 + 128) >> 8) + ((150 * 255 + 128) >> 8) + ((29 * 255 + 128) >> 8) + 255)
                / 4;
        assert_eq!(thumb[0] as u32, expected);
    }

    #[test]
    fn thumbnail_upscales_and_handles_zero_dimensions() {
        let frame = frame();
        let thumb = frame.luma_thumbnail(3, 5);
        assert_eq!(thumb.len(), 15);
        assert!(frame.luma_thumbnail(0, 5).is_empty());
        assert!(frame.luma_thumbnail(5, 0).is_empty());
    }

    #[test]
    fn sha256_matches_known_vector() {
        let frame = CaptureFrame {
            width: 1,
            height: 1,
            stride: 4,
            captured_at_us: 0,
            bgra: vec![0, 0, 255, 255],
        };
        // sha256 of the four bytes 00 00 ff ff.
        let expected = {
            use sha2::Digest as _;
            let digest = Sha256::digest([0u8, 0, 255, 255]);
            let mut text = String::new();
            for byte in digest {
                write!(&mut text, "{byte:02x}").expect("write to string");
            }
            text
        };
        assert_eq!(frame.sha256_hex(), expected);
        assert_eq!(frame.sha256_hex().len(), 64);
        assert!(frame.sha256_hex().chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn validate_accepts_consistent_frames_and_rejects_bad_geometry() {
        assert!(frame().validate().is_ok());
        let mut bad = frame();
        bad.stride = 4;
        assert!(bad.validate().is_err());
        let mut short = frame();
        short.bgra.truncate(12);
        assert!(short.validate().is_err());
        let mut empty = frame();
        empty.width = 0;
        empty.height = 0;
        assert!(empty.validate().is_err());
    }

    #[test]
    fn json_round_trip_preserves_pixels() {
        let frame = frame();
        let json = serde_json::to_string(&frame).expect("serialize");
        let back: CaptureFrame = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, frame);
    }
}
