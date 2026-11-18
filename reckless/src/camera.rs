//! Camera capture through bwk-camera, tuned for an animated QR code.

use bwk_camera::{list, Camera, Config};

use crate::ffi;

/// The smallest mode an animated QR code is scanned at: 24 fps when the camera has a
/// mode that fast, 10 otherwise.
const MIN_CAPTURE_WIDTH: u32 = 1280;
const MIN_CAPTURE_HEIGHT: u32 = 720;
const MIN_CAPTURE_FPS: u32 = 24;
const FALLBACK_CAPTURE_FPS: u32 = 10;

fn config() -> Config {
    Config {
        min_width: MIN_CAPTURE_WIDTH,
        min_height: MIN_CAPTURE_HEIGHT,
        min_fps: MIN_CAPTURE_FPS,
        fallback_fps: Some(FALLBACK_CAPTURE_FPS),
        // the size a QR scan reads
        max_pixels: bwk_qr::config::Config::default().max_image_pixels,
    }
}

// ===== Bridge =====

pub fn camera_list() -> ffi::CameraListResult {
    match list() {
        Ok(infos) => ffi::CameraListResult {
            is_ok: true,
            error: String::new(),
            names: infos.iter().map(|info| info.name.clone()).collect(),
            indexes: infos.iter().map(|info| info.index).collect(),
        },
        Err(e) => ffi::CameraListResult {
            is_ok: false,
            error: e.to_string(),
            names: Vec::new(),
            indexes: Vec::new(),
        },
    }
}

/// A running camera, or why it could not start. Dropping it stops the capture.
pub struct CameraHandle {
    inner: Result<Camera, String>,
}

impl CameraHandle {
    pub fn is_ok(&self) -> bool {
        self.inner.is_ok()
    }

    pub fn get_error(&self) -> String {
        self.inner.as_ref().err().cloned().unwrap_or_default()
    }

    /// The latest frame, is_ok false until the first one is captured.
    pub fn frame(&self) -> ffi::CameraFrameResult {
        let frame = match self.inner.as_ref() {
            Ok(camera) => camera.frame(),
            Err(e) => return failed_frame(e),
        };
        match frame {
            Some(frame) => ffi::CameraFrameResult {
                is_ok: true,
                error: String::new(),
                data: frame.rgb.data,
                width: frame.rgb.width,
                height: frame.rgb.height,
                seq: frame.seq,
            },
            None => failed_frame("no frame captured yet"),
        }
    }

    /// Why the capture stopped on its own, empty while it runs.
    pub fn failure(&self) -> String {
        match self.inner.as_ref() {
            Ok(camera) => camera.failure().map(|e| e.to_string()).unwrap_or_default(),
            Err(e) => e.clone(),
        }
    }
}

/// Spawns the capture thread for camera `index`; the device opens inside it. Call
/// from a worker thread, not the GUI thread.
pub fn camera_open(index: u32) -> Box<CameraHandle> {
    Box::new(CameraHandle {
        inner: Camera::start(index, config()).map_err(|e| e.to_string()),
    })
}

fn failed_frame(error: &str) -> ffi::CameraFrameResult {
    ffi::CameraFrameResult {
        is_ok: false,
        error: error.to_string(),
        data: Vec::new(),
        width: 0,
        height: 0,
        seq: 0,
    }
}
