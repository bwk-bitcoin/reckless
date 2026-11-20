//! Camera capture through bwk-camera, tuned for an animated QR code.

use std::sync::atomic::{AtomicU64, Ordering};

use bwk_camera::{
    capture::{list, Camera, CameraInfo},
    error::Error,
    Config,
};

use crate::ffi;

/// The frame rate an animated QR code is scanned at: 24 fps when the camera has a mode
/// that fast, 10 otherwise.
const MIN_CAPTURE_FPS: u32 = 24;
const FALLBACK_CAPTURE_FPS: u32 = 10;

fn config() -> Config {
    Config {
        min_fps: MIN_CAPTURE_FPS,
        fallback_fps: Some(FALLBACK_CAPTURE_FPS),
        fine_scan: false,
    }
}

/// The cameras that capture video. Waits for the answer: on macOS it comes once the
/// user answered the camera permission dialog.
fn cameras() -> Result<Vec<CameraInfo>, Error> {
    list()
        .recv()
        .unwrap_or_else(|_| Err(Error::Capture("the camera list thread quit".to_string())))
}

// ===== Bridge =====

pub fn camera_list() -> ffi::CameraListResult {
    match cameras() {
        Ok(infos) => ffi::CameraListResult {
            is_ok: true,
            error: String::new(),
            names: infos.iter().map(|info| info.name.clone()).collect(),
            ids: infos
                .iter()
                .map(|info| info.id.as_str().to_string())
                .collect(),
        },
        Err(e) => ffi::CameraListResult {
            is_ok: false,
            error: e.to_string(),
            names: Vec::new(),
            ids: Vec::new(),
        },
    }
}

/// A running camera, or why it could not start. Dropping it stops the capture.
pub struct CameraHandle {
    inner: Result<Camera, String>,
    /// The frames handed out so far.
    seq: AtomicU64,
}

impl CameraHandle {
    pub fn is_ok(&self) -> bool {
        self.inner.is_ok()
    }

    pub fn get_error(&self) -> String {
        self.inner.as_ref().err().cloned().unwrap_or_default()
    }

    /// The frame captured since the last call, is_ok false when there is none.
    pub fn frame(&self) -> ffi::CameraFrameResult {
        let frame = match self.inner.as_ref() {
            Ok(camera) => camera.frame(),
            Err(e) => return failed_frame(e),
        };
        match frame {
            Some(frame) => ffi::CameraFrameResult {
                is_ok: true,
                error: String::new(),
                width: frame.side(),
                height: frame.side(),
                data: frame.data().to_vec(),
                seq: self.seq.fetch_add(1, Ordering::Relaxed) + 1,
            },
            None => failed_frame("no new frame captured"),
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

/// Spawns the capture thread for the camera `camera_list` gave `id`; the device opens
/// inside it. Lists the cameras again to find it, so call from a worker thread, not the
/// GUI thread. A camera gone since fails with no camera found.
pub fn camera_open(id: &str) -> Box<CameraHandle> {
    let started = cameras().and_then(|infos| {
        let info = infos
            .into_iter()
            .find(|info| info.id.as_str() == id)
            .ok_or(Error::NoCamera)?;
        Camera::start(&info.id, config())
    });
    Box::new(CameraHandle {
        inner: started.map_err(|e| e.to_string()),
        seq: AtomicU64::new(0),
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
