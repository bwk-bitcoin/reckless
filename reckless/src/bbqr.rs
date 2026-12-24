//! BBQR transport for the core QR pipeline, protocol agnostic: a payload is split into
//! animated QR frames, and camera frames are scanned and joined back into payloads.
//! What the payload means is the codec's business.

use bwk_bbqr::{Encoding, HEADER_LEN};
use bwk_qr::{
    config::QrSize,
    decoder::{Decoded, Decoder},
    encoder::Encoder,
    error::Error,
    image::Image,
};

use crate::{
    ffi,
    image::{rgb_to_luma, RGB_CHANNELS},
};

/// The encoding BBQR parts are written in, bwk-qr's default.
const ENCODING: Encoding = Encoding::Base32;

/// Splits `payload` into BBQR parts of at least `part_bytes`, one QR image each: the
/// frames are drawn at the smallest QR size a part that long fits, and carry as much as
/// that size holds.
pub fn frames(payload: &[u8], part_bytes: usize) -> Result<Vec<Image>, String> {
    let size = (1..=40)
        .filter_map(QrSize::from_version)
        .find(|size| ENCODING.part_bytes(size.bbqr_part_chars() - HEADER_LEN) >= part_bytes)
        .ok_or_else(|| format!("no QR size holds a {part_bytes} byte BBQR part"))?;
    Encoder::new(size)
        .with_bbqr_encoding(ENCODING)
        .encode_bbqr(payload)
        .map_err(|e| e.to_string())
}

/// What one scanned frame gave: the payloads it completed and the join progress.
pub struct ScanOutcome {
    pub payloads: Vec<Vec<u8>>,
    pub seen: usize,
    pub total: usize,
}

/// Joins BBQR parts read off successive RGB888 frames. Stateful: the parts seen so far
/// stay until a payload completes or `reset` drops them.
#[derive(Default)]
pub struct Scanner {
    decoder: Decoder,
    /// A plain code's text is a payload of its own, as an address code is.
    text: bool,
}

impl Scanner {
    pub fn new() -> Self {
        Self::default()
    }

    /// A scanner that also hands back the text of plain codes.
    pub fn with_text() -> Self {
        Self {
            text: true,
            ..Self::new()
        }
    }

    /// A frame that holds no readable part, or an unreadable one, completes nothing:
    /// a camera frame routinely does. Only the frame's centered square is read, shrunk
    /// by the decoder when it is large.
    pub fn scan(&mut self, rgb: &[u8], width: u32, height: u32) -> ScanOutcome {
        let decoded = Image::from_frame(rgb_to_luma(rgb), width, height)
            .and_then(|image| self.decoder.process_raw(&image))
            .unwrap_or_else(|e: Error| {
                log::debug!("bbqr: unreadable frame: {e}");
                None
            });
        let payloads = match decoded {
            Some(Decoded::Bytes(payload)) => vec![payload],
            Some(Decoded::Text(content)) if self.text => vec![content.into_bytes()],
            // A plain code is not a BBQR part: nothing to join.
            _ => Vec::new(),
        };
        let (seen, total) = self
            .decoder
            .progress()
            .map_or((0, 0), |progress| (progress.seen(), progress.total()));
        ScanOutcome {
            payloads,
            seen,
            total,
        }
    }

    pub fn reset(&mut self) {
        self.decoder.reset();
    }
}

// ===== Bridge =====

/// The frames of one payload, or why it could not be framed.
pub struct BbqrFrames {
    inner: Result<Vec<Image>, String>,
}

impl BbqrFrames {
    pub fn is_ok(&self) -> bool {
        self.inner.is_ok()
    }

    pub fn get_error(&self) -> String {
        self.inner.as_ref().err().cloned().unwrap_or_default()
    }

    pub fn count(&self) -> u32 {
        self.inner.as_ref().map_or(0, |frames| frames.len() as u32)
    }

    /// An index past the end answers with is_ok false.
    pub fn frame(&self, index: u32) -> ffi::QrImageResult {
        let image = match self.inner.as_ref() {
            Ok(frames) => frames.get(index as usize),
            Err(e) => return failed_image(e),
        };
        match image {
            Some(image) => ffi::QrImageResult {
                is_ok: true,
                error: String::new(),
                data: image.data().to_vec(),
                width: image.side(),
                height: image.side(),
            },
            None => failed_image(&format!("frame {index} is out of range")),
        }
    }
}

/// Stateless and touching nothing shared: safe on any thread.
pub fn bbqr_frames(payload: &[u8], part_bytes: u32) -> Box<BbqrFrames> {
    Box::new(BbqrFrames {
        inner: frames(payload, part_bytes as usize),
    })
}

pub struct BbqrScanner {
    scanner: Scanner,
}

impl BbqrScanner {
    /// `rgb` is RGB888, `width * height * 3` bytes.
    pub fn scan(&mut self, rgb: &[u8], width: u32, height: u32) -> ffi::BbqrScanResult {
        if rgb.len() != (width * height * RGB_CHANNELS) as usize {
            return failed_scan(&format!(
                "frame of {} bytes is not {width}x{height} RGB888",
                rgb.len()
            ));
        }
        let outcome = self.scanner.scan(rgb, width, height);
        ffi::BbqrScanResult {
            is_ok: true,
            error: String::new(),
            payloads: outcome
                .payloads
                .into_iter()
                .map(|data| ffi::QrPayload { data })
                .collect(),
            seen: outcome.seen as u32,
            total: outcome.total as u32,
        }
    }

    pub fn reset(&mut self) {
        self.scanner.reset();
    }
}

pub fn bbqr_scanner_new() -> Box<BbqrScanner> {
    Box::new(BbqrScanner {
        scanner: Scanner::new(),
    })
}

pub fn bbqr_text_scanner_new() -> Box<BbqrScanner> {
    Box::new(BbqrScanner {
        scanner: Scanner::with_text(),
    })
}

fn failed_image(error: &str) -> ffi::QrImageResult {
    ffi::QrImageResult {
        is_ok: false,
        error: error.to_string(),
        data: Vec::new(),
        width: 0,
        height: 0,
    }
}

fn failed_scan(error: &str) -> ffi::BbqrScanResult {
    ffi::BbqrScanResult {
        is_ok: false,
        error: error.to_string(),
        payloads: Vec::new(),
        seen: 0,
        total: 0,
    }
}

#[cfg(test)]
mod tests {
    use crate::bbqr::{frames, Scanner};
    use bwk_qr::{config::QrSize, encoder::Encoder, image::Image};

    fn payload() -> Vec<u8> {
        (0..=255u8).cycle().take(300).collect()
    }

    /// A grayscale QR image as the RGB888 frame a camera would hand over.
    fn to_rgb(image: &Image) -> Vec<u8> {
        grey_to_rgb(image.data())
    }

    fn grey_to_rgb(grey: &[u8]) -> Vec<u8> {
        grey.iter().flat_map(|&luma| [luma; 3]).collect()
    }

    #[test]
    fn payload_round_trips_through_frames_and_the_scanner() {
        let frames = frames(&payload(), 50).expect("payload frames");
        assert!(
            frames.len() > 1,
            "300 bytes in 50 byte parts should take several frames, got {}",
            frames.len()
        );

        let mut scanner = Scanner::new();
        let mut payloads = Vec::new();
        for (index, frame) in frames.iter().enumerate() {
            let outcome = scanner.scan(&to_rgb(frame), frame.side(), frame.side());
            if outcome.payloads.is_empty() {
                assert_eq!(
                    (outcome.seen, outcome.total),
                    (index + 1, frames.len()),
                    "frame {index}: parts seen of the total"
                );
            }
            payloads.extend(outcome.payloads);
        }
        assert_eq!(
            payloads,
            vec![payload()],
            "the joined payload is the original"
        );
    }

    fn address_code() -> Image {
        Encoder::new(QrSize::S125)
            .encode_text(ADDRESS)
            .expect("address code")
    }

    const ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

    #[test]
    fn a_text_scanner_reads_a_plain_code() {
        let code = address_code();
        let mut scanner = Scanner::with_text();
        let outcome = scanner.scan(&to_rgb(&code), code.side(), code.side());
        assert_eq!(
            outcome.payloads,
            vec![ADDRESS.as_bytes().to_vec()],
            "the plain code's text is the payload"
        );
    }

    const FRAME_WIDTH: u32 = 3840;
    const FRAME_HEIGHT: u32 = 2160;

    /// `code` drawn 12 times larger in the middle of a white 3840 x 2160 grey frame, as
    /// a 4K camera hands it over.
    fn ultra_hd(code: &Image) -> Vec<u8> {
        const SCALE: u32 = 12;
        let side = code.side() * SCALE;
        let mut data = vec![255; (FRAME_WIDTH * FRAME_HEIGHT) as usize];
        let (left, top) = ((FRAME_WIDTH - side) / 2, (FRAME_HEIGHT - side) / 2);
        for y in 0..side {
            for x in 0..side {
                data[((top + y) * FRAME_WIDTH + left + x) as usize] =
                    code.pixel(x / SCALE, y / SCALE);
            }
        }
        data
    }

    #[test]
    fn a_wide_frame_larger_than_the_scan_side_is_read() {
        let frame = ultra_hd(&address_code());
        let mut scanner = Scanner::with_text();
        let outcome = scanner.scan(&grey_to_rgb(&frame), FRAME_WIDTH, FRAME_HEIGHT);
        assert_eq!(
            outcome.payloads,
            vec![ADDRESS.as_bytes().to_vec()],
            "the frame is cropped to its square, shrunk and its code read"
        );
    }

    #[test]
    fn a_bbqr_scanner_ignores_a_plain_code() {
        let code = address_code();
        let mut scanner = Scanner::new();
        let outcome = scanner.scan(&to_rgb(&code), code.side(), code.side());
        assert!(
            outcome.payloads.is_empty(),
            "a plain code is no BBQR part, got {:?}",
            outcome.payloads
        );
    }

    #[test]
    fn reset_drops_the_parts_seen() {
        let frames = frames(&payload(), 50).expect("payload frames");
        let mut scanner = Scanner::new();
        let first = &frames[0];
        let outcome = scanner.scan(&to_rgb(first), first.side(), first.side());
        assert_eq!(outcome.seen, 1, "one part seen before the reset");

        scanner.reset();
        let second = &frames[1];
        let outcome = scanner.scan(&to_rgb(second), second.side(), second.side());
        assert_eq!(outcome.seen, 1, "the reset forgot the first part");
    }
}
