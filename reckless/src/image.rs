//! Raw raster helpers for the QR scanner.

/// Luma weights (ITU-R BT.601, times 1000), so the conversion is exact integer math.
const LUMA_RED: u32 = 299;
const LUMA_GREEN: u32 = 587;
const LUMA_BLUE: u32 = 114;
pub const RGB_CHANNELS: u32 = 3;

/// RGB888 to one byte per pixel.
pub fn rgb_to_luma(rgb: &[u8]) -> Vec<u8> {
    rgb.chunks_exact(RGB_CHANNELS as usize)
        .map(|pixel| {
            ((u32::from(pixel[0]) * LUMA_RED
                + u32::from(pixel[1]) * LUMA_GREEN
                + u32::from(pixel[2]) * LUMA_BLUE)
                / 1000) as u8
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::image::rgb_to_luma;

    #[test]
    fn rgb_to_luma_uses_known_weights() {
        let rgb = [255u8, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255];
        assert_eq!(rgb_to_luma(&rgb), vec![76, 149, 29, 255]);
    }
}
