// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const ICON_FRAMES: [(usize, usize, usize, usize); 7] = [
    (16, 0, 0, 7),
    (24, 1, 1, 9),
    (32, 1, 1, 11),
    (48, 2, 2, 17),
    (64, 2, 3, 22),
    (128, 4, 5, 43),
    (256, 9, 10, 86),
];
pub(super) const ICON_HEADER_BYTES: usize = 6;
pub(super) const ICON_ENTRY_BYTES: usize = 16;
pub(super) const BITMAP_HEADER_BYTES: usize = 40;
pub(super) const PIXEL_CHANNELS: usize = 4;
pub(super) const ALPHA_MAX: u32 = 255;
pub(super) const POND_WIDTH: usize = 110;
pub(super) const POND_HEIGHT: usize = 83;
pub(super) const POND_SAMPLES: usize = 4;
pub(super) const POND_PIXELS: &[u8; POND_WIDTH * POND_HEIGHT * PIXEL_CHANNELS] =
    include_bytes!("../../assets/data-pond.rgba");
