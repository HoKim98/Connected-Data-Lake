//! Converts changed BGRx tiles into a persistent I420 frame.

use alloc::{vec, vec::Vec};

const TILE: usize = 16;

pub(super) struct Tiles {
    width: usize,
    height: usize,
    pub(super) rows: usize,
    pub(super) cols: usize,
    pub(super) active: Vec<u8>,
    previous: Vec<u8>,
    image: Vec<u8>,
}

impl Tiles {
    pub(super) fn new(width: u16, height: u16) -> Self {
        let (width, height) = (usize::from(width), usize::from(height));
        let rows = height.div_ceil(TILE);
        let cols = width.div_ceil(TILE);
        Self {
            width,
            height,
            rows,
            cols,
            active: vec![0; rows * cols],
            previous: Vec::new(),
            image: vec![0; width * height * 3 / 2],
        }
    }

    pub(super) fn image(&self) -> &[u8] {
        &self.image
    }

    pub(super) fn planes(&self) -> ([usize; 3], [usize; 3]) {
        let luma = self.width * self.height;
        (
            [0, luma, luma + luma / 4],
            [self.width, self.width / 2, self.width / 2],
        )
    }

    /// Returns whether visible pixels changed. The unused BGRx byte does not
    /// affect the active map. The first frame always converts every tile.
    pub(super) fn convert(&mut self, current: &[u8]) -> Option<bool> {
        let stride = self.width * 4;
        if current.len() != stride * self.height {
            return None;
        }
        if self.previous.is_empty() {
            self.active.fill(1);
            self.previous.extend_from_slice(current);
        } else {
            self.active.fill(0);
            for (row, (now, before)) in current
                .chunks_exact(stride)
                .zip(self.previous.chunks_exact_mut(stride))
                .enumerate()
            {
                if now == before {
                    continue;
                }
                let start = row / TILE * self.cols;
                for ((active, now), before) in self.active[start..][..self.cols]
                    .iter_mut()
                    .zip(now.chunks(TILE * 4))
                    .zip(before.chunks(TILE * 4))
                {
                    if *active == 0 && now != before {
                        *active = u8::from(
                            now.chunks_exact(4)
                                .zip(before.chunks_exact(4))
                                .any(|(now, before)| now[..3] != before[..3]),
                        );
                    }
                }
                before.copy_from_slice(now);
            }
        }
        let mut changed = false;
        let (offset, plane_stride) = self.planes();
        for (index, &active) in self.active.iter().enumerate() {
            if active == 0 {
                continue;
            }
            changed = true;
            let x = index % self.cols * TILE;
            let y = index / self.cols * TILE;
            let end_x = self.width.min(x + TILE);
            let end_y = self.height.min(y + TILE);
            for y in (y..end_y).step_by(2) {
                let start = y * stride + x * 4;
                let bytes = (end_x - x) * 4;
                let top = &current[start..start + bytes];
                let bottom = &current[start + stride..start + stride + bytes];
                for (pair, (top, bottom)) in
                    top.chunks_exact(8).zip(bottom.chunks_exact(8)).enumerate()
                {
                    let pixels =
                        [&top[..4], &top[4..], &bottom[..4], &bottom[4..]];
                    let mut rgb = [0; 3];
                    for (pixel, bytes) in pixels.into_iter().enumerate() {
                        let [b, g, r] =
                            [bytes[0], bytes[1], bytes[2]].map(i32::from);
                        self.image[(y + pixel / 2) * plane_stride[0]
                            + x
                            + pair * 2
                            + pixel % 2] =
                            (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16)
                                as u8;
                        rgb[0] += r;
                        rgb[1] += g;
                        rgb[2] += b;
                    }
                    let [r, g, b] = rgb;
                    let chroma = y / 2 * plane_stride[1] + x / 2 + pair;
                    self.image[offset[1] + chroma] =
                        (((-38 * r - 74 * g + 112 * b + 512) >> 10) + 128)
                            as u8;
                    self.image[offset[2] + chroma] =
                        (((112 * r - 94 * g - 18 * b + 512) >> 10) + 128) as u8;
                }
            }
        }
        Some(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_only_changed_tiles_and_keeps_partial_edges() {
        let mut tiles = Tiles::new(18, 18);
        let mut frame = vec![0; 18 * 18 * 4];
        assert_eq!(tiles.convert(&frame), Some(true));
        assert_eq!(tiles.active, [1, 1, 1, 1]);
        assert_eq!(tiles.image()[0], 16);
        frame[3] = 77;
        assert_eq!(tiles.convert(&frame), Some(false));
        assert_eq!(tiles.active, [0, 0, 0, 0]);

        for y in 16..18 {
            for x in 16..18 {
                frame[(y * 18 + x) * 4 + 2] = 255;
            }
        }
        assert_eq!(tiles.convert(&frame), Some(true));
        assert_eq!(tiles.active, [0, 0, 0, 1]);
        let (offset, _) = tiles.planes();
        assert_eq!(tiles.image()[0], 16);
        assert_eq!(tiles.image()[17 * 18 + 17], 82);
        assert_eq!(tiles.image()[offset[1] + 80], 90);
        assert_eq!(tiles.image()[offset[2] + 80], 240);
        assert_eq!(tiles.convert(&frame), Some(false));
        assert_eq!(tiles.convert(&frame[..4]), None);
    }
}
