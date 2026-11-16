//! The PPT Data Pond mark keeps its original pixels and proportions.
// 교시: "웹사이트 로고, 아이콘, 패널 아이콘 등 대표 심볼은 이 PPT 에
// 있는 \"Data Pond\" (파란색에 물결표 3개 있는 것) 로 한다."
use super::consts::*;

pub fn rgba() -> Vec<u8> {
    let height = (ICON_SIZE * POND_HEIGHT + POND_WIDTH / 2) / POND_WIDTH;
    let top = (ICON_SIZE - height) / 2;
    let mut bytes = vec![0; ICON_SIZE * ICON_SIZE * PIXEL_CHANNELS];
    for y in 0..height {
        for x in 0..ICON_SIZE {
            let mut color = [0u32; PIXEL_CHANNELS];
            for sy in 0..POND_SAMPLES {
                for sx in 0..POND_SAMPLES {
                    let px = ((x * POND_SAMPLES + sx) * 2 + 1) * POND_WIDTH
                        / (ICON_SIZE * POND_SAMPLES * 2);
                    let py = ((y * POND_SAMPLES + sy) * 2 + 1) * POND_HEIGHT
                        / (height * POND_SAMPLES * 2);
                    let source = (py * POND_WIDTH + px) * PIXEL_CHANNELS;
                    let alpha = u32::from(POND_PIXELS[source + 3]);
                    for channel in 0..3 {
                        color[channel] +=
                            u32::from(POND_PIXELS[source + channel]) * alpha;
                    }
                    color[3] += alpha;
                }
            }
            let target = ((y + top) * ICON_SIZE + x) * PIXEL_CHANNELS;
            for channel in 0..3 {
                bytes[target + channel] =
                    (color[channel] / color[3].max(1)) as u8;
            }
            bytes[target + 3] =
                (color[3] / (POND_SAMPLES * POND_SAMPLES) as u32) as u8;
        }
    }
    bytes
}

#[cfg(windows)]
pub fn resource() -> Vec<u8> {
    let pixels = rgba();
    let mut bytes =
        vec![0u8; 40 + ICON_SIZE * ICON_SIZE * 4 + ICON_SIZE * ICON_SIZE / 8];
    for (offset, value) in [
        (0, 40u32),
        (4, ICON_SIZE as u32),
        (8, (ICON_SIZE * 2) as u32),
        (20, (ICON_SIZE * ICON_SIZE * 4) as u32),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&32u16.to_le_bytes());
    for y in 0..ICON_SIZE {
        for x in 0..ICON_SIZE {
            let source = (y * ICON_SIZE + x) * 4;
            let target = 40 + ((ICON_SIZE - 1 - y) * ICON_SIZE + x) * 4;
            let alpha = u16::from(pixels[source + 3]);
            for channel in 0..3 {
                bytes[target + channel] =
                    (u16::from(pixels[source + 2 - channel]) * alpha / 255)
                        as u8;
            }
            bytes[target + 3] = pixels[source + 3];
        }
    }
    bytes
}
