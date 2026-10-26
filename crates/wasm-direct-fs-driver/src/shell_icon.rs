//! Windows device artwork keeps the same Data Pond badge at every size.
// 교시: "VPN 장치 아이콘에도 드라이브와 같은 조치를 한다. 즉,
// 아이콘이 있는 모든 것에 이러한 조치를 수행하라."
mod consts;

use self::consts::*;
use alloc::{vec, vec::Vec};
use core::ptr::null_mut;
use wasm_direct_core::{error::Error, result::Result};
use windows_sys::Win32::{
    Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC,
        CreateDIBSection, DIB_RGB_COLORS, DeleteDC, DeleteObject, GdiFlush,
        HBITMAP, HDC, HGDIOBJ, SelectObject,
    },
    UI::{
        Shell::{
            SHDefExtractIconW, SHGSI_ICONLOCATION, SHGetStockIconInfo,
            SHSTOCKICONID, SHSTOCKICONINFO,
        },
        WindowsAndMessaging::{DI_NORMAL, DestroyIcon, DrawIconEx},
    },
};

struct Surface {
    dc: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
    pixels: *mut u8,
}

impl Surface {
    fn new(size: usize) -> Result<Self> {
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: size as i32,
                biHeight: -(size as i32),
                biPlanes: 1,
                biBitCount: (PIXEL_CHANNELS * u8::BITS as usize) as u16,
                biCompression: BI_RGB,
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: this task alone owns the memory DC and its DIB selection.
        unsafe {
            let dc = CreateCompatibleDC(null_mut());
            if dc.is_null() {
                return Err(Error::last_os_error());
            }
            let mut pixels = null_mut();
            let bitmap = CreateDIBSection(
                dc,
                &info,
                DIB_RGB_COLORS,
                &mut pixels,
                null_mut(),
                0,
            );
            if bitmap.is_null() {
                let error = Error::last_os_error();
                DeleteDC(dc);
                return Err(error);
            }
            let previous = SelectObject(dc, bitmap);
            Ok(Self {
                dc,
                bitmap,
                previous,
                pixels: pixels.cast(),
            })
        }
    }
}

impl Drop for Surface {
    fn drop(&mut self) {
        // SAFETY: restore the DC before destroying its owned bitmap.
        unsafe {
            SelectObject(self.dc, self.previous);
            DeleteObject(self.bitmap);
            DeleteDC(self.dc);
        }
    }
}

fn frame(
    stock: &SHSTOCKICONINFO,
    layout: (usize, usize, usize, usize),
) -> Result<Vec<u8>> {
    let (size, left, top, width) = layout;
    let surface = Surface::new(size)?;
    let mut icon = null_mut();
    // SAFETY: the stock path is terminated; the output is an owned HICON.
    let result = unsafe {
        SHDefExtractIconW(
            stock.szPath.as_ptr(),
            stock.iIcon,
            0,
            &mut icon,
            null_mut(),
            size as u32,
        )
    };
    if result != 0 {
        return Err(Error::from_raw_os_error(result));
    }
    // SAFETY: the DIB has size * size initialized BGRA pixels. GdiFlush
    // completes drawing before this task reads its exclusively owned bytes.
    let pixels = unsafe {
        core::ptr::write_bytes(surface.pixels, 0, size * size * PIXEL_CHANNELS);
        let drawn = DrawIconEx(
            surface.dc,
            0,
            0,
            icon,
            size as i32,
            size as i32,
            0,
            null_mut(),
            DI_NORMAL,
        );
        let error = Error::last_os_error();
        DestroyIcon(icon);
        if drawn == 0 {
            return Err(error);
        }
        GdiFlush();
        core::slice::from_raw_parts_mut(
            surface.pixels,
            size * size * PIXEL_CHANNELS,
        )
    };
    let height = (width * POND_HEIGHT + POND_WIDTH / 2) / POND_WIDTH;
    let top = top + (width - height) / 2;
    for y in 0..height {
        for x in 0..width {
            let mut sample = [0u32; PIXEL_CHANNELS];
            for sy in 0..POND_SAMPLES {
                for sx in 0..POND_SAMPLES {
                    let px = ((x * POND_SAMPLES + sx) * 2 + 1) * POND_WIDTH
                        / (width * POND_SAMPLES * 2);
                    let py = ((y * POND_SAMPLES + sy) * 2 + 1) * POND_HEIGHT
                        / (height * POND_SAMPLES * 2);
                    let offset = (py * POND_WIDTH + px) * PIXEL_CHANNELS;
                    let alpha = u32::from(POND_PIXELS[offset + 3]);
                    for channel in 0..3 {
                        sample[channel] +=
                            u32::from(POND_PIXELS[offset + 2 - channel])
                                * alpha;
                    }
                    sample[3] += alpha;
                }
            }
            let count = (POND_SAMPLES * POND_SAMPLES) as u32;
            let alpha = sample[3] / count;
            let offset = ((top + y) * size + left + x) * PIXEL_CHANNELS;
            for channel in 0..3 {
                pixels[offset + channel] = (sample[channel]
                    / (count * ALPHA_MAX)
                    + u32::from(pixels[offset + channel]) * (ALPHA_MAX - alpha)
                        / ALPHA_MAX)
                    as u8;
            }
            pixels[offset + 3] = (alpha
                + u32::from(pixels[offset + 3]) * (ALPHA_MAX - alpha)
                    / ALPHA_MAX) as u8;
        }
    }
    let mask_stride = size.div_ceil(u32::BITS as usize) * size_of::<u32>();
    let mut bytes =
        vec![0u8; BITMAP_HEADER_BYTES + pixels.len() + mask_stride * size];
    for (offset, value) in [
        (0, BITMAP_HEADER_BYTES as u32),
        (4, size as u32),
        (8, (size * 2) as u32),
        (20, pixels.len() as u32),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(
        &(PIXEL_CHANNELS as u16 * u8::BITS as u16).to_le_bytes(),
    );
    for y in 0..size {
        for x in 0..size {
            let source = (y * size + x) * PIXEL_CHANNELS;
            let target = BITMAP_HEADER_BYTES
                + ((size - 1 - y) * size + x) * PIXEL_CHANNELS;
            let alpha = u32::from(pixels[source + 3]);
            for channel in 0..3 {
                bytes[target + channel] = (u32::from(pixels[source + channel])
                    * ALPHA_MAX
                    / alpha.max(1))
                .min(ALPHA_MAX) as u8;
            }
            bytes[target + 3] = alpha as u8;
            if alpha == 0 {
                bytes[BITMAP_HEADER_BYTES
                    + pixels.len()
                    + (size - 1 - y) * mask_stride
                    + x / 8] |= 0x80 >> (x % 8);
            }
        }
    }
    Ok(bytes)
}

pub fn file(kind: SHSTOCKICONID) -> Result<Vec<u8>> {
    let mut stock = SHSTOCKICONINFO {
        cbSize: size_of::<SHSTOCKICONINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: correctly sized writable stock-icon information.
    let result =
        unsafe { SHGetStockIconInfo(kind, SHGSI_ICONLOCATION, &mut stock) };
    if result != 0 {
        return Err(Error::from_raw_os_error(result));
    }
    let mut bytes =
        vec![0u8; ICON_HEADER_BYTES + ICON_ENTRY_BYTES * ICON_FRAMES.len()];
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[4..6].copy_from_slice(&(ICON_FRAMES.len() as u16).to_le_bytes());
    for (index, layout) in ICON_FRAMES.into_iter().enumerate() {
        let image = frame(&stock, layout)?;
        let offset = ICON_HEADER_BYTES + index * ICON_ENTRY_BYTES;
        bytes[offset] = layout.0 as u8;
        bytes[offset + 1] = layout.0 as u8;
        bytes[offset + 4..offset + 6].copy_from_slice(&1u16.to_le_bytes());
        bytes[offset + 6..offset + 8].copy_from_slice(&32u16.to_le_bytes());
        bytes[offset + 8..offset + 12]
            .copy_from_slice(&(image.len() as u32).to_le_bytes());
        let position = bytes.len() as u32;
        bytes[offset + 12..offset + 16]
            .copy_from_slice(&position.to_le_bytes());
        bytes.extend(image);
    }
    Ok(bytes)
}
