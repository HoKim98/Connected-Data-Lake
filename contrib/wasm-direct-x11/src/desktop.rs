//! Desktop observations use the same eDMA X11 connection as guest windows.
extern crate alloc;

use alloc::{string::String, vec::Vec};
use core::net::SocketAddr;

use wasm_direct_core::{error::ErrorKind, result::Result};

use crate::{
    consts::desktop::*,
    display::{COOKIE_NAME, Display},
    wire::{Conn, Setup, i16_at, pad4, u16_at, u32_at},
};

/// An active RANDR monitor in root-window coordinates.
#[derive(Clone, Debug)]
pub struct Monitor {
    pub name: String,
    pub primary: bool,
    pub x: i16,
    pub y: i16,
    pub width: u16,
    pub height: u16,
    pub refresh_hz: Option<u16>,
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
pub(crate) async fn connect(display: &Display) -> Result<(Conn, Setup)> {
    let mut conn = match display.name.unix_path() {
        Some(path) => Conn::connect_unix(&path).await?,
        None => Conn::connect(SocketAddr::V4(display.address)).await?,
    };
    let (name, cookie): (&[u8], &[u8]) = match &display.cookie {
        Some(cookie) => (COOKIE_NAME, cookie),
        None => (b"", b""),
    };
    match conn.setup(name, cookie, display.name.screen).await {
        Ok(setup) => Ok((conn, setup)),
        Err(error) => {
            conn.close().await;
            Err(error)
        }
    }
}

pub(crate) async fn atom(conn: &mut Conn, name: &str) -> Result<u32> {
    conn.begin(16, 0, 8 + name.len() + pad4(name.len()));
    conn.u16(name.len() as u16);
    conn.u16(0);
    conn.bytes(name.as_bytes());
    conn.pad();
    Ok(u32_at(&conn.reply(conn.seq).await?, 8))
}

pub(crate) fn property(
    conn: &mut Conn,
    window: u32,
    name: u32,
    kind: u32,
    format: u8,
    data: &[u8],
) {
    conn.begin(18, 0, 24 + data.len() + pad4(data.len()));
    conn.u32(window);
    conn.u32(name);
    conn.u32(kind);
    conn.u8(format);
    conn.u8(0);
    conn.u16(0);
    conn.u32((data.len() / usize::from(format / 8)) as u32);
    conn.bytes(data);
    conn.pad();
}

pub(crate) async fn property_u32(
    conn: &mut Conn,
    window: u32,
    name: u32,
) -> Result<Option<u32>> {
    conn.begin(20, 0, 24);
    conn.u32(window);
    conn.u32(name);
    conn.u32(0);
    conn.u32(0);
    conn.u32(1);
    let reply = conn.reply(conn.seq).await?;
    Ok((reply[1] == 32 && reply.len() >= 36).then(|| u32_at(&reply, 32)))
}

/// Reads active monitor names and rectangles, then releases its connection.
// 교시: "wasm-direct-x11 는 장식이냐?"
pub async fn monitors(display: &Display) -> Result<Vec<Monitor>> {
    let (mut conn, setup) = connect(display).await?;
    let answer = read_monitors(&mut conn, &setup).await;
    conn.close().await;
    answer
}

async fn read_monitors(conn: &mut Conn, setup: &Setup) -> Result<Vec<Monitor>> {
    conn.begin(98, 0, 8 + RANDR.len() + pad4(RANDR.len()));
    conn.u16(RANDR.len() as u16);
    conn.u16(0);
    conn.bytes(RANDR.as_bytes());
    conn.pad();
    let reply = conn.reply(conn.seq).await?;
    if reply[8] == 0 {
        return Err(ErrorKind::NotFound.into());
    }
    let major = reply[9];
    conn.begin(major, 0, 12);
    conn.u32(RANDR_VERSION.0);
    conn.u32(RANDR_VERSION.1);
    conn.reply(conn.seq).await?;
    conn.begin(major, RANDR_MONITORS, 12);
    conn.u32(setup.root);
    conn.u8(1);
    conn.u8(0);
    conn.u16(0);
    let reply = conn.reply(conn.seq).await?;
    let count = u32_at(&reply, 12);
    let rates = active_rates(conn, setup.root, major)
        .await
        .unwrap_or_default();
    let mut offset = 32;
    let mut monitors = Vec::new();
    for _ in 0..count {
        let bytes = reply
            .get(offset..offset + MONITOR_BYTES)
            .ok_or(ErrorKind::InvalidData)?;
        let name = u32_at(bytes, 0);
        conn.begin(17, 0, 8);
        conn.u32(name);
        let name = conn.reply(conn.seq).await?;
        let len = usize::from(u16_at(&name, 8));
        let name = name.get(32..32 + len).ok_or(ErrorKind::InvalidData)?;
        let outputs = usize::from(u16_at(bytes, 6));
        let output_ids = reply
            .get(offset + MONITOR_BYTES..offset + MONITOR_BYTES + outputs * 4)
            .ok_or(ErrorKind::InvalidData)?;
        let refresh_hz = output_ids
            .chunks_exact(4)
            .map(|id| {
                let id = u32_at(id, 0);
                rates
                    .iter()
                    .find(|(output, _)| *output == id)
                    .map(|(_, hz)| *hz)
            })
            .collect::<Option<Vec<_>>>()
            .and_then(|rates| rates.into_iter().min());
        monitors.push(Monitor {
            name: String::from_utf8_lossy(name).into_owned(),
            primary: bytes[4] != 0,
            x: i16_at(bytes, 8),
            y: i16_at(bytes, 10),
            width: u16_at(bytes, 12),
            height: u16_at(bytes, 14),
            refresh_hz,
        });
        offset += MONITOR_BYTES + outputs * 4;
    }
    Ok(monitors)
}

async fn active_rates(
    conn: &mut Conn,
    root: u32,
    major: u8,
) -> Result<Vec<(u32, u16)>> {
    const GET_SCREEN_RESOURCES_CURRENT: u8 = 25;
    const GET_CRTC_INFO: u8 = 20;
    const MODE_BYTES: usize = 32;
    conn.begin(major, GET_SCREEN_RESOURCES_CURRENT, 8);
    conn.u32(root);
    let resources = conn.reply(conn.seq).await?;
    let timestamp = u32_at(&resources, 12);
    let crtcs = usize::from(u16_at(&resources, 16));
    let outputs = usize::from(u16_at(&resources, 18));
    let modes = usize::from(u16_at(&resources, 20));
    let start = 32 + (crtcs + outputs) * 4;
    let modes = resources
        .get(start..start + modes * MODE_BYTES)
        .ok_or(ErrorKind::InvalidData)?;
    let mut rates = Vec::new();
    for crtc in resources[32..32 + crtcs * 4].chunks_exact(4) {
        conn.begin(major, GET_CRTC_INFO, 12);
        conn.u32(u32_at(crtc, 0));
        conn.u32(timestamp);
        let reply = conn.reply(conn.seq).await?;
        let mode_id = u32_at(&reply, 20);
        if reply[1] != 0 || mode_id == 0 {
            continue;
        }
        let Some(mode) = modes
            .chunks_exact(MODE_BYTES)
            .find(|mode| u32_at(mode, 0) == mode_id)
        else {
            continue;
        };
        let mut clock = u64::from(u32_at(mode, 8));
        let mut total =
            u64::from(u16_at(mode, 16)) * u64::from(u16_at(mode, 24));
        let flags = u32_at(mode, 28);
        if flags & 0x10 != 0 {
            clock *= 2;
        } // Interlace
        if flags & 0x20 != 0 {
            total *= 2;
        } // DoubleScan
        if total == 0 {
            continue;
        }
        let rate = (clock + total / 2) / total;
        let Ok(rate) = u16::try_from(rate) else {
            continue;
        };
        let count = usize::from(u16_at(&reply, 28));
        let active = reply
            .get(32..32 + count * 4)
            .ok_or(ErrorKind::InvalidData)?;
        rates.extend(
            active
                .chunks_exact(4)
                .map(|output| (u32_at(output, 0), rate)),
        );
    }
    Ok(rates)
}
