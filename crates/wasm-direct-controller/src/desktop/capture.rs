//! Native display enumeration and deterministic low-latency encoder plans.
use crate::{Settings, tool::Job};
#[cfg(any(windows, target_os = "macos"))]
use alloc::format;
use alloc::{string::ToString, vec::Vec};
use core::time::Duration;
use wasm_direct_console::desktop::Monitor;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
pub async fn monitors(settings: &Settings) -> Result<Vec<Monitor>> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::{
            Foundation::{LPARAM, RECT},
            Graphics::Gdi::{
                EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR,
                MONITORINFO,
            },
        };
        unsafe extern "system" fn collect(
            display: HMONITOR,
            _dc: HDC,
            _rect: *mut RECT,
            data: LPARAM,
        ) -> i32 {
            let list = unsafe { &mut *(data as *mut Vec<Monitor>) };
            let mut info: MONITORINFO = unsafe { core::mem::zeroed() };
            info.cbSize = core::mem::size_of::<MONITORINFO>() as u32;
            if unsafe { GetMonitorInfoW(display, &mut info) } != 0 {
                let r = info.rcMonitor;
                list.push(Monitor {
                    id: list.len().to_string(),
                    name: format!("디스플레이 {}", list.len() + 1),
                    x: r.left,
                    y: r.top,
                    width: u32::try_from(r.right - r.left).unwrap_or(0),
                    height: u32::try_from(r.bottom - r.top).unwrap_or(0),
                    primary: info.dwFlags & 1 != 0,
                });
            }
            1
        }
        let _ = settings;
        let mut list = Vec::<Monitor>::new();
        // SAFETY: callback is synchronous; data points to the live output
        // vector.
        unsafe {
            EnumDisplayMonitors(
                core::ptr::null_mut(),
                core::ptr::null(),
                Some(collect),
                core::ptr::from_mut(&mut list) as LPARAM,
            );
        }
        return Ok(list);
    }
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct Point {
            x: f64,
            y: f64,
        }
        #[repr(C)]
        struct Size {
            width: f64,
            height: f64,
        }
        #[repr(C)]
        struct Rect {
            origin: Point,
            size: Size,
        }
        #[link(name = "CoreGraphics", kind = "framework")]
        unsafe extern "C" {
            fn CGGetActiveDisplayList(
                count: u32,
                displays: *mut u32,
                total: *mut u32,
            ) -> i32;
            fn CGDisplayBounds(display: u32) -> Rect;
            fn CGMainDisplayID() -> u32;
        }
        let _ = settings;
        let mut ids = [0u32; 64];
        let mut total = 0;
        unsafe {
            if CGGetActiveDisplayList(64, ids.as_mut_ptr(), &mut total) != 0 {
                return Err(ErrorKind::Other.into());
            }
            return Ok(ids[..usize::try_from(total).unwrap_or(0).min(64)]
                .iter()
                .enumerate()
                .map(|(index, &id)| {
                    let r = CGDisplayBounds(id);
                    Monitor {
                        id: index.to_string(),
                        name: format!("디스플레이 {}", index + 1),
                        x: r.origin.x as i32,
                        y: r.origin.y as i32,
                        width: r.size.width as u32,
                        height: r.size.height as u32,
                        primary: id == CGMainDisplayID(),
                    }
                })
                .collect());
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let exit = settings
            .tools()
            .run(
                Job::new("xrandr", &["--listmonitors"]),
                Duration::from_secs(5),
            )
            .await;
        if !exit.ok() {
            bail!(
                NotFound,
                "screen capture requires the active desktop display session: {}",
                exit.reason()
            );
        }
        let mut list = Vec::new();
        for line in exit.stdout.lines().skip(1) {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 3 {
                continue;
            }
            let geometry = fields[2];
            let Some((w, rest)) = geometry.split_once('x') else {
                continue;
            };
            let at = rest
                .char_indices()
                .find(|(_, c)| *c == '+' || *c == '-')
                .map(|(i, _)| i);
            let Some(at) = at else {
                continue;
            };
            let h = &rest[..at];
            let coords = &rest[at..];
            let split = coords
                .char_indices()
                .skip(1)
                .find(|(_, c)| *c == '+' || *c == '-')
                .map(|(i, _)| i);
            let Some(split) = split else {
                continue;
            };
            let parse =
                |s: &str| s.split('/').next().unwrap_or("").parse::<u32>();
            if let (Ok(width), Ok(height), Ok(x), Ok(y)) = (
                parse(w),
                parse(h),
                coords[..split].parse(),
                coords[split..].parse(),
            ) {
                list.push(Monitor {
                    id: list.len().to_string(),
                    name: fields.last().unwrap_or(&"Display").to_string(),
                    width,
                    height,
                    x,
                    y,
                    primary: fields[1].contains('*'),
                });
            }
        }
        Ok(list)
    }
}
pub fn bounds(monitors: &[Monitor], selected: &str) -> Result<Monitor> {
    let list = monitors
        .iter()
        .filter(|m| selected == "all" || m.id == selected)
        .collect::<Vec<_>>();
    if list.is_empty() {
        bail!(NotFound, "selected monitor is no longer connected");
    }
    let x = list.iter().map(|m| m.x).min().unwrap_or(0);
    let y = list.iter().map(|m| m.y).min().unwrap_or(0);
    let right = list
        .iter()
        .map(|m| i64::from(m.x) + i64::from(m.width))
        .max()
        .unwrap_or(0);
    let bottom = list
        .iter()
        .map(|m| i64::from(m.y) + i64::from(m.height))
        .max()
        .unwrap_or(0);
    Ok(Monitor {
        id: selected.into(),
        name: if selected == "all" {
            "전체 모니터".into()
        } else {
            list[0].name.clone()
        },
        x,
        y,
        width: u32::try_from(right - i64::from(x))
            .map_err(|_| ErrorKind::InvalidData)?,
        height: u32::try_from(bottom - i64::from(y))
            .map_err(|_| ErrorKind::InvalidData)?,
        primary: selected == "all" || list[0].primary,
    })
}
pub use super::gstreamer::{capabilities, select_encoder, video_args};
