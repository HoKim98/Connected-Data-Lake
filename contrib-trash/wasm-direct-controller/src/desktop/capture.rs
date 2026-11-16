//! Native display enumeration and deterministic low-latency encoder plans.
use crate::Settings;
#[cfg(any(windows, target_os = "macos"))]
use alloc::format;
#[cfg(any(windows, target_os = "macos"))]
use alloc::string::ToString;
use alloc::vec::Vec;
use wasm_direct_console::desktop::Monitor;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
pub async fn monitors(settings: &Settings) -> Result<Vec<Monitor>> {
    cfg_select! {
        windows => {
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
            Ok(list)
        }
        target_os = "macos" => {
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
            #[link(name = "SystemConfiguration", kind = "framework")]
            unsafe extern "C" {
                fn SCDynamicStoreCopyConsoleUser(
                    store: *const core::ffi::c_void,
                    uid: *mut u32,
                    gid: *mut u32,
                ) -> *const core::ffi::c_void;
            }
            #[link(name = "CoreFoundation", kind = "framework")]
            unsafe extern "C" {
                fn CFRelease(value: *const core::ffi::c_void);
            }
            let _ = settings;
            // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
            // 환경에서는 트레이 아이콘을 가져야 한다."
            // The window server admits the resident once a console user
            // signs in, and a display query before that leaves the process
            // without a window server connection for its whole life. The
            // listing starts with the console user's session, so the tray
            // and every capture open on the one live connection.
            let mut uid = 0;
            let user = unsafe {
                SCDynamicStoreCopyConsoleUser(
                    core::ptr::null(),
                    &mut uid,
                    core::ptr::null_mut(),
                )
            };
            if user.is_null() {
                return Ok(Vec::new());
            }
            unsafe { CFRelease(user) };
            if uid == 0 {
                return Ok(Vec::new());
            }
            let mut ids = [0u32; 64];
            let mut total = 0;
            unsafe {
                if CGGetActiveDisplayList(64, ids.as_mut_ptr(), &mut total) != 0 {
                    return Err(ErrorKind::Other.into());
                }
                Ok(ids[..usize::try_from(total).unwrap_or(0).min(64)]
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
                    .collect())
            }
        }
        target_os = "linux" => super::linux::monitors(settings).await,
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
