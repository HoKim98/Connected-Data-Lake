//! Monitor selection and translation from capture pixels to desktop
//! coordinates.

use alloc::{format, string::String, vec::Vec};

use serde::Serialize;
use wasm_direct_core::{error::ErrorKind, result::Result};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Monitor {
    id: u32,
    name: String,
    primary: bool,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    #[serde(rename = "captureWidth")]
    capture_width: u32,
    #[serde(rename = "captureHeight")]
    capture_height: u32,
    #[serde(rename = "maxFps", skip_serializing_if = "Option::is_none")]
    max_fps: Option<u16>,
    #[serde(skip)]
    resolution: Option<Resolution>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Resolution {
    pub(super) width: u16,
    pub(super) height: u16,
}

impl Resolution {
    pub(super) fn parse(value: &str) -> Result<Self> {
        let axis = |value: &str| {
            value
                .parse::<u16>()
                .ok()
                .filter(|axis| {
                    (2..=4096).contains(axis) && axis.is_multiple_of(2)
                })
                .ok_or(ErrorKind::InvalidInput)
        };
        let (width, height) =
            value.split_once('x').ok_or(ErrorKind::InvalidInput)?;
        Ok(Self {
            width: axis(width)?,
            height: axis(height)?,
        })
    }
}

impl Monitor {
    pub(super) fn id(&self) -> u32 {
        self.id
    }

    pub(super) fn limit_fps(&self, requested: u8) -> u8 {
        self.max_fps
            .map_or(requested, |limit| u16::from(requested).min(limit) as u8)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn is_primary(&self) -> bool {
        self.primary
    }

    pub(super) fn with_resolution(
        mut self,
        resolution: Option<Resolution>,
    ) -> Self {
        self.resolution = resolution.filter(|size| {
            (u32::from(size.width), u32::from(size.height))
                != (self.capture_width, self.capture_height)
        });
        self
    }

    pub(super) fn resolution(&self) -> Option<Resolution> {
        self.resolution
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    pub(super) fn encoded_size(&self) -> Option<Resolution> {
        self.resolution.or_else(|| {
            Some(Resolution {
                width: u16::try_from(self.capture_width).ok().filter(
                    |width| {
                        (2..=4096).contains(width) && width.is_multiple_of(2)
                    },
                )?,
                height: u16::try_from(self.capture_height).ok().filter(
                    |height| {
                        (2..=4096).contains(height) && height.is_multiple_of(2)
                    },
                )?,
            })
        })
    }

    pub(super) fn source(&self) -> Vec<String> {
        cfg_select! {
            target_os = "linux" => alloc::vec![
                format!("startx={}", self.x),
                format!("starty={}", self.y),
                format!(
                    "endx={}",
                    i64::from(self.x) + i64::from(self.width) - 1
                ),
                format!(
                    "endy={}",
                    i64::from(self.y) + i64::from(self.height) - 1
                ),
            ],
            target_os = "macos" => {
                alloc::vec![format!("device-index={}", self.id)]
            }
            windows => alloc::vec![format!("monitor-index={}", self.id)],
        }
    }

    pub(super) fn position(
        monitor: Option<&Self>,
        x: [u8; 2],
        y: [u8; 2],
    ) -> (i32, i32) {
        let (x, y) = (u16::from_be_bytes(x), u16::from_be_bytes(y));
        match monitor {
            Some(monitor) => (
                coordinate(
                    x,
                    monitor.resolution.map_or(monitor.capture_width, |size| {
                        u32::from(size.width)
                    }),
                    monitor.width,
                    monitor.x,
                ),
                coordinate(
                    y,
                    monitor.resolution.map_or(monitor.capture_height, |size| {
                        u32::from(size.height)
                    }),
                    monitor.height,
                    monitor.y,
                ),
            ),
            None => (i32::from(x), i32::from(y)),
        }
    }
}

fn coordinate(pixel: u16, capture: u32, extent: u32, origin: i32) -> i32 {
    let last = capture - 1;
    let pixel = u32::from(pixel).min(last);
    // Map the center of an encoded pixel back into the desktop. Downscaled
    // pixels can cover more than one point in the original display.
    let offset = (2 * u64::from(pixel) + 1) * u64::from(extent)
        / (2 * u64::from(capture));
    origin.saturating_add(i32::try_from(offset).unwrap_or(i32::MAX))
}

#[cfg(test)]
mod cases {
    use super::{Resolution, coordinate};

    #[test]
    fn capture_coordinates_fit_the_selected_monitor() {
        assert_eq!(coordinate(777, 1920, 1920, 1920), 2697);
        assert_eq!(coordinate(1920, 1920, 1920, -1920), -1);
        assert_eq!(coordinate(1919, 1920, 960, -960), -1);
        assert_eq!(coordinate(960, 1920, 960, -960), -480);
        assert_eq!(coordinate(959, 960, 1920, 1920), 3839);
    }

    #[test]
    fn stream_resolution_has_even_bounded_axes() {
        assert_eq!(
            Resolution::parse("1920x1080").unwrap(),
            Resolution {
                width: 1920,
                height: 1080
            }
        );
        assert!(Resolution::parse("1921x1080").is_err());
        assert!(Resolution::parse("0x1080").is_err());
        assert!(Resolution::parse("1920x4098").is_err());
    }
}

pub(super) async fn list(
    display: Option<&str>,
    authority: Option<&str>,
) -> Result<Vec<Monitor>> {
    let mut monitors = cfg_select! {
        target_os = "linux" => {{
            let (display, authority) =
                super::screen(display, authority).await?;
            let display = wasm_direct_x11::Display::discover(
                Some(&display),
                authority.as_deref(),
            )
            .await?
            .ok_or(ErrorKind::NotFound)?;
            wasm_direct_x11::desktop::monitors(&display)
                .await?
                .into_iter()
                .enumerate()
                .filter(|(_, monitor)| monitor.x >= 0 && monitor.y >= 0)
                .map(|(index, monitor)| Monitor {
                    id: index as u32,
                    name: monitor.name,
                    primary: monitor.primary,
                    x: i32::from(monitor.x),
                    y: i32::from(monitor.y),
                    width: u32::from(monitor.width),
                    height: u32::from(monitor.height),
                    capture_width: u32::from(monitor.width),
                    capture_height: u32::from(monitor.height),
                    max_fps: monitor.refresh_hz,
                    resolution: None,
                })
                .collect::<Vec<_>>()
        }}
        _ => {{
            let _ = (display, authority);
            native()?
        }}
    };
    monitors.retain(|monitor| {
        monitor.width > 0
            && monitor.height > 0
            && monitor.capture_width > 0
            && monitor.capture_height > 0
    });
    Ok(monitors)
}

#[cfg(windows)]
pub(super) fn physical_coordinates<T>(operation: impl FnOnce() -> T) -> T {
    use crate::os::windows::SetThreadDpiAwarenessContext;

    // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2.
    let previous = unsafe { SetThreadDpiAwarenessContext(-4) };
    let outcome = operation();
    if previous != 0 {
        unsafe { SetThreadDpiAwarenessContext(previous) };
    }
    outcome
}

#[cfg(windows)]
fn native() -> Result<Vec<Monitor>> {
    physical_coordinates(dxgi_monitors)
}

#[cfg(windows)]
fn dxgi_monitors() -> Result<Vec<Monitor>> {
    use crate::os::windows::{
        CreateDXGIFactory1, DisplayInfo, DisplayRect, DxgiOutput,
        GetMonitorInfoW,
    };
    use core::{ffi::c_void, mem::transmute, ptr};

    struct Interface(*mut c_void);
    impl Interface {
        // Read a COM method from the vtable of the owning interface.
        unsafe fn method(&self, slot: usize) -> *const c_void {
            unsafe { *(*self.0.cast::<*const *const c_void>()).add(slot) }
        }

        fn at(&self, slot: usize, index: u32) -> Option<Self> {
            let mut next = ptr::null_mut();
            let enumerate = unsafe {
                transmute::<
                    _,
                    unsafe extern "system" fn(
                        *mut c_void,
                        u32,
                        *mut *mut c_void,
                    ) -> i32,
                >(self.method(slot))
            };
            (unsafe { enumerate(self.0, index, &mut next) } >= 0
                && !next.is_null())
            .then(|| Interface(next))
        }
    }
    impl Drop for Interface {
        fn drop(&mut self) {
            let release = unsafe {
                transmute::<_, unsafe extern "system" fn(*mut c_void) -> u32>(
                    self.method(2),
                )
            };
            unsafe { release(self.0) };
        }
    }

    // IID_IDXGIFactory1. GStreamer counts outputs with GetMonitorInfoW in
    // EnumAdapters1 / EnumOutputs order, which can differ from GDI order.
    let iid = [0x770aae78_u32, 0x4dba_f26f, 0x3c25_29a8, 0x87b3_d183];
    let mut factory = ptr::null_mut();
    if unsafe { CreateDXGIFactory1(iid.as_ptr().cast(), &mut factory) } < 0
        || factory.is_null()
    {
        return Err(ErrorKind::Unsupported.into());
    }
    let factory = Interface(factory);
    let mut monitors = Vec::new();
    for adapter in (0..).map_while(|index| factory.at(12, index)) {
        for output in (0..).map_while(|index| adapter.at(7, index)) {
            let mut description: DxgiOutput = unsafe { core::mem::zeroed() };
            let describe = unsafe {
                transmute::<
                    _,
                    unsafe extern "system" fn(
                        *mut c_void,
                        *mut DxgiOutput,
                    ) -> i32,
                >(output.method(7))
            };
            if unsafe { describe(output.0, &mut description) } < 0 {
                continue;
            }
            let mut info: DisplayInfo = unsafe { core::mem::zeroed() };
            info.size = size_of::<DisplayInfo>() as u32;
            if unsafe { GetMonitorInfoW(description.monitor, &mut info) } == 0 {
                continue;
            }
            let id = monitors.len() as u32;
            let DisplayRect {
                left,
                top,
                right,
                bottom,
            } = info.area;
            let width = right.saturating_sub(left).max(0) as u32;
            let height = bottom.saturating_sub(top).max(0) as u32;
            monitors.push(Monitor {
                id,
                name: format!("Display {}", id + 1),
                primary: info.flags & 1 != 0,
                x: left,
                y: top,
                width,
                height,
                capture_width: width,
                capture_height: height,
                max_fps: None,
                resolution: None,
            });
        }
    }
    Ok(monitors)
}

#[cfg(target_os = "macos")]
fn native() -> Result<Vec<Monitor>> {
    use crate::os::macos::{
        CGDisplayBounds, CGMainDisplayID, objc_autoreleasePoolPop,
        objc_autoreleasePoolPush, objc_getClass, objc_msgSend,
        sel_registerName,
    };
    use core::{
        ffi::{CStr, c_void},
        mem::transmute,
    };

    type Object = *mut c_void;
    fn selector(name: &CStr) -> Object {
        unsafe { sel_registerName(name.as_ptr()) }
    }
    let send = objc_msgSend as unsafe extern "C" fn();
    // avfvideosrc indexes NSScreen.screens; CoreGraphics can enumerate the
    // same displays in a different order.
    let monitors = unsafe {
        let pool = objc_autoreleasePoolPush();
        let object = transmute::<
            _,
            unsafe extern "C" fn(Object, Object) -> Object,
        >(send);
        let length =
            transmute::<_, unsafe extern "C" fn(Object, Object) -> usize>(send);
        let index = transmute::<
            _,
            unsafe extern "C" fn(Object, Object, usize) -> Object,
        >(send);
        let key = transmute::<
            _,
            unsafe extern "C" fn(
                Object,
                Object,
                *const core::ffi::c_char,
            ) -> Object,
        >(send);
        let lookup = transmute::<
            _,
            unsafe extern "C" fn(Object, Object, Object) -> Object,
        >(send);
        let number =
            transmute::<_, unsafe extern "C" fn(Object, Object) -> u32>(send);
        let scale =
            transmute::<_, unsafe extern "C" fn(Object, Object) -> f64>(send);
        let screens =
            object(objc_getClass(c"NSScreen".as_ptr()), selector(c"screens"));
        let screen_number = key(
            objc_getClass(c"NSString".as_ptr()),
            selector(c"stringWithUTF8String:"),
            c"NSScreenNumber".as_ptr(),
        );
        let monitors: Vec<_> = (0..length(screens, selector(c"count")))
            .filter_map(|i| {
                let screen = index(screens, selector(c"objectAtIndex:"), i);
                let description =
                    object(screen, selector(c"deviceDescription"));
                let display = lookup(
                    description,
                    selector(c"objectForKey:"),
                    screen_number,
                );
                (!display.is_null()).then(|| {
                    (
                        i as u32,
                        number(display, selector(c"unsignedIntValue")),
                        scale(screen, selector(c"backingScaleFactor")),
                    )
                })
            })
            .collect();
        objc_autoreleasePoolPop(pool);
        monitors
    };
    let primary = unsafe { CGMainDisplayID() };
    Ok(monitors
        .into_iter()
        .map(|(id, display, scale)| {
            let bounds = unsafe { CGDisplayBounds(display) };
            Monitor {
                id,
                name: format!("Display {}", id + 1),
                primary: display == primary,
                x: bounds.x as i32,
                y: bounds.y as i32,
                width: bounds.width as u32,
                height: bounds.height as u32,
                capture_width: (bounds.width * scale) as u32,
                capture_height: (bounds.height * scale) as u32,
                max_fps: None,
                resolution: None,
            }
        })
        .collect())
}
