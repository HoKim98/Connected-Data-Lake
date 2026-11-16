//! Native Linux display and media observations owned by the desktop task.
mod consts;

use crate::Settings;
use alloc::{string::String, string::ToString, vec::Vec};
use core::{
    ffi::{CStr, c_char, c_int, c_void},
    ptr,
    time::Duration,
};
use libloading::os::unix::Library;
use wasm_direct_console::desktop::Monitor;
use wasm_direct_core::{error::ErrorKind, result::Result};

type Object = *mut c_void;

// 교시: "컨트롤러가 ip 등 외부 프로그램 실행을 실행하는 역겨운 행위는
// gst-launch-1.0 등 내가 친히 명시적 허가한 것들 외에 절대 허가하지 않는다."
// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
// OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
// Display-server and media-library ABI observations remain inside their native
// desktop owner. Capture process and byte-stream ownership remain in eDMA.
fn library(name: &str) -> Result<Library> {
    // SAFETY: Only the fixed installed native libraries above are loaded.
    unsafe {
        Library::open(
            Some(name),
            libc::RTLD_NOW | libc::RTLD_LOCAL | libc::RTLD_NODELETE,
        )
    }
    .map_err(|_| ErrorKind::NotFound.into())
}

// 교시: "wasm-direct-x11 는 장식이냐?"
pub(super) async fn monitors(settings: &Settings) -> Result<Vec<Monitor>> {
    let display = settings
        .environment
        .x11()
        .await?
        .ok_or(ErrorKind::NotFound)?;
    Ok(wasm_direct_x11::desktop::monitors(&display)
        .await?
        .into_iter()
        .enumerate()
        .map(|(index, monitor)| Monitor {
            id: index.to_string(),
            name: monitor.name,
            primary: monitor.primary,
            x: i32::from(monitor.x),
            y: i32::from(monitor.y),
            width: u32::from(monitor.width),
            height: u32::from(monitor.height),
        })
        .collect())
}

#[repr(C)]
struct Source {
    name: *const c_char,
}

struct Sources {
    names: Vec<String>,
    failed: bool,
}

unsafe extern "C" fn source(
    _context: Object,
    info: *const Source,
    end: c_int,
    data: Object,
) {
    // SAFETY: PulseAudio owns the source descriptor for this synchronous
    // callback; the caller keeps the result alive until operation completion.
    let sources = unsafe { &mut *data.cast::<Sources>() };
    if end < 0 {
        sources.failed = true;
    } else if end == 0 && !info.is_null() {
        let name = unsafe { (*info).name };
        if !name.is_null() {
            sources.names.push(
                unsafe { CStr::from_ptr(name) }
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
}

pub(super) async fn audio_sources() -> Result<Vec<String>> {
    let pulse = library(consts::PULSE)?;
    // SAFETY: PulseAudio signatures; all native ownership is released before
    // returning, and nonblocking mainloop steps use the eDMA scheduler timer.
    unsafe {
        let new = pulse
            .get::<unsafe extern "C" fn() -> Object>(b"pa_mainloop_new\0")
            .map_err(|_| ErrorKind::NotFound)?;
        let free = pulse
            .get::<unsafe extern "C" fn(Object)>(b"pa_mainloop_free\0")
            .map_err(|_| ErrorKind::NotFound)?;
        let api = pulse
            .get::<unsafe extern "C" fn(Object) -> Object>(
                b"pa_mainloop_get_api\0",
            )
            .map_err(|_| ErrorKind::NotFound)?;
        let iterate = pulse
            .get::<unsafe extern "C" fn(Object, c_int, *mut c_int) -> c_int>(
                b"pa_mainloop_iterate\0",
            )
            .map_err(|_| ErrorKind::NotFound)?;
        let context_new = pulse
            .get::<unsafe extern "C" fn(Object, *const c_char) -> Object>(
                b"pa_context_new\0",
            )
            .map_err(|_| ErrorKind::NotFound)?;
        let connect =
            pulse
                .get::<unsafe extern "C" fn(
                    Object,
                    *const c_char,
                    c_int,
                    Object,
                ) -> c_int>(b"pa_context_connect\0")
                .map_err(|_| ErrorKind::NotFound)?;
        let state = pulse
            .get::<unsafe extern "C" fn(Object) -> c_int>(
                b"pa_context_get_state\0",
            )
            .map_err(|_| ErrorKind::NotFound)?;
        let disconnect = pulse
            .get::<unsafe extern "C" fn(Object)>(b"pa_context_disconnect\0")
            .map_err(|_| ErrorKind::NotFound)?;
        let unref = pulse
            .get::<unsafe extern "C" fn(Object)>(b"pa_context_unref\0")
            .map_err(|_| ErrorKind::NotFound)?;
        let list = pulse
            .get::<unsafe extern "C" fn(
                Object,
                unsafe extern "C" fn(Object, *const Source, c_int, Object),
                Object,
            ) -> Object>(b"pa_context_get_source_info_list\0")
            .map_err(|_| ErrorKind::NotFound)?;
        let operation_state = pulse
            .get::<unsafe extern "C" fn(Object) -> c_int>(
                b"pa_operation_get_state\0",
            )
            .map_err(|_| ErrorKind::NotFound)?;
        let operation_unref = pulse
            .get::<unsafe extern "C" fn(Object)>(b"pa_operation_unref\0")
            .map_err(|_| ErrorKind::NotFound)?;
        let mainloop = new();
        if mainloop.is_null() {
            return Err(ErrorKind::OutOfMemory.into());
        }
        let context = context_new(api(mainloop), consts::APPLICATION.as_ptr());
        if context.is_null() {
            free(mainloop);
            return Err(ErrorKind::OutOfMemory.into());
        }
        let mut operation = ptr::null_mut();
        let mut sources = Sources {
            names: Vec::new(),
            failed: false,
        };
        let result: Result<()> = async {
            // A missing desktop audio server exposes an empty source list.
            // NO_AUTOSPAWN keeps discovery from starting an external daemon.
            if connect(
                context,
                ptr::null(),
                consts::PULSE_NO_AUTOSPAWN,
                ptr::null_mut(),
            ) < 0
            {
                return Ok(());
            }
            loop {
                iterate(mainloop, 0, ptr::null_mut());
                let state = state(context);
                if state == consts::PULSE_CONTEXT_READY {
                    break;
                }
                if state >= consts::PULSE_CONTEXT_FAILED {
                    return Ok(());
                }
                crate::time::delay(Duration::from_millis(
                    consts::PULSE_POLL_MILLISECONDS,
                ))
                .await?;
            }
            operation =
                list(context, source, ptr::from_mut(&mut sources).cast());
            if operation.is_null() {
                return Err(ErrorKind::InvalidData.into());
            }
            while operation_state(operation) == consts::PULSE_OPERATION_RUNNING
            {
                if iterate(mainloop, 0, ptr::null_mut()) < 0
                    || state(context) >= consts::PULSE_CONTEXT_FAILED
                {
                    return Err(ErrorKind::ConnectionAborted.into());
                }
                crate::time::delay(Duration::from_millis(
                    consts::PULSE_POLL_MILLISECONDS,
                ))
                .await?;
            }
            if sources.failed {
                return Err(ErrorKind::InvalidData.into());
            }
            Ok(())
        }
        .await;
        if !operation.is_null() {
            operation_unref(operation);
        }
        disconnect(context);
        unref(context);
        free(mainloop);
        result?;
        Ok(sources.names)
    }
}
