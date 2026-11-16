//! GStreamer ownership for native capture devices confined to one process.
use alloc::{ffi::CString, string::String, vec, vec::Vec};
use core::{
    cell::Cell,
    ffi::{CStr, c_char, c_void},
    ptr,
};
use libloading::os::unix::Library;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

type Object = *mut c_void;
#[repr(C)]
struct GError {
    domain: u32,
    code: i32,
    message: *const c_char,
}

/// The vtable has the same library ownership as core's NativeWorkModule.
/// GStreamer keeps process-global plugin types after a pipeline is released;
/// NODELETE keeps their function pointers valid across desktop sessions.
pub(super) struct Pipeline {
    _library: Library,
    pipeline: Object,
    bus: Object,
    stopped: Cell<bool>,
    set_state: unsafe extern "C" fn(Object, i32) -> i32,
    unref: unsafe extern "C" fn(Object),
    pop: unsafe extern "C" fn(Object, u32) -> Object,
    message_unref: unsafe extern "C" fn(Object),
    parse_error:
        unsafe extern "C" fn(Object, *mut *mut GError, *mut *mut c_char),
    error_free: unsafe extern "C" fn(*mut GError),
    free: unsafe extern "C" fn(Object),
}

fn message(error: *mut GError) -> String {
    if error.is_null() {
        return String::from("GStreamer could not start the audio pipeline");
    }
    // SAFETY: GLib owns a NUL-terminated message until g_error_free.
    unsafe { CStr::from_ptr((*error).message) }
        .to_string_lossy()
        .into_owned()
}

impl Pipeline {
    pub(super) fn new(
        path: &str,
        description: &str,
        args: &[String],
    ) -> Result<Self> {
        // SAFETY: the caller resolves the installed GStreamer runtime. Every
        // loaded symbol below has the declared GStreamer/GLib C signature.
        let library = unsafe {
            Library::open(
                Some(path),
                libc::RTLD_NOW | libc::RTLD_LOCAL | libc::RTLD_NODELETE,
            )
        }
        .map_err(|_| ErrorKind::NotFound)?;
        unsafe {
            let init = *library
                .get::<unsafe extern "C" fn(
                    *mut i32,
                    *mut *mut *mut c_char,
                    *mut *mut GError,
                ) -> i32>(b"gst_init_check\0")
                .map_err(|_| ErrorKind::InvalidData)?;
            let parse =
                *library
                    .get::<unsafe extern "C" fn(
                        *const c_char,
                        *mut *mut GError,
                    ) -> Object>(b"gst_parse_launch\0")
                    .map_err(|_| ErrorKind::InvalidData)?;
            let get_bus = *library
                .get::<unsafe extern "C" fn(Object) -> Object>(
                    b"gst_element_get_bus\0",
                )
                .map_err(|_| ErrorKind::InvalidData)?;
            let mut result = Self {
                pipeline: ptr::null_mut(),
                bus: ptr::null_mut(),
                stopped: Cell::new(true),
                set_state: *library
                    .get(b"gst_element_set_state\0")
                    .map_err(|_| ErrorKind::InvalidData)?,
                unref: *library
                    .get(b"gst_object_unref\0")
                    .map_err(|_| ErrorKind::InvalidData)?,
                pop: *library
                    .get(b"gst_bus_pop_filtered\0")
                    .map_err(|_| ErrorKind::InvalidData)?,
                message_unref: *library
                    .get(b"gst_message_unref\0")
                    .map_err(|_| ErrorKind::InvalidData)?,
                parse_error: *library
                    .get(b"gst_message_parse_error\0")
                    .map_err(|_| ErrorKind::InvalidData)?,
                error_free: *library
                    .get(b"g_error_free\0")
                    .map_err(|_| ErrorKind::InvalidData)?,
                free: *library
                    .get(b"g_free\0")
                    .map_err(|_| ErrorKind::InvalidData)?,
                _library: library,
            };
            let mut input = vec![b"data-pond-audio\0".to_vec()];
            for arg in args {
                input.push(
                    CString::new(arg.as_str())
                        .map_err(|_| ErrorKind::InvalidInput)?
                        .into_bytes_with_nul(),
                );
            }
            let mut pointers = input
                .iter_mut()
                .map(|arg| arg.as_mut_ptr().cast::<c_char>())
                .collect::<Vec<_>>();
            let mut argc = pointers.len() as i32;
            pointers.push(ptr::null_mut());
            let mut argv = pointers.as_mut_ptr();
            let mut error = ptr::null_mut();
            let initialized = init(&mut argc, &mut argv, &mut error);
            if initialized == 0 || !error.is_null() {
                let reason = message(error);
                if !error.is_null() {
                    (result.error_free)(error);
                }
                bail!(Other, "GStreamer initialization failed: {reason}");
            }
            let description = CString::new(description)
                .map_err(|_| ErrorKind::InvalidInput)?;
            result.pipeline = parse(description.as_ptr(), &mut error);
            if result.pipeline.is_null() || !error.is_null() {
                let reason = message(error);
                if !error.is_null() {
                    (result.error_free)(error);
                }
                bail!(InvalidInput, "GStreamer pipeline failed: {reason}");
            }
            result.bus = get_bus(result.pipeline);
            if result.bus.is_null() {
                bail!(InvalidData, "GStreamer pipeline has no bus");
            }
            // A live source may finish PLAYING asynchronously. Its status is
            // read by the eDMA session watch without a blocking bus wait.
            result.stopped.set(false);
            if (result.set_state)(result.pipeline, 4) == 0 {
                result.check()?;
                bail!(
                    PermissionDenied,
                    "the system audio source could not start"
                );
            }
            Ok(result)
        }
    }

    pub(super) fn check(&self) -> Result<()> {
        if self.stopped.get() {
            return Ok(());
        }
        // GST_MESSAGE_ERROR = 1 << 1; pop_filtered never waits.
        unsafe {
            let item = (self.pop)(self.bus, 2);
            if item.is_null() {
                return Ok(());
            }
            let mut error = ptr::null_mut();
            let mut debug = ptr::null_mut();
            (self.parse_error)(item, &mut error, &mut debug);
            let reason = message(error);
            if !error.is_null() {
                (self.error_free)(error);
            }
            (self.free)(debug.cast());
            (self.message_unref)(item);
            bail!(Other, "system audio capture failed: {reason}");
        }
    }

    pub(super) fn stop(&self) {
        if !self.stopped.replace(true) {
            // NULL stops and joins the source before its CoreAudio tap is
            // released. No submitted eDMA buffer belongs to this pipeline.
            unsafe {
                (self.set_state)(self.pipeline, 1);
            }
        }
    }
}

impl Drop for Pipeline {
    fn drop(&mut self) {
        self.stop();
        unsafe {
            if !self.bus.is_null() {
                (self.unref)(self.bus);
            }
            if !self.pipeline.is_null() {
                (self.unref)(self.pipeline);
            }
        }
    }
}
