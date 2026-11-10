use core::{ffi::c_void, ptr::NonNull};
use std::{
    ffi::{CStr, CString},
    io,
    os::unix::ffi::OsStrExt,
    path::Path,
};

use crate::consts;

pub(crate) struct Model {
    library: NonNull<c_void>,
    instance: NonNull<c_void>,
    step: unsafe extern "C" fn(*mut c_void, *const u64, *mut u64) -> i32,
    close: unsafe extern "C" fn(*mut c_void),
}

impl Model {
    pub(crate) unsafe fn open(path: &Path) -> io::Result<Self> {
        let pathname = CString::new(path.as_os_str().as_bytes())
            .map_err(io::Error::other)?;
        let library = NonNull::new(unsafe {
            libc::dlopen(
                pathname.as_ptr(),
                consts::RTLD_NOW | consts::RTLD_LOCAL,
            )
        })
        .ok_or_else(|| {
            io::Error::other("Signal model requires a loadable shared object")
        })?;
        let symbol = |name: &CStr| {
            NonNull::new(unsafe {
                libc::dlsym(library.as_ptr(), name.as_ptr())
            })
            .ok_or_else(|| {
                io::Error::other(
                    "Signal model requires open, step and close entry points",
                )
            })
        };
        let entries = (|| {
            Ok::<_, io::Error>((
                symbol(c"subring_signal_open")?,
                symbol(c"subring_signal_step")?,
                symbol(c"subring_signal_close")?,
            ))
        })();
        let (open, step, close) = match entries {
            Ok(entries) => entries,
            Err(error) => {
                unsafe {
                    libc::dlclose(library.as_ptr());
                }
                return Err(error);
            }
        };
        let open: unsafe extern "C" fn() -> *mut c_void =
            unsafe { core::mem::transmute(open.as_ptr()) };
        let instance = match NonNull::new(unsafe { open() }) {
            Some(instance) => instance,
            None => {
                unsafe {
                    libc::dlclose(library.as_ptr());
                }
                return Err(io::Error::other("Signal model allocation failed"));
            }
        };
        let step: unsafe extern "C" fn(
            *mut c_void,
            *const u64,
            *mut u64,
        ) -> i32 = unsafe { core::mem::transmute(step.as_ptr()) };
        let close: unsafe extern "C" fn(*mut c_void) =
            unsafe { core::mem::transmute(close.as_ptr()) };
        Ok(Self {
            library,
            instance,
            step,
            close,
        })
    }

    pub(crate) fn step(&mut self, arguments: [u64; 5]) -> io::Result<u64> {
        let mut output = 0;
        let status = unsafe {
            (self.step)(self.instance.as_ptr(), arguments.as_ptr(), &mut output)
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        Ok(output)
    }
}

impl Drop for Model {
    fn drop(&mut self) {
        unsafe {
            (self.close)(self.instance.as_ptr());
            libc::dlclose(self.library.as_ptr());
        }
    }
}
