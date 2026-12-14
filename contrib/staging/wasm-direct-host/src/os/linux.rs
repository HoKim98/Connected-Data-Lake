//! The name of the Linux UTS namespace.

use alloc::string::String;
use core::ffi::{CStr, c_char, c_int};

use wasm_direct_core::{error::bail, result::Result};

// The filesystem builtins can only read the hostname via procfs.
// gethostname(3) reads the calling process's UTS name without a procfs mount.
unsafe extern "C" {
    fn gethostname(name: *mut c_char, length: usize) -> c_int;
}

pub(crate) fn hostname() -> Result<String> {
    // Linux HOST_NAME_MAX excludes the terminating NUL.
    let mut name = [0; 65];
    // SAFETY: The buffer provides name.len() writable bytes.
    let status = unsafe { gethostname(name.as_mut_ptr().cast(), name.len()) };
    if status != 0 {
        bail!(NotFound, "the Linux host name");
    }
    let name = CStr::from_bytes_until_nul(&name)
        .map_err(|_| wasm_direct_core::error::ErrorKind::InvalidData)?;
    Ok(String::from(name.to_str()?))
}
