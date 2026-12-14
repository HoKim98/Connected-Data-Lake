//! The external items of Windows that `Host` must use.

use alloc::{string::String, vec};
use core::{
    ffi::{c_char, c_void},
    ptr,
};

use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는
// 경우 그 값을 그대로 사용하고" and "여기서 key 값은 컨트롤러의 UUID 를
// 사용한다." "해당 UUID 는 당연히 머신별 고유값이어야 한다." and "반드시
// 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시"
// 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이
// 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서
// 근거 주석과 함께 정의되어야 한다."
//
// Windows keeps MachineGuid in the registry. The filesystem builtins
// cannot open its hive while the kernel holds it, and the process builtins
// would have to start reg.exe for each lookup.
#[link(name = "advapi32")]
unsafe extern "system" {
    /// Reads the value `value` of the registry key `key` under `root` into
    /// `data` of `size` bytes (RegGetValueA of winreg.h).
    pub(crate) unsafe fn RegGetValueA(
        root: isize,
        key: *const c_char,
        value: *const c_char,
        flags: u32,
        kind: *mut u32,
        data: *mut c_void,
        size: *mut u32,
    ) -> i32;
}

// The environment supplies the NetBIOS name. Windows exposes the active DNS
// host name through GetComputerNameExW, without a registry path or a child
// process.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetComputerNameExW(format: i32, name: *mut u16, length: *mut u32)
    -> i32;
}

pub(crate) fn hostname() -> Result<String> {
    const PHYSICAL_DNS_HOSTNAME: i32 = 5;
    let mut length = 0;
    // SAFETY: A null buffer and zero length query the required UTF-16 size.
    unsafe {
        GetComputerNameExW(PHYSICAL_DNS_HOSTNAME, ptr::null_mut(), &mut length)
    };
    if length == 0 {
        bail!(NotFound, "the Windows DNS host name size");
    }
    let mut name = vec![0; length as usize];
    // SAFETY: The buffer holds length writable UTF-16 units.
    let status = unsafe {
        GetComputerNameExW(
            PHYSICAL_DNS_HOSTNAME,
            name.as_mut_ptr(),
            &mut length,
        )
    };
    if status == 0 {
        bail!(NotFound, "the Windows DNS host name");
    }
    // The successful call reports a length that excludes the NUL.
    name.truncate(length as usize);
    String::from_utf16(&name).map_err(|_| ErrorKind::InvalidData.into())
}
