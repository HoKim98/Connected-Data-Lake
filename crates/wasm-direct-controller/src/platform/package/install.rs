//! Native Windows package deployment for an explicit local installation.

use alloc::{string::String, vec::Vec};
use core::{ffi::c_void, ptr::null_mut, time::Duration};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    result::Result,
};
use windows_sys::core::GUID;

#[link(name = "runtimeobject")]
unsafe extern "system" {
    fn RoInitialize(kind: u32) -> i32;
    fn RoUninitialize();
    fn RoActivateInstance(name: Object, instance: *mut Object) -> i32;
    fn RoGetActivationFactory(
        name: Object,
        iid: *const GUID,
        factory: *mut Object,
    ) -> i32;
    fn WindowsCreateString(
        source: *const u16,
        length: u32,
        value: *mut Object,
    ) -> i32;
    fn WindowsDeleteString(value: Object) -> i32;
}

const PACKAGE_MANAGER: &str = "Windows.Management.Deployment.PackageManager";
const ADD_OPTIONS: &str = "Windows.Management.Deployment.AddPackageOptions";
const URI: &str = "Windows.Foundation.Uri";
const MANAGER_IID: GUID =
    GUID::from_u128(0x1aa79035_cc71_4b2e_80a6_c7041d8579a7);
const OPTIONS_IID: GUID =
    GUID::from_u128(0x05cee018_f68f_422b_95a4_66679ec77fc0);
const URI_FACTORY_IID: GUID =
    GUID::from_u128(0x44a9796f_723e_4fdf_a218_033e75b0c084);
const ASYNC_INFO_IID: GUID =
    GUID::from_u128(0x00000036_0000_0000_c000_000000000046);

type Object = *mut c_void;

#[repr(C)]
struct Inspectable {
    query: unsafe extern "system" fn(Object, *const GUID, *mut Object) -> i32,
    _add_ref: unsafe extern "system" fn(Object) -> u32,
    release: unsafe extern "system" fn(Object) -> u32,
    _inspectable: [*const c_void; 3],
}

#[repr(C)]
struct Manager {
    base: Inspectable,
    _find_provisioned: *const c_void,
    add: unsafe extern "system" fn(Object, Object, Object, *mut Object) -> i32,
}

#[repr(C)]
struct AddOptions {
    base: Inspectable,
    _settings: [*const c_void; 27],
    allow_unsigned: unsafe extern "system" fn(Object, u8) -> i32,
}

#[repr(C)]
struct UriFactory {
    base: Inspectable,
    create: unsafe extern "system" fn(Object, Object, *mut Object) -> i32,
}

#[repr(C)]
struct Operation {
    base: Inspectable,
    _handlers: [*const c_void; 4],
    results: unsafe extern "system" fn(Object, *mut Object) -> i32,
}

#[repr(C)]
struct AsyncInfo {
    base: Inspectable,
    _id: *const c_void,
    status: unsafe extern "system" fn(Object, *mut i32) -> i32,
    error: unsafe extern "system" fn(Object, *mut i32) -> i32,
    _cancel: *const c_void,
    close: unsafe extern "system" fn(Object) -> i32,
}

#[repr(C)]
struct DeploymentResult {
    base: Inspectable,
    _error_text: *const c_void,
    _activity: *const c_void,
    error: unsafe extern "system" fn(Object, *mut i32) -> i32,
}

struct Apartment;

impl Apartment {
    fn open() -> Result<Self> {
        const MULTITHREADED: u32 = 1;
        check(unsafe { RoInitialize(MULTITHREADED) })?;
        Ok(Self)
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { RoUninitialize() };
    }
}

struct Text(Object);

impl Text {
    fn new(value: &str) -> Result<Self> {
        let wide: Vec<u16> = value.encode_utf16().collect();
        let length =
            u32::try_from(wide.len()).map_err(|_| ErrorKind::InvalidInput)?;
        let mut result = null_mut();
        // Windows copies this counted UTF-16 value into an owned HSTRING.
        check(unsafe {
            WindowsCreateString(wide.as_ptr(), length, &mut result)
        })?;
        Ok(Self(result))
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        unsafe { WindowsDeleteString(self.0) };
    }
}

struct Interface(Object);

impl Interface {
    fn owned(pointer: Object) -> Result<Self> {
        if pointer.is_null() {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(Self(pointer))
    }

    unsafe fn table<T>(&self) -> &T {
        // Each caller pairs its acquired interface with its SDK ABI table.
        unsafe { &**self.0.cast::<*const T>() }
    }

    fn query(&self, id: &GUID) -> Result<Self> {
        let mut result = null_mut();
        check(unsafe {
            (self.table::<Inspectable>().query)(self.0, id, &mut result)
        })?;
        Self::owned(result)
    }

    fn activate(name: &str) -> Result<Self> {
        let name = Text::new(name)?;
        let mut result = null_mut();
        check(unsafe { RoActivateInstance(name.0, &mut result) })?;
        Self::owned(result)
    }

    fn factory(name: &str, id: &GUID) -> Result<Self> {
        let name = Text::new(name)?;
        let mut result = null_mut();
        check(unsafe { RoGetActivationFactory(name.0, id, &mut result) })?;
        Self::owned(result)
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        unsafe { (self.table::<Inspectable>().release)(self.0) };
    }
}

fn check(status: i32) -> Result<()> {
    if status < 0 {
        return Err(Error::from_raw_os_error(status));
    }
    Ok(())
}

pub async fn install(path: &str, allow_unsigned: bool) -> Result<()> {
    let path = super::super::absolute_path(path).await?;
    let metadata = builtins::fs::statx(&path).await?;
    if !metadata.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let path = path.to_string().replace('\\', "/");
    let mut location = String::from("file:///");
    if path.starts_with("//") {
        return Err(ErrorKind::InvalidInput.into());
    }
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/:".contains(&byte) {
            location.push(char::from(byte));
            continue;
        }
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        location.push('%');
        location.push(char::from(HEX[usize::from(byte >> 4)]));
        location.push(char::from(HEX[usize::from(byte & 15)]));
    }

    let _apartment = Apartment::open()?;
    let manager = Interface::activate(PACKAGE_MANAGER)?.query(&MANAGER_IID)?;
    let options = Interface::activate(ADD_OPTIONS)?.query(&OPTIONS_IID)?;
    check(unsafe {
        (options.table::<AddOptions>().allow_unsigned)(
            options.0,
            u8::from(allow_unsigned),
        )
    })?;
    let factory = Interface::factory(URI, &URI_FACTORY_IID)?;
    let location = Text::new(&location)?;
    let mut uri = null_mut();
    check(unsafe {
        (factory.table::<UriFactory>().create)(factory.0, location.0, &mut uri)
    })?;
    let uri = Interface::owned(uri)?;
    let mut operation = null_mut();
    check(unsafe {
        (manager.table::<Manager>().add)(
            manager.0,
            uri.0,
            options.0,
            &mut operation,
        )
    })?;
    let operation = Interface::owned(operation)?;
    let info = operation.query(&ASYNC_INFO_IID)?;
    loop {
        let mut status = 0;
        check(unsafe {
            (info.table::<AsyncInfo>().status)(info.0, &mut status)
        })?;
        match status {
            0 => crate::time::sleep(Duration::from_millis(100)).await?,
            1 => break,
            2 => return Err(ErrorKind::Interrupted.into()),
            3 => {
                let mut code = 0;
                check(unsafe {
                    (info.table::<AsyncInfo>().error)(info.0, &mut code)
                })?;
                check(code)?;
                return Err(ErrorKind::Other.into());
            }
            _ => return Err(ErrorKind::InvalidData.into()),
        }
    }
    let mut result = null_mut();
    check(unsafe {
        (operation.table::<Operation>().results)(operation.0, &mut result)
    })?;
    let result = Interface::owned(result)?;
    let mut code = 0;
    check(unsafe {
        (result.table::<DeploymentResult>().error)(result.0, &mut code)
    })?;
    check(code)?;
    check(unsafe { (info.table::<AsyncInfo>().close)(info.0) })
}
