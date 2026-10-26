//! The current Windows user's package-local application data store.
//!
//! 교시: "로그 정보, JSON 설정 파일도 Microsoft 가 정의한 데이터
//! 디렉토리에서 관리해야 하고, Windows 설정에서 Data Pond 의 데이터
//! 사용량에 집계되어야 하며, 초기화 버튼을 눌러 설정과 로그를 사용자가
//! 직접 삭제할 수 있어야 하고"

use super::consts;
use alloc::{string::String, vec::Vec};
use core::{ffi::c_void, ptr::null_mut};
use wasm_direct_core::{
    error::{Error, ErrorKind},
    path::PathBuf,
    result::Result,
};
use windows_sys::{
    Win32::{
        Foundation::RPC_E_CHANGED_MODE,
        Security::{
            CheckTokenMembership, CreateWellKnownSid, SECURITY_MAX_SID_SIZE,
            WinLocalSystemSid,
        },
    },
    core::GUID,
};

type Object = *mut c_void;

#[link(name = "runtimeobject")]
unsafe extern "system" {
    fn RoInitialize(kind: u32) -> i32;
    fn RoUninitialize();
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
    fn WindowsGetStringRawBuffer(value: Object, length: *mut u32)
    -> *const u16;
}

#[repr(C)]
struct Inspectable {
    query: unsafe extern "system" fn(Object, *const GUID, *mut Object) -> i32,
    _add_ref: unsafe extern "system" fn(Object) -> u32,
    release: unsafe extern "system" fn(Object) -> u32,
    _inspectable: [*const c_void; consts::INSPECTABLE_METHODS],
}

#[repr(C)]
struct Manager {
    base: Inspectable,
    create: unsafe extern "system" fn(Object, Object, *mut Object) -> i32,
}

#[repr(C)]
struct ApplicationData {
    base: Inspectable,
    local_cache: unsafe extern "system" fn(Object, *mut Object) -> i32,
}

#[repr(C)]
struct StorageItem {
    base: Inspectable,
    _properties: [*const c_void; consts::STORAGE_ITEM_METHODS_BEFORE_PATH],
    path: unsafe extern "system" fn(Object, *mut Object) -> i32,
}

struct Apartment(bool);

impl Apartment {
    fn open() -> Result<Self> {
        let status = unsafe { RoInitialize(consts::MULTITHREADED) };
        if status == RPC_E_CHANGED_MODE {
            return Ok(Self(false));
        }
        check(status)?;
        Ok(Self(true))
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        if self.0 {
            unsafe { RoUninitialize() };
        }
    }
}

struct Text(Object);

impl Text {
    fn new(value: &str) -> Result<Self> {
        let wide: Vec<u16> = value.encode_utf16().collect();
        let length =
            u32::try_from(wide.len()).map_err(|_| ErrorKind::InvalidInput)?;
        let mut value = Self(null_mut());
        check(unsafe {
            WindowsCreateString(wide.as_ptr(), length, &mut value.0)
        })?;
        Ok(value)
    }

    fn path(&self) -> Result<PathBuf> {
        let mut length = 0;
        let pointer = unsafe { WindowsGetStringRawBuffer(self.0, &mut length) };
        if pointer.is_null() || length == 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        let units =
            unsafe { core::slice::from_raw_parts(pointer, length as usize) };
        let path =
            String::from_utf16(units).map_err(|_| ErrorKind::InvalidData)?;
        PathBuf::try_from(path.replace('\\', "/"))
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        unsafe { WindowsDeleteString(self.0) };
    }
}

struct Interface(Object);

impl Interface {
    fn acquire(call: impl FnOnce(*mut Object) -> i32) -> Result<Self> {
        let mut value = Self(null_mut());
        check(call(&mut value.0))?;
        if value.0.is_null() {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(value)
    }

    unsafe fn table<T>(&self) -> &T {
        unsafe { &**self.0.cast::<*const T>() }
    }

    fn query(&self, id: &GUID) -> Result<Self> {
        Self::acquire(|result| unsafe {
            (self.table::<Inspectable>().query)(self.0, id, result)
        })
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { (self.table::<Inspectable>().release)(self.0) };
        }
    }
}

fn check(status: i32) -> Result<()> {
    if status < 0 {
        return Err(Error::from_raw_os_error(status));
    }
    Ok(())
}

pub(super) fn is_system() -> Result<bool> {
    let mut sid = [0u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()];
    let mut length = size_of_val(&sid) as u32;
    let mut member = 0;
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            null_mut(),
            sid.as_mut_ptr().cast(),
            &mut length,
        )
    } == 0
        || unsafe {
            CheckTokenMembership(
                null_mut(),
                sid.as_mut_ptr().cast(),
                &mut member,
            )
        } == 0
    {
        return Err(Error::last_os_error());
    }
    Ok(member != 0)
}

pub(super) fn state(family: &str) -> Result<PathBuf> {
    let _apartment = Apartment::open()?;
    let class = Text::new(consts::APPLICATION_DATA_MANAGER)?;
    let manager = Interface::acquire(|result| unsafe {
        RoGetActivationFactory(class.0, &consts::MANAGER_IID, result)
    })?;
    let family = Text::new(family)?;
    let data = Interface::acquire(|result| unsafe {
        (manager.table::<Manager>().create)(manager.0, family.0, result)
    })?
    .query(&consts::APPLICATION_DATA_IID)?;
    let folder = Interface::acquire(|result| unsafe {
        (data.table::<ApplicationData>().local_cache)(data.0, result)
    })?
    .query(&consts::STORAGE_ITEM_IID)?;
    let mut path = Text(null_mut());
    check(unsafe {
        (folder.table::<StorageItem>().path)(folder.0, &mut path.0)
    })?;
    path.path()
}
