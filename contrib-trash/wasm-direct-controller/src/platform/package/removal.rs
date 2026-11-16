//! Windows package removal reaches the resident through its tray Stop path.
//!
//! 교시: "Windows 추가/제거 창에서 컨트롤러 '수정'이 아닌 '제거'를 눌렀을
//! 경우, 별도의 창을 띄워 확인하지 않고 즉시 제거한다. 제거 과정엔 종료
//! 과정이 당연히 포함된다."

mod consts;

use super::user::{
    Inspectable, Interface, Object, RoGetActivationFactory, Text,
    WindowsGetStringRawBuffer, check,
};
use alloc::{boxed::Box, vec, vec::Vec};
use core::{
    ffi::c_void,
    ptr::null_mut,
    sync::atomic::{AtomicU32, Ordering, fence},
};
use wasm_direct_core::{error::Error, result::Result};
use windows_sys::{
    Win32::{
        Foundation::{
            APPMODEL_ERROR_NO_PACKAGE, E_NOINTERFACE, ERROR_SUCCESS, HWND, S_OK,
        },
        Storage::Packaging::Appx::GetCurrentPackageFullName,
        System::Com::{
            CO_MTA_USAGE_COOKIE, CoDecrementMTAUsage, CoIncrementMTAUsage,
        },
        UI::WindowsAndMessaging::{PostMessageW, WM_COMMAND},
    },
    core::GUID,
};

#[repr(C)]
struct CatalogStatics {
    base: Inspectable,
    _open_for_current_package: *const c_void,
    open_for_current_user:
        unsafe extern "system" fn(Object, *mut Object) -> i32,
}

#[repr(C)]
struct Catalog {
    base: Inspectable,
    _events: [*const c_void; consts::CATALOG_METHODS_BEFORE_UNINSTALLING],
    add_uninstalling:
        unsafe extern "system" fn(Object, Object, *mut i64) -> i32,
    remove_uninstalling: unsafe extern "system" fn(Object, i64) -> i32,
}

#[repr(C)]
struct Uninstalling {
    base: Inspectable,
    _activity: *const c_void,
    package: unsafe extern "system" fn(Object, *mut Object) -> i32,
}

#[repr(C)]
struct Package {
    base: Inspectable,
    id: unsafe extern "system" fn(Object, *mut Object) -> i32,
}

#[repr(C)]
struct PackageId {
    base: Inspectable,
    _members: [*const c_void; consts::PACKAGE_ID_METHODS_BEFORE_FULL_NAME],
    full_name: unsafe extern "system" fn(Object, *mut Object) -> i32,
}

#[repr(C)]
struct HandlerTable {
    query: unsafe extern "system" fn(
        *mut Handler,
        *const GUID,
        *mut Object,
    ) -> i32,
    add_ref: unsafe extern "system" fn(*mut Handler) -> u32,
    release: unsafe extern "system" fn(*mut Handler) -> u32,
    invoke: unsafe extern "system" fn(*mut Handler, Object, Object) -> i32,
}

// 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
// Windows raises the uninstall event on its own MTA thread. The agile handler
// posts the tray Stop command to the resident window, and the tray owner
// publishes the stop on its eDMA queue.
#[repr(C)]
struct Handler {
    table: &'static HandlerTable,
    references: AtomicU32,
    window: usize,
    command: usize,
    full_name: Vec<u16>,
}

static HANDLER: HandlerTable = HandlerTable {
    query,
    add_ref,
    release,
    invoke,
};

fn same(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

unsafe extern "system" fn query(
    this: *mut Handler,
    id: *const GUID,
    result: *mut Object,
) -> i32 {
    let id = unsafe { &*id };
    if !consts::HANDLER_INTERFACES
        .iter()
        .any(|known| same(known, id))
    {
        unsafe { *result = null_mut() };
        return E_NOINTERFACE;
    }
    unsafe { add_ref(this) };
    unsafe { *result = this.cast() };
    S_OK
}

unsafe extern "system" fn add_ref(this: *mut Handler) -> u32 {
    unsafe { &*this }.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn release(this: *mut Handler) -> u32 {
    let remaining =
        unsafe { &*this }.references.fetch_sub(1, Ordering::Release) - 1;
    if remaining == 0 {
        fence(Ordering::Acquire);
        drop(unsafe { Box::from_raw(this) });
    }
    remaining
}

// The event names the removed package. The resident stops for its own
// installation and keeps serving while Windows removes any other package.
fn removed(arguments: Object, full_name: &[u16]) -> Result<bool> {
    let package = Interface::acquire(|result| unsafe {
        ((**arguments.cast::<*const Uninstalling>()).package)(arguments, result)
    })?;
    let id = Interface::acquire(|result| unsafe {
        (package.table::<Package>().id)(package.0, result)
    })?;
    let mut name = Text(null_mut());
    check(unsafe { (id.table::<PackageId>().full_name)(id.0, &mut name.0) })?;
    let mut length = 0;
    let pointer = unsafe { WindowsGetStringRawBuffer(name.0, &mut length) };
    if pointer.is_null() || length == 0 {
        return Ok(false);
    }
    let units =
        unsafe { core::slice::from_raw_parts(pointer, length as usize) };
    Ok(units == full_name)
}

unsafe extern "system" fn invoke(
    this: *mut Handler,
    _catalog: Object,
    arguments: Object,
) -> i32 {
    let handler = unsafe { &*this };
    if let Ok(true) = removed(arguments, &handler.full_name) {
        // 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
        // 순서대로 두어야 한다."
        unsafe {
            PostMessageW(handler.window as HWND, WM_COMMAND, handler.command, 0)
        };
    }
    S_OK
}

struct Usage(CO_MTA_USAGE_COOKIE);

impl Usage {
    // The tray thread keeps its own apartment for the shell dialogs. The
    // process MTA hosts the catalog and its event subscription.
    fn open() -> Result<Self> {
        let mut usage = Self(null_mut());
        check(unsafe { CoIncrementMTAUsage(&mut usage.0) })?;
        Ok(usage)
    }
}

impl Drop for Usage {
    fn drop(&mut self) {
        unsafe { CoDecrementMTAUsage(self.0) };
    }
}

// 교시: "Windows 추가/제거 창에서 컨트롤러 '수정'이 아닌 '제거'를 눌렀을
// 경우, 별도의 창을 띄워 확인하지 않고 즉시 제거한다. 제거 과정엔 종료
// 과정이 당연히 포함된다."
// Settings > Installed apps > Uninstall reaches the deployment service, which
// raises PackageUninstalling for this installation before it ends the
// resident. The tray Stop path then releases every owner at once, so Windows
// removes the package and its data without waiting for a grace period.
pub(crate) struct Removal {
    catalog: Interface,
    token: i64,
    _usage: Usage,
}

impl Removal {
    pub(crate) fn open(window: HWND, command: usize) -> Result<Option<Self>> {
        let mut buffer = vec![0; super::consts::PATH_UNITS];
        let mut length = buffer.len() as u32;
        let status = unsafe {
            GetCurrentPackageFullName(&mut length, buffer.as_mut_ptr())
        };
        if status == APPMODEL_ERROR_NO_PACKAGE {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let full_name = super::string(&buffer)?.encode_utf16().collect();
        let usage = Usage::open()?;
        let class = Text::new(consts::PACKAGE_CATALOG)?;
        let statics = Interface::acquire(|result| unsafe {
            RoGetActivationFactory(
                class.0,
                &consts::CATALOG_STATICS_IID,
                result,
            )
        })?;
        let catalog = Interface::acquire(|result| unsafe {
            (statics.table::<CatalogStatics>().open_for_current_user)(
                statics.0, result,
            )
        })?;
        let handler = Box::into_raw(Box::new(Handler {
            table: &HANDLER,
            references: AtomicU32::new(1),
            window: window as usize,
            command,
            full_name,
        }));
        let mut token = 0;
        let added = check(unsafe {
            (catalog.table::<Catalog>().add_uninstalling)(
                catalog.0,
                handler.cast(),
                &mut token,
            )
        });
        unsafe { release(handler) };
        added?;
        Ok(Some(Self {
            catalog,
            token,
            _usage: usage,
        }))
    }
}

impl Drop for Removal {
    fn drop(&mut self) {
        unsafe {
            (self.catalog.table::<Catalog>().remove_uninstalling)(
                self.catalog.0,
                self.token,
            )
        };
    }
}
