//! The elevated installer registers the controller's elevated logon start,
//! and every unelevated resident start hands off to that registration.
//!
//! 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
//! 트레이 아이콘을 가져야 한다."
//! 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을
//! 제공하는 것에 동의한 것이다."
//! 교시: "가능하면 관리자 권한 승인 창을 띄우는 일이 없거나 최소화되도록
//! 하라."

use super::consts;
use alloc::vec::Vec;
use core::{ffi::c_void, ptr::null_mut};
use wasm_direct_core::{
    error::{Error, ErrorKind},
    result::Result,
};
use windows_sys::core::GUID;

// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, OS 의존성이
// 극도로 높은 경우 외엔 예외는 없다." Task Scheduler registration is a COM
// apartment call sequence that Windows resolves inside the calling process.
#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, model: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(
        class: *const GUID,
        outer: *mut c_void,
        context: u32,
        interface: *const GUID,
        instance: *mut Object,
    ) -> i32;
}

#[link(name = "oleaut32")]
unsafe extern "system" {
    fn SysAllocString(source: *const u16) -> *mut u16;
    fn SysFreeString(value: *const u16);
}

pub(super) type Object = *mut c_void;

#[repr(C)]
pub(super) struct Unknown {
    query: unsafe extern "system" fn(Object, *const GUID, *mut Object) -> i32,
    _add_ref: unsafe extern "system" fn(Object) -> u32,
    release: unsafe extern "system" fn(Object) -> u32,
}

// ITaskService: the folder accessor opens the member block above IDispatch,
// and the running-task and task-factory members precede Connect.
#[repr(C)]
struct Service {
    base: Unknown,
    _dispatch: [*const c_void; consts::DISPATCH_METHODS],
    get_folder: unsafe extern "system" fn(Object, *const u16, *mut Object) -> i32,
    _running: [*const c_void; consts::SERVICE_METHODS_BETWEEN_FOLDER_CONNECT],
    connect: unsafe extern "system" fn(
        Object,
        *const Variant,
        *const Variant,
        *const Variant,
        *const Variant,
    ) -> i32,
}

// ITaskFolder: the task accessor follows the folder members, and the removal
// and registration accessors follow the task collection accessor.
#[repr(C)]
struct Folder {
    base: Unknown,
    _dispatch: [*const c_void; consts::DISPATCH_METHODS],
    _folder: [*const c_void; consts::FOLDER_METHODS_BEFORE_GET_TASK],
    get_task: unsafe extern "system" fn(Object, *const u16, *mut Object) -> i32,
    _tasks: *const c_void,
    delete_task: unsafe extern "system" fn(Object, *const u16, i32) -> i32,
    register_task: unsafe extern "system" fn(
        Object,
        *const u16,
        *const u16,
        i32,
        *const Variant,
        *const Variant,
        i32,
        *const Variant,
        *mut Object,
    ) -> i32,
}

// IRegisteredTask: the start accessor follows the identity, state and enabled
// getters.
#[repr(C)]
struct Registered {
    base: Unknown,
    _dispatch: [*const c_void; consts::DISPATCH_METHODS],
    _task: [*const c_void; consts::REGISTERED_METHODS_BEFORE_RUN],
    run: unsafe extern "system" fn(Object, *const Variant, *mut Object) -> i32,
}

// The empty argument type Windows reads for every optional VARIANT parameter.
#[repr(C)]
#[derive(Clone, Copy)]
struct Variant {
    kind: u16,
    _reserved: [u16; 3],
    _value: [u64; 2],
}

impl Variant {
    const EMPTY: Self = Self {
        kind: consts::VARIANT_EMPTY,
        _reserved: [0; 3],
        _value: [0; 2],
    };
}

pub(super) struct Com {
    owned: bool,
}

impl Com {
    pub(super) fn open() -> Result<Self> {
        let status =
            unsafe { CoInitializeEx(null_mut(), consts::COM_MULTITHREADED) };
        if status == consts::CHANGED_MODE {
            return Ok(Self { owned: false });
        }
        check(status)?;
        Ok(Self { owned: true })
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.owned {
            unsafe { CoUninitialize() };
        }
    }
}

// The counted UTF-16 value Windows copies before every COM string parameter.
pub(super) struct Text(pub(super) *mut u16);

impl Text {
    pub(super) fn new(value: &str) -> Result<Self> {
        let wide: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
        let pointer = unsafe { SysAllocString(wide.as_ptr()) };
        if pointer.is_null() {
            return Err(ErrorKind::OutOfMemory.into());
        }
        Ok(Self(pointer))
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        unsafe { SysFreeString(self.0) };
    }
}

pub(super) struct Interface(pub(super) Object);

impl Interface {
    pub(super) fn owned(pointer: Object) -> Result<Self> {
        if pointer.is_null() {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(Self(pointer))
    }

    pub(super) unsafe fn table<T>(&self) -> &T {
        unsafe { &**self.0.cast::<*const T>() }
    }

    pub(super) fn create(class: &GUID, interface: &GUID) -> Result<Self> {
        let mut instance = null_mut();
        check(unsafe {
            CoCreateInstance(
                class,
                null_mut(),
                consts::INPROC_SERVER,
                interface,
                &mut instance,
            )
        })?;
        Self::owned(instance)
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        unsafe { (self.table::<Unknown>().release)(self.0) };
    }
}

pub(super) fn check(status: i32) -> Result<()> {
    if status < 0 {
        return Err(Error::from_raw_os_error(status));
    }
    Ok(())
}

fn root() -> Result<(Com, Interface, Interface)> {
    let com = Com::open()?;
    let service = Interface::create(
        &consts::TASK_SCHEDULER_CLSID,
        &consts::TASK_SERVICE_IID,
    )?;
    let empty = Variant::EMPTY;
    check(unsafe {
        (service.table::<Service>().connect)(
            service.0, &empty, &empty, &empty, &empty,
        )
    })?;
    let path = Text::new(consts::TASK_ROOT)?;
    let mut folder = null_mut();
    check(unsafe {
        (service.table::<Service>().get_folder)(service.0, path.0, &mut folder)
    })?;
    let folder = Interface::owned(folder)?;
    Ok((com, service, folder))
}

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고" The registered task
// starts its action in the interactive session with its registered run level.
fn start(registered: &Interface) -> Result<()> {
    let empty = Variant::EMPTY;
    let mut running = null_mut();
    check(unsafe {
        (registered.table::<Registered>().run)(
            registered.0,
            &empty,
            &mut running,
        )
    })?;
    if !running.is_null() {
        drop(Interface::owned(running)?);
    }
    Ok(())
}

// 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널 아이콘이 있어야
// 한다." The logon task launches the packaged app's execution alias with the
// highest run level, so each interactive logon starts one elevated resident.
pub fn register(arguments: &str, run: bool) -> Result<()> {
    let (_com, _service, folder) = root()?;
    let name = Text::new(consts::TASK_NAME)?;
    let document = Text::new(
        &[consts::TASK_DOCUMENT_HEAD, arguments, consts::TASK_DOCUMENT_TAIL]
            .concat(),
    )?;
    let empty = Variant::EMPTY;
    let mut registered = null_mut();
    check(unsafe {
        (folder.table::<Folder>().register_task)(
            folder.0,
            name.0,
            document.0,
            consts::TASK_CREATE_OR_UPDATE,
            &empty,
            &empty,
            consts::TASK_LOGON_INTERACTIVE_TOKEN,
            &empty,
            &mut registered,
        )
    })?;
    let registered = Interface::owned(registered)?;
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고" The immediate start
    // takes the same elevated logon path, so installation leaves one resident.
    if run {
        start(&registered)?;
    }
    Ok(())
}

// 교시: "가능하면 관리자 권한 승인 창을 띄우는 일이 없거나 최소화되도록
// 하라." An unelevated start runs the registered elevated logon start, so the
// resident receives the full token without a consent window.
pub fn run() -> Result<()> {
    let (_com, _service, folder) = root()?;
    let name = Text::new(consts::TASK_NAME)?;
    let mut registered = null_mut();
    check(unsafe {
        (folder.table::<Folder>().get_task)(folder.0, name.0, &mut registered)
    })?;
    start(&Interface::owned(registered)?)
}

// 교시: "삭제(초기화 포함) 시에는 Microsoft 가 정의한 데이터 디렉토리 등
// 모든 흔적이 사라져야 한다." Package removal deletes the logon start it
// registered.
pub fn remove() -> Result<()> {
    let (_com, _service, folder) = root()?;
    let name = Text::new(consts::TASK_NAME)?;
    match unsafe {
        (folder.table::<Folder>().delete_task)(folder.0, name.0, 0)
    } {
        status if status >= 0 => Ok(()),
        status if status == consts::TASK_NOT_FOUND => Ok(()),
        status => Err(Error::from_raw_os_error(status)),
    }
}
