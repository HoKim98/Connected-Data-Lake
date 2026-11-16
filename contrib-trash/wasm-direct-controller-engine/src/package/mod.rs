//! Native Windows package deployment inside the controller process.

mod consts;
pub mod firewall;
mod retirement;
pub mod task;
mod worker;

pub use retirement::Retirement;

use alloc::{string::String, vec::Vec};
use core::{ffi::c_void, fmt, ptr::null_mut, time::Duration};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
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

type Object = *mut c_void;

// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
// Preserve Windows deployment codes before crossing the core error boundary.
pub enum Failure {
    Core(Error),
    Windows(i32),
}

impl Failure {
    pub fn into_core(self) -> Error {
        match self {
            Self::Core(error) => error,
            Self::Windows(code) => Error::from_raw_os_error(code),
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Core(error)
    }
}

impl From<ErrorKind> for Failure {
    fn from(kind: ErrorKind) -> Self {
        Self::Core(kind.into())
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(error) => error.fmt(output),
            Self::Windows(code) => write!(
                output,
                "Windows package deployment: 0x{:08X}",
                *code as u32
            ),
        }
    }
}

type Result<T> = core::result::Result<T, Failure>;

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
    _find_provisioned: *const c_void,
    add: unsafe extern "system" fn(Object, Object, Object, *mut Object) -> i32,
}

#[repr(C)]
struct AddOptions {
    base: Inspectable,
    _target_settings:
        [*const c_void; consts::ADD_OPTIONS_METHODS_BEFORE_TARGET_SHUTDOWN],
    force_target_shutdown: unsafe extern "system" fn(Object, u8) -> i32,
    _settings: [*const c_void; consts::ADD_OPTIONS_METHODS_BEFORE_UNSIGNED],
    allow_unsigned: unsafe extern "system" fn(Object, u8) -> i32,
    _defer_registration: *const c_void,
    defer_registration: unsafe extern "system" fn(Object, u8) -> i32,
}

#[repr(C)]
struct UriFactory {
    base: Inspectable,
    create: unsafe extern "system" fn(Object, Object, *mut Object) -> i32,
}

#[repr(C)]
struct Operation {
    base: Inspectable,
    _handlers: [*const c_void; consts::ASYNC_HANDLERS],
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
        check(unsafe { RoInitialize(consts::MULTITHREADED) })?;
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
    // 교시: "최초 설치 이후에는 반드시 자동 업데이트를 통해 업데이트해야만
    // 한다."
    if status == consts::APP_IN_USE {
        return Err(ErrorKind::ResourceBusy.into());
    }
    if status < 0 {
        return Err(Failure::Windows(status));
    }
    Ok(())
}

pub async fn install(
    path: &str,
    allow_unsigned: bool,
) -> wasm_direct_core::result::Result<()> {
    deploy(path, allow_unsigned, false)
        .await
        .map_err(Failure::into_core)
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// Prepare the package and defer its registration while the resident owns
// active connections. The resident's release worker is the dedicated core
// task of this call, so the deployment runs on it and returns once Windows
// completes the Add. The selected DLL then provides the new implementation.
pub async fn update(
    path: &str,
    allow_unsigned: bool,
) -> wasm_direct_core::result::Result<()> {
    async {
        let location = file_uri(path).await?;
        deploy_native(&location, allow_unsigned, true, false).await
    }
    .await
    .map_err(Failure::into_core)
}

pub async fn deploy(
    path: &str,
    allow_unsigned: bool,
    defer_registration: bool,
) -> Result<()> {
    deploy_options(path, allow_unsigned, defer_registration, false).await
}

// 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만
// 수동 업데이트를 허가한다."
// The installer explicitly selects package recovery after the resident's
// connected update boundary has become unreachable. Windows replaces only
// this target package and retains its registered identity and application data.
pub async fn recover(path: &str, allow_unsigned: bool) -> Result<()> {
    deploy_options(path, allow_unsigned, false, true).await
}

// 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만
// 수동 업데이트를 허가한다."
// A recovery follows a resident that ended before its stop completed. The
// elevated children it left keep the package identity beyond the reach of
// the deployment's target shutdown, so the elevated installer ends every
// remaining process of the package family before the Add.
pub async fn release(full_name: &str) -> wasm_direct_core::result::Result<()> {
    let mut result = Ok(());
    for process in crate::lifecycle::members(full_name)? {
        let retirement = Retirement(process);
        if unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(
                core::ptr::without_provenance_mut(process),
                consts::RELEASE_EXIT_CODE,
            )
        } == 0
        {
            result = result.and(Err(Error::last_os_error()));
            continue;
        }
        result = result.and(retirement.wait().await);
    }
    result
}

async fn deploy_options(
    path: &str,
    allow_unsigned: bool,
    defer_registration: bool,
    recover: bool,
) -> Result<()> {
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    // Windows deployment enters COM synchronously before its async operation
    // exists. Its core worker owns the apartment and every native call while
    // the resident continues serving its existing connection tasks.
    let location = file_uri(path).await?;
    deploy_uri(&location, allow_unsigned, defer_registration, recover).await
}

// 교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며"
// 교시: "초기화 버튼을 눌러 설정과 로그를 사용자가 직접 삭제할 수
// 있어야 하고"
// Windows retains this package origin for its native Reset operation.
pub async fn deploy_uri(
    location: &str,
    allow_unsigned: bool,
    defer_registration: bool,
    recover: bool,
) -> Result<()> {
    worker::deploy(location, allow_unsigned, defer_registration, recover).await
}

async fn file_uri(path: &str) -> Result<String> {
    let path =
        wasm_direct_core::path::PathBuf::try_from(path.replace('\\', "/"))?;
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
        location.push('%');
        location.push(char::from(consts::URI_HEX[usize::from(byte >> 4)]));
        location.push(char::from(consts::URI_HEX[usize::from(byte & 15)]));
    }
    Ok(location)
}

async fn deploy_native(
    location: &str,
    allow_unsigned: bool,
    defer_registration: bool,
    recover: bool,
) -> Result<()> {
    let _apartment = Apartment::open()?;
    let manager = Interface::activate(consts::PACKAGE_MANAGER)?
        .query(&consts::DEPLOYMENT_MANAGER_IID)?;
    let options = Interface::activate(consts::ADD_OPTIONS)?
        .query(&consts::OPTIONS_IID)?;
    check(unsafe {
        (options.table::<AddOptions>().force_target_shutdown)(
            options.0,
            u8::from(recover),
        )
    })?;
    check(unsafe {
        (options.table::<AddOptions>().allow_unsigned)(
            options.0,
            u8::from(allow_unsigned),
        )
    })?;
    check(unsafe {
        (options.table::<AddOptions>().defer_registration)(
            options.0,
            u8::from(defer_registration),
        )
    })?;
    let factory = Interface::factory(consts::URI, &consts::URI_FACTORY_IID)?;
    let location = Text::new(location)?;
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
    let info = operation.query(&consts::ASYNC_INFO_IID)?;
    loop {
        let mut status = 0;
        check(unsafe {
            (info.table::<AsyncInfo>().status)(info.0, &mut status)
        })?;
        match status {
            0 => {
                builtins::time::sleep(Duration::from_millis(
                    consts::DEPLOYMENT_POLL_MILLISECONDS,
                ))
                .await?
            }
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
