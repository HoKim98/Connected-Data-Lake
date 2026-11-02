//! WinSpd callbacks use the same retained core runtimes as the WinFsp host.
//! Native layouts follow winspd/{winspd,ioctl}.h.

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use core::{ffi::c_void, future::Future, mem, ptr};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::{ErrorKind, bail},
    fd::AsRawFd,
    fs::FileOptions,
    path::PathBuf,
    result::Result,
    runtime::LocalRuntime,
};
use wasm_direct_fs_websocket::{
    host::{Connection, Remote, Session},
    nvme::{self, Namespace},
    wire::MAX_DATA,
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Storage::FileSystem::*,
        System::{
            IO::DeviceIoControl,
            Ioctl::{
                IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_GET_DEVICE_NUMBER,
                IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
                STORAGE_DEVICE_DESCRIPTOR, STORAGE_DEVICE_NUMBER,
                STORAGE_PROPERTY_QUERY, StorageDeviceProperty,
            },
            LibraryLoader::{
                GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
            },
            Threading::{
                FLS_OUT_OF_INDEXES, FlsAlloc, FlsFree, FlsGetValue,
                FlsSetValue, WaitForSingleObject,
            },
        },
    },
    core::GUID,
};

mod consts;
use self::consts::*;

#[repr(C)]
struct Parameters {
    guid: GUID,
    blocks: u64,
    block_size: u32,
    product: [u8; 16],
    revision: [u8; 4],
    device_type: u8,
    flags: u32,
    maximum: u32,
    reserved: [u64; 8],
}

#[repr(C)]
struct Status {
    status: u8,
    sense: u8,
    asc: u8,
    ascq: u8,
    information: u64,
    reserved_csi: u64,
    reserved_sks: u32,
    flags: u32,
}

#[repr(C)]
struct Interface {
    read: unsafe extern "C" fn(
        *mut Unit,
        *mut c_void,
        u64,
        u32,
        u8,
        *mut Status,
    ) -> u8,
    write: unsafe extern "C" fn(
        *mut Unit,
        *mut c_void,
        u64,
        u32,
        u8,
        *mut Status,
    ) -> u8,
    flush: unsafe extern "C" fn(*mut Unit, u64, u32, *mut Status) -> u8,
    unmap: *const c_void,
    reserved: [*const c_void; 12],
}

#[repr(C)]
struct Unit {
    version: u16,
    context: *mut c_void,
    parameters: Parameters,
    interface: *const Interface,
    allocate: *const c_void,
    free: *const c_void,
    handle: HANDLE,
    btl: u32,
    dispatcher_id: u32,
    dispatcher: HANDLE,
    dispatcher_count: u32,
    dispatcher_error: u32,
    debug: u32,
}

const _: () = assert!(mem::size_of::<Parameters>() == PARAMETERS_BYTES);
const _: () = assert!(mem::size_of::<Status>() == STATUS_BYTES);

struct Library {
    module: HMODULE,
    create: unsafe extern "C" fn(
        *mut u16,
        *const Parameters,
        *const Interface,
        *mut *mut Unit,
    ) -> u32,
    start: unsafe extern "C" fn(*mut Unit, u32) -> u32,
    shutdown: unsafe extern "C" fn(*mut Unit),
    wait: unsafe extern "C" fn(*mut Unit),
    delete: unsafe extern "C" fn(*mut Unit),
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

fn status(code: u32) -> Result<()> {
    if code != 0 {
        return Err(wasm_direct_core::error::Error::from_raw_os_error(
            code as i32,
        ));
    }
    Ok(())
}

impl Library {
    fn open() -> Result<Self> {
        // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
        // winspd.inf installs its native DLL in DIRID 11 (System32).
        let path = wide(LIBRARY);
        let module = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            status(unsafe { GetLastError() })?;
        }
        let symbol = |name: &[u8]| {
            unsafe { GetProcAddress(module, name.as_ptr()) }
                .ok_or(ErrorKind::NotFound)
        };
        let result = (|| {
            // SAFETY: symbols have the C signatures declared by winspd.h.
            unsafe {
                Ok(Self {
                    module,
                    create: mem::transmute(symbol(SYMBOL_CREATE)?),
                    start: mem::transmute(symbol(SYMBOL_START)?),
                    shutdown: mem::transmute(symbol(SYMBOL_SHUTDOWN)?),
                    wait: mem::transmute(symbol(SYMBOL_WAIT)?),
                    delete: mem::transmute(symbol(SYMBOL_DELETE)?),
                })
            }
        })();
        if result.is_err() {
            unsafe { FreeLibrary(module) };
        }
        result
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.module) };
    }
}

struct Host {
    runtime: RuntimeBuilder,
    slot: u32,
    remote: Remote,
    namespace: Namespace,
}

// 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이 없어야
// 한다." Driver callbacks execute on their own native core runtimes.
unsafe extern "system" fn release_runtime(value: *const c_void) {
    if !value.is_null() {
        unsafe { drop(Box::from_raw(value.cast_mut().cast::<LocalRuntime>())) };
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        unsafe { FlsFree(self.slot) };
    }
}

impl Host {
    fn command<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        // SAFETY: WinSpd joins dispatchers before dropping this Host. Every
        // FLS slot belongs only to the currently executing dispatcher thread.
        let mut runtime =
            unsafe { FlsGetValue(self.slot) }.cast::<LocalRuntime>();
        if runtime.is_null() {
            runtime =
                Box::into_raw(Box::new(self.runtime.clone().build_local()?));
            if unsafe { FlsSetValue(self.slot, runtime.cast()) } == 0 {
                unsafe { drop(Box::from_raw(runtime)) };
                status(unsafe { GetLastError() })?;
            }
        }
        unsafe { &*runtime }.block_on(work)
    }
}

unsafe fn io(
    unit: *mut Unit,
    buffer: *mut c_void,
    address: u64,
    blocks: u32,
    flush: u8,
    completion: *mut Status,
    opcode: u8,
) -> u8 {
    // SAFETY: WinSpd provides a live Host and a buffer for precisely this
    // request's blocks; it retains both until this synchronous callback ends.
    let host = unsafe { &*(*unit).context.cast::<Host>() };
    let result = host.command(async {
        let entry =
            host.namespace
                .command(opcode, address, blocks, flush != 0)?;
        let length = host.namespace.transfer(&entry)?;
        let data = if opcode == nvme::WRITE {
            unsafe { core::slice::from_raw_parts(buffer.cast::<u8>(), length) }
        } else {
            &[]
        };
        let result = host.remote.nvme(entry, data).await?;
        if opcode == nvme::READ {
            unsafe {
                ptr::copy_nonoverlapping(
                    result.data().as_ptr(),
                    buffer.cast(),
                    length,
                )
            };
        }
        Ok(())
    });
    if let Err(error) = result {
        let _ = host.command(async {
            let text = format!(
                "NVMe Windows command opcode={opcode} lba={address} blocks={blocks}: {error:?}\n"
            );
            builtins::pipe::write(
                text.as_bytes(),
                crate::consts::STDERR.as_raw_fd(),
                text.len() as u64,
                false,
            )
            .await
        });
        unsafe {
            (*completion).status = CHECK_CONDITION;
            (*completion).sense = HARDWARE_ERROR;
            (*completion).asc = INTERNAL_TARGET_FAILURE;
        }
    }
    1
}

unsafe extern "C" fn read(
    unit: *mut Unit,
    buffer: *mut c_void,
    address: u64,
    blocks: u32,
    flush: u8,
    completion: *mut Status,
) -> u8 {
    unsafe { io(unit, buffer, address, blocks, flush, completion, nvme::READ) }
}

unsafe extern "C" fn write(
    unit: *mut Unit,
    buffer: *mut c_void,
    address: u64,
    blocks: u32,
    flush: u8,
    completion: *mut Status,
) -> u8 {
    unsafe {
        io(
            unit,
            buffer,
            address,
            blocks,
            flush,
            completion,
            nvme::WRITE,
        )
    }
}

unsafe extern "C" fn flush(
    unit: *mut Unit,
    _: u64,
    _: u32,
    completion: *mut Status,
) -> u8 {
    unsafe { io(unit, ptr::null_mut(), 0, 0, 0, completion, nvme::FLUSH) }
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}
struct Volumes(HANDLE);
impl Drop for Volumes {
    fn drop(&mut self) {
        unsafe { FindVolumeClose(self.0) };
    }
}

fn device(path: &str, access: u32) -> Result<Handle> {
    let path = wide(path.trim_end_matches('\\'));
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        status(unsafe { GetLastError() })?;
    }
    Ok(Handle(handle))
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
// A volume resolves through its physical device before reading the namespace
// serial. File-system redirectors do not provide storage descriptors.
fn control(handle: &Handle, code: u32, input: &[u8]) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; CONTROL_BYTES];
    loop {
        let mut length = 0;
        // SAFETY: both buffers remain live for this synchronous metadata call.
        let result = unsafe {
            DeviceIoControl(
                handle.0,
                code,
                input.as_ptr().cast(),
                input.len() as u32,
                bytes.as_mut_ptr().cast(),
                bytes.len() as u32,
                &mut length,
                ptr::null_mut(),
            )
        };
        if result != 0 {
            bytes.truncate(length as usize);
            return Ok(bytes);
        }
        let error = unsafe { GetLastError() };
        if !matches!(error, ERROR_INSUFFICIENT_BUFFER | ERROR_MORE_DATA)
            || bytes.len() >= MAX_DATA
        {
            return Err(wasm_direct_core::error::Error::from_raw_os_error(
                error as i32,
            ));
        }
        bytes.resize(bytes.len() * 2, 0);
    }
}

fn serial(volume: &str) -> Result<String> {
    let handle = device(volume, 0)?;
    let bytes = control(&handle, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[])?;
    let offset = mem::offset_of!(STORAGE_DEVICE_NUMBER, DeviceNumber);
    let number = u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or(ErrorKind::InvalidData)?
            .try_into()
            .unwrap(),
    );
    let handle = device(&format!("\\\\.\\PhysicalDrive{number}"), 0)?;
    let mut query = [0u8; mem::size_of::<STORAGE_PROPERTY_QUERY>()];
    let offset = mem::offset_of!(STORAGE_PROPERTY_QUERY, PropertyId);
    query[offset..offset + 4]
        .copy_from_slice(&StorageDeviceProperty.to_ne_bytes());
    let offset = mem::offset_of!(STORAGE_PROPERTY_QUERY, QueryType);
    query[offset..offset + 4]
        .copy_from_slice(&PropertyStandardQuery.to_ne_bytes());
    let bytes = control(&handle, IOCTL_STORAGE_QUERY_PROPERTY, &query)?;
    let position =
        mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, SerialNumberOffset);
    if bytes.len() <= position + 4 {
        return Err(ErrorKind::InvalidData.into());
    }
    let offset =
        u32::from_le_bytes(bytes[position..position + 4].try_into().unwrap())
            as usize;
    let value = bytes.get(offset..).ok_or(ErrorKind::InvalidData)?;
    let end = value
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(ErrorKind::InvalidData)?;
    Ok(String::from_utf8_lossy(&value[..end]).trim().into())
}

fn volume(uuid: &str) -> Result<Option<String>> {
    let mut name = [0u16; VOLUME_NAME_UNITS];
    let first =
        unsafe { FindFirstVolumeW(name.as_mut_ptr(), name.len() as u32) };
    if first == INVALID_HANDLE_VALUE {
        status(unsafe { GetLastError() })?;
    }
    let search = Volumes(first);
    let mut selected = None;
    let mut maximum = 0;
    loop {
        let length = name
            .iter()
            .position(|unit| *unit == 0)
            .ok_or(ErrorKind::InvalidData)?;
        let path = String::from_utf16(&name[..length])
            .map_err(|_| ErrorKind::InvalidData)?;
        if serial(&path).is_ok_and(|serial| serial.eq_ignore_ascii_case(uuid)) {
            let handle = device(&path, GENERIC_READ)?;
            let mut bytes = [0u8; 8];
            let mut returned = 0;
            if unsafe {
                DeviceIoControl(
                    handle.0,
                    IOCTL_DISK_GET_LENGTH_INFO,
                    ptr::null(),
                    0,
                    bytes.as_mut_ptr().cast(),
                    bytes.len() as u32,
                    &mut returned,
                    ptr::null_mut(),
                )
            } == 0
            {
                status(unsafe { GetLastError() })?;
            }
            let size = u64::from_le_bytes(bytes);
            if size > maximum {
                maximum = size;
                selected = Some(path);
            }
        }
        if unsafe {
            FindNextVolumeW(search.0, name.as_mut_ptr(), name.len() as u32)
        } == 0
        {
            let error = unsafe { GetLastError() };
            if error == ERROR_NO_MORE_FILES {
                return Ok(selected);
            }
            status(error)?;
        }
    }
}

// 교시: "Windows 에서는 D: 와 같이 드라이브로"
async fn mount(uuid: &str, target: &str) -> Result<String> {
    let point = wide(&format!("{}\\", target.trim_end_matches('\\')));
    for _ in 0..ENUMERATION_ATTEMPTS {
        if let Some(volume) = volume(uuid)? {
            let name = wide(&volume);
            let mut current = [0u16; VOLUME_NAME_UNITS];
            if unsafe {
                GetVolumeNameForVolumeMountPointW(
                    point.as_ptr(),
                    current.as_mut_ptr(),
                    current.len() as u32,
                )
            } != 0
                && current.starts_with(&name)
            {
                return Ok(volume);
            }
            if unsafe { SetVolumeMountPointW(point.as_ptr(), name.as_ptr()) }
                == 0
            {
                status(unsafe { GetLastError() })?;
            }
            return Ok(volume);
        }
        builtins::time::sleep(ENUMERATION_INTERVAL).await?;
    }
    bail!(
        TimedOut,
        "Windows volume enumeration did not publish the namespace"
    );
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
async fn flush_volume(volume: &str) -> Result<()> {
    let path = PathBuf::try_from(volume.trim_end_matches('\\'))?;
    let file =
        builtins::fs::open_file(&path, FileOptions::default().read_write())
            .await?;
    let flushed = builtins::fs::fsync(file.as_raw_fd()).await;
    let closed = file.close().await;
    flushed.and(closed)
}

// 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든
// 언마운트가능한 상태로 하라. 즉, 이동식 장치와 같은 상태여야 한다."
fn unmount(volume: &str, target: &str) -> Result<()> {
    let point = wide(&format!("{}\\", target.trim_end_matches('\\')));
    let expected = wide(volume);
    let mut current = [0u16; VOLUME_NAME_UNITS];
    // SAFETY: the native mount manager reads these terminated path buffers.
    if unsafe {
        GetVolumeNameForVolumeMountPointW(
            point.as_ptr(),
            current.as_mut_ptr(),
            current.len() as u32,
        )
    } == 0
    {
        let error = unsafe { GetLastError() };
        if matches!(
            error,
            ERROR_PATH_NOT_FOUND
                | ERROR_FILE_NOT_FOUND
                | ERROR_NOT_READY
                | ERROR_INVALID_NAME
        ) {
            return Ok(());
        }
        return status(error);
    }
    if current.starts_with(&expected)
        && unsafe { DeleteVolumeMountPointW(point.as_ptr()) } == 0
    {
        status(unsafe { GetLastError() })?;
    }
    Ok(())
}

pub(super) async fn run(
    runtime: RuntimeBuilder,
    _root: &str,
    target: &str,
    stop: &str,
    read_only: bool,
    connections: Vec<Connection>,
    namespace: Namespace,
    owner: Option<u32>,
) -> Result<()> {
    let owner = crate::lifetime::Owner::open(owner)?;
    let session = Session::open(runtime.clone(), connections).await?;
    let result: Result<()> = async {
        let api = Library::open()?;
        let slot = unsafe { FlsAlloc(Some(release_runtime)) };
        if slot == FLS_OUT_OF_INDEXES {
            return Err(ErrorKind::OutOfMemory.into());
        }
        let host = Box::new(Host {
            runtime,
            slot,
            remote: session.remote(),
            namespace,
        });
        let mut parameters: Parameters = unsafe { mem::zeroed() };
        let uuid =
            u128::from_str_radix(&host.namespace.uuid.replace('-', ""), 16)
                .map_err(|_| ErrorKind::InvalidData)?;
        parameters.guid = GUID::from_u128(uuid);
        parameters.blocks = host.namespace.blocks;
        parameters.block_size = host.namespace.block_size;
        parameters.product = PRODUCT;
        parameters.revision = REVISION;
        // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든
        // 언마운트가능한 상태로 하라. 즉, 이동식 장치와 같은 상태여야 한다."
        parameters.flags = u32::from(read_only) | CACHE_SUPPORTED;
        parameters.maximum = MAX_DATA as u32;
        // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
        // WinSpd retains this table by address. Keep its allocation through
        // dispatcher shutdown, including every suspension of this task.
        let interface = Box::new(Interface {
            read,
            write,
            flush,
            unmap: ptr::null(),
            reserved: [ptr::null(); 12],
        });
        let mut unit = ptr::null_mut();
        status(unsafe {
            (api.create)(ptr::null_mut(), &parameters, &*interface, &mut unit)
        })?;
        unsafe {
            (*unit).context = (&raw const *host).cast_mut().cast();
        }
        let result: Result<()> = async {
            status(unsafe { (api.start)(unit, DISPATCHERS) })?;
            let volume = mount(&host.namespace.uuid, target).await?;
            // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시
            // 자동으로 제거되도록 하라."
            let parent = async {
                loop {
                    // The native dispatcher completes after Windows ejects
                    // the disk and flushes its final remote command.
                    match unsafe { WaitForSingleObject((*unit).dispatcher, 0) }
                    {
                        WAIT_OBJECT_0 => return Ok(true),
                        WAIT_FAILED => status(unsafe { GetLastError() })?,
                        _ => {}
                    }
                    if owner.stopped() {
                        return Ok(false);
                    }
                    builtins::time::sleep(super::super::consts::OWNER_INTERVAL)
                        .await?;
                }
            };
            let result: Result<bool> =
                match wasm_direct_core::futures::future::select(
                    core::pin::pin!(async {
                        super::stopped(stop).await.map(|()| false)
                    }),
                    core::pin::pin!(parent),
                )
                .await
                {
                    wasm_direct_core::futures::future::Either::Left((
                        result,
                        _,
                    ))
                    | wasm_direct_core::futures::future::Either::Right((
                        result,
                        _,
                    )) => result,
                };
            let flushed = if read_only || matches!(result, Ok(true)) {
                Ok(())
            } else {
                flush_volume(&volume).await
            };
            let removed = unmount(&volume, target);
            result?;
            flushed?;
            removed
        }
        .await;
        unsafe {
            (api.shutdown)(unit);
            (api.wait)(unit);
            (api.delete)(unit);
        }
        drop(interface);
        result
    }
    .await;
    let closed = session.close().await;
    result?;
    closed
}
