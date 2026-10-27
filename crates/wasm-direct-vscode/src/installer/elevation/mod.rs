//! The eDMA deployment owner holds the elevated process through completion.

mod consts;

use core::{
    pin::Pin,
    ptr,
    task::{Context, Poll},
};
use wasm_direct_core::{
    builtins,
    edma::link::LinkGuard,
    error::{Error, ErrorKind, bail},
    result::Result,
    runtime::{self, WorkHandle, WorkId, WorkModule},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{
        Com::{
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx,
            CoUninitialize,
        },
        Threading::{GetExitCodeProcess, WaitForSingleObject},
    },
    UI::{
        Shell::{
            SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
            SHELLEXECUTEINFOW, ShellExecuteExW,
        },
        WindowsAndMessaging::SW_HIDE,
    },
};

// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
// 예외는 없다."
#[wasm_direct_core::wasm_direct_interface(export = true)]
pub trait Elevation {
    /// # Safety
    ///
    /// Both NUL-terminated UTF-16 strings remain alive through completion.
    async unsafe fn deploy(
        &self,
        executable: *const u16,
        arguments: *const u16,
    ) -> Result<u32>;
}

#[derive(Default)]
struct Driver {
    link: Option<LinkGuard<dyn ElevationModule>>,
}

impl WorkModule for Driver {
    fn start(&mut self, id: WorkId) -> Result<()> {
        self.link = Some(unsafe { __link_runtime(id, self)? });
        Ok(())
    }
}

impl WorkHandle for Driver {}

impl Future for Driver {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

struct Apartment;

impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

struct Process(HANDLE);

impl Drop for Process {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

impl Elevation for Driver {
    async unsafe fn deploy(
        &self,
        executable: *const u16,
        arguments: *const u16,
    ) -> Result<u32> {
        let result = unsafe {
            CoInitializeEx(
                ptr::null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            )
        };
        if result < 0 {
            return Err(Error::from_raw_os_error(result));
        }
        let _apartment = Apartment;
        let mut request = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS
                | SEE_MASK_NOASYNC
                | SEE_MASK_FLAG_NO_UI,
            lpVerb: consts::RUN_AS.as_ptr(),
            lpFile: executable,
            lpParameters: arguments,
            nShow: SW_HIDE,
            ..Default::default()
        };
        if unsafe { ShellExecuteExW(&mut request) } == 0 {
            return Err(Error::last_os_error());
        }
        if request.hProcess.is_null() {
            return Err(ErrorKind::InvalidData.into());
        }
        let process = Process(request.hProcess);
        loop {
            match unsafe { WaitForSingleObject(process.0, 0) } {
                WAIT_OBJECT_0 => {
                    let mut exit = 0;
                    if unsafe { GetExitCodeProcess(process.0, &mut exit) } == 0
                    {
                        return Err(Error::last_os_error());
                    }
                    return Ok(exit);
                }
                WAIT_TIMEOUT => builtins::time::sleep(consts::POLL).await?,
                _ => return Err(Error::last_os_error()),
            }
        }
    }
}

pub(super) async fn install(
    executable: &str,
    package: &str,
    defer: bool,
) -> Result<()> {
    runtime::spawn_local_module(Driver::default())?;
    let executable: Vec<u16> =
        executable.encode_utf16().chain(Some(0)).collect();
    let deferred = if defer { consts::DEFER } else { "" };
    let arguments = format!("{} \"{package}\"{deferred}", consts::PACKAGE);
    let arguments: Vec<u16> = arguments.encode_utf16().chain(Some(0)).collect();
    let exit =
        unsafe { deploy(executable.as_ptr(), arguments.as_ptr()) }.await?;
    if exit != 0 {
        bail!(
            InvalidData,
            "Windows package deployment exited with code {exit}"
        );
    }
    Ok(())
}
