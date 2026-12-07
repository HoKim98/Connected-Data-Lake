//! The resident of Windows: the executable that holds the process of the
//! controller and enters the engine library beside it, so an engine that
//! follows takes over the connections of the one before it in that process.

use alloc::{boxed::Box, string::ToString};
use core::{
    ffi::c_void,
    mem,
    pin::pin,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

use wasm_direct_core::{
    dylib::{handle::GuestWorkHandleExt, native::NativeWorkModule},
    error::ErrorKind,
    future,
    path::PathBuf,
    result::Result,
};

use crate::{
    os::windows::{CloseHandle, CreateThread},
    update::Update,
};

use self::consts::{ENGINE, NAME, NAMESPACE, STACK, STACK_RESERVATION};

mod consts;

/// Whether this image started the engine that follows it, which holds the
/// process past the end of the engine of this image; each image of an
/// engine keeps its own.
static FOLLOWED: AtomicBool = AtomicBool::new(false);

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The resident: each engine library entered on a thread that holds zero
/// runtime beneath it, so the runtime of each engine stands alone on its
/// thread as in the executable of the controller.
pub struct Resident;

impl Resident {
    /// Enters the engine library `ENGINE` beside the executable on the main
    /// thread and answers its outcome once it ends with a fault; an engine
    /// that ends clean ends the main thread alone, so an engine that took
    /// over keeps the process on its own thread.
    pub fn run() -> Result<()> {
        Self::enter(&Self::packaged()?)?;
        // SAFETY: the main thread holds zero runtime and zero value whose
        // drop the process waits for once its engine ended.
        unsafe { crate::os::windows::ExitThread(0) }
    }

    /// Enters the engine library at `path` on a thread of its own, which
    /// ends with that engine; the engine that took over keeps the process
    /// after the thread of the engine before it ends.
    pub fn start(path: PathBuf) -> Result<()> {
        let argument = Box::into_raw(Box::new(path));
        // SAFETY: the native entry claims argument on success. The two null
        // pointers request default security and leave the thread ID unused.
        let thread = unsafe {
            CreateThread(
                ptr::null(),
                STACK,
                Self::run_successor,
                argument.cast(),
                STACK_RESERVATION,
                ptr::null_mut(),
            )
        };
        if thread.is_null() {
            // SAFETY: a failed thread creation leaves argument with the caller.
            drop(unsafe { Box::from_raw(argument) });
            return Err(ErrorKind::OutOfMemory.into());
        }
        FOLLOWED.store(true, Ordering::Release);
        // SAFETY: the handle belongs to this call. Closing it leaves the
        // successor thread running until it returns from run_successor.
        unsafe { CloseHandle(thread) };
        Ok(())
    }

    unsafe extern "system" fn run_successor(argument: *mut c_void) -> u32 {
        // SAFETY: start transfers the path once to the thread entry.
        let path = unsafe { Box::from_raw(argument.cast::<PathBuf>()) };
        if let Err(error) = Self::enter(&path) {
            ::wasm_direct_core::tracing::warn!(
                "the engine at {path:?} ended: {error}"
            );
            // A failed successor enters the packaged engine on its thread.
            let entered =
                Self::packaged().and_then(|engine| Self::enter(&engine));
            if let Err(error) = entered {
                ::wasm_direct_core::tracing::warn!(
                    "the engine of the package ended: {error}"
                );
            }
        }
        0
    }

    /// The engine library `ENGINE` beside the executable.
    fn packaged() -> Result<PathBuf> {
        match Update::executable()?.rsplit_once(['\\', '/']) {
            Some((directory, _)) if directory.contains('\\') => {
                Ok(PathBuf::try_new(directory.replace('\\', "/").into_bytes())?
                    .join(ENGINE))
            }
            Some((directory, _)) => {
                Ok(PathBuf::try_new(directory)?.join(ENGINE))
            }
            None => Err(ErrorKind::InvalidFilename.into()),
        }
    }

    /// Whether this image started the engine that follows it.
    pub fn followed() -> bool {
        FOLLOWED.load(Ordering::Acquire)
    }

    /// Opens the engine library at `path` and runs its export to its end on
    /// the calling thread: the export raises the runtime of the engine and
    /// answers once that runtime ends, so one poll reads its outcome.
    fn enter(path: &PathBuf) -> Result<()> {
        // SAFETY: the library is an engine of the controller, whose
        // initialization routines are those of the controller.
        let module = unsafe { NativeWorkModule::new(path) }?;
        // The library stays loaded for the life of the process: the thread
        // of the engine that follows runs the code of this engine that
        // entered it, past the end of this one.
        mem::forget(module.clone());
        // SAFETY: the export of the engine is an async fn that takes nothing
        // and answers `Result<()>`.
        let template =
            unsafe { module.get(NAMESPACE.to_string(), NAME.to_string()) }?;
        let mut work = template.instantiate()?.typed::<(), ()>()?;
        let entered = pin!(work());
        match future::poll_once(entered) {
            Poll::Ready(ended) => ended,
            Poll::Pending => Err(ErrorKind::WouldBlock.into()),
        }
    }
}
