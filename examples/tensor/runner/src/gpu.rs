//! Single-thread CUDA validation of emitted tensor guests.
#![no_std]
extern crate alloc;

#[path = "gpu/consts.rs"]
mod consts;

use alloc::format;
use consts::{ENTRY, ONE, Stage, ZERO};
use core::{
    ffi::{c_char, c_void},
    ptr::NonNull,
};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    fs,
    path::Path,
    result::Result,
};

type Handle = Option<NonNull<c_void>>;

// The validation executable binds the installed NVIDIA driver directly.
// No CUDA dependency is linked by the default tensor or dynmodel builds.
#[link(name = "cuda")]
unsafe extern "C" {
    fn cuInit(flags: u32) -> u32;
    fn cuDeviceGet(device: *mut i32, ordinal: i32) -> u32;
    fn cuCtxGetCurrent(context: *mut Handle) -> u32;
    fn cuDevicePrimaryCtxRetain(context: *mut Handle, device: i32) -> u32;
    fn cuCtxSetCurrent(context: Handle) -> u32;
    fn cuModuleLoadData(module: *mut Handle, image: *const c_void) -> u32;
    fn cuModuleGetFunction(
        function: *mut Handle,
        module: Handle,
        name: *const c_char,
    ) -> u32;
    fn cuMemAlloc_v2(memory: *mut u64, bytes: usize) -> u32;
    fn cuMemcpyHtoD_v2(
        destination: u64,
        source: *const c_void,
        bytes: usize,
    ) -> u32;
    fn cuMemcpyDtoH_v2(
        destination: *mut c_void,
        source: u64,
        bytes: usize,
    ) -> u32;
    fn cuLaunchKernel(
        function: Handle,
        gx: u32,
        gy: u32,
        gz: u32,
        bx: u32,
        by: u32,
        bz: u32,
        shared: u32,
        stream: Handle,
        arguments: *mut *mut c_void,
        extra: *mut *mut c_void,
    ) -> u32;
    fn cuCtxSynchronize() -> u32;
    fn cuMemFree_v2(memory: u64) -> u32;
    fn cuModuleUnload(module: Handle) -> u32;
    fn cuDevicePrimaryCtxRelease_v2(device: i32) -> u32;
}

pub struct Run<'a> {
    pub device: i32,
    pub expected: u64,
    pub image: &'a Path,
    pub memory: &'a Path,
    pub ordinal: u32,
    pub output: &'a Path,
}

#[derive(Debug)]
struct Failure {
    stage: Stage,
    status: u32,
}

struct Session {
    device: Option<i32>,
    memory: Option<u64>,
    module: Handle,
    output: Option<u64>,
    previous: Handle,
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: these are only handles successfully acquired by execute;
        // every acquisition is released once, on this same host thread.
        unsafe {
            if let Some(output) = self.output.take() {
                cuMemFree_v2(output);
            }
            if let Some(memory) = self.memory.take() {
                cuMemFree_v2(memory);
            }
            if let Some(module) = self.module.take() {
                cuModuleUnload(Some(module));
            }
            if let Some(device) = self.device.take() {
                cuCtxSetCurrent(self.previous);
                cuDevicePrimaryCtxRelease_v2(device);
            }
        }
    }
}

fn execute(
    device: i32,
    mut ordinal: u32,
    image: &[u8],
    initial: &[u8],
) -> core::result::Result<u64, Failure> {
    macro_rules! check {
        ($stage:ident, $call:expr) => {
            // SAFETY: each call receives live borrowed buffers or handles
            // returned by a successful preceding driver call. Copies and
            // synchronization complete before those buffers are released.
            let status = unsafe { $call };
            if status != ZERO {
                return Err(Failure {
                    stage: Stage::$stage,
                    status,
                });
            }
        };
    }
    let mut session = Session {
        device: None,
        memory: None,
        module: None,
        output: None,
        previous: None,
    };
    let mut selected = ZERO as i32;
    let mut context = None;
    let mut module = None;
    let mut function = None;
    let mut memory = ZERO as u64;
    let mut output = ZERO as u64;
    let mut value = ZERO as u64;
    check!(Initialize, cuInit(ZERO));
    check!(Device, cuDeviceGet(&mut selected, device));
    check!(PreviousContext, cuCtxGetCurrent(&mut session.previous));
    check!(
        RetainContext,
        cuDevicePrimaryCtxRetain(&mut context, selected)
    );
    session.device = Some(selected);
    check!(SelectContext, cuCtxSetCurrent(context));
    check!(Module, cuModuleLoadData(&mut module, image.as_ptr().cast()));
    session.module = module;
    check!(
        Function,
        cuModuleGetFunction(&mut function, session.module, ENTRY.as_ptr())
    );
    check!(AllocateMemory, cuMemAlloc_v2(&mut memory, initial.len()));
    session.memory = Some(memory);
    check!(
        UploadMemory,
        cuMemcpyHtoD_v2(memory, initial.as_ptr().cast(), initial.len())
    );
    check!(AllocateOutput, cuMemAlloc_v2(&mut output, size_of::<u64>()));
    session.output = Some(output);
    check!(
        InitializeOutput,
        cuMemcpyHtoD_v2(output, (&raw const value).cast(), size_of::<u64>())
    );
    let mut arguments = [
        (&raw mut memory).cast(),
        (&raw mut ordinal).cast(),
        (&raw mut output).cast(),
    ];
    check!(
        Launch,
        cuLaunchKernel(
            function,
            ONE,
            ONE,
            ONE,
            ONE,
            ONE,
            ONE,
            ZERO,
            None,
            arguments.as_mut_ptr(),
            core::ptr::null_mut()
        )
    );
    check!(Synchronize, cuCtxSynchronize());
    check!(
        Download,
        cuMemcpyDtoH_v2((&raw mut value).cast(), output, size_of::<u64>())
    );
    Ok(u64::from_le(value))
}

pub async fn run(run: Run<'_>) -> Result<()> {
    let mut image = fs::read(run.image).await?;
    let memory = fs::read(run.memory).await?;
    if image.is_empty() || memory.is_empty() || run.device < ZERO as i32 {
        bail!(
            InvalidInput,
            "CUDA validation requires an image, memory and nonnegative device ordinal"
        );
    }
    if core::str::from_utf8(&image).is_err() || image.contains(&(ZERO as u8)) {
        bail!(
            InvalidInput,
            "CUDA validation requires UTF-8 PTX without embedded NUL bytes"
        );
    }
    image
        .try_reserve(ONE as usize)
        .map_err(|_| ErrorKind::OutOfMemory)?;
    image.push(ZERO as u8);
    let result = execute(run.device, run.ordinal, &image, &memory);
    let report = match &result {
        Ok(value) => format!(
            "{{\"device\":{},\"ordinal\":{},\"result\":{},\"expected\":{},\"error\":null}}\n",
            run.device, run.ordinal, value, run.expected
        ),
        Err(error) => format!(
            "{{\"device\":{},\"ordinal\":{},\"result\":null,\"expected\":{},\"error\":{{\"stage\":\"{:?}\",\"status\":{}}}}}\n",
            run.device, run.ordinal, run.expected, error.stage, error.status
        ),
    };
    let file = fs::File::create(run.output, false).await?;
    let written = file.write_all(report.as_bytes()).await;
    file.close().await?;
    written?;
    match result {
        Ok(value) if value == run.expected => Ok(()),
        _ => Err(ErrorKind::InvalidData.into()),
    }
}
