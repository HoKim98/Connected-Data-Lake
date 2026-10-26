//! Links the file worker's decoder heap before emitting its browser module.
#![no_std]

extern crate alloc;

mod consts;

use alloc::{ffi::CString, format, string::String, vec, vec::Vec};
use clap::{Arg, Command};
use consts::*;
use polyasm_format::{
    executable::REGISTER_SET_WIDTH, limits::MAX_EXECUTABLE_FUNCTIONS,
    syscall::PointerWidth,
};
use polytime_backend_aot::{
    AheadOfTime, JitBackend, Laying, Records,
    options::{AotBackendOptions, Stopping},
};
use polytime_backend_jit::{
    analysis::{Metrics, ShapeOptions, shape_ir},
    options::JitOptions,
};
use polytime_core::{
    consts::DEFAULT_MACHINE,
    ir::{Image, LinkedBytes},
};
use polytime_machine_wasm::{
    LinkedModule, PAGE_BYTES, WasmMachine, WasmMachineOptions,
};
use wasm_direct_core::{
    error::{Error, ErrorKind},
    result::Result,
};

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
struct Args {
    input: String,
    output: String,
}

impl Args {
    fn parse() -> Result<Self> {
        let mut args = Command::new(COMMAND)
            .arg(Arg::new(INPUT_ARG).env(INPUT_ENV).required(true))
            .arg(Arg::new(OUTPUT_ARG).env(OUTPUT_ENV).required(true))
            .get_matches();
        Ok(Self {
            input: args.remove_one(INPUT_ARG).ok_or(ErrorKind::InvalidInput)?,
            output: args
                .remove_one(OUTPUT_ARG)
                .ok_or(ErrorKind::InvalidInput)?,
        })
    }
}

type BuildMachine = WasmMachine<
    REGISTER_SET_WIDTH,
    CODE_BYTES,
    MAX_EXECUTABLE_FUNCTIONS,
    STEPS_PER_RECORD,
>;

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
fn compile(args: Args) -> Result<()> {
    let image = Image::try_linked(LinkedBytes {
        bytes: File::open(&args.input, libc::O_RDONLY)?.read()?,
        heap_end: Some(HEAP_END),
    })?;
    let lifecycle = image.lifecycle().ok_or(ErrorKind::InvalidData)?;
    let manifests = lifecycle
        .works
        .iter()
        .map(|work| work.manifest.len() as u64)
        .sum::<u64>();
    let mut options = match image.pointer_width() {
        PointerWidth::Bits32 => WasmMachineOptions::wasm32(),
        PointerWidth::Bits64 => WasmMachineOptions::wasm64(),
    };
    options.stack_base = HEAP_END;
    options.stack_bytes = STACK_BYTES;
    options.linear_bytes = (MEMORY_BYTES + manifests)
        .div_ceil(u64::from(PAGE_BYTES))
        * u64::from(PAGE_BYTES);
    let mut machine = BuildMachine::boxed(options);
    let shape = ShapeOptions::default();
    let bodies = shape_ir(image.program(), &shape, &mut Metrics::default())?;
    AheadOfTime::new(
        JitBackend {
            options: JitOptions {
                shape,
                ..JitOptions::default()
            },
            ..JitBackend::default()
        },
        AotBackendOptions {
            stopping: Stopping::Strict,
            ..AotBackendOptions::default()
        },
    )
    .lay(Laying {
        bodies: &bodies,
        records: Records::Every,
        plugin: &(),
        machine: machine.as_mut(),
        trial: &mut (),
        keeping: &mut (),
        placed: &[],
        here: usize::from(DEFAULT_MACHINE),
    })?;
    let names: Vec<(u32, &str)> = image
        .functions()
        .iter()
        .map(|function| (function.record, function.name.as_str()))
        .collect();
    let mut output = vec![0; MODULE_BYTES];
    let written = machine.module_linked(
        LinkedModule {
            data: image.data(),
            lifecycle,
            names: &names,
            pointer_width: image.pointer_width(),
        },
        &mut output,
    )?;
    File::open(&args.output, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC)?
        .write(&output[..written])
}

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
// The build owns both paths; the linked module is written only after emission.
struct File(libc::c_int);

impl File {
    fn open(path: &str, flags: libc::c_int) -> Result<Self> {
        let path = CString::new(path).map_err(|_| ErrorKind::InvalidInput)?;
        // SAFETY: path remains terminated for the complete native call.
        let fd = unsafe { libc::open(path.as_ptr(), flags, FILE_MODE) };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        Ok(Self(fd))
    }

    fn read(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let mut chunk = [0; IO_BYTES];
        loop {
            // SAFETY: this owner lends the complete writable chunk.
            let read = unsafe {
                libc::read(self.0, chunk.as_mut_ptr().cast(), chunk.len())
            };
            if read < 0 {
                return Err(Error::last_os_error());
            }
            if read == 0 {
                return Ok(bytes);
            }
            bytes.extend_from_slice(&chunk[..read as usize]);
        }
    }

    fn write(&self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            // SAFETY: bytes remains readable until the native call returns.
            let written = unsafe {
                libc::write(self.0, bytes.as_ptr().cast(), bytes.len())
            };
            if written < 0 {
                return Err(Error::last_os_error());
            }
            if written == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
            bytes = &bytes[written as usize..];
        }
        Ok(())
    }
}

impl Drop for File {
    fn drop(&mut self) {
        // SAFETY: this owner closes the descriptor exactly once.
        unsafe { libc::close(self.0) };
    }
}

fn main() {
    if let Err(error) = Args::parse().and_then(compile) {
        let message = format!("{error}\n");
        // SAFETY: the message lives through the write; exit ends this build.
        unsafe {
            libc::write(
                libc::STDERR_FILENO,
                message.as_ptr().cast(),
                message.len(),
            );
            libc::exit(libc::EXIT_FAILURE);
        }
    }
}
