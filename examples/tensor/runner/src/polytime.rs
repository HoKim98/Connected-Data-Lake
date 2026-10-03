//! Execute the compiler-produced tensor kernels through Polytime itself.

#![no_std]

extern crate alloc;
use alloc::{string::String, vec, vec::Vec};
use core::fmt::Write;
use wasm_direct_core::{builtins::clock, fs, path::Path};

use ::polytime::RuntimeWorkModule;
use polyasm_format::{
    executable::REGISTER_SET_WIDTH,
    work::{Symbol, compiler_id},
};
use polytime_backend_interpret::{
    Calling, Environment, InterpretOptions, run as interpret,
};
use polytime_backend_jit::analysis::Bodies;
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
};
use wasm_direct_core::{
    dylib::handle::{GuestWorkHandleExt, TypedGuestWork},
    error::bail,
    math::consts::*,
};

/// The namespace `#[export]` publishes every tensor work under.
const WORK_NAMESPACE: &str = "env";

struct State {
    memory: Vec<u8>,
    registers: [u64; REGISTER_SET_WIDTH],
    floats: [u64; REGISTER_SET_WIDTH],
}

/// Writes an explicit diagnostic artifact using the same decoder as execution.
/// This is requested output, not an implicitly enabled runtime log.
pub async fn inspect(path: &Path, output: &Path) -> Result<()> {
    let image = fs::read(path).await?;
    let bodies = Bodies::open(&image)?;
    let mut text = String::new();
    for body in bodies.bodies() {
        let name = core::str::from_utf8(bodies.name(body))
            .map_err(|_| wasm_direct_core::error::ErrorKind::InvalidData)?;
        writeln!(&mut text, "{} {name}", body.record)
            .map_err(|_| wasm_direct_core::error::ErrorKind::OutOfMemory)?;
        for step in bodies.window(body) {
            writeln!(&mut text, "{step:?}")
                .map_err(|_| wasm_direct_core::error::ErrorKind::OutOfMemory)?;
        }
    }
    let file = fs::File::create(output, false).await?;
    let result = file.write_all(text.as_bytes()).await;
    file.close().await?;
    result.map(|_| ())
}

impl Environment for State {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: u64::try_from(self.memory.len()).unwrap(),
                stack_base: u64::try_from(BENCH_STACK_BASE).unwrap(),
                stack_bytes: u64::try_from(BENCH_STACK_BYTES).unwrap(),
                read_only_bytes: u64::from(U32_ZERO),
                max_access_bytes: u32::try_from(BENCH_MEMORY_BYTES).unwrap(),
            },
            ..Capabilities::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        Ok(U32_ZERO)
    }

    fn call(&mut self, _: Calling<'_>) -> Result<usize> {
        bail!(Unsupported, "tensor kernels must not call host services")
    }
}

/// One validated kernel measurement. Time is supplied by the wall-clock
/// builtin.
#[derive(Clone, Copy, Debug)]
pub struct Measurement {
    pub name: &'static str,
    pub work: u32,
    pub seed: u32,
    pub samples: usize,
    pub elapsed_nanoseconds: i128,
}

/// Runs every kernel work with two inputs through the work ABI `#[export]`
/// publishes. A clock regression rejects the run. The optional memory
/// snapshot contains linked data and the cleared guest arena.
pub async fn run(
    path: &Path,
    samples: usize,
    initial_memory: Option<&Path>,
) -> Result<Vec<Measurement>> {
    if samples == ZERO {
        bail!(InvalidInput, "samples must be positive");
    }
    let image = fs::read(path).await?;
    if let Some(path) = initial_memory {
        let bodies = Bodies::open(&image)?;
        if bodies.data().len() > BENCH_STACK_BASE {
            bail!(InvalidData, "linked data overlaps benchmark stack");
        }
        let mut memory =
            vec![u8::try_from(U32_ZERO).unwrap(); BENCH_MEMORY_BYTES];
        memory[..bodies.data().len()].copy_from_slice(bodies.data());
        let file = fs::File::create(path, false).await?;
        let result = file.write_all(&memory[..]).await;
        file.close().await?;
        result?;
    }
    let module = RuntimeWorkModule::decode(&image)?;
    let mut measurements = Vec::new();
    for name in [
        "tensor-matmul",
        "tensor-fused",
        "tensor-dot",
        "tensor-cube",
        "tensor-hypercube",
    ] {
        let work = compiler_id(Symbol {
            namespace: WORK_NAMESPACE,
            name,
        });
        let mut instance: TypedGuestWork<(u32,), u32, _> =
            module.get(work)?.instantiate()?.typed()?;
        for seed in BENCH_SEEDS {
            let expected = match name {
                "tensor-matmul" => {
                    seed * BENCH_RIGHT
                        * u32::try_from(BENCH_EDGE).unwrap()
                        * u32::try_from(BENCH_LEN).unwrap()
                }
                "tensor-fused" => {
                    (seed * seed + BENCH_RIGHT)
                        * u32::try_from(BENCH_LEN).unwrap()
                }
                "tensor-dot" => {
                    seed * BENCH_RIGHT * u32::try_from(BENCH_LEN).unwrap()
                }
                "tensor-cube" => seed * u32::try_from(BENCH_CUBE_LEN).unwrap(),
                _ => seed * u32::try_from(BENCH_HYPERCUBE_LEN).unwrap(),
            };
            let start = clock::wall_clock_now().await?;
            for _ in ZERO..samples {
                if instance(seed).await? != expected {
                    bail!(InvalidData, "tensor kernel result mismatch");
                }
            }
            let elapsed_nanoseconds = clock::wall_clock_now()
                .await?
                .as_nanosecond()
                .checked_sub(start.as_nanosecond())
                .filter(|elapsed| *elapsed >= ZERO as i128)
                .ok_or(wasm_direct_core::error::ErrorKind::InvalidData)?;
            #[cfg(feature = "tracing")]
            tracing::info!(
                name,
                work,
                seed,
                samples,
                elapsed_nanoseconds,
                "Polytime tensor benchmark"
            );
            measurements.push(Measurement {
                name,
                work,
                seed,
                samples,
                elapsed_nanoseconds,
            });
        }
    }
    Ok(measurements)
}

/// Runs the compiler-selected checkpoint projection entry with buffers in
/// guest memory. Pointer values are explicit byte offsets; f32 buffers use
/// little endian.
pub async fn project(
    path: &Path,
    checkpoint: &[u8],
    input: &[f32; NN_WIDTH],
) -> Result<[f32; NN_CLASSES]> {
    let invalid = || {
        wasm_direct_core::error::Error::from_kind(
            wasm_direct_core::error::ErrorKind::InvalidData,
        )
    };
    let image = fs::read(path).await?;
    let bodies = Bodies::open(&image)?;
    let entry = bodies.entry().ok_or_else(invalid)?;
    let checkpoint_start = bodies
        .data()
        .len()
        .checked_add(WEIGHT_F32_BYTES)
        .ok_or_else(invalid)?;
    let checkpoint_end = checkpoint_start
        .checked_add(checkpoint.len())
        .ok_or_else(invalid)?;
    let input_start = checkpoint_end
        .checked_next_multiple_of(WEIGHT_F32_BYTES)
        .ok_or_else(invalid)?;
    let output_start = input_start
        .checked_add(NN_WIDTH * WEIGHT_F32_BYTES)
        .ok_or_else(invalid)?;
    let end = output_start
        .checked_add(NN_CLASSES * WEIGHT_F32_BYTES)
        .filter(|end| *end <= BENCH_STACK_BASE)
        .ok_or_else(invalid)?;
    let mut state = State {
        memory: vec![ZERO as u8; BENCH_MEMORY_BYTES],
        registers: [ZERO as u64; REGISTER_SET_WIDTH],
        floats: [ZERO as u64; REGISTER_SET_WIDTH],
    };
    state.memory[..bodies.data().len()].copy_from_slice(bodies.data());
    state.memory[checkpoint_start..checkpoint_end].copy_from_slice(checkpoint);
    for (bytes, value) in state.memory[input_start..output_start]
        .chunks_exact_mut(WEIGHT_F32_BYTES)
        .zip(input)
    {
        bytes.copy_from_slice(&value.to_le_bytes());
    }
    for (register, argument) in state.registers.iter_mut().zip([
        checkpoint_start,
        checkpoint.len(),
        input_start,
        output_start,
    ]) {
        *register = u64::try_from(argument).map_err(|_| invalid())?;
    }
    interpret(
        &bodies,
        entry,
        &mut state,
        &InterpretOptions::default(),
        &(),
    )?;
    if state.registers[ZERO] != ZERO as u64 {
        bail!(InvalidData, "checkpoint guest rejected the projection");
    }
    let mut output = [F32_ZERO; NN_CLASSES];
    for (value, bytes) in output
        .iter_mut()
        .zip(state.memory[output_start..end].chunks_exact(WEIGHT_F32_BYTES))
    {
        *value = f32::from_le_bytes(bytes.try_into().map_err(|_| invalid())?);
    }
    #[cfg(feature = "tracing-debug")]
    tracing::debug!(?output, "Polytime checkpoint projection");
    Ok(output)
}
