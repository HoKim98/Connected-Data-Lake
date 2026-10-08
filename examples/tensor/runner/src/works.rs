//! The works of the guest image on Polytime's interpreter, and its record
//! listing.

use std::{io::Write, path::PathBuf, time::Instant};

use clap::Args;
use polyasm_format::work::{Symbol, compiler_id};
use polytime::{Runtime, RuntimeImage, RuntimeWorkModule};
use wasm_direct_core::{
    dylib::handle::{GuestWorkHandleExt, TypedGuestWork},
    error::{ErrorKind, bail},
    math::consts::{
        BENCH_MEMORY_BYTES, BENCH_SEEDS, BENCH_STACK_BASE, F32_ONE, NN_CLASSES,
        NN_WIDTH, ONE, WEIGHT_F32_BYTES,
    },
    result::Result,
};
use wasm_direct_example_tensor_guest::{elementary, kernels, projection};

use crate::{
    bench::level,
    consts::{
        DEFAULT_GUEST, ELEMENTARY_WORK, KERNEL_WORKS, PROJECT_WORK,
        WORK_NAMESPACE,
    },
};

/// The guest image a command reads.
#[derive(Clone, Debug, Args)]
pub struct Image {
    /// PolyASM image the `guest` command writes.
    #[arg(long, default_value = DEFAULT_GUEST)]
    pub guest: PathBuf,
}

impl Image {
    /// Reads, links and decodes the image through Polytime's facade.
    pub fn open(
        &self,
        heap_end: Option<u64>,
    ) -> Result<(Vec<u8>, RuntimeImage)> {
        let bytes = std::fs::read(&self.guest)?;
        let image =
            Runtime::<(), (), (), ()>::default().image(&bytes, heap_end)?;
        Ok((bytes, image))
    }
}

/// Answers the linear memory a machine starts from: the linked data at its
/// offsets and zeroes up to `bytes`.
pub fn memory(image: &RuntimeImage, bytes: usize) -> Result<Vec<u8>> {
    let data = image.data();
    if data.len() > bytes {
        bail!(
            InvalidInput,
            "the linked data takes {} bytes of the {bytes}-byte memory",
            data.len()
        )
    }
    let mut memory = vec![u8::MIN; bytes];
    memory
        .get_mut(..data.len())
        .ok_or(ErrorKind::InvalidData)?
        .copy_from_slice(data);
    Ok(memory)
}

/// Answers the record the image's entry program counter starts.
pub fn entry(image: &RuntimeImage) -> Option<u32> {
    image
        .entry()
        .and_then(|start| image.program().record_at(start))
}

/// Answers the numeric identity `#[export]` gives the work `name`.
fn work(name: &str) -> u32 {
    compiler_id(Symbol {
        namespace: WORK_NAMESPACE,
        name,
    })
}

/// Answers the native value of the kernel work `name` at `seed`.
fn native(name: &str, seed: u32) -> Result<u32> {
    let [matmul, fused, dot, cube, hypercube] = KERNEL_WORKS;
    Ok(match name {
        _ if name == matmul => kernels::seeded_matmul(seed),
        _ if name == fused => kernels::seeded_fused(seed),
        _ if name == dot => kernels::seeded_dot(seed),
        _ if name == cube => kernels::seeded_cube(seed),
        _ if name == hypercube => kernels::seeded_hypercube(seed),
        _ => bail!(InvalidInput, "{name} names a kernel work of this guest"),
    })
}

/// Options of the kernel works.
#[derive(Clone, Debug, Args)]
pub struct Kernels {
    #[command(flatten)]
    image: Image,
    /// Calls of each work per seed.
    #[arg(long, default_value_t = ONE)]
    samples: usize,
    /// File receiving the initial linear memory an RTL simulation or a CPU
    /// machine starts from.
    #[arg(long)]
    memory: Option<PathBuf>,
}

impl Kernels {
    /// Calls every kernel work with both seeds and writes one JSON line per
    /// work and seed, the native value of the same workload beside it.
    pub async fn run(self, output: &mut dyn Write) -> Result<()> {
        let (bytes, image) = self.image.open(None)?;
        if let Some(path) = &self.memory {
            if image.data().len() > BENCH_STACK_BASE {
                bail!(
                    InvalidData,
                    "the linked data reaches into the stack window at \
                     {BENCH_STACK_BASE}"
                )
            }
            std::fs::write(path, memory(&image, BENCH_MEMORY_BYTES)?)?;
        }
        let module = RuntimeWorkModule::decode(&bytes)?;
        let samples = self.samples;
        for name in KERNEL_WORKS {
            let id = work(name);
            let mut instance: TypedGuestWork<(u32,), u32, _> =
                module.get(id)?.instantiate()?.typed()?;
            for seed in BENCH_SEEDS {
                let start = Instant::now();
                let mut value = instance(seed).await?;
                for _ in ONE..samples {
                    value = instance(seed).await?;
                }
                let elapsed_nanoseconds = start.elapsed().as_nanos();
                let native = native(name, seed)?;
                ::wasm_direct_core::tracing::info!(
                    name,
                    seed,
                    samples,
                    elapsed_nanoseconds,
                    value,
                    native,
                    "Polytime tensor work measured"
                );
                writeln!(
                    output,
                    "{{\"work\":\"{name}\",\"id\":{id},\"seed\":{seed},\
                     \"samples\":{samples},\
                     \"elapsed_nanoseconds\":{elapsed_nanoseconds},\
                     \"polytime\":{value},\"native\":{native}}}"
                )?;
            }
        }
        Ok(())
    }
}

/// Options of the projection work.
#[derive(Clone, Debug, Args)]
pub struct Project {
    #[command(flatten)]
    image: Image,
    /// Safetensors or float GGUF checkpoint holding a `[4,16]` `weight`.
    checkpoint: PathBuf,
}

impl Project {
    /// Projects the input `1, 2, ..., 16` in guest memory and writes the
    /// guest and native outputs.
    pub async fn run(self, output: &mut dyn Write) -> Result<()> {
        let (bytes, _) = self.image.open(None)?;
        let checkpoint = std::fs::read(&self.checkpoint)?;
        if checkpoint.is_empty() {
            bail!(InvalidInput, "the checkpoint holds the projection matrix")
        }
        let input: [f32; NN_WIDTH] =
            core::array::from_fn(|index| level(index) + F32_ONE);
        let module = RuntimeWorkModule::decode(&bytes)?;
        let mut instance: TypedGuestWork<(u64, u64, u64, u64), u32, _> =
            module.get(work(PROJECT_WORK))?.instantiate()?.typed()?;
        let align = u32::try_from(WEIGHT_F32_BYTES)
            .map_err(|_| ErrorKind::InvalidData)?;
        let length = u32::try_from(checkpoint.len())
            .map_err(|_| ErrorKind::InvalidInput)?;
        let (checkpoint_guest, checkpoint_host) =
            instance.alloc_raw(length, align)?;
        let (input_guest, input_host) = instance.alloc_raw(
            u32::try_from(size_of_val(&input))
                .map_err(|_| ErrorKind::InvalidData)?,
            align,
        )?;
        let (output_guest, output_host) = instance.alloc_raw(
            u32::try_from(NN_CLASSES * WEIGHT_F32_BYTES)
                .map_err(|_| ErrorKind::InvalidData)?,
            align,
        )?;
        // SAFETY: each block is a fresh guest allocation of the size written,
        // and the host pointers stay valid while the work lives.
        unsafe {
            std::ptr::copy_nonoverlapping(
                checkpoint.as_ptr(),
                checkpoint_host.cast::<u8>(),
                checkpoint.len(),
            );
            input_host.cast::<[f32; NN_WIDTH]>().write_unaligned(input);
        }
        let start = Instant::now();
        let written = instance(
            u64::from(checkpoint_guest),
            u64::from(length),
            u64::from(input_guest),
            u64::from(output_guest),
        )
        .await?;
        let elapsed_nanoseconds = start.elapsed().as_nanos();
        // SAFETY: the work wrote `NN_CLASSES` floats into this live block.
        let guest =
            unsafe { output_host.cast::<[f32; NN_CLASSES]>().read_unaligned() };
        let mut native = [f32::NAN; NN_CLASSES];
        projection::project(&checkpoint, &input, &mut native)
            .ok_or(ErrorKind::InvalidData)?;
        ::wasm_direct_core::tracing::info!(
            written,
            elapsed_nanoseconds,
            ?guest,
            ?native,
            "Polytime projection measured"
        );
        writeln!(
            output,
            "{{\"work\":\"{PROJECT_WORK}\",\"written\":{written},\
             \"elapsed_nanoseconds\":{elapsed_nanoseconds},\
             \"polytime\":{guest:?},\"native\":{native:?}}}"
        )?;
        Ok(())
    }
}

/// Options of the elementary work.
#[derive(Clone, Debug, Args)]
pub struct Elementary {
    #[command(flatten)]
    image: Image,
    /// Argument of the five functions.
    #[arg(long, default_value_t = F32_ONE)]
    value: f32,
}

impl Elementary {
    /// Writes the guest and native sums of the five functions.
    pub async fn run(self, output: &mut dyn Write) -> Result<()> {
        let (bytes, _) = self.image.open(None)?;
        let module = RuntimeWorkModule::decode(&bytes)?;
        let mut instance: TypedGuestWork<(u32,), u32, _> =
            module.get(work(ELEMENTARY_WORK))?.instantiate()?.typed()?;
        let value = self.value;
        let start = Instant::now();
        let guest = f32::from_bits(instance(value.to_bits()).await?);
        let elapsed_nanoseconds = start.elapsed().as_nanos();
        let native = elementary::combined(value);
        ::wasm_direct_core::tracing::info!(
            value,
            elapsed_nanoseconds,
            guest,
            native,
            "Polytime elementary functions measured"
        );
        writeln!(
            output,
            "{{\"work\":\"{ELEMENTARY_WORK}\",\"value\":{value},\
             \"elapsed_nanoseconds\":{elapsed_nanoseconds},\
             \"polytime\":{guest},\"native\":{native}}}"
        )?;
        Ok(())
    }
}

/// Options of the record listing.
#[derive(Clone, Debug, Args)]
pub struct Inspect {
    #[command(flatten)]
    image: Image,
}

impl Inspect {
    /// Writes the entry record, then every record with its name and its
    /// decoded instructions.
    pub fn run(&self, output: &mut dyn Write) -> Result<()> {
        let (_, image) = self.image.open(None)?;
        let program = image.program();
        match entry(&image) {
            Some(record) => writeln!(output, "entry {record}")?,
            None => writeln!(output, "entry -")?,
        }
        for record in program.records() {
            let name = image.record_name(record).unwrap_or_default();
            writeln!(output, "{record} {name}")?;
            if let Some((_, body)) = program.body_of(record) {
                for instruction in body {
                    writeln!(output, "{instruction:?}")?;
                }
            }
        }
        Ok(())
    }
}
