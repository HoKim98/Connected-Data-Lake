use std::{
    fmt,
    mem::align_of,
    ptr,
    str::FromStr,
    time::{Duration, Instant},
};

#[cfg(feature = "polyasm")]
use std::{cell::RefCell, fs, io::Read, mem::size_of};

use clap::Parser;
#[cfg(feature = "polyasm")]
use polyasm_host::{CorePortableHost, LinkedWorkCoreAbi, map_result};
#[cfg(feature = "polyasm")]
use polyasm_runtime::{
    MeasuredDemandSnapshot, PolyasmWorkModule, PolyasmWorkTemplate,
    WorkExecutionSummary, Workload, WorkloadGeometry,
    polyasm_compiler::ExecutionLane,
};
#[cfg(feature = "wasmtime")]
use wasm_direct_core::dylib::wasmtime::{
    WasmWorkTemplate, WasmtimeEngineBuilder,
};
use wasm_direct_core::{
    dylib::handle::{GuestWorkHandleExt, TypedGuestWork},
    error::{Error, bail},
    result::Result,
};

#[cfg(any(
    all(feature = "polyasm", feature = "wasmtime"),
    not(any(feature = "polyasm", feature = "wasmtime")),
))]
compile_error!(
    "select exactly one Q6 execution engine: `polyasm` or `wasmtime`"
);

#[cfg(all(feature = "polyasm", not(feature = "wasmtime")))]
const ENGINE_LABEL: &str = "polyasm";
#[cfg(all(feature = "wasmtime", not(feature = "polyasm")))]
const ENGINE_LABEL: &str = "wasmtime";

#[cfg(feature = "polyasm")]
fn selected_plan_evidence(
    summary: WorkExecutionSummary,
    lanes: impl IntoIterator<Item = ExecutionLane>,
) -> Result<String> {
    let mut retained = [0_usize; 4];
    for lane in lanes {
        let index = match lane {
            ExecutionLane::EbpfKernel => 0,
            ExecutionLane::EbpfUser => 1,
            ExecutionLane::VerilogEmulator => 2,
            ExecutionLane::Wasm => 3,
            ExecutionLane::VerilogDevice | ExecutionLane::OtherDevice => {
                continue;
            }
        };
        retained[index] = retained[index].checked_add(1).ok_or_else(|| {
            Error::InvalidData(format_args!(
                "PolyASM retained-candidate count overflow"
            ))
        })?;
    }
    if retained.contains(&0) {
        bail!(
            InvalidData,
            "PolyASM selected plan lacks complete four-lane candidate coverage"
        )
    }
    Ok(format!(
        "schema=selected-plan-v1 integrity=verified plan_optimal=true \
         selected_ebpf_kernel_completed={} \
         selected_ebpf_user_completed={} \
         selected_verilog_emulator_completed={} selected_wasm_completed={} \
         candidate_ebpf_kernel_retained={} candidate_ebpf_user_retained={} \
         candidate_verilog_emulator_retained={} candidate_wasm_retained={}",
        summary.ebpf_kernel,
        summary.ebpf_user,
        summary.verilog,
        summary.wasm,
        retained[0],
        retained[1],
        retained[2],
        retained[3],
    ))
}

#[derive(Copy, Clone, Debug, Default)]
enum Kind {
    #[default]
    Engine,
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(ENGINE_LABEL)
    }
}

impl FromStr for Kind {
    type Err = Error;

    fn from_str(value: &str) -> ::core::result::Result<Self, Self::Err> {
        match value {
            #[cfg(feature = "polyasm")]
            "polyasm" => Ok(Self::Engine),
            #[cfg(feature = "wasmtime")]
            "wasm" | "wasmtime" => Ok(Self::Engine),
            _ => bail!(
                InvalidInput,
                "invalid kind for the {ENGINE_LABEL}-only binary; expected `{ENGINE_LABEL}`"
            ),
        }
    }
}

#[derive(Debug, Parser)]
struct Args {
    /// Runtime used for the unchanged lakehouse Q6 guest source.
    #[arg(long, default_value_t)]
    kind: Kind,

    #[arg(long)]
    module: String,

    #[arg(long)]
    path: String,

    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=8))]
    depth: u32,

    /// Untimed invocations after module compilation and before measurement.
    #[arg(long, default_value_t = 0)]
    warmup: u32,

    /// Timed invocations. Every result must match the first result or
    /// `--expected-result` exactly.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    samples: u32,

    /// Optional independently known Q6 result oracle.
    #[arg(long)]
    expected_result: Option<i64>,

    #[command(flatten)]
    runtime: wasm_direct_core::RuntimeBuilder,
}

#[cfg(feature = "polyasm")]
struct WorkTemplate {
    snapshot: RefCell<Option<MeasuredDemandSnapshot>>,
    template: PolyasmWorkTemplate<CorePortableHost<LinkedWorkCoreAbi>>,
}

#[cfg(feature = "polyasm")]
impl WorkTemplate {
    fn load(_kind: Kind, path: &str) -> Result<Self> {
        let bytes = fs::read(path)?;
        let module = map_result(PolyasmWorkModule::decode(&bytes))?;
        // SAFETY: every instance owns this provider and its fixed guest
        // memory through finalization inside one active runtime parent.
        let abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
        let host = CorePortableHost::with_abi(abi)?;
        let module = map_result(module.with_host(host))?;
        let id = polyasm_runtime::polyasm::polyasm_format::work::compiler_id(
            "lakehouse",
            "q6",
        );
        Ok(Self {
            snapshot: RefCell::new(None),
            template: map_result(module.get(id))?,
        })
    }

    async fn calibrate(&self, path: &str, depth: u32) -> Result<Option<i64>> {
        let geometry = q6_geometry(path, depth)?;
        let workload = q6_workload(geometry.workload_input_bytes);
        let mut instance =
            map_result(self.template.instantiate_for_measured_bootstrap(
                workload,
                &geometry.dimensions,
            ))?;
        let placement = instance.placement_evidence().ok_or_else(|| {
            Error::InvalidData(format_args!(
                "PolyASM did not retain Q6 bootstrap evidence"
            ))
        })?;
        if placement.optimal {
            bail!(InvalidData, "Q6 bootstrap claimed an optimum")
        }
        eprintln!(
            "POLYASM_WORK_BOOTSTRAP workload=q6 queries=1 \
             input_bytes_per_query={input_bytes} output_bytes_per_query=8 \
             epoch={epoch} fingerprint={fingerprint} optimal=0",
            input_bytes = geometry.workload_input_bytes,
            epoch = instance.plan_epoch(),
            fingerprint = placement.plan_fingerprint,
        );
        let size = path_size(path)?;
        let (virtual_address, physical_address) =
            map_result(instance.alloc_raw(size, align_of::<u8>() as u32))?;
        copy_path(path, physical_address);
        let mut instance: TypedGuestWork<(u32, u32, u32), i64, _> =
            instance.typed()?;
        let result = instance(virtual_address, size, depth).await?;
        let (update, snapshot) =
            map_result(instance.complete_measured_bootstrap())?;
        eprintln!(
            "POLYASM_WORK_BOOTSTRAP_COMPLETE workload=q6 epoch={} \
             invalidated_regions={} roots={} counters={}",
            instance.plan_epoch(),
            update.invalidated_regions(),
            snapshot.roots().len(),
            snapshot.counters().len(),
        );
        self.snapshot.replace(Some(snapshot));
        Ok(Some(result))
    }

    async fn invoke(&self, path: &str, depth: u32) -> Result<i64> {
        let snapshot = self.snapshot.borrow().clone().ok_or_else(|| {
            Error::InvalidData(format_args!(
                "PolyASM Q6 was invoked before measured bootstrap"
            ))
        })?;
        let geometry = q6_geometry(path, depth)?;
        let workload = q6_workload(geometry.workload_input_bytes);
        let geometry = WorkloadGeometry::new(workload, &geometry.dimensions)
            .map_err(|_| {
                Error::InvalidData(format_args!("invalid Q6 measured geometry"))
            })?;
        if snapshot.geometry() != geometry {
            bail!(InvalidData, "Q6 measured geometry changed")
        }
        let mut instance = map_result(
            self.template.instantiate_with_measured_snapshot(&snapshot),
        )?;
        let placement = instance.placement_evidence().ok_or_else(|| {
            Error::InvalidData(format_args!(
                "PolyASM did not retain Q6 placement evidence"
            ))
        })?;
        if !placement.optimal {
            bail!(InvalidData, "Q6 measured plan is not globally optimal")
        }
        eprintln!(
            "POLYASM_WORK_PLACEMENT workload=q6 queries=1 \
             input_bytes_per_query={input_bytes} output_bytes_per_query=8 \
             epoch={epoch} fingerprint={fingerprint} objective_ns={objective_ns}",
            input_bytes = workload.input_bytes_per_query,
            epoch = instance.plan_epoch(),
            fingerprint = placement.plan_fingerprint,
            objective_ns = placement.objective_ns,
        );
        let size = path_size(path)?;
        let (virtual_address, physical_address) =
            map_result(instance.alloc_raw(size, align_of::<u8>() as u32))?;
        copy_path(path, physical_address);
        let mut instance: TypedGuestWork<(u32, u32, u32), i64, _> =
            instance.typed()?;
        let result = instance(virtual_address, size, depth).await?;
        map_result(instance.complete_measured_execution())?;
        let summary = map_result(instance.verify_execution_integrity())?;
        let evidence = instance.execution_evidence();
        let selected = selected_plan_evidence(
            summary,
            evidence.invocations().iter().flat_map(|invocation| {
                invocation
                    .candidate_availability()
                    .iter()
                    .map(|candidate| candidate.activation.lane)
            }),
        )?;
        eprintln!("POLYASM_WORK_EXECUTION workload=q6 {selected}");
        Ok(result)
    }
}

#[cfg(feature = "wasmtime")]
struct WorkTemplate {
    template: WasmWorkTemplate<u32>,
}

#[cfg(feature = "wasmtime")]
impl WorkTemplate {
    fn load(_kind: Kind, path: &str) -> Result<Self> {
        let engine = WasmtimeEngineBuilder::default().build()?;
        let module = engine.load::<u32>(path)?;
        Ok(Self {
            template: module.get("lakehouse".into(), "q6".into())?,
        })
    }

    #[inline]
    async fn calibrate(&self, _path: &str, _depth: u32) -> Result<Option<i64>> {
        Ok(None)
    }

    async fn invoke(&self, path: &str, depth: u32) -> Result<i64> {
        let mut instance = self.template.instantiate()?;
        let size = path_size(path)?;
        let (virtual_address, physical_address) =
            instance.alloc_raw(size, align_of::<u8>() as u32)?;
        copy_path(path, physical_address);
        let mut instance: TypedGuestWork<(u32, u32, u32), i64, _> =
            instance.typed()?;
        instance(virtual_address, size, depth).await
    }
}

fn path_size(path: &str) -> Result<u32> {
    u32::try_from(path.len())
        .map_err(|_| Error::InvalidInput(format_args!("path is too long")))
}

fn copy_path(path: &str, physical_address: *mut ::core::ffi::c_void) {
    // SAFETY: each engine allocated `path.len()` writable guest bytes and the
    // source remains valid and disjoint for the complete copy.
    unsafe {
        ptr::copy_nonoverlapping(
            path.as_ptr(),
            physical_address.cast::<u8>(),
            path.len(),
        )
    }
}

#[cfg(feature = "polyasm")]
const fn q6_workload(input_bytes: u64) -> Workload {
    Workload {
        queries: 1,
        input_bytes_per_query: input_bytes,
        output_bytes_per_query: size_of::<i64>() as u64,
    }
}

#[cfg(feature = "polyasm")]
#[derive(Debug, Eq, PartialEq)]
struct Q6Geometry {
    dimensions: Vec<u8>,
    workload_input_bytes: u64,
}

#[cfg(feature = "polyasm")]
fn q6_geometry(paths: &str, depth: u32) -> Result<Q6Geometry> {
    use std::os::unix::fs::MetadataExt;

    let mut lanes = [
        0xcbf2_9ce4_8422_2325,
        0x8422_2325_cbf2_9ce4,
        0x9e37_79b9_7f4a_7c15,
        0x517c_c1b7_2722_0a95,
    ];
    let mut length = 0_usize;
    let mut workload_input_bytes =
        u64::try_from(paths.len()).map_err(|_| {
            Error::InvalidInput(format_args!("path list exceeds u64"))
        })?;
    update_geometry_digest(
        &mut lanes,
        &mut length,
        b"polyasm-q6-runner-geometry-v1\0",
    )?;
    update_geometry_digest(&mut lanes, &mut length, &depth.to_le_bytes())?;
    update_geometry_digest(&mut lanes, &mut length, paths.as_bytes())?;
    let mut lines = paths.as_bytes().split(|byte| *byte == b'\n').peekable();
    let mut buffer = [0_u8; 65_536];
    while let Some(path) = lines.next() {
        let path = path.strip_suffix(b"\r").unwrap_or(path);
        if path.is_empty() {
            if lines.peek().is_none() {
                break;
            }
            bail!(InvalidInput, "empty Parquet path")
        }
        let path = std::str::from_utf8(path).map_err(|_| {
            Error::InvalidInput(format_args!("Parquet path is not UTF-8"))
        })?;
        let path_metadata = fs::symlink_metadata(path)?;
        if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
            bail!(
                InvalidInput,
                "Parquet path is not a regular non-symlink file"
            )
        }
        let mut file = fs::File::open(path)?;
        let metadata = file.metadata()?;
        let identity = |metadata: &fs::Metadata| {
            (
                metadata.dev(),
                metadata.ino(),
                metadata.len(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            )
        };
        if !metadata.is_file()
            || identity(&metadata) != identity(&path_metadata)
        {
            bail!(InvalidInput, "Parquet identity changed before it was read")
        }
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            update_geometry_digest(&mut lanes, &mut length, &buffer[..count])?;
        }
        if identity(&file.metadata()?) != identity(&metadata) {
            bail!(InvalidInput, "Parquet input changed while it was read")
        }
        workload_input_bytes = workload_input_bytes
            .checked_add(metadata.len())
            .ok_or_else(|| {
                Error::InvalidInput(format_args!("Q6 workload bytes overflow"))
            })?;
    }
    for (lane, hash) in lanes.iter_mut().enumerate() {
        *hash ^= (length as u64).rotate_left(11_u32.wrapping_add(lane as u32));
    }
    let mut dimensions = b"polyasm-q6-runner-geometry-v1\0".to_vec();
    dimensions.extend_from_slice(&depth.to_le_bytes());
    dimensions.extend_from_slice(&(length as u64).to_le_bytes());
    for hash in lanes {
        dimensions.extend_from_slice(&hash.to_le_bytes());
    }
    Ok(Q6Geometry {
        dimensions,
        workload_input_bytes,
    })
}

#[cfg(feature = "polyasm")]
fn update_geometry_digest(
    lanes: &mut [u64; 4],
    length: &mut usize,
    bytes: &[u8],
) -> Result<()> {
    for (offset, &byte) in bytes.iter().enumerate() {
        let index = length.checked_add(offset).ok_or_else(|| {
            Error::InvalidInput(format_args!("Q6 geometry exceeds usize"))
        })?;
        for (lane, hash) in lanes.iter_mut().enumerate() {
            *hash ^= u64::from(byte)
                | ((index as u64).wrapping_add(lane as u64) << 8);
            *hash = hash.wrapping_mul(
                0x0000_0100_0000_01b3_u64.wrapping_add((lane as u64) << 1),
            );
            *hash ^= hash.rotate_right(17 + lane as u32);
        }
    }
    *length = length.checked_add(bytes.len()).ok_or_else(|| {
        Error::InvalidInput(format_args!("Q6 geometry exceeds usize"))
    })?;
    Ok(())
}

async fn invoke(
    template: &WorkTemplate,
    path: &str,
    depth: u32,
) -> Result<i64> {
    template.invoke(path, depth).await
}

async fn run(
    kind: Kind,
    module: &str,
    path: &str,
    depth: u32,
    warmup: u32,
    samples: u32,
    expected_result: Option<i64>,
) -> Result<(i64, Vec<Duration>)> {
    // Compilation and module loading occur exactly once, outside both the
    // warmup and timed samples. Each sample still creates a fresh work
    // instance and executes its full exported lifecycle.
    let template = WorkTemplate::load(kind, module)?;
    let bootstrap = template.calibrate(path, depth).await?;
    if let Some(result) = bootstrap {
        match expected_result {
            Some(expected) if result != expected => {
                return Err(Error::InvalidData(format_args!(
                    "Q6 bootstrap differs: expected {expected}, got {result}"
                )));
            }
            _ => {}
        }
    }

    let iterations = warmup.checked_add(samples).ok_or_else(|| {
        Error::InvalidInput(format_args!("warmup plus samples exceeds u32"))
    })?;
    let mut oracle = expected_result.or(bootstrap);
    let mut durations = Vec::with_capacity(samples as usize);
    for index in 0..iterations {
        let start = Instant::now();
        let result = invoke(&template, path, depth).await?;
        let elapsed = start.elapsed();
        match oracle {
            Some(expected) if result != expected => {
                return Err(Error::InvalidData(format_args!(
                    "Q6 result differs: expected {expected}, got {result}"
                )));
            }
            Some(_) => {}
            None => oracle = Some(result),
        }
        if index >= warmup {
            durations.push(elapsed);
        }
    }
    Ok((oracle.expect("at least one timed sample"), durations))
}

fn percentile(samples: &[Duration], numerator: usize) -> Duration {
    let index = samples
        .len()
        .saturating_mul(numerator)
        .div_ceil(100)
        .saturating_sub(1);
    samples[index.min(samples.len() - 1)]
}

fn report(result: i64, warmup: u32, mut samples: Vec<Duration>) {
    // Preserve the original single-invocation output for callers that use the
    // runner as a scalar oracle rather than a benchmark.
    if warmup == 0 && samples.len() == 1 {
        println!("{result}");
        return;
    }

    samples.sort_unstable();
    let total = samples.iter().map(Duration::as_nanos).sum::<u128>();
    let mean = total / samples.len() as u128;
    println!("result={result}");
    println!(
        "warmup={warmup} samples={} min_ns={} median_ns={} mean_ns={mean} \
         p95_ns={} max_ns={}",
        samples.len(),
        samples[0].as_nanos(),
        percentile(&samples, 50).as_nanos(),
        percentile(&samples, 95).as_nanos(),
        samples[samples.len() - 1].as_nanos(),
    );
}

fn main() -> Result<()> {
    let Args {
        kind,
        module,
        path,
        depth,
        warmup,
        samples,
        expected_result,
        runtime,
    } = Args::parse();
    let (result, durations) = runtime.try_block_on(async move {
        run(
            kind,
            &module,
            &path,
            depth,
            warmup,
            samples,
            expected_result,
        )
        .await
    })?;
    report(result, warmup, durations);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{str::FromStr, time::Duration};

    use super::{ENGINE_LABEL, Kind, percentile};

    #[cfg(feature = "polyasm")]
    #[test]
    fn selected_plan_schema_separates_execution_from_retained_candidates() {
        use polyasm_runtime::{
            WorkExecutionSummary, polyasm_compiler::ExecutionLane,
        };

        let schema = super::selected_plan_evidence(
            WorkExecutionSummary {
                ebpf_kernel: 0,
                ebpf_user: 0,
                verilog: 0,
                wasm: 3,
            },
            [
                ExecutionLane::EbpfKernel,
                ExecutionLane::EbpfUser,
                ExecutionLane::VerilogEmulator,
                ExecutionLane::Wasm,
            ],
        )
        .unwrap();

        assert_eq!(
            schema,
            "schema=selected-plan-v1 integrity=verified plan_optimal=true \
             selected_ebpf_kernel_completed=0 \
             selected_ebpf_user_completed=0 \
             selected_verilog_emulator_completed=0 selected_wasm_completed=3 \
             candidate_ebpf_kernel_retained=1 candidate_ebpf_user_retained=1 \
             candidate_verilog_emulator_retained=1 candidate_wasm_retained=1",
        );
        assert!(
            super::selected_plan_evidence(
                WorkExecutionSummary::default(),
                [ExecutionLane::Wasm],
            )
            .is_err()
        );
    }

    #[cfg(feature = "polyasm")]
    #[test]
    fn measured_geometry_binds_depth_content_and_non_symlink_identity() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_FILE: AtomicU64 = AtomicU64::new(0);
        let file = std::env::temp_dir().join(format!(
            "polyasm-q6-runner-{}-{}.parquet",
            std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::write(&file, b"aaaa").unwrap();
        let path = file.to_str().unwrap();
        let initial = super::q6_geometry(path, 1).unwrap();
        assert_eq!(
            initial.workload_input_bytes,
            u64::try_from(path.len() + 4).unwrap(),
        );
        assert_ne!(initial, super::q6_geometry(path, 2).unwrap());

        std::fs::write(&file, b"bbbb").unwrap();
        assert_ne!(initial, super::q6_geometry(path, 1).unwrap());

        let symlink = file.with_extension("symlink");
        std::os::unix::fs::symlink(&file, &symlink).unwrap();
        assert!(super::q6_geometry(symlink.to_str().unwrap(), 1).is_err());
        std::fs::remove_file(symlink).unwrap();
        std::fs::remove_file(file).unwrap();
    }

    #[test]
    fn percentile_uses_nearest_rank() {
        let samples = [1, 2, 3, 4].map(Duration::from_nanos);
        assert_eq!(percentile(&samples, 50), Duration::from_nanos(2));
        assert_eq!(percentile(&samples, 95), Duration::from_nanos(4));
    }

    #[test]
    fn kind_parser_is_engine_closed() {
        assert!(Kind::from_str(ENGINE_LABEL).is_ok());
        #[cfg(feature = "polyasm")]
        assert!(Kind::from_str("wasmtime").is_err());
        #[cfg(feature = "wasmtime")]
        assert!(Kind::from_str("polyasm").is_err());
    }
}
