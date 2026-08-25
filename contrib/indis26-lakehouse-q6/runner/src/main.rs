use std::{
    fmt,
    mem::align_of,
    ptr,
    str::FromStr,
    time::{Duration, Instant},
};

#[cfg(feature = "polyasm")]
use std::{cell::RefCell, fs, mem::size_of, path::Path};

use clap::Parser;
#[cfg(feature = "polyasm")]
use polyasm_host::{CorePortableHost, LinkedWorkCoreAbi, map_result};
#[cfg(feature = "polyasm")]
use polyasm_runtime::{
    ExecutionIdentity, Limits, MeasuredDemandSnapshot, ModuleId,
    PolyasmWorkModule, PolyasmWorkTemplate, WorkExecutionSummary,
    WorkOutputIdentity, WorkOutputReceipt, Workload, WorkloadGeometry,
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
const Q6_MODULE_NAME: &str = "indis26_lakehouse_q6_guest.poly";

/// Deterministic per-role-call budget this measurement grants the Q6 guest.
///
/// [`Limits::default`] sizes a small optimised leaf guest. Q6 is a dev-profile
/// module -- validation builds every guest as a functional input, not as a
/// measurement host -- carrying `arrow` and `parquet`, so one `Poll` decodes a
/// column chunk through uninlined code. The call budget covers the decoder's
/// nesting.
///
/// The instruction budget no longer matches the gateway's 100,000,000 per
/// invocation: one `Poll` runs from one `NeedsData` to the next, which over an
/// SF100 `lineitem` file is a whole row group -- about two million rows across
/// four columns -- and 100,000,000 is measured to exhaust inside it. This bound
/// is only known to be sufficient, not measured to be tight; sizing it exactly
/// belongs with the decision on what input this step should decode at all.
#[cfg(feature = "polyasm")]
const Q6_LIMITS: Limits = Limits {
    call_depth: 4096,
    fuel: 8_000_000_000,
};

#[cfg(feature = "polyasm")]
struct SelectedPlanRecord {
    lanes: Vec<(ExecutionLane, ExecutionIdentity)>,
    module_id: ModuleId,
    oracle: WorkOutputIdentity,
    output: WorkOutputIdentity,
    summary: WorkExecutionSummary,
}

#[cfg(feature = "polyasm")]
impl From<&WorkOutputReceipt> for SelectedPlanRecord {
    fn from(receipt: &WorkOutputReceipt) -> Self {
        Self {
            lanes: receipt
                .lanes()
                .iter()
                .map(|receipt| (receipt.lane(), receipt.identity()))
                .collect(),
            module_id: receipt.module_id(),
            oracle: receipt.oracle(),
            output: receipt.output(),
            summary: receipt.summary(),
        }
    }
}

#[cfg(feature = "polyasm")]
fn selected_plan_evidence(
    work_id: u32,
    loaded_module: ModuleId,
    result: i64,
    expected: i64,
    record: &SelectedPlanRecord,
) -> Result<String> {
    let output = WorkOutputIdentity::i64(result);
    let oracle = WorkOutputIdentity::i64(expected);
    if result != expected
        || record.module_id != loaded_module
        || record.output != output
        || record.oracle != oracle
    {
        bail!(InvalidData, "Q6 selected-plan artifact or oracle mismatch")
    }
    let mut completed = [0_usize; 4];
    let mut receipts = Vec::with_capacity(record.lanes.len());
    for (offset, &(lane, identity)) in record.lanes.iter().enumerate() {
        let index = match lane {
            ExecutionLane::EbpfKernel => 0,
            ExecutionLane::EbpfUser => 1,
            ExecutionLane::VerilogEmulator => 2,
            ExecutionLane::Wasm => 3,
            ExecutionLane::VerilogDevice | ExecutionLane::OtherDevice => {
                bail!(
                    InvalidData,
                    "Q6 selected plan contains a non-Tier-1 lane"
                )
            }
        };
        if record.lanes[..offset]
            .iter()
            .any(|(_, prior)| *prior == identity)
        {
            bail!(InvalidData, "Q6 selected plan reuses an execution identity")
        }
        completed[index] =
            completed[index].checked_add(1).ok_or_else(|| {
                Error::InvalidData(format_args!(
                    "PolyASM completed-lane count overflow"
                ))
            })?;
        receipts.push(format!(
            "{index}:{}:{}:{}",
            identity.invocation_id,
            identity.plan_epoch,
            identity.region_sequence,
        ));
    }
    let expected_completed = [
        record.summary.ebpf_kernel,
        record.summary.ebpf_user,
        record.summary.verilog,
        record.summary.wasm,
    ];
    if completed.contains(&0) || completed != expected_completed {
        bail!(
            InvalidData,
            "Q6 selected plan lacks exact four-lane completion coverage"
        )
    }
    Ok(format!(
        "module={Q6_MODULE_NAME} artifact={} work_id={work_id} \
         receipts={} schema=selected-plan-v4 integrity=verified \
         plan_optimal=true \
         selected_ebpf_kernel_completed={} \
         selected_ebpf_user_completed={} \
         selected_verilog_emulator_completed={} selected_wasm_completed={} \
         output_identity={} oracle_identity={}",
        loaded_module,
        receipts.join(","),
        record.summary.ebpf_kernel,
        record.summary.ebpf_user,
        record.summary.verilog,
        record.summary.wasm,
        output,
        oracle,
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

    #[arg(long, value_parser = ::clap::value_parser!(u32).range(1..=8))]
    depth: u32,

    /// Untimed invocations after module compilation and before measurement.
    #[arg(long, default_value_t = 0)]
    warmup: u32,

    /// Timed invocations. Every result must match the first result or
    /// `--expected-result` exactly.
    #[arg(long, default_value_t = 1, value_parser = ::clap::value_parser!(u32).range(1..))]
    samples: u32,

    /// Optional independently known Q6 result oracle.
    #[arg(long)]
    expected_result: Option<i64>,

    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

#[cfg(feature = "polyasm")]
struct WorkTemplate {
    module_id: ModuleId,
    snapshot: RefCell<Option<MeasuredDemandSnapshot>>,
    template: PolyasmWorkTemplate<CorePortableHost<LinkedWorkCoreAbi>>,
    work_id: u32,
}

#[cfg(feature = "polyasm")]
impl WorkTemplate {
    fn load(_kind: Kind, path: &str) -> Result<Self> {
        let path = Path::new(path);
        if path.file_name().and_then(|name| name.to_str())
            != Some(Q6_MODULE_NAME)
        {
            bail!(InvalidInput, "Q6 PolyASM module has the wrong leaf name")
        }
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            bail!(InvalidInput, "Q6 PolyASM module is not a regular file")
        }
        let bytes = fs::read(path)?;
        if bytes.is_empty() {
            bail!(InvalidData, "Q6 PolyASM module is empty")
        }
        // `polyasm::decode` reports the module crate's own error, which is
        // not the runtime error `map_result` converts.
        let Ok(domain) = ::polyasm_runtime::polyasm::decode(&bytes) else {
            return staged("module-domain-decode", Err(invalid("decode")));
        };
        let Some(module_id) =
            ::polyasm_runtime::polyasm_compiler::module_artifact_id(&domain)
        else {
            return staged("module-identity", Err(invalid("identity")));
        };
        let module = staged(
            "module-decode",
            map_result(PolyasmWorkModule::decode(&bytes)),
        )?;
        // SAFETY: every instance owns this provider and its fixed guest
        // memory through finalization inside one active runtime parent.
        let abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
        let host = CorePortableHost::with_abi(abi)?;
        let module =
            staged("module-host-imports", map_result(module.with_host(host)))?
                .with_limits(Q6_LIMITS);
        // Export names are compiler input: `#[export]` canonicalises both
        // halves of the symbol to kebab case before the compiler folds them
        // into the numeric identity, and that conversion opens a word at every
        // letter-to-digit boundary. The guest's `name = "q6"` is therefore
        // published as `q-6`, so the canonical symbol resolved here is the one
        // the artifact actually carries, not the attribute's spelling.
        let id = ::polyasm_runtime::polyasm::polyasm_format::work::compiler_id(
            "lakehouse",
            "q-6",
        );
        let template = match map_result(module.get(id)) {
            Ok(template) => template,
            Err(error) => {
                // The work table is addressed by numeric identity alone, so a
                // miss must name both the identity asked for and the ones the
                // artifact actually publishes.
                eprintln!(
                    "POLYASM_WORK_REJECT workload=q6 stage=module-work-table \
                     wanted={id:#010x} published={:#010x?}",
                    module.ids().collect::<Vec<_>>(),
                );
                return Err(error);
            }
        };
        Ok(Self {
            module_id,
            snapshot: RefCell::new(None),
            template,
            work_id: id,
        })
    }

    async fn calibrate(&self, path: &str, depth: u32) -> Result<Option<i64>> {
        let geometry = staged("bootstrap-geometry", q6_geometry(path, depth))?;
        let workload = q6_workload(geometry.workload_input_bytes);
        let mut instance = staged(
            "bootstrap-instantiate",
            map_result(self.template.instantiate_for_measured_bootstrap(
                workload,
                &geometry.dimensions,
            )),
        )?;
        let placement = staged(
            "bootstrap-evidence",
            instance.placement_evidence().ok_or_else(|| {
                Error::InvalidData(format_args!(
                    "PolyASM did not retain Q6 bootstrap evidence"
                ))
            }),
        )?;
        if placement.optimal {
            staged::<()>(
                "bootstrap-not-optimal",
                Err(Error::InvalidData(format_args!(
                    "Q6 bootstrap claimed an optimum"
                ))),
            )?;
        }
        eprintln!(
            "POLYASM_WORK_BOOTSTRAP workload=q6 queries=1 \
             input_bytes_per_query={input_bytes} output_bytes_per_query=8 \
             epoch={epoch} fingerprint={fingerprint} optimal=0",
            input_bytes = geometry.workload_input_bytes,
            epoch = instance.plan_epoch(),
            fingerprint = placement.plan_fingerprint,
        );
        let size = staged("bootstrap-path-size", path_size(path))?;
        let (virtual_address, physical_address) = staged(
            "bootstrap-alloc",
            map_result(instance.alloc_raw(size, align_of::<u8>() as u32)),
        )?;
        copy_path(path, physical_address);
        let mut instance: TypedGuestWork<(u32, u32, u32), i64, _> =
            instance.typed()?;
        let executed = instance(virtual_address, size, depth).await;
        if let Err(failure) = executed {
            // The common error carries only a category, so the PolyASM
            // function and instruction that trapped are read from the work.
            if let Some(trap) = instance.trap() {
                eprintln!("POLYASM_WORK_TRAP workload=q6 trap={trap}");
            }
            return staged("bootstrap-execute", Err(failure));
        }
        let result = executed?;
        let (update, snapshot) = staged(
            "bootstrap-complete",
            map_result(instance.complete_measured_bootstrap()),
        )?;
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

    async fn invoke(&self, path: &str, depth: u32, oracle: i64) -> Result<i64> {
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
        let evidence = instance.execution_evidence();
        let receipt = map_result(evidence.verify_output_oracle(
            WorkOutputIdentity::i64(result),
            WorkOutputIdentity::i64(oracle),
        ))?;
        let selected = selected_plan_evidence(
            self.work_id,
            self.module_id,
            result,
            oracle,
            &SelectedPlanRecord::from(&receipt),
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

    async fn invoke(
        &self,
        path: &str,
        depth: u32,
        _oracle: i64,
    ) -> Result<i64> {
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
    dimensions: String,
    workload_input_bytes: u64,
}

#[cfg(feature = "polyasm")]
fn q6_geometry(paths: &str, depth: u32) -> Result<Q6Geometry> {
    use std::os::unix::fs::MetadataExt;

    let mut files = 0_u64;
    let mut modified_ns = i128::MIN;
    let mut workload_input_bytes =
        u64::try_from(paths.len()).map_err(|_| {
            Error::InvalidInput(format_args!("path list exceeds u64"))
        })?;
    let mut lines = paths.as_bytes().split(|byte| *byte == b'\n').peekable();
    while let Some(path) = lines.next() {
        let path = path.strip_suffix(b"\r").unwrap_or(path);
        if path.is_empty() {
            if lines.peek().is_none() {
                break;
            }
            bail!(InvalidInput, "empty Parquet path")
        }
        let path = ::std::str::from_utf8(path).map_err(|_| {
            Error::InvalidInput(format_args!("Parquet path is not UTF-8"))
        })?;
        let path_metadata = fs::symlink_metadata(path)?;
        if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
            bail!(
                InvalidInput,
                "Parquet path is not a regular non-symlink file"
            )
        }
        let file = fs::File::open(path)?;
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
        modified_ns = modified_ns.max(
            metadata.mtime() as i128 * 1_000_000_000
                + metadata.mtime_nsec() as i128,
        );
        files += 1;
        workload_input_bytes = workload_input_bytes
            .checked_add(metadata.len())
            .ok_or_else(|| {
                Error::InvalidInput(format_args!("Q6 workload bytes overflow"))
            })?;
    }
    Ok(Q6Geometry {
        dimensions: format!(
            "polyasm-q6-runner-geometry-v2.d{depth}.f{files}.\
             i{workload_input_bytes}.t{modified_ns}",
        ),
        workload_input_bytes,
    })
}

/// Names the rejected stage on stderr before propagating its bare category.
///
/// [`Error`] carries only an [`ErrorKind`], so one `InvalidData` exit cannot
/// say which of this runner's checks produced it. Every stage that can fail
/// before the first `POLYASM_WORK_*` line is reported through here, in the
/// same machine-readable schema as those lines.
///
/// [`ErrorKind`]: wasm_direct_core::error::ErrorKind
fn invalid(what: &str) -> Error {
    Error::InvalidData(format_args!("Q6 PolyASM module {what} failed"))
}

fn staged<T>(stage: &str, result: Result<T>) -> Result<T> {
    if result.is_err() {
        eprintln!("POLYASM_WORK_REJECT workload=q6 stage={stage}");
    }
    result
}

async fn invoke(
    template: &WorkTemplate,
    path: &str,
    depth: u32,
    oracle: i64,
) -> Result<i64> {
    template.invoke(path, depth, oracle).await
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
    let mut oracle = expected_result;
    #[cfg(feature = "polyasm")]
    if oracle.is_none() {
        return Err(Error::InvalidInput(format_args!(
            "Q6 requires an independent --expected-result oracle"
        )));
    }
    let template = staged("module-load", WorkTemplate::load(kind, module))?;
    let bootstrap = staged("bootstrap", template.calibrate(path, depth).await)?;
    if let Some(result) = bootstrap {
        match oracle {
            Some(expected) if result != expected => {
                return Err(Error::InvalidData(format_args!(
                    "Q6 bootstrap differs: expected {expected}, got {result}"
                )));
            }
            None => oracle = Some(result),
            _ => {}
        }
    }

    let iterations = warmup.checked_add(samples).ok_or_else(|| {
        Error::InvalidInput(format_args!("warmup plus samples exceeds u32"))
    })?;
    let mut durations = Vec::with_capacity(samples as usize);
    for index in 0..iterations {
        let start = Instant::now();
        let result = staged(
            "invoke",
            invoke(&template, path, depth, oracle.unwrap_or_default()).await,
        )?;
        let elapsed = start.elapsed();
        match oracle {
            Some(expected) if result != expected => {
                return Err(Error::InvalidData(format_args!(
                    "Q6 result differs: expected {expected}, got {result}"
                )));
            }
            None => oracle = Some(result),
            _ => {}
        }
        if index >= warmup {
            durations.push(elapsed);
        }
    }
    Ok((
        oracle.ok_or_else(|| {
            Error::InvalidData(format_args!("Q6 produced no scalar result"))
        })?,
        durations,
    ))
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
    fn selected_plan_schema_binds_digest_oracle_and_actual_lanes() {
        use polyasm_runtime::{
            ExecutionIdentity, ModuleId, WorkExecutionSummary,
            WorkOutputIdentity, polyasm_compiler::ExecutionLane,
        };

        let module_id = ModuleId::new("q6-module").unwrap();
        let identity = |invocation_id, region_sequence| ExecutionIdentity {
            invocation_id,
            plan_epoch: 7,
            region_sequence,
        };
        let record = super::SelectedPlanRecord {
            lanes: vec![
                (ExecutionLane::EbpfKernel, identity(1, 0)),
                (ExecutionLane::EbpfUser, identity(2, 1)),
                (ExecutionLane::VerilogEmulator, identity(3, 2)),
                (ExecutionLane::Wasm, identity(4, 3)),
            ],
            module_id,
            oracle: WorkOutputIdentity::i64(42),
            output: WorkOutputIdentity::i64(42),
            summary: WorkExecutionSummary {
                ebpf_kernel: 1,
                ebpf_user: 1,
                verilog: 1,
                wasm: 1,
            },
        };
        let schema =
            super::selected_plan_evidence(17, module_id, 42, 42, &record)
                .unwrap();
        assert!(schema.starts_with("module=indis26_lakehouse_q6_guest.poly"));
        assert!(schema.contains(&format!("artifact={module_id}")));
        assert!(schema.contains("receipts=0:1:7:0,1:2:7:1,2:3:7:2,3:4:7:3"));

        assert!(
            super::selected_plan_evidence(
                17,
                ModuleId::new("forged-module").unwrap(),
                42,
                42,
                &record,
            )
            .is_err()
        );
        let mut forged_oracle = super::SelectedPlanRecord {
            lanes: record.lanes.clone(),
            module_id: record.module_id,
            oracle: WorkOutputIdentity::i64(41),
            output: record.output,
            summary: record.summary,
        };
        assert!(
            super::selected_plan_evidence(
                17,
                module_id,
                42,
                42,
                &forged_oracle,
            )
            .is_err()
        );
        forged_oracle.oracle = WorkOutputIdentity::i64(42);
        forged_oracle.lanes[3].0 = ExecutionLane::OtherDevice;
        assert!(
            super::selected_plan_evidence(
                17,
                module_id,
                42,
                42,
                &forged_oracle,
            )
            .is_err()
        );
    }

    #[cfg(feature = "polyasm")]
    #[test]
    fn measured_geometry_binds_depth_content_and_non_symlink_identity() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_FILE: AtomicU64 = AtomicU64::new(0);
        let file = ::std::env::temp_dir().join(format!(
            "polyasm-q6-runner-{}-{}.parquet",
            ::std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed),
        ));
        ::std::fs::write(&file, b"aaaa").unwrap();
        let path = file.to_str().unwrap();
        let initial = super::q6_geometry(path, 1).unwrap();
        assert_eq!(
            initial.workload_input_bytes,
            u64::try_from(path.len() + 4).unwrap(),
        );
        assert_ne!(initial, super::q6_geometry(path, 2).unwrap());

        ::std::fs::write(&file, b"bbbb").unwrap();
        assert_ne!(initial, super::q6_geometry(path, 1).unwrap());

        let symlink = file.with_extension("symlink");
        ::std::os::unix::fs::symlink(&file, &symlink).unwrap();
        assert!(super::q6_geometry(symlink.to_str().unwrap(), 1).is_err());
        ::std::fs::remove_file(symlink).unwrap();
        ::std::fs::remove_file(file).unwrap();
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
