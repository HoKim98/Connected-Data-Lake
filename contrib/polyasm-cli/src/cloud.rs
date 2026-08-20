use alloc::{format, string::String, vec, vec::Vec};
use core::convert::Infallible;

use polyasm_compiler::{
    ModuleDigest, Workload,
    environment::{DeviceClass, DraClaim},
    target::{NativeArchitecture, Target},
    telemetry::{
        ExternalMetrics, KernelProbeMetrics, MetricStream, collect_metrics,
        dra::{
            Device as DraDevice, DeviceClass as DraDeviceClass, KubernetesDra,
            ResourceClaim, ResourceSlice,
        },
        kernel::KprobeRingBuffer,
        prometheus::PrometheusMetrics,
    },
};
use polyasm_runtime::{
    AUTO_VERILOG_EMULATOR_DEVICE, AutoPlacement, EbpfUserSpaceExecutor,
};

use crate::{
    args::PlacementSources,
    error::{Error, Result},
};

const DRA_DRIVER: &str = "polyasm.local/dra";

/// Loads protocol-neutral metrics and prepared DRA claims for one CLI plan.
pub fn placement(sources: &PlacementSources) -> Result<AutoPlacement> {
    let mut placement = AutoPlacement::local(Workload {
        queries: sources.queries,
        input_bytes_per_query: sources.input_bytes_per_query,
        output_bytes_per_query: sources.output_bytes_per_query,
    })?;
    placement.environment_mut().host_identity = local_host_identity();
    if let Some(path) = &sources.prometheus {
        let input = polyasm_runtime::linux::read_to_string(path)
            .map_err(|error| Error::message(format!("{path}: {error}")))?;
        apply_prometheus(&mut placement, &input)?;
    }
    if let Some(path) = &sources.kprobe {
        let input = polyasm_runtime::linux::read(path)
            .map_err(|error| Error::message(format!("{path}: {error}")))?;
        apply_kprobe(&mut placement, &input)?;
    }
    let mut dra = KubernetesDra::default();
    for (index, source) in sources.dra_devices.iter().enumerate() {
        apply_dra_device(&mut placement, &mut dra, source, index)?;
    }
    Ok(placement)
}

fn local_host_identity() -> Option<ModuleDigest> {
    let machine = polyasm_runtime::linux::read("/etc/machine-id").ok()?;
    let kernel =
        polyasm_runtime::linux::read("/proc/sys/kernel/osrelease").ok()?;
    let cpu = stable_cpu_identity()?;
    let executable = polyasm_runtime::linux::read("/proc/self/exe").ok()?;
    let executable = ModuleDigest::from_bytes(&executable);
    let kernel_loader = EbpfUserSpaceExecutor::kernel_loader_identity();
    let mut identity = Vec::new();
    identity.extend_from_slice(b"polyasm-host-v3\0");
    identity.extend_from_slice(
        NativeArchitecture::current()?.cranelift_name().as_bytes(),
    );
    identity.push(0);
    identity.extend_from_slice(&machine);
    identity.push(0);
    identity.extend_from_slice(&kernel);
    identity.push(0);
    identity.extend_from_slice(&cpu);
    identity.push(0);
    for word in executable.words() {
        identity.extend_from_slice(&word.to_le_bytes());
    }
    identity.push(0);
    match kernel_loader {
        Some((path, fingerprint)) => {
            identity.extend_from_slice(b"kernel-loader-present\0");
            identity.extend_from_slice(path.as_bytes());
            identity.push(0);
            for word in fingerprint.words() {
                identity.extend_from_slice(&word.to_le_bytes());
            }
        }
        None => identity.extend_from_slice(b"kernel-loader-absent\0"),
    }
    Some(ModuleDigest::from_bytes(&identity))
}

fn stable_cpu_identity() -> Option<Vec<u8>> {
    let cpuinfo =
        polyasm_runtime::linux::read_to_string("/proc/cpuinfo").ok()?;
    let mut identity = Vec::new();
    let mut started = false;
    for line in cpuinfo.lines() {
        if line.trim().is_empty() {
            if started {
                break;
            }
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let canonical = key.to_ascii_lowercase();
        if !matches!(
            canonical.as_str(),
            "vendor_id"
                | "cpu family"
                | "model"
                | "model name"
                | "stepping"
                | "microcode"
                | "flags"
                | "features"
                | "cpu implementer"
                | "cpu architecture"
                | "cpu variant"
                | "cpu part"
                | "cpu revision"
                | "isa"
                | "uarch"
                | "mmu"
        ) {
            continue;
        }
        started = true;
        identity.extend_from_slice(canonical.as_bytes());
        identity.push(b'=');
        identity.extend_from_slice(value.trim().as_bytes());
        identity.push(0);
    }
    (!identity.is_empty()).then_some(identity)
}

/// Ingests one Prometheus exposition supplied from above the runtime.
fn apply_prometheus(placement: &mut AutoPlacement, input: &str) -> Result<()> {
    let metrics = PrometheusMetrics::decode(input).map_err(|error| {
        Error::message(format!(
            "invalid Prometheus telemetry at line {}: {:?}",
            error.line(),
            error.kind(),
        ))
    })?;
    collect(placement, &mut ExternalMetrics(metrics));
    Ok(())
}

/// Ingests one kprobe ring-buffer dump supplied from below the runtime.
fn apply_kprobe(placement: &mut AutoPlacement, input: &[u8]) -> Result<()> {
    let records = KprobeRingBuffer::decode(input).map_err(|error| {
        Error::message(format!(
            "invalid kprobe telemetry at offset {}: {:?}",
            error.offset(),
            error.kind(),
        ))
    })?;
    collect(placement, &mut KernelProbeMetrics(records));
    Ok(())
}

/// Drains one normalized transport through the single telemetry access.
///
/// Every transport reaches the planner exactly here, so an exposition read
/// from above and a ring-buffer record read from below are the same three
/// snapshot boundaries under one origin stamp.
fn collect<S>(placement: &mut AutoPlacement, source: &mut S)
where
    S: MetricStream<Error = Infallible>,
{
    match collect_metrics(&mut placement.environment_mut().telemetry, source) {
        Ok(()) => (),
        Err(error) => match error {},
    }
}

fn apply_dra_device(
    placement: &mut AutoPlacement,
    dra: &mut KubernetesDra,
    source: &str,
    index: usize,
) -> Result<()> {
    let (class, id, runtime_fingerprint, target) = parse_dra_device(source)?;
    if id == AUTO_VERILOG_EMULATOR_DEVICE {
        return Err(Error::message(
            "DRA device identity is reserved for the internal Verilog emulator",
        ));
    }
    if matches!(&target, Target::Wasm | Target::Native(_)) {
        return Err(Error::message(format!(
            "DRA target has no device-backed runtime: {target:?}"
        )));
    }
    if !placement
        .model()
        .targets()
        .iter()
        .any(|candidate| candidate.target == target)
    {
        return Err(Error::message(format!(
            "DRA target is not executable by auto: {target:?}"
        )));
    }
    let class_name = format!("polyasm.local/class/{index}");
    let slice_uid = format!("polyasm-slice-{index}");
    let claim = DraClaim {
        namespace: String::from("default"),
        name: format!("polytime-{index}"),
        uid: format!("polyasm-claim-{index}"),
    };
    dra.apply_device_class(DraDeviceClass {
        driver: String::from(DRA_DRIVER),
        kind: class,
        name: class_name.clone(),
        targets: vec![target],
    })
    .map_err(|error| {
        Error::message(format!("invalid DRA device: {error:?}"))
    })?;
    dra.apply_resource_slice(
        &mut placement.environment_mut().devices,
        ResourceSlice {
            class_name: class_name.clone(),
            devices: vec![DraDevice {
                opaque_id: String::from(id),
            }],
            driver: String::from(DRA_DRIVER),
            node_name: None,
            pool: String::from("polytime"),
            uid: slice_uid,
        },
    )
    .map_err(|error| Error::message(format!("invalid DRA slice: {error:?}")))?;
    dra.prepare_claim(
        &mut placement.environment_mut().devices,
        &ResourceClaim {
            class_name,
            devices: vec![String::from(id)],
            identity: claim,
        },
    )
    .map_err(|error| Error::message(format!("invalid DRA claim: {error:?}")))?;
    if !placement
        .environment_mut()
        .devices
        .bind_runtime_fingerprint(id, runtime_fingerprint)
    {
        return Err(Error::message(
            "DRA runtime fingerprint did not bind to the prepared resource",
        ));
    }
    Ok(())
}

fn parse_dra_device(
    source: &str,
) -> Result<(DeviceClass, &str, ModuleDigest, Target)> {
    let mut fields = source.splitn(3, ':');
    let class = fields.next().and_then(device_class).ok_or_else(|| {
        Error::message(
            "DRA device must be <class>:<id>@<lowercase-runtime-digest>:<target>",
        )
    })?;
    let identity = fields
        .next()
        .ok_or_else(|| Error::message("DRA device identity is empty"))?;
    let (id, runtime_fingerprint) = identity
        .rsplit_once('@')
        .filter(|(id, _)| !id.is_empty())
        .ok_or_else(|| {
            Error::message(
                "DRA device identity requires @<lowercase-runtime-digest>",
            )
        })?;
    let runtime_fingerprint = parse_canonical_digest(runtime_fingerprint)
        .filter(|fingerprint| *fingerprint != ModuleDigest::ZERO)
        .ok_or_else(|| {
            Error::message(
                "DRA runtime digest must be a nonzero lowercase 64-hex value",
            )
        })?;
    let target = fields
        .next()
        .and_then(target)
        .ok_or_else(|| Error::message("DRA device target is invalid"))?;
    Ok((class, id, runtime_fingerprint, target))
}

fn parse_canonical_digest(value: &str) -> Option<ModuleDigest> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut words = [0_u64; 4];
    for (index, word) in words.iter_mut().enumerate() {
        *word = u64::from_str_radix(&value[index * 16..(index + 1) * 16], 16)
            .ok()?;
    }
    Some(ModuleDigest::from_words(words))
}

fn device_class(source: &str) -> Option<DeviceClass> {
    match source {
        "cpu" => Some(DeviceClass::Cpu),
        "cxl" => Some(DeviceClass::Cxl),
        "dpu" => Some(DeviceClass::Dpu),
        "fpga" => Some(DeviceClass::Fpga),
        "gpu" => Some(DeviceClass::Gpu),
        _ => None,
    }
}

fn target(source: &str) -> Option<Target> {
    match source {
        "wasm" => Some(Target::Wasm),
        "rust" => Some(Target::Rust),
        "ebpf" => Some(Target::Ebpf),
        "xdp" => Some(Target::Xdp),
        "cxl" => Some(Target::Cxl),
        "cuda" => Some(Target::Cuda),
        "dpa" => Some(Target::Dpa),
        "ptx" => Some(Target::Ptx),
        "p4" => Some(Target::P4),
        "llvm-bridge" => Some(Target::LlvmBridge),
        "native:aarch64" => Some(Target::Native(NativeArchitecture::Aarch64)),
        "native:riscv64" => Some(Target::Native(NativeArchitecture::Riscv64)),
        "native:x86_64" => Some(Target::Native(NativeArchitecture::X86_64)),
        _ => source
            .strip_prefix("verilog:")
            .filter(|board| !board.is_empty())
            .map(|board| Target::Verilog(String::from(board))),
    }
}

#[cfg(test)]
mod tests {
    use polyasm::{Function, Instruction, Module, ValueType};
    use polyasm_compiler::{
        DemandRoot, ExecutionLane, GuestPlacementPlanner, ModuleDigest,
        lower_module,
    };

    use super::*;

    #[test]
    fn preserves_the_complete_cli_workload_in_the_cost_model() {
        let mut sources = PlacementSources::default();
        sources.input_bytes_per_query = 4096;
        sources.output_bytes_per_query = 512;
        sources.queries = 10_000;
        let placement = placement(&sources).unwrap();
        assert_eq!(
            placement.workload(),
            Workload {
                queries: 10_000,
                input_bytes_per_query: 4096,
                output_bytes_per_query: 512,
            }
        );
    }

    #[test]
    fn applies_prometheus_to_the_same_auto_environment() {
        let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
        apply_prometheus(
            &mut placement,
            concat!(
                "polyasm_execution_ns_per_query{target=\"ebpf\",sequence=\"7\"} 3\n",
                "# EOF\n",
            ),
        )
        .unwrap();
        assert_eq!(placement.environment().telemetry.samples().len(), 1);
    }

    #[test]
    fn both_transports_reach_one_access_under_their_own_origin() {
        use polyasm_compiler::environment::{
            MetricKind, MetricOrigin, TelemetrySample,
        };

        let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
        apply_prometheus(
            &mut placement,
            concat!(
                "polyasm_execution_ns_per_query{target=\"ebpf\",sequence=\"7\"} 3\n",
                "# EOF\n",
            ),
        )
        .unwrap();
        // The payload claims a runtime origin; the transport it arrived on
        // decides, so a relayed record can never impersonate another source.
        let record = KprobeRingBuffer::encode(&TelemetrySample {
            sequence: 8,
            origin: MetricOrigin::Runtime,
            kind: MetricKind::ExecutionNsPerQuery,
            target: Target::Ebpf,
            device: None,
            value: 2,
        })
        .unwrap();
        apply_kprobe(&mut placement, &record).unwrap();

        let samples = placement.environment().telemetry.samples();
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].origin, MetricOrigin::External);
        assert_eq!(samples[1].origin, MetricOrigin::KernelProbe);
        assert_eq!(samples[1].value, 2);
    }

    #[test]
    fn a_malformed_kprobe_record_is_located_and_fails_closed() {
        let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
        let error = apply_kprobe(&mut placement, b"not-a-record").unwrap_err();
        let message = format!("{error}");
        assert!(
            message.starts_with("invalid kprobe telemetry at offset 0"),
            "{message}",
        );
        assert!(placement.environment().telemetry.samples().is_empty());
    }

    #[test]
    fn prepared_dra_fpga_is_visible_as_a_device_lane() {
        let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
        apply_dra_device(
            &mut placement,
            &mut KubernetesDra::default(),
            concat!(
                "fpga:fpga0@00000000000000000000000000000000",
                "00000000000000000000000000000001:",
                "verilog:xilinx-zynq-7000-100mhz",
            ),
            0,
        )
        .unwrap();
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "dra_candidate",
            alloc::vec![],
            Some(ValueType::U64),
            alloc::vec![ValueType::U64],
            alloc::vec![
                Instruction::constant(ValueType::U64, 0, 42),
                Instruction::return_(ValueType::U64, 0),
            ],
        ));
        let graph = lower_module(&module).unwrap();
        let entry = graph.entry.unwrap();
        let plan = GuestPlacementPlanner
            .candidate_graphs_with_cost_and_roots_for_artifact(
                &graph,
                placement.hints(),
                placement.model(),
                placement.workload(),
                placement.environment(),
                &polyasm_compiler::BuiltinCost::default(),
                &[DemandRoot::entry(entry)],
                ModuleDigest::from_bytes(b"dra-fpga-test"),
            )
            .unwrap();
        assert!(
            plan.graphs()
                .iter()
                .flat_map(|graph| graph.regions())
                .flat_map(|region| region.candidates())
                .any(|candidate| {
                    candidate.lane == ExecutionLane::VerilogDevice
                        && candidate.device.as_deref() == Some("fpga0")
                        && candidate.environment_available
                })
        );
        assert!(
            placement
                .environment()
                .devices
                .resource("fpga0")
                .unwrap()
                .claim
                .is_some()
        );
        assert_eq!(
            placement
                .environment()
                .devices
                .resource("fpga0")
                .unwrap()
                .runtime_fingerprint(),
            Some(ModuleDigest::from_words([0, 0, 0, 1])),
        );
    }

    #[test]
    fn dra_rejects_internal_targets_and_the_reserved_emulator_identity() {
        for source in [
            concat!(
                "cpu:wasm0@00000000000000000000000000000000",
                "00000000000000000000000000000001:wasm",
            ),
            concat!(
                "cpu:native0@00000000000000000000000000000000",
                "00000000000000000000000000000001:native:x86_64",
            ),
            concat!(
                "cpu:polyasm-verilog-emulator@",
                "00000000000000000000000000000000",
                "00000000000000000000000000000001:",
                "verilog:xilinx-zynq-7000-100mhz",
            ),
        ] {
            let mut placement =
                AutoPlacement::local(Workload::queries(1)).unwrap();
            assert!(
                apply_dra_device(
                    &mut placement,
                    &mut KubernetesDra::default(),
                    source,
                    0,
                )
                .is_err(),
                "accepted DRA identity with no device runtime: {source}",
            );
        }
    }

    #[test]
    fn dra_requires_a_nonzero_canonical_runtime_fingerprint() {
        let valid = concat!(
            "fpga:fpga0@abcdef0123456789abcdef0123456789",
            "abcdef0123456789abcdef0123456789:",
            "verilog:xilinx-zynq-7000-100mhz",
        );
        assert!(parse_dra_device(valid).is_ok());
        for source in [
            valid.replace(
                "@abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "",
            ),
            valid.replace(
                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789",
            ),
            valid.replace(
                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
        ] {
            assert!(
                parse_dra_device(&source).is_err(),
                "accepted ambiguous DRA runtime authority: {source}",
            );
        }
    }

    #[test]
    fn claimed_fpga_verilog_is_an_external_device_not_the_emulator() {
        let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
        apply_dra_device(
            &mut placement,
            &mut KubernetesDra::default(),
            concat!(
                "fpga:claimed-fpga-verilog@",
                "00000000000000000000000000000000",
                "00000000000000000000000000000001:",
                "verilog:xilinx-zynq-7000-100mhz",
            ),
            0,
        )
        .unwrap();
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "claimed_fpga_verilog",
            alloc::vec![],
            Some(ValueType::U64),
            alloc::vec![ValueType::U64],
            alloc::vec![
                Instruction::constant(ValueType::U64, 0, 42),
                Instruction::return_(ValueType::U64, 0),
            ],
        ));
        let graph = lower_module(&module).unwrap();
        let plan = GuestPlacementPlanner
            .candidate_graphs_with_cost_and_roots_for_artifact(
                &graph,
                placement.hints(),
                placement.model(),
                placement.workload(),
                placement.environment(),
                &polyasm_compiler::BuiltinCost::default(),
                &[DemandRoot::entry(graph.entry.unwrap())],
                ModuleDigest::from_bytes(b"claimed-fpga-verilog"),
            )
            .unwrap();
        let candidates = plan
            .graphs()
            .iter()
            .flat_map(|graph| graph.regions())
            .flat_map(|region| region.candidates())
            .filter(|candidate| {
                candidate.device.as_deref() == Some("claimed-fpga-verilog")
            })
            .collect::<Vec<_>>();
        assert!(!candidates.is_empty());
        assert!(candidates.iter().all(|candidate| {
            candidate.lane == ExecutionLane::VerilogDevice
        }));
        assert!(candidates.iter().all(|candidate| {
            candidate.lane != ExecutionLane::VerilogEmulator
        }));
    }
}
