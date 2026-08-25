use alloc::{format, string::String, vec};
use core::convert::Infallible;

use polyasm_compiler::{
    ModuleId, Workload,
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
    AUTO_VERILOG_EMULATOR_DEVICE, AutoPlacement, local_host_identity,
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
        let input = ::polyasm_runtime::linux::read_to_string(path)
            .map_err(|error| Error::message(format!("{path}: {error}")))?;
        apply_prometheus(&mut placement, &input)?;
    }
    if let Some(path) = &sources.kprobe {
        let input = ::polyasm_runtime::linux::read(path)
            .map_err(|error| Error::message(format!("{path}: {error}")))?;
        apply_kprobe(&mut placement, &input)?;
    }
    let mut dra = KubernetesDra::default();
    for (index, source) in sources.dra_devices.iter().enumerate() {
        apply_dra_device(&mut placement, &mut dra, source, index)?;
    }
    Ok(placement)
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
) -> Result<(DeviceClass, &str, ModuleId, Target)> {
    let mut fields = source.splitn(3, ':');
    let class = fields.next().and_then(device_class).ok_or_else(|| {
        Error::message(
            "DRA device must be <class>:<id>@<runtime-name>:<target>",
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
                "DRA device identity requires @<runtime-name>",
            )
        })?;
    let runtime_fingerprint = parse_module_id(runtime_fingerprint)
        .filter(|fingerprint| *fingerprint != ModuleId::NONE)
        .ok_or_else(|| {
            Error::message(
                "DRA runtime name must be a nonempty printable identity",
            )
        })?;
    let target = fields
        .next()
        .and_then(target)
        .ok_or_else(|| Error::message("DRA device target is invalid"))?;
    Ok((class, id, runtime_fingerprint, target))
}

fn parse_module_id(value: &str) -> Option<ModuleId> {
    ModuleId::new(value)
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
        DemandRoot, ExecutionLane, GuestPlacementPlanner, ModuleId,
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
                "fpga:fpga0@dra-runtime-generation-1:",
                "verilog:xilinx-zynq-7000-100mhz",
            ),
            0,
        )
        .unwrap();
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "dra_candidate",
            ::alloc::vec![],
            Some(ValueType::U64),
            ::alloc::vec![ValueType::U64],
            ::alloc::vec![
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
                &::polyasm_compiler::BuiltinCost::default(),
                &[DemandRoot::entry(entry)],
                ModuleId::new("dra-fpga-test").unwrap(),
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
            Some(ModuleId::new("dra-runtime-generation-1").unwrap()),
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

    /// A runtime generation is named, never summarized, so the only DRA
    /// authorities a claim can lose are the ones a name can lose: the name
    /// or the device it speaks for is absent, or the name could not be read
    /// back out of the records that carry it.
    #[test]
    fn dra_requires_a_declared_unambiguous_runtime_name() {
        let valid = concat!(
            "fpga:fpga0@dra-runtime-generation-1:",
            "verilog:xilinx-zynq-7000-100mhz",
        );
        assert!(parse_dra_device(valid).is_ok());
        for source in [
            // No runtime generation is named at all.
            valid.replace("@dra-runtime-generation-1", ""),
            // The name is present but empty, so it declares nothing.
            valid.replace("dra-runtime-generation-1", ""),
            // No device is named for the runtime generation to speak for.
            valid.replace("fpga0@", "@"),
            // A name carrying a record separator, or a byte that is not
            // printable, cannot be recovered from the text, wire and
            // command-line records it travels in.
            valid.replace("dra-runtime-generation-1", "dra runtime 1"),
            valid.replace("dra-runtime-generation-1", "dra,runtime=1"),
            valid.replace("dra-runtime-generation-1", "dra\"runtime\\1"),
            // A name wider than the identity field has no verbatim record.
            valid.replace(
                "dra-runtime-generation-1",
                &"d".repeat(::polyasm_compiler::MODULE_ID_BYTES + 1),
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
            ::alloc::vec![],
            Some(ValueType::U64),
            ::alloc::vec![ValueType::U64],
            ::alloc::vec![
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
                &::polyasm_compiler::BuiltinCost::default(),
                &[DemandRoot::entry(graph.entry.unwrap())],
                ModuleId::new("claimed-fpga-verilog").unwrap(),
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

    /// LANG rule 13 names FPGA, DPU, GPU and CXL as one heterogeneous set, so
    /// every class a DRA claim can advertise reaches placement through the one
    /// default model, priced only by telemetry that arrived from above or
    /// below through the single unified access.
    #[test]
    fn every_heterogeneous_dra_class_is_placed_only_by_unified_telemetry() {
        use polyasm_compiler::{
            environment::{
                ActivationTelemetrySample, MetricKind, MetricOrigin,
                RegionTelemetrySample,
            },
            target::Target,
            telemetry::kernel::KprobeRingBuffer,
        };

        const FINGERPRINT: &str = "dra-heterogeneous-runtime-generation";

        for (class, device, suffix, target) in [
            ("cxl", "cxl0", "cxl", Target::Cxl),
            ("dpu", "dpu0", "dpa", Target::Dpa),
            ("dpu", "dpu1", "p4", Target::P4),
            ("gpu", "gpu0", "cuda", Target::Cuda),
            ("gpu", "gpu1", "ptx", Target::Ptx),
        ] {
            let mut placement =
                AutoPlacement::local(Workload::queries(1)).unwrap();
            placement.environment_mut().host_identity =
                Some(ModuleId::new("dra-heterogeneous-host").unwrap());
            apply_dra_device(
                &mut placement,
                &mut KubernetesDra::default(),
                &format!("{class}:{device}@{FINGERPRINT}:{suffix}"),
                0,
            )
            .unwrap();

            let mut module = Module::new(1);
            module.push_function(Function::new(
                "heterogeneous",
                ::alloc::vec![],
                Some(ValueType::U64),
                ::alloc::vec![ValueType::U64],
                ::alloc::vec![
                    Instruction::constant(ValueType::U64, 0, 42),
                    Instruction::return_(ValueType::U64, 0),
                ],
            ));
            let graph = lower_module(&module).unwrap();
            let artifact = ModuleId::new("dra-heterogeneous-artifact").unwrap();
            let plan = |placement: &AutoPlacement| {
                GuestPlacementPlanner
                    .candidate_graphs_with_cost_and_roots_for_artifact(
                        &graph,
                        placement.hints(),
                        placement.model(),
                        placement.workload(),
                        placement.environment(),
                        &::polyasm_compiler::BuiltinCost::default(),
                        &[DemandRoot::entry(graph.entry.unwrap())],
                        artifact,
                    )
                    .unwrap()
            };

            let deferred = plan(&placement);
            let candidate = deferred
                .graphs()
                .iter()
                .flat_map(|graph| graph.regions())
                .flat_map(|region| region.candidates())
                .find(|candidate| {
                    candidate.device.as_deref() == Some(device)
                        && candidate.target == target
                })
                .unwrap_or_else(|| {
                    panic!("no DRA candidate for {class}:{device}:{suffix}")
                });
            assert_eq!(candidate.lane, ExecutionLane::OtherDevice);
            assert!(candidate.environment_available);
            assert!(!candidate.reference_only);
            // No constant measured on another lane is transplanted here: the
            // candidate stays unpriced until exact telemetry binds it.
            assert!(!candidate.region_telemetry_available);
            assert_eq!(candidate.activation.runtime_generation, 2);
            let region = candidate.region_telemetry.clone().unwrap();
            let activation = region.activation.clone();
            let host = region.host;

            let mut records = KprobeRingBuffer::encode_activation(
                &ActivationTelemetrySample {
                    activation: activation.clone(),
                    host: Some(host),
                    kind: MetricKind::ExecutionSetupNs,
                    origin: MetricOrigin::Runtime,
                    sequence: 1,
                    value: 3,
                },
            )
            .unwrap();
            for (sequence, kind) in [
                (2, MetricKind::RegionPreparationNs),
                (3, MetricKind::RegionExecutionNsPerVisit),
            ] {
                records.extend(
                    KprobeRingBuffer::encode_region(&RegionTelemetrySample {
                        region: region.clone(),
                        kind,
                        origin: MetricOrigin::Runtime,
                        sequence,
                        value: 5,
                    })
                    .unwrap(),
                );
            }
            apply_kprobe(&mut placement, &records).unwrap();

            let measured = plan(&placement);
            let candidate = measured
                .graphs()
                .iter()
                .flat_map(|graph| graph.regions())
                .flat_map(|region| region.candidates())
                .find(|candidate| {
                    candidate.device.as_deref() == Some(device)
                        && candidate.target == target
                })
                .unwrap();
            assert!(candidate.region_telemetry_available);
            assert_eq!(
                placement
                    .environment()
                    .telemetry
                    .region_samples()
                    .last()
                    .unwrap()
                    .origin,
                MetricOrigin::KernelProbe,
            );
        }
    }
}
