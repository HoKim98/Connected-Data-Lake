use crate::{
    ActivationIdentity, ExecutionLane, ModuleId,
    environment::{
        INTERNAL_VERILOG_EMULATOR_DEVICE, MetricKind, RegionTelemetryIdentity,
    },
    target::{NativeArchitecture, Target},
};

macro_rules! scalar_targets {
    ($($name:literal => $tag:literal => $variant:ident),+ $(,)?) => {
        pub(super) fn parse_target(value: &str) -> Option<Target> {
            match value {
                $($name => Some(Target::$variant),)+
                "native:aarch64" => {
                    Some(Target::Native(NativeArchitecture::Aarch64))
                }
                "native:riscv64" => {
                    Some(Target::Native(NativeArchitecture::Riscv64))
                }
                "native:x86_64" => {
                    Some(Target::Native(NativeArchitecture::X86_64))
                }
                _ => value
                    .strip_prefix("verilog:")
                    .filter(|board| !board.is_empty())
                    .map(|board| Target::Verilog(board.into())),
            }
        }

        pub(super) fn decode_target(tag: u8, detail: &str) -> Option<Target> {
            match tag {
                $($tag if detail.is_empty() => Some(Target::$variant),)+
                10 if detail.is_empty() => {
                    Some(Target::Native(NativeArchitecture::Aarch64))
                }
                11 if detail.is_empty() => {
                    Some(Target::Native(NativeArchitecture::Riscv64))
                }
                12 if detail.is_empty() => {
                    Some(Target::Native(NativeArchitecture::X86_64))
                }
                13 if !detail.is_empty() => {
                    Some(Target::Verilog(detail.into()))
                }
                _ => None,
            }
        }

        pub(super) fn encode_target(target: &Target) -> (u8, Option<&str>) {
            match target {
                $(Target::$variant => ($tag, None),)+
                Target::Native(NativeArchitecture::Aarch64) => (10, None),
                Target::Native(NativeArchitecture::Riscv64) => (11, None),
                Target::Native(NativeArchitecture::X86_64) => (12, None),
                Target::Verilog(board) => (13, Some(board)),
            }
        }
    };
}

scalar_targets! {
    "wasm" => 0 => Wasm,
    "rust" => 1 => Rust,
    "ebpf" => 2 => Ebpf,
    "xdp" => 3 => Xdp,
    "cxl" => 4 => Cxl,
    "cuda" => 5 => Cuda,
    "dpa" => 6 => Dpa,
    "ptx" => 7 => Ptx,
    "p4" => 8 => P4,
    "llvm-bridge" => 9 => LlvmBridge,
}

macro_rules! scalar_metrics {
    ($($name:literal => $tag:literal => $variant:ident),+ $(,)?) => {
        pub(super) fn parse_metric(
            name: &str,
            runtime_hint: Option<u64>,
        ) -> Option<MetricKind> {
            match (name, runtime_hint) {
                $(($name, None) => Some(MetricKind::$variant),)+
                ("polytime_runtime_hint", Some(key)) => {
                    Some(MetricKind::RuntimeHint(key))
                }
                _ => None,
            }
        }

        pub(super) fn decode_metric(
            tag: u8,
            runtime_hint: u64,
        ) -> Option<MetricKind> {
            match tag {
                $($tag if runtime_hint == 0 => Some(MetricKind::$variant),)+
                6 => Some(MetricKind::RuntimeHint(runtime_hint)),
                _ => None,
            }
        }

        pub(super) fn encode_metric(kind: MetricKind) -> (u8, u64) {
            match kind {
                $(MetricKind::$variant => ($tag, 0),)+
                MetricKind::RuntimeHint(key) => (6, key),
            }
        }
    };
}

scalar_metrics! {
    "polyasm_available" => 0 => Available,
    "polyasm_bandwidth_bytes_per_second" => 1 => BandwidthBytesPerSecond,
    "polyasm_execution_ns_per_query" => 2 => ExecutionNsPerQuery,
    "polyasm_execution_setup_ns" => 3 => ExecutionSetupNs,
    "polyasm_transfer_latency_ns_per_query" => 4 => TransferLatencyNsPerQuery,
    "polyasm_transfer_setup_ns" => 5 => TransferSetupNs,
    "polyasm_region_execution_ns_per_visit" => 7 => RegionExecutionNsPerVisit,
    "polyasm_region_preparation_ns" => 8 => RegionPreparationNs,
}

macro_rules! scalar_lanes {
    ($($name:literal => $tag:literal => $variant:ident),+ $(,)?) => {
        pub(super) fn parse_lane(value: &str) -> Option<ExecutionLane> {
            match value {
                $($name => Some(ExecutionLane::$variant),)+
                _ => None,
            }
        }

        pub(super) fn decode_lane(tag: u8) -> Option<ExecutionLane> {
            match tag {
                $($tag => Some(ExecutionLane::$variant),)+
                _ => None,
            }
        }

        pub(super) const fn encode_lane(lane: ExecutionLane) -> u8 {
            match lane {
                $(ExecutionLane::$variant => $tag,)+
            }
        }
    };
}

scalar_lanes! {
    "ebpf-kernel" => 0 => EbpfKernel,
    "ebpf-user" => 1 => EbpfUser,
    "other-device" => 2 => OtherDevice,
    "verilog-device" => 3 => VerilogDevice,
    "verilog-emulator" => 4 => VerilogEmulator,
    "wasm" => 5 => Wasm,
}

/// Why one scoped observation is not an admissible planner input.
///
/// Each transport decodes only its own syntax and then admits the decoded
/// identity here, so the activation and region rules exist exactly once and a
/// Prometheus document and a kprobe record can never disagree about what the
/// planner is allowed to read back.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum ScopeRejection {
    Identity,
    Metric,
    Missing,
    Value,
}

/// Admits the activation identity a scoped observation was measured on.
pub(super) fn admit_activation(
    activation: &ActivationIdentity,
    kind: MetricKind,
) -> Result<(), ScopeRejection> {
    if !lane_matches_target(
        activation.lane,
        &activation.target,
        activation.device.as_deref(),
    ) {
        return Err(ScopeRejection::Identity);
    }
    // A generation-1 activation publishes no exact per-activation timing: it
    // cannot separate kernel eBPF from user eBPF or one runtime generation
    // from the next, so a setup or region interval claimed against it is not
    // the series a regional candidate reads back.
    if activation.runtime_generation < 2
        && matches!(
            kind,
            MetricKind::ExecutionSetupNs
                | MetricKind::RegionExecutionNsPerVisit
                | MetricKind::RegionPreparationNs
        )
    {
        return Err(ScopeRejection::Identity);
    }
    if activation.runtime_fingerprint == Some(ModuleId::NONE) {
        return Err(ScopeRejection::Identity);
    }
    if requires_runtime_fingerprint(activation)
        != activation.runtime_fingerprint.is_some()
    {
        return Err(ScopeRejection::Missing);
    }
    if activation.transport.is_empty() {
        return Err(ScopeRejection::Identity);
    }
    Ok(())
}

/// Admits one observation scoped to an activation and to no closed region.
pub(super) fn admit_activation_scope(
    kind: MetricKind,
    host: Option<ModuleId>,
    value: u64,
) -> Result<(), ScopeRejection> {
    if matches!(
        kind,
        MetricKind::RegionExecutionNsPerVisit | MetricKind::RegionPreparationNs
    ) {
        return Err(ScopeRejection::Missing);
    }
    if host == Some(ModuleId::NONE) {
        return Err(ScopeRejection::Identity);
    }
    match (kind, host) {
        (MetricKind::ExecutionSetupNs, None) => Err(ScopeRejection::Missing),
        (MetricKind::ExecutionSetupNs, Some(_)) if value == 0 => {
            Err(ScopeRejection::Value)
        }
        (MetricKind::ExecutionSetupNs, Some(_)) | (_, None) => Ok(()),
        (_, Some(_)) => Err(ScopeRejection::Metric),
    }
}

/// Admits one closed-region observation before its identity is decoded.
pub(super) fn admit_region_scope(
    kind: MetricKind,
    value: u64,
) -> Result<(), ScopeRejection> {
    if !matches!(
        kind,
        MetricKind::RegionExecutionNsPerVisit | MetricKind::RegionPreparationNs
    ) {
        return Err(ScopeRejection::Metric);
    }
    // A zero is not a measurement here: the exhaustive fixed-charge solve
    // reads this back as a real per-visit or preparation interval and would
    // price a lane that nothing ever timed.
    if value == 0 {
        return Err(ScopeRejection::Value);
    }
    Ok(())
}

/// Admits the decoded closed-region identity a candidate reads back.
pub(super) fn admit_region_identity(
    region: &RegionTelemetryIdentity,
) -> Result<(), ScopeRejection> {
    if region.artifact == ModuleId::NONE
        || region.host == ModuleId::NONE
        || region.workload.queries == 0
    {
        return Err(ScopeRejection::Identity);
    }
    Ok(())
}

fn lane_matches_target(
    lane: ExecutionLane,
    target: &Target,
    device: Option<&str>,
) -> bool {
    match lane {
        ExecutionLane::EbpfKernel => {
            device.is_none() && matches!(target, Target::Ebpf | Target::Xdp)
        }
        ExecutionLane::EbpfUser => device.is_none() && *target == Target::Ebpf,
        ExecutionLane::VerilogEmulator => {
            device == Some(INTERNAL_VERILOG_EMULATOR_DEVICE)
                && matches!(target, Target::Verilog(_))
        }
        ExecutionLane::VerilogDevice => {
            device.is_some() && matches!(target, Target::Verilog(_))
        }
        ExecutionLane::Wasm => device.is_none() && *target == Target::Wasm,
        ExecutionLane::OtherDevice => match target {
            Target::Ebpf | Target::Xdp => device.is_some(),
            Target::Native(_) => device.is_none(),
            Target::Rust => true,
            Target::Verilog(_) | Target::Wasm => false,
            _ => device.is_some(),
        },
    }
}

fn requires_runtime_fingerprint(activation: &ActivationIdentity) -> bool {
    activation.runtime_generation >= 2
        && (activation.lane == ExecutionLane::EbpfKernel
            || (activation.device.is_some()
                && matches!(
                    activation.lane,
                    ExecutionLane::OtherDevice | ExecutionLane::VerilogDevice
                )))
}

#[cfg(test)]
mod tests {
    use crate::{
        environment::MetricKind,
        target::{NativeArchitecture, Target},
        telemetry::wire::{
            decode_metric, decode_target, encode_metric, encode_target,
        },
    };

    #[test]
    fn target_and_metric_mappings_are_bidirectional() {
        for target in [
            Target::Wasm,
            Target::Ebpf,
            Target::Cuda,
            Target::Native(NativeArchitecture::Riscv64),
            Target::Verilog("board".into()),
        ] {
            let (tag, detail) = encode_target(&target);
            assert_eq!(
                decode_target(tag, detail.unwrap_or_default()),
                Some(target)
            );
        }
        for kind in [
            MetricKind::Available,
            MetricKind::ExecutionNsPerQuery,
            MetricKind::RegionPreparationNs,
            MetricKind::RuntimeHint(91),
        ] {
            let (tag, hint) = encode_metric(kind);
            assert_eq!(decode_metric(tag, hint), Some(kind));
        }
    }

    #[test]
    fn lane_mappings_are_bidirectional() {
        use crate::{
            ExecutionLane,
            telemetry::wire::{decode_lane, encode_lane, parse_lane},
        };

        for (name, lane) in [
            ("ebpf-kernel", ExecutionLane::EbpfKernel),
            ("ebpf-user", ExecutionLane::EbpfUser),
            ("other-device", ExecutionLane::OtherDevice),
            ("verilog-device", ExecutionLane::VerilogDevice),
            ("verilog-emulator", ExecutionLane::VerilogEmulator),
            ("wasm", ExecutionLane::Wasm),
        ] {
            assert_eq!(parse_lane(name), Some(lane));
            assert_eq!(decode_lane(encode_lane(lane)), Some(lane));
        }
        assert_eq!(parse_lane("kernel"), None);
        assert_eq!(decode_lane(6), None);
    }
}
