use crate::{
    environment::MetricKind,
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
                ("polyasm_runtime_hint", Some(key)) => {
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

#[cfg(test)]
mod tests {
    use super::{decode_metric, decode_target, encode_metric, encode_target};
    use crate::{
        environment::MetricKind,
        target::{NativeArchitecture, Target},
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
}
