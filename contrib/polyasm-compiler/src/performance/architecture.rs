use super::canonical::CanonicalVerifierState;

/// Verification-path resources and required external stages.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VerificationArchitecture {
    /// Properties meaningful only for a compiler canonical-graph pass.
    pub graph_passes: Option<u8>,
    pub workspace_bytes: Option<usize>,
    pub heap_allocations_per_iteration: Option<u8>,
    /// FPGA instrumentation occupied by the verification framework.
    pub fpga_luts: u16,
    pub fpga_bram36k: u16,
    pub fpga_flip_flops: u16,
    /// Transport properties. Bandwidth is a channel ceiling, not bytes/op.
    pub transport_required: bool,
    pub compiler_transport_bytes: Option<u64>,
    pub pcap_bandwidth_ceiling_bytes_per_second: Option<u64>,
    /// Execution and mismatch-handling stages.
    pub checkpoint_required: bool,
    pub dual_model_execution: bool,
    pub model_replay_required: bool,
    pub qemu_dependency: bool,
    pub qemu_storage_bytes: u64,
    pub qemu_ddr_bytes: u64,
    pub reconstruction_required: bool,
}

impl VerificationArchitecture {
    /// Compares only resource dimensions known for both architectures.
    ///
    /// Compiler-only graph properties and PCAP capacity are deliberately not
    /// compared with FERIVer, because the paper measures processor cross-
    /// verification rather than compiler graph verification.
    pub const fn strictly_dominates(self, other: Self) -> bool {
        let no_worse = self.fpga_luts <= other.fpga_luts
            && self.fpga_bram36k <= other.fpga_bram36k
            && self.fpga_flip_flops <= other.fpga_flip_flops
            && (!self.transport_required || other.transport_required)
            && (!self.checkpoint_required || other.checkpoint_required)
            && (!self.dual_model_execution || other.dual_model_execution)
            && (!self.model_replay_required || other.model_replay_required)
            && (!self.qemu_dependency || other.qemu_dependency)
            && self.qemu_storage_bytes <= other.qemu_storage_bytes
            && self.qemu_ddr_bytes <= other.qemu_ddr_bytes
            && (!self.reconstruction_required || other.reconstruction_required);
        let strictly_better = self.fpga_luts < other.fpga_luts
            || self.fpga_bram36k < other.fpga_bram36k
            || self.fpga_flip_flops < other.fpga_flip_flops
            || (other.transport_required && !self.transport_required)
            || (other.checkpoint_required && !self.checkpoint_required)
            || (other.dual_model_execution && !self.dual_model_execution)
            || (other.model_replay_required && !self.model_replay_required)
            || (other.qemu_dependency && !self.qemu_dependency)
            || self.qemu_storage_bytes < other.qemu_storage_bytes
            || self.qemu_ddr_bytes < other.qemu_ddr_bytes
            || (other.reconstruction_required && !self.reconstruction_required);
        no_worse && strictly_better
    }
}

/// PolyASM's borrowed canonical graph-verification architecture.
pub const POLYASM_VERIFICATION_ARCHITECTURE: VerificationArchitecture =
    VerificationArchitecture {
        graph_passes: Some(1),
        workspace_bytes: Some(core::mem::size_of::<CanonicalVerifierState>()),
        heap_allocations_per_iteration: Some(0),
        fpga_luts: 0,
        fpga_bram36k: 0,
        fpga_flip_flops: 0,
        transport_required: false,
        compiler_transport_bytes: Some(0),
        pcap_bandwidth_ceiling_bytes_per_second: None,
        checkpoint_required: false,
        dual_model_execution: false,
        model_replay_required: false,
        qemu_dependency: false,
        qemu_storage_bytes: 0,
        qemu_ddr_bytes: 0,
        reconstruction_required: false,
    };

/// FERIVer resources and stages reported in sections 3 and 4.1--4.2.
///
/// The paper does not report a per-check PCAP byte count, so that value stays
/// unknown. Its approximately 140 MB/s PCAP channel is represented only as a
/// bandwidth ceiling.
pub const FERIVER_ARCHITECTURE: VerificationArchitecture =
    VerificationArchitecture {
        graph_passes: None,
        workspace_bytes: None,
        heap_allocations_per_iteration: None,
        fpga_luts: 475,
        fpga_bram36k: 9,
        fpga_flip_flops: 124,
        transport_required: true,
        compiler_transport_bytes: None,
        pcap_bandwidth_ceiling_bytes_per_second: Some(140_000_000),
        checkpoint_required: true,
        dual_model_execution: true,
        model_replay_required: true,
        qemu_dependency: true,
        qemu_storage_bytes: 650_000_000,
        qemu_ddr_bytes: 250_000_000,
        reconstruction_required: true,
    };

#[cfg(test)]
mod tests {
    use super::{FERIVER_ARCHITECTURE, POLYASM_VERIFICATION_ARCHITECTURE};

    #[test]
    fn records_paper_baseline_without_inventing_bytes_per_operation() {
        let feriver = FERIVER_ARCHITECTURE;
        assert_eq!(feriver.fpga_luts, 475);
        assert_eq!(feriver.fpga_bram36k, 9);
        assert_eq!(feriver.fpga_flip_flops, 124);
        assert!(feriver.transport_required);
        assert_eq!(feriver.compiler_transport_bytes, None);
        assert_eq!(
            feriver.pcap_bandwidth_ceiling_bytes_per_second,
            Some(140_000_000)
        );
        assert_eq!(feriver.qemu_storage_bytes, 650_000_000);
        assert_eq!(feriver.qemu_ddr_bytes, 250_000_000);
        assert!(feriver.model_replay_required);
    }

    #[test]
    fn borrowed_compiler_path_strictly_dominates_known_overheads() {
        let polyasm = POLYASM_VERIFICATION_ARCHITECTURE;
        assert_eq!(polyasm.graph_passes, Some(1));
        assert!(polyasm.workspace_bytes.is_some_and(|bytes| bytes > 0));
        assert_eq!(polyasm.heap_allocations_per_iteration, Some(0));
        assert_eq!(polyasm.compiler_transport_bytes, Some(0));
        assert!(!polyasm.model_replay_required);
        assert!(polyasm.strictly_dominates(FERIVER_ARCHITECTURE));
        assert!(!FERIVER_ARCHITECTURE.strictly_dominates(polyasm));
    }
}
