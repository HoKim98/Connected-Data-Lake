use core::mem::size_of;

use crate::performance::feriver::{
    CHECKPOINT_CAPACITY, DualModelVerifier, RV32_STATE_WORDS,
};

/// Verification-path resources and required external stages.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VerificationArchitecture {
    /// Direct instruction-boundary state-comparison properties.
    pub compared_state_words: u8,
    pub shared_fixed_trace: bool,
    pub bounded_checkpoint_records: Option<u16>,
    pub workspace_bytes: Option<usize>,
    pub heap_allocations_per_iteration: Option<u8>,
    /// FPGA instrumentation occupied by the verification framework. `None`
    /// means the path is not synthesized and must never be treated as zero.
    pub fpga_luts: Option<u16>,
    pub fpga_bram36k: Option<u16>,
    pub fpga_flip_flops: Option<u16>,
    /// Transport properties. Bandwidth is a channel ceiling, not bytes/op.
    pub transport_required: bool,
    pub verifier_transport_bytes: Option<u64>,
    pub pcap_bandwidth_ceiling_bytes_per_second: Option<u64>,
    /// Execution and mismatch-handling stages.
    pub checkpoint_on_match: bool,
    pub checkpoint_on_mismatch: bool,
    pub dual_model_execution: bool,
    pub model_replay_required: bool,
    pub qemu_dependency: bool,
    pub qemu_storage_bytes: u64,
    pub qemu_ddr_bytes: u64,
    pub reconstruction_required: bool,
}

impl VerificationArchitecture {
    /// Returns whether both paths perform dual-model instruction-boundary
    /// verification and this path observes at least the published FERIVer
    /// architectural state.
    ///
    /// This predicate establishes comparable work, not performance or FPGA
    /// resource superiority. Only the measured multi-sample throughput gate
    /// may establish a speed result.
    pub const fn covers_observation_surface(self, other: Self) -> bool {
        self.dual_model_execution
            && other.dual_model_execution
            && self.compared_state_words >= other.compared_state_words
            && self.checkpoint_on_mismatch
            && other.checkpoint_on_mismatch
    }

    /// Returns whether this path removes FERIVer's published transport,
    /// replay, QEMU, and reconstruction stages.
    ///
    /// This is an implementation-path fact only. It is not converted into a
    /// performance result without wall-clock samples.
    pub const fn removes_published_framework_stages(self, other: Self) -> bool {
        self.shared_fixed_trace
            && !other.shared_fixed_trace
            && !self.transport_required
            && other.transport_required
            && !self.model_replay_required
            && other.model_replay_required
            && !self.qemu_dependency
            && other.qemu_dependency
            && !self.reconstruction_required
            && other.reconstruction_required
    }
}

/// PolyASM's direct fixed-trace RV32I ISS/RTL architecture.
pub const POLYASM_VERIFICATION_ARCHITECTURE: VerificationArchitecture =
    VerificationArchitecture {
        compared_state_words: RV32_STATE_WORDS as u8,
        shared_fixed_trace: true,
        bounded_checkpoint_records: Some(CHECKPOINT_CAPACITY as u16),
        workspace_bytes: Some(size_of::<DualModelVerifier<'static>>()),
        heap_allocations_per_iteration: Some(0),
        fpga_luts: None,
        fpga_bram36k: None,
        fpga_flip_flops: None,
        transport_required: false,
        verifier_transport_bytes: Some(0),
        pcap_bandwidth_ceiling_bytes_per_second: None,
        checkpoint_on_match: false,
        checkpoint_on_mismatch: true,
        dual_model_execution: true,
        model_replay_required: false,
        qemu_dependency: false,
        qemu_storage_bytes: 0,
        qemu_ddr_bytes: 0,
        reconstruction_required: false,
    };

/// FERIVer resources and stages reported in sections 3 and 4.1--4.2.
///
/// FERIVer samples 31 mutable GPRs plus PC. Its per-check transfer bytes and
/// checkpoint capacity are not published and therefore remain unknown.
pub const FERIVER_ARCHITECTURE: VerificationArchitecture =
    VerificationArchitecture {
        compared_state_words: 32,
        shared_fixed_trace: false,
        bounded_checkpoint_records: None,
        workspace_bytes: None,
        heap_allocations_per_iteration: None,
        fpga_luts: Some(475),
        fpga_bram36k: Some(9),
        fpga_flip_flops: Some(124),
        transport_required: true,
        verifier_transport_bytes: None,
        pcap_bandwidth_ceiling_bytes_per_second: Some(140_000_000),
        checkpoint_on_match: false,
        checkpoint_on_mismatch: true,
        dual_model_execution: true,
        model_replay_required: true,
        qemu_dependency: true,
        qemu_storage_bytes: 650_000_000,
        qemu_ddr_bytes: 250_000_000,
        reconstruction_required: true,
    };

#[cfg(test)]
mod tests {
    use crate::performance::architecture::{
        DualModelVerifier, FERIVER_ARCHITECTURE,
        POLYASM_VERIFICATION_ARCHITECTURE,
    };

    #[test]
    fn records_paper_baseline_without_inventing_transfer_bytes() {
        let feriver = FERIVER_ARCHITECTURE;
        assert_eq!(feriver.compared_state_words, 32);
        assert_eq!(feriver.fpga_luts, Some(475));
        assert_eq!(feriver.fpga_bram36k, Some(9));
        assert_eq!(feriver.fpga_flip_flops, Some(124));
        assert!(feriver.transport_required);
        assert_eq!(feriver.verifier_transport_bytes, None);
        assert_eq!(
            feriver.pcap_bandwidth_ceiling_bytes_per_second,
            Some(140_000_000)
        );
        assert_eq!(feriver.qemu_storage_bytes, 650_000_000);
        assert_eq!(feriver.qemu_ddr_bytes, 250_000_000);
        assert!(feriver.model_replay_required);
    }

    #[test]
    fn direct_fixed_trace_removes_known_software_path_overheads() {
        let polyasm = POLYASM_VERIFICATION_ARCHITECTURE;
        assert_eq!(polyasm.compared_state_words, 33);
        assert!(polyasm.shared_fixed_trace);
        assert_eq!(polyasm.bounded_checkpoint_records, Some(64));
        assert_eq!(
            polyasm.workspace_bytes,
            Some(size_of::<DualModelVerifier<'static>>())
        );
        assert_eq!(polyasm.heap_allocations_per_iteration, Some(0));
        assert_eq!(polyasm.verifier_transport_bytes, Some(0));
        assert!(polyasm.dual_model_execution);
        assert!(!polyasm.model_replay_required);
        assert_eq!(polyasm.fpga_luts, None);
        assert!(polyasm.covers_observation_surface(FERIVER_ARCHITECTURE));
        assert!(
            polyasm.removes_published_framework_stages(FERIVER_ARCHITECTURE)
        );
        assert!(!FERIVER_ARCHITECTURE.covers_observation_surface(polyasm));
        assert!(
            !FERIVER_ARCHITECTURE.removes_published_framework_stages(polyasm)
        );
    }
}
