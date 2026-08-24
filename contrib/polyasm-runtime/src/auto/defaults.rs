#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
use alloc::vec::Vec;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
use polyasm_compiler::target::NativeArchitecture;
use polyasm_compiler::{
    AnalysisHints, Cost, CostModel, ExecutionLane, GuestPlacement,
    GuestPlacementPlanner, LaneTargetCost,
    cost::{ExecutionCost, TargetCost, TransferCost, Workload},
    environment::{
        DeviceInventory, DeviceResource, PlacementEnvironment,
        TelemetrySnapshot,
    },
    feedback::ModuleDigest,
    lower_module, specialize_closed_calls,
    target::Target,
};

use crate::Result;

use super::{
    AutoPlacement, KERNEL_PACKET_BYTES_PER_VISIT, KERNEL_PACKET_NS_PER_VISIT,
    OFFLOAD_BANDWIDTH_BYTES_PER_SECOND, PAPER_OFFLOAD_ELAPSED_NS,
    PAPER_SYNC_LATENCY_NS, PAPER_SYNC_SETUP_NS, invalid_module,
};

impl AutoPlacement {
    /// Builds the deterministic local configuration used by `polytime auto`.
    pub fn local(workload: Workload) -> Result<Self> {
        let board = polyasm_compiler::emit::FpgaBoard::from_target(
            super::AUTO_FPGA_TARGET,
        )
        .ok_or_else(invalid_module)?;
        Self::new(board, workload)
    }

    /// Builds one configuration around an explicit board clock contract.
    pub fn new(
        board: polyasm_compiler::emit::FpgaBoard,
        workload: Workload,
    ) -> Result<Self> {
        let target = Target::Verilog(board.target().into());
        let mut devices = DeviceInventory::default();
        devices.insert(
            DeviceResource::internal_verilog_emulator(target.clone())
                .ok_or_else(invalid_module)?,
        );
        let mut model =
            CostModel::new(sync_target_cost()).map_err(|_| invalid_module())?;
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::Wasm,
                sync_target_cost(),
                1,
                "local-fixed-memory",
            )
            .with_activation_execution()
            .as_reference_only(),
        );
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::Wasm,
                local_target_cost(Target::Wasm, 0),
                2,
                "internal-wasm-region-v1",
            )
            .requiring_region_telemetry(),
        );
        model.insert(offload_target_cost(
            Target::Ebpf,
            PAPER_OFFLOAD_ELAPSED_NS,
        ));
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::EbpfKernel,
                kernel_target_cost(),
                1,
                "linux-kernel-raw-bpf-v1",
            )
            .with_activation_execution()
            .with_abi_bytes_per_visit(KERNEL_PACKET_BYTES_PER_VISIT)
            .as_reference_only(),
        );
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::EbpfKernel,
                local_target_cost(Target::Ebpf, 0),
                2,
                "linux-kernel-region-v1",
            )
            .with_abi_bytes_per_visit(KERNEL_PACKET_BYTES_PER_VISIT)
            .requiring_region_telemetry(),
        );
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::EbpfUser,
                local_target_cost(Target::Ebpf, PAPER_OFFLOAD_ELAPSED_NS),
                1,
                "internal-user-ebpf",
            )
            .with_activation_execution()
            .as_reference_only(),
        );
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::EbpfUser,
                local_target_cost(Target::Ebpf, 0),
                2,
                "internal-user-ebpf-region-v1",
            )
            .requiring_region_telemetry(),
        );
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::OtherDevice,
                offload_target_cost(Target::Ebpf, PAPER_OFFLOAD_ELAPSED_NS),
                1,
                "remote-link",
            )
            .with_activation_execution()
            .with_guest_path_boundary()
            .as_reference_only(),
        );
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::OtherDevice,
                exact_remote_region_target_cost(Target::Ebpf),
                2,
                "dra-ebpf-region-inclusive-v1",
            )
            .requiring_region_telemetry(),
        );
        model.insert(offload_target_cost(
            target.clone(),
            PAPER_OFFLOAD_ELAPSED_NS,
        ));
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::VerilogEmulator,
                local_target_cost(target.clone(), PAPER_OFFLOAD_ELAPSED_NS),
                1,
                "internal-verilog-emulator",
            )
            .with_activation_execution()
            .as_reference_only(),
        );
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::VerilogEmulator,
                local_target_cost(target.clone(), 0),
                2,
                "internal-verilog-region-v1",
            )
            .requiring_region_telemetry(),
        );
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::VerilogDevice,
                offload_target_cost(target.clone(), PAPER_OFFLOAD_ELAPSED_NS),
                1,
                "remote-link",
            )
            .with_activation_execution()
            .with_guest_path_boundary()
            .as_reference_only(),
        );
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::VerilogDevice,
                exact_remote_region_target_cost(target),
                2,
                "dra-verilog-region-inclusive-v1",
            )
            .requiring_region_telemetry(),
        );
        #[cfg(feature = "jit")]
        if let Some(architecture) =
            polyasm_compiler::target::NativeArchitecture::current()
        {
            let native = Target::Native(architecture);
            model.insert(local_target_cost(native.clone(), 0));
            model.insert_lane(
                LaneTargetCost::new(
                    ExecutionLane::OtherDevice,
                    local_target_cost(native, 0),
                    2,
                    "internal-cranelift-native",
                )
                .requiring_region_telemetry(),
            );
        }
        Ok(Self {
            hints: AnalysisHints {
                machine_clock: Some(board.clock()),
            },
            board,
            environment: PlacementEnvironment {
                devices,
                telemetry: TelemetrySnapshot::default(),
                host_identity: None,
                host_available: true,
                kernel_runtime_fingerprint:
                    crate::EbpfUserSpaceExecutor::kernel_loader_fingerprint(),
            },
            model,
            workload,
        })
    }

    /// Returns the FPGA board whose proof and emulator are active.
    #[inline]
    pub const fn board(&self) -> &polyasm_compiler::emit::FpgaBoard {
        &self.board
    }

    /// Returns the cloud-native placement environment.
    #[inline]
    pub const fn environment(&self) -> &PlacementEnvironment {
        &self.environment
    }

    /// Returns mutable telemetry and DRA inventory inputs.
    #[inline]
    pub fn environment_mut(&mut self) -> &mut PlacementEnvironment {
        &mut self.environment
    }

    /// Returns the static machine hints used for proof derivation.
    #[inline]
    pub const fn hints(&self) -> AnalysisHints {
        self.hints
    }

    /// Returns the replaceable target cost model.
    #[inline]
    pub const fn model(&self) -> &CostModel {
        &self.model
    }

    /// Computes the inventory-declared compiler model for one guest.
    ///
    /// This method does not probe or transactionally prepare device runtimes,
    /// so it is not execution-authoritative. Production plan/run reporting
    /// constructs a [`crate::HybridExecutor`] and reselects from its exact
    /// ready set.
    pub fn plan<C>(
        &self,
        module: &polyasm::Module,
        cost: &C,
    ) -> polyasm_compiler::Result<GuestPlacement>
    where
        C: Cost + ?Sized,
    {
        let artifact = polyasm_compiler::ModuleDigest::from_bytes(
            &polyasm::encode(module).map_err(|_| {
                polyasm_compiler::Error::new(
                    polyasm_compiler::ErrorKind::InvalidControlFlow,
                )
            })?,
        );
        let graph = specialize_closed_calls(&lower_module(module)?)?;
        GuestPlacementPlanner.plan_with_cost_for_artifact(
            &graph,
            self.hints,
            &self.model,
            self.workload,
            &self.environment,
            cost,
            artifact,
        )
    }

    /// Returns the workload used by every region cost comparison.
    #[inline]
    pub const fn workload(&self) -> Workload {
        self.workload
    }

    /// Replaces the exact workload used by subsequent placement decisions.
    pub fn set_workload(&mut self, workload: Workload) -> Result<()> {
        if workload.queries == 0 {
            return Err(invalid_module());
        }
        self.workload = workload;
        Ok(())
    }
}

/// Returns the exact identity of this runtime host and executable.
///
/// Absence is authoritative: a caller must not publish measurements or claim
/// a generation-2 optimum when any stable host component cannot be read.
pub fn local_host_identity() -> Option<ModuleDigest> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))]
    {
        let machine = crate::linux::read("/etc/machine-id").ok()?;
        let kernel = crate::linux::read("/proc/sys/kernel/osrelease").ok()?;
        let cpu = stable_cpu_identity()?;
        let executable = crate::linux::read("/proc/self/exe").ok()?;
        let executable = ModuleDigest::from_bytes(&executable);
        let kernel_loader =
            crate::EbpfUserSpaceExecutor::kernel_loader_identity();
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
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    )))]
    {
        None
    }
}

/// Creates the local production inventory bound to this exact executable.
pub fn local_host_bound_environment(
    workload: Workload,
) -> Result<PlacementEnvironment> {
    let mut placement = AutoPlacement::local(workload)?;
    placement.environment_mut().host_identity =
        Some(local_host_identity().ok_or_else(invalid_module)?);
    Ok(placement.environment().clone())
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
fn stable_cpu_identity() -> Option<Vec<u8>> {
    let cpuinfo = crate::linux::read_to_string("/proc/cpuinfo").ok()?;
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
        let canonical = key.trim().to_ascii_lowercase();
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

fn offload_target_cost(target: Target, ns_per_query: u64) -> TargetCost {
    TargetCost {
        target,
        transfer: TransferCost::remote(
            0,
            Some(OFFLOAD_BANDWIDTH_BYTES_PER_SECOND),
            0,
        ),
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query,
        },
    }
}

fn kernel_target_cost() -> TargetCost {
    TargetCost {
        target: Target::Ebpf,
        transfer: TransferCost::remote(
            0,
            Some(OFFLOAD_BANDWIDTH_BYTES_PER_SECOND),
            0,
        ),
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query: PAPER_OFFLOAD_ELAPSED_NS - KERNEL_PACKET_NS_PER_VISIT,
        },
    }
}

pub(super) fn local_target_cost(
    target: Target,
    ns_per_query: u64,
) -> TargetCost {
    TargetCost {
        target,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query,
        },
    }
}

/// Empty configured terms for a device-backed regional measurement.
///
/// `RegionExecutionNsPerVisit` is end-to-end for this lane: it includes link
/// transport, dispatch, and device execution for the exact region/workload.
/// Keeping the configured transfer local/zero prevents the reference-only
/// paper bandwidth from being charged a second time in production search.
#[inline]
fn exact_remote_region_target_cost(target: Target) -> TargetCost {
    local_target_cost(target, 0)
}

fn sync_target_cost() -> TargetCost {
    TargetCost {
        target: Target::Wasm,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: PAPER_SYNC_SETUP_NS,
            ns_per_query: PAPER_SYNC_LATENCY_NS,
        },
    }
}
