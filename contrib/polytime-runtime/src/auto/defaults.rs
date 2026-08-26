::polyasm_format::polyasm_supported_host! { all()
    use alloc::string::String;

    use polytime_compiler::target::NativeArchitecture;
}

use polytime_compiler::{
    AnalysisHints, Cost, CostModel, ExecutionLane, GuestPlacement,
    GuestPlacementPlanner, LaneTargetCost,
    cost::{ExecutionCost, TargetCost, TransferCost, Workload},
    environment::{
        DeviceInventory, DeviceResource, PlacementEnvironment,
        TelemetrySnapshot,
    },
    feedback::ModuleId,
    lower_module, specialize_closed_calls,
    target::Target,
};

use crate::Result;

use crate::auto::{
    AutoPlacement, KERNEL_PACKET_BYTES_PER_VISIT, PAPER_OFFLOAD_ELAPSED_NS,
    PAPER_SYNC_LATENCY_NS, PAPER_SYNC_SETUP_NS, invalid_module,
};

impl AutoPlacement {
    /// Builds the deterministic local configuration used by `polytime auto`.
    pub fn local(workload: Workload) -> Result<Self> {
        Self::local_requiring_region_telemetry(workload, true)
    }

    /// Builds the local configuration with the telemetry requirement named.
    ///
    /// Passing `false` lets a lane be placed on before it has reported region
    /// telemetry, which is the behaviour an engine compared against one that
    /// compiles unconditionally has to be given.
    pub fn local_requiring_region_telemetry(
        workload: Workload,
        region_telemetry: bool,
    ) -> Result<Self> {
        let board = ::polytime_compiler::emit::FpgaBoard::from_target(
            super::AUTO_FPGA_TARGET,
        )
        .ok_or_else(invalid_module)?;
        Self::new_requiring_region_telemetry(board, workload, region_telemetry)
    }

    /// Builds one configuration around an explicit board clock contract.
    pub fn new(
        board: ::polytime_compiler::emit::FpgaBoard,
        workload: Workload,
    ) -> Result<Self> {
        Self::new_requiring_region_telemetry(board, workload, true)
    }

    /// Builds one board configuration with the telemetry requirement named.
    pub fn new_requiring_region_telemetry(
        board: ::polytime_compiler::emit::FpgaBoard,
        workload: Workload,
        region_telemetry: bool,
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
            .requiring_region_telemetry_when(region_telemetry),
        );
        model.insert(local_target_cost(Target::Ebpf, PAPER_OFFLOAD_ELAPSED_NS));
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::EbpfKernel,
                local_target_cost(Target::Ebpf, PAPER_OFFLOAD_ELAPSED_NS),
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
            .requiring_region_telemetry_when(region_telemetry),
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
            .requiring_region_telemetry_when(region_telemetry),
        );
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::OtherDevice,
                local_target_cost(Target::Ebpf, PAPER_OFFLOAD_ELAPSED_NS),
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
            .requiring_region_telemetry_when(region_telemetry),
        );
        model.insert(local_target_cost(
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
            .requiring_region_telemetry_when(region_telemetry),
        );
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::VerilogDevice,
                local_target_cost(target.clone(), PAPER_OFFLOAD_ELAPSED_NS),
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
            .requiring_region_telemetry_when(region_telemetry),
        );
        // LANG rule 13: FPGA, DPU, GPU and CXL devices all arrive through the
        // same Kubernetes DRA claim, so each of their compiler targets is
        // modelled here or `polytime` could never place a claimed one. Their
        // terms are empty and telemetry-bound: no constant measured on
        // another lane is ever transplanted onto an accelerator.
        for accelerator in [
            Target::Cxl,
            Target::Cuda,
            Target::Dpa,
            Target::P4,
            Target::Ptx,
        ] {
            model.insert(exact_remote_region_target_cost(accelerator.clone()));
            model.insert_lane(
                LaneTargetCost::new(
                    ExecutionLane::OtherDevice,
                    exact_remote_region_target_cost(accelerator),
                    2,
                    "dra-accelerator-region-inclusive-v1",
                )
                .requiring_region_telemetry_when(region_telemetry),
            );
        }
        #[cfg(feature = "jit")]
        if let Some(architecture) =
            ::polytime_compiler::target::NativeArchitecture::current()
        {
            // The Cranelift lane is in-process, so it is the one lane whose
            // cost this host already knows without observing anything: no
            // link carries a region to it and no device generation can move
            // underneath it. Requiring region telemetry made it unreachable
            // instead of merely unpriced -- telemetry is published only for
            // regions a disposable query actually visits, so every region a
            // guest reaches only in its real workload stayed on the
            // reference-only internal-Wasm candidate forever. It is
            // registered unmeasured and ties with that candidate, which
            // `Target::preference` breaks toward native.
            let native = Target::Native(architecture);
            model.insert(local_target_cost(native.clone(), 0));
            model.insert_lane(LaneTargetCost::new(
                ExecutionLane::OtherDevice,
                local_target_cost(native, 0),
                1,
                "internal-cranelift-native",
            ));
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
    pub const fn board(&self) -> &::polytime_compiler::emit::FpgaBoard {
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
        module: &::polyasm::Module,
        cost: &C,
    ) -> ::polytime_compiler::Result<GuestPlacement>
    where
        C: Cost + ?Sized,
    {
        let artifact = ::polytime_compiler::module_artifact_id(module).ok_or(
            ::polytime_compiler::Error::new(
                ::polytime_compiler::ErrorKind::InvalidControlFlow,
            ),
        )?;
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

    /// Replaces the exact workload used by subsequent placement decisions.
    pub fn set_workload(&mut self, workload: Workload) -> Result<()> {
        if workload.queries == 0 {
            return Err(invalid_module());
        }
        self.workload = workload;
        Ok(())
    }

    /// Returns the workload used by every region cost comparison.
    #[inline]
    pub const fn workload(&self) -> Workload {
        self.workload
    }
}

/// Returns the declared identity of this runtime host.
///
/// The name is the host's own stable machine identity, kernel release,
/// architecture and raw-loader availability, joined verbatim. Absence is
/// authoritative: a caller must not publish measurements or claim a
/// generation-2 optimum when any stable component cannot be read or does not
/// fit one identity field.
pub fn local_host_identity() -> Option<ModuleId> {
    ::polyasm_format::polyasm_supported_host! { all()
        {
            let machine = crate::linux::read("/etc/machine-id").ok()?;
            let kernel = crate::linux::read("/proc/sys/kernel/osrelease").ok()?;
            let mut identity = String::from("polytime-host-v4.");
            identity.push_str(NativeArchitecture::current()?.cranelift_name());
            for field in [machine.as_slice(), kernel.as_slice()] {
                let field = ::core::str::from_utf8(field).ok()?.trim();
                if field.is_empty() {
                    return None;
                }
                identity.push('.');
                identity.push_str(field);
            }
            identity.push_str(
                if crate::EbpfUserSpaceExecutor::kernel_loader_identity()
                    .is_some()
                {
                    ".bpf"
                } else {
                    ".nobpf"
                },
            );
            ModuleId::new(&identity)
        }
    }
    ::polyasm_format::polyasm_supported_host! { not() { None } }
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
/// The configured transfer is therefore left local/zero, exactly as it is for
/// every other unmeasured boundary in this model.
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
