extern crate alloc;

use alloc::{boxed::Box, string::String, vec::Vec};

use polytime_compiler::{
    CandidateAvailabilityReason, ExecutionLane, ModuleId, Region,
    emit::{FpgaBoard, VerilogEmitter},
    target::Target,
};

#[cfg(feature = "compiler-cranelift")]
use crate::NativeRegionExecutor;
use crate::{
    DevicePreparation, EbpfUserSpaceExecutor, Error, ErrorKind, ExecutionScope,
    FallbackEngine, PreparedDeviceRuntime, RegionContext, RegionExecutor,
    RegionFailurePolicy, Result, Value, VerilogEmulator,
    hybrid::{ExecutionIdentity, validate_outputs},
};

use crate::auto::{
    AUTO_VERILOG_EMULATOR_DEVICE, BackendExecution, Tier1RegionExecutor,
    invalid_module, unsupported,
};

impl Tier1RegionExecutor {
    /// Creates empty target caches for one board-specific placement scope.
    #[inline]
    pub const fn new(board: FpgaBoard) -> Self {
        Self {
            committed_devices: Vec::new(),
            devices: Vec::new(),
            ebpf: EbpfUserSpaceExecutor::new(),
            ebpf_checkpoint: None,
            events: Vec::new(),
            identity: None,
            updating: false,
            #[cfg(feature = "compiler-cranelift")]
            native: NativeRegionExecutor::new(),
            #[cfg(feature = "compiler-cranelift")]
            native_checkpoint: None,
            transactional_devices: Vec::new(),
            staged_devices: None,
            verilog: VerilogEmulator::new(board),
        }
    }

    fn begin_transaction(&mut self, selected: Option<&[Region]>) -> Result<()> {
        if self.updating {
            return Err(invalid_module());
        }
        for device in &self.committed_devices {
            let runtime = self
                .devices
                .iter()
                .find(|runtime| runtime.device_id() == device)
                .ok_or_else(invalid_module)?;
            if !runtime.supports_plan_transactions() {
                return Err(invalid_module());
            }
        }
        self.ebpf_checkpoint = Some(self.ebpf.cache_checkpoint());
        #[cfg(feature = "compiler-cranelift")]
        {
            self.native_checkpoint = Some(self.native.cache_checkpoint());
        }
        self.transactional_devices.clear();
        self.staged_devices = None;
        for index in 0..self.devices.len() {
            if !self.devices[index].supports_plan_transactions()
                || selected.is_some_and(|regions| {
                    !self
                        .committed_devices
                        .iter()
                        .any(|device| device == self.devices[index].device_id())
                        && !regions.iter().any(|region| {
                            region.placement().device.as_deref()
                                == Some(self.devices[index].device_id())
                                && region
                                    .placement()
                                    .activation
                                    .runtime_fingerprint
                                    == Some(
                                        self.devices[index]
                                            .runtime_fingerprint(),
                                    )
                                && self.devices[index]
                                    .supports(&region.placement().target)
                        })
                })
            {
                continue;
            }
            if let Err(error) = self.devices[index].begin_plan_update() {
                // A failed begin is not allowed to leave tentative device
                // state behind. Roll back the failing runtime as well as
                // every runtime whose begin already succeeded.
                self.devices[index].rollback_plan_update();
                for &begun in self.transactional_devices.iter().rev() {
                    self.devices[begun].rollback_plan_update();
                }
                self.transactional_devices.clear();
                self.ebpf_checkpoint = None;
                self.staged_devices = None;
                #[cfg(feature = "compiler-cranelift")]
                {
                    self.native_checkpoint = None;
                }
                return Err(error);
            }
            self.transactional_devices.push(index);
        }
        self.updating = true;
        Ok(())
    }

    fn device_runtime(
        &self,
        device_id: &str,
        target: &Target,
        runtime_fingerprint: Option<ModuleId>,
    ) -> Option<&dyn PreparedDeviceRuntime> {
        let runtime_fingerprint = runtime_fingerprint
            .filter(|fingerprint| *fingerprint != ModuleId::NONE)?;
        self.devices
            .iter()
            .find(|runtime| {
                runtime.device_id() == device_id
                    && runtime.runtime_fingerprint() == runtime_fingerprint
                    && runtime.supports(target)
            })
            .map(Box::as_ref)
    }

    fn device_runtime_index(
        &self,
        device_id: &str,
        target: &Target,
        runtime_fingerprint: Option<ModuleId>,
    ) -> Option<usize> {
        let runtime_fingerprint = runtime_fingerprint
            .filter(|fingerprint| *fingerprint != ModuleId::NONE)?;
        self.devices.iter().position(|runtime| {
            runtime.device_id() == device_id
                && runtime.runtime_fingerprint() == runtime_fingerprint
                && runtime.supports(target)
        })
    }

    /// Returns every attempted target execution in invocation order.
    #[inline]
    pub fn events(&self) -> &[BackendExecution] {
        &self.events
    }

    /// Registers one statically linked runtime for a prepared DRA device.
    ///
    /// IDs are unique and must equal the opaque identity selected by the
    /// placement inventory. Dynamic libraries are neither loaded nor needed.
    pub fn register_device_runtime<R>(&mut self, runtime: R) -> Result<()>
    where
        R: PreparedDeviceRuntime + 'static,
    {
        if runtime.device_id().is_empty()
            || runtime.runtime_fingerprint() == ModuleId::NONE
            || self
                .devices
                .iter()
                .any(|registered| registered.device_id() == runtime.device_id())
        {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                u32::MAX,
                u32::MAX,
            ));
        }
        self.devices.push(Box::new(runtime));
        self.devices
            .sort_by(|lhs, rhs| lhs.device_id().cmp(rhs.device_id()));
        Ok(())
    }

    /// Returns the number of registered prepared-device runtimes.
    #[inline]
    pub fn registered_device_runtimes(&self) -> usize {
        self.devices.len()
    }
}

impl RegionExecutor for Tier1RegionExecutor {
    #[inline]
    fn begin_plan_update(&mut self) -> Result<()> {
        self.begin_transaction(None)
    }

    #[inline]
    fn begin_plan_update_for(&mut self, regions: &[Region]) -> Result<()> {
        self.begin_transaction(Some(regions))
    }

    fn commit_plan_update(&mut self) {
        if !self.updating {
            return;
        }
        self.ebpf.commit_plan_update();
        #[cfg(feature = "compiler-cranelift")]
        self.native.commit_plan_update();
        for &runtime in &self.transactional_devices {
            self.devices[runtime].commit_plan_update();
        }
        if let Some(staged) = self.staged_devices.take() {
            self.committed_devices = staged;
        }
        self.transactional_devices.clear();
        self.ebpf_checkpoint = None;
        #[cfg(feature = "compiler-cranelift")]
        {
            self.native_checkpoint = None;
        }
        self.updating = false;
    }

    fn rollback_plan_update(&mut self) {
        for &runtime in &self.transactional_devices {
            self.devices[runtime].rollback_plan_update();
        }
        self.ebpf.rollback_plan_update();
        if let Some(checkpoint) = self.ebpf_checkpoint.take() {
            let _ = self.ebpf.rollback_cache(checkpoint);
        }
        #[cfg(feature = "compiler-cranelift")]
        {
            self.native.rollback_plan_update();
            if let Some(checkpoint) = self.native_checkpoint.take() {
                let _ = self.native.rollback_cache(checkpoint);
            }
        }
        self.transactional_devices.clear();
        self.staged_devices = None;
        self.updating = false;
    }

    fn retain_plan_regions(&mut self, regions: &[Region]) -> Result<()> {
        self.ebpf.retain_plan_regions(regions)?;
        #[cfg(feature = "compiler-cranelift")]
        self.native.retain_plan_regions(regions)?;
        let mut staged_devices = Vec::new();
        for &runtime in &self.transactional_devices {
            let device = String::from(self.devices[runtime].device_id());
            let active = regions
                .iter()
                .filter(|region| {
                    region.placement().device.as_deref()
                        == Some(device.as_str())
                        && region.placement().activation.runtime_fingerprint
                            == Some(self.devices[runtime].runtime_fingerprint())
                })
                .cloned()
                .collect::<Vec<_>>();
            self.devices[runtime].retain_plan_regions(&active)?;
            if !active.is_empty() {
                staged_devices.push(device);
            }
        }
        staged_devices.sort();
        self.staged_devices = Some(staged_devices);
        Ok(())
    }

    fn probe_candidate(
        &self,
        scope: ExecutionScope,
        region: &Region,
    ) -> CandidateAvailabilityReason {
        match &region.placement().target {
            Target::Wasm => CandidateAvailabilityReason::InternalWasm,
            // Emission alone is not kernel verifier/privilege readiness. The
            // raw loader must be usable, and generation-2 plans must bind the
            // exact loader implementation selected by placement.
            Target::Ebpf | Target::Xdp
                if scope == ExecutionScope::LinuxKernel =>
            {
                let available_fingerprint =
                    EbpfUserSpaceExecutor::kernel_loader_fingerprint();
                let identity_matches = region
                    .placement()
                    .activation
                    .runtime_generation
                    < 2
                    || available_fingerprint
                        == region.placement().activation.runtime_fingerprint;
                if self.ebpf.kernel_loader_compiled()
                    && available_fingerprint.is_some()
                    && identity_matches
                {
                    // The eBPF lane owns loader and ABI admission; a second
                    // copy here would offer a region it cannot enter.
                    self.ebpf.probe_candidate(scope, region)
                } else {
                    CandidateAvailabilityReason::PrepareRejected
                }
            }
            Target::Ebpf if scope == ExecutionScope::UserSpace => {
                CandidateAvailabilityReason::Ready
            }
            Target::Verilog(board)
                if scope == ExecutionScope::Device
                    && region.placement().lane
                        == ExecutionLane::VerilogEmulator
                    && board == self.verilog.board().target()
                    && region.placement().device.as_deref()
                        == Some(AUTO_VERILOG_EMULATOR_DEVICE) =>
            {
                CandidateAvailabilityReason::Ready
            }
            target if scope == ExecutionScope::Device => {
                let Some(device) = region.placement().device.as_deref() else {
                    return CandidateAvailabilityReason::MissingRuntime;
                };
                let Some(runtime) = self.device_runtime(
                    device,
                    target,
                    region.placement().activation.runtime_fingerprint,
                ) else {
                    return CandidateAvailabilityReason::MissingRuntime;
                };
                if runtime.supports_plan_transactions() {
                    CandidateAvailabilityReason::Ready
                } else {
                    CandidateAvailabilityReason::NonTransactionalRuntime
                }
            }
            // The native lane owns its own architecture and ABI admission;
            // a second copy here would offer a region it cannot enter.
            #[cfg(feature = "compiler-cranelift")]
            Target::Native(_) if scope == ExecutionScope::Native => {
                self.native.probe_candidate(scope, region)
            }
            _ => CandidateAvailabilityReason::PrepareRejected,
        }
    }

    fn prepare(
        &mut self,
        function: u32,
        scope: ExecutionScope,
        region: &Region,
        memory_pages: u32,
    ) -> Result<bool> {
        let target = region.placement().target.clone();
        match &target {
            Target::Ebpf | Target::Xdp if scope != ExecutionScope::Device => {
                self.ebpf.prepare(function, scope, region, memory_pages)
            }
            Target::Verilog(board)
                if scope == ExecutionScope::Device
                    && region.placement().lane
                        == ExecutionLane::VerilogEmulator
                    && board == self.verilog.board().target()
                    && region.placement().device.as_deref()
                        == Some(AUTO_VERILOG_EMULATOR_DEVICE) =>
            {
                Ok(VerilogEmitter::new(*self.verilog.board())
                    .emit(region.function())
                    .is_ok())
            }
            target if scope == ExecutionScope::Device => {
                let Some(index) =
                    region.placement().device.as_deref().and_then(|device| {
                        self.device_runtime_index(
                            device,
                            target,
                            region.placement().activation.runtime_fingerprint,
                        )
                    })
                else {
                    return Ok(false);
                };
                if !self.transactional_devices.contains(&index) {
                    return Ok(false);
                }
                self.devices[index]
                    .prepare(target, region)
                    .map(|prepared| prepared == DevicePreparation::Ready)
            }
            #[cfg(feature = "compiler-cranelift")]
            Target::Native(_) => {
                self.native.prepare(function, scope, region, memory_pages)
            }
            _ => Ok(false),
        }
    }

    fn candidate_unavailable_reason(
        &self,
        scope: ExecutionScope,
        region: &Region,
    ) -> CandidateAvailabilityReason {
        if scope != ExecutionScope::Device {
            return CandidateAvailabilityReason::PrepareRejected;
        }
        let target = &region.placement().target;
        let Some(device) = region.placement().device.as_deref() else {
            return CandidateAvailabilityReason::MissingRuntime;
        };
        if device == AUTO_VERILOG_EMULATOR_DEVICE
            && region.placement().lane == ExecutionLane::VerilogEmulator
        {
            return CandidateAvailabilityReason::PrepareRejected;
        }
        let Some(index) = self.device_runtime_index(
            device,
            target,
            region.placement().activation.runtime_fingerprint,
        ) else {
            return CandidateAvailabilityReason::MissingRuntime;
        };
        if !self.devices[index].supports_plan_transactions()
            || !self.transactional_devices.contains(&index)
        {
            CandidateAvailabilityReason::NonTransactionalRuntime
        } else {
            CandidateAvailabilityReason::PrepareRejected
        }
    }

    #[inline]
    fn set_execution_identity(&mut self, identity: ExecutionIdentity) {
        if identity.invocation_id == 0
            || identity.plan_epoch == 0
            || self.identity.is_some()
        {
            self.identity = None;
        } else {
            self.identity = Some(identity);
        }
    }

    fn observe_wasm(
        &mut self,
        function: u32,
        _name: &str,
        block: u32,
        completed: bool,
        fallback_engine: FallbackEngine,
        activation: &::polytime_compiler::ActivationIdentity,
    ) -> Result<()> {
        let identity = self.identity.take().ok_or_else(invalid_module)?;
        self.events.push(BackendExecution {
            activation: activation.clone(),
            block,
            completed,
            cycles: None,
            device: None,
            fallback_engine: Some(fallback_engine),
            function_index: function,
            identity,
            scope: ExecutionScope::UserSpace,
            target: Target::Wasm,
        });
        Ok(())
    }

    fn failure_policy(
        &self,
        scope: ExecutionScope,
        region: &Region,
    ) -> RegionFailurePolicy {
        match &region.placement().target {
            Target::Ebpf | Target::Xdp if scope != ExecutionScope::Device => {
                self.ebpf.failure_policy(scope, region)
            }
            Target::Verilog(board)
                if scope == ExecutionScope::Device
                    && region.placement().lane
                        == ExecutionLane::VerilogEmulator
                    && board == self.verilog.board().target()
                    && region.placement().device.as_deref()
                        == Some(AUTO_VERILOG_EMULATOR_DEVICE) =>
            {
                RegionFailurePolicy::for_function(region.function())
            }
            target if scope == ExecutionScope::Device => region
                .placement()
                .device
                .as_deref()
                .and_then(|device| {
                    self.device_runtime(
                        device,
                        target,
                        region.placement().activation.runtime_fingerprint,
                    )
                })
                .map_or(RegionFailurePolicy::Fallback, |runtime| {
                    runtime.failure_policy(region)
                }),
            #[cfg(feature = "compiler-cranelift")]
            Target::Native(_) => self.native.failure_policy(scope, region),
            _ => RegionFailurePolicy::Fallback,
        }
    }

    fn invoke(
        &mut self,
        scope: ExecutionScope,
        region: &Region,
        inputs: &[Value],
        context: RegionContext<'_>,
        out: &mut [Value],
    ) -> Result<usize> {
        let function_index = context.function;
        let identity = self.identity.take().ok_or_else(invalid_module)?;
        let target = region.placement().target.clone();
        let device = region.placement().device.clone();
        let (cycles, output) = match &target {
            Target::Ebpf | Target::Xdp if scope != ExecutionScope::Device => {
                (None, self.ebpf.invoke(scope, region, inputs, context, out))
            }
            Target::Verilog(board)
                if scope == ExecutionScope::Device
                    && region.placement().lane
                        == ExecutionLane::VerilogEmulator
                    && board == self.verilog.board().target()
                    && region.placement().device.as_deref()
                        == Some(AUTO_VERILOG_EMULATOR_DEVICE) =>
            {
                match self.verilog.execute(
                    region.function(),
                    inputs,
                    context.memory,
                ) {
                    Ok(execution) => {
                        let cycles = execution.cycles();
                        let values = execution.into_outputs();
                        (
                            Some(cycles),
                            crate::hybrid::place_outputs(
                                &values,
                                out,
                                region.block(),
                            ),
                        )
                    }
                    Err(error) => (None, Err(error)),
                }
            }
            target if scope == ExecutionScope::Device => {
                let runtime = device.as_deref().and_then(|device| {
                    self.device_runtime_index(
                        device,
                        target,
                        region.placement().activation.runtime_fingerprint,
                    )
                });
                match runtime {
                    Some(index) => match self.devices[index]
                        .invoke(target, region, inputs, context)
                    {
                        Ok(execution) => {
                            let cycles = execution.cycles();
                            let values = execution.into_outputs();
                            (
                                cycles,
                                crate::hybrid::place_outputs(
                                    &values,
                                    out,
                                    region.block(),
                                ),
                            )
                        }
                        Err(error) => (None, Err(error)),
                    },
                    None => (None, Err(unsupported(region.block()))),
                }
            }
            #[cfg(feature = "compiler-cranelift")]
            Target::Native(_) => {
                (
                    None,
                    self.native.invoke(scope, region, inputs, context, out),
                )
            }
            _ => (None, Err(unsupported(region.block()))),
        };
        let output = output.and_then(|count| {
            validate_outputs(region, &out[..count]).map(|()| count)
        });
        self.events.push(BackendExecution {
            activation: region.placement().activation.clone(),
            block: region.block(),
            completed: output.is_ok(),
            cycles,
            device,
            fallback_engine: None,
            function_index,
            identity,
            scope,
            target,
        });
        output
    }
}
