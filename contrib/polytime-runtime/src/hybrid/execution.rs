extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{string::String, vec, vec::Vec};

use polytime_compiler::{
    Region,
    graph::{
        Instruction as GraphInstruction, Module as GraphModule, Terminator,
    },
    target::Target,
};

use crate::{
    error::{Error, ErrorKind, Result},
    memory::GuestMemory,
    syscall::Host,
    value::Value,
    wasm,
};

use crate::hybrid::{
    ExecutionIdentity, ExecutionScope, ExecutionStats, FallbackEngine,
    HybridExecutor, RegionContext, RegionExecution, RegionExecutor,
    RegionFailurePolicy, RegionRoute, execution_scope, invalid_module,
    validate_outputs,
};

/// The widest argument, result, or live-value vector one boundary carries.
pub(crate) const MAX_BOUNDARY_VALUES: usize = 64;

pub(crate) const BOUNDARY_ZERO: Value =
    Value::from_bits(::polyasm::ValueType::U64, 0);

macro_rules! push_execution {
    ($executor:expr, $execution:expr) => {
        if $executor.execution_evidence {
            $executor.executions.push($execution);
        }
    };
}

impl<H, M, R> HybridExecutor<H, M, R>
where
    H: Host,
    M: GuestMemory,
    R: RegionExecutor,
{
    /// Invokes the planned entry function and merges every region output.
    #[inline]
    pub fn invoke_entry(
        &mut self,
        args: &[Value],
        out: &mut [Value],
    ) -> Result<usize> {
        let entry = self.graph.entry.ok_or_else(invalid_module)?;
        self.invoke(entry, args, out)
    }

    #[cfg(test)]
    pub(crate) fn invoke_entry_owned(
        &mut self,
        args: &[Value],
    ) -> Result<Vec<Value>> {
        let mut out = [BOUNDARY_ZERO; MAX_BOUNDARY_VALUES];
        let count = self.invoke_entry(args, &mut out)?;
        Ok(out[..count].to_vec())
    }

    #[cfg(test)]
    pub(crate) fn invoke_owned(
        &mut self,
        function: u32,
        args: &[Value],
    ) -> Result<Vec<Value>> {
        let mut out = [BOUNDARY_ZERO; MAX_BOUNDARY_VALUES];
        let count = self.invoke(function, args, &mut out)?;
        Ok(out[..count].to_vec())
    }

    #[cfg(test)]
    pub(crate) fn invoke_wasm_entry_owned(
        &mut self,
        args: &[Value],
    ) -> Result<Vec<Value>> {
        let mut out = [BOUNDARY_ZERO; MAX_BOUNDARY_VALUES];
        let count = self.invoke_wasm_entry(args, &mut out)?;
        Ok(out[..count].to_vec())
    }

    /// Invokes one function through its graph-unit placement plan.
    #[inline]
    pub fn invoke(
        &mut self,
        function: u32,
        args: &[Value],
        out: &mut [Value],
    ) -> Result<usize> {
        self.invoke_into(function, args, out)
    }

    /// Invokes one function, writing its results into a caller-owned slice.
    pub(crate) fn invoke_into(
        &mut self,
        function: u32,
        args: &[Value],
        out: &mut [Value],
    ) -> Result<usize> {
        self.ensure_function_demanded(function)?;
        self.begin_invocation()?;
        self.executions.clear();
        self.last_invocation_complete = false;
        self.last_invocation_function = Some(function);
        self.last_invocation_regions_complete = true;
        self.last_stats = ExecutionStats::default();
        self.validate_memory(function, 0)?;
        let result = if self.requires_source_call_execution(function)? {
            self.execute_source_wasm(function, args, out)
        } else {
            let mut fuel = self.limits.fuel;
            self.execute(function, args, 0, &mut fuel, out)
        };
        let validation = self.validate_memory(function, 0);
        if result.is_ok() && validation.is_ok() {
            self.last_invocation_complete = true;
        }
        validation?;
        result
    }

    /// Invokes one function through its graph plan using canonical ABI bits.
    ///
    /// This is the fixed-memory bridge used by the numeric work-lifecycle
    /// table. The domain function record and its PolyASM fallback have the same
    /// execution-authoritative index, so no symbol lookup or dynamic ABI is
    /// introduced at the boundary.
    pub(crate) fn invoke_record(
        &mut self,
        function: u32,
        args: &[u64],
    ) -> Result<u64> {
        let source = self
            .graph
            .functions
            .get(function as usize)
            .ok_or_else(invalid_module)?;
        if args.len() != source.signature.params.len()
            || source.signature.returns.len() > 1
        {
            return Err(Error::new(ErrorKind::InvalidArgument, function, 0));
        }
        if args.len() > MAX_BOUNDARY_VALUES {
            return Err(Error::new(ErrorKind::InvalidArgument, function, 0));
        }
        let mut values = [BOUNDARY_ZERO; MAX_BOUNDARY_VALUES];
        for (slot, (bits, ty)) in values[..args.len()]
            .iter_mut()
            .zip(args.iter().copied().zip(&source.signature.params))
        {
            *slot = Value::from_bits(wasm::value_type(*ty), bits);
        }
        let mut out = [BOUNDARY_ZERO; MAX_BOUNDARY_VALUES];
        let count =
            self.invoke_into(function, &values[..args.len()], &mut out)?;
        match &out[..count] {
            [] => Ok(0),
            [value] => Ok(value.bits()),
            _ => Err(invalid_module()),
        }
    }

    /// Invokes one retained portable record outside the committed graph plan.
    ///
    /// This is reserved for best-effort cancellation cleanup whose function is
    /// intentionally absent from successful-query demand and evidence. The
    /// caller must enforce the cleanup cardinality independently.
    pub(crate) fn invoke_portable_record(
        &mut self,
        function: u32,
        args: &[u64],
    ) -> Result<u64> {
        let source = self
            .graph
            .functions
            .get(function as usize)
            .ok_or_else(invalid_module)?;
        if args.len() != source.signature.params.len()
            || source.signature.returns.len() > 1
        {
            return Err(Error::new(ErrorKind::InvalidArgument, function, 0));
        }
        self.validate_memory(function, 0)?;
        let portable = self.portable.as_ref().ok_or_else(invalid_module)?;
        let result = portable.invoke_domain_record(
            &mut self.memory,
            &mut self.host,
            function,
            args,
            self.limits,
            &mut self.portable_host_validated,
        );
        let validation = self.validate_memory(function, 0);
        validation?;
        result.map(|(bits, _)| bits)
    }

    /// Runs one graph function, lending it pooled frame and visit buffers.
    ///
    /// The register frame and the per-block visit counters are shaped by the
    /// callee and are dead once it returns, so they are borrowed from a pool
    /// that grows to the deepest reached call rather than heap-allocated on
    /// every entry. Recursion nests the borrows, so one pool slot per live
    /// frame is enough.
    fn execute(
        &mut self,
        function: u32,
        args: &[Value],
        depth: u32,
        fuel: &mut u64,
        out: &mut [Value],
    ) -> Result<usize> {
        let mut frame = self.frame_pool.pop().unwrap_or_default();
        let mut visits = self.visit_pool.pop().unwrap_or_default();
        let result = self.execute_frame(
            function,
            args,
            depth,
            fuel,
            &mut frame,
            &mut visits,
            out,
        );
        frame.clear();
        visits.clear();
        self.frame_pool.push(frame);
        self.visit_pool.push(visits);
        result
    }

    fn execute_frame(
        &mut self,
        function: u32,
        args: &[Value],
        depth: u32,
        fuel: &mut u64,
        frame: &mut Vec<Value>,
        visits: &mut Vec<u64>,
        out: &mut [Value],
    ) -> Result<usize> {
        if depth >= self.limits.call_depth {
            return Err(Error::new(ErrorKind::CallDepthExceeded, function, 0));
        }
        {
            let source = self
                .graph
                .functions
                .get(function as usize)
                .ok_or_else(invalid_module)?;
            if args.len() != source.signature.params.len()
                || args
                    .iter()
                    .zip(&source.signature.params)
                    .any(|(value, ty)| value.ty() != wasm::value_type(*ty))
            {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    function,
                    0,
                ));
            }
            frame.extend(
                source
                    .registers
                    .iter()
                    .copied()
                    .map(wasm::value_type)
                    .map(Value::zero),
            );
        }
        frame[..args.len()].copy_from_slice(args);
        let frame = &mut frame[..];
        let mut block = self.plans[function as usize].graph.entry();
        visits.resize(
            self.graph.functions[function as usize].blocks.len(),
            0_u64,
        );
        loop {
            self.ensure_region_demanded(function, block)?;
            spend(fuel, function, block)?;
            let mut call_args = [0_u16; MAX_BOUNDARY_VALUES];
            let mut call_results = [0_u16; MAX_BOUNDARY_VALUES];
            let (call, empty, loop_bound, portable_record) = {
                let source_block = &self.graph.functions[function as usize]
                    .blocks[block as usize];
                let call = match source_block.instructions.as_slice() {
                    [
                        GraphInstruction::Call {
                            function,
                            args,
                            results,
                        },
                    ] => {
                        if args.len() > MAX_BOUNDARY_VALUES
                            || results.len() > MAX_BOUNDARY_VALUES
                        {
                            return Err(invalid_module());
                        }
                        call_args[..args.len()].copy_from_slice(args);
                        call_results[..results.len()].copy_from_slice(results);
                        Some((*function, args.len(), results.len()))
                    }
                    _ => None,
                };
                let portable_record = match &source_block.terminator {
                    Terminator::PortableFallback { record } => Some(*record),
                    _ => None,
                };
                (
                    call,
                    source_block.instructions.is_empty(),
                    source_block.loop_bound,
                    portable_record,
                )
            };
            record_visit(&mut visits[block as usize], function, block)?;
            if loop_bound.is_some_and(|bound| visits[block as usize] > bound) {
                return Err(Error::new(
                    ErrorKind::FuelExhausted,
                    function,
                    block,
                ));
            }
            let identity = self.execution_identity(function, block)?;
            if self.measures_region(function, block)
                && let Some((region, inputs)) =
                    self.measured_inputs(function, block, &frame)?
            {
                self.measure_region(function, &region, &inputs)?;
            }
            if let Some(record) = portable_record {
                let selected = crate::hybrid::slot_of(
                    &self.preparation_slots,
                    function,
                    block,
                )
                .ok_or_else(invalid_module)?;
                let count = self.graph.functions[function as usize]
                    .signature
                    .params
                    .len();
                if count > MAX_BOUNDARY_VALUES {
                    return Err(invalid_module());
                }
                let mut arguments = [0_u64; MAX_BOUNDARY_VALUES];
                for (slot, value) in
                    arguments[..count].iter_mut().zip(&frame[..count])
                {
                    *slot = value.bits();
                }
                let arguments = &arguments[..count];
                let result = match self.graph.functions[function as usize]
                    .signature
                    .returns
                    .as_slice()
                {
                    [] => None,
                    [ty] => Some(wasm::value_type(*ty)),
                    _ => return Err(invalid_module()),
                };
                #[cfg(not(feature = "runtime-jit"))]
                let portable =
                    self.portable.as_ref().ok_or_else(invalid_module)?;
                // The flag is carried, never re-derived: `fuel` here is
                // this invocation's remainder, and a lane that read the
                // number would meter a guest the engine configured not to.
                let limits = Limits {
                    call_depth: self.limits.call_depth - depth - 1,
                    fuel: *fuel,
                    metered: self.limits.metered,
                };
                let clock = self
                    .measurement
                    .is_some()
                    .then(|| self.measurement_clock())
                    .transpose()?;
                let started = clock.map(|clock| clock()).transpose()?;
                #[cfg(feature = "runtime-jit")]
                let invocation = match self.dispatch_fallback(record, arguments)
                {
                    Some(invocation) => invocation,
                    None => {
                        let portable = self
                            .portable
                            .as_ref()
                            .ok_or_else(invalid_module)?;
                        portable.invoke_domain_record(
                            &mut self.memory,
                            &mut self.host,
                            record,
                            arguments,
                            &mut self.portable_host_validated,
                        )
                    }
                };
                #[cfg(not(feature = "runtime-jit"))]
                let invocation = portable.invoke_domain_record(
                    &mut self.memory,
                    &mut self.host,
                    record,
                    arguments,
                    &mut self.portable_host_validated,
                );
                self.regions.set_execution_identity(identity);
                let activation = &self
                    .preparations
                    .get(selected)
                    .ok_or_else(invalid_module)?
                    .activation;
                let name = &self.graph.functions[function as usize].name;
                self.regions.observe_wasm(
                    function,
                    name,
                    block,
                    invocation.is_ok(),
                    FallbackEngine::PolytimeMachine,
                    activation,
                )?;
                if let (Some(clock), Some(started)) = (clock, started) {
                    let finished = clock()?;
                    self.measure_dispatch(
                        function,
                        block,
                        finished.saturating_sub(started),
                    )?;
                }
                if self.execution_evidence {
                    let preparation = self
                        .preparations
                        .get(selected)
                        .ok_or_else(invalid_module)?;
                    let execution = RegionExecution {
                        activation: preparation.activation.clone(),
                        block,
                        device: preparation.device.clone(),
                        fallback_completed: invocation.is_ok(),
                        fallback_engine: Some(FallbackEngine::PolytimeMachine),
                        function,
                        identity,
                        offload_attempted: false,
                        offload_completed: false,
                        prepared: true,
                        route: RegionRoute::Backend,
                        scope: preparation.scope,
                        target: preparation.target.clone(),
                    };
                    self.executions.push(execution);
                }
                let (bits, remaining) = invocation?;
                *fuel = remaining;
                self.last_stats.fallback_regions =
                    self.last_stats.fallback_regions.saturating_add(1);
                self.last_stats.regions =
                    self.last_stats.regions.saturating_add(1);
                let Some(ty) = result else {
                    return Ok(0);
                };
                let Some(slot) = out.first_mut() else {
                    return Err(invalid_module());
                };
                *slot = Value::from_bits(ty, bits);
                return Ok(1);
            }
            if empty {
                self.push_dispatch_execution(
                    function,
                    block,
                    identity,
                    DispatchRoute::Control,
                )?;
                self.last_stats.control_dispatches =
                    self.last_stats.control_dispatches.saturating_add(1);
                self.last_stats.regions =
                    self.last_stats.regions.saturating_add(1);
                match self.next_block(function, block, frame, out)? {
                    ExecutionFlow::Continue(target) => block = target,
                    ExecutionFlow::Return(count) => return Ok(count),
                }
                continue;
            }
            if let Some((callee, input_count, result_count)) = call {
                let input_registers = &call_args[..input_count];
                let results = &call_results[..result_count];
                let mut inputs = [BOUNDARY_ZERO; MAX_BOUNDARY_VALUES];
                for (slot, &register) in
                    inputs[..input_count].iter_mut().zip(input_registers)
                {
                    *slot = frame[register as usize];
                }
                let inputs = &inputs[..input_count];
                let clock = self
                    .measurement
                    .is_some()
                    .then(|| self.measurement_clock())
                    .transpose()?;
                let started = clock.map(|clock| clock()).transpose()?;
                let mut returned = [BOUNDARY_ZERO; MAX_BOUNDARY_VALUES];
                let produced = self.execute(
                    callee,
                    inputs,
                    depth.saturating_add(1),
                    fuel,
                    &mut returned,
                )?;
                let outputs = &returned[..produced];
                if let (Some(clock), Some(started)) = (clock, started) {
                    let finished = clock()?;
                    self.measure_dispatch(
                        function,
                        block,
                        finished.saturating_sub(started),
                    )?;
                }
                if outputs.len() != results.len()
                    || results.iter().zip(outputs).any(|(&register, value)| {
                        frame[register as usize].ty() != value.ty()
                    })
                {
                    return Err(Error::new(
                        ErrorKind::InvalidModule,
                        function,
                        block,
                    ));
                }
                for (&register, value) in results.iter().zip(outputs) {
                    frame[register as usize] = *value;
                }
                self.push_dispatch_execution(
                    function,
                    block,
                    identity,
                    DispatchRoute::Call,
                )?;
                self.last_stats.function_dispatches =
                    self.last_stats.function_dispatches.saturating_add(1);
                self.last_stats.regions =
                    self.last_stats.regions.saturating_add(1);
                match self.next_block(function, block, frame, out)? {
                    ExecutionFlow::Continue(target) => block = target,
                    ExecutionFlow::Return(count) => return Ok(count),
                }
                continue;
            }
            let plan = &self.plans[function as usize];
            let region_index = plan
                .graph
                .regions()
                .binary_search_by_key(&block, Region::block)
                .map_err(|_| invalid_module())?;
            let region = &plan.graph.regions()[region_index];
            let input_count = region.inputs().len();
            if input_count > MAX_BOUNDARY_VALUES {
                return Err(invalid_module());
            }
            let mut staged = [BOUNDARY_ZERO; MAX_BOUNDARY_VALUES];
            for (slot, &register) in
                staged[..input_count].iter_mut().zip(region.inputs())
            {
                *slot = frame[register as usize];
            }
            let inputs = &staged[..input_count];
            let mut region_values = [BOUNDARY_ZERO; MAX_BOUNDARY_VALUES];
            let outputs = if region.placement().target == Target::Wasm {
                self.last_stats.fallback_regions += 1;
                let fallback = plan.fallbacks[region_index]
                    .as_ref()
                    .ok_or_else(invalid_module)?;
                let output = fallback.invoke_with_fuel(
                    fallback.entry(),
                    inputs,
                    &mut self.memory,
                    &mut self.host,
                    self.limits,
                    fuel,
                );
                self.regions.set_execution_identity(identity);
                self.regions.observe_wasm(
                    function,
                    &region.function().name,
                    block,
                    output.is_ok(),
                    FallbackEngine::InternalWasm,
                    &region.placement().activation,
                )?;
                push_execution!(
                    self,
                    RegionExecution {
                        activation: region.placement().activation.clone(),
                        block,
                        device: None,
                        fallback_completed: output.is_ok(),
                        fallback_engine: Some(FallbackEngine::InternalWasm),
                        function,
                        identity,
                        offload_attempted: false,
                        offload_completed: false,
                        prepared: true,
                        route: RegionRoute::Backend,
                        scope: Some(ExecutionScope::UserSpace),
                        target: Target::Wasm,
                    }
                );
                crate::hybrid::place_outputs(
                    &output?,
                    &mut region_values,
                    block,
                )?
            } else {
                let scope = execution_scope(region);
                let prepared = plan.prepared[region_index];
                if !prepared {
                    self.last_stats.fallback_regions += 1;
                    let fallback = plan.fallbacks[region_index]
                        .as_ref()
                        .ok_or_else(invalid_module)?;
                    let output = fallback.invoke_with_fuel(
                        fallback.entry(),
                        inputs,
                        &mut self.memory,
                        &mut self.host,
                        self.limits,
                        fuel,
                    );
                    self.regions.set_execution_identity(identity);
                    self.regions.observe_wasm(
                        function,
                        &region.function().name,
                        block,
                        output.is_ok(),
                        FallbackEngine::InternalWasm,
                        &region.placement().activation,
                    )?;
                    push_execution!(
                        self,
                        RegionExecution {
                            activation: region.placement().activation.clone(),
                            block,
                            device: region.placement().device.clone(),
                            fallback_completed: output.is_ok(),
                            fallback_engine: Some(FallbackEngine::InternalWasm),
                            function,
                            identity,
                            offload_attempted: false,
                            offload_completed: false,
                            prepared: false,
                            route: RegionRoute::Backend,
                            scope: Some(scope),
                            target: region.placement().target.clone(),
                        }
                    );
                    crate::hybrid::place_outputs(
                        &output?,
                        &mut region_values,
                        block,
                    )?
                } else {
                    self.last_stats.offload_attempts += 1;
                    let failure_policy =
                        self.regions.failure_policy(scope, region);
                    let rolled = match failure_policy {
                        RegionFailurePolicy::RollbackGuestMemory => {
                            fill_snapshot(
                                &self.memory,
                                &mut self.rollback_buffer,
                                function,
                                block,
                            )?;
                            self.last_stats.rollback_snapshots = self
                                .last_stats
                                .rollback_snapshots
                                .saturating_add(1);
                            self.last_stats.rollback_snapshot_bytes = self
                                .last_stats
                                .rollback_snapshot_bytes
                                .saturating_add(
                                    u64::try_from(self.rollback_buffer.len())
                                        .unwrap_or(u64::MAX),
                                );
                            true
                        }
                        RegionFailurePolicy::FailClosed
                        | RegionFailurePolicy::Fallback => false,
                    };
                    self.regions.set_execution_identity(identity);
                    let output = self.regions.invoke(
                        scope,
                        region,
                        &inputs,
                        RegionContext {
                            function,
                            host: &mut self.host,
                            memory: &mut self.memory,
                        },
                        &mut region_values,
                    );
                    match output.and_then(|count| {
                        validate_outputs(region, &region_values[..count])
                            .map(|()| count)
                    }) {
                        Ok(output) => {
                            self.last_stats.offloaded_regions += 1;
                            push_execution!(
                                self,
                                RegionExecution {
                                    activation: region
                                        .placement()
                                        .activation
                                        .clone(),
                                    block,
                                    device: region.placement().device.clone(),
                                    fallback_completed: false,
                                    fallback_engine: None,
                                    function,
                                    identity,
                                    offload_attempted: true,
                                    offload_completed: true,
                                    prepared: true,
                                    route: RegionRoute::Backend,
                                    scope: Some(scope),
                                    target: region.placement().target.clone(),
                                }
                            );
                            output
                        }
                        Err(error) => {
                            match failure_policy {
                                RegionFailurePolicy::FailClosed => {
                                    push_execution!(
                                        self,
                                        RegionExecution {
                                            activation: region
                                                .placement()
                                                .activation
                                                .clone(),
                                            block,
                                            device: region
                                                .placement()
                                                .device
                                                .clone(),
                                            fallback_completed: false,
                                            fallback_engine: None,
                                            function,
                                            identity,
                                            offload_attempted: true,
                                            offload_completed: false,
                                            prepared: true,
                                            route: RegionRoute::Backend,
                                            scope: Some(scope),
                                            target: region
                                                .placement()
                                                .target
                                                .clone(),
                                        }
                                    );
                                    return Err(error);
                                }
                                RegionFailurePolicy::Fallback => {}
                                RegionFailurePolicy::RollbackGuestMemory => {
                                    if !rolled {
                                        return Err(invalid_module());
                                    }
                                    let Self {
                                        memory,
                                        rollback_buffer,
                                        ..
                                    } = self;
                                    memory.as_mut_slice().copy_from_slice(
                                        rollback_buffer.as_slice(),
                                    );
                                }
                            }
                            self.last_stats.fallback_regions += 1;
                            let fallback = plan.fallbacks[region_index]
                                .as_ref()
                                .ok_or_else(invalid_module)?;
                            let output = fallback.invoke_with_fuel(
                                fallback.entry(),
                                &inputs,
                                &mut self.memory,
                                &mut self.host,
                                self.limits,
                                fuel,
                            );
                            self.regions.set_execution_identity(identity);
                            self.regions.observe_wasm(
                                function,
                                &region.function().name,
                                block,
                                output.is_ok(),
                                FallbackEngine::InternalWasm,
                                &region.placement().activation,
                            )?;
                            push_execution!(
                                self,
                                RegionExecution {
                                    activation: region
                                        .placement()
                                        .activation
                                        .clone(),
                                    block,
                                    device: region.placement().device.clone(),
                                    fallback_completed: output.is_ok(),
                                    fallback_engine: Some(
                                        FallbackEngine::InternalWasm,
                                    ),
                                    function,
                                    identity,
                                    offload_attempted: true,
                                    offload_completed: false,
                                    prepared: true,
                                    route: RegionRoute::Backend,
                                    scope: Some(scope),
                                    target: region.placement().target.clone(),
                                }
                            );
                            crate::hybrid::place_outputs(
                                &output?,
                                &mut region_values,
                                block,
                            )?
                        }
                    }
                }
            };
            for (&register, value) in region
                .outputs()
                .iter()
                .zip(region_values[..outputs].iter().copied())
            {
                frame[register as usize] = value;
            }
            self.last_stats.regions += 1;
            match self.next_block(function, block, frame, out)? {
                ExecutionFlow::Continue(target) => block = target,
                ExecutionFlow::Return(count) => return Ok(count),
            }
        }
    }

    fn next_block(
        &self,
        function: u32,
        block: u32,
        frame: &[Value],
        out: &mut [Value],
    ) -> Result<ExecutionFlow> {
        let terminator = &self
            .graph
            .functions
            .get(function as usize)
            .ok_or_else(invalid_module)?
            .blocks
            .get(block as usize)
            .ok_or_else(invalid_module)?
            .terminator;
        next(terminator, frame, out, function, block)
    }

    fn execute_source_wasm(
        &mut self,
        function: u32,
        args: &[Value],
        out: &mut [Value],
    ) -> Result<usize> {
        self.last_invocation_regions_complete = false;
        let (block, name, params, returns) = {
            let source = self
                .source_graph
                .functions
                .get(function as usize)
                .ok_or_else(invalid_module)?;
            (
                source.entry,
                source.name.clone(),
                source.signature.params.clone(),
                source.signature.returns.clone(),
            )
        };
        let identity = self.execution_identity(function, block)?;
        let (activation, selected_device, selected_scope, selected_target) =
            self.selected_region_identity(function, block)?;
        let (result, fallback_engine) = if let Some(portable) = &self.portable {
            if args.len() != params.len()
                || args
                    .iter()
                    .zip(&params)
                    .any(|(value, ty)| value.ty() != wasm::value_type(*ty))
            {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    function,
                    0,
                ));
            }
            if args.len() > MAX_BOUNDARY_VALUES {
                return Err(invalid_module());
            }
            let mut arguments = [0_u64; MAX_BOUNDARY_VALUES];
            for (slot, value) in arguments[..args.len()].iter_mut().zip(args) {
                *slot = value.bits();
            }
            let result = match returns.as_slice() {
                [] => None,
                [ty] => Some(wasm::value_type(*ty)),
                _ => return Err(invalid_module()),
            };
            let result = portable
                .invoke_domain_record(
                    &mut self.memory,
                    &mut self.host,
                    function,
                    &arguments[..args.len()],
                    self.limits,
                    &mut self.portable_host_validated,
                )
                .and_then(|(bits, _)| {
                    let Some(ty) = result else {
                        return Ok(0);
                    };
                    let Some(slot) = out.first_mut() else {
                        return Err(invalid_module());
                    };
                    *slot = Value::from_bits(ty, bits);
                    Ok(1)
                });
            (result, FallbackEngine::PolytimeMachine)
        } else {
            let fallback = self.fallback.as_ref().ok_or_else(invalid_module)?;
            let result = fallback
                .invoke_with_host(
                    function,
                    args,
                    &mut self.memory,
                    &mut self.host,
                    self.limits,
                )
                .and_then(|values| {
                    if values.len() > out.len() {
                        return Err(invalid_module());
                    }
                    for (slot, value) in out.iter_mut().zip(&values) {
                        *slot = *value;
                    }
                    Ok(values.len())
                });
            (result, FallbackEngine::InternalWasm)
        };
        self.regions.set_execution_identity(identity);
        self.regions.observe_wasm(
            function,
            &name,
            block,
            result.is_ok(),
            fallback_engine,
            &activation,
        )?;
        push_execution!(
            self,
            RegionExecution {
                activation,
                block,
                device: selected_device,
                fallback_completed: result.is_ok(),
                fallback_engine: Some(fallback_engine),
                function,
                identity,
                offload_attempted: false,
                offload_completed: false,
                prepared: true,
                route: RegionRoute::Backend,
                scope: selected_scope,
                target: selected_target,
            }
        );
        self.last_stats.fallback_regions =
            self.last_stats.fallback_regions.saturating_add(1);
        self.last_stats.regions = self.last_stats.regions.saturating_add(1);
        result
    }

    pub(crate) fn requires_source_call_execution(
        &mut self,
        function: u32,
    ) -> Result<bool> {
        // Both graphs and the call topology are fixed for the lifetime of the
        // executor, so the deep graph comparison and the call-graph walk are
        // answered once per function instead of once per guest invocation.
        // Only the depth limit can move, and it is compared against the memo.
        let memo = self
            .source_call_memo
            .get(function as usize)
            .copied()
            .ok_or_else(invalid_module)?;
        let required = match memo {
            Some(required) => required,
            None => {
                let source = self
                    .source_graph
                    .functions
                    .get(function as usize)
                    .ok_or_else(invalid_module)?;
                let execution = self
                    .graph
                    .functions
                    .get(function as usize)
                    .ok_or_else(invalid_module)?;
                let required = if source == execution {
                    None
                } else {
                    Some(source_call_depth(&self.source_graph, function)?)
                };
                self.source_call_memo[function as usize] = Some(required);
                required
            }
        };
        Ok(required.is_some_and(|required| required > self.limits.call_depth))
    }

    pub(crate) fn ensure_function_demanded(&self, function: u32) -> Result<()> {
        let plan = self
            .plans
            .get(function as usize)
            .ok_or_else(invalid_module)?;
        if plan
            .graph
            .regions()
            .iter()
            .all(|region| region.visits() == 0)
        {
            return Err(Error::new(
                ErrorKind::InvalidModule,
                function,
                plan.graph.entry(),
            ));
        }
        Ok(())
    }

    fn ensure_region_demanded(&self, function: u32, block: u32) -> Result<()> {
        let plan = self
            .plans
            .get(function as usize)
            .ok_or_else(invalid_module)?;
        let region = plan.graph.region(block).ok_or_else(invalid_module)?;
        if region.visits() == 0 {
            return Err(Error::new(ErrorKind::InvalidModule, function, block));
        }
        Ok(())
    }

    /// Executes the retained whole-module artifact without region offloading.
    pub fn invoke_wasm_entry(
        &mut self,
        args: &[Value],
        out: &mut [Value],
    ) -> Result<usize> {
        self.begin_invocation()?;
        self.executions.clear();
        self.last_invocation_complete = false;
        self.last_invocation_regions_complete = false;
        self.last_stats = ExecutionStats::default();
        let function = self.graph.entry.ok_or_else(invalid_module)?;
        self.last_invocation_function = Some(function);
        self.validate_memory(function, 0)?;
        let result = self.execute_source_wasm(function, args, out);
        let validation = self.validate_memory(function, 0);
        if result.is_ok() && validation.is_ok() {
            self.last_invocation_complete = true;
        }
        validation?;
        result
    }

    fn begin_invocation(&mut self) -> Result<u64> {
        let invocation_id = self.next_invocation_id;
        self.next_invocation_id = self
            .next_invocation_id
            .checked_add(1)
            .ok_or_else(invalid_module)?;
        if self.execution_evidence {
            for preparation in
                ::alloc::sync::Arc::make_mut(&mut self.preparations)
            {
                preparation.identity = ExecutionIdentity {
                    invocation_id,
                    plan_epoch: self.plan_epoch,
                    region_sequence: preparation.identity.region_sequence,
                };
            }
        }
        Ok(invocation_id)
    }

    fn execution_identity(
        &self,
        function: u32,
        block: u32,
    ) -> Result<ExecutionIdentity> {
        let preparation = self
            .preparation(function, block)
            .ok_or_else(invalid_module)?;
        Ok(preparation.identity)
    }

    #[inline]
    fn preparation(
        &self,
        function: u32,
        block: u32,
    ) -> Option<&crate::hybrid::RegionPreparation> {
        let index =
            crate::hybrid::slot_of(&self.preparation_slots, function, block)?;
        self.preparations.get(index)
    }

    fn push_dispatch_execution(
        &mut self,
        function: u32,
        block: u32,
        identity: ExecutionIdentity,
        route: DispatchRoute,
    ) -> Result<()> {
        let preparation = self
            .preparation(function, block)
            .ok_or_else(invalid_module)?;
        if identity != preparation.identity {
            return Err(invalid_module());
        }
        push_execution!(
            self,
            RegionExecution {
                activation: preparation.activation.clone(),
                block,
                device: preparation.device.clone(),
                fallback_completed: false,
                fallback_engine: None,
                function,
                identity,
                offload_attempted: false,
                offload_completed: false,
                prepared: preparation.ready,
                route: match route {
                    DispatchRoute::Call => RegionRoute::Call,
                    DispatchRoute::Control => RegionRoute::Control,
                },
                scope: preparation.scope,
                target: preparation.target.clone(),
            }
        );
        Ok(())
    }

    fn selected_region_identity(
        &self,
        function: u32,
        block: u32,
    ) -> Result<(
        ::polytime_compiler::ActivationIdentity,
        Option<String>,
        Option<ExecutionScope>,
        Target,
    )> {
        let preparation = self
            .preparation(function, block)
            .ok_or_else(invalid_module)?;
        Ok((
            preparation.activation.clone(),
            preparation.device.clone(),
            preparation.scope,
            preparation.target.clone(),
        ))
    }

    #[inline]
    fn validate_memory(&mut self, function: u32, pc: u32) -> Result<()> {
        self.memory.check_linear_identity(function, pc)
    }
}

enum DispatchRoute {
    Call,
    Control,
}

enum ExecutionFlow {
    Continue(u32),
    Return(usize),
}

fn next(
    terminator: &Terminator,
    frame: &[Value],
    out: &mut [Value],
    function: u32,
    block: u32,
) -> Result<ExecutionFlow> {
    match terminator {
        Terminator::Jump(target) => Ok(ExecutionFlow::Continue(*target)),
        Terminator::Branch {
            condition,
            when_true,
            when_false,
        } => Ok(ExecutionFlow::Continue(
            if frame[*condition as usize].bits() == 0 {
                *when_false
            } else {
                *when_true
            },
        )),
        Terminator::Return(registers) => {
            if registers.len() > out.len() {
                return Err(invalid_module());
            }
            for (slot, &register) in out.iter_mut().zip(registers) {
                *slot = frame[register as usize];
            }
            Ok(ExecutionFlow::Return(registers.len()))
        }
        Terminator::PortableFallback { .. } => Err(invalid_module()),
        Terminator::Unreachable => {
            Err(Error::new(ErrorKind::Trap, function, block))
        }
    }
}

#[cfg(test)]
fn scope_for(target: &Target, linux_safe: bool) -> ExecutionScope {
    match target {
        Target::Ebpf | Target::Xdp if linux_safe => ExecutionScope::LinuxKernel,
        Target::Ebpf | Target::Rust | Target::Xdp => ExecutionScope::UserSpace,
        Target::Native(_) => ExecutionScope::Native,
        _ => ExecutionScope::Device,
    }
}

pub(super) fn snapshot(
    memory: &impl GuestMemory,
    function: u32,
    block: u32,
) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    output.try_reserve_exact(memory.len()).map_err(|_| {
        Error::new(ErrorKind::MemoryUnavailable, function, block)
    })?;
    output.extend_from_slice(memory.as_slice());
    Ok(output)
}

fn fill_snapshot(
    memory: &impl GuestMemory,
    buffer: &mut Vec<u8>,
    function: u32,
    block: u32,
) -> Result<()> {
    buffer.clear();
    buffer.try_reserve(memory.len()).map_err(|_| {
        Error::new(ErrorKind::MemoryUnavailable, function, block)
    })?;
    buffer.extend_from_slice(memory.as_slice());
    Ok(())
}

fn source_call_depth(module: &GraphModule, function: u32) -> Result<u32> {
    fn visit(
        module: &GraphModule,
        function: usize,
        states: &mut [u8],
        depths: &mut [u32],
    ) -> Result<u32> {
        match states.get(function).copied() {
            Some(1) | None => return Err(invalid_module()),
            Some(2) => return Ok(depths[function]),
            Some(0) => {}
            Some(_) => return Err(invalid_module()),
        }
        states[function] = 1;
        let source =
            module.functions.get(function).ok_or_else(invalid_module)?;
        let mut depth = 1_u32;
        for callee in source.blocks.iter().flat_map(|block| {
            block.instructions.iter().filter_map(|instruction| {
                let GraphInstruction::Call { function, .. } = instruction
                else {
                    return None;
                };
                Some(*function)
            })
        }) {
            let callee =
                usize::try_from(callee).map_err(|_| invalid_module())?;
            depth = depth.max(
                visit(module, callee, states, depths)?
                    .checked_add(1)
                    .ok_or_else(invalid_module)?,
            );
        }
        depths[function] = depth;
        states[function] = 2;
        Ok(depth)
    }

    let mut states = vec![0_u8; module.functions.len()];
    let mut depths = vec![0_u32; module.functions.len()];
    let function = usize::try_from(function).map_err(|_| invalid_module())?;
    visit(module, function, &mut states, &mut depths)
}

fn spend(fuel: &mut u64, function: u32, block: u32) -> Result<()> {
    if *fuel == 0 {
        return Err(Error::new(ErrorKind::FuelExhausted, function, block));
    }
    *fuel -= 1;
    Ok(())
}

fn record_visit(visits: &mut u64, function: u32, block: u32) -> Result<()> {
    *visits = visits.checked_add(1).ok_or(Error::new(
        ErrorKind::FuelExhausted,
        function,
        block,
    ))?;
    Ok(())
}
