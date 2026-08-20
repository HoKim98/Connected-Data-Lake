extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{string::String, vec, vec::Vec};

use polyasm_compiler::{
    Region,
    graph::{
        Instruction as GraphInstruction, Module as GraphModule, Terminator,
    },
    target::Target,
};

use crate::{
    error::{Error, ErrorKind, Result},
    limits::Limits,
    memory::GuestMemory,
    syscall::Host,
    value::Value,
    wasm,
};

use super::{
    ExecutionIdentity, ExecutionScope, ExecutionStats, HybridExecutor,
    RegionContext, RegionExecution, RegionExecutor, RegionFailurePolicy,
    RegionRoute, execution_scope, invalid_module,
};

impl<H, M, R> HybridExecutor<H, M, R>
where
    H: Host,
    M: GuestMemory,
    R: RegionExecutor,
{
    /// Invokes the planned entry function and merges every region output.
    #[inline]
    pub fn invoke_entry(&mut self, args: &[Value]) -> Result<Vec<Value>> {
        let entry = self.graph.entry.ok_or_else(invalid_module)?;
        self.invoke(entry, args)
    }

    /// Invokes one function through its graph-unit placement plan.
    pub fn invoke(
        &mut self,
        function: u32,
        args: &[Value],
    ) -> Result<Vec<Value>> {
        self.ensure_function_demanded(function)?;
        self.begin_invocation()?;
        self.executions.clear();
        self.last_invocation_complete = false;
        self.last_invocation_function = Some(function);
        self.last_invocation_regions_complete = true;
        self.last_stats = ExecutionStats::default();
        self.validate_memory(function, 0)?;
        let result = if self.requires_source_call_execution(function)? {
            self.execute_source_wasm(function, args)
        } else {
            let mut fuel = self.limits.fuel;
            self.execute(function, args, 0, &mut fuel)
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
    /// table. The domain function record and its Pulley fallback have the same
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
        let args = args
            .iter()
            .copied()
            .zip(&source.signature.params)
            .map(|(bits, ty)| Value::from_bits(wasm::value_type(*ty), bits))
            .collect::<Vec<_>>();
        let output = self.invoke(function, &args)?;
        match output.as_slice() {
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
        );
        let validation = self.validate_memory(function, 0);
        validation?;
        result.map(|(bits, _)| bits)
    }

    fn execute(
        &mut self,
        function: u32,
        args: &[Value],
        depth: u32,
        fuel: &mut u64,
    ) -> Result<Vec<Value>> {
        if depth >= self.limits.call_depth {
            return Err(Error::new(ErrorKind::CallDepthExceeded, function, 0));
        }
        let mut frame = {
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
            source
                .registers
                .iter()
                .copied()
                .map(wasm::value_type)
                .map(Value::zero)
                .collect::<Vec<_>>()
        };
        frame[..args.len()].copy_from_slice(args);
        let mut block = self.plans[function as usize].graph.entry();
        let mut visits =
            vec![0_u64; self.graph.functions[function as usize].blocks.len()];
        loop {
            self.ensure_region_demanded(function, block)?;
            spend(fuel, function, block)?;
            let (call, empty, loop_bound, terminator) = {
                let source_block = &self.graph.functions[function as usize]
                    .blocks[block as usize];
                let call = match source_block.instructions.as_slice() {
                    [
                        GraphInstruction::Call {
                            function,
                            args,
                            results,
                        },
                    ] => Some((*function, args.clone(), results.clone())),
                    _ => None,
                };
                (
                    call,
                    source_block.instructions.is_empty(),
                    source_block.loop_bound,
                    source_block.terminator.clone(),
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
            if let Terminator::PortableFallback { record } = terminator {
                let (
                    activation,
                    selected_device,
                    selected_scope,
                    selected_target,
                ) = self.selected_region_identity(function, block)?;
                let source = &self.graph.functions[function as usize];
                let arguments = frame[..source.signature.params.len()]
                    .iter()
                    .map(|value| value.bits())
                    .collect::<Vec<_>>();
                let result = match source.signature.returns.as_slice() {
                    [] => None,
                    [ty] => Some(wasm::value_type(*ty)),
                    _ => return Err(invalid_module()),
                };
                let portable =
                    self.portable.as_ref().ok_or_else(invalid_module)?;
                let limits = Limits {
                    call_depth: self.limits.call_depth - depth - 1,
                    fuel: *fuel,
                };
                let clock = self
                    .measurement
                    .is_some()
                    .then(|| self.measurement_clock())
                    .transpose()?;
                let started = clock.map(|clock| clock()).transpose()?;
                let invocation = portable.invoke_domain_record(
                    &mut self.memory,
                    &mut self.host,
                    record,
                    &arguments,
                    limits,
                );
                self.regions.set_execution_identity(identity);
                self.regions.observe_wasm(
                    function,
                    &source.name,
                    block,
                    invocation.is_ok(),
                    &activation,
                );
                if let (Some(clock), Some(started)) = (clock, started) {
                    let finished = clock()?;
                    self.measure_dispatch(
                        function,
                        block,
                        finished.saturating_sub(started),
                    )?;
                }
                self.executions.push(RegionExecution {
                    activation,
                    block,
                    device: selected_device,
                    fallback_completed: invocation.is_ok(),
                    function,
                    invocation_id: identity.invocation_id,
                    offload_attempted: false,
                    offload_completed: false,
                    prepared: true,
                    plan_epoch: identity.plan_epoch,
                    region_sequence: identity.region_sequence,
                    route: RegionRoute::Backend,
                    scope: selected_scope,
                    target: selected_target,
                });
                let (bits, remaining) = invocation?;
                *fuel = remaining;
                self.last_stats.fallback_regions =
                    self.last_stats.fallback_regions.saturating_add(1);
                self.last_stats.regions =
                    self.last_stats.regions.saturating_add(1);
                return Ok(result
                    .map(|ty| Value::from_bits(ty, bits))
                    .into_iter()
                    .collect());
            }
            if empty {
                self.push_dispatch_execution(
                    function,
                    block,
                    identity,
                    RegionRoute::Control,
                )?;
                self.last_stats.control_dispatches =
                    self.last_stats.control_dispatches.saturating_add(1);
                self.last_stats.regions =
                    self.last_stats.regions.saturating_add(1);
                match next(terminator, &frame, function, block)? {
                    ExecutionFlow::Continue(target) => block = target,
                    ExecutionFlow::Return(values) => return Ok(values),
                }
                continue;
            }
            if let Some((callee, inputs, results)) = call {
                let inputs = inputs
                    .iter()
                    .map(|&register| frame[register as usize])
                    .collect::<Vec<_>>();
                let clock = self
                    .measurement
                    .is_some()
                    .then(|| self.measurement_clock())
                    .transpose()?;
                let started = clock.map(|clock| clock()).transpose()?;
                let outputs = self.execute(
                    callee,
                    &inputs,
                    depth.saturating_add(1),
                    fuel,
                )?;
                if let (Some(clock), Some(started)) = (clock, started) {
                    let finished = clock()?;
                    self.measure_dispatch(
                        function,
                        block,
                        finished.saturating_sub(started),
                    )?;
                }
                if outputs.len() != results.len()
                    || results.iter().zip(&outputs).any(|(&register, value)| {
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
                    frame[register as usize] = value;
                }
                self.push_dispatch_execution(
                    function,
                    block,
                    identity,
                    RegionRoute::Call,
                )?;
                self.last_stats.function_dispatches =
                    self.last_stats.function_dispatches.saturating_add(1);
                self.last_stats.regions =
                    self.last_stats.regions.saturating_add(1);
                match next(terminator, &frame, function, block)? {
                    ExecutionFlow::Continue(target) => block = target,
                    ExecutionFlow::Return(values) => return Ok(values),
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
            let inputs = region
                .inputs()
                .iter()
                .map(|&register| frame[register as usize])
                .collect::<Vec<_>>();
            let outputs = if region.placement().target == Target::Wasm {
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
                    &region.placement().activation,
                );
                self.executions.push(RegionExecution {
                    activation: region.placement().activation.clone(),
                    block,
                    device: None,
                    fallback_completed: output.is_ok(),
                    function,
                    invocation_id: identity.invocation_id,
                    offload_attempted: false,
                    offload_completed: false,
                    prepared: true,
                    plan_epoch: identity.plan_epoch,
                    region_sequence: identity.region_sequence,
                    route: RegionRoute::Backend,
                    scope: Some(ExecutionScope::UserSpace),
                    target: Target::Wasm,
                });
                output?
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
                        &region.placement().activation,
                    );
                    self.executions.push(RegionExecution {
                        activation: region.placement().activation.clone(),
                        block,
                        device: region.placement().device.clone(),
                        fallback_completed: output.is_ok(),
                        function,
                        invocation_id: identity.invocation_id,
                        offload_attempted: false,
                        offload_completed: false,
                        prepared: false,
                        plan_epoch: identity.plan_epoch,
                        region_sequence: identity.region_sequence,
                        route: RegionRoute::Backend,
                        scope: Some(scope),
                        target: region.placement().target.clone(),
                    });
                    output?
                } else {
                    self.last_stats.offload_attempts += 1;
                    let failure_policy =
                        self.regions.failure_policy(scope, region);
                    let snapshot = match failure_policy {
                        RegionFailurePolicy::RollbackGuestMemory => {
                            let snapshot =
                                snapshot(&self.memory, function, block)?;
                            self.last_stats.rollback_snapshots = self
                                .last_stats
                                .rollback_snapshots
                                .saturating_add(1);
                            self.last_stats.rollback_snapshot_bytes = self
                                .last_stats
                                .rollback_snapshot_bytes
                                .saturating_add(
                                    u64::try_from(snapshot.len())
                                        .unwrap_or(u64::MAX),
                                );
                            Some(snapshot)
                        }
                        RegionFailurePolicy::FailClosed
                        | RegionFailurePolicy::Fallback => None,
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
                    );
                    match output
                        .and_then(|output| validate_outputs(region, output))
                    {
                        Ok(output) => {
                            self.last_stats.offloaded_regions += 1;
                            self.executions.push(RegionExecution {
                                activation: region
                                    .placement()
                                    .activation
                                    .clone(),
                                block,
                                device: region.placement().device.clone(),
                                fallback_completed: false,
                                function,
                                invocation_id: identity.invocation_id,
                                offload_attempted: true,
                                offload_completed: true,
                                prepared: true,
                                plan_epoch: identity.plan_epoch,
                                region_sequence: identity.region_sequence,
                                route: RegionRoute::Backend,
                                scope: Some(scope),
                                target: region.placement().target.clone(),
                            });
                            output
                        }
                        Err(error) => {
                            match failure_policy {
                                RegionFailurePolicy::FailClosed => {
                                    self.executions.push(RegionExecution {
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
                                        function,
                                        invocation_id: identity.invocation_id,
                                        offload_attempted: true,
                                        offload_completed: false,
                                        prepared: true,
                                        plan_epoch: identity.plan_epoch,
                                        region_sequence: identity
                                            .region_sequence,
                                        route: RegionRoute::Backend,
                                        scope: Some(scope),
                                        target: region
                                            .placement()
                                            .target
                                            .clone(),
                                    });
                                    return Err(error);
                                }
                                RegionFailurePolicy::Fallback => {}
                                RegionFailurePolicy::RollbackGuestMemory => {
                                    let snapshot = snapshot
                                        .as_ref()
                                        .ok_or_else(invalid_module)?;
                                    self.memory
                                        .as_mut_slice()
                                        .copy_from_slice(snapshot);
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
                                &region.placement().activation,
                            );
                            self.executions.push(RegionExecution {
                                activation: region
                                    .placement()
                                    .activation
                                    .clone(),
                                block,
                                device: region.placement().device.clone(),
                                fallback_completed: output.is_ok(),
                                function,
                                invocation_id: identity.invocation_id,
                                offload_attempted: true,
                                offload_completed: false,
                                prepared: true,
                                plan_epoch: identity.plan_epoch,
                                region_sequence: identity.region_sequence,
                                route: RegionRoute::Backend,
                                scope: Some(scope),
                                target: region.placement().target.clone(),
                            });
                            output?
                        }
                    }
                }
            };
            for (&register, value) in region.outputs().iter().zip(outputs) {
                frame[register as usize] = value;
            }
            self.last_stats.regions += 1;
            match next(terminator, &frame, function, block)? {
                ExecutionFlow::Continue(target) => block = target,
                ExecutionFlow::Return(values) => return Ok(values),
            }
        }
    }

    fn execute_source_wasm(
        &mut self,
        function: u32,
        args: &[Value],
    ) -> Result<Vec<Value>> {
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
        let result = if let Some(portable) = &self.portable {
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
            let arguments =
                args.iter().map(|value| value.bits()).collect::<Vec<_>>();
            let result = match returns.as_slice() {
                [] => None,
                [ty] => Some(wasm::value_type(*ty)),
                _ => return Err(invalid_module()),
            };
            portable
                .invoke_domain_record(
                    &mut self.memory,
                    &mut self.host,
                    function,
                    &arguments,
                    self.limits,
                )
                .map(|(bits, _)| {
                    result
                        .map(|ty| Value::from_bits(ty, bits))
                        .into_iter()
                        .collect()
                })
        } else {
            let fallback = self.fallback.as_ref().ok_or_else(invalid_module)?;
            fallback.invoke_with_host(
                function,
                args,
                &mut self.memory,
                &mut self.host,
                self.limits,
            )
        };
        self.regions.set_execution_identity(identity);
        self.regions.observe_wasm(
            function,
            &name,
            block,
            result.is_ok(),
            &activation,
        );
        self.executions.push(RegionExecution {
            activation,
            block,
            device: selected_device,
            fallback_completed: result.is_ok(),
            function,
            invocation_id: identity.invocation_id,
            offload_attempted: false,
            offload_completed: false,
            prepared: true,
            plan_epoch: identity.plan_epoch,
            region_sequence: identity.region_sequence,
            route: RegionRoute::Backend,
            scope: selected_scope,
            target: selected_target,
        });
        self.last_stats.fallback_regions =
            self.last_stats.fallback_regions.saturating_add(1);
        self.last_stats.regions = self.last_stats.regions.saturating_add(1);
        result
    }

    fn requires_source_call_execution(&self, function: u32) -> Result<bool> {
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
        if source == execution {
            return Ok(false);
        }
        source_call_depth(&self.source_graph, function)
            .map(|required| required > self.limits.call_depth)
    }

    fn ensure_function_demanded(&self, function: u32) -> Result<()> {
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
    pub fn invoke_wasm_entry(&mut self, args: &[Value]) -> Result<Vec<Value>> {
        self.begin_invocation()?;
        self.executions.clear();
        self.last_invocation_complete = false;
        self.last_invocation_regions_complete = false;
        self.last_stats = ExecutionStats::default();
        let function = self.graph.entry.ok_or_else(invalid_module)?;
        self.last_invocation_function = Some(function);
        self.validate_memory(function, 0)?;
        let result = self.execute_source_wasm(function, args);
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
        for preparation in &mut self.preparations {
            preparation.invocation_id = invocation_id;
            preparation.plan_epoch = self.plan_epoch;
        }
        Ok(invocation_id)
    }

    fn execution_identity(
        &self,
        function: u32,
        block: u32,
    ) -> Result<ExecutionIdentity> {
        let preparation = self
            .preparations
            .iter()
            .find(|preparation| {
                preparation.function == function && preparation.block == block
            })
            .ok_or_else(invalid_module)?;
        Ok(ExecutionIdentity {
            invocation_id: preparation.invocation_id,
            plan_epoch: preparation.plan_epoch,
            region_sequence: preparation.region_sequence,
        })
    }

    fn push_dispatch_execution(
        &mut self,
        function: u32,
        block: u32,
        identity: ExecutionIdentity,
        route: RegionRoute,
    ) -> Result<()> {
        let preparation = self
            .preparations
            .iter()
            .find(|preparation| {
                preparation.function == function && preparation.block == block
            })
            .ok_or_else(invalid_module)?;
        self.executions.push(RegionExecution {
            activation: preparation.activation.clone(),
            block,
            device: preparation.device.clone(),
            fallback_completed: false,
            function,
            invocation_id: identity.invocation_id,
            offload_attempted: false,
            offload_completed: false,
            prepared: preparation.ready,
            plan_epoch: identity.plan_epoch,
            region_sequence: identity.region_sequence,
            route,
            scope: preparation.scope,
            target: preparation.target.clone(),
        });
        Ok(())
    }

    fn selected_region_identity(
        &self,
        function: u32,
        block: u32,
    ) -> Result<(
        polyasm_compiler::ActivationIdentity,
        Option<String>,
        Option<ExecutionScope>,
        Target,
    )> {
        let preparation = self
            .preparations
            .iter()
            .find(|preparation| {
                preparation.function == function && preparation.block == block
            })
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

enum ExecutionFlow {
    Continue(u32),
    Return(Vec<Value>),
}

fn next(
    terminator: Terminator,
    frame: &[Value],
    function: u32,
    block: u32,
) -> Result<ExecutionFlow> {
    match terminator {
        Terminator::Jump(target) => Ok(ExecutionFlow::Continue(target)),
        Terminator::Branch {
            condition,
            when_true,
            when_false,
        } => Ok(ExecutionFlow::Continue(
            if frame[condition as usize].bits() == 0 {
                when_false
            } else {
                when_true
            },
        )),
        Terminator::Return(registers) => Ok(ExecutionFlow::Return(
            registers
                .iter()
                .map(|&register| frame[register as usize])
                .collect(),
        )),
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

pub(super) fn validate_outputs(
    region: &Region,
    output: Vec<Value>,
) -> Result<Vec<Value>> {
    if output.len() != region.outputs().len()
        || output
            .iter()
            .zip(&region.function().signature.returns)
            .any(|(value, ty)| value.ty() != wasm::value_type(*ty))
    {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            u32::MAX,
            region.block(),
        ));
    }
    Ok(output)
}
