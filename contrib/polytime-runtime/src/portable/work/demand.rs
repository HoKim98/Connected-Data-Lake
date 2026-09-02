//! Auditable conservative and measured demand for numeric Work lifecycles.

use alloc::vec;

use crate::portable::work::{
    DemandRoot, MeasuredDemandSnapshot, Result, Role, Vec, Work, Workload,
    invalid, missing_demand_bounds, numeric_overflow,
};

/// Conservative, runtime-enforced invocation bounds for one guest-work query.
///
/// Fixed lifecycle and heap calls are recorded separately from the Poll role.
/// Poll must be proven absent, use a versioned affine input equation, or use a
/// versioned fixed ceiling that execution itself enforces. An unexplained
/// numeric estimate can therefore never enter global placement.
#[cfg(feature = "compiler-graph")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WorkDemand {
    max_heap_alloc_calls_per_query: u64,
    max_heap_dealloc_calls_per_query: u64,
    poll: WorkPollDemand,
}

/// Auditable authority for a guest-work Poll upper bound.
#[cfg(feature = "compiler-graph")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WorkPollDemand {
    /// Start completes synchronously and Poll must never be dispatched.
    CompleteOnStart,
    /// Poll is bounded by `ceil(input_bytes / bytes_per_unit) *
    /// calls_per_unit + fixed_calls` and that exact result is enforced.
    InputChunks {
        bytes_per_unit: u64,
        calls_per_unit: u64,
        equation_name: &'static str,
        equation_version: u32,
        fixed_calls: u64,
    },
    /// Poll is bounded by an execution-enforced fixed service budget.
    ///
    /// The versioned authority is encoded as the checked affine equation
    /// `0 * 0 + max_poll_calls_per_query` so it remains auditable without
    /// claiming that request bytes determine service work.
    ServiceBudget {
        equation_name: &'static str,
        equation_version: u32,
        max_poll_calls_per_query: u64,
    },
}

#[cfg(feature = "compiler-graph")]
#[derive(Copy, Clone)]
struct WorkRootBound {
    calls_per_unit: u64,
    equation_name: &'static str,
    equation_version: u32,
    fixed_calls: u64,
    function: u32,
    input_units: u64,
}

#[cfg(feature = "compiler-graph")]
impl WorkRootBound {
    #[inline]
    fn invocations_per_query(self) -> Result<u64> {
        self.input_units
            .checked_mul(self.calls_per_unit)
            .and_then(|calls| calls.checked_add(self.fixed_calls))
            .ok_or_else(numeric_overflow)
    }

    fn root(self, workload: Workload) -> Result<DemandRoot> {
        Ok(DemandRoot::enforced_upper_bound(
            self.function,
            self.invocations_per_query()?,
            self.equation_name,
            self.equation_version,
            workload.input_bytes_per_query,
            self.input_units,
            self.calls_per_unit,
            self.fixed_calls,
        ))
    }
}

#[cfg(feature = "compiler-graph")]
impl WorkDemand {
    /// Declares a work whose Start role must complete without Poll.
    #[inline]
    pub const fn complete_on_start(
        max_heap_alloc_calls_per_query: u64,
        max_heap_dealloc_calls_per_query: u64,
    ) -> Self {
        Self {
            max_heap_alloc_calls_per_query,
            max_heap_dealloc_calls_per_query,
            poll: WorkPollDemand::CompleteOnStart,
        }
    }

    /// Declares a checked and enforced affine Poll bound over input chunks.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const fn input_chunks(
        equation_name: &'static str,
        equation_version: u32,
        bytes_per_unit: u64,
        calls_per_unit: u64,
        fixed_calls: u64,
        max_heap_alloc_calls_per_query: u64,
        max_heap_dealloc_calls_per_query: u64,
    ) -> Self {
        Self {
            max_heap_alloc_calls_per_query,
            max_heap_dealloc_calls_per_query,
            poll: WorkPollDemand::InputChunks {
                bytes_per_unit,
                calls_per_unit,
                equation_name,
                equation_version,
                fixed_calls,
            },
        }
    }

    /// Declares a versioned execution-enforced fixed Poll service budget.
    #[inline]
    pub const fn service_budget(
        equation_name: &'static str,
        equation_version: u32,
        max_poll_calls_per_query: u64,
        max_heap_alloc_calls_per_query: u64,
        max_heap_dealloc_calls_per_query: u64,
    ) -> Self {
        Self {
            max_heap_alloc_calls_per_query,
            max_heap_dealloc_calls_per_query,
            poll: WorkPollDemand::ServiceBudget {
                equation_name,
                equation_version,
                max_poll_calls_per_query,
            },
        }
    }

    /// Returns the heap-allocation call upper bound per query.
    #[inline]
    pub const fn max_heap_alloc_calls_per_query(self) -> u64 {
        self.max_heap_alloc_calls_per_query
    }

    /// Returns the heap-deallocation call upper bound per query.
    #[inline]
    pub const fn max_heap_dealloc_calls_per_query(self) -> u64 {
        self.max_heap_dealloc_calls_per_query
    }

    pub(super) fn roots(
        self,
        work: &Work,
        heap_alloc: u32,
        heap_dealloc: u32,
        workload: Workload,
    ) -> Result<Vec<DemandRoot>> {
        if workload.queries == 0
            || self.max_heap_alloc_calls_per_query == 0
            || self.max_heap_dealloc_calls_per_query == 0
        {
            return Err(invalid());
        }
        let mut bounds = Vec::<WorkRootBound>::new();
        for (function, count) in [
            (heap_alloc, self.max_heap_alloc_calls_per_query),
            (heap_dealloc, self.max_heap_dealloc_calls_per_query),
            (work.function(Role::Alloc), 1),
            (work.function(Role::Start), 1),
            (work.function(Role::Dealloc), 1),
        ] {
            merge_fixed_root(&mut bounds, function, count)?;
        }
        match self.poll {
            WorkPollDemand::CompleteOnStart => {}
            WorkPollDemand::InputChunks {
                bytes_per_unit,
                calls_per_unit,
                equation_name,
                equation_version,
                fixed_calls,
            } => {
                if equation_name.is_empty()
                    || equation_version == 0
                    || bytes_per_unit == 0
                    || calls_per_unit == 0
                {
                    return Err(invalid());
                }
                let input_units =
                    workload.input_bytes_per_query.div_ceil(bytes_per_unit);
                merge_poll_root(
                    &mut bounds,
                    work.function(Role::Poll),
                    equation_name,
                    equation_version,
                    input_units,
                    calls_per_unit,
                    fixed_calls,
                )?;
            }
            WorkPollDemand::ServiceBudget {
                equation_name,
                equation_version,
                max_poll_calls_per_query,
            } => {
                if equation_name.is_empty()
                    || equation_version == 0
                    || max_poll_calls_per_query == 0
                {
                    return Err(invalid());
                }
                merge_poll_root(
                    &mut bounds,
                    work.function(Role::Poll),
                    equation_name,
                    equation_version,
                    0,
                    0,
                    max_poll_calls_per_query,
                )?;
            }
        }
        let mut roots = bounds
            .into_iter()
            .map(|bound| bound.root(workload))
            .collect::<Result<Vec<_>>>()?;
        roots.sort_unstable_by_key(|root| root.function);
        Ok(roots)
    }
}

#[cfg(feature = "compiler-graph")]
fn merge_fixed_root(
    bounds: &mut Vec<WorkRootBound>,
    function: u32,
    calls: u64,
) -> Result<()> {
    if calls == 0 {
        return Err(invalid());
    }
    if let Some(bound) =
        bounds.iter_mut().find(|bound| bound.function == function)
    {
        bound.fixed_calls = bound
            .fixed_calls
            .checked_add(calls)
            .ok_or_else(numeric_overflow)?;
    } else {
        bounds.push(WorkRootBound {
            calls_per_unit: 0,
            equation_name: "polyasm-work-lifecycle",
            equation_version: 1,
            fixed_calls: calls,
            function,
            input_units: 0,
        });
    }
    Ok(())
}

#[cfg(feature = "compiler-graph")]
fn merge_poll_root(
    bounds: &mut Vec<WorkRootBound>,
    function: u32,
    equation_name: &'static str,
    equation_version: u32,
    input_units: u64,
    calls_per_unit: u64,
    fixed_calls: u64,
) -> Result<()> {
    if let Some(bound) =
        bounds.iter_mut().find(|bound| bound.function == function)
    {
        if bound.input_units != 0 || bound.calls_per_unit != 0 {
            return Err(invalid());
        }
        bound.equation_name = equation_name;
        bound.equation_version = equation_version;
        bound.input_units = input_units;
        bound.calls_per_unit = calls_per_unit;
        bound.fixed_calls = bound
            .fixed_calls
            .checked_add(fixed_calls)
            .ok_or_else(numeric_overflow)?;
    } else {
        bounds.push(WorkRootBound {
            calls_per_unit,
            equation_name,
            equation_version,
            fixed_calls,
            function,
            input_units,
        });
    }
    if bounds
        .iter()
        .find(|bound| bound.function == function)
        .ok_or_else(invalid)?
        .invocations_per_query()?
        == 0
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(feature = "compiler-graph")]
#[derive(Clone)]
pub(super) struct WorkDemandBudget {
    calls: Vec<u64>,
    demand: WorkDemand,
    heap_alloc: u32,
    heap_dealloc: u32,
    limits: Vec<u64>,
    roots: Vec<DemandRoot>,
    work: Work,
}

#[cfg(feature = "compiler-graph")]
#[derive(Clone)]
pub(super) struct MeasuredWorkBudget {
    calls: Vec<u64>,
    pub(crate) expected: MeasuredDemandSnapshot,
    limits: Vec<u64>,
    roots: Vec<DemandRoot>,
    pub(crate) snapshots: Vec<MeasuredDemandSnapshot>,
}

#[cfg(feature = "compiler-graph")]
impl MeasuredWorkBudget {
    pub(super) fn new(snapshot: &MeasuredDemandSnapshot) -> Result<Self> {
        let workload = snapshot.geometry().workload();
        let roots = snapshot.roots().to_vec();
        let limits = demand_limits(&roots, workload)?;
        Ok(Self {
            calls: vec![0; roots.len()],
            expected: snapshot.clone(),
            roots,
            snapshots: Vec::new(),
        })
    }

    pub(super) fn charge(&mut self, function: u32) -> Result<()> {
        let index = self
            .roots
            .binary_search_by_key(&function, |root| root.function)
            .map_err(|_| invalid())?;
        let calls = self.calls[index].checked_add(1).ok_or_else(invalid)?;
        if calls > self.limits[index] {
            return Err(invalid());
        }
        self.calls[index] = calls;
        Ok(())
    }
}

#[cfg(feature = "compiler-graph")]
pub(super) enum WorkDemandState {
    Bootstrap {
        snapshots: Vec<MeasuredDemandSnapshot>,
    },
    Conservative(WorkDemandBudget),
    Measured(MeasuredWorkBudget),
}

#[cfg(feature = "compiler-graph")]
impl WorkDemandState {
    #[inline]
    pub(super) fn charge(&mut self, function: u32) -> Result<()> {
        match self {
            Self::Bootstrap { .. } => Ok(()),
            Self::Conservative(demand) => demand.charge(function),
            Self::Measured(demand) => demand.charge(function),
        }
    }

    pub(super) fn reset_conservative_query(
        &mut self,
        workload: Workload,
    ) -> Result<()> {
        if workload.queries != 1 {
            return Err(missing_demand_bounds());
        }
        let Self::Conservative(current) = self else {
            return Err(missing_demand_bounds());
        };
        *current = current.reset(workload)?;
        Ok(())
    }

    #[inline]
    pub(super) fn roots(&self) -> &[DemandRoot] {
        match self {
            Self::Bootstrap { .. } => &[],
            Self::Conservative(demand) => &demand.roots,
            Self::Measured(demand) => &demand.roots,
        }
    }

    pub(super) fn validate_role(&self, role: Role) -> Result<()> {
        if role == Role::Poll
            && matches!(
                self,
                Self::Conservative(WorkDemandBudget {
                    demand: WorkDemand {
                        poll: WorkPollDemand::CompleteOnStart,
                        ..
                    },
                    ..
                })
            )
        {
            return Err(missing_demand_bounds());
        }
        Ok(())
    }
}

#[cfg(feature = "compiler-graph")]
impl WorkDemandBudget {
    pub(super) fn new(
        demand: WorkDemand,
        work: Work,
        heap_alloc: u32,
        heap_dealloc: u32,
        workload: Workload,
    ) -> Result<Self> {
        let roots = demand.roots(&work, heap_alloc, heap_dealloc, workload)?;
        let limits = demand_limits(&roots, workload)?;
        Ok(Self {
            calls: vec![0; roots.len()],
            demand,
            heap_alloc,
            heap_dealloc,
            roots,
            work,
        })
    }

    pub(super) fn charge(&mut self, function: u32) -> Result<()> {
        let index = self
            .roots
            .binary_search_by_key(&function, |root| root.function)
            .map_err(|_| invalid())?;
        let calls = self.calls[index].checked_add(1).ok_or_else(invalid)?;
        if calls > self.limits[index] {
            return Err(invalid());
        }
        self.calls[index] = calls;
        Ok(())
    }

    pub(super) fn reset(&self, workload: Workload) -> Result<Self> {
        Self::new(
            self.demand,
            self.work.clone(),
            self.heap_alloc,
            self.heap_dealloc,
            workload,
        )
    }

    #[inline]
    pub(super) fn roots(&self) -> &[DemandRoot] {
        &self.roots
    }
}

#[cfg(feature = "compiler-graph")]
fn demand_limits(roots: &[DemandRoot], workload: Workload) -> Result<Vec<u64>> {
    if workload.queries == 0 || roots.is_empty() {
        return Err(invalid());
    }
    roots
        .iter()
        .map(|root| {
            root.invocations_per_query
                .checked_mul(workload.queries)
                .ok_or_else(invalid)
        })
        .collect()
}
