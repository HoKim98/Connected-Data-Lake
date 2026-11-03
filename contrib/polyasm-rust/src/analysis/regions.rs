//! The regions a program opens and closes through kfuncs, which the Linux
//! verifier counts on each path it walks: the RCU read regions of
//! `bpf_rcu_read_lock` (`active_rcu_locks`) and the regions without
//! preemption of `bpf_preempt_disable` (`active_preempt_locks`).
//!
//! `check_kfunc_call` raises the count of a region at each open and lowers
//! it at each close, and ends a close on a path that holds the region zero
//! times. `check_resource_leak` ends the exit of the main program and of
//! each global function, which the kernel checks on its own from zero
//! regions, on a path that holds a region, and so does a tail call
//! (`tail_call`) and a throw (`bpf_throw`), which leaves the program from
//! the frame it stands in. Inside a region the kernel ends a helper or a kfunc that
//! may sleep (`in_sleepable_context`) and a global function that may sleep
//! (`might_sleep`). A local function runs in the regions its caller holds and
//! hands its own count back to the caller.
//!
//! The kernel walks each path with its own counts and the registers of that
//! path, so a branch on a value that goes with the counts (the answer of a
//! lock function, zero where it holds the region and an error code where it
//! leaves it) settles the counts of each of its edges. The walk keeps the
//! paths into a block apart by their counts, and the paths of one count
//! together with the scalar each integer local holds on them
//! ([`bounds::Scalar`], the register of the kernel): a comparison narrows its
//! operands on each edge of the branch it steers (`reg_set_min_max`), an edge
//! where the operands hold zero values carries zero paths
//! (`is_branch_taken`), and a local function hands back each count it leaves
//! with, together with the scalar it answers there. A block that joins the
//! paths of one count a few times widens the scalars that keep moving. A
//! callback (a function the program hands over as a value) runs where the
//! helper or the kfunc that takes it calls it, so a region step inside a
//! callback, and a callback handed over inside a region, end the walk, and so
//! does a throw a callback reaches (`cannot be called from callback
//! subprog`).

use crate::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

use rustc_data_structures::fx::{FxHashMap, FxHashSet};
use rustc_middle::mir::visit::{MutatingUseContext, PlaceContext, Visitor as MirVisitor};
use rustc_middle::mir::{
    BasicBlock, BinOp, Body, CastKind, Local, Location, Operand, Place, RETURN_PLACE, Rvalue,
    START_BLOCK, Statement, StatementKind, TerminatorKind, UnOp,
};
use rustc_middle::ty::{self, Instance, Ty, TyCtxt};
use rustc_span::Span;

use super::bounds::{self, Scalar};
use super::{kernel, monomorphize};

/// The count of one region a path holds: bit `n` stands for the count `n`,
/// and the count past the last bit ends the walk.
type Counts = u16;
/// The counts of every region of [`kernel::REGIONS`].
type State = [Counts; kernel::REGIONS.len()];
/// The calls of local functions one walk follows below each other at most.
const DEPTH: u32 = 16;
/// The block visits one walk spends.
const BUDGET: u32 = 1 << 18;
/// The state of a path that holds every region zero times.
const CLOSED: State = [1; kernel::REGIONS.len()];
/// The joins of one block and one count after which the scalars that keep
/// moving widen to the limits of their type.
const WIDENING: u32 = 3;

/// One side of a comparison a boolean local holds the answer of: a local the
/// walk tracks, or a scalar that stands as it is.
#[derive(Copy, Clone, PartialEq)]
enum Side {
    Local(Local),
    Known(Scalar),
}

/// The comparison `lhs op rhs` of two values of `bits` bits that a boolean
/// local holds the answer of, read through its negation where `negated`
/// holds.
#[derive(Copy, Clone, PartialEq)]
struct Comparison {
    op: BinOp,
    lhs: Side,
    rhs: Side,
    bits: u32,
    signed: bool,
    negated: bool,
}

/// The values the paths of one count know: the scalar of each tracked local
/// that holds fewer values than its type, and the comparison each boolean
/// local holds the answer of.
#[derive(Clone, Default, PartialEq)]
struct Values {
    scalars: BTreeMap<Local, Scalar>,
    comparisons: BTreeMap<Local, Comparison>,
}

impl Values {
    /// The values both sides of a join know.
    fn join(&self, other: &Self, widen: bool) -> Self {
        Self {
            scalars: self
                .scalars
                .iter()
                .filter_map(|(local, scalar)| {
                    other.scalars.get(local).map(|held| (*local, scalar.union(*held, widen)))
                })
                .collect(),
            comparisons: self
                .comparisons
                .iter()
                .filter(|(local, comparison)| other.comparisons.get(*local) == Some(*comparison))
                .map(|(local, comparison)| (*local, *comparison))
                .collect(),
        }
    }

    /// Drops what the values know of `local`, which a write replaces.
    fn forget(&mut self, local: Local) {
        self.scalars.remove(&local);
        self.comparisons.retain(|held, comparison| {
            *held != local
                && comparison.lhs != Side::Local(local)
                && comparison.rhs != Side::Local(local)
        });
    }

    /// Records the scalar of `bits` bits a tracked local holds; a scalar that
    /// holds every value of its type stays out.
    fn set(&mut self, local: Local, scalar: Scalar, bits: u32) {
        if scalar == Scalar::top(bits) {
            self.scalars.remove(&local);
        } else {
            self.scalars.insert(local, scalar);
        }
    }

    /// The scalar one side of a comparison of `bits` bits holds.
    fn side(&self, side: Side, bits: u32) -> Scalar {
        match side {
            Side::Local(local) => self.scalars.get(&local).copied().unwrap_or(Scalar::top(bits)),
            Side::Known(scalar) => scalar,
        }
    }

    /// The answer every path of the values gives a comparison
    /// (`is_branch_taken`).
    fn answer(&self, comparison: Comparison) -> Option<bool> {
        let Comparison { op, lhs, rhs, bits, signed, negated } = comparison;
        bounds::compare(op, self.side(lhs, bits), self.side(rhs, bits), signed, &[])
            .map(|answer| answer != negated)
    }

    /// Narrows the operands of a comparison to the paths where it answers
    /// `outcome` (`reg_set_min_max`); false where zero paths do.
    fn narrow(&mut self, comparison: Comparison, outcome: bool) -> bool {
        let Comparison { op, lhs, rhs, bits, signed, negated } = comparison;
        let outcome = outcome != negated;
        let (a, b) = (self.side(lhs, bits), self.side(rhs, bits));
        if bounds::compare(op, a, b, signed, &[]).is_some_and(|answer| answer != outcome) {
            return false;
        }
        let Some((a, b)) = bounds::refine(op, a, b, outcome, signed) else {
            return false;
        };
        if let Side::Local(local) = lhs {
            self.set(local, a, bits);
        }
        if let Side::Local(local) = rhs {
            self.set(local, b, bits);
        }
        true
    }
}

/// The counts a body leaves with on its paths that return, each with the
/// scalar it answers on them.
type Exits = Vec<(State, Option<Scalar>)>;

/// The bits and the signedness of an integer or a boolean of at most 64
/// bits.
fn integer_bits<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<(u32, bool)> {
    let pointer = tcx.data_layout.pointer_size().bits() as u32;
    match ty.kind() {
        ty::Bool => Some((1, false)),
        ty::Char => Some((32, false)),
        ty::Int(int) => Some((int.bit_width().map_or(pointer, |bits| bits as u32), true)),
        ty::Uint(uint) => Some((uint.bit_width().map_or(pointer, |bits| bits as u32), false)),
        _ => None,
    }
    .filter(|(bits, _)| *bits <= 64)
}

/// The locals whose address a body takes.
struct Borrowed(FxHashSet<Local>);

impl<'tcx> MirVisitor<'tcx> for Borrowed {
    fn visit_place(&mut self, place: &Place<'tcx>, context: PlaceContext, location: Location) {
        if context.is_borrow()
            || context.is_address_of()
            || matches!(context, PlaceContext::MutatingUse(MutatingUseContext::AsmOutput))
        {
            self.0.insert(place.local);
        }
        self.super_place(place, context, location);
    }
}

/// The locals the walk of one body tracks: each integer and boolean local of
/// at most 64 bits that the body reads and writes by value alone, with its
/// bits and its signedness, so every write to one of them names it.
struct Tracked(Vec<Option<(u32, bool)>>);

impl Tracked {
    fn new<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>, body: &Body<'tcx>) -> Self {
        let mut borrowed = Borrowed(FxHashSet::default());
        borrowed.visit_body(body);
        Self(
            body.local_decls
                .iter_enumerated()
                .map(|(local, decl)| {
                    if borrowed.0.contains(&local) {
                        None
                    } else {
                        integer_bits(tcx, monomorphize(tcx, instance, decl.ty))
                    }
                })
                .collect(),
        )
    }

    fn get(&self, local: Local) -> Option<(u32, bool)> {
        self.0[local.as_usize()]
    }

    /// The tracked local an operand reads whole.
    fn local(&self, operand: &Operand<'_>) -> Option<Local> {
        match operand {
            Operand::Copy(place) | Operand::Move(place)
                if place.projection.is_empty() && self.get(place.local).is_some() =>
            {
                Some(place.local)
            }
            _ => None,
        }
    }
}

/// The first place a walk ends and the message the kernel ends the load with.
#[derive(Copy, Clone)]
pub(super) struct Ended {
    pub(super) span: Span,
    pub(super) reason: &'static str,
}

struct Walk<'tcx> {
    tcx: TyCtxt<'tcx>,
    /// The counts each local function hands back for each state its caller
    /// enters it with and the scalars of its arguments.
    returns: FxHashMap<(Instance<'tcx>, State, Vec<Option<Scalar>>), Result<Exits, Ended>>,
    /// Whether each function takes a region step or a throw, or calls a
    /// function that takes one.
    steps: FxHashMap<Instance<'tcx>, bool>,
    /// Whether each global function may sleep.
    sleeps: FxHashMap<Instance<'tcx>, bool>,
    /// Whether each function throws or calls a function that throws.
    throws: FxHashMap<Instance<'tcx>, bool>,
    open: FxHashSet<Instance<'tcx>>,
    visits: u32,
    /// Whether the loader loads the program with `BPF_F_SLEEPABLE`, which
    /// reads the sleeping forms of the helpers that carry one.
    sleepable: bool,
}

/// Walks the program `instance` as the kernel walks a main program or a
/// global function: from zero regions, every exit on a path that holds zero
/// regions, for a program the loader loads with `BPF_F_SLEEPABLE` where
/// `sleepable` holds.
pub(super) fn check<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    sleepable: bool,
) -> Option<Ended> {
    let mut walk = Walk {
        tcx,
        returns: FxHashMap::default(),
        steps: FxHashMap::default(),
        sleeps: FxHashMap::default(),
        throws: FxHashMap::default(),
        open: FxHashSet::default(),
        visits: 0,
        sleepable,
    };
    if !walk.steps(instance, 0) {
        return None;
    }
    match walk.body(instance, CLOSED, Vec::new(), 0) {
        Ok(exits) => (0..kernel::REGIONS.len())
            .find(|&region| exits.iter().any(|(exit, _)| exit[region] & !1 != 0))
            .map(|region| {
            Ended {
                span: tcx.def_span(instance.def_id()),
                reason: match region {
                    0 => "BPF_EXIT instruction in main prog cannot be used inside bpf_rcu_read_lock-ed region",
                    _ => "BPF_EXIT instruction in main prog cannot be used inside bpf_preempt_disable-ed region",
                },
            }
        }),
        Err(ended) => Some(ended),
    }
}

/// The function a call names, resolved for the instance that holds it.
fn callee<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    func: &Operand<'tcx>,
) -> Option<Instance<'tcx>> {
    let (def_id, args) = func.const_fn_def()?;
    let args = monomorphize(tcx, instance, args);
    Instance::try_resolve(tcx, ty::TypingEnv::fully_monomorphized(), def_id, args).ok().flatten()
}

/// The drop glue a drop terminator runs: `drop_in_place::<T>(&raw mut place)`
/// of a place whose type carries drop effects, the call the compiled program
/// makes there.
fn glue<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    kind: &TerminatorKind<'tcx>,
) -> Option<Instance<'tcx>> {
    let TerminatorKind::Drop { place, .. } = kind else { return None };
    let ty = monomorphize(tcx, instance, place.ty(&body.local_decls, tcx).ty);
    ty.needs_drop(tcx, ty::TypingEnv::fully_monomorphized())
        .then(|| Instance::resolve_drop_glue(tcx, ty))
}

/// Whether the walk reads the body of `instance`: a function item, or the
/// drop glue of a type with drop effects.
fn walked(tcx: TyCtxt<'_>, instance: Instance<'_>) -> bool {
    let def_id = instance.def_id();
    match instance.def {
        ty::InstanceKind::Item(_) => {
            tcx.intrinsic(def_id).is_none()
                && !tcx.is_foreign_item(def_id)
                && tcx.is_mir_available(def_id)
        }
        ty::InstanceKind::Shim(ty::ShimKind::DropGlue(_, Some(_))) => true,
        _ => false,
    }
}

/// The functions a body hands over as values: each function item or closure
/// an operand of a statement or of a call names.
fn handed_over<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
) -> Vec<Instance<'tcx>> {
    let mut operands = Vec::new();
    for data in body.basic_blocks.iter() {
        for statement in &data.statements {
            if let StatementKind::Assign(assignment) = &statement.kind {
                match &assignment.1 {
                    Rvalue::Use(operand, _) | Rvalue::Cast(_, operand, _) => operands.push(operand),
                    Rvalue::Aggregate(_, fields) => operands.extend(fields.iter()),
                    _ => {}
                }
            }
        }
        if let TerminatorKind::Call { args, .. } = &data.terminator().kind {
            operands.extend(args.iter().map(|argument| &argument.node));
        }
    }
    operands
        .into_iter()
        .filter_map(|operand| {
            let ty = monomorphize(tcx, instance, operand.ty(&body.local_decls, tcx));
            let (def_id, args) = match *ty.kind() {
                ty::FnDef(def_id, args) => (def_id, args.no_bound_vars()?),
                ty::Closure(def_id, args) => (def_id, args),
                _ => return None,
            };
            Instance::try_resolve(tcx, ty::TypingEnv::fully_monomorphized(), def_id, args)
                .ok()
                .flatten()
        })
        .collect()
}

impl<'tcx> Walk<'tcx> {
    /// Whether `instance` takes a region step or leaves the program through a
    /// throw, calls a function that does or hands one over.
    fn steps(&mut self, instance: Instance<'tcx>, depth: u32) -> bool {
        if let Some(steps) = self.steps.get(&instance) {
            return *steps;
        }
        if !walked(self.tcx, instance) || depth > DEPTH {
            return false;
        }
        // A cycle reads as no step until the walk settles it.
        self.steps.insert(instance, false);
        let tcx = self.tcx;
        let body = tcx.instance_mir(instance.def);
        let mut steps = false;
        for data in body.basic_blocks.iter() {
            if let TerminatorKind::Call { func, .. } = &data.terminator().kind {
                if let Some((def_id, _)) = func.const_fn_def()
                    && (kernel::region_step(tcx, def_id).is_some() || kernel::exits(tcx, def_id))
                {
                    steps = true;
                } else if let Some(callee) = callee(tcx, instance, func) {
                    steps |= self.steps(callee, depth + 1);
                }
            }
            if let Some(glue) = glue(tcx, instance, body, &data.terminator().kind) {
                steps |= self.steps(glue, depth + 1);
            }
        }
        for handed in handed_over(tcx, instance, body) {
            steps |= self.steps(handed, depth + 1);
        }
        self.steps.insert(instance, steps);
        steps
    }

    /// Whether the global function `instance` may sleep: it or a function it
    /// reaches calls a helper or a kfunc that may sleep.
    fn sleeps(&mut self, instance: Instance<'tcx>, depth: u32) -> bool {
        if let Some(sleeps) = self.sleeps.get(&instance) {
            return *sleeps;
        }
        if !walked(self.tcx, instance) || depth > DEPTH {
            return false;
        }
        self.sleeps.insert(instance, false);
        let tcx = self.tcx;
        let body = tcx.instance_mir(instance.def);
        let mut sleeps = false;
        for data in body.basic_blocks.iter() {
            if let TerminatorKind::Call { func, .. } = &data.terminator().kind {
                if let Some((def_id, _)) = func.const_fn_def()
                    && kernel::sleeps_or_leaves(tcx, def_id, self.sleepable).is_some()
                {
                    sleeps = true;
                } else if let Some(callee) = callee(tcx, instance, func) {
                    sleeps |= self.sleeps(callee, depth + 1);
                }
            }
            if let Some(glue) = glue(tcx, instance, body, &data.terminator().kind) {
                sleeps |= self.sleeps(glue, depth + 1);
            }
        }
        for handed in handed_over(tcx, instance, body) {
            sleeps |= self.sleeps(handed, depth + 1);
        }
        self.sleeps.insert(instance, sleeps);
        sleeps
    }

    /// Whether `instance` throws: it or a function it reaches calls a kfunc
    /// that leaves the program.
    fn throws(&mut self, instance: Instance<'tcx>, depth: u32) -> bool {
        if let Some(throws) = self.throws.get(&instance) {
            return *throws;
        }
        if !walked(self.tcx, instance) || depth > DEPTH {
            return false;
        }
        self.throws.insert(instance, false);
        let tcx = self.tcx;
        let body = tcx.instance_mir(instance.def);
        let mut throws = false;
        for data in body.basic_blocks.iter() {
            if let TerminatorKind::Call { func, .. } = &data.terminator().kind {
                if let Some((def_id, _)) = func.const_fn_def()
                    && kernel::exits(tcx, def_id)
                {
                    throws = true;
                } else if let Some(callee) = callee(tcx, instance, func) {
                    throws |= self.throws(callee, depth + 1);
                }
            }
            if let Some(glue) = glue(tcx, instance, body, &data.terminator().kind) {
                throws |= self.throws(glue, depth + 1);
            }
        }
        for handed in handed_over(tcx, instance, body) {
            throws |= self.throws(handed, depth + 1);
        }
        self.throws.insert(instance, throws);
        throws
    }

    /// The counts `instance` hands back to a caller that enters it with
    /// `entry` and the scalars `arguments` of its arguments, each with the
    /// scalar it answers there, or the first place the kernel ends a path of
    /// it.
    fn body(
        &mut self,
        instance: Instance<'tcx>,
        entry: State,
        arguments: Vec<Option<Scalar>>,
        depth: u32,
    ) -> Result<Exits, Ended> {
        let tcx = self.tcx;
        let span = tcx.def_span(instance.def_id());
        let key = (instance, entry, arguments);
        if let Some(answer) = self.returns.get(&key) {
            return answer.clone();
        }
        if depth > DEPTH || !self.open.insert(instance) {
            return Err(Ended {
                span,
                reason: "the call chain of this region step exceeds the walk of the regions",
            });
        }
        let answer = self.blocks(instance, entry, &key.2, depth);
        self.open.remove(&instance);
        self.returns.insert(key, answer.clone());
        answer
    }

    fn blocks(
        &mut self,
        instance: Instance<'tcx>,
        entry: State,
        arguments: &[Option<Scalar>],
        depth: u32,
    ) -> Result<Exits, Ended> {
        let tcx = self.tcx;
        let body = tcx.instance_mir(instance.def);
        // A callback runs where the helper or the kfunc that takes it calls
        // it, apart from the counts of this walk.
        for handed in handed_over(tcx, instance, body) {
            if self.steps(handed, depth + 1) {
                return Err(Ended {
                    span: tcx.def_span(handed.def_id()),
                    reason: if self.throws(handed, depth + 1) {
                        "bpf_throw kfunc cannot be called from callback subprog"
                    } else {
                        "a callback opens or closes a region the kernel counts on the path of its caller"
                    },
                });
            }
        }
        let tracked = Tracked::new(tcx, instance, body);
        let mut values = Values::default();
        for (argument, scalar) in body.args_iter().zip(arguments) {
            if let Some(scalar) = scalar
                && let Some((bits, _)) = tracked.get(argument)
            {
                values.set(argument, *scalar, bits);
            }
        }
        // The paths into each block: one entry per count, with the values
        // its paths know and the joins it took.
        let mut states: Vec<Vec<(State, Values, u32)>> = vec![Vec::new(); body.basic_blocks.len()];
        states[START_BLOCK.as_usize()].push((entry, values, 0));
        // The walk takes the blocks in reverse postorder, so a block runs once
        // the paths of its predecessors outside a loop stand joined.
        let mut order = vec![0; body.basic_blocks.len()];
        for (at, block) in body.basic_blocks.reverse_postorder().iter().enumerate() {
            order[block.as_usize()] = at;
        }
        let mut work = BTreeSet::from([(0, START_BLOCK, entry)]);
        let mut exits: Exits = Vec::new();
        while let Some((_, block, counts)) = work.pop_first() {
            self.visits += 1;
            if self.visits > BUDGET {
                return Err(Ended {
                    span: body.span,
                    reason: "the paths of this body exceed the walk of the regions",
                });
            }
            let Some((_, values, _)) =
                states[block.as_usize()].iter().find(|(held, ..)| *held == counts)
            else {
                continue;
            };
            let mut values = values.clone();
            let data = &body.basic_blocks[block];
            for statement in &data.statements {
                self.statement(instance, body, &tracked, &mut values, statement);
            }
            let mut state = counts;
            let terminator = data.terminator();
            let span = terminator.source_info.span;
            // The unwind paths leave the program through a panic the analysis
            // ends apart.
            let mut join =
                |state: State,
                 values: Values,
                 target: BasicBlock,
                 work: &mut BTreeSet<(usize, BasicBlock, State)>| {
                    if body.basic_blocks[target].is_cleanup {
                        return;
                    }
                    let held = &mut states[target.as_usize()];
                    match held.iter_mut().find(|(counts, ..)| *counts == state) {
                        None => {
                            held.push((state, values, 0));
                            work.insert((order[target.as_usize()], target, state));
                        }
                        Some((_, known, joins)) => {
                            *joins += 1;
                            let joined = known.join(&values, *joins > WIDENING);
                            if joined != *known {
                                *known = joined;
                                work.insert((order[target.as_usize()], target, state));
                            }
                        }
                    }
                };
            match &terminator.kind {
                TerminatorKind::Call { func, args, destination, target, .. } => {
                    let holds = state.iter().any(|counts| counts & !1 != 0);
                    if holds
                        && args.iter().any(|argument| {
                            matches!(
                                monomorphize(
                                    tcx,
                                    instance,
                                    argument.node.ty(&body.local_decls, tcx)
                                )
                                .kind(),
                                ty::FnDef(..) | ty::Closure(..) | ty::FnPtr(..)
                            )
                        })
                    {
                        return Err(Ended {
                            span,
                            reason: "a callback is handed over inside a region the kernel counts",
                        });
                    }
                    let mut answers: Option<Exits> = None;
                    let def_id = func.const_fn_def().map(|(def_id, _)| def_id);
                    if def_id.is_some_and(|def_id| kernel::exits(tcx, def_id)) {
                        // `check_resource_leak` of `bpf_throw`: the throw
                        // leaves the program from every frame, from a path
                        // that holds zero regions alone.
                        if let Some(region) =
                            (0..kernel::REGIONS.len()).find(|&region| state[region] & !1 != 0)
                        {
                            return Err(Ended {
                                span,
                                reason: match region {
                                    0 => {
                                        "bpf_throw cannot be used inside bpf_rcu_read_lock-ed region"
                                    }
                                    _ => {
                                        "bpf_throw cannot be used inside bpf_preempt_disable-ed region"
                                    }
                                },
                            });
                        }
                    } else if let Some(step) =
                        def_id.and_then(|def_id| kernel::region_step(tcx, def_id))
                    {
                        match step {
                            kernel::RegionStep::Open(region) => {
                                if state[region] & (1 << (Counts::BITS - 1)) != 0 {
                                    return Err(Ended {
                                        span,
                                        reason: "the regions this path nests exceed the walk of the regions",
                                    });
                                }
                                state[region] <<= 1;
                            }
                            kernel::RegionStep::Close(region) => {
                                if state[region] & 1 != 0 {
                                    return Err(Ended { span, reason: kernel::REGIONS[region].2 });
                                }
                                state[region] >>= 1;
                            }
                        }
                    } else if let Some(reason) = def_id
                        .and_then(|def_id| kernel::sleeps_or_leaves(tcx, def_id, self.sleepable))
                    {
                        if holds {
                            return Err(Ended { span, reason });
                        }
                    } else if let Some(callee) = callee(tcx, instance, func)
                        && walked(tcx, callee)
                    {
                        if kernel::is_global(tcx, callee.def_id()) {
                            // The kernel checks a global function on its own,
                            // and inside a region admits one that never
                            // sleeps.
                            if holds && self.sleeps(callee, depth + 1) {
                                return Err(Ended {
                                    span,
                                    reason: "global functions that may sleep are not allowed in non-sleepable context",
                                });
                            }
                        } else if self.steps(callee, depth + 1) {
                            let arguments = args
                                .iter()
                                .map(|argument| self.operand(instance, &values, &argument.node))
                                .collect();
                            answers = Some(self.body(callee, state, arguments, depth + 1)?);
                        } else if holds && self.sleeps(callee, depth + 1) {
                            return Err(Ended {
                                span,
                                reason: "a sleepable helper or kfunc is called within a bpf_rcu_read_lock-ed or bpf_preempt_disable-ed region",
                            });
                        }
                    }
                    if let Some(target) = target {
                        // Each count the callee leaves with goes on with the
                        // scalar the callee answers on it.
                        for (state, answer) in answers.unwrap_or_else(|| vec![(state, None)]) {
                            let mut next = values.clone();
                            next.forget(destination.local);
                            if let Some(answer) = answer
                                && destination.projection.is_empty()
                                && let Some((bits, _)) = tracked.get(destination.local)
                            {
                                next.set(destination.local, answer, bits);
                            }
                            join(state, next, *target, &mut work);
                        }
                    }
                }
                TerminatorKind::SwitchInt { discr, targets } => {
                    let listed: Vec<u128> = targets.iter().map(|(value, _)| value).collect();
                    for (value, target) in targets.iter() {
                        let mut next = values.clone();
                        if self.switch(
                            instance,
                            body,
                            &tracked,
                            &mut next,
                            discr,
                            Some(value),
                            &listed,
                        ) {
                            join(state, next, target, &mut work);
                        }
                    }
                    let mut next = values;
                    if self.switch(instance, body, &tracked, &mut next, discr, None, &listed) {
                        join(state, next, targets.otherwise(), &mut work);
                    }
                }
                TerminatorKind::Assert { cond, expected, target, .. } => {
                    let mut next = values;
                    let value = u128::from(*expected);
                    if self.switch(instance, body, &tracked, &mut next, cond, Some(value), &[value])
                    {
                        join(state, next, *target, &mut work);
                    }
                }
                // The drop glue runs where the drop stands, a call of the
                // glue with the counts of the path.
                TerminatorKind::Drop { target, .. } => {
                    let mut answers: Option<Exits> = None;
                    if let Some(glue) = glue(tcx, instance, body, &terminator.kind) {
                        let holds = state.iter().any(|counts| counts & !1 != 0);
                        if self.steps(glue, depth + 1) {
                            answers = Some(self.body(glue, state, vec![None], depth + 1)?);
                        } else if holds && self.sleeps(glue, depth + 1) {
                            return Err(Ended {
                                span,
                                reason: "a sleepable helper or kfunc is called within a bpf_rcu_read_lock-ed or bpf_preempt_disable-ed region",
                            });
                        }
                    }
                    for (state, _) in answers.unwrap_or_else(|| vec![(state, None)]) {
                        join(state, values.clone(), *target, &mut work);
                    }
                }
                TerminatorKind::Return => {
                    let answer = values.scalars.get(&RETURN_PLACE).copied();
                    match exits.iter_mut().find(|(counts, _)| *counts == state) {
                        Some((_, held)) => {
                            *held =
                                held.zip(answer).map(|(held, answer)| held.union(answer, false));
                        }
                        None => exits.push((state, answer)),
                    }
                }
                kind => {
                    for target in kind.successors() {
                        join(state, values.clone(), target, &mut work);
                    }
                }
            }
        }
        Ok(exits)
    }

    /// The scalar an operand holds on the paths of `values`: the scalar of a
    /// tracked local, and the value of an integer constant.
    fn operand(
        &self,
        instance: Instance<'tcx>,
        values: &Values,
        operand: &Operand<'tcx>,
    ) -> Option<Scalar> {
        let tcx = self.tcx;
        match operand {
            Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
                values.scalars.get(&place.local).copied()
            }
            Operand::Constant(constant) => {
                let (bits, _) = integer_bits(tcx, monomorphize(tcx, instance, constant.ty()))?;
                let value = monomorphize(tcx, instance, constant.const_)
                    .try_eval_bits(tcx, ty::TypingEnv::fully_monomorphized())?;
                Some(Scalar::constant(bits, value as u64))
            }
            _ => None,
        }
    }

    /// Runs one statement on the values of a path: a write to a tracked
    /// local replaces what the values know of it with the scalar it writes,
    /// and a comparison records the comparison its boolean holds the answer
    /// of.
    fn statement(
        &self,
        instance: Instance<'tcx>,
        body: &Body<'tcx>,
        tracked: &Tracked,
        values: &mut Values,
        statement: &Statement<'tcx>,
    ) {
        match &statement.kind {
            StatementKind::Assign(assignment) => {
                let (place, rvalue) = &**assignment;
                let written =
                    if place.projection.is_empty() { tracked.get(place.local) } else { None };
                let value = written
                    .map(|(bits, _)| self.rvalue(instance, body, tracked, values, rvalue, bits));
                values.forget(place.local);
                if let Some(((scalar, comparison), (bits, _))) = value.zip(written) {
                    values.set(place.local, scalar, bits);
                    // The boolean records a comparison whose sides read
                    // other locals: a side that reads the written local reads
                    // the value the write replaces.
                    if let Some(comparison) = comparison
                        && comparison.lhs != Side::Local(place.local)
                        && comparison.rhs != Side::Local(place.local)
                    {
                        values.comparisons.insert(place.local, comparison);
                    }
                }
            }
            StatementKind::StorageLive(local) | StatementKind::StorageDead(local) => {
                values.forget(*local);
            }
            _ => {}
        }
    }

    /// The scalar of `bits` bits an rvalue writes, and the comparison its
    /// boolean holds the answer of.
    fn rvalue(
        &self,
        instance: Instance<'tcx>,
        body: &Body<'tcx>,
        tracked: &Tracked,
        values: &Values,
        rvalue: &Rvalue<'tcx>,
        bits: u32,
    ) -> (Scalar, Option<Comparison>) {
        let tcx = self.tcx;
        let width = |operand: &Operand<'tcx>| {
            integer_bits(tcx, monomorphize(tcx, instance, operand.ty(&body.local_decls, tcx)))
        };
        let top = Scalar::top(bits);
        match rvalue {
            Rvalue::Use(operand, _) => (
                self.operand(instance, values, operand).unwrap_or(top),
                tracked.local(operand).and_then(|local| values.comparisons.get(&local).copied()),
            ),
            Rvalue::Cast(CastKind::IntToInt, operand, _) => {
                match (self.operand(instance, values, operand), width(operand)) {
                    (Some(scalar), Some((_, signed))) => (scalar.cast(bits, signed), None),
                    _ => (top, None),
                }
            }
            Rvalue::BinaryOp(
                op @ (BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge),
                operands,
            ) => {
                let (lhs, rhs) = &**operands;
                let Some((width, signed)) = width(lhs) else {
                    return (top, None);
                };
                let side = |operand: &Operand<'tcx>| match tracked.local(operand) {
                    Some(local) => Side::Local(local),
                    None => Side::Known(
                        self.operand(instance, values, operand).unwrap_or(Scalar::top(width)),
                    ),
                };
                let comparison = Comparison {
                    op: *op,
                    lhs: side(lhs),
                    rhs: side(rhs),
                    bits: width,
                    signed,
                    negated: false,
                };
                let scalar = match values.answer(comparison) {
                    Some(answer) => Scalar::constant(1, u64::from(answer)),
                    None => top,
                };
                (scalar, Some(comparison))
            }
            Rvalue::UnaryOp(UnOp::Not, operand) if bits == 1 => {
                let scalar = match self.operand(instance, values, operand).and_then(Scalar::known) {
                    Some(known) => Scalar::constant(1, u64::from(known == 0)),
                    None => top,
                };
                let comparison = tracked
                    .local(operand)
                    .and_then(|local| values.comparisons.get(&local).copied())
                    .map(|comparison| Comparison { negated: !comparison.negated, ..comparison });
                (scalar, comparison)
            }
            _ => (top, None),
        }
    }

    /// Narrows `values` to the edge of a switch where `discr` takes `edge`,
    /// or none of `listed` where `edge` is `None`: the scalar of the
    /// discriminant, and the operands of the comparison a boolean
    /// discriminant holds the answer of. False where the edge carries zero
    /// paths (`is_branch_taken`).
    fn switch(
        &self,
        instance: Instance<'tcx>,
        body: &Body<'tcx>,
        tracked: &Tracked,
        values: &mut Values,
        discr: &Operand<'tcx>,
        edge: Option<u128>,
        listed: &[u128],
    ) -> bool {
        let tcx = self.tcx;
        let Some((bits, _)) =
            integer_bits(tcx, monomorphize(tcx, instance, discr.ty(&body.local_decls, tcx)))
        else {
            return true;
        };
        let scalar = self.operand(instance, values, discr).unwrap_or(Scalar::top(bits));
        let step = |narrowed: Scalar, op: BinOp, value: u128| {
            let constant = Scalar::constant(bits, value as u64);
            if bounds::compare(op, narrowed, constant, false, &[]) == Some(false) {
                return None;
            }
            bounds::refine(op, narrowed, constant, true, false).map(|(narrowed, _)| narrowed)
        };
        let narrowed = match edge {
            Some(value) => step(scalar, BinOp::Eq, value),
            None => {
                listed.iter().try_fold(scalar, |narrowed, value| step(narrowed, BinOp::Ne, *value))
            }
        };
        let Some(narrowed) = narrowed else {
            return false;
        };
        let Some(local) = tracked.local(discr) else {
            return true;
        };
        values.set(local, narrowed, bits);
        match (values.comparisons.get(&local).copied(), narrowed.known()) {
            (Some(comparison), Some(known)) => values.narrow(comparison, known != 0),
            _ => true,
        }
    }
}
