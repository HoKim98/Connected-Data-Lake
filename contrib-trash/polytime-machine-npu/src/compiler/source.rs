//! Source call graph of the device candidates of one PolyASM image: the call
//! sites into each candidate root and the closure each root reaches.

use std::collections::{BTreeMap, BTreeSet};

use polyasm_format::{
    executable::Opcode,
    ir::{Architecture, Program as _, Site},
};
use polytime_core::ir::Image;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MarkedCallsite {
    pub caller_record: u32,
    pub call_pc: u32,
    pub callee_record: u32,
    /// The marked callable is reached through this exact direct call.
    pub(crate) carries_hint: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarkedRoot {
    pub root_record: u32,
    /// Every statically reached function belongs to one whole marked call.
    pub(crate) reachable_records: Vec<u32>,
}

/// A source instruction requiring an execution service outside this device
/// closure. Its exact record and PC accompany the runtime's deferred result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClosureIssue {
    pub(crate) record: u32,
    pub(crate) pc: u32,
    pub(crate) opcode: Opcode,
    pub(crate) reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RootAdmission {
    pub(crate) root_record: u32,
    pub(crate) issues: Vec<ClosureIssue>,
    /// Source failure exits retained alongside lowerer shape/argument
    /// bindings.
    pub(crate) guarded_exits: Vec<ClosureIssue>,
}

#[derive(Clone, Debug)]
pub struct SourcePlan {
    marked_calls: Vec<MarkedCallsite>,
    roots: Vec<MarkedRoot>,
}

/// A call edge of the source closure. An operator row stays out: the row is
/// the device's work, and its portable body is the CPU's answer to it.
fn direct_call(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
    )
}

fn direct_edges(
    image: &Image,
    record: u32,
    architecture: Architecture,
) -> Result<Vec<MarkedCallsite>, String> {
    let program = image.program();
    let function = program
        .function_by_record(record)
        .ok_or_else(|| format!("PolyASM record {record} is absent"))?;
    let mut edges = Vec::new();
    for index in 0..function.count {
        let step = function
            .first
            .checked_add(index)
            .and_then(|at| program.at(at))
            .ok_or_else(|| {
                format!("PolyASM record {record} instruction {index} is absent")
            })?;
        let hinted = step.requested.architecture() == Some(architecture);
        if !direct_call(step.opcode) {
            continue;
        }
        let callee_record =
            program.callee(Site { record, index }).ok_or_else(|| {
                format!("PolyASM call {record}:{} has no callee", step.pc)
            })?;
        edges.push(MarkedCallsite {
            caller_record: record,
            call_pc: step.pc,
            callee_record,
            carries_hint: hinted,
        });
    }
    Ok(edges)
}

/// The records an indirect call enters: every record whose entry a
/// relocation resolved into code or data ([`Image::addressed`]).
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn addressed_records(
    image: &Image,
) -> Result<BTreeSet<u32>, String> {
    let program = image.program();
    let addressed = image.addressed().iter().copied().collect::<BTreeSet<_>>();
    let mut found = BTreeSet::new();
    for record in program.records() {
        let function = program
            .function_by_record(record)
            .ok_or_else(|| format!("PolyASM record {record} is absent"))?;
        if function.count == 0 {
            continue;
        }
        let entry = program.at(function.first).ok_or_else(|| {
            format!("PolyASM record {record} entry is absent")
        })?;
        if addressed.contains(&entry.pc) {
            found.insert(record);
        }
    }
    Ok(found)
}

/// Whether one of `records` carries an operator row.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn computes_rows(image: &Image, records: &[u32]) -> bool {
    let program = image.program();
    records.iter().any(|&record| {
        (0..polyasm_format::ir::Program::length(program, record)).any(|index| {
            polyasm_format::ir::Program::at(program, Site { record, index })
                .is_some_and(|opcode| {
                    polyasm_format::operator::call(&opcode).is_some()
                })
        })
    })
}

/// Whether one of `records` carries an indirect call.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn calls_indirect(image: &Image, records: &[u32]) -> bool {
    let program = image.program();
    records.iter().any(|&record| {
        (0..polyasm_format::ir::Program::length(program, record)).any(|index| {
            polyasm_format::ir::Program::at(program, Site { record, index })
                .is_some_and(|opcode| opcode.opcode() == Opcode::CallIndirect)
        })
    })
}

/// Every indirect call site of the image: (caller record, call PC).
fn indirect_sites(image: &Image) -> Result<Vec<(u32, u32)>, String> {
    let program = image.program();
    let mut sites = Vec::new();
    for record in program.records() {
        let function = program
            .function_by_record(record)
            .ok_or_else(|| format!("PolyASM record {record} is absent"))?;
        for index in 0..function.count {
            let step = function
                .first
                .checked_add(index)
                .and_then(|at| program.at(at))
                .ok_or_else(|| {
                    format!(
                        "PolyASM record {record} instruction {index} is absent"
                    )
                })?;
            if step.opcode == Opcode::CallIndirect {
                sites.push((record, step.pc));
            }
        }
    }
    Ok(sites)
}

/// Whether `record` is an allocator entry point of the language ABI: a
/// closure walk stops there, since a fresh buffer of the call is an origin of
/// its own.
fn allocator(image: &Image, record: u32) -> bool {
    crate::lift::calls::allocator(::polyasm_format::ir::Program::record_name(
        image, record,
    ))
    .is_some()
}

/// The allocator entry points the records of a closure call directly: the
/// closure walk stops at them, and a device stage replaces each.
pub(crate) fn allocator_callees(
    image: &Image,
    records: &[u32],
) -> Result<BTreeSet<u32>, String> {
    let mut found = BTreeSet::new();
    for &record in records {
        for edge in direct_edges(image, record, Architecture::Npu)? {
            if allocator(image, edge.callee_record) {
                found.insert(edge.callee_record);
            }
        }
    }
    Ok(found)
}

impl SourcePlan {
    pub fn roots(&self) -> &[MarkedRoot] {
        &self.roots
    }

    /// The plan of `roots`: every direct call site into one of them, its NPU
    /// hint read as a mark, and the closure each root reaches. The direct
    /// edges of every record are read once; each closure walks them.
    pub(crate) fn of_roots(
        image: &Image,
        roots: &BTreeSet<u32>,
    ) -> Result<Self, String> {
        Self::of_entered_roots(image, roots, &BTreeSet::new())
    }

    /// [`Self::of_roots`], where each root of `entered` (a record an
    /// indirect call enters) takes every indirect call site of the image:
    /// the bound site enters it where the call names its entry.
    pub(crate) fn of_entered_roots(
        image: &Image,
        roots: &BTreeSet<u32>,
        entered: &BTreeSet<u32>,
    ) -> Result<Self, String> {
        let program = image.program();
        let mut calls = BTreeMap::<(u32, u32, u32), MarkedCallsite>::new();
        let indirect = if entered.is_empty() {
            Vec::new()
        } else {
            indirect_sites(image)?
        };
        for &root in roots.iter().filter(|root| entered.contains(root)) {
            for &(caller_record, call_pc) in &indirect {
                calls.insert(
                    (caller_record, call_pc, root),
                    MarkedCallsite {
                        caller_record,
                        call_pc,
                        callee_record: root,
                        carries_hint: false,
                    },
                );
            }
        }
        let mut edges = BTreeMap::<u32, Vec<u32>>::new();
        for record in program.records() {
            let mut callees = Vec::new();
            for edge in direct_edges(image, record, Architecture::Npu)? {
                if roots.contains(&edge.callee_record) {
                    calls.insert(
                        (edge.caller_record, edge.call_pc, edge.callee_record),
                        edge,
                    );
                }
                if !allocator(image, edge.callee_record) {
                    callees.push(edge.callee_record);
                }
            }
            edges.insert(record, callees);
        }
        let mut marked_roots = Vec::with_capacity(roots.len());
        for &root_record in roots {
            program.function_by_record(root_record).ok_or_else(|| {
                format!("PolyASM record {root_record} is absent")
            })?;
            let mut visited = BTreeSet::from([root_record]);
            let mut pending = vec![root_record];
            while let Some(record) = pending.pop() {
                for &callee in edges.get(&record).into_iter().flatten() {
                    if visited.insert(callee) {
                        pending.push(callee);
                    }
                }
            }
            marked_roots.push(MarkedRoot {
                root_record,
                reachable_records: visited.into_iter().collect(),
            });
        }
        Ok(Self {
            marked_calls: calls.into_values().collect(),
            roots: marked_roots,
        })
    }

    /// Every record a direct call of the image enters, and whether some call
    /// into it carries a placement hint naming `architecture`: the roots any
    /// discovery starts from.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn called_records(
        image: &Image,
        architecture: Architecture,
    ) -> Result<BTreeMap<u32, bool>, String> {
        let mut called = BTreeMap::<u32, bool>::new();
        for record in image.program().records() {
            for edge in direct_edges(image, record, architecture)? {
                *called.entry(edge.callee_record).or_default() |=
                    edge.carries_hint;
            }
        }
        Ok(called)
    }

    /// The call sites into `record`.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn calls_into(
        &self,
        record: u32,
    ) -> impl Iterator<Item = &MarkedCallsite> {
        self.marked_calls
            .iter()
            .filter(move |call| call.callee_record == record)
    }

    /// The root a stage's `entry` (`{"record": n}`) names.
    pub(crate) fn entry(
        &self,
        entry: &polytime_core::json::Value,
    ) -> Result<u32, String> {
        let record = entry
            .get("record")
            .and_then(polytime_core::json::Value::as_u64)
            .and_then(|record| u32::try_from(record).ok())
            .ok_or_else(|| format!("stage entry {entry} requires a record"))?;
        if !self.roots.iter().any(|root| root.root_record == record) {
            return Err(format!(
                "stage record {record} is outside the admitted roots"
            ));
        }
        Ok(record)
    }

    /// Read every instruction reached by each marked root. The request only
    /// selects this walk; the code and the lowerer's products decide placement.
    /// The portability scan names every opcode, host call and closure edge
    /// that a device copy of the closure leaves to the CPU: indirect and host
    /// calls, runtime and packet services, atomics, function addresses,
    /// writable static data and nested accelerator requests.
    pub(crate) fn admissions(
        &self,
        image: &Image,
    ) -> Result<Vec<RootAdmission>, String> {
        let program = image.program();
        let read_only = image.read_only();
        self.roots.iter().map(|root| {
            let mut issues = Vec::new();
            let mut guarded_exits = Vec::new();
            for &record in &root.reachable_records {
                let function = program.function_by_record(record)
                    .ok_or_else(|| format!("PolyASM closure record {record} is absent"))?;
                if record != root.root_record && function.architecture.is_some() {
                    issues.push(ClosureIssue { record, pc: function.start, opcode: Opcode::Call,
                        reason: format!("nested {:?} request requires a host scheduler",
                            function.architecture) });
                }
                for index in 0..function.count {
                    let step = function.first.checked_add(index)
                        .and_then(|at| program.at(at))
                        .ok_or_else(|| format!("PolyASM closure instruction {record}:{index} is absent"))?;
                    if let Some(architecture) = step.requested.architecture() {
                        issues.push(ClosureIssue { record, pc: step.pc, opcode: step.opcode,
                            reason: format!("nested {architecture:?} call request requires a host scheduler") });
                    }
                    let name = format!("{:?}", step.opcode);
                    let reason = match step.opcode {
                        // A linked DataAddress operand carries the placed
                        // address in its first relocation word.
                        Opcode::DataAddress if !read_only.iter().any(|range|
                            range.contains(&(step.address_target_index as usize))) => Some(format!(
                            "static data {:#x} is writable; the device holds a compile-time copy",
                            step.address_target_index)),
                        Opcode::FunctionAddress => Some(String::from(
                            "function address requires the host code space")),
                        _ if name.starts_with("Atomic") => Some(String::from(
                            "atomic access requires coherence with host threads")),
                        _ if name.starts_with("Packet") => Some(String::from(
                            "packet context requires a host service")),
                        _ => None,
                    };
                    if let Some(reason) = reason {
                        issues.push(ClosureIssue { record, pc: step.pc,
                            opcode: step.opcode, reason });
                    }
                    let reason = match step.opcode {
                        // A call into a body that only traps is a failure
                        // exit of its caller, as a trap in place is.
                        Opcode::Trap => {
                            guarded_exits.push(ClosureIssue { record, pc: step.pc,
                                opcode: step.opcode, reason: String::from(
                                    "source failure exit requires lowerer shape and argument bindings") });
                            None
                        }
                        Opcode::CallIndirect => Some(String::from(
                            "indirect call requires a closed device target set")),
                        Opcode::CallIndirectHost => Some(format!(
                            "system call {} requires a host service", step.aux)),
                        Opcode::EpipeRunHost | Opcode::RuntimeWorkRead
                        | Opcode::RuntimeWorkAbort | Opcode::RuntimeWorkWake
                        | Opcode::RuntimeWorkWakeCurrent => Some(String::from(
                            "runtime operation requires a host service")),
                        _ => None,
                    };
                    if let Some(reason) = reason {
                        issues.push(ClosureIssue { record, pc: step.pc,
                            opcode: step.opcode, reason });
                    }
                }
            }
            Ok(RootAdmission { root_record: root.root_record, issues, guarded_exits })
        }).collect()
    }

    /// The linear class of one root whose portability scan names issues: the
    /// device runs the closure over the whole 32-bit guest linear block at
    /// the addresses the CPU uses, so identity-mapped memory carries
    /// writable statics, function addresses (the linked PCs agree), indirect
    /// calls (the lowering's address-taken superset), atomics (the guest
    /// thread waits in the call) and nested requests (plain device calls).
    /// Host and runtime services lower to trap stubs whose call the runtime
    /// undoes and hands to the CPU body. Packet contexts need a host packet
    /// and images with 64-bit addresses exceed the device block: both stay
    /// with the port class. `Ok` admits the root.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn linear_admission(
        image: &Image,
        admission: &RootAdmission,
    ) -> Result<(), String> {
        if image.pointer_width()
            != polyasm_format::syscall::PointerWidth::Bits32
        {
            return Err(String::from(
                "64-bit guest addresses exceed the 4 GiB device linear block",
            ));
        }
        match admission
            .issues
            .iter()
            .find(|issue| format!("{:?}", issue.opcode).starts_with("Packet"))
        {
            Some(issue) => Err(format!(
                "{} at {}:{} ({:?})",
                issue.reason, issue.record, issue.pc, issue.opcode
            )),
            None => Ok(()),
        }
    }

    /// The plan of the roots in `admitted` alone.
    pub(crate) fn retaining_roots(&self, admitted: &BTreeSet<u32>) -> Self {
        Self {
            marked_calls: self.marked_calls.clone(),
            roots: self
                .roots
                .iter()
                .filter(|root| admitted.contains(&root.root_record))
                .cloned()
                .collect(),
        }
    }
}

/// Differential run of one marked callee. The runtime executes generated
/// cases through the compiled stage; this module supplies the cases, the CPU
/// body of the same callee on the PolyASM interpreter, and the agreement rule.
/// One disagreement keeps every call site of that callee on its CPU body.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub mod differential {
    use crate::consts::compiler::source::differential::{
        REFERENCE_HEAP_SHARE, REFERENCE_STACK_ALIGN, REFERENCE_STACK_BYTES,
    };

    /// The CPU body of one callee on the PolyASM interpreter over a guest
    /// memory the caller lays out. Guest addresses equal the offsets the
    /// runtime's call words carry, so one layout serves both executions. The
    /// memory holds the image's data and the heap its allocator grows into up
    /// to the image's heap ceiling, then the spans [`Self::allocate`]
    /// reserves, then the stack of each call.
    pub struct CpuReference {
        interpreter: crate::compiler::linear::LinearReference,
        memory: Vec<u8>,
        /// The end of the reserved spans: the next span starts at or past it.
        spans: u64,
    }

    impl CpuReference {
        pub fn open(polyasm: &[u8]) -> Result<Self, String> {
            let heap_end = polytime_core::geometry::stack_base_for(
                polyasm_format::syscall::PointerWidth::Bits32,
            )
            .ok_or("PolyASM reference interpreter: the guest geometry")?
                / REFERENCE_HEAP_SHARE;
            let image = polytime_core::ir::Image::try_linked(
                polytime_core::ir::LinkedBytes {
                    bytes: polyasm.to_vec(),
                    heap_end: Some(heap_end),
                },
            )
            .map_err(|error| {
                format!("PolyASM reference interpreter: {error:?}")
            })?;
            if image.memory_bytes() > heap_end {
                return Err(format!(
                    "PolyASM reference interpreter: the image declares {} \
                     bytes over a heap ceiling of {heap_end}",
                    image.memory_bytes()
                ));
            }
            let interpreter =
                crate::compiler::linear::LinearReference::of(&image)?;
            let mut memory = vec![0_u8; heap_end as usize];
            let data = image.data();
            memory
                .get_mut(..data.len())
                .ok_or("PolyASM reference interpreter: the image data")?
                .copy_from_slice(data);
            Ok(Self {
                interpreter,
                memory,
                spans: heap_end,
            })
        }

        /// The memory range of `bytes` guest bytes at `address`.
        fn range(
            &self,
            address: u64,
            bytes: usize,
        ) -> Result<core::ops::Range<usize>, String> {
            let start = usize::try_from(address).map_err(|_| {
                format!("PolyASM reference address {address:#x}")
            })?;
            start
                .checked_add(bytes)
                .filter(|&end| end <= self.memory.len())
                .map(|end| start..end)
                .ok_or_else(|| {
                    format!(
                        "PolyASM reference range {address:#x}+{bytes} past \
                         the guest memory"
                    )
                })
        }

        pub fn write(
            &mut self,
            address: u64,
            bytes: &[u8],
        ) -> Result<(), String> {
            let range = self.range(address, bytes.len())?;
            self.memory[range].copy_from_slice(bytes);
            Ok(())
        }

        pub fn read(
            &mut self,
            address: u64,
            bytes: usize,
        ) -> Result<Vec<u8>, String> {
            let range = self.range(address, bytes)?;
            Ok(self.memory[range].to_vec())
        }

        /// Enter `record` with `arguments` in its argument registers and
        /// answer its result register. The call's stack lies past the last
        /// span.
        pub fn call_with(
            &mut self,
            record: u32,
            arguments: &[u64],
        ) -> Result<u64, String> {
            let stack = self.spans.next_multiple_of(REFERENCE_STACK_ALIGN)
                + REFERENCE_STACK_BYTES;
            let length = usize::try_from(stack)
                .map_err(|_| "PolyASM reference stack past host memory")?;
            if self.memory.len() < length {
                self.memory.resize(length, 0);
            }
            // SAFETY: the block is this reference's own memory, writable and
            // unaliased for the call, and its null host makes the block the
            // whole guest memory.
            let call = unsafe {
                self.interpreter.call(
                    record,
                    self.memory.as_mut_ptr(),
                    core::ptr::null(),
                    stack,
                    arguments,
                    stack,
                )
            }
            .map_err(|error| format!("CPU body of record {record}: {error}"))?;
            Ok(call.answer)
        }

        /// Reserve `bytes` guest bytes at `alignment` and answer their address.
        pub fn allocate(
            &mut self,
            bytes: usize,
            alignment: usize,
        ) -> Result<u64, String> {
            let at = self.spans.next_multiple_of(alignment.max(1) as u64);
            let end = at
                .checked_add(bytes as u64)
                .ok_or("PolyASM reference allocation past the guest memory")?;
            let length = usize::try_from(end)
                .map_err(|_| "PolyASM reference allocation past host memory")?;
            if self.memory.len() < length {
                self.memory.resize(length, 0);
            }
            self.spans = end;
            Ok(at)
        }
    }
}
