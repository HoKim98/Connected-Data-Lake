//! NVMe Computational Programs command set. Namespace state owns program
//! metadata; execution borrows the endpoint's existing memory ranges.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    ops::Range as ByteRange,
    sync::atomic::{AtomicU32, Ordering},
};

use wasm_direct_core::primitive::{
    Primitive, ShortPrimitive, SplitPrimitive, U64Primitive,
};

pub use crate::consts::compute::{
    CSI, SIGBPF_FRAME_PROGRAM_TYPE, SIGBPF_MEMORY_PROGRAM_TYPE, SIGBPF_PROGRAM_TYPE,
};
use crate::{
    Memory,
    wire::{Command, Completion, Status, Window, u32_at, u64_at},
};

#[derive(Copy, Clone, Debug)]
pub struct Limits {
    pub program_slots: u16,
    pub active_programs: u16,
    pub range_sets: u16,
    pub ranges: u8,
    pub range_granularity: u16,
    pub load_granularity: u8,
    pub downloaded_mib: u64,
    pub program_bytes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            program_slots: 256,
            active_programs: 64,
            range_sets: 1024,
            ranges: 128,
            range_granularity: 2,
            load_granularity: 2,
            downloaded_mib: 64,
            program_bytes: 1024 * 1024,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MemoryRange {
    pub namespace: u32,
    pub length: u32,
    pub start: u64,
}

impl MemoryRange {
    fn read(bytes: &[u8]) -> Self {
        Self {
            namespace: u32_at(bytes, 0),
            length: u32_at(bytes, 4),
            start: u64_at(bytes, 8),
        }
    }

    fn bytes(&self) -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&self.namespace.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.length.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.start.to_le_bytes());
        bytes
    }
}

/// Runtime implementations admit code at activation and retain the resulting
/// executable through the returned handle. Program access uses only Access.
pub trait Runtime {
    type Program;
    fn program_types(&self) -> &[[u8; 32]];
    fn activate(
        &mut self,
        program_type: u8,
        bytes: &[u8],
    ) -> Result<Self::Program, Status>;
    fn execute<M: Memory>(
        &mut self,
        program: &Self::Program,
        parameters: [u64; 2],
        memory: &mut Access<'_, M>,
    ) -> Result<u64, Status>;
    fn work_limit(
        &self,
        _program: &Self::Program,
        _parameters: [u64; 2],
    ) -> Option<u64> {
        None
    }
    fn discard_downloads(&mut self) {}
}

pub struct Access<'a, M: Memory> {
    data: &'a mut [u8],
    ranges: &'a [MemoryRange],
    memory: &'a mut M,
}

impl<M: Memory> Access<'_, M> {
    pub fn length(&self, id: u32) -> Option<u64> {
        if id == 0 {
            Some(self.data.len().to_u64())
        } else {
            self.ranges
                .get((id - 1).to_usize())
                .map(|r| u64::from(r.length))
        }
    }

    pub fn bytes(
        &mut self,
        id: u32,
        offset: u64,
        length: usize,
    ) -> Result<&mut [u8], Status> {
        let end = offset
            .checked_add(length.to_u64())
            .ok_or(Status::MEMORY_RANGE)?;
        if id == 0 {
            if end > self.data.len().to_u64() {
                return Err(Status::MEMORY_RANGE);
            }
            return Ok(
                &mut self.data[offset.to_usize_or_max()..end.to_usize_or_max()]
            );
        }
        let range = self
            .ranges
            .get((id - 1).to_usize())
            .ok_or(Status::RANGE_ID)?;
        if end > u64::from(range.length) {
            return Err(Status::MEMORY_RANGE);
        }
        let start = range
            .start
            .checked_add(offset)
            .ok_or(Status::MEMORY_RANGE)?;
        self.memory
            .bytes(range.namespace, start, length)
            .ok_or(Status::MEMORY_RANGE)
    }
}

struct Program<P> {
    kind: u8,
    identifier_kind: u8,
    identifier: u64,
    fixed: bool,
    bytes: Vec<u8>,
    pieces: Vec<ByteRange<usize>>,
    active: Option<Arc<P>>,
    using: Arc<AtomicU32>,
}

impl<P> Program<P> {
    fn complete(&self) -> bool {
        self.pieces.len() == 1 && self.pieces[0] == (0..self.bytes.len())
    }

    fn busy(&self) -> bool {
        self.using.load(Ordering::Acquire) != 0
    }

    fn insert_piece(&mut self, mut piece: ByteRange<usize>) {
        let first = self.pieces.partition_point(|p| p.end < piece.start);
        let mut last = first;
        while last < self.pieces.len() && self.pieces[last].start <= piece.end {
            piece.start = piece.start.min(self.pieces[last].start);
            piece.end = piece.end.max(self.pieces[last].end);
            last += 1;
        }
        self.pieces.splice(first..last, core::iter::once(piece));
    }
}

struct RangeSet {
    ranges: Arc<[MemoryRange]>,
    using: Arc<AtomicU32>,
}

struct Loan(Arc<AtomicU32>);
impl Loan {
    fn acquire(count: &Arc<AtomicU32>) -> Result<Self, Status> {
        count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                n.checked_add(1)
            })
            .map_err(|_| Status::INTERNAL)?;
        Ok(Self(count.clone()))
    }
}
impl Drop for Loan {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// One in-flight command retains its admitted program and memory-range set.
/// Completion, cancellation, and queue teardown release both through Drop.
pub struct Execution<P> {
    owner: Arc<()>,
    program: Arc<P>,
    ranges: Arc<[MemoryRange]>,
    parameters: [u64; 2],
    data_start: usize,
    data_end: usize,
    _program_loan: Loan,
    _range_loan: Option<Loan>,
}

impl<P> Execution<P> {
    #[cfg(all(feature = "qemu", target_os = "linux"))]
    pub(crate) fn memory_ranges(&self) -> &[MemoryRange] { &self.ranges }

    #[cfg(all(feature = "qemu", target_os = "linux"))]
    pub(crate) fn work_limit<R: Runtime<Program = P>>(
        &self,
        runtime: &R,
    ) -> Option<u64> {
        runtime.work_limit(&self.program, self.parameters)
    }

    #[cfg(all(feature = "qemu", target_os = "linux"))]
    pub(crate) fn references(&self, namespace: u32) -> bool {
        self.ranges.iter().any(|range| range.namespace == namespace)
    }

    /// Run a retained invocation. The caller owns the admitted program and
    /// range set through completion and excludes concurrent memory mutation.
    pub(crate) fn run<R: Runtime<Program = P>, M: Memory>(
        &self,
        runtime: &mut R,
        data: &mut [u8],
        memory: &mut M,
    ) -> Completion {
        (|| {
            let data = data
                .get_mut(self.data_start..self.data_end)
                .ok_or(Status::TRANSFER)?;
            let mut access = Access {
                data,
                ranges: &self.ranges,
                memory,
            };
            runtime.execute(&self.program, self.parameters, &mut access)
        })()
        .into()
    }
}

pub struct Namespace<R: Runtime> {
    owner: Arc<()>,
    id: u32,
    limits: Limits,
    runtime: R,
    programs: BTreeMap<u16, Program<R::Program>>,
    sets: BTreeMap<u16, RangeSet>,
    reachable: Vec<u32>,
}

#[cfg(all(feature = "qemu", target_os = "linux"))]
pub(crate) struct Firmware<P>(BTreeMap<u16, Program<P>>);

impl<R: Runtime> Namespace<R> {
    pub fn new(
        id: u32,
        limits: Limits,
        runtime: R,
        mut reachable: Vec<u32>,
    ) -> Result<Self, Status> {
        if id == 0
            || id == u32::MAX
            || limits.program_slots == 0
            || limits.ranges > 128
            || limits.range_granularity >= 64
            || limits.load_granularity >= 32
            || limits.program_bytes == 0
        {
            return Err(Status::FIELD);
        }
        reachable.sort_unstable();
        reachable.dedup();
        if reachable
            .iter()
            .any(|n| *n == 0 || *n == u32::MAX || *n == id)
        {
            return Err(Status::MEMORY_NAMESPACE);
        }
        Ok(Self {
            owner: Arc::new(()),
            id,
            limits,
            runtime,
            programs: BTreeMap::new(),
            sets: BTreeMap::new(),
            reachable,
        })
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn reachable(&self) -> &[u32] {
        &self.reachable
    }

    pub fn replace_memory_namespaces(&mut self, mut namespaces: Vec<u32>) {
        namespaces.sort_unstable();
        namespaces.dedup();
        self.reachable = namespaces;
        self.sets.clear();
        self.owner = Arc::new(());
    }

    fn index(&self, index: u16) -> Result<(), Status> {
        if index < self.limits.program_slots {
            Ok(())
        } else {
            Err(Status::PROGRAM_INDEX)
        }
    }

    fn namespace(&self, command: &Command) -> Result<(), Status> {
        if command.namespace() == self.id {
            Ok(())
        } else {
            Err(Status::NAMESPACE)
        }
    }

    pub fn device_program(
        &mut self,
        index: u16,
        identifier_kind: u8,
        identifier: u64,
        bytes: Vec<u8>,
    ) -> Result<(), Status> {
        self.index(index)?;
        if identifier_kind > 1 || bytes.is_empty() {
            return Err(Status::FIELD);
        }
        if self.programs.get(&index).is_some_and(Program::busy) {
            return Err(Status::PROGRAM_BUSY);
        }
        let length = bytes.len();
        self.programs.insert(
            index,
            Program {
                kind: 0,
                identifier_kind,
                identifier: if identifier_kind == 0 { 0 } else { identifier },
                fixed: true,
                bytes,
                pieces: alloc::vec![0..length],
                active: None,
                using: Arc::new(AtomicU32::new(0)),
            },
        );
        Ok(())
    }

    fn load(&mut self, command: &Command, data: &[u8]) -> Result<u64, Status> {
        let control = command.0[10];
        let index = control.low_half();
        if control & (1 << 24) != 0 {
            if index != u16::MAX {
                self.index(index)?;
                if !self.programs.contains_key(&index) {
                    return Err(Status::NO_PROGRAM);
                }
            }
            let selected = |i: u16, p: &Program<R::Program>| {
                index == i || index == u16::MAX && !p.fixed
            };
            if self
                .programs
                .iter()
                .any(|(&i, p)| selected(i, p) && p.busy())
            {
                return Err(Status::PROGRAM_BUSY);
            }
            if self.programs.get(&index).is_some_and(|p| p.fixed) {
                return Err(Status::PROGRAM_FIXED);
            }
            self.programs.retain(|&i, p| !selected(i, p));
            return Ok(0);
        }
        self.index(index)?;
        let offset = command.0[15].to_usize();
        let count = command.0[14].to_usize();
        let granularity = 1usize << self.limits.load_granularity.max(2);
        if !offset.is_multiple_of(granularity)
            || !count.is_multiple_of(granularity)
        {
            return Err(Status::FIELD);
        }
        if data.len() < count {
            return Err(Status::TRANSFER);
        }
        if let Some(previous) = self.programs.get(&index) {
            if previous.fixed {
                return Err(Status::PROGRAM_FIXED);
            }
            if previous.busy() {
                return Err(Status::PROGRAM_BUSY);
            }
        }
        if offset == 0 {
            let kind = control.high_half().low_half();
            let identifier_kind = ((control >> 25) & 7).low_half().low_half();
            if identifier_kind > 1 {
                return Err(Status::FIELD);
            }
            if !self.runtime.program_types().iter().any(|d| d[0] == kind) {
                return Err(Status::PROGRAM_TYPE);
            }
            let length = command.0[11].to_usize();
            if length > self.limits.program_bytes.to_usize() {
                return Err(Status::PROGRAM_SIZE);
            }
            let transfer_extent = length
                .checked_add(granularity - 1)
                .map(|n| n & !(granularity - 1))
                .ok_or(Status::PROGRAM_SIZE)?;
            if length == 0 || count > transfer_extent {
                return Err(Status::PROGRAM_DATA);
            }
            let resident: u128 = self
                .programs
                .iter()
                .filter(|(i, p)| **i != index && !p.fixed)
                .map(|(_, p)| u128::from(p.bytes.len().to_u64()))
                .sum();
            if self.limits.downloaded_mib != 0
                && resident + u128::from(length.to_u64())
                    > u128::from(self.limits.downloaded_mib) << 20
            {
                return Err(Status::MAX_BYTES);
            }
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(length)
                .map_err(|_| Status::PROGRAM_RESOURCES)?;
            bytes.resize(length, 0);
            self.programs.insert(
                index,
                Program {
                    kind,
                    identifier_kind,
                    identifier: if identifier_kind == 0 {
                        0
                    } else {
                        command.qword(12)
                    },
                    fixed: false,
                    bytes,
                    pieces: Vec::new(),
                    active: None,
                    using: Arc::new(AtomicU32::new(0)),
                },
            );
        }
        let program =
            self.programs.get_mut(&index).ok_or(Status::NO_PROGRAM)?;
        // PSIZE describes code bytes; LPG rounds only the transfer extent.
        // Padding neither reaches the runtime nor contributes to coverage.
        let transfer_extent = program
            .bytes
            .len()
            .checked_add(granularity - 1)
            .map(|n| n & !(granularity - 1))
            .ok_or(Status::PROGRAM_SIZE)?;
        let end = offset
            .checked_add(count)
            .filter(|end| *end <= transfer_extent)
            .ok_or(Status::PROGRAM_DATA)?;
        program.active = None;
        let end = end.min(program.bytes.len());
        if offset < end {
            program.bytes[offset..end].copy_from_slice(&data[..end - offset]);
            program.insert_piece(offset..end);
        }
        Ok(0)
    }

    fn activation(&mut self, command: &Command) -> Result<u64, Status> {
        let control = command.0[10];
        let index = control.low_half();
        let selection = (control >> 16) & 15;
        if selection > 1 {
            return Err(Status::FIELD);
        }
        if selection == 0 && index == u16::MAX {
            if self.programs.values().any(Program::busy) {
                return Err(Status::PROGRAM_BUSY);
            }
            for program in self.programs.values_mut() {
                program.active = None;
            }
            return Ok(0);
        }
        self.index(index)?;
        let active = self
            .programs
            .values()
            .filter(|p| p.active.is_some())
            .count();
        let program = match self.programs.get_mut(&index) {
            Some(p) => p,
            None if selection == 0 => return Ok(0),
            None => return Err(Status::NO_PROGRAM),
        };
        if selection == 0 {
            if program.busy() {
                return Err(Status::PROGRAM_BUSY);
            }
            program.active = None;
        } else if program.active.is_none() {
            if self.limits.active_programs != 0
                && active >= usize::from(self.limits.active_programs)
            {
                return Err(Status::MAX_ACTIVE);
            }
            if !program.complete() {
                return Err(Status::PROGRAM_DATA);
            }
            program.active = Some(Arc::new(
                self.runtime.activate(program.kind, &program.bytes)?,
            ));
        }
        Ok(0)
    }

    fn ranges<M: Memory>(
        &self,
        count: usize,
        bytes: &[u8],
        memory: &M,
    ) -> Result<Arc<[MemoryRange]>, Status> {
        if self.limits.ranges != 0 && count > usize::from(self.limits.ranges) {
            return Err(Status::MAX_RANGES);
        }
        let extent = count.checked_mul(32).ok_or(Status::FIELD)?;
        if extent > bytes.len() {
            return Err(Status::FIELD);
        }
        let mut ranges: Vec<MemoryRange> = Vec::new();
        // Range administration and execution share this allocation and use
        // the common Internal Error status for allocation failure.
        ranges
            .try_reserve_exact(count)
            .map_err(|_| Status::INTERNAL)?;
        let granularity = 1u64 << self.limits.range_granularity;
        for bytes in bytes[..extent].as_chunks::<32>().0 {
            let range = MemoryRange::read(bytes);
            if self.reachable.binary_search(&range.namespace).is_err() {
                return Err(Status::MEMORY_NAMESPACE);
            }
            let size = memory
                .length(range.namespace)
                .ok_or(Status::MEMORY_NAMESPACE)?;
            let end = range
                .start
                .checked_add(u64::from(range.length))
                .ok_or(Status::MEMORY_RANGE)?;
            if end > size
                || !range.start.is_multiple_of(granularity)
                || u64::from(range.length) % granularity != 0
            {
                return Err(Status::MEMORY_RANGE);
            }
            if ranges.iter().any(|r| {
                r.namespace == range.namespace
                    && r.length != 0
                    && range.length != 0
                    && r.start < end
                    && range.start < r.start + u64::from(r.length)
            }) {
                return Err(Status::OVERLAP);
            }
            ranges.push(range);
        }
        Ok(ranges.into())
    }

    fn range_management<M: Memory>(
        &mut self,
        command: &Command,
        bytes: &[u8],
        memory: &M,
    ) -> Result<u64, Status> {
        let selection = command.0[10] & 15;
        let id = command.0[10].high_half();
        match selection {
            0 => {
                if id != 0 {
                    return Err(Status::FIELD);
                }
                let count = (command.0[11] & 255).to_usize();
                if count == 0 || count > 128 {
                    return Err(Status::FIELD);
                }
                let ranges = self.ranges(count, bytes, memory)?;
                if self.limits.range_sets != 0
                    && self.sets.len() >= usize::from(self.limits.range_sets)
                {
                    return Err(Status::MAX_RANGE_SETS);
                }
                let id = (1..u16::MAX)
                    .find(|id| !self.sets.contains_key(id))
                    .ok_or(Status::MAX_RANGE_SETS)?;
                self.sets.insert(
                    id,
                    RangeSet {
                        ranges,
                        using: Arc::new(AtomicU32::new(0)),
                    },
                );
                Ok(u64::from(id))
            }
            1 if id == u16::MAX => {
                if self
                    .sets
                    .values()
                    .any(|r| r.using.load(Ordering::Acquire) != 0)
                {
                    return Err(Status::RANGE_BUSY);
                }
                self.sets.clear();
                Ok(0)
            }
            1 => {
                let set = self.sets.get(&id).ok_or(Status::RANGE_ID)?;
                if set.using.load(Ordering::Acquire) != 0 {
                    return Err(Status::RANGE_BUSY);
                }
                self.sets.remove(&id);
                Ok(0)
            }
            _ => Err(Status::FIELD),
        }
    }

    pub fn admin<M: Memory>(
        &mut self,
        command: &Command,
        data: &mut [u8],
        memory: &M,
    ) -> Completion {
        let result = (|| {
            if command.opcode() != 6 || command.0[10] & 255 != 6 {
                self.namespace(command)?;
            }
            match command.opcode() {
                0x85 => self.load(command, data),
                0x88 => self.activation(command),
                0x89 => self.range_management(command, data, memory),
                0x02 => {
                    let words = u64::from(command.0[10] >> 16)
                        | u64::from(command.0[11] & 0xffff) << 16;
                    let bytes =
                        (words + 1).checked_mul(4).ok_or(Status::FIELD)?;
                    let length =
                        usize::try_from(bytes).map_err(|_| Status::TRANSFER)?;
                    let out = data.get_mut(..length).ok_or(Status::TRANSFER)?;
                    if command.0[14] & (1 << 23) != 0 {
                        return Err(Status::FIELD);
                    }
                    self.log(
                        command.0[10].low_half().low_half(),
                        command.0[10] & (1 << 8) != 0,
                        command.qword(12),
                        out,
                    )?;
                    Ok(0)
                }
                0x06 => {
                    if command.0[11] >> 24 != u32::from(CSI) {
                        return Err(Status::FIELD);
                    }
                    let out: &mut [u8; 4096] = data
                        .get_mut(..4096)
                        .ok_or(Status::TRANSFER)?
                        .try_into()
                        .map_err(|_| Status::TRANSFER)?;
                    match command.0[10] & 255 {
                        5 => self.identify_namespace(out),
                        6 => Self::identify_controller(out),
                        _ => return Err(Status::FIELD),
                    }
                    Ok(0)
                }
                0x80 => Err(Status::NAMESPACE),
                0x0d => Err(Status::FIELD),
                _ => Err(Status::OPCODE),
            }
        })();
        result.into()
    }

    pub fn begin<M: Memory>(
        &self,
        command: &Command,
        data: &[u8],
        memory: &M,
    ) -> Result<Execution<R::Program>, Status> {
        self.namespace(command)?;
        if command.opcode() != 1 {
            return Err(Status::OPCODE);
        }
        let index = command.0[2].low_half();
        let set_id = command.0[2].high_half();
        let count = command.0[3].to_usize();
        let data_end = command.0[4].to_usize();
        self.index(index)?;
        let program = self.programs.get(&index).ok_or(Status::NO_PROGRAM)?;
        let active = program.active.as_ref().ok_or(Status::INACTIVE)?.clone();
        if data_end > data.len() {
            return Err(Status::TRANSFER);
        }
        let (ranges, range_loan, data_start) = if set_id == 0 {
            let ranges = self.ranges(count, &data[..data_end], memory)?;
            (ranges, None, count.checked_mul(32).ok_or(Status::FIELD)?)
        } else {
            if count != 0 {
                return Err(Status::FIELD);
            }
            let set = self.sets.get(&set_id).ok_or(Status::RANGE_ID)?;
            (set.ranges.clone(), Some(Loan::acquire(&set.using)?), 0)
        };
        Ok(Execution {
            owner: self.owner.clone(),
            program: active,
            ranges,
            parameters: [command.qword(10), command.qword(12)],
            data_start,
            data_end,
            _program_loan: Loan::acquire(&program.using)?,
            _range_loan: range_loan,
        })
    }

    pub fn execute<M: Memory>(
        &mut self,
        execution: Execution<R::Program>,
        data: &mut [u8],
        memory: &mut M,
    ) -> Completion {
        if !Arc::ptr_eq(&execution.owner, &self.owner) {
            return Err(Status::ABORTED).into();
        }
        execution.run(&mut self.runtime, data, memory)
    }

    #[cfg(all(feature = "qemu", target_os = "linux"))]
    pub(crate) fn runtime(&self) -> &R {
        &self.runtime
    }

    #[cfg(all(feature = "qemu", target_os = "linux"))]
    pub(crate) fn stage_firmware(
        &mut self,
        images: Vec<(u16, Vec<u8>)>,
    ) -> Result<Firmware<R::Program>, Status> {
        let mut staged = BTreeMap::new();
        for (index, bytes) in images {
            self.index(index)?;
            if bytes.len() > self.limits.program_bytes as usize
                || staged.contains_key(&index)
                || self.programs.get(&index).is_some_and(|p| !p.fixed)
            {
                return Err(Status::PROGRAM_DATA);
            }
            // Admission executes the same kernel path as program activation.
            // Firmware installation leaves each device program inactive.
            drop(self.runtime.activate(0, &bytes)?);
            let length = bytes.len();
            staged.insert(
                index,
                Program {
                    kind: 0,
                    identifier_kind: 0,
                    identifier: 0,
                    fixed: true,
                    bytes,
                    pieces: alloc::vec![0..length],
                    active: None,
                    using: Arc::new(AtomicU32::new(0)),
                },
            );
        }
        Ok(Firmware(staged))
    }

    #[cfg(all(feature = "qemu", target_os = "linux"))]
    pub(crate) fn install_firmware(&mut self, mut image: Firmware<R::Program>) {
        // QEMU closes subsystem admission and drains every outstanding owner
        // before installing an already admitted image. Downloaded programs and
        // their memory range sets retain their state across activation.
        self.programs.retain(|_, p| !p.fixed);
        self.programs.append(&mut image.0);
    }

    pub fn power_on(&mut self) {
        self.owner = Arc::new(());
        self.programs.retain(|_, p| {
            p.active = None;
            p.fixed
        });
        self.sets.clear();
    }

    pub fn sanitize(&mut self) -> Result<(), Status> {
        if self.programs.values().any(Program::busy) {
            return Err(Status::PROGRAM_RESOURCES);
        }
        self.programs.retain(|_, program| {
            if program.fixed {
                return true;
            }
            program.active = None;
            for byte in &mut program.bytes {
                // The image is erased before its allocation is released.
                unsafe {
                    core::ptr::write_volatile(byte, 0);
                }
            }
            false
        });
        self.runtime.discard_downloads();
        Ok(())
    }

    pub fn identify_namespace(&self, bytes: &mut [u8; 4096]) {
        bytes.fill(0);
        bytes[..2].copy_from_slice(&self.limits.active_programs.to_le_bytes());
        bytes[2..4].copy_from_slice(&self.limits.range_sets.to_le_bytes());
        bytes[4..6]
            .copy_from_slice(&self.limits.range_granularity.to_le_bytes());
        bytes[6] = self.limits.ranges;
        bytes[8..16].copy_from_slice(&self.limits.downloaded_mib.to_le_bytes());
        bytes[16] = self.limits.load_granularity;
    }

    pub fn identify_controller(bytes: &mut [u8; 4096]) {
        bytes.fill(0);
        bytes[..4].copy_from_slice(&0x0001_0300u32.to_le_bytes());
    }

    pub fn log(
        &self,
        id: u8,
        identifiers_only: bool,
        offset: u64,
        bytes: &mut [u8],
    ) -> Result<(), Status> {
        if offset & 3 != 0 {
            return Err(Status::FIELD);
        }
        let mut output = Window::new(offset, bytes);
        match id {
            0x82 => {
                output.put(
                    0,
                    &u32::from(self.limits.program_slots).to_le_bytes(),
                );
                for (&index, program) in &self.programs {
                    let mut row = [0; 64];
                    row[0] = if program.fixed { 2 } else { 1 };
                    row[0] |= u8::from(program.active.is_some()) << 2
                        | program.identifier_kind << 3;
                    row[1] = program.kind;
                    row[8..16]
                        .copy_from_slice(&program.identifier.to_le_bytes());
                    output.put(64 + u64::from(index) * 64, &row);
                }
            }
            0x83 => {
                let descriptors = self.runtime.program_types();
                output.put(
                    0,
                    &u32::from_usize_or_max(descriptors.len()).to_le_bytes(),
                );
                for (i, descriptor) in descriptors.iter().enumerate() {
                    output.put(32 + i.to_u64() * 32, descriptor);
                }
            }
            0x84 => {
                output.put(
                    0,
                    &(u32::from_usize_or_max(self.sets.len()) + 1)
                        .to_le_bytes(),
                );
                let mut offset = 36u64;
                for (&id, set) in &self.sets {
                    let count = if identifiers_only {
                        0
                    } else {
                        u32::from_usize_or_max(set.ranges.len())
                    };
                    output.put(offset, &id.to_le_bytes());
                    output.put(offset + 2, &count.to_le_bytes());
                    offset += 32;
                    for range in set.ranges.iter().take(count.to_usize()) {
                        output.put(offset, &range.bytes());
                        offset += 32;
                    }
                }
            }
            _ => return Err(Status::LOG),
        }
        Ok(())
    }
}
