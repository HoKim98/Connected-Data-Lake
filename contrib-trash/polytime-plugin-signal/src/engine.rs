// SPDX-License-Identifier: GPL-2.0-or-later
#[path = "engine/boolean.rs"]
mod boolean;
#[path = "engine/bpf.rs"]
mod bpf;
#[path = "engine/judgment.rs"]
mod judgment;
#[path = "engine/owned.rs"]
mod owned;

use super::types::{CIRCUIT_INPUT_WIRES, Gate, Options, Outcome, Rule};
use core::{
    alloc::Layout,
    ops::{Deref, DerefMut},
    ptr::NonNull,
};

pub(crate) const SCALAR: u8 = 1;
pub(crate) const CONTEXT: u8 = 2;
pub(crate) const STACK: u8 = 3;
pub(crate) const AND: u32 = 0;
pub(crate) const OR: u32 = 1;
pub(crate) const XOR: u32 = 2;

/// Supplies admission memory and a periodic cancellation point.
///
/// # Safety
/// Each allocation must exclusively own at least `layout.size()` bytes with
/// `layout.align()` alignment until its matching release. Live allocations
/// must be disjoint, and release must use the original allocation and layout.
pub(crate) unsafe trait Memory {
    fn allocate(&self, layout: Layout) -> Option<NonNull<u8>>;

    /// # Safety
    /// `allocation` must be a live allocation from this instance with the
    /// original `layout`. The caller relinquishes all access to its storage.
    unsafe fn release(&self, allocation: NonNull<u8>, layout: Layout);

    /// Returns true to continue; false classifies the admission as
    /// resource-limited.
    fn checkpoint(&self) -> bool {
        true
    }
}

/// Private implementations contain only integer fields and arrays thereof.
///
/// # Safety
/// Implementations must admit all-zero storage and support bytewise copying.
pub(crate) unsafe trait Zero: Copy {}
// SAFETY: All bit patterns represent valid integers.
unsafe impl Zero for u8 {}
// SAFETY: All bit patterns represent valid integers.
unsafe impl Zero for u32 {}
// SAFETY: All bit patterns represent valid integers.
unsafe impl Zero for u64 {}
// SAFETY: All bit patterns represent signed integers.
unsafe impl Zero for i32 {}

pub(crate) struct Buffer<'a, T: Zero, M: Memory + ?Sized> {
    pointer: NonNull<T>,
    count: usize,
    layout: Layout,
    memory: &'a M,
}

impl<'a, T: Zero, M: Memory + ?Sized> Buffer<'a, T, M> {
    pub(crate) fn new(count: usize, memory: &'a M) -> Option<Self> {
        let layout = Layout::array::<T>(count).ok()?;
        if layout.size() == 0 {
            return None;
        }
        let allocation = memory.allocate(layout)?;
        // SAFETY: Memory supplies exclusive, aligned storage of this size.
        // Zero's private implementations admit zero initialization.
        unsafe {
            allocation.as_ptr().write_bytes(0, layout.size());
        }
        Some(Self {
            pointer: allocation.cast(),
            count,
            layout,
            memory,
        })
    }

    pub(crate) fn copy_element(&mut self, source: usize, destination: usize) {
        assert!(
            source < self.count
                && destination < self.count
                && source != destination
        );
        // SAFETY: Bounds establish two disjoint initialized elements. Exclusive
        // access to the buffer covers both, and T supports bytewise copying.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.pointer.as_ptr().add(source),
                self.pointer.as_ptr().add(destination),
                1,
            );
        }
    }
}

impl<T: Zero, M: Memory + ?Sized> Deref for Buffer<'_, T, M> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        // SAFETY: The allocation holds count initialized elements for this
        // borrow.
        unsafe {
            core::slice::from_raw_parts(self.pointer.as_ptr(), self.count)
        }
    }
}

impl<T: Zero, M: Memory + ?Sized> DerefMut for Buffer<'_, T, M> {
    fn deref_mut(&mut self) -> &mut [T] {
        // SAFETY: Exclusive buffer access supplies exclusive initialized
        // elements.
        unsafe {
            core::slice::from_raw_parts_mut(self.pointer.as_ptr(), self.count)
        }
    }
}

impl<T: Zero, M: Memory + ?Sized> Drop for Buffer<'_, T, M> {
    fn drop(&mut self) {
        // SAFETY: Buffer owns this allocation, and Drop ends all access exactly
        // once.
        unsafe {
            self.memory.release(self.pointer.cast(), self.layout);
        }
    }
}

#[derive(Copy, Clone, Default)]
struct Node {
    low: u32,
    high: u32,
    variable: u32,
}

pub(crate) struct Circuit<'a> {
    nodes: &'a [Node],
    outputs: &'a [u32],
}

impl Circuit<'_> {
    pub(crate) fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub(crate) fn gate(&self, index: usize) -> Option<(u32, u32, u32)> {
        if index < 2 {
            return None;
        }
        self.nodes
            .get(index)
            .map(|node| (node.variable, node.low, node.high))
    }

    pub(crate) fn outputs(&self) -> &[u32] {
        self.outputs
    }
}
#[derive(Copy, Clone, Default)]
struct Cache {
    a: u32,
    b: u32,
    result: u32,
    operation: u32,
}
#[derive(Copy, Clone, Default)]
struct Frame {
    a: u32,
    b: u32,
    variable: u32,
    high_a: u32,
    high_b: u32,
    low: u32,
    phase: u32,
}
#[derive(Copy, Clone)]
pub(crate) struct Word {
    pub(crate) bits: [u32; 64],
    pub(crate) offset: i32,
    pub(crate) kind: u8,
}
// SAFETY: Each structure contains only integers or arrays of integers.
unsafe impl Zero for Node {}
// SAFETY: Each structure contains only integers or arrays of integers.
unsafe impl Zero for Cache {}
// SAFETY: Each structure contains only integers or arrays of integers.
unsafe impl Zero for Frame {}
// SAFETY: Each structure contains only integers or arrays of integers.
unsafe impl Zero for Word {}
impl Word {
    pub(crate) fn constant(&self, width: usize) -> Option<u64> {
        let mut value = 0;
        for (index, &bit) in self.bits[..width].iter().enumerate() {
            if bit > 1 {
                return None;
            }
            value |= u64::from(bit) << index;
        }
        Some(value)
    }

    pub(crate) fn literal(value: u64) -> Self {
        let mut word = Self {
            bits: [0; 64],
            offset: 0,
            kind: SCALAR,
        };
        for (index, bit) in word.bits.iter_mut().enumerate() {
            *bit = u32::from((value >> index) & 1 != 0);
        }
        word
    }
}

pub(crate) struct Engine<'a, M: Memory + ?Sized> {
    pub(crate) memory: &'a M,
    pub(crate) result: &'a mut Outcome,
    nodes: Buffer<'a, Node, M>,
    unique: Buffer<'a, u32, M>,
    cache: Buffer<'a, Cache, M>,
    frames: Buffer<'a, Frame, M>,
    landings: Buffer<'a, u8, M>,
    pub(crate) arguments: Buffer<'a, Word, M>,
    input_order: Option<Buffer<'a, u32, M>>,
    pub(crate) assignment: Option<Buffer<'a, u64, M>>,
    output: Option<Buffer<'a, u32, M>>,
    pub(crate) options: Options,
    pub(crate) used: u32,
    pub(crate) peak: u32,
    pub(crate) collect_at: u32,
    pub(crate) covered: u32,
    work: u64,
}

fn bucket(a: u32, b: u32, c: u32) -> usize {
    wide(
        a.wrapping_mul(0x9e3779b1)
            ^ b.wrapping_mul(0x85ebca6b)
            ^ c.wrapping_mul(0xc2b2ae35),
    )
}

impl<'a, M: Memory + ?Sized> Engine<'a, M> {
    pub(crate) fn new(
        memory: &'a M,
        result: &'a mut Outcome,
        options: Options,
        count: usize,
        output: bool,
    ) -> Option<Self> {
        Self::with_arguments(memory, result, options, count, output, 5)
    }

    pub(crate) fn with_arguments(
        memory: &'a M,
        result: &'a mut Outcome,
        options: Options,
        count: usize,
        output: bool,
        arguments: usize,
    ) -> Option<Self> {
        if !(1..=1024).contains(&arguments) { return None; }
        let slots = (wide(options.nodes) * 2).next_power_of_two();
        Some(Self {
            memory,
            result,
            nodes: Buffer::new(wide(options.nodes), memory)?,
            unique: Buffer::new(slots, memory)?,
            cache: Buffer::new(slots, memory)?,
            frames: Buffer::new(arguments * 64 + 1, memory)?,
            landings: Buffer::new(count, memory)?,
            arguments: Buffer::new(arguments, memory)?,
            input_order: None,
            assignment: None,
            output: if output {
                Some(Buffer::new(64, memory)?)
            } else {
                None
            },
            options,
            used: 2,
            peak: 2,
            collect_at: options.nodes / 2,
            covered: 0,
            work: 0,
        })
    }

    pub(crate) fn order_inputs(&mut self, offsets: &[u16]) -> Option<()> {
        if offsets.is_empty() { return Some(()); }
        let count = self.arguments.len();
        if offsets.len() != count { return None; }
        let mut variables = Buffer::<u64, M>::new(count * 64, self.memory)?;
        for bit in 0..64 {
            for (argument, &offset) in offsets.iter().enumerate() {
                variables[bit * count + argument] =
                    ((bit + usize::from(offset)) as u64) << 32
                    | (argument as u64) << 16 | bit as u64;
            }
        }
        variables.sort_unstable();
        let mut order = Buffer::new(count * 64, self.memory)?;
        for (rank, &entry) in variables.iter().enumerate() {
            let argument = ((entry >> 16) & 0xffff) as usize;
            let bit = (entry & 0xffff) as usize;
            order[bit * count + argument] = narrow(rank);
        }
        self.input_order = Some(order);
        Some(())
    }

    pub(crate) fn inputs(&mut self) {
        let count = self.arguments.len();
        for bit in 0..64 {
            for argument in 0..count {
                self.arguments[argument].kind = SCALAR;
                let variable = self.input_order.as_ref()
                    .map_or(narrow(bit * count + argument), |order| order[bit * count + argument]);
                self.arguments[argument].bits[bit] = self.node(variable, 0, 1);
            }
        }
    }
}

impl<M: Memory + ?Sized> Engine<'_, M> {
    pub(crate) fn collect(&mut self, roots: &mut [u32]) -> bool {
        let old = self.used;
        let Some(mut map) = Buffer::<u32, M>::new(wide(old), self.memory) else {
            self.fail(3); return false;
        };
        let marked = u32::MAX;
        for &root in roots.iter().chain(core::iter::once(&self.covered)) {
            if root >= old { self.fail(4); return false; }
            if root > 1 { map[wide(root)] = marked; }
        }
        for word in &*self.arguments {
            for &bit in &word.bits { if bit > 1 { map[wide(bit)] = marked; } }
        }
        if let Some(outputs) = self.output.as_ref() {
            for &bit in &**outputs { if bit > 1 { map[wide(bit)] = marked; } }
        }
        for ordinal in (2..wide(old)).rev() {
            if !self.spend() { return false; }
            if map[ordinal] == marked {
                let node = self.nodes[ordinal];
                if node.low > 1 { map[wide(node.low)] = marked; }
                if node.high > 1 { map[wide(node.high)] = marked; }
            }
        }
        map[1] = 1;
        let mut kept = 2;
        for ordinal in 2..wide(old) {
            if map[ordinal] == marked {
                let node = self.nodes[ordinal];
                self.nodes[wide(kept)] = Node { variable: node.variable,
                    low: map[wide(node.low)], high: map[wide(node.high)] };
                map[ordinal] = kept;
                kept += 1;
            }
        }
        for root in roots { *root = map[wide(*root)]; }
        for word in &mut *self.arguments {
            for bit in &mut word.bits { *bit = map[wide(*bit)]; }
        }
        if let Some(outputs) = self.output.as_mut() {
            for bit in &mut **outputs { *bit = map[wide(*bit)]; }
        }
        self.covered = map[wide(self.covered)];
        self.unique.fill(0);
        self.cache.fill(Cache::default());
        let mask = self.unique.len() - 1;
        for ordinal in 2..kept {
            let node = self.nodes[wide(ordinal)];
            let mut slot = bucket(node.variable, node.low, node.high) & mask;
            while self.unique[slot] != 0 { slot = (slot + 1) & mask; }
            self.unique[slot] = ordinal;
        }
        self.used = kept;
        self.collect_at = kept.saturating_add(self.options.nodes / 4).min(self.options.nodes - 1);
        true
    }

    pub(crate) fn fail(&mut self, status: u32) -> u32 {
        if self.result.status == 0 {
            self.result.status = status;
        }
        0
    }

    pub(crate) fn spend(&mut self) -> bool {
        self.work += 1;
        if self.work > u64::from(self.options.steps) * (self.arguments.len() as u64).div_ceil(5)
            || (self.work & 1023 == 0 && !self.memory.checkpoint())
        {
            self.fail(3);
            return false;
        }
        true
    }
}

/// Widens a 32-bit engine value to an index; every Linux target holds it.
pub(crate) fn wide(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// Narrows an index to a 32-bit engine field. A value past the field reads
/// as its largest value, which the engine bounds then classify.
pub(crate) fn narrow(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn read32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn well_formed(image: &[u8], rules: &[Rule], options: Options) -> bool {
    if image.is_empty()
        || !image.len().is_multiple_of(8)
        || image.len() / 8 > 65536
    {
        return false;
    }
    parameters(rules, options)
}

pub(crate) fn owned_with<M: Memory + ?Sized>(
    program: &[u8], relation: &[u8], inputs: usize, ordering: &[u16],
    options: Options, memory: &M, assigned: &mut dyn FnMut(&[u64]),
) -> Outcome {
    let mut result = Outcome::default();
    if owned::admit([program, relation], inputs, ordering, options, memory, &mut result, assigned).is_none()
        && result.status == 0 { result.status = 3; }
    result
}

pub(crate) fn parameters(rules: &[Rule], options: Options) -> bool {
    frame_parameters(rules, options, 5, 1)
}

pub(crate) fn frame_parameters(rules: &[Rule], options: Options, inputs: usize, outputs: usize) -> bool {
    if rules.is_empty()
        || !(1..=1024).contains(&inputs)
        || !(1..=1024).contains(&outputs)
        || rules.len() > 64.max(outputs * 4)
        || !(512..=if inputs > 5 { 16777216 } else { 1048576 }).contains(&options.nodes)
        || !(1..=if inputs > 5 { 16384 } else { 1024 }).contains(&options.paths)
        || !(1..=if inputs > 5 { 4000000000 } else { 10000000 }).contains(&options.steps)
        || options.reserved != 0
    {
        return false;
    }
    rules.iter().all(|rule| {
        rule.condition_count <= 4
            && (1..=4).contains(&rule.projection_count)
            && rule.conditions[..wide(rule.condition_count)]
                .iter()
                .all(|c| {
                    wide(c.argument) < inputs + outputs && c.reserved == 0 && c.value & !c.mask == 0
                })
            && rule.projections[..wide(rule.projection_count)]
                .iter()
                .all(|p| wide(p.value) < inputs + outputs && p.shift < 64)
    })
}

/// Classifies all scalar inputs using the caller's allocation and cancellation
/// policy.
pub(crate) fn admit_with<M: Memory + ?Sized>(
    image: &[u8],
    rules: &[Rule],
    options: Options,
    memory: &M,
) -> Outcome {
    analyze_with(Some(image), None, rules, options, memory, None, false)
}

pub(crate) fn synthesize_with<M: Memory + ?Sized>(
    image: &[u8],
    rules: &[Rule],
    options: Options,
    memory: &M,
    emit: &mut dyn FnMut(Circuit<'_>) -> bool,
) -> Outcome {
    analyze_with(Some(image), None, rules, options, memory, Some(emit), false)
}

/// Establishes signal relations directly over a combinational gate network.
/// All inputs range over their complete 64-bit domains.
pub(crate) fn admit_circuit_with<M: Memory + ?Sized>(
    gates: &[Gate],
    outputs: &[u32; 64],
    rules: &[Rule],
    options: Options,
    memory: &M,
) -> Outcome {
    analyze_with(None, Some((gates, outputs)), rules, options, memory, None, false)
}

/// Establishes signal relations and full output equality between an eBPF
/// image and a gate network. A mismatch returns a concrete input assignment;
/// rule u32::MAX identifies output equality and output holds the circuit word.
pub(crate) fn equivalent_circuit_with<M: Memory + ?Sized>(
    image: &[u8],
    gates: &[Gate],
    outputs: &[u32; 64],
    rules: &[Rule],
    options: Options,
    memory: &M,
) -> Outcome {
    analyze_with(
        Some(image),
        Some((gates, outputs)),
        rules,
        options,
        memory,
        None,
        false,
    )
}

/// The replacement either returns the preceding operation's complete result
/// or retains input word zero. In particular every preceding HOLD remains a
/// HOLD, so a caller may retain its cached held inputs across replacement.
pub(crate) fn restrict_circuit_with<M: Memory + ?Sized>(
    image: &[u8],
    gates: &[Gate],
    outputs: &[u32; 64],
    rules: &[Rule],
    options: Options,
    memory: &M,
) -> Outcome {
    analyze_with(Some(image), Some((gates, outputs)), rules, options, memory, None, true)
}

fn analyze_with<M: Memory + ?Sized>(
    image: Option<&[u8]>,
    circuit: Option<(&[Gate], &[u32; 64])>,
    rules: &[Rule],
    options: Options,
    memory: &M,
    emit: Option<&mut dyn FnMut(Circuit<'_>) -> bool>,
    restriction: bool,
) -> Outcome {
    let mut result = Outcome::default();
    if !parameters(rules, options)
        || image.is_some_and(|image| !well_formed(image, rules, options))
        || circuit.is_some_and(|(gates, _)| gates.len() > 1048576)
    {
        result.status = 4;
        return result;
    }
    fn run<M: Memory + ?Sized>(
        image: Option<&[u8]>,
        circuit: Option<(&[Gate], &[u32; 64])>,
        rules: &[Rule],
        options: Options,
        memory: &M,
        result: &mut Outcome,
        emit: Option<&mut dyn FnMut(Circuit<'_>) -> bool>,
        restriction: bool,
    ) -> Option<()> {
        let count = image.map_or(1, |image| image.len() / 8);
        let mut engine = Engine::new(
            memory,
            result,
            options,
            count,
            emit.is_some() || circuit.is_some(),
        )?;
        if let Some(image) = image {
            let mut i = 0;
            while i < count {
                engine.landings[i] = 1;
                if image[i * 8] == 0x18 {
                    i += 1;
                    if i == count {
                        engine.fail(2);
                        break;
                    }
                }
                i += 1;
            }
        }
        if engine.result.status == 0 {
            engine.inputs();
            if engine.result.status == 0 {
                if let Some(image) = image {
                    engine.walk(image, rules);
                }
            }
        }
        if let Some((gates, outputs)) =
            circuit.filter(|_| engine.result.status == 0)
        {
            if let Some(word) = engine.circuit(gates, outputs) {
                if image.is_some() {
                    let mut different = 0;
                    for bit in 0..64 {
                        let expected = engine.output.as_ref().unwrap()[bit];
                        let changed =
                            engine.apply(XOR, expected, word.bits[bit]);
                        different = engine.apply(OR, different, changed);
                    }
                    if restriction {
                        let mut advances = 0;
                        for bit in 0..64 {
                            let output = engine.output.as_ref().unwrap()[bit];
                            let state = engine.arguments[0].bits[bit];
                            let changed = engine.apply(XOR, output, state);
                            advances = engine.apply(OR, advances, changed);
                        }
                        different = engine.apply(AND, different, advances);
                    }
                    if engine.result.status == 0 && different != 0 {
                        engine.result.rule = u32::MAX;
                        let output = if restriction {
                            let mut output = Word::literal(0);
                            output.bits.copy_from_slice(engine.output.as_ref().unwrap());
                            output
                        } else { word };
                        engine.assignment(different, &output);
                        engine.fail(1);
                    }
                } else {
                    engine.result.paths = 1;
                    engine.finish_word(&word, 1, rules);
                }
            } else if engine.result.status == 0 {
                engine.fail(3);
            }
        }
        engine.result.nodes = engine.used;
        if engine.result.status == 0
            && emit.is_some_and(|emit| {
                !emit(Circuit {
                    nodes: &engine.nodes[..wide(engine.used)],
                    outputs: engine.output.as_ref().unwrap(),
                })
            })
        {
            engine.fail(3);
        }
        Some(())
    }
    if run(image, circuit, rules, options, memory, &mut result, emit, restriction).is_none()
    {
        result.status = 3;
    }
    result
}
