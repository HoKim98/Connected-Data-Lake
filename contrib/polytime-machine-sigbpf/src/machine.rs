// SPDX-License-Identifier: GPL-2.0-or-later

use alloc::vec::Vec;
use core::{
    alloc::Layout,
    cell::{Cell, RefCell},
    fmt::{self, Write},
    ptr::NonNull,
};
use polyasm_format::{
    ir::{Program, Site},
    plugin::Role,
};
use polytime_core::{
    capability::Capabilities,
    environment::{Calling, Environment},
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Regioning,
        Selecting, Trapped,
    },
};
use wasm_direct_core::{
    clap,
    error::{bail, error},
    result::Result,
};

use crate::{
    CIRCUIT_INPUT_WIRES, Options, SigBpfMachine, generate, queue, specialize,
    types::Gate,
};

#[derive(Copy, Clone, clap::ValueEnum)]
pub(crate) enum Format {
    Bpf,
    Circuit,
    Verilog,
}

pub(crate) struct Scratch(RefCell<Vec<u8>>);

#[derive(Default)]
pub(crate) struct Running {
    length: Cell<usize>,
    state: Option<u64>,
}

impl Running {
    fn step(
        &mut self,
        circuit: &[u8],
        wires: &mut [u8],
        arguments: [u64; 5],
    ) -> u64 {
        wires[1] = 1;
        for (argument, value) in arguments.into_iter().enumerate() {
            for bit in 0..64 {
                wires[2 + argument * 64 + bit] =
                    ((value >> bit) & 1) as u8;
            }
        }
        for (index, gate) in circuit[260..].chunks_exact(12).enumerate() {
            let wire = if wires[word(&gate[..4]) as usize] == 0 {
                word(&gate[4..8])
            } else {
                word(&gate[8..])
            };
            wires[CIRCUIT_INPUT_WIRES + index] = wires[wire as usize];
        }
        let next = circuit[4..260]
            .chunks_exact(4)
            .enumerate()
            .fold(0, |value, (bit, wire)| {
                value | (u64::from(wires[word(wire) as usize]) << bit)
            });
        self.state = Some(next);
        next
    }
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("circuit word"))
}

fn write_circuit(
    gates: &[Gate],
    outputs: [u32; 64],
    format: Format,
    into: &mut [u8],
) -> Result<usize> {
    match format {
        Format::Circuit => {
            let length = gates.len() * 12 + 260;
            let bytes = into.get_mut(..length).ok_or_else(|| {
                error!(OutOfMemory, "sigBPF circuit output extent")
            })?;
            bytes[..4].copy_from_slice(&(gates.len() as u32).to_le_bytes());
            for (bit, &wire) in outputs.iter().enumerate() {
                let start = 4 + bit * 4;
                bytes[start..start + 4].copy_from_slice(&wire.to_le_bytes());
            }
            for (row, gate) in
                bytes[260..].chunks_exact_mut(12).zip(gates)
            {
                row[..4].copy_from_slice(&gate.condition.to_le_bytes());
                row[4..8].copy_from_slice(&gate.when_clear.to_le_bytes());
                row[8..].copy_from_slice(&gate.when_set.to_le_bytes());
            }
            Ok(length)
        }
        Format::Verilog => {
            let mut writer = Writer {
                bytes: into,
                used: 0,
            };
            let mut emit = || -> fmt::Result {
                writer.write_str("module polytime_top(\ninput wire clk, rst, start,\ninput wire [31:0] record,\ninput wire [2047:0] arguments,\noutput reg done, trapped,\noutput reg [63:0] status,\noutput wire mem_read, mem_write, host_request,\ninput wire [63:0] mem_rdata, host_answer,\ninput wire host_ready);\nreg [319:0] captured;\nassign mem_read = 1'b0;\nassign mem_write = 1'b0;\nassign host_request = 1'b0;\n")?;
                for (index, gate) in gates.iter().enumerate() {
                    let wire = CIRCUIT_INPUT_WIRES + index;
                    writeln!(
                        writer,
                        "wire n{wire} = {} ? {} : {};",
                        Wire(gate.condition),
                        Wire(gate.when_set),
                        Wire(gate.when_clear)
                    )?;
                }
                writer.write_str("wire [63:0] transition = {")?;
                for (index, &wire) in outputs.iter().rev().enumerate() {
                    if index != 0 {
                        writer.write_char(',')?;
                    }
                    write!(writer, "{}", Wire(wire))?;
                }
                writer.write_str("};\nalways @(posedge clk) begin\nif (rst) begin\ncaptured <= arguments[319:0];\ndone <= 1'b0;\ntrapped <= (record != 32'd0);\nstatus <= 64'b0;\nend else if (start && !done) begin\nstatus <= transition;\ndone <= 1'b1;\nend\nend\nendmodule\n")
            };
            emit().map_err(|_| {
                error!(OutOfMemory, "sigBPF Verilog output extent")
            })?;
            Ok(writer.used)
        }
        Format::Bpf => {
            bail!(Unsupported, "sigBPF state reduction uses circuit output")
        }
    }
}

impl Default for Scratch {
    fn default() -> Self {
        Self(RefCell::new(alloc::vec![0; 64 * 1024 * 1024]))
    }
}

struct Arena<'a> {
    bytes: &'a mut [u8],
    used: Cell<usize>,
}

// SAFETY: The exclusive slice owns every region until this emission ends.
// The cursor advances past each allocation, including its alignment padding.
unsafe impl generate::Memory for Arena<'_> {
    fn allocate(&self, layout: Layout) -> Option<NonNull<u8>> {
        let base = self.bytes.as_ptr() as usize;
        let address = base.checked_add(self.used.get())?;
        let aligned =
            address.checked_add(layout.align() - 1)? & !(layout.align() - 1);
        let start = aligned.checked_sub(base)?;
        let end = start.checked_add(layout.size())?;
        if end > self.bytes.len() {
            return None;
        }
        self.used.set(end);
        // SAFETY: The region lies in the exclusively borrowed slice and each
        // preceding allocation ends before this one begins.
        Some(unsafe {
            NonNull::new_unchecked(self.bytes.as_ptr().cast_mut().add(start))
        })
    }

    unsafe fn release(&self, _allocation: NonNull<u8>, _layout: Layout) {}
}

impl Arena<'_> {
    fn zeroed<T>(&self, count: usize) -> Option<&mut [T]> {
        use generate::Memory;
        let layout = Layout::array::<T>(count).ok()?;
        let allocation = self.allocate(layout)?;
        // SAFETY: This private helper serves u8, u32 and Gate's u32 fields. The
        // arena returns an aligned exclusive region with this exact extent.
        unsafe {
            allocation.as_ptr().write_bytes(0, layout.size());
            Some(core::slice::from_raw_parts_mut(
                allocation.as_ptr().cast(),
                count,
            ))
        }
    }
}

struct Writer<'a> {
    bytes: &'a mut [u8],
    used: usize,
}

impl Write for Writer<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.used.checked_add(text.len()).ok_or(fmt::Error)?;
        self.bytes
            .get_mut(self.used..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(text.as_bytes());
        self.used = end;
        Ok(())
    }
}

struct Wire(u32);

impl fmt::Display for Wire {
    fn fmt(&self, into: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            0 | 1 => write!(into, "1'b{}", self.0),
            wire if wire < 322 => write!(into, "captured[{}]", wire - 2),
            wire => write!(into, "n{wire}"),
        }
    }
}

fn capture(
    graph: generate::Circuit<'_>,
    memory: &Arena<'_>,
    format: Format,
    into: &mut [u8],
) -> Option<usize> {
    let live = memory.zeroed::<u8>(graph.node_count())?;
    for &node in graph.outputs() {
        *live.get_mut(node as usize)? = 1;
    }
    for node in (2..live.len()).rev() {
        if live[node] != 0 {
            let (_, low, high) = graph.gate(node)?;
            live[low as usize] = 1;
            live[high as usize] = 1;
        }
    }
    let mapped = memory.zeroed::<u32>(graph.node_count())?;
    mapped[1] = 1;
    let mut writer = Writer {
        bytes: into,
        used: 0,
    };
    if matches!(format, Format::Circuit) {
        writer.bytes.get_mut(..260)?.fill(0);
        writer.used = 260;
    } else {
        writer.write_str("module polytime_top(\ninput wire clk, rst, start,\ninput wire [31:0] record,\ninput wire [2047:0] arguments,\noutput reg done, trapped,\noutput reg [63:0] status,\noutput wire mem_read, mem_write, host_request,\ninput wire [63:0] mem_rdata, host_answer,\ninput wire host_ready);\nreg [319:0] captured;\nassign mem_read = 1'b0;\nassign mem_write = 1'b0;\nassign host_request = 1'b0;\n").ok()?;
    }
    let mut gates = 0u32;
    for node in 2..live.len() {
        if live[node] == 0 {
            continue;
        }
        let (variable, low, high) = graph.gate(node)?;
        let condition = 2 + (variable % 5) * 64 + variable / 5;
        let clear = mapped[low as usize];
        let set = mapped[high as usize];
        if clear == 0 && set == 1 {
            mapped[node] = condition;
            continue;
        }
        let wire = 322 + gates;
        mapped[node] = wire;
        gates += 1;
        if matches!(format, Format::Circuit) {
            for value in [condition, clear, set] {
                let end = writer.used.checked_add(4)?;
                writer
                    .bytes
                    .get_mut(writer.used..end)?
                    .copy_from_slice(&value.to_le_bytes());
                writer.used = end;
            }
        } else {
            writeln!(
                writer,
                "wire n{wire} = {} ? {} : {};",
                Wire(condition),
                Wire(set),
                Wire(clear)
            )
            .ok()?;
        }
    }
    if matches!(format, Format::Circuit) {
        writer.bytes[..4].copy_from_slice(&gates.to_le_bytes());
        for (bit, &node) in graph.outputs().iter().enumerate() {
            let start = 4 + bit * 4;
            writer.bytes[start..start + 4]
                .copy_from_slice(&mapped[node as usize].to_le_bytes());
        }
    } else {
        writer.write_str("wire [63:0] transition = {").ok()?;
        for (index, &node) in graph.outputs().iter().rev().enumerate() {
            if index != 0 {
                writer.write_char(',').ok()?;
            }
            write!(writer, "{}", Wire(mapped[node as usize])).ok()?;
        }
        writer.write_str("};\nalways @(posedge clk) begin\nif (rst) begin\ncaptured <= arguments[319:0];\ndone <= 1'b0;\ntrapped <= (record != 32'd0);\nstatus <= 64'b0;\nend else if (start && !done) begin\nstatus <= transition;\ndone <= 1'b1;\nend\nend\nendmodule\n").ok()?;
    }
    Some(writer.used)
}

fn callback(body: &[u8], into: &mut [u8]) -> Result<usize> {
    let length = body
        .len()
        .checked_add(48)
        .ok_or_else(|| error!(OutOfMemory, "sigBPF callback extent"))?;
    let bytes = into
        .get_mut(..length)
        .ok_or_else(|| error!(OutOfMemory, "sigBPF callback extent"))?;
    bytes[..8].copy_from_slice(&[0xbf, 0x10, 0, 0, 0, 0, 0, 0]);
    for (index, destination) in (1u8..=5).enumerate() {
        let at = 8 + index * 8;
        bytes[at..at + 8].copy_from_slice(&[
            0x79,
            destination,
            (index * 8) as u8,
            0,
            0,
            0,
            0,
            0,
        ]);
    }
    bytes[48..].copy_from_slice(body);
    Ok(length)
}

impl SigBpfMachine {
    fn queue(&self, emits: &[u8], into: &mut [u8]) -> Result<usize> {
        if !matches!(self.format, Format::Verilog) || self.scalar {
            bail!(
                InvalidInput,
                "SQ/CQ emission uses callback units and Verilog output"
            )
        }
        let mut writer = Writer {
            bytes: into,
            used: 0,
        };
        queue::begin(&mut writer, self.members.len())
            .map_err(|_| error!(OutOfMemory, "sigBPF queue output extent"))?;
        let mut start = 0usize;
        let mut scratch = self.scratch.0.borrow_mut();
        for (index, &length) in self.members.iter().enumerate() {
            let end = start
                .checked_add(length)
                .ok_or_else(|| error!(InvalidInput, "sigBPF member extent"))?;
            let bytes = emits
                .get(start..end)
                .ok_or_else(|| error!(InvalidInput, "sigBPF member extent"))?;
            let memory = Arena {
                bytes: &mut scratch,
                used: Cell::new(0),
            };
            let capacity = (self.nodes as usize)
                .checked_mul(12)
                .and_then(|size| size.checked_add(260))
                .ok_or_else(|| {
                    error!(OutOfMemory, "sigBPF member circuit extent")
                })?;
            let target = memory.zeroed::<u8>(capacity).ok_or_else(|| {
                error!(OutOfMemory, "sigBPF member circuit extent")
            })?;
            let mut rendered = false;
            let outcome = generate::synthesize_with(
                bytes,
                Options {
                    nodes: self.nodes,
                    paths: self.paths,
                    steps: self.steps,
                    reserved: 0,
                },
                &memory,
                &mut |graph| {
                    let Some(length) =
                        capture(graph, &memory, Format::Circuit, target)
                    else {
                        return false;
                    };
                    let word = |bytes: &[u8]| {
                        u32::from_le_bytes(
                            bytes.try_into().expect("circuit word"),
                        )
                    };
                    rendered = queue::member(
                        &mut writer,
                        index,
                        target[260..length].chunks_exact(12).map(|row| Gate {
                            condition: word(&row[..4]),
                            when_clear: word(&row[4..8]),
                            when_set: word(&row[8..]),
                        }),
                        target[4..260].chunks_exact(4).map(word),
                    )
                    .is_ok();
                    rendered
                },
            );
            if outcome.status != 0 || !rendered {
                bail!(
                    Unsupported,
                    "sigBPF member emission status {} instruction {}",
                    outcome.status,
                    outcome.instruction
                )
            }
            start = end;
        }
        if start != emits.len() {
            bail!(
                InvalidInput,
                "sigBPF member extents cover the complete selection"
            )
        }
        queue::end(&mut writer, self.members.len())
            .map_err(|_| error!(OutOfMemory, "sigBPF queue output extent"))?;
        Ok(writer.used)
    }
}

impl Environment for SigBpfMachine {
    fn capabilities(&self) -> Capabilities {
        let mut capabilities = self.inner.borrow().capabilities();
        capabilities.requires = &[Role::Loops, Role::Signal];
        capabilities
    }

    fn linear(&mut self) -> &mut [u8] {
        self.inner.get_mut().linear()
    }

    fn registers(&mut self) -> &mut [u64] {
        self.inner.get_mut().registers()
    }

    fn enter(&mut self, record: u32) -> Result<u32> {
        let length = self.running.length.get();
        if length != 0 {
            if record != 0 {
                bail!(InvalidInput, "sigBPF circuit entry record is zero")
            }
            let state = match self.running.state {
                Some(state) => state,
                None => {
                    if let Some(mask) = self.state_mask {
                        if self.state_initial & mask != self.state_value {
                            bail!(
                                InvalidInput,
                                "sigBPF initial state lies outside its region"
                            )
                        }
                    }
                    self.state_initial
                }
            };
            let registers = self.inner.get_mut().registers();
            let arguments = if self.state_mask.is_some() {
                [state, registers[0], registers[1], registers[2], registers[3]]
            } else {
                core::array::from_fn(|index| registers[index])
            };
            let (circuit, wires) = self.scratch.0.get_mut().split_at_mut(length);
            let next = self.running.step(circuit, wires, arguments);
            registers[0] = next;
            return Ok(0);
        }
        bail!(
            Unsupported,
            "sigBPF artifacts enter through the kernel attachment"
        )
    }

    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        self.inner.get_mut().call(calling)
    }
}

macro_rules! forward {
    ($($method:ident => $row:ident;)+) => {$(
        fn $method(&mut self, operands: &polyasm_format::operands::carried::$row<'_>) -> Result<()> {
            self.inner.get_mut().$method(operands)
        }
    )+};
}

impl Emitter for SigBpfMachine {
    type Emit = u8;

    const REGISTERS: usize = 9;

    polyasm_format::operator_table!(forward);

    forward! {
        emit_BitcastIntFromFloat32 => BitcastIntFromFloat32;
        emit_BitcastIntFromFloat64 => BitcastIntFromFloat64;
        emit_BitcastFloatFromInt32 => BitcastFloatFromInt32;
        emit_BitcastFloatFromInt64 => BitcastFloatFromInt64;
        emit_AtomicStoreI16Little => AtomicStoreI16Little;
        emit_AtomicStoreI32Little => AtomicStoreI32Little;
        emit_AtomicStoreI64Little => AtomicStoreI64Little;
        emit_AtomicCompareAndSwapI8 => AtomicCompareAndSwapI8;
        emit_AtomicExchangeI16Little => AtomicExchangeI16Little;
        emit_AtomicExchangeI16Big => AtomicExchangeI16Big;
        emit_AtomicExchangeI32Little => AtomicExchangeI32Little;
        emit_AtomicExchangeI32Big => AtomicExchangeI32Big;
        emit_AtomicExchangeI64Little => AtomicExchangeI64Little;
        emit_AtomicExchangeI64Big => AtomicExchangeI64Big;
        emit_AtomicSignedMinI16Big => AtomicSignedMinI16Big;
        emit_AtomicSignedMinI32Big => AtomicSignedMinI32Big;
        emit_AtomicSignedMinI64Big => AtomicSignedMinI64Big;
        emit_AtomicSignedMaxI16Big => AtomicSignedMaxI16Big;
        emit_AtomicSignedMaxI32Big => AtomicSignedMaxI32Big;
        emit_AtomicSignedMaxI64Big => AtomicSignedMaxI64Big;
        emit_AtomicUnsignedMinI16Big => AtomicUnsignedMinI16Big;
        emit_AtomicUnsignedMinI32Big => AtomicUnsignedMinI32Big;
        emit_AtomicUnsignedMinI64Big => AtomicUnsignedMinI64Big;
        emit_AtomicUnsignedMaxI16Big => AtomicUnsignedMaxI16Big;
        emit_AtomicUnsignedMaxI32Big => AtomicUnsignedMaxI32Big;
        emit_AtomicUnsignedMaxI64Big => AtomicUnsignedMaxI64Big;
        emit_VectorCompareEq8X128 => VectorCompareEq8X128;
        emit_VectorShiftLeft8X128 => VectorShiftLeft8X128;
        emit_VectorCompareSlt8X128 => VectorCompareSlt8X128;
        emit_VectorCompareSlteq8X128 => VectorCompareSlteq8X128;
        emit_VectorCompareUlt8X128 => VectorCompareUlt8X128;
        emit_VectorCompareUlteq8X128 => VectorCompareUlteq8X128;
        emit_VectorCompareEq8X256 => VectorCompareEq8X256;
        emit_VectorShiftLeft8X256 => VectorShiftLeft8X256;
        emit_VectorCompareEq8X512 => VectorCompareEq8X512;
        emit_VectorShiftLeft8X512 => VectorShiftLeft8X512;
        emit_RuntimeWorkWakeCurrent => RuntimeWorkWakeCurrent;
        emit_Nop => Nop;
        emit_Ret => Ret;
        emit_Call => Call;
        emit_Call1 => Call1;
        emit_Call2 => Call2;
        emit_Call3 => Call3;
        emit_Call4 => Call4;
        emit_CallIndirect => CallIndirect;
        emit_Jump => Jump;
        emit_BrIf => BrIf;
        emit_BrIfNot => BrIfNot;
        emit_BrIfXeq32 => BrIfXeq32;
        emit_BrIfXneq32 => BrIfXneq32;
        emit_BrIfXslt32 => BrIfXslt32;
        emit_BrIfXslteq32 => BrIfXslteq32;
        emit_BrIfXult32 => BrIfXult32;
        emit_BrIfXulteq32 => BrIfXulteq32;
        emit_BrIfXeq64 => BrIfXeq64;
        emit_BrIfXneq64 => BrIfXneq64;
        emit_BrIfXslt64 => BrIfXslt64;
        emit_BrIfXslteq64 => BrIfXslteq64;
        emit_BrIfXult64 => BrIfXult64;
        emit_BrIfXulteq64 => BrIfXulteq64;
        emit_BrIfXeq32I8 => BrIfXeq32I8;
        emit_BrIfXeq32I32 => BrIfXeq32I32;
        emit_BrIfXneq32I8 => BrIfXneq32I8;
        emit_BrIfXneq32I32 => BrIfXneq32I32;
        emit_BrIfXslt32I8 => BrIfXslt32I8;
        emit_BrIfXslt32I32 => BrIfXslt32I32;
        emit_BrIfXsgt32I8 => BrIfXsgt32I8;
        emit_BrIfXsgt32I32 => BrIfXsgt32I32;
        emit_BrIfXslteq32I8 => BrIfXslteq32I8;
        emit_BrIfXslteq32I32 => BrIfXslteq32I32;
        emit_BrIfXsgteq32I8 => BrIfXsgteq32I8;
        emit_BrIfXsgteq32I32 => BrIfXsgteq32I32;
        emit_BrIfXult32U8 => BrIfXult32U8;
        emit_BrIfXult32U32 => BrIfXult32U32;
        emit_BrIfXulteq32U8 => BrIfXulteq32U8;
        emit_BrIfXulteq32U32 => BrIfXulteq32U32;
        emit_BrIfXugt32U8 => BrIfXugt32U8;
        emit_BrIfXugt32U32 => BrIfXugt32U32;
        emit_BrIfXugteq32U8 => BrIfXugteq32U8;
        emit_BrIfXugteq32U32 => BrIfXugteq32U32;
        emit_BrIfXeq64I8 => BrIfXeq64I8;
        emit_BrIfXeq64I32 => BrIfXeq64I32;
        emit_BrIfXneq64I8 => BrIfXneq64I8;
        emit_BrIfXneq64I32 => BrIfXneq64I32;
        emit_BrIfXslt64I8 => BrIfXslt64I8;
        emit_BrIfXslt64I32 => BrIfXslt64I32;
        emit_BrIfXsgt64I8 => BrIfXsgt64I8;
        emit_BrIfXsgt64I32 => BrIfXsgt64I32;
        emit_BrIfXslteq64I8 => BrIfXslteq64I8;
        emit_BrIfXslteq64I32 => BrIfXslteq64I32;
        emit_BrIfXsgteq64I8 => BrIfXsgteq64I8;
        emit_BrIfXsgteq64I32 => BrIfXsgteq64I32;
        emit_BrIfXult64U8 => BrIfXult64U8;
        emit_BrIfXult64U32 => BrIfXult64U32;
        emit_BrIfXulteq64U8 => BrIfXulteq64U8;
        emit_BrIfXulteq64U32 => BrIfXulteq64U32;
        emit_BrIfXugt64U8 => BrIfXugt64U8;
        emit_BrIfXugt64U32 => BrIfXugt64U32;
        emit_BrIfXugteq64U8 => BrIfXugteq64U8;
        emit_BrIfXugteq64U32 => BrIfXugteq64U32;
        emit_BrTable32 => BrTable32;
        emit_Xmov => Xmov;
        emit_Xzero => Xzero;
        emit_Xone => Xone;
        emit_Xconst8 => Xconst8;
        emit_Xconst16 => Xconst16;
        emit_Xconst32 => Xconst32;
        emit_Xconst64 => Xconst64;
        emit_Xadd32 => Xadd32;
        emit_Xadd32U8 => Xadd32U8;
        emit_Xadd32U32 => Xadd32U32;
        emit_Xadd64 => Xadd64;
        emit_Xadd64U8 => Xadd64U8;
        emit_Xadd64U32 => Xadd64U32;
        emit_Xmadd32 => Xmadd32;
        emit_Xmadd64 => Xmadd64;
        emit_Xsub32 => Xsub32;
        emit_Xsub32U8 => Xsub32U8;
        emit_Xsub32U32 => Xsub32U32;
        emit_Xsub64 => Xsub64;
        emit_Xsub64U8 => Xsub64U8;
        emit_Xsub64U32 => Xsub64U32;
        emit_XMul32 => XMul32;
        emit_Xmul32S8 => Xmul32S8;
        emit_Xmul32S32 => Xmul32S32;
        emit_XMul64 => XMul64;
        emit_Xmul64S8 => Xmul64S8;
        emit_Xmul64S32 => Xmul64S32;
        emit_Xctz32 => Xctz32;
        emit_Xctz64 => Xctz64;
        emit_Xclz32 => Xclz32;
        emit_Xclz64 => Xclz64;
        emit_Xpopcnt32 => Xpopcnt32;
        emit_Xpopcnt64 => Xpopcnt64;
        emit_Xlowbits32U6 => Xlowbits32U6;
        emit_Xlowbits64U6 => Xlowbits64U6;
        emit_XaddBrIfXneq32I32 => XaddBrIfXneq32I32;
        emit_XaddBrIfXneq64I32 => XaddBrIfXneq64I32;
        emit_Xacc32U32 => Xacc32U32;
        emit_Xacc64U32 => Xacc64U32;
        emit_Xand32U32 => Xand32U32;
        emit_Xand64U32 => Xand64U32;
        emit_Xrotl32 => Xrotl32;
        emit_Xrotl64 => Xrotl64;
        emit_Xrotr32 => Xrotr32;
        emit_Xrotr64 => Xrotr64;
        emit_Xshl32 => Xshl32;
        emit_Xshr32S => Xshr32S;
        emit_Xshr32U => Xshr32U;
        emit_Xshl64 => Xshl64;
        emit_Xshr64S => Xshr64S;
        emit_Xshr64U => Xshr64U;
        emit_Xshl32U6 => Xshl32U6;
        emit_Xshr32SU6 => Xshr32SU6;
        emit_Xshr32UU6 => Xshr32UU6;
        emit_Xshl64U6 => Xshl64U6;
        emit_Xshr64SU6 => Xshr64SU6;
        emit_Xshr64UU6 => Xshr64UU6;
        emit_Xneg32 => Xneg32;
        emit_Xneg64 => Xneg64;
        emit_Xeq64 => Xeq64;
        emit_Xneq64 => Xneq64;
        emit_Xslt64 => Xslt64;
        emit_Xslteq64 => Xslteq64;
        emit_Xult64 => Xult64;
        emit_Xulteq64 => Xulteq64;
        emit_Xeq32 => Xeq32;
        emit_Xneq32 => Xneq32;
        emit_Xslt32 => Xslt32;
        emit_Xslteq32 => Xslteq32;
        emit_Xult32 => Xult32;
        emit_Xulteq32 => Xulteq32;
        emit_Xsgt32 => Xsgt32;
        emit_Xsgteq32 => Xsgteq32;
        emit_Xugt32 => Xugt32;
        emit_Xugteq32 => Xugteq32;
        emit_Xsgt64 => Xsgt64;
        emit_Xsgteq64 => Xsgteq64;
        emit_Xugt64 => Xugt64;
        emit_Xugteq64 => Xugteq64;
        emit_BrIfXsgt32 => BrIfXsgt32;
        emit_BrIfXsgteq32 => BrIfXsgteq32;
        emit_BrIfXugt32 => BrIfXugt32;
        emit_BrIfXugteq32 => BrIfXugteq32;
        emit_BrIfXsgt64 => BrIfXsgt64;
        emit_BrIfXsgteq64 => BrIfXsgteq64;
        emit_BrIfXugt64 => BrIfXugt64;
        emit_BrIfXugteq64 => BrIfXugteq64;
        emit_XLoad8U32O32 => XLoad8U32O32;
        emit_XLoad8S32O32 => XLoad8S32O32;
        emit_XLoad16LeU32O32 => XLoad16LeU32O32;
        emit_XLoad16LeS32O32 => XLoad16LeS32O32;
        emit_XLoad32LeO32 => XLoad32LeO32;
        emit_XLoad64LeO32 => XLoad64LeO32;
        emit_XStore8O32 => XStore8O32;
        emit_XStore16LeO32 => XStore16LeO32;
        emit_XStore32LeO32 => XStore32LeO32;
        emit_XStore64LeO32 => XStore64LeO32;
        emit_XLoad8U32Z => XLoad8U32Z;
        emit_XLoad8S32Z => XLoad8S32Z;
        emit_XLoad16LeU32Z => XLoad16LeU32Z;
        emit_XLoad16LeS32Z => XLoad16LeS32Z;
        emit_XLoad32LeZ => XLoad32LeZ;
        emit_XLoad64LeZ => XLoad64LeZ;
        emit_XStore8Z => XStore8Z;
        emit_XStore16LeZ => XStore16LeZ;
        emit_XStore32LeZ => XStore32LeZ;
        emit_XStore64LeZ => XStore64LeZ;
        emit_XLoad8U32G32 => XLoad8U32G32;
        emit_XLoad8S32G32 => XLoad8S32G32;
        emit_XLoad16LeU32G32 => XLoad16LeU32G32;
        emit_XLoad16LeS32G32 => XLoad16LeS32G32;
        emit_XLoad32LeG32 => XLoad32LeG32;
        emit_XLoad64LeG32 => XLoad64LeG32;
        emit_XStore8G32 => XStore8G32;
        emit_XStore16LeG32 => XStore16LeG32;
        emit_XStore32LeG32 => XStore32LeG32;
        emit_XStore64LeG32 => XStore64LeG32;
        emit_XLoad8U32G32Bne => XLoad8U32G32Bne;
        emit_XLoad8S32G32Bne => XLoad8S32G32Bne;
        emit_XLoad16LeU32G32Bne => XLoad16LeU32G32Bne;
        emit_XLoad16LeS32G32Bne => XLoad16LeS32G32Bne;
        emit_XLoad32LeG32Bne => XLoad32LeG32Bne;
        emit_XLoad64LeG32Bne => XLoad64LeG32Bne;
        emit_XStore8G32Bne => XStore8G32Bne;
        emit_XStore16LeG32Bne => XStore16LeG32Bne;
        emit_XStore32LeG32Bne => XStore32LeG32Bne;
        emit_XStore64LeG32Bne => XStore64LeG32Bne;
        emit_PushFrame => PushFrame;
        emit_PopFrame => PopFrame;
        emit_PushFrameSave => PushFrameSave;
        emit_PopFrameRestore => PopFrameRestore;
        emit_StackAlloc32 => StackAlloc32;
        emit_StackFree32 => StackFree32;
        emit_Zext8 => Zext8;
        emit_Zext16 => Zext16;
        emit_Zext32 => Zext32;
        emit_Sext8 => Sext8;
        emit_Sext16 => Sext16;
        emit_Sext32 => Sext32;
        emit_XAbs32 => XAbs32;
        emit_XAbs64 => XAbs64;
        emit_XDiv32S => XDiv32S;
        emit_XDiv64S => XDiv64S;
        emit_XDiv32U => XDiv32U;
        emit_XDiv64U => XDiv64U;
        emit_XRem32S => XRem32S;
        emit_XRem64S => XRem64S;
        emit_XRem32U => XRem32U;
        emit_XRem64U => XRem64U;
        emit_XBand32 => XBand32;
        emit_Xband32S8 => Xband32S8;
        emit_Xband32S32 => Xband32S32;
        emit_XBand64 => XBand64;
        emit_Xband64S8 => Xband64S8;
        emit_Xband64S32 => Xband64S32;
        emit_XBor32 => XBor32;
        emit_Xbor32S8 => Xbor32S8;
        emit_Xbor32S32 => Xbor32S32;
        emit_XBor64 => XBor64;
        emit_Xbor64S8 => Xbor64S8;
        emit_Xbor64S32 => Xbor64S32;
        emit_XBxor32 => XBxor32;
        emit_Xbxor32S8 => Xbxor32S8;
        emit_Xbxor32S32 => Xbxor32S32;
        emit_XBxor64 => XBxor64;
        emit_Xbxor64S8 => Xbxor64S8;
        emit_Xbxor64S32 => Xbxor64S32;
        emit_XBnot32 => XBnot32;
        emit_XBnot64 => XBnot64;
        emit_Xmin32U => Xmin32U;
        emit_Xmin32S => Xmin32S;
        emit_Xmax32U => Xmax32U;
        emit_Xmax32S => Xmax32S;
        emit_Xmin64U => Xmin64U;
        emit_Xmin64S => Xmin64S;
        emit_Xmax64U => Xmax64U;
        emit_Xmax64S => Xmax64S;
        emit_XSelect32 => XSelect32;
        emit_XSelect64 => XSelect64;
        emit_Trap => Trap;
        emit_CallIndirectHost => CallIndirectHost;
        emit_Xpcadd => Xpcadd;
        emit_XmovFp => XmovFp;
        emit_XmovLr => XmovLr;
        emit_Bswap16 => Bswap16;
        emit_Bswap32 => Bswap32;
        emit_Bswap64 => Bswap64;
        emit_Xadd32UoverflowTrap => Xadd32UoverflowTrap;
        emit_Xadd64UoverflowTrap => Xadd64UoverflowTrap;
        emit_XMulHi64S => XMulHi64S;
        emit_XMulHi64U => XMulHi64U;
        emit_Xbmask32 => Xbmask32;
        emit_Xbmask64 => Xbmask64;
        emit_XLoad16BeU32O32 => XLoad16BeU32O32;
        emit_XLoad16BeS32O32 => XLoad16BeS32O32;
        emit_XLoad32BeO32 => XLoad32BeO32;
        emit_XLoad64BeO32 => XLoad64BeO32;
        emit_XStore16BeO32 => XStore16BeO32;
        emit_XStore32BeO32 => XStore32BeO32;
        emit_XStore64BeO32 => XStore64BeO32;
        emit_Fload32BeO32 => Fload32BeO32;
        emit_Fload64BeO32 => Fload64BeO32;
        emit_Fstore32BeO32 => Fstore32BeO32;
        emit_Fstore64BeO32 => Fstore64BeO32;
        emit_Fload32LeO32 => Fload32LeO32;
        emit_Fload64LeO32 => Fload64LeO32;
        emit_Fstore32LeO32 => Fstore32LeO32;
        emit_Fstore64LeO32 => Fstore64LeO32;
        emit_Fload32LeO64 => Fload32LeO64;
        emit_Fload64LeO64 => Fload64LeO64;
        emit_Fstore32LeO64 => Fstore32LeO64;
        emit_Fstore64LeO64 => Fstore64LeO64;
        emit_Fload32LeZ => Fload32LeZ;
        emit_Fload64LeZ => Fload64LeZ;
        emit_Fstore32LeZ => Fstore32LeZ;
        emit_Fstore64LeZ => Fstore64LeZ;
        emit_Fload32LeG32 => Fload32LeG32;
        emit_Fload64LeG32 => Fload64LeG32;
        emit_Fstore32LeG32 => Fstore32LeG32;
        emit_Fstore64LeG32 => Fstore64LeG32;
        emit_VLoad128O32 => VLoad128O32;
        emit_Vstore128LeO32 => Vstore128LeO32;
        emit_VLoad128Z => VLoad128Z;
        emit_Vstore128LeZ => Vstore128LeZ;
        emit_VLoad128G32 => VLoad128G32;
        emit_Vstore128LeG32 => Vstore128LeG32;
        emit_Fmov => Fmov;
        emit_Vmov => Vmov;
        emit_FConst32 => FConst32;
        emit_FConst64 => FConst64;
        emit_Feq32 => Feq32;
        emit_Fneq32 => Fneq32;
        emit_Flt32 => Flt32;
        emit_Flteq32 => Flteq32;
        emit_Feq64 => Feq64;
        emit_Fneq64 => Fneq64;
        emit_Flt64 => Flt64;
        emit_Flteq64 => Flteq64;
        emit_FSelect32 => FSelect32;
        emit_FSelect64 => FSelect64;
        emit_F32FromF64 => F32FromF64;
        emit_F64FromF32 => F64FromF32;
        emit_F32FromX32S => F32FromX32S;
        emit_F32FromX32U => F32FromX32U;
        emit_F32FromX64S => F32FromX64S;
        emit_F32FromX64U => F32FromX64U;
        emit_F64FromX32S => F64FromX32S;
        emit_F64FromX32U => F64FromX32U;
        emit_F64FromX64S => F64FromX64S;
        emit_F64FromX64U => F64FromX64U;
        emit_X32FromF32S => X32FromF32S;
        emit_X32FromF32U => X32FromF32U;
        emit_X32FromF64S => X32FromF64S;
        emit_X32FromF64U => X32FromF64U;
        emit_X64FromF32S => X64FromF32S;
        emit_X64FromF32U => X64FromF32U;
        emit_X64FromF64S => X64FromF64S;
        emit_X64FromF64U => X64FromF64U;
        emit_X32FromF32SSat => X32FromF32SSat;
        emit_X32FromF32USat => X32FromF32USat;
        emit_X32FromF64SSat => X32FromF64SSat;
        emit_X32FromF64USat => X32FromF64USat;
        emit_X64FromF32SSat => X64FromF32SSat;
        emit_X64FromF32USat => X64FromF32USat;
        emit_X64FromF64SSat => X64FromF64SSat;
        emit_X64FromF64USat => X64FromF64USat;
        emit_FCopySign32 => FCopySign32;
        emit_FCopySign64 => FCopySign64;
        emit_Fadd32 => Fadd32;
        emit_Fsub32 => Fsub32;
        emit_Fmul32 => Fmul32;
        emit_Fdiv32 => Fdiv32;
        emit_Fmaximum32 => Fmaximum32;
        emit_Fminimum32 => Fminimum32;
        emit_Ftrunc32 => Ftrunc32;
        emit_Ffloor32 => Ffloor32;
        emit_Fceil32 => Fceil32;
        emit_Fnearest32 => Fnearest32;
        emit_Fsqrt32 => Fsqrt32;
        emit_Fexp32 => Fexp32;
        emit_Fexp64 => Fexp64;
        emit_Flog32 => Flog32;
        emit_Flog64 => Flog64;
        emit_Fsin32 => Fsin32;
        emit_Fsin64 => Fsin64;
        emit_Fcos32 => Fcos32;
        emit_Fcos64 => Fcos64;
        emit_Ftanh32 => Ftanh32;
        emit_Ftanh64 => Ftanh64;
        emit_Ferf32 => Ferf32;
        emit_Ferf64 => Ferf64;
        emit_Fround32 => Fround32;
        emit_Fround64 => Fround64;
        emit_Fpow32 => Fpow32;
        emit_Fpow64 => Fpow64;
        emit_F32FromF16 => F32FromF16;
        emit_F32FromBf16 => F32FromBf16;
        emit_F32FromF8E4m3 => F32FromF8E4m3;
        emit_F32FromF8E5m2 => F32FromF8E5m2;
        emit_F16FromF32 => F16FromF32;
        emit_Bf16FromF32 => Bf16FromF32;
        emit_F8E4m3FromF32 => F8E4m3FromF32;
        emit_F8E5m2FromF32 => F8E5m2FromF32;
        emit_Fneg32 => Fneg32;
        emit_Fabs32 => Fabs32;
        emit_Fadd64 => Fadd64;
        emit_Fsub64 => Fsub64;
        emit_Fmul64 => Fmul64;
        emit_Fdiv64 => Fdiv64;
        emit_Fmaximum64 => Fmaximum64;
        emit_Fminimum64 => Fminimum64;
        emit_Ftrunc64 => Ftrunc64;
        emit_Ffloor64 => Ffloor64;
        emit_Fceil64 => Fceil64;
        emit_Fnearest64 => Fnearest64;
        emit_Fsqrt64 => Fsqrt64;
        emit_Fneg64 => Fneg64;
        emit_Fabs64 => Fabs64;
        emit_Vconst128 => Vconst128;
        emit_VLoad8x8SZ => VLoad8x8SZ;
        emit_VLoad8x8UZ => VLoad8x8UZ;
        emit_VLoad16x4LeSZ => VLoad16x4LeSZ;
        emit_VLoad16x4LeUZ => VLoad16x4LeUZ;
        emit_VLoad32x2LeSZ => VLoad32x2LeSZ;
        emit_VLoad32x2LeUZ => VLoad32x2LeUZ;
        emit_XExtractV8x16 => XExtractV8x16;
        emit_XExtractV16x8 => XExtractV16x8;
        emit_XExtractV32x4 => XExtractV32x4;
        emit_XExtractV64x2 => XExtractV64x2;
        emit_FExtractV32x4 => FExtractV32x4;
        emit_FExtractV64x2 => FExtractV64x2;
        emit_VInsertX8 => VInsertX8;
        emit_VInsertX16 => VInsertX16;
        emit_VInsertX32 => VInsertX32;
        emit_VInsertX64 => VInsertX64;
        emit_VInsertF32 => VInsertF32;
        emit_VInsertF64 => VInsertF64;
        emit_VShuffle => VShuffle;
        emit_Xadd128 => Xadd128;
        emit_Xsub128 => Xsub128;
        emit_Xwidemul64S => Xwidemul64S;
        emit_Xwidemul64U => Xwidemul64U;
        emit_AtomicLoadI8 => AtomicLoadI8;
        emit_AtomicLoadI16Little => AtomicLoadI16Little;
        emit_AtomicLoadI16Big => AtomicLoadI16Big;
        emit_AtomicLoadI32Little => AtomicLoadI32Little;
        emit_AtomicLoadI32Big => AtomicLoadI32Big;
        emit_AtomicLoadI64Little => AtomicLoadI64Little;
        emit_AtomicLoadI64Big => AtomicLoadI64Big;
        emit_AtomicStoreI8 => AtomicStoreI8;
        emit_AtomicStoreI16Big => AtomicStoreI16Big;
        emit_AtomicStoreI32Big => AtomicStoreI32Big;
        emit_AtomicStoreI64Big => AtomicStoreI64Big;
        emit_AtomicCompareAndSwapI16Little => AtomicCompareAndSwapI16Little;
        emit_AtomicCompareAndSwapI16Big => AtomicCompareAndSwapI16Big;
        emit_AtomicCompareAndSwapI32Little => AtomicCompareAndSwapI32Little;
        emit_AtomicCompareAndSwapI32Big => AtomicCompareAndSwapI32Big;
        emit_AtomicCompareAndSwapI64Little => AtomicCompareAndSwapI64Little;
        emit_AtomicCompareAndSwapI64Big => AtomicCompareAndSwapI64Big;
        emit_AtomicAddI8 => AtomicAddI8;
        emit_AtomicAddI16Little => AtomicAddI16Little;
        emit_AtomicAddI16Big => AtomicAddI16Big;
        emit_AtomicAddI32Little => AtomicAddI32Little;
        emit_AtomicAddI32Big => AtomicAddI32Big;
        emit_AtomicAddI64Little => AtomicAddI64Little;
        emit_AtomicAddI64Big => AtomicAddI64Big;
        emit_AtomicSubI8 => AtomicSubI8;
        emit_AtomicSubI16Little => AtomicSubI16Little;
        emit_AtomicSubI16Big => AtomicSubI16Big;
        emit_AtomicSubI32Little => AtomicSubI32Little;
        emit_AtomicSubI32Big => AtomicSubI32Big;
        emit_AtomicSubI64Little => AtomicSubI64Little;
        emit_AtomicSubI64Big => AtomicSubI64Big;
        emit_AtomicAndI8 => AtomicAndI8;
        emit_AtomicAndI16Little => AtomicAndI16Little;
        emit_AtomicAndI16Big => AtomicAndI16Big;
        emit_AtomicAndI32Little => AtomicAndI32Little;
        emit_AtomicAndI32Big => AtomicAndI32Big;
        emit_AtomicAndI64Little => AtomicAndI64Little;
        emit_AtomicAndI64Big => AtomicAndI64Big;
        emit_AtomicNandI8 => AtomicNandI8;
        emit_AtomicNandI16Little => AtomicNandI16Little;
        emit_AtomicNandI16Big => AtomicNandI16Big;
        emit_AtomicNandI32Little => AtomicNandI32Little;
        emit_AtomicNandI32Big => AtomicNandI32Big;
        emit_AtomicNandI64Little => AtomicNandI64Little;
        emit_AtomicNandI64Big => AtomicNandI64Big;
        emit_AtomicOrI8 => AtomicOrI8;
        emit_AtomicOrI16Little => AtomicOrI16Little;
        emit_AtomicOrI16Big => AtomicOrI16Big;
        emit_AtomicOrI32Little => AtomicOrI32Little;
        emit_AtomicOrI32Big => AtomicOrI32Big;
        emit_AtomicOrI64Little => AtomicOrI64Little;
        emit_AtomicOrI64Big => AtomicOrI64Big;
        emit_AtomicXorI8 => AtomicXorI8;
        emit_AtomicXorI16Little => AtomicXorI16Little;
        emit_AtomicXorI16Big => AtomicXorI16Big;
        emit_AtomicXorI32Little => AtomicXorI32Little;
        emit_AtomicXorI32Big => AtomicXorI32Big;
        emit_AtomicXorI64Little => AtomicXorI64Little;
        emit_AtomicXorI64Big => AtomicXorI64Big;
        emit_AtomicExchangeI8 => AtomicExchangeI8;
        emit_AtomicSignedMinI8 => AtomicSignedMinI8;
        emit_AtomicSignedMinI16Little => AtomicSignedMinI16Little;
        emit_AtomicSignedMinI32Little => AtomicSignedMinI32Little;
        emit_AtomicSignedMinI64Little => AtomicSignedMinI64Little;
        emit_AtomicSignedMaxI8 => AtomicSignedMaxI8;
        emit_AtomicSignedMaxI16Little => AtomicSignedMaxI16Little;
        emit_AtomicSignedMaxI32Little => AtomicSignedMaxI32Little;
        emit_AtomicSignedMaxI64Little => AtomicSignedMaxI64Little;
        emit_AtomicUnsignedMinI8 => AtomicUnsignedMinI8;
        emit_AtomicUnsignedMinI16Little => AtomicUnsignedMinI16Little;
        emit_AtomicUnsignedMinI32Little => AtomicUnsignedMinI32Little;
        emit_AtomicUnsignedMinI64Little => AtomicUnsignedMinI64Little;
        emit_AtomicUnsignedMaxI8 => AtomicUnsignedMaxI8;
        emit_AtomicUnsignedMaxI16Little => AtomicUnsignedMaxI16Little;
        emit_AtomicUnsignedMaxI32Little => AtomicUnsignedMaxI32Little;
        emit_AtomicUnsignedMaxI64Little => AtomicUnsignedMaxI64Little;
        emit_AtomicFence => AtomicFence;
        emit_VectorSplat8X128 => VectorSplat8X128;
        emit_VectorLoadX128 => VectorLoadX128;
        emit_VectorStoreX128 => VectorStoreX128;
        emit_VectorAndX128 => VectorAndX128;
        emit_VectorOrX128 => VectorOrX128;
        emit_VectorBitmask8X128 => VectorBitmask8X128;
        emit_VectorSwizzle8X128 => VectorSwizzle8X128;
        emit_VectorShiftRightUnsigned8X128 => VectorShiftRightUnsigned8X128;
        emit_VectorShiftRightSigned8X128 => VectorShiftRightSigned8X128;
        emit_VectorShuffle8X128 => VectorShuffle8X128;
        emit_VectorSplat8X256 => VectorSplat8X256;
        emit_VectorLoadX256 => VectorLoadX256;
        emit_VectorStoreX256 => VectorStoreX256;
        emit_VectorAndX256 => VectorAndX256;
        emit_VectorOrX256 => VectorOrX256;
        emit_VectorBitmask8X256 => VectorBitmask8X256;
        emit_VectorSwizzle8X256 => VectorSwizzle8X256;
        emit_VectorShiftRightUnsigned8X256 => VectorShiftRightUnsigned8X256;
        emit_VectorShiftRightSigned8X256 => VectorShiftRightSigned8X256;
        emit_VectorShuffle8X256 => VectorShuffle8X256;
        emit_VectorSplat8X512 => VectorSplat8X512;
        emit_VectorLoadX512 => VectorLoadX512;
        emit_VectorStoreX512 => VectorStoreX512;
        emit_VectorAndX512 => VectorAndX512;
        emit_VectorOrX512 => VectorOrX512;
        emit_VectorBitmask8X512 => VectorBitmask8X512;
        emit_VectorSwizzle8X512 => VectorSwizzle8X512;
        emit_VectorShiftRightUnsigned8X512 => VectorShiftRightUnsigned8X512;
        emit_VectorShiftRightSigned8X512 => VectorShiftRightSigned8X512;
        emit_VectorShuffle8X512 => VectorShuffle8X512;
        emit_VectorLoadX128O64 => VectorLoadX128O64;
        emit_VectorStoreX128O64 => VectorStoreX128O64;
        emit_VectorLoadX256O64 => VectorLoadX256O64;
        emit_VectorStoreX256O64 => VectorStoreX256O64;
        emit_VectorLoadX512O64 => VectorLoadX512O64;
        emit_VectorStoreX512O64 => VectorStoreX512O64;
        emit_XLoad8U32O64 => XLoad8U32O64;
        emit_XLoad8S32O64 => XLoad8S32O64;
        emit_XLoad16LeU32O64 => XLoad16LeU32O64;
        emit_XLoad16LeS32O64 => XLoad16LeS32O64;
        emit_XLoad32LeO64 => XLoad32LeO64;
        emit_XLoad64LeO64 => XLoad64LeO64;
        emit_XStore8O64 => XStore8O64;
        emit_XStore16LeO64 => XStore16LeO64;
        emit_XStore32LeO64 => XStore32LeO64;
        emit_XStore64LeO64 => XStore64LeO64;
        emit_XLoad8U32G64 => XLoad8U32G64;
        emit_XLoad8S32G64 => XLoad8S32G64;
        emit_XLoad16LeU32G64 => XLoad16LeU32G64;
        emit_XLoad16LeS32G64 => XLoad16LeS32G64;
        emit_XLoad32LeG64 => XLoad32LeG64;
        emit_XLoad64LeG64 => XLoad64LeG64;
        emit_XStore8G64 => XStore8G64;
        emit_XStore16LeG64 => XStore16LeG64;
        emit_XStore32LeG64 => XStore32LeG64;
        emit_XStore64LeG64 => XStore64LeG64;
        emit_XLoad32LeS64O32 => XLoad32LeS64O32;
        emit_XLoad32LeS64Z => XLoad32LeS64Z;
        emit_XLoad32LeS64G32 => XLoad32LeS64G32;
        emit_XLoad32LeS64G32Bne => XLoad32LeS64G32Bne;
        emit_XLoad32LeS64O64 => XLoad32LeS64O64;
        emit_XLoad32LeS64G64 => XLoad32LeS64G64;
        emit_XLoad32BeS64O32 => XLoad32BeS64O32;
        emit_VectorXorX128 => VectorXorX128;
        emit_XLoad8U32X32 => XLoad8U32X32;
        emit_XLoad8S32X32 => XLoad8S32X32;
        emit_XLoad16LeU32X32 => XLoad16LeU32X32;
        emit_XLoad16LeS32X32 => XLoad16LeS32X32;
        emit_XLoad32LeX32 => XLoad32LeX32;
        emit_XLoad64LeX32 => XLoad64LeX32;
        emit_XLoad32LeS64X32 => XLoad32LeS64X32;
        emit_XStore8X32 => XStore8X32;
        emit_XStore16LeX32 => XStore16LeX32;
        emit_XStore32LeX32 => XStore32LeX32;
        emit_XStore64LeX32 => XStore64LeX32;
        emit_XLoad8U32X64 => XLoad8U32X64;
        emit_XLoad8S32X64 => XLoad8S32X64;
        emit_XLoad16LeU32X64 => XLoad16LeU32X64;
        emit_XLoad16LeS32X64 => XLoad16LeS32X64;
        emit_XLoad32LeX64 => XLoad32LeX64;
        emit_XLoad64LeX64 => XLoad64LeX64;
        emit_XLoad32LeS64X64 => XLoad32LeS64X64;
        emit_XStore8X64 => XStore8X64;
        emit_XStore16LeX64 => XStore16LeX64;
        emit_XStore32LeX64 => XStore32LeX64;
        emit_XStore64LeX64 => XStore64LeX64;
        emit_MemoryCopy => MemoryCopy;
        emit_MemoryMove => MemoryMove;
        emit_MemorySet => MemorySet;
        emit_MemoryCompare => MemoryCompare;
        emit_MemoryCopy8 => MemoryCopy8;
        emit_MemoryCopy64 => MemoryCopy64;
        emit_DataAddress => DataAddress;
        emit_FunctionAddress => FunctionAddress;
        emit_EpipeRunHost => EpipeRunHost;
        emit_RuntimeWorkRead => RuntimeWorkRead;
        emit_RuntimeWorkAbort => RuntimeWorkAbort;
        emit_RuntimeWorkWake => RuntimeWorkWake;
        emit_PacketDataLoad8Abs => PacketDataLoad8Abs;
        emit_PacketDataLoad8Ind => PacketDataLoad8Ind;
        emit_PacketMacLoad8Abs => PacketMacLoad8Abs;
        emit_PacketMacLoad8Ind => PacketMacLoad8Ind;
        emit_PacketNetworkLoad16BeAbs => PacketNetworkLoad16BeAbs;
        emit_PacketNetworkLoad32BeAbs => PacketNetworkLoad32BeAbs;
        emit_PacketNetworkLoad16BeInd => PacketNetworkLoad16BeInd;
        emit_PacketNetworkLoad32BeInd => PacketNetworkLoad32BeInd;
        emit_PacketDataStart => PacketDataStart;
        emit_PacketDataEnd => PacketDataEnd;
        emit_PacketDataRange => PacketDataRange;
        emit_XSpill64 => XSpill64;
        emit_XRestore64 => XRestore64;
    }

    fn select(&self, _selecting: Selecting<'_, '_, u8>) -> Result<usize> {
        bail!(
            Unsupported,
            "sigBPF selects a complete record through Machine::region"
        )
    }

    fn finish(&self, finishing: Finishing<'_, u8>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
        self.running.length.set(0);
        if let Some(mask) = self.state_mask {
            if self.state_value & !mask != 0 {
                bail!(InvalidInput, "sigBPF state value lies outside its mask")
            }
            if !self.members.is_empty() || matches!(self.format, Format::Bpf) {
                bail!(
                    Unsupported,
                    "sigBPF state reduction uses one circuit selection"
                )
            }
        }
        if !self.members.is_empty() {
            return self.queue(emits, into);
        }
        let mut adapted = [0u8; 4096 * 8 + 48];
        let emits = if self.scalar {
            let length = callback(emits, &mut adapted)?;
            &adapted[..length]
        } else {
            emits
        };
        if matches!(self.format, Format::Bpf) {
            let into = into.get_mut(..emits.len()).ok_or_else(|| {
                error!(OutOfMemory, "sigBPF target output extent")
            })?;
            into.copy_from_slice(emits);
            return Ok(into.len());
        }
        let mut scratch = self.scratch.0.borrow_mut();
        let (written, start, length) = {
            let memory = Arena {
                bytes: &mut scratch,
                used: Cell::new(0),
            };
            let capacity = (self.nodes as usize)
                .checked_mul(12)
                .and_then(|size| size.checked_add(260))
                .ok_or_else(|| {
                    error!(OutOfMemory, "sigBPF source circuit extent")
                })?;
            let original = memory.zeroed::<u8>(capacity).ok_or_else(|| {
                error!(OutOfMemory, "sigBPF source circuit storage")
            })?;
            let mut length = None;
            let outcome = generate::synthesize_with(
                emits,
                Options {
                    nodes: self.nodes,
                    paths: self.paths,
                    steps: self.steps,
                    reserved: 0,
                },
                &memory,
                &mut |graph| {
                    length =
                        capture(graph, &memory, Format::Circuit, original);
                    length.is_some()
                },
            );
            if outcome.status != 0 {
                bail!(
                    Unsupported,
                    "sigBPF emission status {} instruction {} nodes {} paths {} steps {}",
                    outcome.status,
                    outcome.instruction,
                    outcome.nodes,
                    outcome.paths,
                    outcome.steps
                )
            }
            let mut length = length.ok_or_else(|| {
                error!(OutOfMemory, "sigBPF target output extent")
            })?;
            let count = word(&original[..4]) as usize;
            let source = memory.zeroed::<Gate>(count).ok_or_else(|| {
                error!(OutOfMemory, "sigBPF source gate storage")
            })?;
            for (gate, row) in source
                .iter_mut()
                .zip(original[260..length].chunks_exact(12))
            {
                *gate = Gate {
                    condition: word(&row[..4]),
                    when_clear: word(&row[4..8]),
                    when_set: word(&row[8..]),
                };
            }
            let outputs = core::array::from_fn(|bit| {
                let start = 4 + bit * 4;
                word(&original[start..start + 4])
            });
            let (gates, outputs) = if let Some(mask) = self.state_mask {
                let count = CIRCUIT_INPUT_WIRES + source.len();
                let names = memory.zeroed::<u32>(count).ok_or_else(|| {
                    error!(OutOfMemory, "sigBPF circuit wire names")
                })?;
                let live = memory.zeroed::<u8>(count).ok_or_else(|| {
                    error!(OutOfMemory, "sigBPF circuit live wires")
                })?;
                let gates = memory
                    .zeroed::<Gate>(source.len())
                    .ok_or_else(|| {
                        error!(OutOfMemory, "sigBPF reduced gate storage")
                    })?;
                let (count, outputs) = specialize::reduce(
                    source,
                    outputs,
                    mask,
                    self.state_value,
                    names,
                    live,
                    gates,
                )
                .ok_or_else(|| {
                    error!(OutOfMemory, "sigBPF reduced circuit extent")
                })?;
                let gates = &gates[..count];
                length =
                    write_circuit(gates, outputs, Format::Circuit, original)?;
                (gates, outputs)
            } else {
                (&*source, outputs)
            };
            let written = write_circuit(gates, outputs, self.format, into)?;
            let start =
                original.as_ptr() as usize - memory.bytes.as_ptr() as usize;
            (written, start, length)
        };
        scratch.copy_within(start..start + length, 0);
        let wires = CIRCUIT_INPUT_WIRES + (length - 260) / 12;
        scratch
            .get_mut(length..length + wires)
            .ok_or_else(|| error!(OutOfMemory, "sigBPF running wire storage"))?
            .fill(0);
        self.running.length.set(length);
        Ok(written)
    }

    fn open(&mut self, record: u32) -> Result<()> {
        self.inner.get_mut().open(record)
    }

    fn close(&mut self) -> Result<usize> {
        self.inner.get_mut().close()
    }

    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        self.inner.get_mut().emit_label(labeled)
    }

    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        self.inner.get_mut().emit_call_foreign(called)
    }

    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        self.inner.get_mut().emit_trap(trapped)
    }
}

impl<P: Program + ?Sized> Machine<P> for SigBpfMachine {
    const WHOLE: bool = true;

    fn upper_bound(&self, _bounding: Bounding<'_, P>) -> usize {
        let extent = match self.format {
            Format::Bpf => 4096 * 8 + 48,
            Format::Circuit => self.nodes as usize * 12 + 260,
            Format::Verilog => self.nodes as usize * 192 + 4096,
        };
        extent.saturating_mul(self.members.len().max(1))
    }

    fn region(&self, regioning: Regioning<'_, P, u8>) -> Result<usize> {
        let Regioning {
            into,
            program,
            record,
        } = regioning;
        let mut inner = self.inner.borrow_mut();
        **inner = Default::default();
        let mut reached = [0u32; 4096];
        reached[0] = record;
        let mut count = 1;
        let mut at = 0;
        while at < count {
            let record = reached[at];
            let metadata = program
                .record(record)
                .ok_or_else(|| error!(InvalidData, "sigBPF record {record}"))?;
            inner.open(record)?;
            for index in 0..metadata.steps {
                let site = Site { record, index };
                let opcode = program.at(site).ok_or_else(|| {
                    error!(InvalidData, "sigBPF record {record} step {index}")
                })?;
                if let Some(callee) = program.callee(site) {
                    if !reached[..count].contains(&callee) {
                        let destination =
                            reached.get_mut(count).ok_or_else(|| {
                                error!(
                                    OutOfMemory,
                                    "sigBPF reachable record capacity"
                                )
                            })?;
                        *destination = callee;
                        count += 1;
                    }
                }
                inner.emit_label(Labeled { step: index })?;
                inner.emit(&opcode)?;
            }
            inner.close()?;
            at += 1;
        }
        if !inner.data_relocations().is_empty()
            || !inner.symbol_relocations().is_empty()
        {
            bail!(
                Unsupported,
                "sigBPF scalar records carry register inputs and private stack storage"
            )
        }
        let mut body = [0u8; 4096 * 8];
        let length = inner.link(record, &mut body)?;
        if self.scalar {
            into.get_mut(..length)
                .ok_or_else(|| error!(OutOfMemory, "sigBPF BPF output extent"))?
                .copy_from_slice(&body[..length]);
            Ok(length)
        } else {
            callback(&body[..length], into)
        }
    }
}
