//! The QEMU Machine, whose target is the 64-bit Arm board `virt` of the QEMU
//! system emulator: the program image boots on the bare board, a virtual
//! machine under KVM where the host offers it and a board TCG emulates
//! elsewhere.
//!
//! The DPU Machine writes each record as one A64 function, and
//! `Environment::enter` lays one boot image 2 MiB into the guest RAM: the
//! values of the start, the vector of a trap, the start, the identity map of
//! every gibibyte past the first as normal memory, the image of the DPU
//! Machine, linear memory, the stop word, the globals, the exchange area and
//! the stack. The start turns on the floating point unit and the map, points
//! `x19`, `x20` and `x21` at linear memory, the globals and the exchange
//! area, calls the record and powers the board off through PSCI; a trap
//! writes the stop word first. The guest RAM is one anonymous memory file the
//! emulator maps shared, so linear memory, the globals and the answers in the
//! exchange area read back from it as the emulator ends, and a run whose stop
//! word holds a value other than zero stops with `Interrupted`.
//!
//! The machine spells, accelerates and demands what the DPU Machine does: a
//! body reaches linear memory with zero bound guards and holds its core until
//! its loops end, so every record it takes holds `BOUNDED_MEMORY` and
//! `BOUNDED_LOOPS`. `QemuMachine::from(path)` runs the emulator at `path`,
//! and the default machine resolves `qemu-system-aarch64` on the host's PATH.

#![feature(decl_macro)]

mod consts;

use ::std::{
    collections::BTreeMap,
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::FileExt},
    process::Command,
};

use ::nix::sys::memfd::{MFdFlags, memfd_create};
use ::polytime_core::{
    Result,
    ir::{
        Access, Atomic, Binary, Compare, Convert, Label, Program, Register,
        Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::polytime_machine_dpu::DpuMachine;
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
};

use self::consts::{
    BACKEND, BOOT, CODE, CPACR, EMULATOR, FLAGS, GRAIN, IMAGE, MAIR, NORMAL,
    OFF, RAM, SCTLR, STACK, START, TABLE, TCR, VECTOR,
};

/// The Machine of the QEMU board `virt`; `QemuMachine::from(path)` runs the
/// emulator at `path`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QemuMachine {
    /// The emulator, `EMULATOR` where it holds `None`.
    emulator: Option<String>,
    /// The DPU Machine, which writes the A64 function of every record.
    dpu: DpuMachine,
    /// The program the machine opens.
    program: Program,
    /// The ordinal of the open record.
    open: Option<u32>,
    /// The bytes of the function of each record the machine closes, by
    /// ordinal.
    laid: BTreeMap<u32, usize>,
}

/// Runs the QEMU system emulator at `emulator`.
impl From<&str> for QemuMachine {
    fn from(emulator: &str) -> Self {
        let emulator = Some(emulator.into());
        Self {
            emulator,
            ..Self::default()
        }
    }
}

/// The guest state of the board: linear memory and the globals of the DPU
/// Machine, and one boot of the board for each entry.
impl Environment for QemuMachine {
    fn memory(&mut self) -> &mut [u8] {
        self.dpu.memory()
    }

    fn globals(&mut self) -> &mut [Value] {
        self.dpu.globals()
    }

    fn enter(
        &mut self,
        record: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        let source = self.program.records.get(record.to_usize());
        let Some(source) = source.filter(|_| self.laid.contains_key(&record))
        else {
            bail!(Unsupported, "record {record} lies outside this environment")
        };
        let types = source.results.clone();
        let records = self.program.records.iter();
        let words = records
            .map(|each| each.parameters.len().max(each.results.len()))
            .chain([arguments.len(), results.len()])
            .max()
            .unwrap_or_default();
        // linear memory, the stop word, the globals and the exchange area
        let mut area = self.dpu.memory().to_vec();
        let length = area.len();
        let globals: Vec<u64> =
            self.dpu.globals().iter().map(self::bits).collect();
        let values = [0].into_iter().chain(globals.iter().copied());
        let values = values.chain(arguments.iter().map(self::bits));
        area.extend(values.flat_map(u64::to_le_bytes));
        area.resize(length + 8 * (1 + globals.len() + words), 0);
        let code = Vec::<u8>::from(&self.dpu);
        let entry =
            CODE + self.laid.range(..record).map(|(_, n)| n).sum::<usize>();
        let start = (CODE + code.len()).next_multiple_of(16);
        let stop = start + length;
        let exchange = stop + 8 + 8 * globals.len();
        let top = (start + area.len()).next_multiple_of(16) + STACK;
        let at = |offset: usize| RAM + IMAGE + offset.to_u64();
        // the values of the start, in the order of its loads
        let system = [CPACR, MAIR, TCR, at(TABLE), at(0), SCTLR, OFF];
        let places = [start, stop + 8, exchange, top, entry, stop].map(at);
        let head = system.into_iter().chain(places);
        let mut image: Vec<u8> = head.flat_map(u64::to_le_bytes).collect();
        image.resize(VECTOR, 0);
        image.extend(BOOT.into_iter().flat_map(u32::to_le_bytes));
        // the identity map of every gibibyte past the first
        image.resize(TABLE + 8, 0);
        image.extend(
            (1..512).flat_map(|k: u64| (k << 30 | NORMAL).to_le_bytes()),
        );
        image.extend(code);
        image.resize(start, 0);
        image.extend(&area);
        let size = (IMAGE + top.to_u64()).next_multiple_of(GRAIN);
        let emulator = self.emulator.as_deref().unwrap_or(EMULATOR);
        let loader =
            format!("loader,addr={:#x},cpu-num=0", at(VECTOR + 4 * START));
        let mut boot = || -> io::Result<_> {
            let ram = File::from(memfd_create("polytime", MFdFlags::empty())?);
            ram.set_len(size)?;
            ram.write_all_at(&image, IMAGE)?;
            let fd = ram.as_raw_fd();
            let backend =
                format!("{BACKEND},size={size},mem-path=/proc/self/fd/{fd}");
            let output = Command::new(emulator)
                .args(FLAGS)
                .args(["-object", &backend, "-device", &loader])
                .output()?;
            ram.read_exact_at(&mut area, IMAGE + start.to_u64())?;
            Ok(output)
        };
        let output = match boot() {
            Ok(output) => output,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                bail!(NotFound, "{emulator} stays out of reach: {error}")
            }
            Err(error) => {
                bail!(Unsupported, "the board stops at boot: {error}")
            }
        };
        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stderr);
            let message = message.trim_end();
            bail!(Unsupported, "{emulator} stops the board: {message}")
        }
        let (memory, rest) = area.split_at(length);
        self.dpu.memory().copy_from_slice(memory);
        let (rest, _) = rest.as_chunks::<8>();
        let mut back = rest.iter().map(|&word| u64::from_le_bytes(word));
        let stopped = back.next().is_some_and(|word| word != 0);
        for (global, word) in self.dpu.globals().iter_mut().zip(&mut back) {
            *global = self::value(global.ty(), word);
        }
        if stopped {
            bail!(Interrupted, "record {record} traps")
        }
        for ((result, &ty), word) in results.iter_mut().zip(&types).zip(back) {
            *result = self::value(ty, word);
        }
        Ok(())
    }
}

/// The A64 target on the board `virt`, which spells, accelerates and demands
/// what the DPU Machine does.
impl Machine for QemuMachine {
    fn capabilities(&self) -> Capabilities {
        self.dpu.capabilities()
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        self.dpu.open(program, record)?;
        if self.program.records.is_empty() {
            self.program.clone_from(program);
        }
        self.open = Some(record);
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let bytes = self.dpu.close()?;
        if let Some(record) = self.open.take() {
            self.laid.insert(record, bytes);
        }
        Ok(bytes)
    }
}

emits! {
    emit_label(label: Label), emit_jump(to: Label),
    emit_branch(condition, to: Label),
    emit_switch(index, targets: &[Label], default: Label),
    emit_call(record: u32, arguments: &[Register], results: &[Register]),
    emit_call_indirect(callee, arguments: &[Register], results: &[Register]),
    emit_host(import: u32, arguments: &[Register], results: &[Register]),
    emit_return(values: &[Register]), emit_trap(),
    emit_const(to, value: Value), emit_move(to, from),
    emit_select(to, condition, then, otherwise),
    emit_unary(op: Unary, to, from), emit_binary(op: Binary, to, a, b),
    emit_compare(op: Compare, to, a, b), emit_convert(op: Convert, to, from),
    emit_load(to, access: Access, signed: bool),
    emit_store(from, access: Access),
    emit_atomic(op: Atomic, to, access: Access, value),
    emit_exchange(to, access: Access, expected, replacement), emit_fence(),
    emit_global_get(to, global: u32), emit_global_set(global: u32, from),
    emit_memory_size(to), emit_memory_grow(to, pages),
    emit_memory_copy(to, from, length), emit_memory_fill(to, value, length),
    emit_notify(to, access: Access, count),
    emit_wait(to, access: Access, expected, timeout),
    emit_memory_init(segment: u32, to, from, length),
    emit_data_drop(segment: u32), emit_table_get(to, table: u32, index),
    emit_table_set(table: u32, index, from), emit_table_size(to, table: u32),
    emit_table_grow(to, table: u32, value, count),
    emit_table_fill(table: u32, to, value, count),
    emit_table_copy(table: u32, source: u32, to, from, count),
    emit_table_init(table: u32, segment: u32, to, from, count),
    emit_elem_drop(segment: u32),
}

/// Answers the bits of `value`.
fn bits(value: &Value) -> u64 {
    match *value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the value of `ty` the low bits of `bits` hold.
fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(bits.low_half()),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(bits.low_half()),
        Type::F64 => Value::F64(bits),
    }
}

/// Writes the Emitter of the machine from one row per method, each operand of
/// the register type where the row spells its name alone: every method hands
/// its operands to the same method of the DPU Machine.
macro emits($($method:ident($($name:ident $(: $ty:ty)?),*)),* $(,)?) {
    /// Writes every instruction through the DPU Machine, whose image the
    /// board boots.
    impl Emitter for QemuMachine {
        fn register(&mut self, ty: Type) -> Register {
            self.dpu.register(ty)
        }

        fn label(&mut self) -> Label {
            self.dpu.label()
        }

        $(fn $method(&mut self, $($name: operand!($($ty)?)),*) -> Result<()> {
            self.dpu.$method($($name),*)
        })*
    }
}

/// Answers the type of an operand: the type its row names, or `Register`.
macro operand {
    () => { Register },
    ($ty:ty) => { $ty },
}
