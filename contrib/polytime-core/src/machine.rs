//! The Machine role: the target, the state of a guest on it, and the emission
//! of every PolyASM instruction.

use ::alloc::vec::Vec;

use ::wasm_direct_core::error::bail;

use crate::{
    Result,
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Extension, Families, Instruction, Label, Program, Record,
        Register, Type, Unary, Value,
    },
};

/// What one machine spells, accelerates and demands.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// The families of instructions the machine spells.
    pub spells: Families,
    /// The families of instructions the machine spells with engines of its
    /// own.
    pub accelerates: Families,
    /// The attributes every record placed on the machine holds.
    pub demands: Attributes,
    /// The architecture whose offload hints the machine answers.
    pub architecture: Architecture,
    /// The namespaces of the extension sets the machine spells with engines
    /// of its own.
    pub extensions: &'static [&'static str],
}

/// The words of the environment of native code, which lie right below linear
/// memory. Each function of the native code a frontend compiles takes the
/// address of linear memory ahead of its parameters, as the self parameter of
/// the Swift calling convention, and the machine that loads the code keeps
/// these words current for every run. Each entry takes the address of these
/// words first.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct Native {
    /// The address of linear memory, in place for the life of the machine.
    pub memory: usize,
    /// The bytes linear memory spans.
    pub bytes: u64,
    /// The address of the words an entry of a record reads its parameters
    /// from and writes its results into.
    pub words: usize,
    /// The lowest stack address a frame of a run reaches.
    pub limit: usize,
    /// The address of the bits of the globals, eight bytes each, which end
    /// [`GAP`] bytes below these words, so native code reaches each global at
    /// one place from the address of linear memory.
    ///
    /// [`GAP`]: crate::consts::GAP
    pub globals: usize,
    /// The entry that leaves the run as a trap.
    pub trap: Option<extern "C" fn(*mut Native)>,
    /// The entry of an import over its ordinal and the words of its
    /// arguments, which its results replace; it answers zero, or another
    /// status ahead of a trap.
    pub host: Option<extern "C" fn(*mut Native, u32, *mut u64) -> u32>,
    /// The entry that grows linear memory by its pages and answers the pages
    /// before, or every bit set where memory keeps its size.
    pub grow: Option<extern "C" fn(*mut Native, u64) -> u64>,
    /// The entry of the engine of an extension function over the words of
    /// its parameters, which its results replace, and the ordinal of its
    /// record; it answers zero, or another status ahead of a trap.
    pub extend: Option<extern "C" fn(*mut Native, *mut u64, u32) -> u32>,
}

/// The state of a guest running on a machine.
pub trait Environment {
    /// Answers the linear memory of the guest.
    fn memory(&mut self) -> &mut [u8];

    /// Grows linear memory by `pages` and answers the count of pages before,
    /// or `None` where it keeps its size.
    fn grow(&mut self, _pages: u64) -> Option<u64> {
        None
    }

    /// Answers the globals of the guest.
    fn globals(&mut self) -> &mut [Value] {
        &mut []
    }

    /// Runs the import of the ordinal `import` on `arguments` and writes its
    /// answers into `results`.
    fn host(
        &mut self,
        import: u32,
        _arguments: &[Value],
        _results: &mut [Value],
    ) -> Result<()> {
        bail!(Unsupported, "import {import} lies outside this environment")
    }

    /// Enters the record of the ordinal `record` with `arguments` and writes
    /// its answers into `results`.
    fn enter(
        &mut self,
        record: u32,
        _arguments: &[Value],
        _results: &mut [Value],
    ) -> Result<()> {
        bail!(Unsupported, "record {record} lies outside this environment")
    }

    /// Enters the record of the ordinal `record`, which takes one integer and
    /// answers one integer, over the bits `word` of its argument, and answers
    /// the bits of its answer.
    fn enter_word(&mut self, record: u32, _word: u64) -> Result<u64> {
        bail!(Unsupported, "record {record} lies outside this environment")
    }
}

/// Writes every instruction of the core instruction set for one machine, one
/// method each.
///
/// Every method carries a default body. An instruction answers `Unsupported`
/// until the machine spells it, and `MemoryCopy` and `MemoryFill` expand into
/// byte loops on the same machine until the machine spells them itself.
pub trait Emitter {
    /// Answers a fresh virtual register of `ty`, numbered above every
    /// register the open record names.
    fn register(&mut self, ty: Type) -> Register;

    /// Answers a fresh label of the open record.
    fn label(&mut self) -> Label;

    /// Writes one instruction through the method of its opcode.
    fn emit(&mut self, instruction: &Instruction) -> Result<()> {
        match *instruction {
            Instruction::Label(label) => self.emit_label(label),
            Instruction::Jump(to) => self.emit_jump(to),
            Instruction::Branch { condition, to } => {
                self.emit_branch(condition, to)
            }
            Instruction::Switch {
                index,
                ref targets,
                default,
            } => self.emit_switch(index, targets, default),
            Instruction::Call {
                record,
                ref arguments,
                ref results,
            } => self.emit_call(record, arguments, results),
            Instruction::CallIndirect {
                callee,
                ref arguments,
                ref results,
            } => self.emit_call_indirect(callee, arguments, results),
            Instruction::Host {
                import,
                ref arguments,
                ref results,
            } => self.emit_host(import, arguments, results),
            Instruction::Return(ref values) => self.emit_return(values),
            Instruction::Trap => self.emit_trap(),
            Instruction::Const { to, value } => self.emit_const(to, value),
            Instruction::Move { to, from } => self.emit_move(to, from),
            Instruction::Select {
                to,
                condition,
                then,
                otherwise,
            } => self.emit_select(to, condition, then, otherwise),
            Instruction::Unary { op, to, from } => {
                self.emit_unary(op, to, from)
            }
            Instruction::Binary { op, to, a, b } => {
                self.emit_binary(op, to, a, b)
            }
            Instruction::Compare { op, to, a, b } => {
                self.emit_compare(op, to, a, b)
            }
            Instruction::Convert { op, to, from } => {
                self.emit_convert(op, to, from)
            }
            Instruction::Load { to, access, signed } => {
                self.emit_load(to, access, signed)
            }
            Instruction::Store { from, access } => {
                self.emit_store(from, access)
            }
            Instruction::Atomic {
                op,
                to,
                access,
                value,
            } => self.emit_atomic(op, to, access, value),
            Instruction::Exchange {
                to,
                access,
                expected,
                replacement,
            } => self.emit_exchange(to, access, expected, replacement),
            Instruction::Notify { to, access, count } => {
                self.emit_notify(to, access, count)
            }
            Instruction::Wait {
                to,
                access,
                expected,
                timeout,
            } => self.emit_wait(to, access, expected, timeout),
            Instruction::Fence => self.emit_fence(),
            Instruction::GlobalGet { to, global } => {
                self.emit_global_get(to, global)
            }
            Instruction::GlobalSet { global, from } => {
                self.emit_global_set(global, from)
            }
            Instruction::MemorySize { to } => self.emit_memory_size(to),
            Instruction::MemoryGrow { to, pages } => {
                self.emit_memory_grow(to, pages)
            }
            Instruction::MemoryCopy { to, from, length } => {
                self.emit_memory_copy(to, from, length)
            }
            Instruction::MemoryFill { to, value, length } => {
                self.emit_memory_fill(to, value, length)
            }
            Instruction::MemoryInit {
                segment,
                to,
                from,
                length,
            } => self.emit_memory_init(segment, to, from, length),
            Instruction::DataDrop { segment } => self.emit_data_drop(segment),
            Instruction::TableGet { to, table, index } => {
                self.emit_table_get(to, table, index)
            }
            Instruction::TableSet { table, index, from } => {
                self.emit_table_set(table, index, from)
            }
            Instruction::TableSize { to, table } => {
                self.emit_table_size(to, table)
            }
            Instruction::TableGrow {
                to,
                table,
                value,
                count,
            } => self.emit_table_grow(to, table, value, count),
            Instruction::TableFill {
                table,
                to,
                value,
                count,
            } => self.emit_table_fill(table, to, value, count),
            Instruction::TableCopy {
                table,
                source,
                to,
                from,
                count,
            } => self.emit_table_copy(table, source, to, from, count),
            Instruction::TableInit {
                table,
                segment,
                to,
                from,
                count,
            } => self.emit_table_init(table, segment, to, from, count),
            Instruction::ElemDrop { segment } => self.emit_elem_drop(segment),
        }
    }

    /// Writes `Label`.
    fn emit_label(&mut self, _label: Label) -> Result<()> {
        self::outside("Label")
    }

    /// Writes `Jump`.
    fn emit_jump(&mut self, _to: Label) -> Result<()> {
        self::outside("Jump")
    }

    /// Writes `Branch`.
    fn emit_branch(&mut self, _condition: Register, _to: Label) -> Result<()> {
        self::outside("Branch")
    }

    /// Writes `Switch`.
    fn emit_switch(
        &mut self,
        _index: Register,
        _targets: &[Label],
        _default: Label,
    ) -> Result<()> {
        self::outside("Switch")
    }

    /// Writes `Call`.
    fn emit_call(
        &mut self,
        _record: u32,
        _arguments: &[Register],
        _results: &[Register],
    ) -> Result<()> {
        self::outside("Call")
    }

    /// Writes `CallIndirect`.
    fn emit_call_indirect(
        &mut self,
        _callee: Register,
        _arguments: &[Register],
        _results: &[Register],
    ) -> Result<()> {
        self::outside("CallIndirect")
    }

    /// Writes `Host`.
    fn emit_host(
        &mut self,
        _import: u32,
        _arguments: &[Register],
        _results: &[Register],
    ) -> Result<()> {
        self::outside("Host")
    }

    /// Writes `Return`.
    fn emit_return(&mut self, _values: &[Register]) -> Result<()> {
        self::outside("Return")
    }

    /// Writes `Trap`.
    fn emit_trap(&mut self) -> Result<()> {
        self::outside("Trap")
    }

    /// Writes `Const`.
    fn emit_const(&mut self, _to: Register, _value: Value) -> Result<()> {
        self::outside("Const")
    }

    /// Writes `Move`.
    fn emit_move(&mut self, _to: Register, _from: Register) -> Result<()> {
        self::outside("Move")
    }

    /// Writes `Select`.
    fn emit_select(
        &mut self,
        _to: Register,
        _condition: Register,
        _then: Register,
        _otherwise: Register,
    ) -> Result<()> {
        self::outside("Select")
    }

    /// Writes `Unary`.
    fn emit_unary(
        &mut self,
        _op: Unary,
        _to: Register,
        _from: Register,
    ) -> Result<()> {
        self::outside("Unary")
    }

    /// Writes `Binary`.
    fn emit_binary(
        &mut self,
        _op: Binary,
        _to: Register,
        _a: Register,
        _b: Register,
    ) -> Result<()> {
        self::outside("Binary")
    }

    /// Writes `Compare`.
    fn emit_compare(
        &mut self,
        _op: Compare,
        _to: Register,
        _a: Register,
        _b: Register,
    ) -> Result<()> {
        self::outside("Compare")
    }

    /// Writes `Convert`.
    fn emit_convert(
        &mut self,
        _op: Convert,
        _to: Register,
        _from: Register,
    ) -> Result<()> {
        self::outside("Convert")
    }

    /// Writes `Load`.
    fn emit_load(
        &mut self,
        _to: Register,
        _access: Access,
        _signed: bool,
    ) -> Result<()> {
        self::outside("Load")
    }

    /// Writes `Store`.
    fn emit_store(&mut self, _from: Register, _access: Access) -> Result<()> {
        self::outside("Store")
    }

    /// Writes `Atomic`.
    fn emit_atomic(
        &mut self,
        _op: Atomic,
        _to: Register,
        _access: Access,
        _value: Register,
    ) -> Result<()> {
        self::outside("Atomic")
    }

    /// Writes `Exchange`.
    fn emit_exchange(
        &mut self,
        _to: Register,
        _access: Access,
        _expected: Register,
        _replacement: Register,
    ) -> Result<()> {
        self::outside("Exchange")
    }

    /// Writes `Notify`.
    fn emit_notify(
        &mut self,
        _to: Register,
        _access: Access,
        _count: Register,
    ) -> Result<()> {
        self::outside("Notify")
    }

    /// Writes `Wait`.
    fn emit_wait(
        &mut self,
        _to: Register,
        _access: Access,
        _expected: Register,
        _timeout: Register,
    ) -> Result<()> {
        self::outside("Wait")
    }

    /// Writes `Fence`.
    fn emit_fence(&mut self) -> Result<()> {
        self::outside("Fence")
    }

    /// Writes `GlobalGet`.
    fn emit_global_get(&mut self, _to: Register, _global: u32) -> Result<()> {
        self::outside("GlobalGet")
    }

    /// Writes `GlobalSet`.
    fn emit_global_set(&mut self, _global: u32, _from: Register) -> Result<()> {
        self::outside("GlobalSet")
    }

    /// Writes `MemorySize`.
    fn emit_memory_size(&mut self, _to: Register) -> Result<()> {
        self::outside("MemorySize")
    }

    /// Writes `MemoryGrow`.
    fn emit_memory_grow(
        &mut self,
        _to: Register,
        _pages: Register,
    ) -> Result<()> {
        self::outside("MemoryGrow")
    }

    /// Writes `MemoryCopy` as a byte loop: forward where `to` lies at or
    /// below `from`, and backward from the last byte elsewhere.
    fn emit_memory_copy(
        &mut self,
        to: Register,
        from: Register,
        length: Register,
    ) -> Result<()> {
        let (forward, end) = (self.label(), self.label());
        let ahead = self.register(Type::I32);
        self.emit_compare(Compare::LeU, ahead, to, from)?;
        self.emit_branch(ahead, forward)?;
        let back = self::constant(self, self::integer(to.ty, -1))?;
        let (source, target) = (self.register(to.ty), self.register(to.ty));
        self.emit_binary(Binary::Add, source, from, length)?;
        self.emit_binary(Binary::Add, source, source, back)?;
        self.emit_binary(Binary::Add, target, to, length)?;
        self.emit_binary(Binary::Add, target, target, back)?;
        self::bytewise(self, [source, target], length, back)?;
        self.emit_jump(end)?;
        self.emit_label(forward)?;
        let step = self::constant(self, self::integer(to.ty, 1))?;
        let (source, target) =
            (self::copied(self, from)?, self::copied(self, to)?);
        self::bytewise(self, [source, target], length, step)?;
        self.emit_label(end)
    }

    /// Writes `MemoryFill` as a byte loop.
    fn emit_memory_fill(
        &mut self,
        to: Register,
        value: Register,
        length: Register,
    ) -> Result<()> {
        let target = self::copied(self, to)?;
        let step = self::constant(self, self::integer(to.ty, 1))?;
        self::turns(self, length, &[(target, step)], |emitter| {
            emitter.emit_store(value, self::at(target, Bytes::One))
        })
    }

    /// Writes `MemoryInit`.
    fn emit_memory_init(
        &mut self,
        _segment: u32,
        _to: Register,
        _from: Register,
        _length: Register,
    ) -> Result<()> {
        self::outside("MemoryInit")
    }

    /// Writes `DataDrop`.
    fn emit_data_drop(&mut self, _segment: u32) -> Result<()> {
        self::outside("DataDrop")
    }

    /// Writes `TableGet`.
    fn emit_table_get(
        &mut self,
        _to: Register,
        _table: u32,
        _index: Register,
    ) -> Result<()> {
        self::outside("TableGet")
    }

    /// Writes `TableSet`.
    fn emit_table_set(
        &mut self,
        _table: u32,
        _index: Register,
        _from: Register,
    ) -> Result<()> {
        self::outside("TableSet")
    }

    /// Writes `TableSize`.
    fn emit_table_size(&mut self, _to: Register, _table: u32) -> Result<()> {
        self::outside("TableSize")
    }

    /// Writes `TableGrow`.
    fn emit_table_grow(
        &mut self,
        _to: Register,
        _table: u32,
        _value: Register,
        _count: Register,
    ) -> Result<()> {
        self::outside("TableGrow")
    }

    /// Writes `TableFill`.
    fn emit_table_fill(
        &mut self,
        _table: u32,
        _to: Register,
        _value: Register,
        _count: Register,
    ) -> Result<()> {
        self::outside("TableFill")
    }

    /// Writes `TableCopy`.
    fn emit_table_copy(
        &mut self,
        _table: u32,
        _source: u32,
        _to: Register,
        _from: Register,
        _count: Register,
    ) -> Result<()> {
        self::outside("TableCopy")
    }

    /// Writes `TableInit`.
    fn emit_table_init(
        &mut self,
        _table: u32,
        _segment: u32,
        _to: Register,
        _from: Register,
        _count: Register,
    ) -> Result<()> {
        self::outside("TableInit")
    }

    /// Writes `ElemDrop`.
    fn emit_elem_drop(&mut self, _segment: u32) -> Result<()> {
        self::outside("ElemDrop")
    }

    /// Writes the open record `record`, which holds the fallback body of the
    /// extension function `extension`, with an engine of this machine.
    fn emit_extension(
        &mut self,
        extension: &Extension,
        _record: &Record,
    ) -> Result<()> {
        let Extension { namespace, name } = extension;
        bail!(Unsupported, "{namespace}.{name} lies outside this machine")
    }
}

/// The Machine role: one target, the guest state on it and its emission.
pub trait Machine: Emitter + Environment {
    /// Answers what this machine spells, accelerates and demands.
    fn capabilities(&self) -> Capabilities;

    /// Answers `true` where this machine spells the extension function
    /// `extension` with an engine of its own in place of its fallback body.
    fn accelerates(&self, _extension: &Extension) -> bool {
        false
    }

    /// Answers the bytes from the address of linear memory on in which every
    /// access of native code past the end of linear memory traps by the
    /// hardware of this machine, zero for a machine whose code guards each
    /// access with instructions.
    fn guards(&self) -> u64 {
        0
    }

    /// Loads `objects`, the native code a frontend compiles from `program`
    /// for the processor of a machine of `Architecture::Host`, and answers
    /// `true` where the record of ordinal `k` enters the function `e<k>` of
    /// the objects from then on; each object reaches the global symbols of
    /// the others. Each such function takes the address of linear memory
    /// alone, reads the parameters of its record from the words that `words`
    /// of the [`Native`] words names, writes its results there and answers
    /// zero.
    /// A machine of zero native code answers `false`.
    fn load(
        &mut self,
        _program: &Program,
        _objects: &[Vec<u8>],
    ) -> Result<bool> {
        Ok(false)
    }

    /// Opens the record of the ordinal `record` of `program` for emission.
    fn open(&mut self, program: &Program, record: u32) -> Result<()>;

    /// Writes the open record `record`: the engine of the extension function
    /// it holds where this machine accelerates the function, and each
    /// instruction of its body elsewhere.
    fn emit_record(&mut self, record: &Record) -> Result<()> {
        match record.extension {
            Some(ref extension) if self.accelerates(extension) => {
                self.emit_extension(extension, record)
            }
            _ => record.body.iter().try_for_each(|each| self.emit(each)),
        }
    }

    /// Closes the open record and answers the bytes its code spans.
    fn close(&mut self) -> Result<usize>;
}

/// The environment of a guest with zero bytes of memory.
impl Environment for () {
    fn memory(&mut self) -> &mut [u8] {
        &mut []
    }
}

/// The emitter that spells zero instructions.
impl Emitter for () {
    fn label(&mut self) -> Label {
        Label(0)
    }

    fn register(&mut self, ty: Type) -> Register {
        Register { index: 0, ty }
    }
}

/// The machine that spells zero instructions.
impl Machine for () {
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    fn close(&mut self) -> Result<usize> {
        Ok(0)
    }

    fn open(&mut self, _program: &Program, _record: u32) -> Result<()> {
        Ok(())
    }
}

/// Answers the access of one element at `address`.
const fn at(address: Register, bytes: Bytes) -> Access {
    Access {
        address,
        offset: 0,
        bytes,
        atomic: false,
    }
}

/// Copies `length` bytes, the source and the target cursors moving by `step`
/// after each byte.
fn bytewise<E: Emitter + ?Sized>(
    emitter: &mut E,
    [source, target]: [Register; 2],
    length: Register,
    step: Register,
) -> Result<()> {
    let byte = emitter.register(Type::I32);
    self::turns(
        emitter,
        length,
        &[(source, step), (target, step)],
        |emitter| {
            emitter.emit_load(byte, self::at(source, Bytes::One), false)?;
            emitter.emit_store(byte, self::at(target, Bytes::One))
        },
    )
}

/// Writes `value` into a fresh register and answers the register.
fn constant<E: Emitter + ?Sized>(
    emitter: &mut E,
    value: Value,
) -> Result<Register> {
    let to = emitter.register(value.ty());
    emitter.emit_const(to, value)?;
    Ok(to)
}

/// Copies `from` into a fresh register and answers the register.
fn copied<E: Emitter + ?Sized>(
    emitter: &mut E,
    from: Register,
) -> Result<Register> {
    let to = emitter.register(from.ty);
    emitter.emit_move(to, from)?;
    Ok(to)
}

/// Answers an integer of `ty` holding `n`.
fn integer(ty: Type, n: i32) -> Value {
    match ty {
        Type::I64 => Value::I64(i64::from(n).cast_unsigned()),
        _ => Value::I32(n.cast_unsigned()),
    }
}

/// Answers the `Unsupported` stop of an instruction outside this machine.
fn outside(instruction: &str) -> Result<()> {
    bail!(Unsupported, "{instruction} lies outside this machine")
}

/// Writes a loop that runs `body` `count` times and adds each step to its
/// cursor after every turn.
fn turns<E: Emitter + ?Sized>(
    emitter: &mut E,
    count: Register,
    cursors: &[(Register, Register)],
    body: impl FnOnce(&mut E) -> Result<()>,
) -> Result<()> {
    let left = self::copied(emitter, count)?;
    let one = self::constant(emitter, self::integer(count.ty, 1))?;
    let done = emitter.register(Type::I32);
    let (top, end) = (emitter.label(), emitter.label());
    emitter.emit_label(top)?;
    emitter.emit_unary(Unary::Eqz, done, left)?;
    emitter.emit_branch(done, end)?;
    body(emitter)?;
    for &(cursor, step) in cursors {
        emitter.emit_binary(Binary::Add, cursor, cursor, step)?;
    }
    emitter.emit_binary(Binary::Sub, left, left, one)?;
    emitter.emit_jump(top)?;
    emitter.emit_label(end)
}
