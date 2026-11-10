//! PolyASM IR written as Pulley bytecode.
//!
//! Each record becomes one Pulley function. Each register of the record holds
//! one slot of the frame of the record, below the link of the frame, and the
//! slots at the bottom of the frame form the area the record lends each call
//! it makes, a call into the host among them: the arguments go into the area
//! ahead of the call, and the answers come back through it. A record enters
//! at a prologue past its body, which writes zero into every slot of its
//! frame, takes its parameters from the area of its caller and jumps to its
//! body. Each bulk move of linear memory becomes the instructions of its
//! default body.

use ::alloc::{collections::BTreeMap, vec::Vec};
use ::core::{fmt::Debug, iter::once, mem::take};

use ::polytime_core::{
    Result,
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Instruction, Label,
        Record, Register, Type, Unary, Value,
    },
    machine::Emitter,
};
use ::pulley_interpreter::{
    AddrO32, BinaryOperands,
    FReg::{self, f0, f1},
    XReg::{self, sp, x0, x1, x2, x3},
    encode,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::consts::{
    ATOMICS, EXTENSIONS, FLOAT_BINARY, FLOAT_COMPARE, FLOAT_UNARY, FLOATINGS,
    FRAME, INTEGER_BINARY, INTEGER_COMPARE, INTEGER_UNARY, LINK, LOADS, PLACE,
    RESIZES, SLOT, STORES, SWAPS, TRUNCATIONS, WIDENS,
};

/// The encoder of a Pulley comparison of two `f` registers into an `x`
/// register.
pub(crate) type Comparison = fn(&mut Vec<u8>, XReg, FReg, FReg);

/// The encoders of a Pulley conversion to 32 and to 64 bits, each from 32 and
/// from 64 bits.
pub(crate) type Conversion<D, S> = [[Encoder<D, S>; 2]; 2];

/// The encoder of a Pulley operation from one operand into another.
pub(crate) type Encoder<D, S> = fn(&mut Vec<u8>, D, S);

/// The encoder of a Pulley operation of two registers of one kind into a
/// third.
pub(crate) type Operation<R> = fn(&mut Vec<u8>, BinaryOperands<R>);

/// The writer of the Pulley bytecode of one program, which emits each
/// instruction over the frame of the open record.
#[derive(Default)]
pub(crate) struct Writer<'a> {
    /// The address of the context each record steps on, by ordinal, or `None`
    /// for the context of its caller.
    places: &'a [Option<u64>],
    /// The bytecode of the records the writer wrote.
    pub(crate) code: Vec<u8>,
    /// The offset each record the writer wrote enters at, by ordinal.
    pub(crate) entries: Vec<usize>,
    /// The calls into the host, by the ordinal the bytecode names.
    pub(crate) sites: Vec<Instruction>,
    /// The words each record reads and writes in the area of its caller, by
    /// ordinal.
    pub(crate) words: Vec<usize>,
    /// Each call by the offset of its operand and of its instruction, and the
    /// record it enters.
    calls: Vec<(usize, usize, u32)>,
    /// Each transfer of the open record by the offset of its operand and of
    /// its instruction, and the label it lands on.
    jumps: Vec<(usize, usize, u32)>,
    /// The offset of each label the open record places.
    labels: BTreeMap<u32, usize>,
    /// The number above every register and label the open record names, which
    /// numbers the fresh ones.
    above: u32,
    /// The words of the area the open record lends its calls.
    outgoing: usize,
}

impl<'a> Writer<'a> {
    /// Answers the writer of the records `records`, each stepping on the
    /// context `places` names.
    pub(crate) fn new(records: &[Record], places: &'a [Option<u64>]) -> Self {
        let words = records.iter().map(|record| {
            let returns = record.body.iter().filter_map(|row| match row {
                Instruction::Return(values) => Some(values.len()),
                _ => None,
            });
            let ends = [record.parameters.len(), record.results.len()];
            returns.chain(ends).fold(0, usize::max)
        });
        Self {
            places,
            words: words.collect(),
            ..Self::default()
        }
    }

    /// Writes `record` as one function: its body, a return past its end, and
    /// the prologue it enters at.
    pub(crate) fn record(&mut self, record: &Record) -> Result<()> {
        let start = (self.code.len(), self.calls.len(), self.sites.len());
        self.above = 0;
        for each in &record.parameters {
            self.raise(each.index);
        }
        // The first pass raises the fresh names above every name of the
        // record, and the second writes each bulk move over them.
        for _ in 0..2 {
            self.code.truncate(start.0);
            self.calls.truncate(start.1);
            self.sites.truncate(start.2);
            self.jumps.clear();
            self.labels.clear();
            self.outgoing = 0;
            record.body.iter().try_for_each(|row| self.emit(row))?;
            self.emit_return(&[])?;
        }
        for (at, from, label) in take(&mut self.jumps) {
            let Some(&to) = self.labels.get(&label) else {
                bail!(InvalidData, "label {label} lies outside the record")
            };
            self.patch(at, from, to)?;
        }
        let slots = u64::from(self.above) + self.outgoing.to_u64();
        let size = i32::try_from(slots).ok().and_then(|k| k.checked_mul(SLOT));
        let Some(size) = size else {
            bail!(InvalidInput, "a frame of {slots} slots outgrows the stack")
        };
        self.entries.push(self.code.len());
        let code = &mut self.code;
        encode::push_frame(code);
        encode::xmov_fp(code, FRAME);
        encode::stack_alloc32(code, size.cast_unsigned());
        encode::xzero(code, x0);
        for index in 0..size / SLOT {
            encode::xstore64le_o32(code, self::frame(index), x0);
        }
        for (j, parameter) in (0..).zip(&record.parameters) {
            encode::xload64le_o32(code, x0, self::at(FRAME, LINK, j));
            let slot = self::frame(parameter.index.cast_signed());
            encode::xstore64le_o32(code, slot, x0);
        }
        let back = self::relative(start.0, code.len())?;
        encode::jump(code, back);
        Ok(())
    }

    /// Lands every call on the prologue of its record, and answers the writer
    /// of the whole program.
    pub(crate) fn finish(mut self) -> Result<Self> {
        for (at, from, record) in take(&mut self.calls) {
            let to = self.entries[record.to_usize()];
            self.patch(at, from, to)?;
        }
        Ok(self)
    }

    /// Writes into `x0` the host address past the bytes `access` reaches, and
    /// answers the access of those bytes from it. The bytes trap where they
    /// leave linear memory, and, for an atomic access, where they leave the
    /// alignment of their count.
    fn address(&mut self, access: Access) -> Result<AddrO32> {
        let count = access.bytes.count();
        self.get(x0, access.address);
        if access.address.ty == Type::I32 {
            encode::zext32(&mut self.code, x0, x0);
        }
        let end = access.offset.saturating_add(u64::from(count));
        encode::xconst64(&mut self.code, x1, end.cast_signed());
        let past = BinaryOperands::new(x1, x0, x1);
        encode::xadd64_uoverflow_trap(&mut self.code, past);
        encode::xload64le_o32(&mut self.code, x2, self::at(PLACE, 0, 1));
        self.skip_trap(|code| encode::br_if_xulteq64(code, x1, x2, 0))?;
        if access.atomic {
            let mask = (count - 1).cast_signed();
            encode::xband64_s8(&mut self.code, x2, x1, mask);
            self.skip_trap(|code| encode::br_if_not32(code, x2, 0))?;
        }
        encode::xload64le_o32(&mut self.code, x2, self::at(PLACE, 0, 0));
        encode::xadd64(&mut self.code, BinaryOperands::new(x0, x1, x2));
        Ok(AddrO32 {
            addr: x0,
            offset: -i32::from(count),
        })
    }

    /// Writes into `to` a word whose low 32 bits hold a value other than zero
    /// where `register` holds one.
    fn condition(&mut self, to: XReg, register: Register) {
        self.get(to, register);
        if register.ty == Type::I64 {
            encode::xbmask64(&mut self.code, to, to);
        }
    }

    /// Writes the bits `register` holds into `to`.
    fn get(&mut self, to: XReg, register: Register) {
        let slot = self.slot(register);
        encode::xload64le_o32(&mut self.code, to, slot);
    }

    /// Writes the float `register` holds into `to`.
    fn getf(&mut self, to: FReg, register: Register) {
        let slot = self.slot(register);
        match register.ty {
            Type::F64 => encode::fload64le_o32(&mut self.code, to, slot),
            _ => encode::fload32le_o32(&mut self.code, to, slot),
        }
    }

    /// Writes into `to` the bytes `at` reaches, widened with zero bits, or
    /// with their sign where `signed` holds.
    fn load(&mut self, to: XReg, bytes: Bytes, at: AddrO32, signed: bool) {
        let order = self::order(bytes);
        LOADS[order](&mut self.code, to, at);
        if let Some(widen) = WIDENS.get(order) {
            widen[usize::from(signed)](&mut self.code, to, to);
        }
    }

    /// Writes the bits of `registers` into the words of the area the open
    /// record lends its calls, in order.
    fn pass(&mut self, registers: &[Register]) {
        self.outgoing = self.outgoing.max(registers.len());
        for (j, &register) in (0..).zip(registers) {
            self.get(x0, register);
            encode::xstore64le_o32(&mut self.code, self::at(sp, 0, j), x0);
        }
    }

    /// Writes into the operand at `at` the offset from the instruction at
    /// `from` to `to`.
    fn patch(&mut self, at: usize, from: usize, to: usize) -> Result<()> {
        let offset = self::relative(to, from)?.to_le_bytes();
        self.code[at..at + offset.len()].copy_from_slice(&offset);
        Ok(())
    }

    /// Writes the bits of `from` into `register`.
    fn put(&mut self, register: Register, from: XReg) {
        let slot = self.slot(register);
        encode::xstore64le_o32(&mut self.code, slot, from);
    }

    /// Writes the float of `from` into `register`.
    fn putf(&mut self, register: Register, from: FReg) {
        let slot = self.slot(register);
        match register.ty {
            Type::F64 => encode::fstore64le_o32(&mut self.code, slot, from),
            _ => encode::fstore32le_o32(&mut self.code, slot, from),
        }
    }

    /// Raises the number above every name of the open record past `number`.
    fn raise(&mut self, number: u32) {
        self.above = self.above.max(number.saturating_add(1));
    }

    /// Writes a call into the host that serves `site`, its arguments and its
    /// answers passing through the area the open record lends its calls.
    fn site(&mut self, site: Instruction) -> Result<()> {
        let Ok(ordinal) = i32::try_from(self.sites.len()) else {
            bail!(InvalidInput, "the calls into the host outgrow the bytecode")
        };
        let (arguments, results) = crate::operands(&site);
        self.pass(arguments);
        encode::xconst32(&mut self.code, x0, ordinal);
        encode::call_indirect_host(&mut self.code, 0);
        self.take(results);
        self.sites.push(site);
        Ok(())
    }

    /// Writes the transfer `write` spells over a trap.
    fn skip_trap(&mut self, write: impl FnOnce(&mut Vec<u8>)) -> Result<()> {
        let past = self.label();
        self.transfer(past, write);
        self.emit_trap()?;
        self.emit_label(past)
    }

    /// Answers the slot of `register`, raising the fresh names past it.
    fn slot(&mut self, register: Register) -> AddrO32 {
        self.raise(register.index);
        self::frame(register.index.cast_signed())
    }

    /// Writes the low bytes of `from` over the bytes `at` reaches.
    fn store(&mut self, bytes: Bytes, at: AddrO32, from: XReg) {
        STORES[self::order(bytes)](&mut self.code, at, from);
    }

    /// Writes the words of the area the open record lends its calls into
    /// `registers`, in order.
    fn take(&mut self, registers: &[Register]) {
        self.outgoing = self.outgoing.max(registers.len());
        for (j, &register) in (0..).zip(registers) {
            encode::xload64le_o32(&mut self.code, x0, self::at(sp, 0, j));
            self.put(register, x0);
        }
    }

    /// Writes the transfer `write` spells to `to`, its offset landing once the
    /// open record places `to`.
    fn transfer(&mut self, to: Label, write: impl FnOnce(&mut Vec<u8>)) {
        self.raise(to.0);
        let from = self.code.len();
        write(&mut self.code);
        let at = self.code.len() - size_of::<i32>();
        self.jumps.push((at, from, to.0));
    }
}

/// Writes each instruction as Pulley operations over the slots of its
/// registers; each bulk move of linear memory keeps its default body, which
/// expands it into the other instructions.
impl Emitter for Writer<'_> {
    fn register(&mut self, ty: Type) -> Register {
        let index = self.above;
        self.above = index.saturating_add(1);
        Register { index, ty }
    }

    fn label(&mut self) -> Label {
        let label = Label(self.above);
        self.above = label.0.saturating_add(1);
        label
    }

    fn emit_label(&mut self, label: Label) -> Result<()> {
        self.raise(label.0);
        self.labels.insert(label.0, self.code.len());
        Ok(())
    }

    fn emit_jump(&mut self, to: Label) -> Result<()> {
        self.transfer(to, |code| encode::jump(code, 0));
        Ok(())
    }

    fn emit_branch(&mut self, condition: Register, to: Label) -> Result<()> {
        self.condition(x0, condition);
        self.transfer(to, |code| encode::br_if32(code, x0, 0));
        Ok(())
    }

    /// Writes a table of the targets and `default` past them, which takes an
    /// index past the targets to `default`.
    fn emit_switch(
        &mut self,
        index: Register,
        targets: &[Label],
        default: Label,
    ) -> Result<()> {
        let Ok(amount) = u32::try_from(targets.len() + 1) else {
            bail!(InvalidInput, "a switch of {} targets", targets.len())
        };
        self.get(x0, index);
        if index.ty == Type::I64 {
            let last = i64::from(amount - 1);
            encode::xconst64(&mut self.code, x1, last);
            encode::xmin64_u(&mut self.code, BinaryOperands::new(x0, x0, x1));
        }
        encode::br_table32(&mut self.code, x0, amount);
        for &label in targets.iter().chain(once(&default)) {
            self.transfer(label, |code| code.extend(0_i32.to_le_bytes()));
        }
        Ok(())
    }

    /// Writes the call through the area the open record lends its calls,
    /// switching to the context of the callee where its placement picks one.
    fn emit_call(
        &mut self,
        record: u32,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let ordinal = record.to_usize();
        let (Some(&place), Some(&words)) =
            (self.places.get(ordinal), self.words.get(ordinal))
        else {
            bail!(InvalidInput, "record {record} lies outside the program")
        };
        self.outgoing = self.outgoing.max(words);
        self.pass(arguments);
        let kept = place.map(|address| {
            let kept = self.register(Type::I64);
            self.put(kept, PLACE);
            encode::xconst64(&mut self.code, PLACE, address.cast_signed());
            kept
        });
        let from = self.code.len();
        encode::call(&mut self.code, 0);
        let at = self.code.len() - size_of::<i32>();
        self.calls.push((at, from, record));
        encode::xmov_fp(&mut self.code, FRAME);
        if let Some(kept) = kept {
            self.get(PLACE, kept);
        }
        self.take(results);
        Ok(())
    }

    /// Writes a switch over every record, each target calling its record, and
    /// a trap past them.
    fn emit_call_indirect(
        &mut self,
        callee: Register,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let records = self.words.len();
        let targets: Vec<_> = (0..records).map(|_| self.label()).collect();
        let (outside, end) = (self.label(), self.label());
        self.emit_switch(callee, &targets, outside)?;
        for (record, &target) in (0..).zip(&targets) {
            self.emit_label(target)?;
            self.emit_call(record, arguments, results)?;
            self.emit_jump(end)?;
        }
        self.emit_label(outside)?;
        self.emit_trap()?;
        self.emit_label(end)
    }

    fn emit_host(
        &mut self,
        import: u32,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        self.site(Instruction::Host {
            import,
            arguments: arguments.to_vec(),
            results: results.to_vec(),
        })
    }

    /// Writes the values into the area of the caller, and returns.
    fn emit_return(&mut self, values: &[Register]) -> Result<()> {
        for (j, &value) in (0..).zip(values) {
            self.get(x0, value);
            let at = self::at(FRAME, LINK, j);
            encode::xstore64le_o32(&mut self.code, at, x0);
        }
        encode::pop_frame(&mut self.code);
        encode::ret(&mut self.code);
        Ok(())
    }

    fn emit_trap(&mut self) -> Result<()> {
        encode::trap(&mut self.code);
        Ok(())
    }

    fn emit_const(&mut self, to: Register, value: Value) -> Result<()> {
        let bits = crate::bits(value).cast_signed();
        encode::xconst64(&mut self.code, x0, bits);
        self.put(to, x0);
        Ok(())
    }

    fn emit_move(&mut self, to: Register, from: Register) -> Result<()> {
        self.get(x0, from);
        self.put(to, x0);
        Ok(())
    }

    fn emit_select(
        &mut self,
        to: Register,
        condition: Register,
        then: Register,
        otherwise: Register,
    ) -> Result<()> {
        self.condition(x0, condition);
        self.get(x1, then);
        self.get(x2, otherwise);
        encode::xselect64(&mut self.code, x1, x0, x1, x2);
        self.put(to, x1);
        Ok(())
    }

    fn emit_unary(
        &mut self,
        op: Unary,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let wide = self::wide(from.ty);
        if from.ty.float() {
            let ops = self::pick(&FLOAT_UNARY, op, from.ty)?;
            self.getf(f0, from);
            ops[wide](&mut self.code, f0, f0);
            self.putf(to, f0);
            return Ok(());
        }
        let ops = self::pick(&INTEGER_UNARY, op, from.ty)?;
        self.get(x0, from);
        ops[wide](&mut self.code, x0, x0);
        // The mask of `Eqz` holds all ones over a value other than zero, so
        // one past it answers zero there and one over zero.
        if op == Unary::Eqz {
            encode::xadd32_u8(&mut self.code, x0, x0, 1);
        }
        self.put(to, x0);
        Ok(())
    }

    fn emit_binary(
        &mut self,
        op: Binary,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let wide = self::wide(a.ty);
        if a.ty.float() {
            let ops = self::pick(&FLOAT_BINARY, op, a.ty)?;
            self.getf(f0, a);
            self.getf(f1, b);
            ops[wide](&mut self.code, BinaryOperands::new(f0, f0, f1));
            self.putf(to, f0);
            return Ok(());
        }
        let ops = self::pick(&INTEGER_BINARY, op, a.ty)?;
        self.get(x0, a);
        self.get(x1, b);
        ops[wide](&mut self.code, BinaryOperands::new(x0, x0, x1));
        self.put(to, x0);
        Ok(())
    }

    fn emit_compare(
        &mut self,
        op: Compare,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let wide = self::wide(a.ty);
        let (a, b) = if SWAPS.contains(&op) { (b, a) } else { (a, b) };
        if a.ty.float() {
            let ops = self::pick(&FLOAT_COMPARE, op, a.ty)?;
            self.getf(f0, a);
            self.getf(f1, b);
            ops[wide](&mut self.code, x0, f0, f1);
        } else {
            let ops = self::pick(&INTEGER_COMPARE, op, a.ty)?;
            self.get(x0, a);
            self.get(x1, b);
            ops[wide](&mut self.code, BinaryOperands::new(x0, x0, x1));
        }
        self.put(to, x0);
        Ok(())
    }

    /// Writes `Wrap` and `Reinterpret` as a copy of the bits, and every other
    /// conversion as the Pulley conversion of its types.
    fn emit_convert(
        &mut self,
        op: Convert,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let [x, y] = [to.ty, from.ty].map(self::wide);
        match (op, to.ty.float(), from.ty.float()) {
            (Convert::Wrap | Convert::Reinterpret, ..) => {
                return self.emit_move(to, from);
            }
            (_, false, true) => {
                let ops = self::pick(&TRUNCATIONS, op, from.ty)?;
                self.getf(f0, from);
                ops[x][y](&mut self.code, x0, f0);
                self.put(to, x0);
            }
            (_, true, false) => {
                let ops = self::pick(&FLOATINGS, op, from.ty)?;
                self.get(x0, from);
                ops[x][y](&mut self.code, f0, x0);
                self.putf(to, f0);
            }
            (_, true, true) => {
                let resize = self::pick(&RESIZES, op, from.ty)?;
                self.getf(f0, from);
                resize(&mut self.code, f0, f0);
                self.putf(to, f0);
            }
            (_, false, false) => {
                let extend = self::pick(&EXTENSIONS, op, from.ty)?;
                self.get(x0, from);
                extend(&mut self.code, x0, x0);
                self.put(to, x0);
            }
        }
        Ok(())
    }

    fn emit_load(
        &mut self,
        to: Register,
        access: Access,
        signed: bool,
    ) -> Result<()> {
        let at = self.address(access)?;
        self.load(x0, access.bytes, at, signed);
        self.put(to, x0);
        Ok(())
    }

    fn emit_store(&mut self, from: Register, access: Access) -> Result<()> {
        let at = self.address(access)?;
        self.get(x1, from);
        self.store(access.bytes, at, x1);
        Ok(())
    }

    /// Writes the read, the operation and the write in order, which a run on
    /// one thread holds atomic.
    fn emit_atomic(
        &mut self,
        op: Atomic,
        to: Register,
        access: Access,
        value: Register,
    ) -> Result<()> {
        let at = self.address(access)?;
        self.load(x1, access.bytes, at, false);
        self.get(x2, value);
        if op != Atomic::Swap {
            let apply = self::pick(&ATOMICS, op, value.ty)?;
            apply(&mut self.code, BinaryOperands::new(x2, x1, x2));
        }
        self.store(access.bytes, at, x2);
        self.put(to, x1);
        Ok(())
    }

    /// Writes the read, the comparison over the bytes of the access and the
    /// write in order, which a run on one thread holds atomic.
    fn emit_exchange(
        &mut self,
        to: Register,
        access: Access,
        expected: Register,
        replacement: Register,
    ) -> Result<()> {
        let at = self.address(access)?;
        self.load(x1, access.bytes, at, false);
        self.get(x2, expected);
        if let Some(widen) = WIDENS.get(self::order(access.bytes)) {
            widen[0](&mut self.code, x2, x2);
        }
        encode::xeq64(&mut self.code, BinaryOperands::new(x3, x1, x2));
        self.get(x2, replacement);
        encode::xselect64(&mut self.code, x2, x3, x2, x1);
        self.store(access.bytes, at, x2);
        self.put(to, x1);
        Ok(())
    }

    /// Writes zero operations: a run steps on one thread, every access in
    /// order.
    fn emit_fence(&mut self) -> Result<()> {
        Ok(())
    }

    fn emit_global_get(&mut self, to: Register, global: u32) -> Result<()> {
        self.site(Instruction::GlobalGet { to, global })
    }

    fn emit_global_set(&mut self, global: u32, from: Register) -> Result<()> {
        self.site(Instruction::GlobalSet { global, from })
    }

    fn emit_memory_size(&mut self, to: Register) -> Result<()> {
        self.site(Instruction::MemorySize { to })
    }

    fn emit_memory_grow(
        &mut self,
        to: Register,
        pages: Register,
    ) -> Result<()> {
        self.site(Instruction::MemoryGrow { to, pages })
    }
}

/// Answers the access of word `j` past `base` bytes from the address `addr`
/// holds.
fn at(addr: XReg, base: i32, j: u32) -> AddrO32 {
    let offset = j.cast_signed().wrapping_mul(SLOT).wrapping_add(base);
    AddrO32 { addr, offset }
}

/// Answers the access of slot `index` of the frame of the open record.
fn frame(index: i32) -> AddrO32 {
    let offset = index.wrapping_add(1).wrapping_mul(-SLOT);
    AddrO32 {
        addr: FRAME,
        offset,
    }
}

/// Answers the index of the Pulley access of `bytes` in its table.
fn order(bytes: Bytes) -> usize {
    bytes.count().trailing_zeros().to_usize()
}

/// Answers the value `table` holds for `key`, or the `InvalidData` stop of a
/// key outside the type `ty`.
fn pick<K, V>(table: &[(K, V)], key: K, ty: Type) -> Result<V>
where
    K: Copy + Debug + PartialEq,
    V: Copy,
{
    match table.iter().find(|(each, _)| *each == key) {
        Some(&(_, value)) => Ok(value),
        None => bail!(InvalidData, "{key:?} lies outside {ty:?}"),
    }
}

/// Answers the offset from the instruction at `from` to `to`.
fn relative(to: usize, from: usize) -> Result<i32> {
    let Ok(offset) = i32::try_from(to.wrapping_sub(from).cast_signed()) else {
        bail!(
            InvalidInput,
            "the bytecode outgrows the reach of a transfer"
        )
    };
    Ok(offset)
}

/// Answers the index of the Pulley operation over the width of `ty` in a pair
/// over 32 and over 64 bits.
fn wide(ty: Type) -> usize {
    usize::from(ty.bytes() == Bytes::Eight)
}
