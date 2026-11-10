//! The x86-64 text of one record: its bytes, the layout of its frame and the
//! landings its transfers wait for.

use ::alloc::{collections::BTreeMap, vec::Vec};
use ::core::mem::take;

use ::polytime_core::{
    Result,
    ir::{Instruction, Label, Register, Type},
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::{
    consts::{B, LIMIT, R14, RAX, REGISTERS, RSP, TRAP},
    emit::slot,
    extension::Engine,
    layout::{Layout, Place},
};

/// One operand of an instruction.
#[derive(Copy, Clone, Debug)]
pub(crate) enum Operand {
    /// The register of the number.
    Register(u8),
    /// The bytes at `base + index · 2^scale + displacement`, the index and
    /// its scale where one stands.
    Memory {
        base: u8,
        index: Option<(u8, u8)>,
        displacement: i64,
    },
}

/// The landing a transfer waits for.
#[derive(Copy, Clone, Debug)]
pub(crate) enum Target {
    /// The landing of a label.
    Label(Label),
    /// The tail that answers `TRAP`.
    Trap,
    /// The tail that leaves the record with the status `eax` holds.
    Exit,
}

/// The text of the open record.
#[derive(Debug, Default)]
pub(crate) struct Text {
    /// The code bytes.
    pub(crate) bytes: Vec<u8>,
    /// The count of registers the record names.
    pub(crate) registers: u32,
    /// The number of the next fresh label.
    pub(crate) labels: u32,
    /// The instructions the record serves through the engines, by ticket.
    pub(crate) services: Vec<Instruction>,
    /// The engine of the extension function the record holds.
    pub(crate) engine: Option<Engine>,
    /// The types of the values the record returns.
    pub(crate) results: Vec<Type>,
    /// The place of each register of the record.
    pub(crate) layout: Layout,
    /// The offset of each label the record marks.
    landings: BTreeMap<u32, usize>,
    /// Each field of four bytes waiting for its landing, with the offset its
    /// displacement counts from.
    waiting: Vec<(usize, Target, usize)>,
    /// The field of the prologue holding the bytes of the frame.
    frame: usize,
}

impl Text {
    /// Writes `bytes`.
    pub(crate) fn put(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// Writes a 32-bit immediate.
    pub(crate) fn imm32(&mut self, value: u32) {
        self.put(&value.to_le_bytes());
    }

    /// Writes one instruction: its prefixes, a REX prefix where `wide` or an
    /// extended register asks for one, its opcode, the register `reg` and the
    /// operand `rm`.
    pub(crate) fn op(
        &mut self,
        prefixes: &[u8],
        wide: bool,
        opcode: &[u8],
        reg: u8,
        rm: Operand,
    ) {
        let (base, index) = match rm {
            Operand::Register(number) => (number, 0),
            Operand::Memory { base, index, .. } => {
                (base, index.map_or(0, |(number, _)| number))
            }
        };
        let rex = (u8::from(wide) << 3)
            | ((reg >> 3) << 2)
            | ((index >> 3) << 1)
            | (base >> 3);
        self.put(prefixes);
        if rex != 0 {
            self.put(&[0x40 | rex]);
        }
        self.put(opcode);
        let reg = (reg & 7) << 3;
        let Operand::Memory {
            base,
            index,
            displacement,
        } = rm
        else {
            return self.put(&[0xc0 | reg | (base & 7)]);
        };
        let short = i8::try_from(displacement);
        let mode = match short {
            _ if displacement == 0 && base & 7 != 5 => 0x00,
            Ok(_) => 0x40,
            Err(_) => 0x80,
        };
        match index {
            Some((number, scale)) => self.put(&[
                mode | reg | 4,
                (scale << 6) | ((number & 7) << 3) | (base & 7),
            ]),
            None if base & 7 == 4 => self.put(&[mode | reg | 4, 0x24]),
            None => self.put(&[mode | reg | (base & 7)]),
        }
        match (mode, short) {
            (0x40, Ok(byte)) => self.put(&[byte.cast_unsigned()]),
            (0x80, _) => self.put(&displacement.to_le_bytes()[..4]),
            _ => {}
        }
    }

    /// Writes `mov` of `value` into the register `to`, in 32 bits where the
    /// value fits them.
    pub(crate) fn constant(&mut self, to: u8, value: u64) {
        match u32::try_from(value) {
            Ok(short) => {
                if to >= 8 {
                    self.put(&[0x41]);
                }
                self.put(&[0xb8 | (to & 7)]);
                self.imm32(short);
            }
            Err(_) => {
                self.put(&[0x48 | (to >> 3), 0xb8 | (to & 7)]);
                self.put(&value.to_le_bytes());
            }
        }
    }

    /// Writes a transfer to `target`, under the condition code `condition`
    /// or always.
    pub(crate) fn jump(&mut self, condition: Option<u8>, target: Target) {
        let field = self.ahead(condition);
        self.waiting.push((field, target, field + 4));
    }

    /// Writes a transfer under `condition` or always whose landing `land`
    /// marks, and answers its field.
    pub(crate) fn ahead(&mut self, condition: Option<u8>) -> usize {
        match condition {
            Some(code) => self.put(&[0x0f, 0x80 | code]),
            None => self.put(&[0xe9]),
        }
        self.hole()
    }

    /// Writes a field of four zero bytes a later fill replaces, and answers
    /// its offset.
    pub(crate) fn hole(&mut self) -> usize {
        let field = self.bytes.len();
        self.put(&[0; 4]);
        field
    }

    /// Lands the transfer of `field` at the current offset.
    pub(crate) fn land(&mut self, field: usize) {
        self.fill(field, self.bytes.len(), field + 4);
    }

    /// Writes a transfer to the earlier offset `top`, under `condition` or
    /// always.
    pub(crate) fn back(&mut self, condition: Option<u8>, top: usize) {
        let field = self.ahead(condition);
        self.fill(field, top, field + 4);
    }

    /// Marks the landing of `label` at the current offset.
    pub(crate) fn mark(&mut self, label: Label) {
        self.name(label);
        self.landings.insert(label.0, self.bytes.len());
    }

    /// Writes the table of a switch: the displacement from its start to each
    /// target, four bytes each.
    pub(crate) fn table(&mut self, targets: &[Target]) {
        let start = self.bytes.len();
        for &target in targets {
            let field = self.hole();
            self.waiting.push((field, target, start));
        }
    }

    /// Raises the frame over `register`.
    pub(crate) fn raise(&mut self, register: Register) {
        let above = register.index.saturating_add(1);
        self.registers = self.registers.max(above);
    }

    /// Raises the fresh labels above `label`.
    pub(crate) fn name(&mut self, label: Label) {
        self.labels = self.labels.max(label.0.saturating_add(1));
    }

    /// Writes the prologue: the saves of each register the layout saves, the
    /// frame below the stack, which traps past the limit, and zero in each
    /// register that starts at zero. The state lies in `r14` and linear
    /// memory in `r15` from the entry of the run on.
    pub(crate) fn prologue(&mut self) {
        // push each saved register
        for at in 0..self.layout.saved.len() {
            let number = self.layout.saved[at];
            self.stack(0x50, number);
        }
        // sub rsp, frame; cmp rsp, [r14 + limit]; jb trap
        self.op(&[], true, &[0x81], 5, Operand::Register(RSP));
        self.frame = self.hole();
        self.op(&[], true, &[0x3b], RSP, self::field(LIMIT));
        self.jump(Some(B), Target::Trap);
        // xor r32, r32; xorps xmm, xmm; or mov qword [slot], 0
        for at in 0..self.layout.zeroed.len() {
            let register = self.layout.zeroed[at];
            match self.layout.place(register) {
                Place::General(number) => {
                    self.op(
                        &[],
                        false,
                        &[0x31],
                        number,
                        Operand::Register(number),
                    );
                }
                Place::Vector(number) => {
                    self.op(
                        &[],
                        false,
                        &[0x0f, 0x57],
                        number,
                        Operand::Register(number),
                    );
                }
                Place::Slot(at) => {
                    self.op(&[], true, &[0xc7], 0, slot(at));
                    self.imm32(0);
                }
                Place::Known(_) => {}
            }
        }
    }

    /// Writes `push` of `0x50` or `pop` of `0x58` over the general register
    /// `number`.
    fn stack(&mut self, code: u8, number: u8) {
        if number >= 8 {
            self.put(&[0x41]);
        }
        self.put(&[code | (number & 7)]);
    }

    /// Writes the tails, which answer zero past the end of the body, leave
    /// the record and trap, then fills the frame and every waiting field.
    pub(crate) fn finish(&mut self) -> Result<()> {
        if self.registers > REGISTERS {
            bail!(InvalidInput, "the frame spans {} registers", self.registers)
        }
        // The return address and each saved register take one word each
        // above the slots, and an even count of words keeps `rsp` at 16
        // bytes at every call.
        let words = self.layout.slots.to_usize() + 1 + self.layout.saved.len();
        let slots = self.layout.slots.to_usize() + words % 2;
        let Ok(bytes) = u32::try_from(slots * 8) else {
            bail!(InvalidInput, "the frame spans {slots} slots")
        };
        // xor eax, eax
        self.put(&[0x31, 0xc0]);
        // add rsp, frame; pop each saved register; ret
        let exit = self.bytes.len();
        self.op(&[], true, &[0x81], 0, Operand::Register(RSP));
        self.imm32(bytes);
        for at in (0..self.layout.saved.len()).rev() {
            let number = self.layout.saved[at];
            self.stack(0x58, number);
        }
        self.put(&[0xc3]);
        // mov eax, TRAP; jmp exit
        let trap = self.bytes.len();
        self.constant(RAX, u64::from(TRAP));
        self.back(None, exit);
        if i32::try_from(self.bytes.len()).is_err() {
            bail!(InvalidInput, "the code spans {} bytes", self.bytes.len())
        }
        let at = self.frame;
        self.fill(at, bytes.to_usize(), 0);
        for (field, target, from) in take(&mut self.waiting) {
            let to = match target {
                Target::Label(label) => self.landings.get(&label.0).copied(),
                Target::Trap => Some(trap),
                Target::Exit => Some(exit),
            };
            let Some(to) = to else {
                bail!(InvalidData, "{target:?} lies outside the record")
            };
            self.fill(field, to, from);
        }
        Ok(())
    }

    /// Writes `to - from` into the field of four bytes at `field`.
    fn fill(&mut self, field: usize, to: usize, from: usize) {
        let span = to.to_i64() - from.to_i64();
        self.bytes[field..field + 4].copy_from_slice(&span.to_le_bytes()[..4]);
    }
}

/// Answers the word of the state at `offset`.
pub(crate) fn field(offset: usize) -> Operand {
    Operand::Memory {
        base: R14,
        index: None,
        displacement: offset.to_i64(),
    }
}
