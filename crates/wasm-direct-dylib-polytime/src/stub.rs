//! The bytes this crate writes itself, and what they still owe a linker.
//!
//! `polytime-machine-host` emits record bodies and nothing else. A body is
//! entered with the guest register file in one host register and the guest
//! linear memory in another, answers a status in a third, and reaches a host
//! operation through a pointer the file carries. None of that is the contract
//! `wasm-direct-core`'s native dylib resolves: that one is a C function per
//! lifecycle role, taking a host pointer and answering a host pointer or a
//! poll.
//!
//! The two contracts meet here. Every stub in this module is written as bytes
//! rather than directed through the machine, because none of them is a PolyASM
//! record: there is no `.poly` body that stands up a register file or narrows a
//! host pointer to a guest offset, so there is nothing for a walk to direct.
//! What a stub cannot know (where the file is placed and where a record's body
//! landed) is left as a four-byte hole and named by a [`Patch`], so the linker
//! binds it rather than this crate guessing.
//!
//! The refusal is the other half of that. A record the machine could not spell
//! still has to be *reachable*, or the object refuses to link over a body
//! nothing may ever run; [`refused`] is what those call sites are bound to, and
//! it answers the trapped status without executing anything of the guest's.

extern crate alloc;

use ::alloc::vec::Vec;
use ::polyasm_format::work::Role;
use ::polytime_machine_host::{
    arch::x86_64::{self, Condition, Conditioned, Escaped},
    consts::WORD_BYTES,
    options::NativeMachineOptions,
};
use ::wasm_direct_core::{
    primitive::{BigPrimitive, Primitive},
    result::Result,
};

use crate::consts::{
    COMPARE_EXTENSION, ENTRY_FIRST_SCRATCH, ENTRY_SAVED_ARGUMENT,
    ENTRY_SAVED_FRAME, ENTRY_SAVED_SCRATCH, ENTRY_SECOND_SCRATCH,
    GUEST_FIRST_ARGUMENT, GUEST_POLL_TRAP, GUEST_RESULT, GUEST_SECOND_ARGUMENT,
    HOST_LAYOUT_FIELD_BYTES, INDEX_ADDRESS_OFFSET, INDEX_WORD_SCALE,
    INDIRECT_HIGH, INDIRECT_INDEX, INDIRECT_LOW, INDIRECT_PROBE,
    JUMP_EXTENSION, MODRM_ADDRESSED, MODRM_DIRECT, MODRM_INDEXED,
    MODRM_RELATIVE, MODRM_SHORT, MODRM_WIDE, REFUSED_ANSWER, REX, REX_BASE,
    REX_INDEX, REX_REGISTER, REX_WIDE, SHIFT_RIGHT_EXTENSION,
};

/// The host register a body is entered with the guest register file in.
///
/// Asked of the architecture rather than written here, so the role moves in
/// one place and a stub that meant the file cannot reach some other register
/// by holding a figure that happens to match. The number is the encoding's
/// own, read back out of the one statement of it the architecture keeps.
#[inline]
fn file() -> u8 {
    u8::from(x86_64::register_file())
}

/// The host register a body is entered with the base of the guest's linear
/// memory in.
#[inline]
fn memory() -> u8 {
    u8::from(x86_64::linear_memory())
}

/// The host register a stub forms its own intermediate answers in.
#[inline]
fn scratch() -> u8 {
    u8::from(x86_64::scratch())
}

/// The host register the shim a computed call is translated through reads the
/// record it is asked for out of.
///
/// The architecture's address scratch, which is the register this machine
/// forms an address in and the one role of the sixteen that carries a value
/// in flight without standing for a guest register. A shim entered with the
/// record number anywhere a guest register lives would be handed a body's own
/// state instead.
#[inline]
fn indirect_argument() -> u8 {
    u8::from(x86_64::address_scratch())
}

/// The slot of the guest register file a body's stack pointer sits in.
///
/// `polyasm-format`'s own number, because it is the specification's and this
/// crate writes the slot the specification names rather than one of its own.
#[inline]
fn guest_stack_pointer() -> Result<u8> {
    u8::try_from(::polyasm_format::executable::STACK_POINTER).map_err(|_| {
        refused!(
            InvalidData,
            "the specification places the stack pointer at slot {}, which is \
             further than a stub addresses",
            ::polyasm_format::executable::STACK_POINTER
        )
    })
}

/// What one four-byte hole in a stub reaches.
///
/// Two, because a stub addresses exactly two things it cannot see: the one
/// register file every body of this image is entered with, and the body of a
/// record. Everything else a stub names (a guest register slot, the base of
/// linear memory, a status word) is a number this crate knows and
/// writes straight into the instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    /// The descriptor of the guest register file, which is one per thread.
    File,
    /// The resolver that turns a thread-local descriptor into an address.
    Resolver,
    /// The shim a computed call is translated through.
    ///
    /// It stands in this same object, so its address is a distance from the
    /// instruction and the linker writes it; nothing of it survives to load
    /// time. A host operation enters through its own symbol, so this names
    /// one shim and nothing else.
    Dispatch,
    /// The bytes of one work's manifest.
    Manifest,
    /// The global-offset entry holding the base of the guest's memory.
    MemoryBase,
    /// The index a computed call is translated through.
    Index,
    /// One record's body, entered by a call.
    Record(u32),
}

/// One four-byte field a stub left for the linker to write.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Patch {
    /// Where the field begins, counted from the start of the stub.
    pub(crate) offset: u64,
    /// What the field has to end up naming.
    pub(crate) reach: Reach,
}

/// One stub, and every field of it a relocation still has to bind.
#[derive(Clone, Debug, Default)]
pub(crate) struct Stub {
    /// The instructions, in the order they run.
    pub(crate) code: Vec<u8>,
    /// Every hole in [`Self::code`], in the order it is left.
    pub(crate) patches: Vec<Patch>,
}

impl Stub {
    /// Answers where the next byte will be written.
    #[inline]
    fn here(&self) -> u64 {
        u64::from_usize(self.code.len())
    }

    /// Writes one instruction prefix, and nothing where none is needed.
    ///
    /// The prefix is what names a register above the seventh and what widens
    /// an operation to sixty-four bits, so an instruction over the low
    /// registers at the narrow width writes no prefix at all.
    fn prefix(&mut self, wide: bool, register: u8, index: u8, base: u8) {
        let byte = REX
            | (if wide { REX_WIDE } else { 0 })
            | (((register >> 3) & 1) * REX_REGISTER)
            | (((index >> 3) & 1) * REX_INDEX)
            | (((base >> 3) & 1) * REX_BASE);
        if byte != REX {
            self.code.push(byte);
        }
    }

    /// Writes the byte that says which registers an instruction names.
    #[inline]
    fn operands(&mut self, mode: u8, register: u8, base: u8) {
        self.code
            .push((mode << 6) | ((register & 7) << 3) | (base & 7));
    }

    /// Writes the byte that says which two registers form an address.
    #[inline]
    fn address(&mut self, index: u8, base: u8) {
        self.code.push(((index & 7) << 3) | (base & 7));
    }

    /// Preserves one host register the caller owns.
    #[inline]
    fn push(&mut self, register: u8) {
        self.prefix(false, 0, 0, register);
        self.code.push(0x50 | (register & 7));
    }

    /// Gives one preserved host register back to the caller.
    #[inline]
    fn pop(&mut self, register: u8) {
        self.prefix(false, 0, 0, register);
        self.code.push(0x58 | (register & 7));
    }

    /// Copies one host register into another, all sixty-four bits of it.
    #[inline]
    fn copy(&mut self, into: u8, from: u8) {
        self.prefix(true, from, 0, into);
        self.code.push(0x89);
        self.operands(MODRM_DIRECT, from, into);
    }

    /// Takes one host register away from another.
    #[inline]
    fn subtract(&mut self, from: u8, value: u8) {
        self.prefix(true, value, 0, from);
        self.code.push(0x29);
        self.operands(MODRM_DIRECT, value, from);
    }

    /// Answers whether a host register holds anything at all.
    #[inline]
    fn test(&mut self, register: u8) {
        self.prefix(true, register, 0, register);
        self.code.push(0x85);
        self.operands(MODRM_DIRECT, register, register);
    }

    /// Empties one host register.
    ///
    /// Narrow, because writing the low half of a host register clears the high
    /// half, so the narrow form is the whole clear and one byte shorter.
    #[inline]
    fn clear(&mut self, register: u8) {
        self.prefix(false, register, 0, register);
        self.code.push(0x31);
        self.operands(MODRM_DIRECT, register, register);
    }

    /// Places one unsigned number in a host register.
    ///
    /// Narrow for the same reason [`Self::clear`] is: every number this stub
    /// places is a guest address or a status and none of them reaches the high
    /// half, so the narrow form places the whole value and clears the rest.
    #[inline]
    fn place(&mut self, into: u8, value: u32) {
        self.prefix(false, 0, 0, into);
        self.code.push(0xb8 | (into & 7));
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    /// Reads one guest register out of the file.
    #[inline]
    fn load_register(&mut self, into: u8, slot: u8) {
        self.prefix(true, into, 0, self::file());
        self.code.push(0x8b);
        self.operands(MODRM_WIDE, into, self::file());
        self.code
            .extend_from_slice(&Self::slot_offset(slot).to_le_bytes());
    }

    /// Writes one guest register back into the file.
    #[inline]
    fn store_register(&mut self, slot: u8, from: u8) {
        self.prefix(true, from, 0, self::file());
        self.code.push(0x89);
        self.operands(MODRM_WIDE, from, self::file());
        self.code
            .extend_from_slice(&Self::slot_offset(slot).to_le_bytes());
    }

    /// Answers how far into the file one guest register sits.
    #[inline]
    fn slot_offset(slot: u8) -> i32 {
        i32::from(slot) * i32::from(WORD_BYTES)
    }

    /// Reads one field of the guest's layout record.
    ///
    /// `wide` is the guest's own pointer width and never this host's. The
    /// guest writes the record in its own words and the host reads it into
    /// `usize`, so a narrow guest is read narrow and widened by the store
    /// that follows, while a guest as wide as the host is read whole. A read
    /// fixed at four bytes takes the low half of a sixty-four-bit guest's
    /// size and calls the high half of it an alignment, which lands as zero
    /// wherever the guest wrote a number that fits.
    #[inline]
    fn load_field(&mut self, into: u8, base: u8, displacement: u8, wide: bool) {
        self.prefix(wide, into, 0, base);
        self.code.push(0x8b);
        self.operands(MODRM_SHORT, into, base);
        self.code.push(displacement);
    }

    /// Writes one field of the host's layout record.
    #[inline]
    fn store_field(&mut self, base: u8, displacement: u8, from: u8) {
        self.prefix(true, from, 0, base);
        self.code.push(0x89);
        self.operands(MODRM_SHORT, from, base);
        self.code.push(displacement);
    }

    /// Forms the host address one guest address names.
    #[inline]
    fn resolve(&mut self, into: u8, base: u8, offset: u8) {
        self.prefix(true, into, offset, base);
        self.code.push(0x8d);
        self.operands(MODRM_INDEXED, into, MODRM_ADDRESSED);
        self.address(offset, base);
    }

    /// Compares one host register against a number.
    #[inline]
    fn compare(&mut self, register: u8, value: u32) {
        self.prefix(false, 0, 0, register);
        self.code.push(0x81);
        self.operands(MODRM_DIRECT, COMPARE_EXTENSION, register);
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    /// Writes one into a host register where the last comparison differed,
    /// and zero where it did not.
    #[inline]
    fn set_if_unequal(&mut self, register: u8) {
        self.prefix(false, 0, 0, register);
        self.code.extend_from_slice(&[0x0f, 0x95]);
        self.operands(MODRM_DIRECT, 0, register);
    }

    /// Copies one host register into another only where the last comparison
    /// differed.
    #[inline]
    fn copy_if_unequal(&mut self, into: u8, from: u8) {
        self.prefix(false, into, 0, from);
        self.code.extend_from_slice(&[0x0f, 0x45]);
        self.operands(MODRM_DIRECT, into, from);
    }

    /// Copies one host register into another, all sixty-four bits of it, only
    /// where the last test found something.
    ///
    /// Wide where [`Self::copy_if_unequal`] is narrow, because what it moves
    /// is an address and not a status.
    #[inline]
    fn carry_if_unequal(&mut self, into: u8, from: u8) {
        self.prefix(true, into, 0, from);
        self.code.extend_from_slice(&[0x0f, 0x45]);
        self.operands(MODRM_DIRECT, into, from);
    }

    /// Places the address of one symbol of this object in a host register.
    ///
    /// The address is left empty and a [`Patch`] records where it sits: where
    /// a symbol of this object lands is the linker's answer rather than this
    /// crate's, and forming it relative to the instruction is what keeps the
    /// reference out of the load-time relocations entirely.
    fn address_symbol(&mut self, into: u8, reach: Reach) {
        self.prefix(true, into, 0, 0);
        self.code.push(0x8d);
        self.operands(MODRM_INDEXED, into, MODRM_RELATIVE);
        self.patches.push(Patch {
            offset: self.here(),
            reach,
        });
        self.code.extend_from_slice(&0_i32.to_le_bytes());
    }

    /// Names one thread-local and calls the loader to place it.
    ///
    /// A module opened after the program starts reaches a thread-local through
    /// a descriptor and a call, which is the one sequence such a module may
    /// use: the address a thread-local stands at is the calling thread's, and
    /// no distance the linker writes can name it. The answer arrives in
    /// [`scratch`].
    ///
    /// Sixteen bytes in the shape the loader expects, with the two prefixes
    /// that make it that shape rather than two ordinary instructions.
    fn resolve_thread_local(&mut self, reach: Reach) {
        self.code.extend_from_slice(&[0x66, 0x48, 0x8d, 0x3d]);
        self.patches.push(Patch {
            offset: self.here(),
            reach,
        });
        self.code.extend_from_slice(&0_i32.to_le_bytes());
        self.code.extend_from_slice(&[0x66, 0x66, 0x48, 0xe8]);
        self.patches.push(Patch {
            offset: self.here(),
            reach: Reach::Resolver,
        });
        self.code.extend_from_slice(&0_i32.to_le_bytes());
    }

    /// Carries the address a computed call is translated through into this
    /// thread's file.
    ///
    /// The file a thread is entered with begins as zeroes, so the address is
    /// placed on every entry. It is formed from the instruction rather than
    /// fetched out of data the loader filled: the shim stands in this same
    /// object, so the distance to it is one the linker knows and no word of
    /// data, no load-time relocation and no memory read are left behind.
    fn load_dispatch(&mut self, options: NativeMachineOptions) -> Result<()> {
        self.address_symbol(self::scratch(), Reach::Dispatch);
        self.store_slot(options.indirect_dispatch_slot, self::scratch())
    }

    /// Writes one host register into a slot of the file by its number.
    fn store_slot(&mut self, slot: u32, from: u8) -> Result<()> {
        let Some(displacement) = slot
            .try_to_i32()
            .and_then(|slot| slot.checked_mul(i32::from(WORD_BYTES)))
        else {
            refuse!(InvalidInput, "a file slot no displacement reaches")
        };
        self.prefix(true, from, 0, self::file());
        self.code.push(0x89);
        self.operands(MODRM_WIDE, from, self::file());
        self.code.extend_from_slice(&displacement.to_le_bytes());
        Ok(())
    }

    /// Reads the word one host register points at into another.
    ///
    /// A one-byte displacement of zero rather than none, because the form with
    /// no displacement spells something else for two of the sixteen registers
    /// and the caller chooses which register carries the address.
    #[inline]
    fn read_through(&mut self, into: u8, from: u8) {
        self.prefix(true, into, 0, from);
        self.code.push(0x8b);
        self.operands(MODRM_SHORT, into, from);
        self.code.push(0);
    }

    /// Compares two host registers.
    #[inline]
    fn compare_registers(&mut self, left: u8, right: u8) {
        self.prefix(true, right, 0, left);
        self.code.push(0x39);
        self.operands(MODRM_DIRECT, right, left);
    }

    /// Takes one host register away from another, and halves it.
    #[inline]
    fn halve(&mut self, register: u8) {
        self.prefix(true, 0, 0, register);
        self.code.extend_from_slice(&[0xd1]);
        self.operands(MODRM_DIRECT, SHIFT_RIGHT_EXTENSION, register);
    }

    /// Adds one host register into another.
    #[inline]
    fn add(&mut self, into: u8, value: u8) {
        self.prefix(true, value, 0, into);
        self.code.push(0x01);
        self.operands(MODRM_DIRECT, value, into);
    }

    /// Forms the address one entry of the index sits at.
    #[inline]
    fn scale(&mut self, into: u8, index: u8) {
        self.prefix(true, into, index, index);
        self.code.push(0x8d);
        self.operands(MODRM_INDEXED, into, MODRM_ADDRESSED);
        self.address(index, index);
    }

    /// Reads one word of the index.
    fn read_entry(&mut self, into: u8, base: u8, index: u8, at: u8) {
        self.prefix(true, into, index, base);
        self.code.push(0x8b);
        self.operands(MODRM_SHORT, into, MODRM_ADDRESSED);
        self.code
            .push((INDEX_WORD_SCALE << 6) | ((index & 7) << 3) | (base & 7));
        self.code.push(at);
    }

    /// Places one register plus one into another.
    #[inline]
    fn step_past(&mut self, into: u8, from: u8) {
        self.prefix(true, into, 0, from);
        self.code.push(0x8d);
        self.operands(MODRM_SHORT, into, from);
        self.code.push(1);
    }

    /// Enters whatever a host register holds, without returning here.
    #[inline]
    fn enter_register(&mut self, register: u8) {
        self.prefix(false, 0, 0, register);
        self.code.push(0xff);
        self.operands(MODRM_DIRECT, JUMP_EXTENSION, register);
    }

    /// Writes a transfer whose distance is filled in once its target is
    /// known, and answers where that distance sits.
    fn transfer(&mut self, condition: Option<Condition>) -> u64 {
        match condition {
            Some(condition) => self.code.extend_from_slice(&[
                x86_64::escape(),
                Escaped::JumpOnCondition.conditioned(Conditioned { condition }),
            ]),
            None => self.code.push(0xe9),
        }
        let at = self.here();
        self.code.extend_from_slice(&0_i32.to_le_bytes());
        at
    }

    /// Writes the distance from one transfer to where the code now stands.
    #[inline]
    fn land(&mut self, at: u64) -> Result<()> {
        self.land_at(at, self.here())
    }

    /// Writes the distance from one transfer to where it means to reach.
    ///
    /// The distance is counted from the end of the field, which is where the
    /// next instruction begins, so a transfer written before its target and
    /// one written after it are filled in by the same arithmetic.
    fn land_at(&mut self, at: u64, target: u64) -> Result<()> {
        let width = ::core::mem::size_of::<i32>();
        let (Some(from), Ok(after), Ok(target)) = (
            at.try_to_usize(),
            at.checked_add(u64::from_usize(width))
                .ok_or(())
                .and_then(|end| i64::try_from(end).map_err(|_| ())),
            i64::try_from(target),
        ) else {
            refuse!(InvalidData, "a transfer that reaches nowhere")
        };
        let (Some(distance), Some(slot)) = (
            target.checked_sub(after).and_then(|held| held.try_to_i32()),
            from.checked_add(width)
                .and_then(|end| self.code.get_mut(from..end)),
        ) else {
            refuse!(InvalidData, "a shim reaches further than a transfer can")
        };
        slot.copy_from_slice(&distance.to_le_bytes());
        Ok(())
    }

    /// Enters one record's body, leaving the distance for the linker.
    fn enter(&mut self, record: u32) {
        self.code.push(0xe8);
        self.patches.push(Patch {
            offset: self.here(),
            reach: Reach::Record(record),
        });
        self.code.extend_from_slice(&0_i32.to_le_bytes());
    }

    /// Answers this stub's caller.
    #[inline]
    fn answer(&mut self) {
        self.code.push(0xc3);
    }
}

/// Emits the body every call site that reached no compiled record is bound to.
///
/// A record the machine could not spell keeps a place in the call graph: the
/// callers that reach it *are* compiled, and refusing to emit anything for
/// the callee would leave those calls naming a symbol nothing defines and the
/// whole object failing to link over a body no run may ever enter. This
/// answers the trapped status and returns, so a guest that actually reaches
/// one is refused at the call and every guest that does not pays nothing.
///
/// It is not the machine's own trap, which ends in an undefined instruction
/// and takes the host process down with it. A refusal that a caller can read
/// is worth more than one that cannot be caught.
///
/// It writes an answer as well as a status. The emitted call site drops the
/// status, so a refusal that wrote only that left the guest's answer register
/// holding whatever the last call had left in it, and a guest of zero trust
/// then read a stale answer as this call's own. [`REFUSED_ANSWER`] is what goes
/// there instead, so a refused call is at least the same refusal every time it
/// happens.
pub(crate) fn refused(options: NativeMachineOptions) -> Stub {
    let mut stub = Stub::default();
    stub.place(self::scratch(), REFUSED_ANSWER);
    stub.store_register(GUEST_RESULT, self::scratch());
    stub.place(self::scratch(), options.status_trapped);
    stub.answer();
    stub
}

/// Emits the reader that answers where one work's manifest sits.
///
/// A work describes itself in bytes its own image carries, and the dylib
/// contract asks for them through a function, so a library with nothing to
/// say publishes none. This publishes
/// them: the address is left to the linker exactly as the register file's is,
/// because a symbol of this object is the linker's to place.
pub(crate) fn manifest_pointer() -> Stub {
    let mut stub = Stub::default();
    stub.address_symbol(self::scratch(), Reach::Manifest);
    stub.answer();
    stub
}

/// Emits the reader that answers how long one work's manifest is.
///
/// The length is a number this crate knows, so it is placed and not
/// than read from anywhere: a length fetched through a symbol would be a
/// second copy of a fact the manifest's own bytes fix.
pub(crate) fn manifest_length(bytes: u32) -> Stub {
    let mut stub = Stub::default();
    stub.place(self::scratch(), bytes);
    stub.answer();
    stub
}

/// Emits the shim a computed call is translated through.
///
/// A guest names a body by the program counter its own image gave it, and that
/// is not an address on this host. Calling through the register directly
/// entered whatever happened to live at that number; this searches the index
/// the object carries (pairs of a counter and the address the linker gave that
/// body, in counter order), and enters the body it finds.
///
/// It is entered by a call and left by a jump, so the body it finds answers
/// the guest's own call site and pays nothing for standing behind this. A
/// counter no body is emitted for is not in the index, and that is answered
/// the way a refused record is answered, which now means the whole of what
/// [`refused`] answers and not half of it: the defined answer *and* the
/// trapped status.
///
/// Answering only the status is what it did before, and the status is the one
/// thing every emitted call site drops. The guest went on holding whatever
/// the call before this one had left in its answer register and read that as
/// this call's own, so a computed call that reached nothing was
/// indistinguishable from one that reached something — the same silence
/// [`refused`] was written to end, left standing in the one place a call
/// reaches no body at all.
///
/// The search is binary because the index is sorted, and the index is sorted
/// because a guest of five thousand records would otherwise walk all of them
/// at every computed call.
pub(crate) fn indirect(
    records: u32,
    options: NativeMachineOptions,
) -> Result<Stub> {
    let mut stub = Stub::default();
    stub.address_symbol(INDIRECT_INDEX, Reach::Index);
    stub.place(INDIRECT_HIGH, records);
    stub.clear(INDIRECT_LOW);

    let search = stub.here();
    stub.compare_registers(INDIRECT_LOW, INDIRECT_HIGH);
    let missing = stub.transfer(Some(Condition::NotBelow));
    stub.copy(INDIRECT_PROBE, INDIRECT_HIGH);
    stub.subtract(INDIRECT_PROBE, INDIRECT_LOW);
    stub.halve(INDIRECT_PROBE);
    stub.add(INDIRECT_PROBE, INDIRECT_LOW);
    stub.scale(ENTRY_SECOND_SCRATCH, INDIRECT_PROBE);
    stub.read_entry(self::scratch(), INDIRECT_INDEX, ENTRY_SECOND_SCRATCH, 0);
    stub.compare_registers(self::scratch(), self::indirect_argument());
    let found = stub.transfer(Some(Condition::Equal));
    let higher = stub.transfer(Some(Condition::Below));
    stub.copy(INDIRECT_HIGH, INDIRECT_PROBE);
    let narrowed = stub.transfer(None);
    stub.land_at(narrowed, search)?;

    stub.land(higher)?;
    stub.step_past(INDIRECT_LOW, INDIRECT_PROBE);
    let widened = stub.transfer(None);
    stub.land_at(widened, search)?;

    stub.land(found)?;
    stub.read_entry(
        self::scratch(),
        INDIRECT_INDEX,
        ENTRY_SECOND_SCRATCH,
        INDEX_ADDRESS_OFFSET,
    );
    stub.enter_register(self::scratch());

    stub.land(missing)?;
    stub.place(self::scratch(), REFUSED_ANSWER);
    stub.store_register(GUEST_RESULT, self::scratch());
    stub.place(self::scratch(), options.status_trapped);
    stub.answer();
    Ok(stub)
}

/// Emits the entry point one lifecycle role is reached through.
///
/// The three registers a body is entered with are stood up here and nowhere
/// else: the file is addressed relative to this instruction, the linear memory
/// base is the fixed address the image is linked at, and the guest stack
/// pointer starts at the top of the window the portable machine gives a guest,
/// so a body compiled by this lane and the same body stepped by the other one
/// stand on the same stack.
///
/// A null guest pointer stays null. [`Role::Alloc`] answers a host pointer,
/// and every other role is handed one back; resolving a guest zero against the
/// memory base would answer the base, which is a perfectly good address that
/// no allocation ever returned. The host would then be unable to see that the
/// guest failed, and would hand the address to `drop` and `dealloc`, which
/// is exactly how a guest allocation failure reached this host as a wild
/// dereference where a refusal belongs.
///
/// `heap` is the record that hands out guest memory and is needed by exactly
/// one role. [`Role::Alloc`] has to place the guest's own layout record
/// somewhere the guest can write it before it can ask the work to allocate
/// itself, and that somewhere is the guest heap; every other role is handed a
/// pointer that stands.
pub(crate) fn entry(
    role: Role,
    record: u32,
    heap: u32,
    stack: u64,
    width: ::polyasm_format::syscall::PointerWidth,
    options: NativeMachineOptions,
) -> Result<Stub> {
    let (Some(stack), Some(layout_bytes), Some(layout_align)) = (
        stack.try_to_u32(),
        u32::try_from_usize(::polytime_core::consts::guest_layout_bytes(width)),
        u32::try_from_usize(::polytime_core::consts::guest_layout_align(width)),
    ) else {
        refuse!(
            InvalidData,
            "the guest stack or its layout record is wider than a guest \
             address"
        )
    };
    let (Ok(fields), Ok(guest_field)) = (
        u8::try_from(::polytime_core::consts::GUEST_LAYOUT_FIELDS),
        u8::try_from(::polytime_core::consts::guest_layout_field_bytes(width)),
    ) else {
        refuse!(
            InvalidData,
            "a layout record of more fields than a displacement counts"
        )
    };
    let wide = guest_field == HOST_LAYOUT_FIELD_BYTES;
    let mut stub = Stub::default();
    stub.push(ENTRY_SAVED_ARGUMENT);
    stub.push(ENTRY_SAVED_SCRATCH);
    stub.push(ENTRY_SAVED_FRAME);
    stub.copy(ENTRY_SAVED_ARGUMENT, self::file());
    // The register file is one per thread, so its address is the calling
    // thread's and the loader answers it. Two guests running at once would
    // otherwise enter through one file and write each other's registers, the
    // guest stack pointer among them, from the first instruction on.
    // The base of the guest's memory is the mapping this thread made, so the
    // loader answers where that thread's word stands. Its address is kept in a
    // callee-saved register across the second resolution, because the resolver
    // is a call and every caller-saved register is its to use.
    stub.resolve_thread_local(Reach::MemoryBase);
    stub.copy(ENTRY_SAVED_SCRATCH, self::scratch());
    stub.resolve_thread_local(Reach::File);
    stub.copy(self::file(), self::scratch());
    stub.read_through(self::memory(), ENTRY_SAVED_SCRATCH);
    // The two dispatch pointers reach code, and code stands at one address for
    // every thread, so they are one per process and each entry carries them
    // into the thread's own file.
    stub.load_dispatch(options)?;
    stub.place(self::scratch(), stack);
    stub.store_register(self::guest_stack_pointer()?, self::scratch());

    match role {
        Role::Alloc => {
            stub.place(self::scratch(), layout_bytes);
            stub.store_register(GUEST_FIRST_ARGUMENT, self::scratch());
            stub.place(self::scratch(), layout_align);
            stub.store_register(GUEST_SECOND_ARGUMENT, self::scratch());
            stub.enter(heap);
            stub.load_register(ENTRY_SAVED_SCRATCH, GUEST_RESULT);
            stub.enter(record);
            stub.load_register(self::scratch(), GUEST_RESULT);
            stub.resolve(
                ENTRY_FIRST_SCRATCH,
                self::memory(),
                ENTRY_SAVED_SCRATCH,
            );
            for field in 0..fields {
                let (Some(read), Some(written)) = (
                    field.checked_mul(guest_field),
                    field.checked_mul(HOST_LAYOUT_FIELD_BYTES),
                ) else {
                    refuse!(
                        InvalidData,
                        "a layout record no displacement reaches"
                    )
                };
                stub.load_field(
                    ENTRY_SECOND_SCRATCH,
                    ENTRY_FIRST_SCRATCH,
                    read,
                    wide,
                );
                stub.store_field(
                    ENTRY_SAVED_ARGUMENT,
                    written,
                    ENTRY_SECOND_SCRATCH,
                );
            }
            // A guest that could not allocate answers a null guest pointer,
            // and resolving that against the memory base would answer the
            // base itself, an address the host cannot tell from a real
            // allocation, and one it then hands back to `drop` and `dealloc`.
            // Null in the guest is null in the host.
            stub.test(self::scratch());
            stub.resolve(ENTRY_FIRST_SCRATCH, self::memory(), self::scratch());
            stub.carry_if_unequal(self::scratch(), ENTRY_FIRST_SCRATCH);
        }
        Role::Start | Role::Poll => {
            stub.subtract(ENTRY_SAVED_ARGUMENT, self::memory());
            stub.store_register(GUEST_FIRST_ARGUMENT, ENTRY_SAVED_ARGUMENT);
            stub.enter(record);
            stub.copy(ENTRY_FIRST_SCRATCH, self::scratch());
            stub.load_register(ENTRY_SECOND_SCRATCH, GUEST_RESULT);
            stub.clear(self::scratch());
            stub.test(ENTRY_SECOND_SCRATCH);
            stub.set_if_unequal(self::scratch());
            stub.compare(ENTRY_FIRST_SCRATCH, options.status_returned);
            stub.place(ENTRY_FIRST_SCRATCH, GUEST_POLL_TRAP);
            stub.copy_if_unequal(self::scratch(), ENTRY_FIRST_SCRATCH);
        }
        Role::Drop | Role::Dealloc => {
            stub.subtract(ENTRY_SAVED_ARGUMENT, self::memory());
            stub.store_register(GUEST_FIRST_ARGUMENT, ENTRY_SAVED_ARGUMENT);
            stub.enter(record);
        }
    }

    stub.pop(ENTRY_SAVED_FRAME);
    stub.pop(ENTRY_SAVED_SCRATCH);
    stub.pop(ENTRY_SAVED_ARGUMENT);
    stub.answer();
    Ok(stub)
}

#[cfg(test)]
mod tests {
    use ::wasm_direct_core::dylib::abi::GuestPoll;

    use super::*;
    use crate::consts::GUEST_POLL_TRAP;

    #[test]
    fn the_trap_answer_is_the_one_the_host_reads() {
        // SAFETY: `GuestPoll` is `repr(u8)`, so its one byte is its
        // discriminant and reading it as such is exactly what the C caller
        // that receives it does.
        let observed: u8 = unsafe { ::core::mem::transmute(GuestPoll::Trap) };
        assert_eq!(u32::from(observed), GUEST_POLL_TRAP);
    }

    #[test]
    fn a_refusal_answers_the_trapped_status_and_returns() {
        let options = NativeMachineOptions {
            hold_across_branch: true,
            live_write_back: true,
            indirect_dispatch_slot: 129,
            status_returned: 0,
            status_trapped: 1,
            ..NativeMachineOptions::default()
        };
        let stub = refused(options);
        assert_eq!(
            stub.code,
            [
                0xb8, 0x00, 0x00, 0x00,
                0x00, // the answer the guest reads
                0x48, 0x89, 0x87, 0x00, 0x00, 0x00, 0x00, // into its slot
                0xb8, 0x01, 0x00, 0x00,
                0x00, // the status its caller drops
                0xc3,
            ],
            "a refusal answers before it returns, so the guest never reads \
             the answer the call before it left behind",
        );
        assert!(stub.patches.is_empty());
    }

    #[test]
    fn every_entry_leaves_the_file_and_its_records_to_the_linker() {
        let options = NativeMachineOptions {
            hold_across_branch: true,
            live_write_back: true,
            indirect_dispatch_slot: 129,
            status_returned: 0,
            status_trapped: 1,
            ..NativeMachineOptions::default()
        };
        for role in ::polyasm_format::work::Work::roles() {
            let stub = entry(
                role,
                7,
                9,
                0xffff_0000,
                ::polyasm_format::syscall::PointerWidth::Bits32,
                options,
            )
            .expect("the roles are all spelled");
            // Both thread-local reads come before anything else, because the
            // resolver is a call and the registers a body is entered with are
            // its to clobber.
            assert_eq!(
                stub.patches
                    .iter()
                    .take(4)
                    .map(|patch| patch.reach)
                    .collect::<Vec<Reach>>(),
                [
                    Reach::MemoryBase,
                    Reach::Resolver,
                    Reach::File,
                    Reach::Resolver,
                ],
            );
            let records: Vec<u32> = stub
                .patches
                .iter()
                .filter_map(|patch| match patch.reach {
                    Reach::Record(record) => Some(record),
                    Reach::Dispatch
                    | Reach::File
                    | Reach::Index
                    | Reach::Manifest
                    | Reach::MemoryBase
                    | Reach::Resolver => None,
                })
                .collect();
            let wanted: Vec<u32> = match role {
                Role::Alloc => ::alloc::vec![9, 7],
                _ => ::alloc::vec![7],
            };
            assert_eq!(records, wanted);
            for patch in &stub.patches {
                let end = patch.offset + 4;
                assert!(end <= u64::from_usize(stub.code.len()));
            }
        }
    }

    #[test]
    fn the_indirect_shim_reaches_only_the_index() {
        let options = NativeMachineOptions {
            hold_across_branch: true,
            live_write_back: true,
            indirect_dispatch_slot: 129,
            status_returned: 0,
            status_trapped: 1,
            ..NativeMachineOptions::default()
        };
        let shim = indirect(4096, options).expect("a shim that will not build");
        assert_eq!(
            shim.patches
                .iter()
                .map(|patch| patch.reach)
                .collect::<Vec<_>>(),
            [Reach::Index],
            "the shim addresses the index and nothing else",
        );
        assert_eq!(
            shim.code.last(),
            Some(&0xc3),
            "a counter no body is emitted for is answered, not entered",
        );
    }

    /// A computed call that reaches no body answers the whole of a refusal.
    ///
    /// The shim's own tail is asserted against the refusal body's, byte for
    /// byte, because the two are one statement: a call that reached nothing
    /// and a call that reached a body with nothing in it are the same failure
    /// and the guest has to be unable to tell them apart. The shim answered
    /// only the status once, and the status is the one thing every emitted
    /// call site drops, so the guest read the answer register the call before
    /// it had left behind and carried it forward as this call's own.
    #[test]
    fn a_computed_call_that_reaches_nothing_answers_what_a_refusal_answers() {
        let options = NativeMachineOptions {
            hold_across_branch: true,
            live_write_back: true,
            indirect_dispatch_slot: 129,
            status_returned: 0,
            status_trapped: 1,
            ..NativeMachineOptions::default()
        };
        let shim = indirect(4096, options).expect("a shim that will not build");
        let tail = refused(options).code;
        let Some(from) = shim.code.len().checked_sub(tail.len()) else {
            panic!("the shim is shorter than the refusal it ends with")
        };
        assert_eq!(
            shim.code.get(from..),
            Some(tail.as_slice()),
            "a counter no body is emitted for is answered by less than a \
             refused record is, so the guest can tell the two apart by the \
             stale answer one of them leaves standing",
        );
    }
}
