//! What every opened record becomes together: one WebAssembly module.
//!
//! A [`crate::emit::WasmMachine`] writes one record's instructions at a time,
//! because that is what a [`::polytime_core::machine::Machine`] is asked for. A
//! module is the other half: the sections that say what those instructions
//! stand on, the register file as globals, the linear memory, the table an
//! indirect call reads, and the three imports that are the only ways out of a
//! module.
//!
//! It is written into a slice the caller lends, so nothing here allocates
//! either. Every section length and every function body length is written at a
//! patchable width and filled in once its contents are known, which is what
//! lets the module be produced in one forward pass over the bytes.
//!
//! # Every record is declared, opened or not
//!
//! A call names a record by ordinal and a WebAssembly call names a function by
//! index, so the mapping has to hold for records this machine never saw: an
//! index that is not there is a module that does not load. Every ordinal up to
//! the highest anything named therefore gets a function, and one that is never
//! opened is a body of `unreachable`. That is the honest answer (the record
//! exists and this module cannot run it), and it is what makes a partially
//! placed program a module the engine loads.

use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

use crate::{
    consts::{
        ANSWER_REGISTER, ASCII_DIGIT_ZERO, DECIMAL_RADIX, EXPORT_ANSWER_NAME,
        EXPORT_FUNC, EXPORT_GLOBAL, EXPORT_MEMORY, EXPORT_MEMORY_NAME,
        EXPORT_RECORD_PREFIX, IMPORT_FOREIGN, IMPORT_FUNC, IMPORT_HOST,
        IMPORT_MODULE, IMPORT_TRAP, IMPORTED_FUNCTIONS, INITIAL_REGISTER,
        INITIAL_VECTOR, LIMITS_MIN, LIMITS_MIN_64, LOCAL_GROUPS, MUTABLE,
        OP_END, OP_I32_CONST, OP_I64_CONST, OP_PREFIX_VECTOR, OP_UNREACHABLE,
        ORDINAL_DIGITS, PADDED_LEB_BYTES, REGISTER_BANKS, SCRATCH_LOCALS,
        SECTION_CODE, SECTION_ELEMENT, SECTION_EXPORT, SECTION_FUNCTION,
        SECTION_GLOBAL, SECTION_IMPORT, SECTION_MEMORY, SECTION_TABLE,
        SECTION_TYPE, SIGNATURE_FOREIGN, SIGNATURE_HOST, SIGNATURE_RECORD,
        STACK_POINTER_GLOBALS, TABLE_FUNCREF, TYPE_FUNCTION, TYPE_I32,
        TYPE_I64, TYPE_V128, VECTOR_V128_CONST, WASM_MAGIC, WASM_VERSION,
    },
    emit::WasmMachine,
    leb,
    options::WasmMachineOptions,
};

impl<
    const REGISTERS: usize,
    const CODE: usize,
    const RECORDS: usize,
    const STEPS: usize,
> WasmMachine<REGISTERS, CODE, RECORDS, STEPS>
{
    /// Writes every opened record as one module and answers its bytes.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "wasm_module",
        level = tracing::Level::INFO,
        skip(self, into),
        err(Display),
    ))]
    pub fn module(&self, into: &mut [u8]) -> Result<usize> {
        let mut at = leb::bytes(into, 0, &WASM_MAGIC)?;
        at = leb::bytes(into, at, &WASM_VERSION)?;
        at = self.types(into, at)?;
        at = self.imports(into, at)?;
        at = self.functions(into, at)?;
        at = self.table(into, at)?;
        at = self.memory(into, at)?;
        at = self.globals(into, at)?;
        at = self.exports(into, at)?;
        at = self.elements(into, at)?;
        self.bodies(into, at)
    }

    /// Opens one section and answers where its length is to be written.
    #[inline]
    fn section(
        &self,
        into: &mut [u8],
        at: usize,
        id: u8,
    ) -> Result<(usize, usize)> {
        let at = leb::byte(into, at, id)?;
        let length = at;
        Ok((leb::padded(into, at, 0)?, length))
    }

    /// Writes the length of a section that is now complete.
    fn sealed(
        &self,
        into: &mut [u8],
        at: usize,
        length: usize,
    ) -> Result<usize> {
        let bytes = at - length - PADDED_LEB_BYTES;
        let Ok(bytes) = u32::try_from(bytes) else {
            bail!(OutOfMemory, "one section overran what a module may carry")
        };
        leb::patch(into, length, bytes)?;
        Ok(at)
    }

    /// Writes one name the way an import and an export both carry one.
    #[inline]
    fn name(&self, into: &mut [u8], at: usize, name: &str) -> Result<usize> {
        let Ok(length) = u64::try_from(name.len()) else {
            bail!(OutOfMemory, "a name outgrew what a module can carry")
        };
        let at = leb::unsigned(into, at, length)?;
        leb::bytes(into, at, name.as_bytes())
    }

    /// Writes the three signatures every function in this module has.
    fn types(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_TYPE)?;
        at = leb::unsigned(into, at, 3)?;
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 0)?;
        at = leb::unsigned(into, at, 0)?;
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::byte(into, at, TYPE_I32)?;
        at = leb::unsigned(into, at, 0)?;
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 2)?;
        at = leb::byte(into, at, TYPE_I32)?;
        at = leb::byte(into, at, TYPE_I32)?;
        at = leb::unsigned(into, at, 0)?;
        self.sealed(into, at, length)
    }

    /// Writes the three ways out of this module.
    ///
    /// A host call, a refusal, and a call of a record the placement put on
    /// another machine. Nothing else leaves: PolyASM names no import of its
    /// own, so these are the runtime's and not the guest's.
    fn imports(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_IMPORT)?;
        at = leb::unsigned(into, at, u64::from(IMPORTED_FUNCTIONS))?;
        for (name, signature) in [
            (IMPORT_HOST, SIGNATURE_HOST),
            (IMPORT_TRAP, SIGNATURE_FOREIGN),
            (IMPORT_FOREIGN, SIGNATURE_FOREIGN),
        ] {
            at = self.name(into, at, IMPORT_MODULE)?;
            at = self.name(into, at, name)?;
            at = leb::byte(into, at, IMPORT_FUNC)?;
            at = leb::unsigned(into, at, u64::from(signature))?;
        }
        self.sealed(into, at, length)
    }

    /// Gives every declared record's function its signature.
    fn functions(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_FUNCTION)?;
        at = leb::unsigned(into, at, u64::from(self.declared()))?;
        for _ in 0..self.declared() {
            at = leb::unsigned(into, at, u64::from(SIGNATURE_RECORD))?;
        }
        self.sealed(into, at, length)
    }

    /// Declares the table an indirect call reads, where one is read at all.
    fn table(&self, into: &mut [u8], at: usize) -> Result<usize> {
        if !self.indirect() {
            return Ok(at);
        }
        let (mut at, length) = self.section(into, at, SECTION_TABLE)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::byte(into, at, TABLE_FUNCREF)?;
        at = leb::byte(into, at, LIMITS_MIN)?;
        at = leb::unsigned(into, at, u64::from(self.declared()))?;
        self.sealed(into, at, length)
    }

    /// Declares the linear memory the guest addresses.
    fn memory(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_MEMORY)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::byte(
            into,
            at,
            if self.options().wide() {
                LIMITS_MIN_64
            } else {
                LIMITS_MIN
            },
        )?;
        at = leb::unsigned(into, at, self.options().pages())?;
        self.sealed(into, at, length)
    }

    /// Declares the register file and the stack pointer.
    ///
    /// The guest file once per bank and the stack pointer above all of them:
    /// the integer bank, the float bank, the vector bank where the module has
    /// one, and the pointer last. Every one is mutable.
    ///
    /// Two of the banks are `i64` and one is not. A float register holds bits
    /// until an instruction reads them, so it is an `i64` global and only its
    /// position tells it from an integer one; a vector register holds a
    /// `v128`, which is a different value type and a different constant to
    /// initialise it with. That is also why the vector bank is declared only
    /// where the module has one: an engine without the simd proposal refuses a
    /// module carrying a `v128` global *whole*, so declaring one unasked would
    /// take every record down with it.
    fn globals(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_GLOBAL)?;
        let count = register_globals::<REGISTERS>(self.options())?;
        let width = register_width::<REGISTERS>()?;
        at = leb::unsigned(into, at, count)?;
        let top = self
            .options()
            .stack_base
            .saturating_add(self.options().stack_bytes);
        for index in 0..count {
            let pointer = index + 1 == count;
            if !pointer && index >= width * REGISTER_BANKS {
                at = leb::byte(into, at, TYPE_V128)?;
                at = leb::byte(into, at, MUTABLE)?;
                at = leb::byte(into, at, OP_PREFIX_VECTOR)?;
                at = leb::unsigned(into, at, u64::from(VECTOR_V128_CONST))?;
                at = leb::bytes(into, at, &INITIAL_VECTOR)?;
                at = leb::byte(into, at, OP_END)?;
                continue;
            }
            at = leb::byte(into, at, TYPE_I64)?;
            at = leb::byte(into, at, MUTABLE)?;
            at = leb::byte(into, at, OP_I64_CONST)?;
            at = leb::signed(
                into,
                at,
                if pointer {
                    top.cast_signed()
                } else {
                    INITIAL_REGISTER
                },
            )?;
            at = leb::byte(into, at, OP_END)?;
        }
        self.sealed(into, at, length)
    }

    /// Names what an embedder may reach.
    ///
    /// Three kinds: the linear memory, the register a record answers through,
    /// and the records themselves. The answer is there because a record answers
    /// into its register file and a caller that could not read the file could
    /// not collect anything a record computed, and a result nothing can read is
    /// one an engine is entitled to stop computing.
    fn exports(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_EXPORT)?;
        let records = if self.options().export_records {
            self.declared()
        } else {
            0
        };
        at = leb::unsigned(into, at, u64::from(records) + 2)?;
        at = self.name(into, at, EXPORT_MEMORY_NAME)?;
        at = leb::byte(into, at, EXPORT_MEMORY)?;
        at = leb::unsigned(into, at, 0)?;
        at = self.name(into, at, EXPORT_ANSWER_NAME)?;
        at = leb::byte(into, at, EXPORT_GLOBAL)?;
        at = leb::unsigned(into, at, ANSWER_REGISTER)?;
        for record in 0..records {
            let mut digits = [0_u8; ORDINAL_DIGITS + 1];
            let written = ordinal(record, &mut digits);
            let Ok(written_bytes) = u64::try_from(written) else {
                bail!(OutOfMemory, "an export name outgrew the module")
            };
            at = leb::unsigned(into, at, written_bytes)?;
            let Some(name) = digits.get(..written) else {
                bail!(OutOfMemory, "an export name outgrew the module")
            };
            at = leb::bytes(into, at, name)?;
            at = leb::byte(into, at, EXPORT_FUNC)?;
            at = leb::unsigned(
                into,
                at,
                u64::from(IMPORTED_FUNCTIONS + record),
            )?;
        }
        self.sealed(into, at, length)
    }

    /// Fills the table so that slot `n` is record `n`.
    fn elements(&self, into: &mut [u8], at: usize) -> Result<usize> {
        if !self.indirect() {
            return Ok(at);
        }
        let (mut at, length) = self.section(into, at, SECTION_ELEMENT)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::unsigned(into, at, 0)?;
        at = leb::byte(into, at, OP_I32_CONST)?;
        at = leb::signed(into, at, 0)?;
        at = leb::byte(into, at, OP_END)?;
        at = leb::unsigned(into, at, u64::from(self.declared()))?;
        for record in 0..self.declared() {
            at = leb::unsigned(
                into,
                at,
                u64::from(IMPORTED_FUNCTIONS + record),
            )?;
        }
        self.sealed(into, at, length)
    }

    /// Writes every declared record's body.
    fn bodies(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_CODE)?;
        at = leb::unsigned(into, at, u64::from(self.declared()))?;
        for record in 0..self.declared() {
            let size = at;
            at = leb::padded(into, at, 0)?;
            let opened = at;
            at = leb::unsigned(into, at, u64::from(LOCAL_GROUPS))?;
            at = leb::unsigned(into, at, 1)?;
            at = leb::byte(into, at, TYPE_I32)?;
            at = leb::unsigned(into, at, SCRATCH_LOCALS)?;
            at = leb::byte(into, at, TYPE_I64)?;
            at = match self.record(record) {
                Some(body) => leb::bytes(into, at, body)?,
                None => {
                    let at = leb::byte(into, at, OP_UNREACHABLE)?;
                    leb::byte(into, at, OP_END)?
                }
            };
            let Ok(bytes) = u32::try_from(at - opened) else {
                bail!(OutOfMemory, "one body overran what a module may carry")
            };
            leb::patch(into, size, bytes)?;
        }
        self.sealed(into, at, length)
    }
}

/// Writes one ordinal's export name and answers how many bytes it took.
fn ordinal(record: u32, into: &mut [u8; ORDINAL_DIGITS + 1]) -> usize {
    let [prefix, ..] = into;
    *prefix = EXPORT_RECORD_PREFIX;
    let mut digits = [0_u8; ORDINAL_DIGITS];
    let mut value = record;
    let mut count = 0;
    loop {
        let Some(slot) = digits.get_mut(count) else {
            break;
        };
        *slot = ASCII_DIGIT_ZERO + lowest_decimal_digit(value);
        value /= DECIMAL_RADIX;
        count += 1;
        if value == 0 {
            break;
        }
    }
    let written = digits.get(..count).unwrap_or_default();
    for (place, digit) in into.iter_mut().skip(1).zip(written.iter().rev()) {
        *place = *digit;
    }
    count + 1
}

/// Answers the lowest decimal digit of one ordinal.
///
/// A remainder below ten is one byte's worth by construction, so reading it
/// out of the little-endian bytes is lossless where a cast would only
/// truncate.
#[inline]
const fn lowest_decimal_digit(value: u32) -> u8 {
    let [first, ..] = (value % DECIMAL_RADIX).to_le_bytes();
    first
}

/// Answers how many globals a module of this register width declares.
///
/// The guest file once per bank the module has, and one more for the stack
/// pointer. How many banks that is is the policy's answer and not a constant
/// here, because a module without the simd proposal declares no vector bank at
/// all. It refuses rather than wrapping: a count that wrapped would declare
/// fewer globals than the body indexes into.
#[inline]
fn register_globals<const REGISTERS: usize>(
    options: &WasmMachineOptions,
) -> Result<u64> {
    register_width::<REGISTERS>()?
        .checked_mul(options.banks())
        .and_then(|globals| globals.checked_add(STACK_POINTER_GLOBALS))
        .ok_or_else(|| {
            error!(
                OutOfMemory,
                "a register file wider than a module can declare globals for"
            )
        })
}

/// Answers the guest register file as a count a global index is measured in.
#[inline]
fn register_width<const REGISTERS: usize>() -> Result<u64> {
    u64::try_from(REGISTERS).map_err(|_| {
        error!(
            OutOfMemory,
            "a register file wider than a module can declare globals for"
        )
    })
}
