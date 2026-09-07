//! What every opened record becomes together: one WebAssembly module.
//!
//! A [`crate::emit::WasmMachine`] writes one record's instructions at a time,
//! because that is what a [`::polytime_core::machine::Machine`] is asked for. A
//! module is the other half: the sections that say what those instructions
//! stand on, the register file as globals, the linear memory, the table an
//! indirect call reads, and the closed seams that refuse operations needing a
//! Polytime host. It also publishes every record through the `wasm-direct`
//! work ABI, so the bytes it answers are a standalone artifact rather than a
//! fragment needing a private linker.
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
        ANSWER_REGISTER, ASCII_DIGIT_ZERO, DECIMAL_RADIX, EXPORT_ALLOC_NAME,
        EXPORT_ANSWER_NAME, EXPORT_DEALLOC_NAME, EXPORT_FUNC, EXPORT_GLOBAL,
        EXPORT_MEMORY, EXPORT_MEMORY_NAME, EXPORT_RECORD_PREFIX,
        EXPORTED_WORK_FUNCTIONS, INITIAL_REGISTER, INITIAL_VECTOR, LIMITS_MIN,
        LIMITS_MIN_64, LOCAL_GROUPS, MUTABLE, OP_CALL, OP_END, OP_I32_ADD,
        OP_I32_CONST, OP_I32_SHL, OP_I32_STORE, OP_I32_STORE8, OP_I64_ADD,
        OP_I64_CONST, OP_I64_SHL, OP_I64_STORE, OP_LOCAL_GET, OP_MEMORY_GROW,
        OP_PREFIX_VECTOR, OP_UNREACHABLE, ORDINAL_DIGITS, PADDED_LEB_BYTES,
        PAGE_BYTES_SHIFT, REGISTER_BANKS, RUNTIME_FUNCTIONS, SCRATCH_LOCALS,
        SECTION_CODE, SECTION_ELEMENT, SECTION_EXPORT, SECTION_FUNCTION,
        SECTION_GLOBAL, SECTION_MEMORY, SECTION_TABLE, SECTION_TYPE,
        SIGNATURE_ALLOC, SIGNATURE_DEALLOC, SIGNATURE_FOREIGN, SIGNATURE_HOST,
        SIGNATURE_RECORD, SIGNATURE_WORK_ALLOC, SIGNATURE_WORK_RELEASE,
        SIGNATURE_WORK_STATUS, SIGNATURES, STACK_POINTER_GLOBALS,
        TABLE_FUNCREF, TYPE_FUNCTION, TYPE_I32, TYPE_I64, TYPE_V128,
        VECTOR_V128_CONST, WASM_MAGIC, WASM_VERSION, WORK_LAYOUT, WORK_READY,
        WORK_RESULT_OK, WORK_STATE_WORDS, WORK_SYMBOL_JOIN, WORK_SYMBOL_PREFIX,
        WORK_SYMBOLS,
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

    /// Writes one name the way an export carries one.
    #[inline]
    fn name(&self, into: &mut [u8], at: usize, name: &str) -> Result<usize> {
        let Ok(length) = u64::try_from(name.len()) else {
            bail!(OutOfMemory, "a name outgrew what a module can carry")
        };
        let at = leb::unsigned(into, at, length)?;
        leb::bytes(into, at, name.as_bytes())
    }

    /// Writes every signature the records and their standalone ABI use.
    fn types(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_TYPE)?;
        at = leb::unsigned(into, at, SIGNATURES)?;

        // PolyASM record: () -> ().
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 0)?;
        at = leb::unsigned(into, at, 0)?;

        // Closed host seam: (i32) -> ().
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::byte(into, at, TYPE_I32)?;
        at = leb::unsigned(into, at, 0)?;

        // Closed refusal and foreign seams: (i32, i32) -> ().
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 2)?;
        at = leb::byte(into, at, TYPE_I32)?;
        at = leb::byte(into, at, TYPE_I32)?;
        at = leb::unsigned(into, at, 0)?;

        let pointer = self.pointer_type();

        // Module allocator: (pointer, pointer) -> pointer.
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 2)?;
        at = leb::byte(into, at, pointer)?;
        at = leb::byte(into, at, pointer)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::byte(into, at, pointer)?;

        // Module deallocator: (pointer, pointer, pointer) -> ().
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 3)?;
        at = leb::byte(into, at, pointer)?;
        at = leb::byte(into, at, pointer)?;
        at = leb::byte(into, at, pointer)?;
        at = leb::unsigned(into, at, 0)?;

        // Work allocator: (pointer) -> pointer.
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::byte(into, at, pointer)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::byte(into, at, pointer)?;

        // Work start and poll: (pointer) -> i32.
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::byte(into, at, pointer)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::byte(into, at, TYPE_I32)?;

        // Work drop and deallocator: (pointer) -> ().
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::byte(into, at, pointer)?;
        at = leb::unsigned(into, at, 0)?;
        self.sealed(into, at, length)
    }

    /// Gives every local function its signature.
    fn functions(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_FUNCTION)?;
        at = leb::unsigned(into, at, u64::from(self.function_count()?))?;
        at = leb::unsigned(into, at, u64::from(SIGNATURE_HOST))?;
        at = leb::unsigned(into, at, u64::from(SIGNATURE_FOREIGN))?;
        at = leb::unsigned(into, at, u64::from(SIGNATURE_FOREIGN))?;
        for _ in 0..self.declared() {
            at = leb::unsigned(into, at, u64::from(SIGNATURE_RECORD))?;
        }
        at = leb::unsigned(into, at, u64::from(SIGNATURE_ALLOC))?;
        at = leb::unsigned(into, at, u64::from(SIGNATURE_DEALLOC))?;
        for _ in 0..self.declared() {
            for signature in [
                SIGNATURE_WORK_ALLOC,
                SIGNATURE_WORK_STATUS,
                SIGNATURE_WORK_STATUS,
                SIGNATURE_WORK_RELEASE,
                SIGNATURE_WORK_RELEASE,
            ] {
                at = leb::unsigned(into, at, u64::from(signature))?;
            }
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

    /// Names what an embedder and `wasm-direct` may reach.
    ///
    /// The ordinal exports preserve the low-level register-machine interface.
    /// The allocator and lifecycle exports are the complete `wasm-direct`
    /// interface, so the same bytes may instead be submitted directly to its
    /// `run` or `bench` command without a Polytime-specific linker. Only
    /// records this machine opened are published: the functions filling gaps
    /// between record ordinals exist solely to keep call indices valid and
    /// trap when reached, so advertising one as runnable would make an
    /// unfiltered command enter a known refusal.
    fn exports(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_EXPORT)?;
        let opened = u64::try_from(self.opened().len()).map_err(|_| {
            error!(OutOfMemory, "too many opened records for an export table")
        })?;
        let records = if self.options().export_records {
            opened
        } else {
            0
        };
        let works = opened
            .checked_mul(u64::from(EXPORTED_WORK_FUNCTIONS))
            .ok_or_else(|| {
                error!(OutOfMemory, "too many works for an export table")
            })?;
        let exports = records
            .checked_add(works)
            .and_then(|exports| exports.checked_add(4))
            .ok_or_else(|| {
                error!(OutOfMemory, "too many entries for an export table")
            })?;
        at = leb::unsigned(into, at, exports)?;
        at = self.name(into, at, EXPORT_MEMORY_NAME)?;
        at = leb::byte(into, at, EXPORT_MEMORY)?;
        at = leb::unsigned(into, at, 0)?;
        at = self.name(into, at, EXPORT_ANSWER_NAME)?;
        at = leb::byte(into, at, EXPORT_GLOBAL)?;
        at = leb::unsigned(into, at, ANSWER_REGISTER)?;
        at = self.name(into, at, EXPORT_ALLOC_NAME)?;
        at = leb::byte(into, at, EXPORT_FUNC)?;
        at = leb::unsigned(into, at, u64::from(self.allocator_index()?))?;
        at = self.name(into, at, EXPORT_DEALLOC_NAME)?;
        at = leb::byte(into, at, EXPORT_FUNC)?;
        at = leb::unsigned(into, at, u64::from(self.deallocator_index()?))?;
        if self.options().export_records {
            for opened in self.opened() {
                let record = opened.record;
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
                    u64::from(RUNTIME_FUNCTIONS + record),
                )?;
            }
        }
        for opened in self.opened() {
            let record = opened.record;
            for (symbol, name) in WORK_SYMBOLS.iter().enumerate() {
                at = self.work_name(into, at, record, name)?;
                at = leb::byte(into, at, EXPORT_FUNC)?;
                let Ok(symbol) = u32::try_from(symbol) else {
                    bail!(OutOfMemory, "a work has too many lifecycle entries")
                };
                at = leb::unsigned(
                    into,
                    at,
                    u64::from(self.work_index(record, symbol)?),
                )?;
            }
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
            at =
                leb::unsigned(into, at, u64::from(RUNTIME_FUNCTIONS + record))?;
        }
        self.sealed(into, at, length)
    }

    /// Writes every closed seam, record and standalone ABI body.
    fn bodies(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_CODE)?;
        at = leb::unsigned(into, at, u64::from(self.function_count()?))?;

        for _ in 0..RUNTIME_FUNCTIONS {
            at = self.body(into, at, |_, into, at| {
                let at = leb::unsigned(into, at, 0)?;
                let at = leb::byte(into, at, OP_UNREACHABLE)?;
                leb::byte(into, at, OP_END)
            })?;
        }

        for record in 0..self.declared() {
            at = self.body(into, at, |this, into, mut at| {
                at = leb::unsigned(into, at, u64::from(LOCAL_GROUPS))?;
                at = leb::unsigned(into, at, 1)?;
                at = leb::byte(into, at, TYPE_I32)?;
                at = leb::unsigned(into, at, SCRATCH_LOCALS)?;
                at = leb::byte(into, at, TYPE_I64)?;
                match this.record(record) {
                    Some(body) => leb::bytes(into, at, body),
                    None => {
                        let at = leb::byte(into, at, OP_UNREACHABLE)?;
                        leb::byte(into, at, OP_END)
                    }
                }
            })?;
        }

        at = self.body(into, at, |this, into, mut at| {
            at = leb::unsigned(into, at, 0)?;
            at = this.pointer_const(into, at, 1)?;
            at = leb::byte(into, at, OP_MEMORY_GROW)?;
            at = leb::unsigned(into, at, 0)?;
            at = this.pointer_const(into, at, u64::from(PAGE_BYTES_SHIFT))?;
            at = leb::byte(into, at, this.pointer_shift())?;
            leb::byte(into, at, OP_END)
        })?;

        at = self.body(into, at, |_, into, at| {
            let at = leb::unsigned(into, at, 0)?;
            leb::byte(into, at, OP_END)
        })?;

        for record in 0..self.declared() {
            at = self.body(into, at, |this, into, mut at| {
                at = leb::unsigned(into, at, 0)?;
                for (field, value) in WORK_LAYOUT.iter().enumerate() {
                    at = this.layout_field(into, at, field, *value)?;
                }
                at = leb::byte(into, at, OP_LOCAL_GET)?;
                at = leb::unsigned(into, at, 0)?;
                let state = WORK_STATE_WORDS
                    .checked_mul(this.pointer_bytes())
                    .ok_or_else(|| {
                        error!(
                            OutOfMemory,
                            "a work-state offset outgrew an address"
                        )
                    })?;
                at = this.pointer_const(into, at, state)?;
                at = leb::byte(into, at, this.pointer_add())?;
                leb::byte(into, at, OP_END)
            })?;

            at = self.body(into, at, |_, into, mut at| {
                at = leb::unsigned(into, at, 0)?;
                at = leb::byte(into, at, OP_CALL)?;
                at = leb::unsigned(
                    into,
                    at,
                    u64::from(RUNTIME_FUNCTIONS + record),
                )?;
                at = leb::byte(into, at, OP_LOCAL_GET)?;
                at = leb::unsigned(into, at, 0)?;
                at = leb::byte(into, at, OP_I32_CONST)?;
                at = leb::signed(into, at, WORK_RESULT_OK)?;
                at = leb::byte(into, at, OP_I32_STORE8)?;
                at = leb::unsigned(into, at, 0)?;
                at = leb::unsigned(into, at, 0)?;
                at = leb::byte(into, at, OP_I32_CONST)?;
                at = leb::signed(into, at, WORK_READY)?;
                leb::byte(into, at, OP_END)
            })?;

            at = self.body(into, at, |_, into, at| {
                let at = leb::unsigned(into, at, 0)?;
                let at = leb::byte(into, at, OP_I32_CONST)?;
                let at = leb::signed(into, at, WORK_READY)?;
                leb::byte(into, at, OP_END)
            })?;

            for _ in 0..2 {
                at = self.body(into, at, |_, into, at| {
                    let at = leb::unsigned(into, at, 0)?;
                    leb::byte(into, at, OP_END)
                })?;
            }
        }
        self.sealed(into, at, length)
    }

    /// Writes one length-prefixed function body.
    fn body<F>(&self, into: &mut [u8], at: usize, write: F) -> Result<usize>
    where
        F: FnOnce(&Self, &mut [u8], usize) -> Result<usize>,
    {
        let size = at;
        let opened = leb::padded(into, at, 0)?;
        let at = write(self, into, opened)?;
        let Ok(bytes) = u32::try_from(at - opened) else {
            bail!(OutOfMemory, "one body overran what a module may carry")
        };
        leb::patch(into, size, bytes)?;
        Ok(at)
    }

    /// Answers how many local functions form every work wrapper.
    fn work_function_count(&self) -> Result<u32> {
        self.declared()
            .checked_mul(EXPORTED_WORK_FUNCTIONS)
            .ok_or_else(|| {
                error!(OutOfMemory, "too many records for a work module")
            })
    }

    /// Answers how many functions the code and function sections declare.
    fn function_count(&self) -> Result<u32> {
        let works = self.work_function_count()?;
        RUNTIME_FUNCTIONS
            .checked_add(self.declared())
            .and_then(|count| count.checked_add(2))
            .and_then(|count| count.checked_add(works))
            .ok_or_else(|| {
                error!(OutOfMemory, "too many functions for a work module")
            })
    }

    /// Answers the function index of the module allocator.
    fn allocator_index(&self) -> Result<u32> {
        RUNTIME_FUNCTIONS
            .checked_add(self.declared())
            .ok_or_else(|| {
                error!(OutOfMemory, "too many records for a work module")
            })
    }

    /// Answers the function index of the module deallocator.
    fn deallocator_index(&self) -> Result<u32> {
        self.allocator_index()?.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "too many functions for a work module")
        })
    }

    /// Answers one record lifecycle entry's function index.
    fn work_index(&self, record: u32, symbol: u32) -> Result<u32> {
        let offset = record
            .checked_mul(EXPORTED_WORK_FUNCTIONS)
            .and_then(|offset| offset.checked_add(symbol))
            .ok_or_else(|| {
                error!(OutOfMemory, "too many records for a work module")
            })?;
        self.deallocator_index()?
            .checked_add(1)
            .and_then(|base| base.checked_add(offset))
            .ok_or_else(|| {
                error!(OutOfMemory, "too many functions for a work module")
            })
    }

    /// Writes one `wasm-direct` lifecycle export name.
    fn work_name(
        &self,
        into: &mut [u8],
        at: usize,
        record: u32,
        symbol: &str,
    ) -> Result<usize> {
        let mut digits = [0_u8; ORDINAL_DIGITS];
        let written = decimal(record, &mut digits);
        let length = WORK_SYMBOL_PREFIX
            .len()
            .checked_add(written)
            .and_then(|length| length.checked_add(WORK_SYMBOL_JOIN.len()))
            .and_then(|length| length.checked_add(symbol.len()))
            .and_then(|length| u64::try_from(length).ok())
            .ok_or_else(|| {
                error!(OutOfMemory, "a work name outgrew the module")
            })?;
        let mut at = leb::unsigned(into, at, length)?;
        at = leb::bytes(into, at, WORK_SYMBOL_PREFIX.as_bytes())?;
        let Some(digits) = digits.get(..written) else {
            bail!(OutOfMemory, "a work name outgrew the module")
        };
        at = leb::bytes(into, at, digits)?;
        at = leb::bytes(into, at, WORK_SYMBOL_JOIN.as_bytes())?;
        leb::bytes(into, at, symbol.as_bytes())
    }

    /// Answers the value type one address has in this module.
    #[inline]
    const fn pointer_type(&self) -> u8 {
        if self.options().wide() {
            TYPE_I64
        } else {
            TYPE_I32
        }
    }

    /// Answers how many bytes one address occupies.
    #[inline]
    fn pointer_bytes(&self) -> u64 {
        if self.options().wide() {
            u64::from(u64::BITS / u8::BITS)
        } else {
            u64::from(u32::BITS / u8::BITS)
        }
    }

    /// Answers the instruction that adds two addresses.
    #[inline]
    const fn pointer_add(&self) -> u8 {
        if self.options().wide() {
            OP_I64_ADD
        } else {
            OP_I32_ADD
        }
    }

    /// Answers the instruction that shifts one address.
    #[inline]
    const fn pointer_shift(&self) -> u8 {
        if self.options().wide() {
            OP_I64_SHL
        } else {
            OP_I32_SHL
        }
    }

    /// Answers the instruction that stores one address.
    #[inline]
    const fn pointer_store(&self) -> u8 {
        if self.options().wide() {
            OP_I64_STORE
        } else {
            OP_I32_STORE
        }
    }

    /// Writes one address-sized constant.
    fn pointer_const(
        &self,
        into: &mut [u8],
        at: usize,
        value: u64,
    ) -> Result<usize> {
        let Ok(value) = i64::try_from(value) else {
            bail!(OutOfMemory, "a work offset outgrew a signed address")
        };
        let opcode = if self.options().wide() {
            OP_I64_CONST
        } else {
            OP_I32_CONST
        };
        let at = leb::byte(into, at, opcode)?;
        leb::signed(into, at, value)
    }

    /// Writes one field of a work layout descriptor.
    fn layout_field(
        &self,
        into: &mut [u8],
        at: usize,
        field: usize,
        value: u64,
    ) -> Result<usize> {
        let offset = u64::try_from(field)
            .ok()
            .and_then(|field| field.checked_mul(self.pointer_bytes()))
            .ok_or_else(|| {
                error!(OutOfMemory, "a work layout outgrew an address")
            })?;
        let mut at = leb::byte(into, at, OP_LOCAL_GET)?;
        at = leb::unsigned(into, at, 0)?;
        at = self.pointer_const(into, at, value)?;
        at = leb::byte(into, at, self.pointer_store())?;
        at = leb::unsigned(
            into,
            at,
            u64::from(self.pointer_bytes().trailing_zeros()),
        )?;
        leb::unsigned(into, at, offset)
    }
}

/// Writes one ordinal's export name and answers how many bytes it took.
fn ordinal(record: u32, into: &mut [u8; ORDINAL_DIGITS + 1]) -> usize {
    let [prefix, ..] = into;
    *prefix = EXPORT_RECORD_PREFIX;
    let mut digits = [0_u8; ORDINAL_DIGITS];
    let count = decimal(record, &mut digits);
    let written = digits.get(..count).unwrap_or_default();
    for (place, digit) in into.iter_mut().skip(1).zip(written) {
        *place = *digit;
    }
    count + 1
}

/// Writes one ordinal's decimal digits and answers how many bytes it took.
fn decimal(record: u32, into: &mut [u8; ORDINAL_DIGITS]) -> usize {
    let mut reversed = [0_u8; ORDINAL_DIGITS];
    let mut value = record;
    let mut count = 0;
    loop {
        let Some(slot) = reversed.get_mut(count) else {
            break;
        };
        *slot = ASCII_DIGIT_ZERO + lowest_decimal_digit(value);
        value /= DECIMAL_RADIX;
        count += 1;
        if value == 0 {
            break;
        }
    }
    let written = reversed.get(..count).unwrap_or_default();
    for (place, digit) in into.iter_mut().zip(written.iter().rev()) {
        *place = *digit;
    }
    count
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
