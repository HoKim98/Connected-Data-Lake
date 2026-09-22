//! What every opened record becomes together: one WebAssembly module.
//!
//! A [`crate::emit::WasmMachine`] writes one record's instructions at a time,
//! because that is what a [`::polytime_core::machine::Machine`] is asked for. A
//! module is the other half: the sections that say what those instructions
//! stand on, the register file as globals, the linear memory, the table an
//! indirect call reads, the standard `wasm-direct` runtime work imports, and
//! the closed seams that refuse every other operation needing a Polytime host.
//! It also publishes every record through the `wasm-direct` work ABI, so the
//! bytes it answers may be handed straight back to that runtime.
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

use ::polyasm_format::{
    executable::STACK_POINTER,
    syscall::PointerWidth,
    work::{Role, Table, Work},
};
use ::polytime_core::{
    Result,
    consts::{guest_layout_align, guest_layout_bytes},
};
use ::wasm_direct_core::error::{bail, error};

use crate::{
    consts::{
        ANSWER_REGISTER, ASCII_DIGIT_ZERO, CLOSED_FUNCTIONS, DECIMAL_RADIX,
        EXPORT_ALLOC_NAME, EXPORT_ANSWER_NAME, EXPORT_DEALLOC_NAME,
        EXPORT_FUNC, EXPORT_GLOBAL, EXPORT_MEMORY, EXPORT_MEMORY_NAME,
        EXPORT_RECORD_PREFIX, EXPORTED_WORK_FUNCTIONS, IMPORT_FUNC,
        IMPORTED_FUNCTIONS, INITIAL_REGISTER, INITIAL_VECTOR, LIMITS_MIN,
        LIMITS_MIN_64, LOCAL_GROUPS, MISC_MEMORY_COPY, MUTABLE, OP_CALL,
        OP_END, OP_GLOBAL_GET, OP_GLOBAL_SET, OP_I32_ADD, OP_I32_CONST,
        OP_I32_EQZ, OP_I32_SHL, OP_I32_STORE, OP_I32_STORE8, OP_I32_WRAP_I64,
        OP_I64_ADD, OP_I64_CONST, OP_I64_EQZ, OP_I64_EXTEND_I32_U, OP_I64_SHL,
        OP_I64_STORE, OP_LOCAL_GET, OP_LOCAL_SET, OP_MEMORY_GROW,
        OP_PREFIX_MISC, OP_PREFIX_VECTOR, OP_UNREACHABLE, ORDINAL_DIGITS,
        PADDED_LEB_BYTES, PAGE_BYTES_SHIFT, REGISTER_BANKS, RUNTIME_FUNCTIONS,
        RUNTIME_IMPORT_MODULE, RUNTIME_WORK_ABORT_SYMBOL,
        RUNTIME_WORK_READ_SYMBOL, RUNTIME_WORK_WAKE_CURRENT_SYMBOL,
        RUNTIME_WORK_WAKE_SYMBOL, SCRATCH_LOCALS, SECTION_CODE,
        SECTION_ELEMENT, SECTION_EXPORT, SECTION_FUNCTION, SECTION_GLOBAL,
        SECTION_IMPORT, SECTION_MEMORY, SECTION_TABLE, SECTION_TYPE,
        SIGNATURE_ALLOC, SIGNATURE_DEALLOC, SIGNATURE_FOREIGN, SIGNATURE_HOST,
        SIGNATURE_RECORD, SIGNATURE_RUNTIME_WORK_READ, SIGNATURE_WORK_ALLOC,
        SIGNATURE_WORK_RELEASE, SIGNATURE_WORK_STATUS, SIGNATURES,
        STACK_POINTER_GLOBALS, TABLE_FUNCREF, TYPE_FUNCTION, TYPE_I32,
        TYPE_I64, TYPE_V128, VECTOR_V128_CONST, WASM_MAGIC, WASM_VERSION,
        WORK_LAYOUT, WORK_READY, WORK_RESULT_OK, WORK_STATE_WORDS,
        WORK_SYMBOL_JOIN, WORK_SYMBOL_PREFIX, WORK_SYMBOLS,
    },
    emit::WasmMachine,
    leb,
    options::WasmMachineOptions,
};

/// One linked PolyASM image whose records are already in a [`WasmMachine`].
///
/// `data` begins at guest address zero, and `lifecycle` is the authoritative
/// map from its compiler-visible works to their five record entry points. The
/// pointer width is carried explicitly because the lifecycle descriptor has
/// no address-shaped field of its own and a module written at the wrong width
/// would still be structurally valid while handing every layout field to the
/// host incorrectly.
#[derive(Copy, Clone, Debug)]
pub struct LinkedModule<'a> {
    /// The fully relocated guest data image.
    pub data: &'a [u8],

    /// The heap and work lifecycle record authority.
    pub lifecycle: &'a Table,

    /// The compiler-visible name of each record the image defines, by record.
    ///
    /// A work is entered under the namespace and the name the compiler put on
    /// the records its lifecycle points at, so this is where the module reads
    /// the pair it re-exports a work under. The identity beside the work is a
    /// hash of the two and cannot be read back, and the manifest carries what
    /// the guest declared about the work rather than what the work is called.
    ///
    /// A record this names nothing for is a record no work is exported under,
    /// which the validation refuses before a name is written.
    pub names: &'a [(u32, &'a str)],

    /// The address width the linked image was built for.
    pub pointer_width: PointerWidth,
}

/// The WebAssembly section that initializes linear memory.
const SECTION_DATA: u8 = 0x0b;

/// The type index of a manifest reader, after the standalone signatures.
const SIGNATURE_MANIFEST: u32 = 9;

/// Two manifest readers follow every linked work's five lifecycle entries.
const LINKED_WORK_FUNCTIONS: u32 = EXPORTED_WORK_FUNCTIONS + 2;

/// The fixed prefix before an original linked namespace and name.
const LINKED_WORK_SYMBOL_PREFIX: &str = "wasm-direct::guest::";

/// The suffixes every linked work publishes after its lifecycle entries.
const LINKED_WORK_SYMBOLS: [&str; 7] = [
    "alloc",
    "start",
    "poll",
    "drop",
    "dealloc",
    "manifest-ptr",
    "manifest-len",
];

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
        at = self.types(into, at, false)?;
        at = self.imports(into, at)?;
        at = self.functions(into, at)?;
        at = self.table(into, at)?;
        at = self.memory(into, at)?;
        at = self.globals(into, at)?;
        at = self.exports(into, at)?;
        at = self.elements(into, at)?;
        self.bodies(into, at)
    }

    /// Writes one fully linked PolyASM image as a standalone work module.
    ///
    /// Unlike [`Self::module`], whose one synthetic work per opened record is
    /// useful for instruction fixtures, this publishes only the works named by
    /// `linked.lifecycle`. Their original namespace and name, heap allocator,
    /// five distinct lifecycle records, manifests and relocated data are all
    /// retained.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "wasm_linked_module",
        level = tracing::Level::INFO,
        skip(self, linked, into),
        err(Display),
    ))]
    pub fn module_linked(
        &self,
        linked: LinkedModule<'_>,
        into: &mut [u8],
    ) -> Result<usize> {
        self.validate_linked(linked)?;
        let mut at = leb::bytes(into, 0, &WASM_MAGIC)?;
        at = leb::bytes(into, at, &WASM_VERSION)?;
        at = self.types(into, at, true)?;
        at = self.imports(into, at)?;
        at = self.linked_functions(into, at, linked)?;
        at = self.table(into, at)?;
        at = self.memory(into, at)?;
        at = self.globals(into, at)?;
        at = self.linked_exports(into, at, linked)?;
        at = self.elements(into, at)?;
        at = self.linked_bodies(into, at, linked)?;
        self.linked_data(into, at, linked)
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
    fn types(
        &self,
        into: &mut [u8],
        at: usize,
        manifests: bool,
    ) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_TYPE)?;
        at = leb::unsigned(into, at, SIGNATURES + u64::from(manifests))?;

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

        // Current runtime work reader: () -> i32.
        at = leb::byte(into, at, TYPE_FUNCTION)?;
        at = leb::unsigned(into, at, 0)?;
        at = leb::unsigned(into, at, 1)?;
        at = leb::byte(into, at, TYPE_I32)?;
        if manifests {
            // Manifest pointer and length: () -> pointer.
            at = leb::byte(into, at, TYPE_FUNCTION)?;
            at = leb::unsigned(into, at, 0)?;
            at = leb::unsigned(into, at, 1)?;
            at = leb::byte(into, at, pointer)?;
        }
        self.sealed(into, at, length)
    }

    /// Names the runtime work operations supplied by `wasm-direct`.
    fn imports(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_IMPORT)?;
        at = leb::unsigned(into, at, u64::from(IMPORTED_FUNCTIONS))?;
        for (name, signature) in [
            (RUNTIME_WORK_READ_SYMBOL, SIGNATURE_RUNTIME_WORK_READ),
            (RUNTIME_WORK_ABORT_SYMBOL, SIGNATURE_HOST),
            (RUNTIME_WORK_WAKE_SYMBOL, SIGNATURE_HOST),
            (RUNTIME_WORK_WAKE_CURRENT_SYMBOL, SIGNATURE_RECORD),
        ] {
            at = self.name(into, at, RUNTIME_IMPORT_MODULE)?;
            at = self.name(into, at, name)?;
            at = leb::byte(into, at, IMPORT_FUNC)?;
            at = leb::unsigned(into, at, u64::from(signature))?;
        }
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

    /// Gives every function in a linked module its authoritative signature.
    fn linked_functions(
        &self,
        into: &mut [u8],
        at: usize,
        linked: LinkedModule<'_>,
    ) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_FUNCTION)?;
        at = leb::unsigned(
            into,
            at,
            u64::from(self.linked_function_count(linked)?),
        )?;
        at = leb::unsigned(into, at, u64::from(SIGNATURE_HOST))?;
        at = leb::unsigned(into, at, u64::from(SIGNATURE_FOREIGN))?;
        at = leb::unsigned(into, at, u64::from(SIGNATURE_FOREIGN))?;
        for _ in 0..self.declared() {
            at = leb::unsigned(into, at, u64::from(SIGNATURE_RECORD))?;
        }
        at = leb::unsigned(into, at, u64::from(SIGNATURE_ALLOC))?;
        at = leb::unsigned(into, at, u64::from(SIGNATURE_DEALLOC))?;
        for _ in &linked.lifecycle.works {
            for signature in [
                SIGNATURE_WORK_ALLOC,
                SIGNATURE_WORK_STATUS,
                SIGNATURE_WORK_STATUS,
                SIGNATURE_WORK_RELEASE,
                SIGNATURE_WORK_RELEASE,
                SIGNATURE_MANIFEST,
                SIGNATURE_MANIFEST,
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

    /// Declares the register file and its fallback stack pointer.
    ///
    /// The guest file once per bank and one fallback pointer above all of
    /// them: the integer bank, the float bank, the vector bank where the
    /// module has one, and the fallback last. Every one is mutable. A full
    /// PolyASM register file keeps the actual stack pointer in its contractual
    /// `R30` cell; the final global exists so deliberately narrow test and
    /// embedded files can still lower frame-only directives which name no
    /// explicit register operand.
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
            let fallback = index + 1 == count;
            if !fallback && index >= width * REGISTER_BANKS {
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
            let stack =
                index == u64::from(STACK_POINTER.number()) && index < width;
            at = leb::signed(
                into,
                at,
                if fallback || stack {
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

    /// Publishes linked work names and their actual lifecycle wrappers.
    fn linked_exports(
        &self,
        into: &mut [u8],
        at: usize,
        linked: LinkedModule<'_>,
    ) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_EXPORT)?;
        let opened = u64::try_from(self.opened().len()).map_err(|_| {
            error!(OutOfMemory, "too many opened records for an export table")
        })?;
        let records = if self.options().export_records {
            opened
        } else {
            0
        };
        let works = u64::try_from(linked.lifecycle.works.len())
            .ok()
            .and_then(|count| {
                count.checked_mul(u64::from(LINKED_WORK_FUNCTIONS))
            })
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
        for (work_index, work) in linked.lifecycle.works.iter().enumerate() {
            for (symbol, name) in LINKED_WORK_SYMBOLS.iter().enumerate() {
                at =
                    self.linked_work_name(into, at, work, linked.names, name)?;
                at = leb::byte(into, at, EXPORT_FUNC)?;
                let work_index = u32::try_from(work_index).map_err(|_| {
                    error!(OutOfMemory, "too many works for an export table")
                })?;
                let symbol = u32::try_from(symbol).map_err(|_| {
                    error!(OutOfMemory, "a work has too many lifecycle entries")
                })?;
                at = leb::unsigned(
                    into,
                    at,
                    u64::from(self.linked_work_index(work_index, symbol)?),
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

        for _ in 0..CLOSED_FUNCTIONS {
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
                let private_slots = this
                    .opened()
                    .iter()
                    .find(|opened| opened.record == record)
                    .map_or(0, |opened| opened.private_slots);
                at = leb::unsigned(
                    into,
                    at,
                    SCRATCH_LOCALS + 2 * u64::from(private_slots),
                )?;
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

    /// Writes the records and authoritative wrappers of one linked image.
    fn linked_bodies(
        &self,
        into: &mut [u8],
        at: usize,
        linked: LinkedModule<'_>,
    ) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_CODE)?;
        at = leb::unsigned(
            into,
            at,
            u64::from(self.linked_function_count(linked)?),
        )?;

        for _ in 0..CLOSED_FUNCTIONS {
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
                let private_slots = this
                    .opened()
                    .iter()
                    .find(|opened| opened.record == record)
                    .map_or(0, |opened| opened.private_slots);
                at = leb::unsigned(
                    into,
                    at,
                    SCRATCH_LOCALS + 2 * u64::from(private_slots),
                )?;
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

        // The loader's scratch allocator stays outside the linked guest heap:
        // it reserves one whole new page and therefore cannot perturb the
        // source allocator whose state lives in `linked.data`.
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

        let layout_bytes = u64::try_from(guest_layout_bytes(
            linked.pointer_width,
        ))
        .map_err(|_| {
            error!(InvalidData, "the guest layout exceeds its address width")
        })?;
        let layout_align = u64::try_from(guest_layout_align(
            linked.pointer_width,
        ))
        .map_err(|_| {
            error!(InvalidData, "the guest layout alignment exceeds an address")
        })?;
        for (work_index, work) in linked.lifecycle.works.iter().enumerate() {
            // Allocation follows the native entry stub exactly: ask the guest
            // heap for a descriptor block, enter the work allocator with that
            // address still in R0, copy the six fields to the loader's block,
            // and return the state address the work left in R0.
            at = self.body(into, at, |this, into, mut at| {
                at = leb::unsigned(into, at, 1)?;
                at = leb::unsigned(into, at, 2)?;
                at = leb::byte(into, at, this.pointer_type())?;
                at = leb::byte(into, at, OP_I64_CONST)?;
                at = leb::signed(into, at, layout_bytes.cast_signed())?;
                at = leb::byte(into, at, OP_GLOBAL_SET)?;
                at = leb::unsigned(into, at, 0)?;
                at = leb::byte(into, at, OP_I64_CONST)?;
                at = leb::signed(into, at, layout_align.cast_signed())?;
                at = leb::byte(into, at, OP_GLOBAL_SET)?;
                at = leb::unsigned(into, at, 1)?;
                at = this.call_record(into, at, linked.lifecycle.heap_alloc)?;
                at = this.register_pointer(into, at)?;
                at = leb::byte(into, at, OP_LOCAL_SET)?;
                at = leb::unsigned(into, at, 1)?;
                at = this.call_record(into, at, work.function(Role::Alloc))?;
                at = this.register_pointer(into, at)?;
                at = leb::byte(into, at, OP_LOCAL_SET)?;
                at = leb::unsigned(into, at, 2)?;
                at = leb::byte(into, at, OP_LOCAL_GET)?;
                at = leb::unsigned(into, at, 0)?;
                at = leb::byte(into, at, OP_LOCAL_GET)?;
                at = leb::unsigned(into, at, 1)?;
                at = this.pointer_const(into, at, layout_bytes)?;
                at = leb::byte(into, at, OP_PREFIX_MISC)?;
                at = leb::unsigned(into, at, u64::from(MISC_MEMORY_COPY))?;
                at = leb::unsigned(into, at, 0)?;
                at = leb::unsigned(into, at, 0)?;
                at = leb::byte(into, at, OP_LOCAL_GET)?;
                at = leb::unsigned(into, at, 2)?;
                leb::byte(into, at, OP_END)
            })?;

            for role in [Role::Start, Role::Poll] {
                at = self.body(into, at, |this, into, mut at| {
                    at = leb::unsigned(into, at, 0)?;
                    at = this.parameter_to_register(into, at)?;
                    at = this.call_record(into, at, work.function(role))?;
                    at = leb::byte(into, at, OP_GLOBAL_GET)?;
                    at = leb::unsigned(into, at, 0)?;
                    at = leb::byte(into, at, OP_I64_EQZ)?;
                    at = leb::byte(into, at, OP_I32_EQZ)?;
                    leb::byte(into, at, OP_END)
                })?;
            }

            for role in [Role::Drop, Role::Dealloc] {
                at = self.body(into, at, |this, into, mut at| {
                    at = leb::unsigned(into, at, 0)?;
                    at = this.parameter_to_register(into, at)?;
                    at = this.call_record(into, at, work.function(role))?;
                    leb::byte(into, at, OP_END)
                })?;
            }

            let manifest_at = self.manifest_offset(linked, work_index)?;
            let manifest_len = u64::try_from(manifest_bytes(work).len())
                .map_err(|_| {
                    error!(OutOfMemory, "a work manifest outgrew an address")
                })?;
            for value in [manifest_at, manifest_len] {
                at = self.body(into, at, |this, into, mut at| {
                    at = leb::unsigned(into, at, 0)?;
                    at = this.pointer_const(into, at, value)?;
                    leb::byte(into, at, OP_END)
                })?;
            }
        }
        self.sealed(into, at, length)
    }

    /// Initializes the relocated guest data and each published manifest.
    fn linked_data(
        &self,
        into: &mut [u8],
        at: usize,
        linked: LinkedModule<'_>,
    ) -> Result<usize> {
        let (mut at, length) = self.section(into, at, SECTION_DATA)?;
        let segments = u64::try_from(linked.lifecycle.works.len())
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or_else(|| {
                error!(OutOfMemory, "too many data segments for a module")
            })?;
        at = leb::unsigned(into, at, segments)?;
        at = self.data_segment(into, at, 0, linked.data)?;
        for (index, work) in linked.lifecycle.works.iter().enumerate() {
            at = self.data_segment(
                into,
                at,
                self.manifest_offset(linked, index)?,
                manifest_bytes(work),
            )?;
        }
        self.sealed(into, at, length)
    }

    /// Writes one active data segment into memory zero.
    fn data_segment(
        &self,
        into: &mut [u8],
        at: usize,
        offset: u64,
        bytes: &[u8],
    ) -> Result<usize> {
        let mut at = leb::unsigned(into, at, 0)?;
        at = self.pointer_const(into, at, offset)?;
        at = leb::byte(into, at, OP_END)?;
        let length = u64::try_from(bytes.len()).map_err(|_| {
            error!(OutOfMemory, "one data segment outgrew a module")
        })?;
        at = leb::unsigned(into, at, length)?;
        leb::bytes(into, at, bytes)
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
        CLOSED_FUNCTIONS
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

    /// Answers how many functions a linked module declares.
    fn linked_function_count(&self, linked: LinkedModule<'_>) -> Result<u32> {
        let works = u32::try_from(linked.lifecycle.works.len())
            .ok()
            .and_then(|count| count.checked_mul(LINKED_WORK_FUNCTIONS))
            .ok_or_else(|| {
                error!(OutOfMemory, "too many works for a linked module")
            })?;
        CLOSED_FUNCTIONS
            .checked_add(self.declared())
            .and_then(|count| count.checked_add(2))
            .and_then(|count| count.checked_add(works))
            .ok_or_else(|| {
                error!(OutOfMemory, "too many functions for a linked module")
            })
    }

    /// Answers one linked work entry's function index.
    fn linked_work_index(&self, work: u32, symbol: u32) -> Result<u32> {
        let offset = work
            .checked_mul(LINKED_WORK_FUNCTIONS)
            .and_then(|offset| offset.checked_add(symbol))
            .ok_or_else(|| {
                error!(OutOfMemory, "too many works for a linked module")
            })?;
        self.deallocator_index()?
            .checked_add(1)
            .and_then(|base| base.checked_add(offset))
            .ok_or_else(|| {
                error!(OutOfMemory, "too many functions for a linked module")
            })
    }

    /// Writes one original linked work export name.
    fn linked_work_name(
        &self,
        into: &mut [u8],
        at: usize,
        work: &Work,
        names: &[(u32, &str)],
        symbol: &str,
    ) -> Result<usize> {
        let (namespace, name) = work_names(work, names)?;
        let length = LINKED_WORK_SYMBOL_PREFIX
            .len()
            .checked_add(namespace.len())
            .and_then(|length| length.checked_add(WORK_SYMBOL_JOIN.len()))
            .and_then(|length| length.checked_add(name.len()))
            .and_then(|length| length.checked_add(WORK_SYMBOL_JOIN.len()))
            .and_then(|length| length.checked_add(symbol.len()))
            .and_then(|length| u64::try_from(length).ok())
            .ok_or_else(|| {
                error!(OutOfMemory, "a linked work name outgrew the module")
            })?;
        let mut at = leb::unsigned(into, at, length)?;
        at = leb::bytes(into, at, LINKED_WORK_SYMBOL_PREFIX.as_bytes())?;
        at = leb::bytes(into, at, namespace.as_bytes())?;
        at = leb::bytes(into, at, WORK_SYMBOL_JOIN.as_bytes())?;
        at = leb::bytes(into, at, name.as_bytes())?;
        at = leb::bytes(into, at, WORK_SYMBOL_JOIN.as_bytes())?;
        leb::bytes(into, at, symbol.as_bytes())
    }

    /// Answers where one work's carried manifest begins in linear memory.
    fn manifest_offset(
        &self,
        linked: LinkedModule<'_>,
        index: usize,
    ) -> Result<u64> {
        let mut offset = self
            .options()
            .stack_base
            .checked_add(self.options().stack_bytes)
            .ok_or_else(|| {
                error!(OutOfMemory, "the guest stack outgrew an address")
            })?;
        let Some(earlier) = linked.lifecycle.works.get(..index) else {
            bail!(InvalidData, "a work manifest has no linked position")
        };
        for work in earlier {
            let bytes =
                u64::try_from(manifest_bytes(work).len()).map_err(|_| {
                    error!(OutOfMemory, "a work manifest outgrew an address")
                })?;
            offset = offset.checked_add(bytes).ok_or_else(|| {
                error!(OutOfMemory, "linked manifests outgrew an address")
            })?;
        }
        Ok(offset)
    }

    /// Calls one PolyASM record by its direct WebAssembly function index.
    fn call_record(
        &self,
        into: &mut [u8],
        at: usize,
        record: u32,
    ) -> Result<usize> {
        let index = RUNTIME_FUNCTIONS.checked_add(record).ok_or_else(|| {
            error!(OutOfMemory, "a record index outgrew a module")
        })?;
        let at = leb::byte(into, at, OP_CALL)?;
        leb::unsigned(into, at, u64::from(index))
    }

    /// Reads R0 as the pointer type one exported wrapper returns.
    fn register_pointer(&self, into: &mut [u8], at: usize) -> Result<usize> {
        let mut at = leb::byte(into, at, OP_GLOBAL_GET)?;
        at = leb::unsigned(into, at, 0)?;
        if !self.options().wide() {
            at = leb::byte(into, at, OP_I32_WRAP_I64)?;
        }
        Ok(at)
    }

    /// Writes wrapper parameter zero into the integer R0 global.
    fn parameter_to_register(
        &self,
        into: &mut [u8],
        at: usize,
    ) -> Result<usize> {
        let mut at = leb::byte(into, at, OP_LOCAL_GET)?;
        at = leb::unsigned(into, at, 0)?;
        if !self.options().wide() {
            at = leb::byte(into, at, OP_I64_EXTEND_I32_U)?;
        }
        at = leb::byte(into, at, OP_GLOBAL_SET)?;
        leb::unsigned(into, at, 0)
    }

    /// Refuses a linked image whose address map or lifecycle is incomplete.
    fn validate_linked(&self, linked: LinkedModule<'_>) -> Result<()> {
        let expected = if self.options().wide() {
            PointerWidth::Bits64
        } else {
            PointerWidth::Bits32
        };
        if linked.pointer_width != expected {
            bail!(
                InvalidData,
                "the linked image uses {:?} addresses but the module uses {:?}",
                linked.pointer_width,
                expected,
            )
        }
        if linked.lifecycle.works.is_empty() {
            bail!(InvalidData, "a linked module publishes no work")
        }
        let stack_end = self
            .options()
            .stack_base
            .checked_add(self.options().stack_bytes)
            .ok_or_else(|| {
                error!(InvalidData, "the guest stack wraps memory")
            })?;
        if stack_end > self.options().linear_bytes {
            bail!(InvalidData, "the guest stack lies past linear memory")
        }
        let data_end = u64::try_from(linked.data.len()).map_err(|_| {
            error!(OutOfMemory, "linked data outgrew an address")
        })?;
        let mut manifest_end = stack_end;
        if u32::try_from(linked.data.len()).is_err() {
            bail!(OutOfMemory, "one data segment outgrew a module")
        }
        let mut previous = None;
        for (index, work) in linked.lifecycle.works.iter().enumerate() {
            if previous.is_some_and(|previous| previous >= work.id) {
                bail!(InvalidData, "linked work identities are not canonical")
            }
            previous = Some(work.id);
            work_names(work, linked.names)?;
            if u32::try_from(manifest_bytes(work).len()).is_err() {
                bail!(OutOfMemory, "one manifest segment outgrew a module")
            }
            manifest_end = manifest_end
                .checked_add(
                    u64::try_from(manifest_bytes(work).len()).map_err(
                        |_| {
                            error!(
                                OutOfMemory,
                                "a work manifest outgrew an address"
                            )
                        },
                    )?,
                )
                .ok_or_else(|| {
                    error!(OutOfMemory, "linked manifests outgrew an address")
                })?;
            let (namespace, name) = work_names(work, linked.names)?;
            for other in linked.lifecycle.works.iter().skip(index + 1) {
                let (other_namespace, other_name) =
                    work_names(other, linked.names)?;
                if namespace == other_namespace && name == other_name {
                    bail!(InvalidData, "two linked works publish the same name")
                }
            }
            for role in Work::roles() {
                self.validate_linked_record(work.function(role))?;
            }
        }
        self.validate_linked_record(linked.lifecycle.heap_alloc)?;
        self.validate_linked_record(linked.lifecycle.heap_dealloc)?;
        if data_end > self.options().stack_base {
            bail!(InvalidData, "linked data overlaps the guest stack")
        }
        if manifest_end > self.options().linear_bytes {
            bail!(InvalidData, "linked manifests lie past linear memory")
        }
        if !self.options().wide() && manifest_end > u64::from(u32::MAX) {
            bail!(InvalidData, "linked manifests exceed a wasm32 address")
        }
        Ok(())
    }

    /// Refuses one lifecycle record that this machine did not emit.
    fn validate_linked_record(&self, record: u32) -> Result<()> {
        if record >= self.declared() || self.record(record).is_none() {
            bail!(
                InvalidData,
                "linked lifecycle record {record} has no emitted body",
            )
        }
        Ok(())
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

/// Answers the carried manifest without its optional C terminator.
fn manifest_bytes(work: &Work) -> &[u8] {
    match work.manifest.split_last() {
        Some((0, bytes)) => bytes,
        _ => &work.manifest,
    }
}

/// Answers the compiler-visible namespace and name one work retained.
///
/// Read off the record the work begins at, because the compiler names that
/// record `wasm-direct::guest::<namespace>::<name>::start` and the linker
/// keeps the name beside its bytes. The manifest is not read here: a work
/// publishes there whatever its guest declared about it, which for a served
/// work is a route pattern and never a symbol.
fn work_names<'a>(
    work: &Work,
    names: &[(u32, &'a str)],
) -> Result<(&'a str, &'a str)> {
    let role = Role::Start;
    let Some((_, carried)) =
        names.iter().find(|(record, _)| *record == work.function(role))
    else {
        bail!(InvalidData, "a linked work begins at an unnamed record")
    };
    let Some(label) = carried.strip_prefix(LINKED_WORK_SYMBOL_PREFIX) else {
        bail!(InvalidData, "a linked work begins outside the guest prefix")
    };
    let Some((label, held)) = label.rsplit_once(WORK_SYMBOL_JOIN) else {
        bail!(InvalidData, "a linked work begins at a record naming no role")
    };
    if held != Work::kind(role) {
        bail!(InvalidData, "a linked work begins at another role's record")
    }
    let Some((namespace, name)) = label.split_once(WORK_SYMBOL_JOIN) else {
        bail!(InvalidData, "a linked work carries no namespace and name")
    };
    if namespace.is_empty() || name.is_empty() {
        bail!(
            InvalidData,
            "a linked work carries an empty namespace or name"
        )
    }
    Ok((namespace, name))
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
