//! What the emitted instructions become before a run can load them.
//!
//! `polytime-machine-host` answers bytes and a table saying which record each
//! run of them is, and it leaves two things open that only an object can
//! close. A body that enters a record which is not emitted when it is
//! written carries a call with no distance in it; and a record the machine
//! spelled no step of has no body at all, so the callers that reach it name
//! something that does not exist. This module answers both the same way: every
//! open call site becomes a relocation, and a record with no body is bound to
//! the machine's native refusal stub rather than left dangling.
//!
//! That is why nothing here calls the machine's own `link`. Binding a call to a
//! byte distance inside one buffer is the answer for a caller that keeps the
//! buffer; this caller hands the buffer to a linker, which wants the symbol
//! rather than the distance, and which is also the only party that can bind a
//! call whose callee is a refusal, and no record.
//!
//! The object is relocatable and the shared library is linked from it. What
//! the image leaves undefined is exactly what only the process it is loaded
//! into can answer: the base of this thread's guest memory, and one symbol per
//! registered host operation. Everything else it names it defines, so the link
//! needs no runtime, and the register file is exported because the loader is
//! what places it in the calling thread.

extern crate alloc;
extern crate std;

use ::alloc::{format, string::String, vec::Vec};
use ::object::{
    BinaryFormat, Endianness, FileFlags, RelocationFlags, SymbolFlags,
    SymbolKind, SymbolScope,
    write::{
        Object, Relocation, SectionId, StandardSection, Symbol, SymbolId,
        SymbolSection,
    },
};
use ::polyasm_format::work::{Role, Table, Work};
use ::polytime_machine_host::{
    NativeEntryStub, NativeIndirectStub, NativeMachine,
    NativeManifestLengthStub, NativeManifestPointerStub, NativeRefusalStub,
    NativeStub, NativeStubRelocation, NativeStubTarget,
    native::{Entered, Pending},
    record::Transfer,
};
use ::std::{fs, path::Path, process::Command};
use ::wasm_direct_core::{primitive::Primitive, result::Result};

use crate::consts::{
    EPIPE_RUN_HOST_SYMBOL, INDEX_SYMBOL, INDIRECT_SYMBOL,
    LINEAR_MEMORY_BASE_SYMBOL, LINKER_ARGUMENTS, LINKER_ENVIRONMENT,
    LINKER_PROGRAM, MANIFEST_ALIGNMENT, MANIFEST_LENGTH_KIND,
    MANIFEST_POINTER_KIND, MANIFEST_SYMBOL_PREFIX, OBJECT_ARCHITECTURE,
    OBJECT_ELF_FLAGS, OBJECT_EXTENSION, RECORD_SYMBOL_PREFIX, REFUSED_SYMBOL,
    REGISTER_FILE_SYMBOL, RELOCATION_ABSOLUTE, RELOCATION_ENTERED,
    RELOCATION_EXTERNAL_ENTERED, RELOCATION_RELATIVE,
    RELOCATION_TLS_GENERAL_DYNAMIC, RUNTIME_WORK_ABORT_SYMBOL,
    RUNTIME_WORK_READ_SYMBOL, RUNTIME_WORK_WAKE_CURRENT_SYMBOL,
    RUNTIME_WORK_WAKE_SYMBOL, TLS_RESOLVER_SYMBOL,
};

#[cfg(target_arch = "aarch64")]
use crate::consts::RELOCATION_RELATIVE_PAGE;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use crate::consts::{
    RELOCATION_RELATIVE_LOW, RELOCATION_TLS_GENERAL_DYNAMIC_LOW,
};

/// What one emitted image turned into on disk.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Emitted {
    /// Call sites the linker is handed, where a byte distance would go.
    pub(crate) bound: usize,
    /// Records a computed call can reach through the index.
    pub(crate) indexed: usize,
    /// Bytes the shared library occupies.
    pub(crate) library_bytes: usize,
    /// One value that differs whenever two emitted libraries differ.
    ///
    /// A measurement runs the library's bytes and records a length, and two
    /// libraries of one length are indistinguishable in that record. Lowering
    /// answers the same bytes for one image on every host binary built from
    /// one emitter, so two artifacts that answer different values here came
    /// from two emitters and belong in no one table.
    pub(crate) library_fingerprint: u64,
    /// Bytes the relocatable object it is linked from occupies.
    pub(crate) object_bytes: usize,
    /// Works the library publishes an entry point for each role of.
    pub(crate) published: usize,
    /// Call sites among those that reached a record with no body.
    pub(crate) refused: usize,
}

/// Returns one value that differs whenever two byte runs differ.
///
/// A digest and never a proof: what it answers is whether two artifacts are
/// the same bytes, which is the whole of what a comparison across two runs
/// needs, and it asks for no dependency beyond the ones this crate carries.
fn fingerprint(bytes: &[u8]) -> u64 {
    let mut digest = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        digest ^= u64::from(*byte);
        digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
    }
    digest
}

/// Creates one ELF writer carrying this native target's complete header.
fn target_object<'data>() -> Object<'data> {
    let mut object =
        Object::new(BinaryFormat::Elf, OBJECT_ARCHITECTURE, Endianness::Little);
    object.flags = FileFlags::Elf {
        os_abi: ::object::elf::ELFOSABI_NONE,
        abi_version: 0,
        e_flags: OBJECT_ELF_FLAGS,
    };
    object
}

/// Where one emitted record's body sits in the bytes the machine wrote.
///
/// This crate's own answer and not the machine's. The emitter is lent bytes
/// and writes into them; where one record began and how far it ran are what
/// the caller watched the emitter's own byte count do across that record, and
/// nothing else in the image needs a second statement of it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Placement {
    /// The record this placement is of, as the program numbers its bodies.
    pub(crate) record: u32,

    /// The byte this record's code begins at.
    pub(crate) code: u32,

    /// How many bytes of code this record occupies.
    pub(crate) code_len: u32,
}

pub(crate) use ::polytime_machine_host::library::OffloadBinding;

/// Everything one image needs beyond its bytes to become a library.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Image<'image, 'machine> {
    /// Every instruction the machine wrote, in one run.
    pub(crate) code: &'image [u8],
    /// The work lifecycle table the linked image published.
    pub(crate) lifecycle: &'image Table,
    /// The machine that emitted the body and spells its native stubs.
    pub(crate) machine: &'image NativeMachine<'machine>,
    /// Every call site the machine left for someone else to bind.
    pub(crate) pending: &'image [Pending],
    /// The width every guest address of this image is spelled at.
    ///
    /// The linker's answer and never a guess made here, because the one stub
    /// that copies a guest-written record reads it at exactly this stride.
    pub(crate) pointer_width: ::polyasm_format::syscall::PointerWidth,
    /// Where each emitted record's body sits in [`Self::code`].
    pub(crate) placed: &'image [Placement],
    /// The guest address a body's stack pointer starts at.
    pub(crate) stack: u64,
}

/// Writes one compiled image out as a shared object, its call sites bound
/// to `offloads`.
///
/// The order is the one the object writer requires: a relocation may only name
/// a symbol that stands defined, so every body, every stub and the register
/// file are laid down before the first call site is bound.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "polytime_write_object",
    level = tracing::Level::INFO,
    skip(image, names, offloads),
    err(Display),
))]
pub(crate) fn write_with_offloads(
    image: Image<'_, '_>,
    names: &[(u32, u32, String)],
    out: &Path,
    offloads: &[OffloadBinding],
) -> Result<Emitted> {
    let stub_abi = image.machine.output().stub_abi;
    let mut object = self::target_object();
    let text = object.section_id(StandardSection::Text);
    let Some(text_alignment) = u64::try_from_usize(stub_abi.text_alignment)
    else {
        refuse!(
            InvalidData,
            "the native text alignment is wider than an object alignment"
        )
    };
    let lead = self::leading_text_pad();
    object.append_section_data(text, &lead, text_alignment);
    let start = object.append_section_data(text, image.code, text_alignment);

    // The table spells an absent allocator with a sentinel rather than with
    // an absence, so the number reaches here as an ordinary record and would
    // be bound like one. Nothing defines a body for it, so every lifecycle
    // entry point of every work would enter the refusal stub, and the run
    // would answer that the guest trapped rather than that the image
    // publishes no allocator at all.
    let heap_record = image.lifecycle.heap_alloc;
    if heap_record == ::polyasm_format::work::NO_FUNCTION {
        refuse!(
            InvalidData,
            "the image publishes no guest heap allocator, so no lifecycle \
             entry point has a record to reserve a work's memory through"
        )
    }

    let mut works: Vec<(&Work, &str, &str)> = Vec::new();
    let mut reserved: Vec<String> = Vec::new();
    for work in &image.lifecycle.works {
        let Some((namespace, name)) = self::named(work, names) else {
            refuse!(
                InvalidData,
                "the record work {:#010x} begins at carries no namespace and \
                 name to be entered under",
                work.id,
            )
        };
        for role in Work::roles() {
            reserved.push(::wasm_direct_core::dylib::get_symbol(
                namespace,
                name,
                Work::kind(role),
            ));
        }
        works.push((work, namespace, name));
    }

    let mut bodies: Vec<(u32, SymbolId)> = Vec::new();
    for placed in image.placed {
        let Some(value) = start.checked_add(u64::from(placed.code)) else {
            refuse!(
                InvalidData,
                "a body sits past the section it is written to"
            )
        };
        let label = match names
            .iter()
            .find(|(record, _, _)| *record == placed.record)
            .map(|(_, _, label)| label.as_str())
            .filter(|label| {
                !label.is_empty()
                    && !reserved.iter().any(|held| held == label)
                    && object.symbol_id(label.as_bytes()).is_none()
            }) {
            Some(label) => String::from(label),
            None => format!("{RECORD_SYMBOL_PREFIX}{}", placed.record),
        };
        let symbol = object.add_symbol(Symbol {
            name: label.into_bytes(),
            value,
            size: u64::from(placed.code_len),
            kind: SymbolKind::Text,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        bodies.push((placed.record, symbol));
    }

    let refusal_stub = image.machine.emit_refusal_stub(NativeRefusalStub {})?;
    let (refusal, _) = self::place(TextPlacement {
        alignment: text_alignment,
        code: &refusal_stub.code,
        label: REFUSED_SYMBOL,
        object: &mut object,
        scope: SymbolScope::Compilation,
        section: text,
    });

    let mut index: Vec<(u64, SymbolId)> = Vec::new();
    for &(record, pc, _) in names {
        let Some(symbol) = self::body_of(&bodies, record) else {
            continue;
        };
        index.push((u64::from(pc), symbol));
    }
    index.sort_unstable_by_key(|(pc, _)| *pc);
    index.dedup_by_key(|(pc, _)| *pc);
    let mut entries = Vec::with_capacity(
        index.len().saturating_mul(stub_abi.index_entry_bytes),
    );
    for (pc, _) in &index {
        let begin = entries.len();
        let Some(end) = begin.checked_add(stub_abi.index_entry_bytes) else {
            refuse!(InvalidData, "an index longer than this host addresses")
        };
        entries.resize(end, 0);
        let Some(pc_end) = begin.checked_add(::core::mem::size_of::<u64>())
        else {
            refuse!(InvalidData, "an index counter has no room in its entry")
        };
        let Some(counter) = entries.get_mut(begin..pc_end) else {
            refuse!(InvalidData, "an index counter has no room in its entry")
        };
        counter.copy_from_slice(&pc.to_le_bytes());
    }
    let indexed = object.section_id(StandardSection::ReadOnlyDataWithRel);
    let table = object.add_symbol(Symbol {
        name: INDEX_SYMBOL.as_bytes().to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let at = object.add_symbol_data(
        table,
        indexed,
        &entries,
        stub_abi.index_alignment,
    );
    for (slot, (_, symbol)) in index.iter().enumerate() {
        let Some(offset) = slot
            .checked_mul(stub_abi.index_entry_bytes)
            .and_then(|held| held.checked_add(stub_abi.index_address_offset))
            .and_then(|held| u64::try_from_usize(held))
            .and_then(|held| at.checked_add(held))
        else {
            refuse!(InvalidData, "an index longer than this host addresses")
        };
        self::bind(
            &mut object,
            indexed,
            offset,
            *symbol,
            RELOCATION_ABSOLUTE,
            0,
        )?;
    }

    let Some(records) = u32::try_from_usize(index.len()) else {
        refuse!(InvalidData, "an image of more records than an index counts")
    };
    let shim = image.machine.emit_indirect_stub(NativeIndirectStub {
        indexed_records: records,
    })?;
    let (dispatcher, base) = self::place(TextPlacement {
        alignment: text_alignment,
        code: &shim.code,
        label: INDIRECT_SYMBOL,
        object: &mut object,
        scope: SymbolScope::Compilation,
        section: text,
    });
    self::patch_addresses(AddressPatches {
        addend: stub_abi.relative_relocation_addend,
        base,
        object: &mut object,
        section: text,
        stub: &shim,
        symbol: table,
        target: NativeStubTarget::IndirectIndex,
        thread_local: false,
    })?;

    // The register file is one per thread. Two guests entered at once through
    // one file would write each other's banks and the guest stack pointer they
    // share from the first instruction on, so the file lives in thread storage
    // and the loader answers its address in the calling thread.
    let file = object.add_symbol(Symbol {
        name: REGISTER_FILE_SYMBOL.as_bytes().to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Tls,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let thread = object.section_id(StandardSection::UninitializedTls);
    let Some(width) = u64::try_from_usize(stub_abi.register_file_bytes) else {
        refuse!(
            InvalidData,
            "a register file wider than this host addresses"
        )
    };
    let Some(alignment) = u64::try_from_usize(stub_abi.register_file_alignment)
    else {
        refuse!(
            InvalidData,
            "a register file alignment wider than this host addresses"
        )
    };
    object.add_symbol_bss(file, thread, width, alignment);

    let resolver = object.add_symbol(Symbol {
        name: TLS_RESOLVER_SYMBOL.as_bytes().to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });

    let memory = object.add_symbol(Symbol {
        name: LINEAR_MEMORY_BASE_SYMBOL.as_bytes().to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Tls,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    // One undefined symbol per registered host operation, declared whether or
    // not this image enters it. Declaring only what is entered would make the
    // set of names a library imports a property of the guest it holds, so two
    // libraries of the same tree would disagree about what a
    // host has to publish; declaring all of them makes it one contract, and a
    // process that serves the table opens every library or none of it.
    let mut operations: Vec<(::polyasm_format::syscall::Id, SymbolId)> =
        Vec::with_capacity(::polyasm_format::syscall::DESCRIPTORS.len());
    for descriptor in ::polyasm_format::syscall::DESCRIPTORS {
        let named = descriptor.id();
        let symbol = object.add_symbol(Symbol {
            name: crate::host_call_symbol(named.to_byte()).into_bytes(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        operations.push((named, symbol));
    }

    // Dedicated instructions enter their role's native C ABI directly. Each
    // symbol has one fixed signature in `wasm-direct-core`, and none accepts
    // a register file, a linear-memory base, or a numeric operation ID.
    let epipe_run_host = object.add_symbol(Symbol {
        name: EPIPE_RUN_HOST_SYMBOL.as_bytes().to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let runtime_work_abort = object.add_symbol(Symbol {
        name: RUNTIME_WORK_ABORT_SYMBOL.as_bytes().to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let runtime_work_read = object.add_symbol(Symbol {
        name: RUNTIME_WORK_READ_SYMBOL.as_bytes().to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let runtime_work_wake = object.add_symbol(Symbol {
        name: RUNTIME_WORK_WAKE_SYMBOL.as_bytes().to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let runtime_work_wake_current = object.add_symbol(Symbol {
        name: RUNTIME_WORK_WAKE_CURRENT_SYMBOL.as_bytes().to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });

    // One undefined symbol per elementary row, declared whether or not this
    // image enters it, for the reason the host operations above are: the
    // set a library imports is the tree's contract and not its guest's.
    let elementary: Vec<(::polyasm_format::executable::Opcode, SymbolId)> =
        ::polytime_core::elementary::ROWS
            .iter()
            .map(|&row| {
                let symbol = object.add_symbol(Symbol {
                    name: ::polytime_machine_host::library::elementary_symbol(row)
                        .into_bytes(),
                    value: 0,
                    size: 0,
                    kind: SymbolKind::Text,
                    scope: SymbolScope::Dynamic,
                    weak: false,
                    section: SymbolSection::Undefined,
                    flags: SymbolFlags::None,
                });
                (row, symbol)
            })
            .collect();

    // One undefined symbol per operator row, for the same reason.
    let operators: Vec<(::polyasm_format::executable::Opcode, SymbolId)> =
        ::polyasm_format::operator::ROWS
            .iter()
            .map(|&row| {
                let symbol = object.add_symbol(Symbol {
                    name: ::polytime_machine_host::library::operator_symbol(row)
                        .into_bytes(),
                    value: 0,
                    size: 0,
                    kind: SymbolKind::Text,
                    scope: SymbolScope::Dynamic,
                    weak: false,
                    section: SymbolSection::Undefined,
                    flags: SymbolFlags::None,
                });
                (row, symbol)
            })
            .collect();

    let mut accelerator_symbols = Vec::with_capacity(offloads.len());
    for (ordinal, binding) in offloads.iter().enumerate() {
        #[cfg(target_arch = "x86_64")]
        let stub = image.machine.emit_offload_stub(
            ::polytime_machine_host::native::NativeOffloadStub {
                entry: binding.entry,
                context: binding.context,
                record: binding.callee_record,
            },
        )?;
        #[cfg(not(target_arch = "x86_64"))]
        let stub: NativeStub = {
            refuse!(Unsupported, "resident accelerator calls require an x86_64 host")
        };
        let value = object.append_section_data(text, &stub.code, text_alignment);
        // A declined call continues in the callee body.
        self::patch(StubPatch {
            base: value,
            bodies: &bodies,
            dispatcher,
            file,
            memory,
            object: &mut object,
            refusal,
            relative_relocation_addend: stub_abi.relative_relocation_addend,
            resolver,
            section: text,
            stub: &stub,
        })?;
        let symbol = object.add_symbol(Symbol {
            name: format!("polytime_resident_call_{ordinal}").into_bytes(),
            value,
            size: stub.code.len() as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        accelerator_symbols.push(symbol);
    }
    let mut connected = alloc::vec![0usize; offloads.len()];
    let mut refused = 0_usize;
    for site in image.pending {
        let Bound {
            addend,
            binding,
            symbol,
        } = match site.entered {
            Entered::Data {
                target_index,
                target_offset,
            } => {
                refuse!(
                    NotFound,
                    "a body forms the address of data object {target_index} \
                     at offset {target_offset}, and a library carries the \
                     guest's instructions and no data object of its image \
                     for that address to be resolved against"
                )
            }
            Entered::Function {
                target_index,
                target_offset,
            } => match target_index
                .checked_sub(target_offset)
                .and_then(|target| {
                    names
                        .iter()
                        .find(|(_, pc, _)| *pc == target)
                        .map(|(record, _, _)| *record)
                })
                .and_then(|record| self::body_of(&bodies, record))
            {
                Some(symbol) => {
                    let Some(addend) = stub_abi
                        .relative_relocation_addend
                        .checked_add(i64::from(target_offset))
                    else {
                        refuse!(
                            InvalidData,
                            "a body forms the address of function \
                             {target_index} at an offset no addend carries"
                        )
                    };
                    Bound {
                        addend,
                        binding: Binding::Address,
                        symbol,
                    }
                }
                None => {
                    refused += 1;
                    Bound {
                        addend: stub_abi.relative_relocation_addend,
                        binding: Binding::Address,
                        symbol: refusal,
                    }
                }
            },
            Entered::EpipeRunHost => Bound {
                addend: stub_abi.relative_relocation_addend,
                binding: Binding::ExternalEntry,
                symbol: epipe_run_host,
            },
            Entered::Host(named) => {
                let Some((_, symbol)) =
                    operations.iter().find(|(held, _)| *held == named).copied()
                else {
                    refuse!(
                        NotFound,
                        "a body enters host operation {}, which the closed \
                         table does not register",
                        named.to_byte(),
                    )
                };
                Bound {
                    addend: stub_abi.relative_relocation_addend,
                    binding: Binding::ExternalEntry,
                    symbol,
                }
            }
            Entered::Elementary(row) => {
                let Some((_, symbol)) =
                    elementary.iter().find(|(held, _)| *held == row).copied()
                else {
                    refuse!(
                        NotFound,
                        "a body enters elementary row {row:?}, which the \
                         registry does not answer through a host entry",
                    )
                };
                Bound {
                    addend: stub_abi.relative_relocation_addend,
                    binding: Binding::ExternalEntry,
                    symbol,
                }
            }
            Entered::Operator(row) => {
                let Some((_, symbol)) =
                    operators.iter().find(|(held, _)| *held == row).copied()
                else {
                    refuse!(
                        NotFound,
                        "a body enters operator row {row:?}, which the \
                         registry does not answer through a host entry",
                    )
                };
                Bound {
                    addend: stub_abi.relative_relocation_addend,
                    binding: Binding::ExternalEntry,
                    symbol,
                }
            }
            Entered::RuntimeWorkAbort => Bound {
                addend: stub_abi.relative_relocation_addend,
                binding: Binding::ExternalEntry,
                symbol: runtime_work_abort,
            },
            Entered::RuntimeWorkRead => Bound {
                addend: stub_abi.relative_relocation_addend,
                binding: Binding::ExternalEntry,
                symbol: runtime_work_read,
            },
            Entered::RuntimeWorkWake => Bound {
                addend: stub_abi.relative_relocation_addend,
                binding: Binding::ExternalEntry,
                symbol: runtime_work_wake,
            },
            Entered::RuntimeWorkWakeCurrent => Bound {
                addend: stub_abi.relative_relocation_addend,
                binding: Binding::ExternalEntry,
                symbol: runtime_work_wake_current,
            },
            Entered::Record(record) => {
                let caller = image.placed.iter().find(|placed| {
                    let begin = placed.code as usize;
                    let end = begin + placed.code_len as usize;
                    (begin..end).contains(&site.transfer.patch)
                });
                let accelerated = caller.and_then(|caller| {
                    offloads.iter().position(|binding| {
                        binding.caller_record == caller.record
                            && Some(binding.call_pc) == site.source_pc
                            && binding.callee_record == record
                    })
                }).map(|index| {
                    connected[index] += 1;
                    accelerator_symbols[index]
                });
                let symbol = match accelerated.or_else(|| self::body_of(&bodies, record)) {
                    Some(symbol) => symbol,
                    None => {
                        refused += 1;
                        refusal
                    }
                };
                Bound {
                    addend: stub_abi.relative_relocation_addend,
                    binding: Binding::LocalEntry,
                    symbol,
                }
            }
        };
        let field = self::field_of(start, site.transfer)?;
        match binding {
            Binding::Address => self::bind_pending_address(
                &mut object,
                text,
                field,
                image.code,
                site.transfer.patch,
                symbol,
                addend,
            )?,
            Binding::ExternalEntry => self::bind_pending_entry(
                &mut object,
                text,
                field,
                image.code,
                site.transfer.patch,
                symbol,
                addend,
                true,
            )?,
            Binding::LocalEntry => self::bind_pending_entry(
                &mut object,
                text,
                field,
                image.code,
                site.transfer.patch,
                symbol,
                addend,
                false,
            )?,
        }
    }
    for (binding, count) in offloads.iter().zip(connected) {
        if count != 1 {
            refuse!(InvalidData, "resident call {}:{} -> {} requires one native entry; emitted {count}",
                binding.caller_record, binding.call_pc, binding.callee_record)
        }
    }
    for (ordinal, (work, namespace, name)) in works.iter().enumerate() {
        // A work says what it is in bytes its own image carries, and a host
        // that cannot read them cannot tell one work of a library from
        // another. The bytes are laid down first because the two readers
        // below address them.
        let carried = work.published_manifest();
        let held = object.add_symbol(Symbol {
            name: format!("{MANIFEST_SYMBOL_PREFIX}{ordinal}").into_bytes(),
            value: 0,
            size: 0,
            kind: SymbolKind::Data,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        let read_only = object.section_id(StandardSection::ReadOnlyData);
        object.add_symbol_data(held, read_only, &carried, MANIFEST_ALIGNMENT);
        let Some(length) = u32::try_from_usize(carried.len()) else {
            refuse!(InvalidData, "a manifest longer than a length can count")
        };
        for (kind, reader) in [
            (
                MANIFEST_POINTER_KIND,
                image
                    .machine
                    .emit_manifest_pointer_stub(NativeManifestPointerStub {})?,
            ),
            (
                MANIFEST_LENGTH_KIND,
                image.machine.emit_manifest_length_stub(
                    NativeManifestLengthStub {
                        byte_length: length,
                    },
                )?,
            ),
        ] {
            let symbol =
                ::wasm_direct_core::dylib::get_symbol(namespace, name, kind);
            let (_, at) = self::place(TextPlacement {
                alignment: text_alignment,
                code: &reader.code,
                label: &symbol,
                object: &mut object,
                scope: SymbolScope::Dynamic,
                section: text,
            });
            self::patch_addresses(AddressPatches {
                addend: stub_abi.relative_relocation_addend,
                base: at,
                object: &mut object,
                section: text,
                stub: &reader,
                symbol: held,
                target: NativeStubTarget::Manifest,
                thread_local: false,
            })?;
        }
        for role in Work::roles() {
            let kind = Work::kind(role);
            let record = work.function(role);
            // The same sentinel the allocator is refused for, asked of the
            // one work and the one role it stands against: a role the table
            // names no record for is a role this library cannot publish an
            // entry point for, and publishing one anyway hands a caller a
            // symbol that resolves and enters nothing.
            if record == ::polyasm_format::work::NO_FUNCTION {
                refuse!(
                    InvalidData,
                    "the work entered as {namespace}::{name} names no record \
                     for its {:?} lifecycle role",
                    kind,
                )
            }
            let stub = image.machine.emit_entry_stub(NativeEntryStub {
                heap_record,
                pointer_width: image.pointer_width,
                record,
                role,
                stack_pointer: image.stack,
            })?;
            let symbol =
                ::wasm_direct_core::dylib::get_symbol(namespace, name, kind);
            let (_, base) = self::place(TextPlacement {
                alignment: text_alignment,
                code: &stub.code,
                label: &symbol,
                object: &mut object,
                scope: SymbolScope::Dynamic,
                section: text,
            });
            self::patch(StubPatch {
                base,
                bodies: &bodies,
                dispatcher,
                file,
                memory,
                object: &mut object,
                refusal,
                relative_relocation_addend: stub_abi.relative_relocation_addend,
                resolver,
                section: text,
                stub: &stub,
            })?;
        }
    }

    for (label, record) in [
        ("polytime_heap_alloc", image.lifecycle.heap_alloc),
        ("polytime_heap_dealloc", image.lifecycle.heap_dealloc),
    ] {
        let stub = image.machine.emit_record_stub(::polytime_machine_host::NativeRecordStub {
            record, stack_pointer: image.stack,
        })?;
        let (_, base) = self::place(TextPlacement {
            alignment: text_alignment, code: &stub.code, label,
            object: &mut object, scope: SymbolScope::Dynamic, section: text,
        });
        self::patch(StubPatch {
            base, bodies: &bodies, dispatcher, file, memory, object: &mut object,
            refusal, relative_relocation_addend: stub_abi.relative_relocation_addend,
            resolver, section: text, stub: &stub,
        })?;
    }

    let bytes = match object.write() {
        Ok(bytes) => bytes,
        Err(failure) => {
            refuse!(InvalidData, "the object refused to be written: {failure}")
        }
    };
    let relocatable = out.with_extension(OBJECT_EXTENSION);
    fs::write(&relocatable, &bytes)?;
    let linker = self::linker_program();
    let status = Command::new(&linker)
        .args(LINKER_ARGUMENTS)
        .arg("-o")
        .arg(out)
        .arg(&relocatable)
        .status()?;
    if !status.success() {
        refuse!(
            InvalidData,
            "{} refused {}: {status}",
            linker.to_string_lossy(),
            relocatable.display(),
        )
    }
    let written = fs::read(out)?;
    Ok(Emitted {
        library_bytes: fs::metadata(out)?.len().to_usize_or_max(),
        library_fingerprint: self::fingerprint(&written),
        object_bytes: bytes.len(),
        bound: image.pending.len(),
        indexed: index.len(),
        published: works.len(),
        refused,
    })
}

/// Answers the native compiler driver, including Cargo's cross-run override.
fn linker_program() -> ::std::ffi::OsString {
    ::std::env::var_os(LINKER_ENVIRONMENT)
        .unwrap_or_else(|| LINKER_PROGRAM.into())
}

/// Answers the namespace and the name one published work is entered under.
///
/// The image is the authority on this and nothing else is. A work carries a
/// numeric identity that is a hash of the two and cannot be read back, so the
/// pair is read off the record its lifecycle enters as [`Role::Start`]: the
/// compiler names that record after the work, and the linker keeps the name
/// beside its bytes. Deriving them from the file's own name instead would
/// publish a library whose symbols name a work the image does not have, and
/// reading them out of the manifest would read whatever the guest declared
/// there, which for a served work is a route pattern.
fn named<'a>(
    work: &Work,
    names: &'a [(u32, u32, String)],
) -> Option<(&'a str, &'a str)> {
    let role = Role::Start;
    let record = names
        .iter()
        .find(|(record, _, _)| *record == work.function(role))
        .map(|(_, _, label)| label.as_str())?;
    crate::symbol::work_label(record, role)
}

/// Lays one run of instructions down and names it.
///
/// Answers the name and where the run landed, because a stub's holes are
/// counted from its own start and a relocation is counted from the section's.
struct TextPlacement<'object, 'data, 'source> {
    alignment: u64,
    code: &'source [u8],
    label: &'source str,
    object: &'object mut Object<'data>,
    scope: SymbolScope,
    section: SectionId,
}

/// Answers how many bytes stand in front of the emitted guest text.
///
/// **A probe and not a policy.** Removing steps shortens the emitted text, so
/// every body behind the first shortened one lands at a different address, and
/// a name that slowed down when its own work shrank is asking whether the time
/// went to the address rather than to the work. Nothing else in this tree can
/// separate those two: the bodies share one section and their order is the
/// record order.
///
/// Bytes in front of the blob move every body by one distance and leave the
/// distances between them alone, so a name that comes back at the address it
/// held is answering placement, and a name that does not is answering
/// something else. Absent is the ordinary answer and it appends nothing at
/// all, so an emission that does not ask for this is the emission that stood
/// before it existed.
fn leading_text_pad() -> Vec<u8> {
    let asked = ::std::env::var("WASM_DIRECT_GUEST_TEXT_PAD").ok();
    let bytes = asked.and_then(|asked| asked.parse::<usize>().ok());
    match bytes {
        Some(bytes) => ::alloc::vec![0_u8; bytes],
        None => Vec::new(),
    }
}

fn place(placing: TextPlacement<'_, '_, '_>) -> (SymbolId, u64) {
    let TextPlacement {
        alignment,
        code,
        label,
        object,
        scope,
        section,
    } = placing;
    let symbol = object.add_symbol(Symbol {
        name: label.as_bytes().to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let at = object.add_symbol_data(symbol, section, code, alignment);
    (symbol, at)
}

/// What one open field of a body is handed to the linker as.
///
/// The three travel together because they are decided together and by one
/// reading of what the field reaches. A field that *enters* a symbol is a
/// call and is bound through a stub the linker may route it by; a field that
/// *forms* an address is a distance and is bound to the symbol itself; and a
/// row that names a byte inside its target carries that byte in the addend
/// rather than in a second relocation. Three values loose at the call would
/// let a caller pair the kind of one field with the addend of another, and
/// nothing about the wrong pairing would fail to link.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Bound {
    /// The number added to the resolved address before it is written.
    addend: i64,

    /// How the resolved address is written into the field.
    binding: Binding,

    /// The symbol the linker resolves this field against.
    symbol: SymbolId,
}

/// Which native instruction shape one pending field carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Binding {
    /// Forms a function address without entering it.
    Address,
    /// Enters a symbol supplied by the loading process.
    ExternalEntry,
    /// Enters a body defined by this object.
    LocalEntry,
}

/// Answers where one record's body is named, and nothing where none is.
fn body_of(bodies: &[(u32, SymbolId)], record: u32) -> Option<SymbolId> {
    bodies
        .iter()
        .find(|(held, _)| *held == record)
        .map(|(_, symbol)| *symbol)
}

/// Answers where one entry's address field sits in the section.
///
/// The emitter's own answer and no second reading of the encoding. It left
/// the hole where [`Transfer::patch`] says and it knew that while it was
/// writing the instruction, so nothing here measures an instruction's width
/// or guesses which of its bytes the displacement occupies.
fn field_of(start: u64, transfer: Transfer) -> Result<u64> {
    let Some(field) = u64::try_from_usize(transfer.patch)
        .and_then(|patch| start.checked_add(patch))
    else {
        refuse!(InvalidData, "a transfer with no room for its distance")
    };
    Ok(field)
}

/// Writes every hole one stub left as a relocation.
struct AddressPatches<'object, 'data, 'source> {
    addend: i64,
    base: u64,
    object: &'object mut Object<'data>,
    section: SectionId,
    stub: &'source NativeStub,
    symbol: SymbolId,
    target: NativeStubTarget,
    thread_local: bool,
}

fn patch_addresses(patching: AddressPatches<'_, '_, '_>) -> Result<()> {
    let AddressPatches {
        addend,
        base,
        object,
        section,
        stub,
        symbol,
        target,
        thread_local,
    } = patching;
    let mut index = 0;
    while index < stub.relocations.len() {
        if stub.relocations[index].target != target {
            refuse!(InvalidData, "a native address stub reaches elsewhere")
        }
        index += self::bind_stub_address(
            object,
            section,
            base,
            stub,
            index,
            symbol,
            thread_local,
            addend,
        )?;
    }
    Ok(())
}

/// Writes every hole one entry stub left as a relocation.
struct StubPatch<'object, 'data, 'source> {
    base: u64,
    bodies: &'source [(u32, SymbolId)],
    dispatcher: SymbolId,
    file: SymbolId,
    memory: SymbolId,
    object: &'object mut Object<'data>,
    refusal: SymbolId,
    relative_relocation_addend: i64,
    resolver: SymbolId,
    section: SectionId,
    stub: &'source NativeStub,
}

fn patch(patching: StubPatch<'_, '_, '_>) -> Result<()> {
    let StubPatch {
        base,
        bodies,
        dispatcher,
        file,
        memory,
        object,
        refusal,
        relative_relocation_addend,
        resolver,
        section,
        stub,
    } = patching;
    let mut index = 0;
    while index < stub.relocations.len() {
        let NativeStubRelocation { offset, target } = stub.relocations[index];
        let Some(at) = base.checked_add(offset) else {
            refuse!(InvalidData, "an entry point reaches past its own section")
        };
        let consumed = match target {
            NativeStubTarget::IntegerRegisterFile => {
                self::require_tls_resolver(stub, index)?;
                self::bind_stub_address(
                    object,
                    section,
                    base,
                    stub,
                    index,
                    file,
                    true,
                    relative_relocation_addend,
                )?
            }
            NativeStubTarget::ThreadLocalResolver => {
                self::bind_stub_entry(
                    object,
                    section,
                    at,
                    stub,
                    offset,
                    resolver,
                    relative_relocation_addend,
                    true,
                )?;
                1
            }
            NativeStubTarget::IndirectDispatcher => self::bind_stub_address(
                object,
                section,
                base,
                stub,
                index,
                dispatcher,
                false,
                relative_relocation_addend,
            )?,
            NativeStubTarget::Manifest => {
                refuse!(InvalidData, "an entry point reaches a manifest")
            }
            NativeStubTarget::LinearMemoryBase => {
                self::require_tls_resolver(stub, index)?;
                self::bind_stub_address(
                    object,
                    section,
                    base,
                    stub,
                    index,
                    memory,
                    true,
                    relative_relocation_addend,
                )?
            }
            NativeStubTarget::IndirectIndex => {
                refuse!(InvalidData, "an entry point reaches the record index")
            }
            NativeStubTarget::Record(record) => {
                let symbol = self::body_of(bodies, record).unwrap_or(refusal);
                self::bind_stub_entry(
                    object,
                    section,
                    at,
                    stub,
                    offset,
                    symbol,
                    relative_relocation_addend,
                    false,
                )?;
                1
            }
        };
        index += consumed;
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn require_tls_resolver(stub: &NativeStub, index: usize) -> Result<()> {
    let resolved = stub.relocations.get(index.saturating_add(1));
    if resolved.map(|relocation| relocation.target)
        != Some(NativeStubTarget::ThreadLocalResolver)
    {
        refuse!(
            Unsupported,
            "a native TLS address has no general-dynamic resolver call"
        )
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
fn require_tls_resolver(stub: &NativeStub, index: usize) -> Result<()> {
    let resolved = stub.relocations.get(index.saturating_add(2));
    if resolved.map(|relocation| relocation.target)
        != Some(NativeStubTarget::ThreadLocalResolver)
    {
        refuse!(
            Unsupported,
            "an AArch64 TLS address has no general-dynamic resolver call"
        )
    }
    Ok(())
}

#[cfg(target_arch = "riscv64")]
fn require_tls_resolver(stub: &NativeStub, index: usize) -> Result<()> {
    let resolved = stub.relocations.get(index.saturating_add(1));
    if resolved.map(|relocation| relocation.target)
        != Some(NativeStubTarget::ThreadLocalResolver)
    {
        refuse!(
            Unsupported,
            "an RV64 TLS address has no general-dynamic resolver call"
        )
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn bind_pending_address(
    object: &mut Object<'_>,
    section: SectionId,
    at: u64,
    _code: &[u8],
    _patch: usize,
    symbol: SymbolId,
    addend: i64,
) -> Result<()> {
    self::bind(object, section, at, symbol, RELOCATION_RELATIVE, addend)
}

#[cfg(target_arch = "aarch64")]
fn bind_pending_address(
    object: &mut Object<'_>,
    section: SectionId,
    at: u64,
    code: &[u8],
    patch: usize,
    symbol: SymbolId,
    addend: i64,
) -> Result<()> {
    let offset = u64::try_from(patch)
        .map_err(|_| refused!(InvalidData, "an AArch64 address is too wide"))?;
    let instruction = self::instruction(code, offset)?;
    if instruction & 0x9f00_0000 != 0x1000_0000 {
        refuse!(InvalidData, "an AArch64 address relocation is not an ADR")
    }
    self::bind(object, section, at, symbol, RELOCATION_RELATIVE, addend)
}

#[cfg(target_arch = "riscv64")]
fn bind_pending_address(
    object: &mut Object<'_>,
    section: SectionId,
    at: u64,
    code: &[u8],
    patch: usize,
    symbol: SymbolId,
    addend: i64,
) -> Result<()> {
    let offset = u64::try_from(patch)
        .map_err(|_| refused!(InvalidData, "an RV64 address is too wide"))?;
    self::require_riscv_address(code, offset)?;
    let anchor = self::relocation_anchor(object, section, at);
    self::bind(object, section, at, symbol, RELOCATION_RELATIVE, addend)?;
    let Some(low) = at.checked_add(4) else {
        refuse!(InvalidData, "an RV64 address pair wraps its section")
    };
    self::bind(object, section, low, anchor, RELOCATION_RELATIVE_LOW, 0)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn bind_pending_entry(
    object: &mut Object<'_>,
    section: SectionId,
    at: u64,
    code: &[u8],
    patch: usize,
    symbol: SymbolId,
    addend: i64,
    external: bool,
) -> Result<()> {
    #[cfg(target_arch = "aarch64")]
    {
        let offset = u64::try_from(patch).map_err(|_| {
            refused!(InvalidData, "an AArch64 entry is too wide")
        })?;
        let instruction = self::instruction(code, offset)?;
        if instruction & 0xfc00_0000 != 0x9400_0000 {
            refuse!(InvalidData, "an AArch64 entry relocation is not a BL")
        }
    }
    #[cfg(target_arch = "x86_64")]
    let _ = (code, patch);
    let kind = if external {
        RELOCATION_EXTERNAL_ENTERED
    } else {
        RELOCATION_ENTERED
    };
    self::bind(object, section, at, symbol, kind, addend)
}

#[cfg(target_arch = "riscv64")]
fn bind_pending_entry(
    object: &mut Object<'_>,
    section: SectionId,
    at: u64,
    code: &[u8],
    patch: usize,
    symbol: SymbolId,
    addend: i64,
    external: bool,
) -> Result<()> {
    let offset = u64::try_from(patch)
        .map_err(|_| refused!(InvalidData, "an RV64 entry is too wide"))?;
    self::require_riscv_entry(code, offset, external)?;
    let kind = if external {
        RELOCATION_EXTERNAL_ENTERED
    } else {
        RELOCATION_ENTERED
    };
    self::bind(object, section, at, symbol, kind, addend)
}

#[cfg(target_arch = "x86_64")]
fn bind_stub_address(
    object: &mut Object<'_>,
    section: SectionId,
    base: u64,
    stub: &NativeStub,
    index: usize,
    symbol: SymbolId,
    thread_local: bool,
    addend: i64,
) -> Result<usize> {
    let relocation = stub.relocations.get(index).ok_or_else(|| {
        refused!(InvalidData, "a native address has no relocation")
    })?;
    let Some(at) = base.checked_add(relocation.offset) else {
        refuse!(InvalidData, "a native address reaches past its section")
    };
    let kind = if thread_local {
        RELOCATION_TLS_GENERAL_DYNAMIC
    } else {
        RELOCATION_RELATIVE
    };
    self::bind(object, section, at, symbol, kind, addend)?;
    Ok(1)
}

#[cfg(target_arch = "aarch64")]
fn bind_stub_address(
    object: &mut Object<'_>,
    section: SectionId,
    base: u64,
    stub: &NativeStub,
    index: usize,
    symbol: SymbolId,
    thread_local: bool,
    addend: i64,
) -> Result<usize> {
    let first = stub.relocations.get(index).ok_or_else(|| {
        refused!(InvalidData, "an AArch64 address has no page relocation")
    })?;
    let second =
        stub.relocations
            .get(index.saturating_add(1))
            .ok_or_else(|| {
                refused!(
                    InvalidData,
                    "an AArch64 address has no low relocation"
                )
            })?;
    if first.target != second.target
        || first.offset.checked_add(4) != Some(second.offset)
    {
        refuse!(InvalidData, "an AArch64 address relocation pair is torn")
    }
    let page_instruction = self::instruction(&stub.code, first.offset)?;
    let low_instruction = self::instruction(&stub.code, second.offset)?;
    if page_instruction & 0x9f00_0000 != 0x9000_0000
        || low_instruction & 0xffc0_0000 != 0x9100_0000
        || page_instruction & 0x1f != (low_instruction >> 5) & 0x1f
    {
        refuse!(
            InvalidData,
            "an AArch64 address relocation pair is malformed"
        )
    }
    let Some(page) = base.checked_add(first.offset) else {
        refuse!(InvalidData, "an AArch64 page reaches past its section")
    };
    let Some(low) = base.checked_add(second.offset) else {
        refuse!(InvalidData, "an AArch64 low field reaches past its section")
    };
    let (page_kind, low_kind) = if thread_local {
        (
            RELOCATION_TLS_GENERAL_DYNAMIC,
            RELOCATION_TLS_GENERAL_DYNAMIC_LOW,
        )
    } else {
        (RELOCATION_RELATIVE_PAGE, RELOCATION_RELATIVE_LOW)
    };
    self::bind(object, section, page, symbol, page_kind, addend)?;
    self::bind(object, section, low, symbol, low_kind, addend)?;
    Ok(2)
}

#[cfg(target_arch = "riscv64")]
fn bind_stub_address(
    object: &mut Object<'_>,
    section: SectionId,
    base: u64,
    stub: &NativeStub,
    index: usize,
    symbol: SymbolId,
    thread_local: bool,
    addend: i64,
) -> Result<usize> {
    let relocation = stub.relocations.get(index).ok_or_else(|| {
        refused!(InvalidData, "an RV64 address has no relocation")
    })?;
    self::require_riscv_address(&stub.code, relocation.offset)?;
    let Some(high) = base.checked_add(relocation.offset) else {
        refuse!(InvalidData, "an RV64 address reaches past its section")
    };
    let Some(low) = high.checked_add(4) else {
        refuse!(InvalidData, "an RV64 address pair wraps its section")
    };
    let anchor = self::relocation_anchor(object, section, high);
    let high_kind = if thread_local {
        RELOCATION_TLS_GENERAL_DYNAMIC
    } else {
        RELOCATION_RELATIVE
    };
    let low_kind = if thread_local {
        RELOCATION_TLS_GENERAL_DYNAMIC_LOW
    } else {
        RELOCATION_RELATIVE_LOW
    };
    self::bind(object, section, high, symbol, high_kind, addend)?;
    self::bind(object, section, low, anchor, low_kind, 0)?;
    Ok(1)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn bind_stub_entry(
    object: &mut Object<'_>,
    section: SectionId,
    at: u64,
    stub: &NativeStub,
    offset: u64,
    symbol: SymbolId,
    addend: i64,
    external: bool,
) -> Result<()> {
    #[cfg(target_arch = "aarch64")]
    {
        let instruction = self::instruction(&stub.code, offset)?;
        if instruction & 0xfc00_0000 != 0x9400_0000 {
            refuse!(InvalidData, "an AArch64 stub entry is not a BL")
        }
    }
    #[cfg(target_arch = "x86_64")]
    let _ = (stub, offset);
    let kind = if external {
        RELOCATION_EXTERNAL_ENTERED
    } else {
        RELOCATION_ENTERED
    };
    self::bind(object, section, at, symbol, kind, addend)
}

#[cfg(target_arch = "riscv64")]
fn bind_stub_entry(
    object: &mut Object<'_>,
    section: SectionId,
    at: u64,
    stub: &NativeStub,
    offset: u64,
    symbol: SymbolId,
    addend: i64,
    external: bool,
) -> Result<()> {
    self::require_riscv_entry(&stub.code, offset, external)?;
    let kind = if external {
        RELOCATION_EXTERNAL_ENTERED
    } else {
        RELOCATION_ENTERED
    };
    self::bind(object, section, at, symbol, kind, addend)
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
fn instruction(code: &[u8], offset: u64) -> Result<u32> {
    let begin = usize::try_from(offset).map_err(|_| {
        refused!(InvalidData, "an instruction offset is too wide")
    })?;
    let end = begin
        .checked_add(::core::mem::size_of::<u32>())
        .ok_or_else(|| refused!(InvalidData, "an instruction offset wraps"))?;
    let bytes = code.get(begin..end).ok_or_else(|| {
        refused!(
            InvalidData,
            "a relocation lies outside its instruction bytes"
        )
    })?;
    Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| {
        refused!(InvalidData, "a relocated instruction is torn")
    })?))
}

#[cfg(target_arch = "riscv64")]
fn require_riscv_address(code: &[u8], offset: u64) -> Result<()> {
    let high = self::instruction(code, offset)?;
    let low_offset = offset
        .checked_add(4)
        .ok_or_else(|| refused!(InvalidData, "an RV64 address pair wraps"))?;
    let low = self::instruction(code, low_offset)?;
    if high & 0x7f != 0x17
        || low & 0x707f != 0x13
        || (high >> 7) & 0x1f != (low >> 15) & 0x1f
    {
        refuse!(InvalidData, "an RV64 address is not an AUIPC/ADDI pair")
    }
    Ok(())
}

#[cfg(target_arch = "riscv64")]
fn require_riscv_entry(code: &[u8], offset: u64, external: bool) -> Result<()> {
    let first = self::instruction(code, offset)?;
    if !external {
        if first & 0x7f != 0x6f {
            refuse!(InvalidData, "an RV64 local entry is not a JAL")
        }
        return Ok(());
    }
    let second_offset = offset
        .checked_add(4)
        .ok_or_else(|| refused!(InvalidData, "an RV64 external entry wraps"))?;
    let second = self::instruction(code, second_offset)?;
    if first & 0x7f != 0x17
        || second & 0x707f != 0x67
        || (first >> 7) & 0x1f != (second >> 15) & 0x1f
    {
        refuse!(
            Unsupported,
            "an RV64 external entry requires an AUIPC/JALR pair"
        )
    }
    Ok(())
}

#[cfg(target_arch = "riscv64")]
fn relocation_anchor(
    object: &mut Object<'_>,
    section: SectionId,
    at: u64,
) -> SymbolId {
    object.add_symbol(Symbol {
        name: format!(".guest.relocation.anchor.{at}").into_bytes(),
        value: at,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Section(section),
        flags: SymbolFlags::None,
    })
}

/// Hands one address field to the linker.
fn bind(
    object: &mut Object<'_>,
    section: SectionId,
    offset: u64,
    symbol: SymbolId,
    r_type: u32,
    addend: i64,
) -> Result<()> {
    object
        .add_relocation(
            section,
            Relocation {
                offset,
                symbol,
                addend,
                flags: RelocationFlags::Elf { r_type },
            },
        )
        .map_err(|failure| {
            refused!(InvalidData, "a call site refused to be bound: {failure}")
        })
}

#[cfg(test)]
mod tests {
    use ::object::{Object as _, ObjectSection as _};
    use ::polytime_core::capability::Capabilities;
    use ::polytime_machine_host::{
        NativeMachineInput, NativeMachineOptions,
        consts::WORD_BYTES,
        file::{Region, register_file_bytes as mapped},
    };
    use ::wasm_direct_core::primitive::ShortPrimitive;

    use super::*;

    #[cfg(target_arch = "x86_64")]
    fn relocation_code() -> (Vec<u8>, usize) {
        (::alloc::vec![0_u8; 8], 4)
    }

    #[cfg(target_arch = "aarch64")]
    fn relocation_code() -> (Vec<u8>, usize) {
        let mut code = Vec::new();
        code.extend_from_slice(&0x1000_0000_u32.to_le_bytes());
        code.extend_from_slice(&0x9400_0000_u32.to_le_bytes());
        (code, 4)
    }

    #[cfg(target_arch = "riscv64")]
    fn relocation_code() -> (Vec<u8>, usize) {
        let mut code = Vec::new();
        code.extend_from_slice(&0x0000_0297_u32.to_le_bytes());
        code.extend_from_slice(&0x0002_8293_u32.to_le_bytes());
        code.extend_from_slice(&0x0000_00ef_u32.to_le_bytes());
        (code, 8)
    }

    #[cfg(target_arch = "x86_64")]
    fn return_code() -> Vec<u8> {
        ::alloc::vec![0xc3]
    }

    #[cfg(target_arch = "aarch64")]
    fn return_code() -> Vec<u8> {
        0xd65f_03c0_u32.to_le_bytes().to_vec()
    }

    #[cfg(target_arch = "riscv64")]
    fn return_code() -> Vec<u8> {
        0x0000_8067_u32.to_le_bytes().to_vec()
    }

    fn link_object(bytes: &[u8]) -> Vec<u8> {
        let directory = ::tempfile::tempdir().expect("a temporary directory");
        let relocatable = directory.path().join("target.o");
        let library = directory.path().join("target.so");
        fs::write(&relocatable, bytes).expect("a writable relocatable");
        let status = Command::new(self::linker_program())
            .args(LINKER_ARGUMENTS)
            .arg("-o")
            .arg(&library)
            .arg(&relocatable)
            .status()
            .expect("an installed target linker");
        assert!(status.success(), "the target linker refused its own object");
        fs::read(library).expect("a readable shared library")
    }

    /// The writer's header and each common relocation are the native ABI's.
    #[test]
    fn the_object_names_its_native_machine_and_relocations() {
        let mut object = self::target_object();
        let text = object.section_id(StandardSection::Text);
        let (code, entry_patch) = self::relocation_code();
        let start = object.append_section_data(text, &code, 4);
        let target = object.add_symbol(Symbol {
            name: b"target".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        object.add_symbol_data(target, text, &self::return_code(), 4);
        self::bind_pending_address(
            &mut object,
            text,
            start,
            &code,
            0,
            target,
            0,
        )
        .expect("a native address relocation");
        let entry = start
            .checked_add(u64::try_from(entry_patch).expect("an entry offset"))
            .expect("an entry inside the section");
        self::bind_pending_entry(
            &mut object,
            text,
            entry,
            &code,
            entry_patch,
            target,
            0,
            false,
        )
        .expect("a native entry relocation");
        #[cfg(target_arch = "aarch64")]
        {
            let mut address_code = Vec::new();
            address_code.extend_from_slice(&0x9000_0000_u32.to_le_bytes());
            address_code.extend_from_slice(&0x9100_0000_u32.to_le_bytes());
            let address_stub = NativeStub {
                code: address_code,
                relocations: ::alloc::vec![
                    NativeStubRelocation {
                        offset: 0,
                        target: NativeStubTarget::Manifest,
                    },
                    NativeStubRelocation {
                        offset: 4,
                        target: NativeStubTarget::Manifest,
                    },
                ],
            };
            let address_base =
                object.append_section_data(text, &address_stub.code, 4);
            self::bind_stub_address(
                &mut object,
                text,
                address_base,
                &address_stub,
                0,
                target,
                false,
                0,
            )
            .expect("an AArch64 page-relative relocation pair");
        }
        let data = object.section_id(StandardSection::Data);
        let pointer = object.append_section_data(data, &[0_u8; 8], 8);
        self::bind(&mut object, data, pointer, target, RELOCATION_ABSOLUTE, 0)
            .expect("a native absolute relocation");
        let bytes = object.write().expect("a writable native object");
        let file = ::object::read::File::parse(bytes.as_slice())
            .expect("a readable native object");
        assert_eq!(file.architecture(), OBJECT_ARCHITECTURE);
        let relocations: Vec<u32> = file
            .sections()
            .flat_map(|section| section.relocations())
            .filter_map(|(_, relocation)| match relocation.flags() {
                RelocationFlags::Elf { r_type } => Some(r_type),
                _ => None,
            })
            .collect();
        assert!(relocations.contains(&RELOCATION_ABSOLUTE));
        assert!(relocations.contains(&RELOCATION_RELATIVE));
        assert!(relocations.contains(&RELOCATION_ENTERED));
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        assert!(relocations.contains(&RELOCATION_RELATIVE_LOW));
        let linked = self::link_object(&bytes);
        let linked_file = ::object::read::File::parse(linked.as_slice())
            .expect("a readable relocated shared library");
        assert_eq!(linked_file.architecture(), OBJECT_ARCHITECTURE);
    }

    /// The selected compiler driver accepts an object of this exact machine.
    #[test]
    fn a_native_object_links_as_a_shared_library() {
        let mut object = self::target_object();
        let text = object.section_id(StandardSection::Text);
        let function = object.add_symbol(Symbol {
            name: b"target_link_canary".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        object.add_symbol_data(function, text, &self::return_code(), 4);
        let bytes = object.write().expect("a writable native object");
        let linked = self::link_object(&bytes);
        let file = ::object::read::File::parse(linked.as_slice())
            .expect("a readable shared library");
        assert_eq!(file.architecture(), OBJECT_ARCHITECTURE);
    }

    /// AArch64's two TLS fields and resolver call survive a real shared link.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn an_aarch64_general_dynamic_tls_stub_links() {
        let mut object = self::target_object();
        let text = object.section_id(StandardSection::Text);
        let mut code = Vec::new();
        for instruction in [
            0x9000_0000_u32,
            0x9100_0000,
            0x9400_0000,
            0xd503_201f,
            0xaa00_03f4,
            0xd65f_03c0,
        ] {
            code.extend_from_slice(&instruction.to_le_bytes());
        }
        let stub = NativeStub {
            code,
            relocations: ::alloc::vec![
                NativeStubRelocation {
                    offset: 0,
                    target: NativeStubTarget::IntegerRegisterFile,
                },
                NativeStubRelocation {
                    offset: 4,
                    target: NativeStubTarget::IntegerRegisterFile,
                },
                NativeStubRelocation {
                    offset: 8,
                    target: NativeStubTarget::ThreadLocalResolver,
                },
            ],
        };
        let base = object.append_section_data(text, &stub.code, 4);
        let local = object.add_symbol(Symbol {
            name: b"local_entry".to_vec(),
            value: base,
            size: u64::try_from(stub.code.len()).expect("a stub size"),
            kind: SymbolKind::Text,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        let file = object.add_symbol(Symbol {
            name: b"target_tls".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Tls,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        let tls = object.section_id(StandardSection::UninitializedTls);
        object.add_symbol_bss(file, tls, 8, 8);
        let resolver = object.add_symbol(Symbol {
            name: TLS_RESOLVER_SYMBOL.as_bytes().to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        self::patch(StubPatch {
            base,
            bodies: &[],
            dispatcher: local,
            file,
            memory: file,
            object: &mut object,
            refusal: local,
            relative_relocation_addend: 0,
            resolver,
            section: text,
            stub: &stub,
        })
        .expect("an AArch64 general-dynamic TLS stub");
        let bytes = object.write().expect("a writable AArch64 TLS object");
        let relocatable = ::object::read::File::parse(bytes.as_slice())
            .expect("a readable AArch64 TLS object");
        let relocations: Vec<u32> = relocatable
            .sections()
            .flat_map(|section| section.relocations())
            .filter_map(|(_, relocation)| match relocation.flags() {
                RelocationFlags::Elf { r_type } => Some(r_type),
                _ => None,
            })
            .collect();
        assert!(relocations.contains(&RELOCATION_TLS_GENERAL_DYNAMIC));
        assert!(relocations.contains(&RELOCATION_TLS_GENERAL_DYNAMIC_LOW));
        assert!(relocations.contains(&RELOCATION_EXTERNAL_ENTERED));
        let linked = self::link_object(&bytes);
        let linked_file = ::object::read::File::parse(linked.as_slice())
            .expect("a readable AArch64 TLS shared library");
        assert_eq!(linked_file.architecture(), OBJECT_ARCHITECTURE);
    }

    /// RV64's paired TLS address and paired resolver call survive a real link.
    #[cfg(target_arch = "riscv64")]
    #[test]
    fn an_rv64_general_dynamic_tls_stub_links() {
        let mut object = self::target_object();
        let text = object.section_id(StandardSection::Text);
        let mut code = Vec::new();
        for instruction in [
            0x0000_0517_u32,
            0x0005_0513,
            0x0000_0097,
            0x0000_80e7,
            0x0000_8067,
        ] {
            code.extend_from_slice(&instruction.to_le_bytes());
        }
        let stub = NativeStub {
            code,
            relocations: ::alloc::vec![
                NativeStubRelocation {
                    offset: 0,
                    target: NativeStubTarget::IntegerRegisterFile,
                },
                NativeStubRelocation {
                    offset: 8,
                    target: NativeStubTarget::ThreadLocalResolver,
                },
            ],
        };
        let base = object.append_section_data(text, &stub.code, 4);
        let local = object.add_symbol(Symbol {
            name: b"local_entry".to_vec(),
            value: base,
            size: u64::try_from(stub.code.len()).expect("a stub size"),
            kind: SymbolKind::Text,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        let file = object.add_symbol(Symbol {
            name: b"target_tls".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Tls,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        let tls = object.section_id(StandardSection::UninitializedTls);
        object.add_symbol_bss(file, tls, 8, 8);
        let resolver = object.add_symbol(Symbol {
            name: TLS_RESOLVER_SYMBOL.as_bytes().to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        self::patch(StubPatch {
            base,
            bodies: &[],
            dispatcher: local,
            file,
            memory: file,
            object: &mut object,
            refusal: local,
            relative_relocation_addend: 0,
            resolver,
            section: text,
            stub: &stub,
        })
        .expect("an RV64 general-dynamic TLS stub");
        let bytes = object.write().expect("a writable RV64 TLS object");
        let relocatable = ::object::read::File::parse(bytes.as_slice())
            .expect("a readable RV64 TLS object");
        let relocations: Vec<u32> = relocatable
            .sections()
            .flat_map(|section| section.relocations())
            .filter_map(|(_, relocation)| match relocation.flags() {
                RelocationFlags::Elf { r_type } => Some(r_type),
                _ => None,
            })
            .collect();
        assert!(relocations.contains(&RELOCATION_TLS_GENERAL_DYNAMIC));
        assert!(relocations.contains(&RELOCATION_TLS_GENERAL_DYNAMIC_LOW));
        assert!(relocations.contains(&RELOCATION_EXTERNAL_ENTERED));
        let linked = self::link_object(&bytes);
        let linked_file = ::object::read::File::parse(linked.as_slice())
            .expect("a readable RV64 TLS shared library");
        assert_eq!(linked_file.architecture(), OBJECT_ARCHITECTURE);
    }

    /// A plain RV64 address cannot masquerade as a resolved TLS address.
    #[cfg(target_arch = "riscv64")]
    #[test]
    fn an_rv64_tls_address_without_a_resolver_is_refused() {
        let mut object = self::target_object();
        let text = object.section_id(StandardSection::Text);
        let mut code = Vec::new();
        code.extend_from_slice(&0x0000_0517_u32.to_le_bytes());
        code.extend_from_slice(&0x0005_0513_u32.to_le_bytes());
        let stub = NativeStub {
            code,
            relocations: ::alloc::vec![NativeStubRelocation {
                offset: 0,
                target: NativeStubTarget::IntegerRegisterFile,
            }],
        };
        let base = object.append_section_data(text, &stub.code, 4);
        let local = object.add_symbol(Symbol {
            name: b"local_entry".to_vec(),
            value: base,
            size: u64::try_from(stub.code.len()).expect("a stub size"),
            kind: SymbolKind::Text,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        assert!(
            self::patch(StubPatch {
                base,
                bodies: &[],
                dispatcher: local,
                file: local,
                memory: local,
                object: &mut object,
                refusal: local,
                relative_relocation_addend: 0,
                resolver: local,
                section: text,
                stub: &stub,
            })
            .is_err(),
            "an unresolved TLS address was accepted",
        );
    }

    /// The file carries every region the map names, whatever a caller moved.
    ///
    /// The map's own regions cannot overlap and cannot leave a hole, and that
    /// is [`Region`]'s to guarantee and it is proven where the type lives.
    /// What is left to prove here is the seam this crate owns: the file it
    /// lays down has to hold the map *and* whatever a caller moved a
    /// dispatch pointer to.
    #[test]
    fn the_file_covers_the_map_and_whatever_a_caller_moved() {
        let options = NativeMachineOptions::default();
        let mut code = [];
        let mut landings = [];
        let mut linear_memory = [];
        let mut pending_relocations = [];
        let mut register_file = [];
        let mut waiting_transfers = [];
        let machine = NativeMachine::create(NativeMachineInput {
            code: &mut code,
            capabilities: Capabilities::NATIVE,
            register_file: &mut register_file,
            landings: &mut landings,
            linear_memory: &mut linear_memory,
            options,
            pending_relocations: &mut pending_relocations,
            waiting_transfers: &mut waiting_transfers,
        })
        .expect("a file this host can address");
        let bytes = machine.output().stub_abi.register_file_bytes;
        assert!(
            bytes >= mapped(),
            "the file is {bytes} wide and the map reaches {}",
            mapped(),
        );
        for region in Region::ALL {
            assert!(
                region.end() <= bytes,
                "{region:?} ends at {} and the file is {bytes} wide",
                region.end(),
            );
        }
    }

    #[test]
    fn a_dispatch_pointer_moved_past_the_map_is_still_covered() {
        let options = NativeMachineOptions {
            indirect_dispatch_slot: 4096,
            ..NativeMachineOptions::default()
        };
        let mut code = [];
        let mut landings = [];
        let mut linear_memory = [];
        let mut pending_relocations = [];
        let mut register_file = [];
        let mut waiting_transfers = [];
        let machine = NativeMachine::create(NativeMachineInput {
            code: &mut code,
            capabilities: Capabilities::NATIVE,
            register_file: &mut register_file,
            landings: &mut landings,
            linear_memory: &mut linear_memory,
            options,
            pending_relocations: &mut pending_relocations,
            waiting_transfers: &mut waiting_transfers,
        })
        .expect("a file this host can address");
        let bytes = machine.output().stub_abi.register_file_bytes;
        assert!(
            bytes >= 4097 * usize::from(WORD_BYTES),
            "a pointer a caller moved past the map is outside the file",
        );
    }

    /// The default puts the pointer above every bank the guest writes.
    #[test]
    fn the_default_slot_sits_above_every_bank() {
        let options = NativeMachineOptions::default();
        let banks = Region::Vector.end();
        let slot = options.indirect_dispatch_slot;
        assert!(
            slot.to_usize() * usize::from(WORD_BYTES) >= banks,
            "slot {slot} sits inside a bank the guest writes",
        );
    }
}
