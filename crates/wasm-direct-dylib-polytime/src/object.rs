//! What the emitted instructions become before a run can load them.
//!
//! `polytime-machine-host` answers bytes and a table saying which record each
//! run of them is, and it leaves two things open that only an object can
//! close. A body that enters a record which is not emitted when it is
//! written carries a call with no distance in it; and a record the machine
//! spelled no step of has no body at all, so the callers that reach it name
//! something that does not exist. This module answers both the same way: every
//! open call site becomes a relocation, and a record with no body is bound to
//! [`crate::stub::refused`] rather than left dangling.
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
    Architecture, BinaryFormat, Endianness, RelocationFlags, SymbolFlags,
    SymbolKind, SymbolScope,
    write::{
        Object, Relocation, SectionId, StandardSection, Symbol, SymbolId,
        SymbolSection,
    },
};
use ::polyasm_format::work::{Table, Work};
use ::polytime_machine_host::{
    arch::x86_64::Entry,
    consts::WORD_BYTES,
    native::{Entered, Pending, Placed},
    options::NativeMachineOptions,
};
use ::std::{fs, path::Path, process::Command};
use ::wasm_direct_core::{
    primitive::{Primitive, ShortPrimitive},
    result::Result,
};

use crate::{
    consts::{
        BORROW_FRAME, CALL_DISPLACEMENT, INDEX_ADDRESS_OFFSET, INDEX_ALIGNMENT,
        INDEX_ENTRY_BYTES, INDEX_SYMBOL, INDIRECT_SYMBOL,
        LINEAR_MEMORY_BASE_SYMBOL, LINKER_ARGUMENTS, LINKER_PROGRAM,
        MANIFEST_ALIGNMENT, MANIFEST_LENGTH_KIND, MANIFEST_POINTER_KIND,
        MANIFEST_SYMBOL_PREFIX, OBJECT_EXTENSION, RECORD_SYMBOL_PREFIX,
        REFUSE_FIRST, REFUSE_SECOND, REFUSED_SYMBOL,
        REGISTER_FILE_SYMBOL, RELOCATION_ABSOLUTE, RELOCATION_ENTERED,
        RELOCATION_RELATIVE, RELOCATION_TLS_GENERAL_DYNAMIC, RETURN_FRAME,
        RETURN_TO_CALLER, SYMBOL_SEPARATOR, TEXT_ALIGNMENT,
        TLS_RESOLVER_SYMBOL,
    },
    stub::{Patch, Reach, Stub},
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

/// Everything one image needs beyond its bytes to become a library.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Image<'a> {
    /// Every instruction the machine wrote, in one run.
    pub(crate) code: &'a [u8],
    /// What each of those instructions is, in the order they are written.
    pub(crate) map: &'a [Entry],
    /// The work lifecycle table the linked image published.
    pub(crate) lifecycle: &'a Table,
    /// What the machine is told about how to emit.
    pub(crate) options: NativeMachineOptions,
    /// Every call site the machine left for someone else to bind.
    pub(crate) pending: &'a [Pending],
    /// The width every guest address of this image is spelled at.
    ///
    /// The linker's answer and never a guess made here, because the one stub
    /// that copies a guest-written record reads it at exactly this stride.
    pub(crate) pointer_width: ::polyasm_format::syscall::PointerWidth,
    /// Where each emitted record's body sits in [`Self::code`].
    pub(crate) placed: &'a [Placed],
    /// The guest address a body's stack pointer starts at.
    pub(crate) stack: u64,
}

/// Writes one compiled image out as a shared object.
///
/// The order is the one the object writer requires: a relocation may only name
/// a symbol that stands defined, so every body, every stub and the register
/// file are laid down before the first call site is bound.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "polytime_write_object",
    level = tracing::Level::INFO,
    skip(image, names),
    err(Display),
))]
pub(crate) fn write(
    image: Image<'_>,
    names: &[(u32, u32, String)],
    out: &Path,
) -> Result<Emitted> {
    let mut object = Object::new(
        BinaryFormat::Elf,
        Architecture::X86_64,
        Endianness::Little,
    );
    let text = object.section_id(StandardSection::Text);
    let start =
        object.append_section_data(text, image.code, self::text_alignment()?);

    let mut works: Vec<(&Work, &str, &str)> = Vec::new();
    let mut reserved: Vec<String> = Vec::new();
    for work in &image.lifecycle.works {
        let Some((namespace, name)) = self::named(work) else {
            refuse!(
                InvalidData,
                "a work carries no namespace and name to be entered under"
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
        self::frames_balance(image.code, image.map, placed)?;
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

    let (refusal, _) = self::place(
        &mut object,
        text,
        REFUSED_SYMBOL,
        SymbolScope::Compilation,
        &crate::stub::refused(image.options).code,
    );

    let mut index: Vec<(u64, SymbolId)> = Vec::new();
    for &(record, pc, _) in names {
        let Some(symbol) = self::body_of(&bodies, record) else {
            continue;
        };
        index.push((u64::from(pc), symbol));
    }
    index.sort_unstable_by_key(|(pc, _)| *pc);
    index.dedup_by_key(|(pc, _)| *pc);
    let mut entries =
        Vec::with_capacity(index.len().saturating_mul(INDEX_ENTRY_BYTES));
    for (pc, _) in &index {
        entries.extend_from_slice(&pc.to_le_bytes());
        entries.extend_from_slice(&0_u64.to_le_bytes());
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
    let at = object.add_symbol_data(table, indexed, &entries, INDEX_ALIGNMENT);
    for (slot, (_, symbol)) in index.iter().enumerate() {
        let Some(offset) = slot
            .checked_mul(INDEX_ENTRY_BYTES)
            .and_then(|held| {
                held.checked_add(usize::from(INDEX_ADDRESS_OFFSET))
            })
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
    let shim = crate::stub::indirect(records, image.options)?;
    let (dispatcher, base) = self::place(
        &mut object,
        text,
        INDIRECT_SYMBOL,
        SymbolScope::Compilation,
        &shim.code,
    );
    for &Patch { offset, reach } in &shim.patches {
        let (Some(field), Reach::Index) = (base.checked_add(offset), reach)
        else {
            refuse!(InvalidData, "the indirect shim reaches something else")
        };
        self::bind(
            &mut object,
            text,
            field,
            table,
            RELOCATION_RELATIVE,
            CALL_DISPLACEMENT,
        )?;
    }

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
    let Some(width) =
        u64::try_from_usize(self::register_file_bytes(image.options)?)
    else {
        refuse!(
            InvalidData,
            "a register file wider than this host addresses"
        )
    };
    let Some(alignment) = u64::try_from_usize(self::register_file_alignment())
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
    let mut operations: Vec<(u8, SymbolId)> =
        Vec::with_capacity(::polyasm_format::syscall::DESCRIPTORS.len());
    for descriptor in ::polyasm_format::syscall::DESCRIPTORS {
        let named = descriptor.id().to_byte();
        let symbol = object.add_symbol(Symbol {
            name: crate::host_call_symbol(named).into_bytes(),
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

    let mut refused = 0_usize;
    for site in image.pending {
        let Some(entry) = site
            .entry
            .try_to_usize()
            .and_then(|entry| image.map.get(entry))
        else {
            refuse!(NotFound, "a body enters through no written instruction")
        };
        let symbol = match site.entered {
            Entered::Host(named) => {
                let Some((_, symbol)) =
                    operations.iter().find(|(held, _)| *held == named).copied()
                else {
                    refuse!(
                        NotFound,
                        "a body enters host operation {named}, which the \
                         closed table does not register"
                    )
                };
                symbol
            }
            Entered::Record(record) => match self::body_of(&bodies, record) {
                Some(symbol) => symbol,
                None => {
                    refused += 1;
                    refusal
                }
            },
        };
        self::bind(
            &mut object,
            text,
            self::field_of(start, entry)?,
            symbol,
            RELOCATION_ENTERED,
            CALL_DISPLACEMENT,
        )?;
    }

    for (ordinal, (work, namespace, name)) in works.iter().enumerate() {
        // A work says what it is in bytes its own image carries, and a host
        // that cannot read them cannot tell one work of a library from
        // another. The bytes are laid down first because the two readers
        // below address them.
        let carried = self::manifest_of(work);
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
        object.add_symbol_data(held, read_only, carried, MANIFEST_ALIGNMENT);
        let Some(length) = u32::try_from_usize(carried.len()) else {
            refuse!(InvalidData, "a manifest longer than a length can count")
        };
        for (kind, reader) in [
            (MANIFEST_POINTER_KIND, crate::stub::manifest_pointer()),
            (MANIFEST_LENGTH_KIND, crate::stub::manifest_length(length)),
        ] {
            let symbol =
                ::wasm_direct_core::dylib::get_symbol(namespace, name, kind);
            let (_, at) = self::place(
                &mut object,
                text,
                &symbol,
                SymbolScope::Dynamic,
                &reader.code,
            );
            for &Patch { offset, reach } in &reader.patches {
                let (Some(field), Reach::Manifest) =
                    (at.checked_add(offset), reach)
                else {
                    refuse!(InvalidData, "a manifest reader reaches elsewhere")
                };
                self::bind(
                    &mut object,
                    text,
                    field,
                    held,
                    RELOCATION_RELATIVE,
                    CALL_DISPLACEMENT,
                )?;
            }
        }
        for role in Work::roles() {
            let stub = crate::stub::entry(
                role,
                work.function(role),
                image.lifecycle.heap_alloc,
                image.stack,
                image.pointer_width,
                image.options,
            )?;
            let symbol = ::wasm_direct_core::dylib::get_symbol(
                namespace,
                name,
                Work::kind(role),
            );
            let (_, base) = self::place(
                &mut object,
                text,
                &symbol,
                SymbolScope::Dynamic,
                &stub.code,
            );
            self::patch(
                &mut object,
                text,
                base,
                &stub,
                &bodies,
                refusal,
                file,
                memory,
                resolver,
                dispatcher,
            )?;
        }
    }

    let bytes = match object.write() {
        Ok(bytes) => bytes,
        Err(failure) => {
            refuse!(InvalidData, "the object refused to be written: {failure}")
        }
    };
    let relocatable = out.with_extension(OBJECT_EXTENSION);
    fs::write(&relocatable, &bytes)?;
    let status = Command::new(LINKER_PROGRAM)
        .args(LINKER_ARGUMENTS)
        .arg("-o")
        .arg(out)
        .arg(&relocatable)
        .status()?;
    if !status.success() {
        refuse!(
            InvalidData,
            "{LINKER_PROGRAM} refused {}: {status}",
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

/// Answers the bytes of one work's manifest, without its terminator.
///
/// The image terminates it so that a reader with only a pointer can find its
/// end; the dylib contract hands a host a pointer *and* a length, so the
/// terminator is not part of what the length counts.
fn manifest_of(work: &Work) -> &[u8] {
    let carried = &work.manifest;
    match carried.split_last() {
        Some((0, rest)) => rest,
        _ => carried,
    }
}

/// Answers the namespace and the name one published work is entered under.
///
/// The image is the authority on this and nothing else is. A work carries a
/// numeric identity that is a hash of the two and cannot be read back, and it
/// carries the two themselves in its manifest, joined and terminated, which is
/// the only place they survive the compiler. Deriving them from the file's own
/// name instead would publish a library whose symbols name a work the image
/// does not have.
fn named(work: &Work) -> Option<(&str, &str)> {
    let manifest = &work.manifest;
    let bytes = match manifest.split_last() {
        Some((0, rest)) => rest,
        _ => manifest,
    };
    let (namespace, name) = ::core::str::from_utf8(bytes)
        .ok()?
        .split_once(SYMBOL_SEPARATOR)?;
    (!namespace.is_empty() && !name.is_empty()).then_some((namespace, name))
}

/// Answers how many bytes one guest register file occupies.
///
/// The file's own layout is [`Region`]'s answer and is not restated here: the
/// regions begin where the ones below them end, so the map cannot overlap and
/// cannot leave a hole. What is asked here is the one thing the map does not
/// settle. A caller may move the dispatch pointer, and a pointer moved past
/// the map's own end has to be covered by the file that carries it.
fn register_file_bytes(options: NativeMachineOptions) -> Result<usize> {
    let word = usize::from(WORD_BYTES);
    let Some(moved) = options
        .indirect_dispatch_slot
        .try_to_usize()
        .and_then(|slot| slot.checked_add(1))
        .and_then(|slots| slots.checked_mul(word))
    else {
        refuse!(
            InvalidData,
            "a register file wider than this host addresses"
        )
    };
    Ok(::polytime_machine_host::file::register_file_bytes().max(moved))
}

/// Answers what one guest register file is aligned to.
///
/// A page, and not the widest access a body makes of it. The file is thread
/// storage of a module the host opens at run time, so the loader takes its
/// block from the heap and its seat inside a page is whatever the allocations
/// before it left. Every body reaches guest linear memory and the file in the
/// same loop, and a load is refused a store's result when the two agree on the
/// low twelve bits and disagree above them, so a file seated anywhere but a
/// page's start puts its own slots on residues the guest also uses and the
/// count of that refusal becomes an outcome of allocation history rather than
/// of anything the image says. Aligning to the page seats every file at
/// residue zero, which no guest window of a page or less can reach past.
///
/// Spelled from [`::polytime_core::geometry::guest_page_bytes`] rather than
/// written as a figure, so a host whose page is not this one carries this with
/// it instead of leaving a number here that agreed with nothing.
///
/// What this is worth in time is **nothing measurable**, and two numbers that
/// said otherwise are withdrawn here. Both arms exist on disk, one image
/// lowered twice differing only in what the file is aligned to, and
/// `copy-64-1000-x` of `demo-guest-yield` reads 10,430.8 ns aligned to a page
/// against 10,429.5 ns aligned to a word: four alternating rounds of each on
/// the sibling pair 20 and 44 pinned together, started on a one-minute load
/// of 0.53, every one of the eight confidence bands inside 0.13% of its own
/// median. The 1.2 ns between the arms is a thirtieth of the 35 ns either arm
/// spans against itself, so this body cannot tell the two seats apart at all.
///
/// The two withdrawn numbers were a 17.7% gain on this same body and a second
/// mode this alignment was said to introduce on it, where six rounds of the
/// page arm were supposed to split about 5.6% while the word arm converged.
/// Six separate processes of the page arm recorded on a settled floor read
/// 10.499, 10.492, 10.477, 10.484, 10.477 and 10.480 µs, which is a spread of
/// 0.21% and not a mode; the one run in that whole set with a wide band was a
/// *word* run at 10.878 µs against its own 10.490 µs sibling. So the mode
/// belonged to the floor the readings were taken off, not to the seat, and
/// the same is true of the 17.7%.
///
/// The load addresses say the alignment does what it was written to do while
/// costing nothing. In every one of the six page processes the file's own
/// residues stand at 0x008, 0x088 and 0x010 with the same counts, and the
/// residue that moves from process to process — 0x778, 0x798, 0x1f8, 0xff8,
/// 0x9a8, 0x5a8 — is not the file and does not move the time. The word arm
/// carries the file at 0x508, 0x588 and 0x510 instead, which is the seat
/// allocation history handed it.
///
/// So this stays, and it stays on the argument written above rather than on a
/// stopwatch: it takes the refusal count off allocation history, which is
/// worth having whether or not the count is on the critical path of any body
/// measured so far. A reading that claims a time difference for this seat
/// again should be taken against these eight rows first.
fn register_file_alignment() -> usize {
    ::polytime_core::geometry::guest_page_bytes()
}

/// Lays one run of instructions down and names it.
///
/// Answers the name and where the run landed, because a stub's holes are
/// counted from its own start and a relocation is counted from the section's.
fn place(
    object: &mut Object<'_>,
    section: SectionId,
    label: &str,
    scope: SymbolScope,
    code: &[u8],
) -> (SymbolId, u64) {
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
    let at = object.add_symbol_data(symbol, section, code, TEXT_ALIGNMENT);
    (symbol, at)
}

/// Answers what the emitted code is laid down at.
///
/// [`TEXT_ALIGNMENT`] is the floor and the machine's landing window is the
/// other half of it. The machine seats a landing at the head of a window by
/// counting offsets inside the buffer it writes, and it cannot see where that
/// buffer is laid down; so a buffer laid down at a narrower alignment than
/// the window carries every seated landing to an address that is not a window
/// head, and the whole of the seating would be a seating inside the buffer
/// alone. Reading the machine's own answer here is what keeps the two from
/// disagreeing without saying so.
///
/// The wider of the two, and never the window alone, because the window's
/// default is the width at which every address is already a window head and
/// a section aligned to it would be a section aligned to nothing.
fn text_alignment() -> Result<u64> {
    let window = crate::global::machine_options().landing_window;
    let Ok(wanted) = u64::try_from(window) else {
        refuse!(
            InvalidData,
            "a landing window of {window} bytes is wider than an alignment \
             this object format names"
        )
    };
    Ok(TEXT_ALIGNMENT.max(wanted))
}

/// Refuses one body that does not give back the register it borrowed.
///
/// The prologue borrows the frame register once and every exit has to give it
/// back, or the `ret` on the exit that did not takes the borrowed value for
/// its return address and leaves for wherever the caller is holding.
/// That is not a hypothesis: it is the shape of a real crash, and this is what
/// makes the whole class impossible to emit rather than one instance of it
/// impossible to repeat.
///
/// It is read from the bytes. Only the offsets come from the instruction map,
/// because where an instruction begins is the one thing a byte cannot say on
/// its own; what the instruction *is* is read from the code, so a machine that
/// declared a prologue and wrote something else is caught here rather than
/// agreeing with itself.
fn frames_balance(code: &[u8], map: &[Entry], placed: &Placed) -> Result<()> {
    let first = placed.map.to_usize();
    let Some(entries) = first
        .checked_add(placed.map_len.to_usize())
        .and_then(|end| map.get(first..end))
    else {
        refuse!(InvalidData, "a record names instructions nothing wrote")
    };
    let mut borrowed = 0_usize;
    let mut returned = 0_usize;
    let mut exits = 0_usize;
    for entry in entries {
        let at = entry.offset.to_usize();
        match code.get(at) {
            Some(&BORROW_FRAME) => borrowed += 1,
            Some(&RETURN_FRAME) => returned += 1,
            Some(&RETURN_TO_CALLER) => exits += 1,
            Some(&REFUSE_FIRST)
                if code.get(at.saturating_add(1)) == Some(&REFUSE_SECOND) =>
            {
                exits += 1
            }
            _ => {}
        }
    }
    if borrowed > 1 {
        refuse!(
            InvalidData,
            "record {} borrows the frame register {borrowed} times and can \
             give it back only once",
            placed.record,
        )
    }
    let owed = if borrowed == 0 { 0 } else { exits };
    if returned != owed {
        refuse!(
            InvalidData,
            "record {} borrows the frame register {borrowed} time(s), leaves \
             by {exits} exit(s) and gives it back {returned} time(s)",
            placed.record,
        )
    }
    Ok(())
}

/// Answers where one record's body is named, and nothing where none is.
fn body_of(bodies: &[(u32, SymbolId)], record: u32) -> Option<SymbolId> {
    bodies
        .iter()
        .find(|(held, _)| *held == record)
        .map(|(_, symbol)| *symbol)
}

/// Answers where one instruction's address field sits in the section.
///
/// The field is the last four bytes of the instruction, which is where every
/// transfer this machine writes carries its distance.
fn field_of(start: u64, entry: &Entry) -> Result<u64> {
    let Some(field) = start
        .checked_add(u64::from(entry.offset))
        .and_then(|at| at.checked_add(u64::from(entry.length)))
        .and_then(|end| {
            u64::try_from_usize(::core::mem::size_of::<i32>())
                .and_then(|width| end.checked_sub(width))
        })
    else {
        refuse!(InvalidData, "a transfer with no room for its distance")
    };
    Ok(field)
}

/// Writes every hole one stub left as a relocation.
fn patch(
    object: &mut Object<'_>,
    section: SectionId,
    base: u64,
    stub: &Stub,
    bodies: &[(u32, SymbolId)],
    refusal: SymbolId,
    file: SymbolId,
    memory: SymbolId,
    resolver: SymbolId,
    dispatcher: SymbolId,
) -> Result<()> {
    for &Patch { offset, reach } in &stub.patches {
        let Some(at) = base.checked_add(offset) else {
            refuse!(InvalidData, "an entry point reaches past its own section")
        };
        let addend = CALL_DISPLACEMENT;
        let (symbol, kind) = match reach {
            Reach::File => (file, RELOCATION_TLS_GENERAL_DYNAMIC),
            Reach::Resolver => (resolver, RELOCATION_ENTERED),
            Reach::Dispatch => (dispatcher, RELOCATION_RELATIVE),
            Reach::Manifest => {
                refuse!(InvalidData, "an entry point reaches a manifest")
            }
            Reach::MemoryBase => (memory, RELOCATION_TLS_GENERAL_DYNAMIC),
            Reach::Index => {
                refuse!(InvalidData, "an entry point reaches the record index")
            }
            Reach::Record(record) => (
                self::body_of(bodies, record).unwrap_or(refusal),
                RELOCATION_ENTERED,
            ),
        };
        self::bind(object, section, at, symbol, kind, addend)?;
    }
    Ok(())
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
    use ::polytime_machine_host::file::{
        Region, register_file_bytes as mapped,
    };

    use super::*;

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
        let bytes =
            register_file_bytes(options).expect("a file this host can address");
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
        let bytes =
            register_file_bytes(options).expect("a file this host can address");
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
