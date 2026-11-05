//! The just-in-time form of a program whose frontend carried every record on
//! into a machine's code.
//!
//! A frontend that translates PolyASM on into target code writes each part of
//! that code as one target section of the container, one section kind per
//! instruction set. The just-in-time form loads those parts into the process
//! that reaches them: every allocated section of every part is laid into one
//! mapping of this process, every relocation is bound against the other parts
//! and against the symbols this process defines, and the code is turned
//! executable where it stands. The image is made in the memory of the run
//! that enters it, from the parts alone, with zero files and zero linker
//! runs; keeping one object for later runs is the ahead-of-time form.
//!
//! The parts are x86-64 ELF relocatable objects. A call that leaves the image
//! reaches its callee through a stub of this mapping, an address read
//! through the global offset table reads a slot of this mapping, and a
//! thread-local symbol of this process is read at the offset from the thread
//! pointer the process placed it at. A general-dynamic thread-local sequence
//! is relaxed into the initial-exec one, the way a linker relaxes it for an
//! executable, so it reads the same slot.
//!
//! A thread-local symbol a part defines stands in the image's own
//! thread-local block, laid out of every part's thread-local sections the way
//! a linker lays one module's. Each thread takes its copy of that block the
//! first time a dynamic thread-local sequence of the image reaches it,
//! through the call that stands where `__tls_get_addr` stood, and the copy
//! stays with the thread until the thread ends.

use ::alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    string::String,
    sync::Arc,
    vec::Vec,
};
use ::core::{any::Any, cell::RefCell, ffi::c_void, ptr::NonNull};

use ::object::{
    Object, ObjectSection, ObjectSymbol, RelocationFlags, RelocationTarget,
    SectionFlags, SectionKind as ObjectSectionKind, SymbolKind, SymbolSection,
    elf,
    read::{File, Relocation},
};
use ::polyasm_format::{SectionKind, ir::Program};
use ::polytime_core::{
    Result,
    capability::Arch,
    machine::Machines,
    portable::container::{ExecutableContainer, decode},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::U64Primitive,
};

use crate::consts::target::{
    GOT_BYTES, PAGE_BYTES, STUB_BYTES, STUB_JUMP, STUB_PADDING, TLS_GD_CALL,
    TLS_GD_LEAD, TLS_GET_ADDR, TLS_IE, TLS_INDEX_SLOTS, TLS_LINE_BYTES,
};

/// The bytes every loaded image's thread-local block starts from, by image,
/// while the image stands.
static TEMPLATES: ::spin::RwLock<Vec<Option<Arc<[u8]>>>> =
    ::spin::RwLock::new(Vec::new());

::std::thread_local! {
    /// The thread-local blocks of loaded images this thread holds, by image.
    static BLOCKS: RefCell<Vec<Option<Box<[Line]>>>> =
        const { RefCell::new(Vec::new()) };
}

/// One line of a thread-local block, which sets the widest alignment a block
/// stands at.
#[derive(Copy, Clone)]
#[repr(C, align(64))]
struct Line([u8; TLS_LINE_BYTES]);

/// Every symbol the loaded image defines, by name, at its address in this
/// process, and the mapping that keeps those addresses standing.
pub(crate) type Loaded = (BTreeMap<String, usize>, Arc<dyn Any + Send + Sync>);

/// Loads the target code of the first machine whose instruction set the
/// program carries code for, and answers nothing where it carries none.
pub(crate) fn loaded<P, M>(program: &P, machines: &M) -> Result<Option<Loaded>>
where
    P: Program + ?Sized,
    M: Machines<P> + ?Sized,
{
    let Some(encoded) = program.encoded() else {
        return Ok(None);
    };
    let ExecutableContainer { sections, .. } = match decode(encoded) {
        Err(error) => {
            bail!(InvalidData, "the program holds no container: {error}")
        }
        Ok(container) => container,
    };
    for index in 0..M::COUNT {
        let Some(kind) = machines
            .capabilities(index)
            .and_then(|capabilities| self::kind(capabilities.arch))
        else {
            continue;
        };
        let parts: Vec<&[u8]> = sections
            .iter()
            .filter(|section| section.standardized_kind() == kind)
            .map(|section| section.contents())
            .collect();
        if parts.is_empty() {
            continue;
        }
        let loaded = self::load(&parts)?;
        ::wasm_direct_core::tracing::info!(
            parts = parts.len(),
            symbols = loaded.0.len(),
            "every part is loaded into this process"
        );
        return Ok(Some(loaded));
    }
    Ok(None)
}

/// Answers the section kind an instruction set's code stands under, for the
/// instruction sets this form binds relocations of.
const fn kind(arch: Arch) -> Option<SectionKind> {
    match arch {
        Arch::X86_64 => Some(SectionKind::NativeX86_64),
        _ => None,
    }
}

/// One mapping of this process, unmapped when the last holder drops it.
struct Mapping {
    /// Where the kernel placed it.
    base: NonNull<u8>,
    /// How many bytes it covers.
    len: usize,
    /// The image's thread-local block, where its parts define one.
    threads: Option<usize>,
}

// SAFETY: the mapping is plain memory owned by this value; after the load it
// is read and executed alone, from any thread.
unsafe impl Send for Mapping {}
// SAFETY: as above, every access after the load reads.
unsafe impl Sync for Mapping {}

impl Drop for Mapping {
    fn drop(&mut self) {
        if let Some(threads) = self.threads
            && let Some(template) = TEMPLATES.write().get_mut(threads)
        {
            *template = None;
        }
        // SAFETY: `base` and `len` name the mapping this value created.
        unsafe {
            ::libc::munmap(self.base.as_ptr().cast::<c_void>(), self.len);
        }
    }
}

/// Answers where one thread-local symbol of a loaded image stands on the
/// calling thread.
///
/// The call every dynamic thread-local sequence of an image makes in place of
/// `__tls_get_addr`, with the same argument: the index the sequence's slots
/// hold, the image's block and the offset inside it. The calling thread takes
/// its copy of the block from the image's template the first time it asks,
/// and every later call answers the same copy. A thread asking after its own
/// blocks are gone, or for an image that stands no more, is answered null.
extern "C" fn block(index: *const [u64; TLS_INDEX_SLOTS]) -> *mut u8 {
    // SAFETY: every caller is a sequence this form bound, and its argument is
    // the index its own slots hold.
    let [image, offset] = unsafe { index.read() };
    let (Ok(image), Ok(offset)) =
        (usize::try_from(image), usize::try_from(offset))
    else {
        return ::core::ptr::null_mut();
    };
    BLOCKS
        .try_with(|blocks| {
            let Ok(mut blocks) = blocks.try_borrow_mut() else {
                return ::core::ptr::null_mut();
            };
            if blocks.len() <= image {
                blocks.resize_with(image + 1, || None);
            }
            let Some(held) = blocks.get_mut(image) else {
                return ::core::ptr::null_mut();
            };
            if held.is_none() {
                let Some(template) =
                    TEMPLATES.read().get(image).cloned().flatten()
                else {
                    return ::core::ptr::null_mut();
                };
                let mut lines = ::alloc::vec![
                    Line([0; size_of::<Line>()]);
                    template.len().div_ceil(size_of::<Line>())
                ]
                .into_boxed_slice();
                // SAFETY: the lines cover at least the template's bytes, and
                // a line is plain bytes.
                let bytes = unsafe {
                    ::core::slice::from_raw_parts_mut(
                        lines.as_mut_ptr().cast::<u8>(),
                        template.len(),
                    )
                };
                bytes.copy_from_slice(&template);
                *held = Some(lines);
            }
            match held {
                Some(lines) if offset < lines.len() * size_of::<Line>() => {
                    lines.as_mut_ptr().cast::<u8>().wrapping_add(offset)
                }
                _ => ::core::ptr::null_mut(),
            }
        })
        .unwrap_or(::core::ptr::null_mut())
}

/// Where one allocated section of one part stands in the mapping.
#[derive(Copy, Clone)]
struct Placed {
    /// The byte offset from the mapping's base.
    offset: usize,
}

/// Who a relocation names, before any address is known.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    /// A symbol every part shares by name: one of the image's own globals,
    /// or one this process defines.
    Global(String),
    /// A symbol one part keeps to itself: the part and the symbol's index.
    Local(usize, usize),
    /// A section of one part, at its first byte: the part and the section's
    /// index.
    Section(usize, usize),
}

/// The address of [`block`], as the stub of `__tls_get_addr` jumps to it.
#[expect(
    clippy::as_conversions,
    reason = "a function item reaches its entry address through a pointer \
              cast alone"
)]
fn block_address() -> usize {
    (block as *const ()).addr()
}

/// What a global offset table slot holds.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    /// The address of the symbol.
    Address,
    /// The symbol's offset from the thread pointer.
    ThreadOffset,
    /// The index of the image's thread-local block at its first byte, over
    /// two slots: what a local-dynamic sequence hands [`block`].
    Block,
    /// The index of the symbol inside the image's thread-local block, over
    /// two slots: what a general-dynamic sequence hands [`block`].
    Within,
}

impl Slot {
    /// Answers how many slots one entry of this kind takes.
    const fn slots(self) -> usize {
        match self {
            Self::Address | Self::ThreadOffset => 1,
            Self::Block | Self::Within => TLS_INDEX_SLOTS,
        }
    }
}

/// Every part parsed, with where each of its sections stands.
struct Parts<'a> {
    /// Each part, read as an object file.
    files: Vec<File<'a>>,
    /// For each part, where each section index stands, where it is laid.
    placed: Vec<BTreeMap<usize, Placed>>,
    /// For each part, where each thread-local section index stands inside
    /// the image's thread-local block.
    threaded: Vec<BTreeMap<usize, Placed>>,
    /// Every global the image defines: the part, the section and the value.
    globals: BTreeMap<String, (usize, usize, u64)>,
}

/// Loads every part into one mapping, and answers the image's globals.
#[allow(clippy::too_many_lines)]
fn load(parts: &[&[u8]]) -> Result<Loaded> {
    let mut files = Vec::with_capacity(parts.len());
    for part in parts {
        match File::parse(*part) {
            Err(error) => {
                bail!(InvalidData, "a part reads as no object: {error}")
            }
            Ok(file) => files.push(file),
        }
    }

    // The sections that execute or are only read stand first, in one span
    // the stubs and the slots follow; the writable ones follow that span on
    // a page of their own.
    let mut placed: Vec<BTreeMap<usize, Placed>> =
        Vec::with_capacity(files.len());
    let mut threaded: Vec<BTreeMap<usize, Placed>> =
        Vec::with_capacity(files.len());
    let mut read_only = 0_usize;
    let mut writable = Vec::new();
    let mut thread_local = 0_usize;
    for file in &files {
        let mut sections = BTreeMap::new();
        let mut locals = BTreeMap::new();
        for section in file.sections() {
            let SectionFlags::Elf { sh_flags } = section.flags() else {
                continue;
            };
            if sh_flags & u64::from(elf::SHF_ALLOC) == 0 || section.size() == 0
            {
                continue;
            }
            let align = usize::try_from(section.align().max(1))
                .map_err(|_| error!(InvalidData, "a section alignment"))?;
            let size = usize::try_from(section.size())
                .map_err(|_| error!(InvalidData, "a section size"))?;
            if sh_flags & u64::from(elf::SHF_TLS) != 0 {
                if align > align_of::<Line>() {
                    bail!(
                        Unsupported,
                        "a part's thread-local section asks for {align}-byte \
                         alignment, past the {} bytes a block stands at",
                        align_of::<Line>()
                    )
                }
                let offset = thread_local.next_multiple_of(align);
                thread_local = offset + size;
                locals.insert(section.index().0, Placed { offset });
            } else if sh_flags & u64::from(elf::SHF_WRITE) == 0 {
                let offset = read_only.next_multiple_of(align);
                read_only = offset + size;
                sections.insert(section.index().0, Placed { offset });
            } else {
                writable.push((placed.len(), section.index().0, align, size));
            }
        }
        placed.push(sections);
        threaded.push(locals);
    }

    let mut globals = BTreeMap::new();
    for (part, file) in files.iter().enumerate() {
        for symbol in file.symbols() {
            if symbol.is_local() || symbol.is_undefined() {
                continue;
            }
            let SymbolSection::Section(section) = symbol.section() else {
                continue;
            };
            let Ok(name) = symbol.name() else { continue };
            globals.entry(String::from(name)).or_insert((
                part,
                section.0,
                symbol.address(),
            ));
        }
    }
    let parts_read = Parts {
        files,
        placed,
        threaded,
        globals,
    };

    // Every slot and every stub a relocation asks for, named before any
    // address is known, and every call to `__tls_get_addr` that a relaxed
    // general-dynamic sequence leaves unused.
    let mut slots: BTreeMap<(Named, Slot), usize> = BTreeMap::new();
    let mut slot_count = 0_usize;
    let mut stubs: BTreeMap<Named, usize> = BTreeMap::new();
    let mut relaxed_calls: BTreeSet<(usize, usize, u64)> = BTreeSet::new();
    let mut dynamic = false;
    for (part, file) in parts_read.files.iter().enumerate() {
        for section in file.sections() {
            if !parts_read.placed[part].contains_key(&section.index().0)
                && !writable.iter().any(|&(at, index, _, _)| {
                    at == part && index == section.index().0
                })
            {
                continue;
            }
            for (offset, relocation) in section.relocations() {
                let RelocationFlags::Elf { r_type } = relocation.flags() else {
                    continue;
                };
                let named = self::named(&parts_read, part, &relocation)?;
                let slot = match r_type {
                    elf::R_X86_64_GOTPCREL
                    | elf::R_X86_64_GOTPCRELX
                    | elf::R_X86_64_REX_GOTPCRELX => Some(Slot::Address),
                    elf::R_X86_64_GOTTPOFF => Some(Slot::ThreadOffset),
                    elf::R_X86_64_TLSGD
                        if self::thread_offset(&parts_read, &named)?
                            .is_some() =>
                    {
                        dynamic = true;
                        Some(Slot::Within)
                    }
                    elf::R_X86_64_TLSGD => {
                        relaxed_calls.insert((
                            part,
                            section.index().0,
                            offset
                                + (size_of::<u32>() + TLS_GD_CALL.len())
                                    .to_u64(),
                        ));
                        Some(Slot::ThreadOffset)
                    }
                    elf::R_X86_64_TLSLD => {
                        dynamic = true;
                        Some(Slot::Block)
                    }
                    elf::R_X86_64_PLT32 | elf::R_X86_64_PC32 => {
                        if let Named::Global(name) = &named
                            && !parts_read.globals.contains_key(name)
                            && name != TLS_GET_ADDR
                        {
                            let next = stubs.len();
                            stubs.entry(named.clone()).or_insert(next);
                        }
                        None
                    }
                    _ => None,
                };
                if let Some(slot) = slot {
                    slots.entry((named, slot)).or_insert_with(|| {
                        let next = slot_count;
                        slot_count += slot.slots();
                        next
                    });
                }
            }
        }
    }
    if dynamic {
        let next = stubs.len();
        stubs
            .entry(Named::Global(String::from(TLS_GET_ADDR)))
            .or_insert(next);
    }

    // The image's thread-local block: every thread-local section of every
    // part laid at its offset, the initialized ones with their bytes.
    let template = if thread_local == 0 {
        None
    } else {
        let mut template = ::alloc::vec![0_u8; thread_local];
        for (part, file) in parts_read.files.iter().enumerate() {
            for section in file.sections() {
                let Some(placed) =
                    parts_read.threaded[part].get(&section.index().0)
                else {
                    continue;
                };
                if section.kind() == ObjectSectionKind::UninitializedTls {
                    continue;
                }
                let data = section.data().map_err(|error| {
                    error!(InvalidData, "a thread-local section: {error}")
                })?;
                let Some(into) =
                    template.get_mut(placed.offset..placed.offset + data.len())
                else {
                    bail!(
                        InvalidData,
                        "a thread-local section lands past the block"
                    )
                };
                into.copy_from_slice(data);
            }
        }
        Some(template)
    };

    let stub_base = read_only.next_multiple_of(STUB_BYTES);
    let slot_base = stub_base + stubs.len() * STUB_BYTES;
    let executable = (slot_base + slot_count * GOT_BYTES)
        .next_multiple_of(PAGE_BYTES)
        .max(PAGE_BYTES);
    let mut parts_read = parts_read;
    let mut end = executable;
    for &(part, index, align, size) in &writable {
        let offset = end.next_multiple_of(align);
        end = offset + size;
        parts_read.placed[part].insert(index, Placed { offset });
    }
    let len = end.next_multiple_of(PAGE_BYTES);

    // SAFETY: a private anonymous mapping of `len` bytes; the answer is
    // checked before it is read.
    let raw = unsafe {
        ::libc::mmap(
            ::core::ptr::null_mut(),
            len,
            ::libc::PROT_READ | ::libc::PROT_WRITE,
            ::libc::MAP_PRIVATE | ::libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw == ::libc::MAP_FAILED {
        bail!(OutOfMemory, "this process maps no {len} bytes for an image")
    }
    let Some(base) = NonNull::new(raw.cast::<u8>()) else {
        bail!(OutOfMemory, "this process maps no {len} bytes for an image")
    };
    let threads = template.map(|template| {
        let mut templates = TEMPLATES.write();
        templates.push(Some(Arc::from(template)));
        templates.len() - 1
    });
    let mapping = Mapping { base, len, threads };
    // SAFETY: the mapping is `len` writable bytes this call owns alone.
    let image =
        unsafe { ::core::slice::from_raw_parts_mut(base.as_ptr(), len) };

    for (part, file) in parts_read.files.iter().enumerate() {
        for section in file.sections() {
            let Some(placed) = parts_read.placed[part].get(&section.index().0)
            else {
                continue;
            };
            if matches!(
                section.kind(),
                ObjectSectionKind::UninitializedData
                    | ObjectSectionKind::UninitializedTls
            ) {
                continue;
            }
            let data = section
                .data()
                .map_err(|error| error!(InvalidData, "a section: {error}"))?;
            let Some(into) =
                image.get_mut(placed.offset..placed.offset + data.len())
            else {
                bail!(InvalidData, "a section lands past the image")
            };
            into.copy_from_slice(data);
        }
    }

    let origin = base.as_ptr().addr();
    let resolve = |named: &Named| -> Result<usize> {
        self::address(&parts_read, origin, named)
    };
    for (named, stub) in &stubs {
        let target = match named {
            Named::Global(name) if name == TLS_GET_ADDR => {
                self::block_address()
            }
            named => resolve(named)?,
        };
        let at = stub_base + stub * STUB_BYTES;
        let Some(into) = image.get_mut(at..at + STUB_BYTES) else {
            bail!(InvalidData, "a stub lands past the image")
        };
        into[..STUB_JUMP.len()].copy_from_slice(&STUB_JUMP);
        into[STUB_JUMP.len()..STUB_JUMP.len() + size_of::<u64>()]
            .copy_from_slice(&target.to_u64().to_le_bytes());
        into[STUB_JUMP.len() + size_of::<u64>()..].fill(STUB_PADDING);
    }
    for ((named, slot), index) in &slots {
        let values = match slot {
            Slot::Address => [resolve(named)?.to_u64(), 0],
            Slot::ThreadOffset => [
                resolve(named)?
                    .to_u64()
                    .wrapping_sub(self::thread_pointer().to_u64()),
                0,
            ],
            Slot::Block | Slot::Within => {
                let Some(threads) = threads else {
                    bail!(
                        InvalidData,
                        "a dynamic thread-local sequence names an image \
                         that defines no thread-local storage"
                    )
                };
                let within = match slot {
                    Slot::Within => {
                        match self::thread_offset(&parts_read, named)? {
                            Some(offset) => offset.to_u64(),
                            None => bail!(
                                InvalidData,
                                "a general-dynamic sequence names a symbol \
                                 outside the image's thread-local block"
                            ),
                        }
                    }
                    _ => 0,
                };
                [threads.to_u64(), within]
            }
        };
        for (word, value) in values.iter().take(slot.slots()).enumerate() {
            let at = slot_base + (index + word) * GOT_BYTES;
            let Some(into) = image.get_mut(at..at + GOT_BYTES) else {
                bail!(InvalidData, "a slot lands past the image")
            };
            into.copy_from_slice(&value.to_le_bytes());
        }
    }

    for (part, file) in parts_read.files.iter().enumerate() {
        for section in file.sections() {
            let Some(placed) = parts_read.placed[part].get(&section.index().0)
            else {
                continue;
            };
            for (offset, relocation) in section.relocations() {
                let RelocationFlags::Elf { r_type } = relocation.flags() else {
                    bail!(
                        InvalidData,
                        "a part carries a relocation of no ELF type"
                    )
                };
                let named = self::named(&parts_read, part, &relocation)?;
                let addend = relocation.addend();
                let place = placed.offset
                    + usize::try_from(offset).map_err(|_| {
                        error!(InvalidData, "a relocation offset")
                    })?;
                let here = (origin + place).to_i64();
                let target = |named: &Named| -> Result<i64> {
                    Ok(resolve(named)?.to_i64())
                };
                let slot = |slot: Slot| -> Result<i64> {
                    match slots.get(&(named.clone(), slot)) {
                        Some(index) => {
                            Ok((origin + slot_base + index * GOT_BYTES)
                                .to_i64())
                        }
                        None => {
                            bail!(InvalidData, "a relocation names no slot")
                        }
                    }
                };
                let called = |named: &Named| -> Result<i64> {
                    match stubs.get(named) {
                        Some(stub) => {
                            Ok((origin + stub_base + stub * STUB_BYTES)
                                .to_i64())
                        }
                        None => target(named),
                    }
                };
                match r_type {
                    elf::R_X86_64_NONE => {}
                    elf::R_X86_64_64 => {
                        self::write(
                            image,
                            place,
                            &(target(&named)? + addend).to_le_bytes(),
                        )?;
                    }
                    elf::R_X86_64_PC64 => {
                        self::write(
                            image,
                            place,
                            &(target(&named)? + addend - here).to_le_bytes(),
                        )?;
                    }
                    elf::R_X86_64_PC32 | elf::R_X86_64_PLT32
                        if matches!(
                            &named,
                            Named::Global(name) if name == TLS_GET_ADDR
                        ) && relaxed_calls.contains(&(
                            part,
                            section.index().0,
                            offset,
                        )) => {}
                    elf::R_X86_64_PC32 | elf::R_X86_64_PLT32 => {
                        let value = called(&named)? + addend - here;
                        self::write(
                            image,
                            place,
                            &self::narrow(value)?.to_le_bytes(),
                        )?;
                    }
                    elf::R_X86_64_GOTPCREL
                    | elf::R_X86_64_GOTPCRELX
                    | elf::R_X86_64_REX_GOTPCRELX => {
                        let value = slot(Slot::Address)? + addend - here;
                        self::write(
                            image,
                            place,
                            &self::narrow(value)?.to_le_bytes(),
                        )?;
                    }
                    elf::R_X86_64_GOTTPOFF => {
                        let value = slot(Slot::ThreadOffset)? + addend - here;
                        self::write(
                            image,
                            place,
                            &self::narrow(value)?.to_le_bytes(),
                        )?;
                    }
                    elf::R_X86_64_TLSGD
                        if self::thread_offset(&parts_read, &named)?
                            .is_some() =>
                    {
                        let value = slot(Slot::Within)? + addend - here;
                        self::write(
                            image,
                            place,
                            &self::narrow(value)?.to_le_bytes(),
                        )?;
                    }
                    elf::R_X86_64_TLSGD => {
                        self::relaxed(Relaxing {
                            image: &mut *image,
                            place,
                            slot: slot(Slot::ThreadOffset)?,
                            origin,
                        })?;
                    }
                    elf::R_X86_64_TLSLD => {
                        let value = slot(Slot::Block)? + addend - here;
                        self::write(
                            image,
                            place,
                            &self::narrow(value)?.to_le_bytes(),
                        )?;
                    }
                    elf::R_X86_64_DTPOFF32 | elf::R_X86_64_DTPOFF64 => {
                        let Some(within) =
                            self::thread_offset(&parts_read, &named)?
                        else {
                            bail!(
                                InvalidData,
                                "a block offset names a symbol outside the \
                                 image's thread-local block"
                            )
                        };
                        let value = within.to_i64() + addend;
                        if r_type == elf::R_X86_64_DTPOFF64 {
                            self::write(image, place, &value.to_le_bytes())?;
                        } else {
                            self::write(
                                image,
                                place,
                                &self::narrow(value)?.to_le_bytes(),
                            )?;
                        }
                    }
                    elf::R_X86_64_32 | elf::R_X86_64_32S => {
                        let value = target(&named)? + addend;
                        self::write(
                            image,
                            place,
                            &self::narrow(value)?.to_le_bytes(),
                        )?;
                    }
                    elf::R_X86_64_TPOFF32 => {
                        let value = target(&named)?
                            .wrapping_sub(self::thread_pointer().to_i64())
                            + addend;
                        self::write(
                            image,
                            place,
                            &self::narrow(value)?.to_le_bytes(),
                        )?;
                    }
                    _ => bail!(
                        Unsupported,
                        "a part carries x86-64 relocation type {r_type}, which \
                         this form binds nowhere"
                    ),
                }
            }
        }
    }

    // SAFETY: the span names the start of the mapping this call owns; the
    // code and the read-only data turn executable and stop being written.
    let protected = unsafe {
        ::libc::mprotect(
            base.as_ptr().cast::<c_void>(),
            executable,
            ::libc::PROT_READ | ::libc::PROT_EXEC,
        )
    };
    if protected != 0 {
        bail!(PermissionDenied, "this process turns no image executable")
    }

    let mut symbols = BTreeMap::new();
    for (name, &(part, section, value)) in &parts_read.globals {
        let Some(placed) = parts_read.placed[part].get(&section) else {
            continue;
        };
        let value = usize::try_from(value)
            .map_err(|_| error!(InvalidData, "a symbol value"))?;
        symbols.insert(name.clone(), origin + placed.offset + value);
    }
    Ok((symbols, Arc::new(mapping)))
}

/// Answers who one relocation of one part names.
fn named(
    parts: &Parts<'_>,
    part: usize,
    relocation: &Relocation,
) -> Result<Named> {
    match relocation.target() {
        RelocationTarget::Section(section) => {
            Ok(Named::Section(part, section.0))
        }
        RelocationTarget::Symbol(index) => {
            let symbol =
                parts.files[part].symbol_by_index(index).map_err(|error| {
                    error!(InvalidData, "a relocation symbol: {error}")
                })?;
            if symbol.is_local() {
                if symbol.kind() == SymbolKind::Section
                    && let SymbolSection::Section(section) = symbol.section()
                {
                    return Ok(Named::Section(part, section.0));
                }
                return Ok(Named::Local(part, index.0));
            }
            match symbol.name() {
                Ok(name) => Ok(Named::Global(String::from(name))),
                Err(error) => bail!(InvalidData, "a symbol name: {error}"),
            }
        }
        _ => bail!(Unsupported, "a part carries a relocation of no symbol"),
    }
}

/// Answers where one named symbol stands in this process.
fn address(parts: &Parts<'_>, origin: usize, named: &Named) -> Result<usize> {
    let defined = |part: usize, section: usize, value: u64| -> Result<usize> {
        let Some(placed) = parts.placed[part].get(&section) else {
            bail!(InvalidData, "a symbol stands in a section left unloaded")
        };
        let value = usize::try_from(value)
            .map_err(|_| error!(InvalidData, "a symbol value"))?;
        Ok(origin + placed.offset + value)
    };
    match named {
        Named::Section(part, section) => defined(*part, *section, 0),
        Named::Local(part, index) => {
            let symbol = parts.files[*part]
                .symbol_by_index(::object::SymbolIndex(*index))
                .map_err(|error| {
                    error!(InvalidData, "a local symbol: {error}")
                })?;
            match symbol.section() {
                SymbolSection::Section(section) => {
                    defined(*part, section.0, symbol.address())
                }
                SymbolSection::Absolute => usize::try_from(symbol.address())
                    .map_err(|_| error!(InvalidData, "an absolute symbol")),
                _ => bail!(InvalidData, "a local symbol stands nowhere"),
            }
        }
        Named::Global(name) => {
            if let Some(&(part, section, value)) = parts.globals.get(name) {
                return defined(part, section, value);
            }
            let Ok(text) = CString::new(name.as_bytes()) else {
                bail!(InvalidData, "a symbol name carries a zero byte")
            };
            // SAFETY: a lookup of a zero-terminated name in every object this
            // process has loaded.
            let found =
                unsafe { ::libc::dlsym(::libc::RTLD_DEFAULT, text.as_ptr()) };
            if found.is_null() {
                bail!(
                    NotFound,
                    "this process defines no {name}, which a part imports"
                )
            }
            Ok(found.addr())
        }
    }
}

/// Answers where one named symbol stands inside the image's thread-local
/// block, and nothing for a symbol that stands outside it.
fn thread_offset(parts: &Parts<'_>, named: &Named) -> Result<Option<usize>> {
    let within =
        |part: usize, section: usize, value: u64| -> Result<Option<usize>> {
            let Some(placed) = parts.threaded[part].get(&section) else {
                return Ok(None);
            };
            let value = usize::try_from(value)
                .map_err(|_| error!(InvalidData, "a symbol value"))?;
            Ok(Some(placed.offset + value))
        };
    match named {
        Named::Section(part, section) => within(*part, *section, 0),
        Named::Local(part, index) => {
            let symbol = parts.files[*part]
                .symbol_by_index(::object::SymbolIndex(*index))
                .map_err(|error| {
                    error!(InvalidData, "a local symbol: {error}")
                })?;
            match symbol.section() {
                SymbolSection::Section(section) => {
                    within(*part, section.0, symbol.address())
                }
                _ => Ok(None),
            }
        }
        Named::Global(name) => match parts.globals.get(name) {
            Some(&(part, section, value)) => within(part, section, value),
            None => Ok(None),
        },
    }
}

/// Writes `bytes` at `place` of the image.
fn write(image: &mut [u8], place: usize, bytes: &[u8]) -> Result<()> {
    let Some(into) = image.get_mut(place..place + bytes.len()) else {
        bail!(InvalidData, "a relocation lands past the image")
    };
    into.copy_from_slice(bytes);
    Ok(())
}

/// One general-dynamic thread-local sequence, and the slot it reads once it
/// is relaxed.
struct Relaxing<'a> {
    /// The image the sequence stands in.
    image: &'a mut [u8],
    /// Where the sequence's `R_X86_64_TLSGD` field stands in the image.
    place: usize,
    /// The address of the slot holding the symbol's offset from the thread
    /// pointer.
    slot: i64,
    /// Where the image stands in this process.
    origin: usize,
}

/// Relaxes one general-dynamic thread-local sequence into the initial-exec
/// one.
///
/// The sequence is `data16 lea rdi, [rip + x@tlsgd]` followed by
/// `data16 data16 rex.W call __tls_get_addr`, sixteen bytes that answer the
/// symbol's address in `rax`. The initial-exec sequence `mov rax, fs:[0]`
/// followed by `add rax, [rip + x@gottpoff]` answers the same address in the
/// same sixteen bytes, reading the symbol's offset from the thread pointer
/// out of its slot, so the call and its relocation stand unused.
fn relaxed(relaxing: Relaxing<'_>) -> Result<()> {
    let Relaxing {
        image,
        place,
        slot,
        origin,
    } = relaxing;
    let (Some(start), Some(end)) = (
        place.checked_sub(TLS_GD_LEAD.len()),
        place.checked_add(
            size_of::<u32>() + TLS_GD_CALL.len() + size_of::<u32>(),
        ),
    ) else {
        bail!(InvalidData, "a thread-local sequence lands past the image")
    };
    let Some(sequence) = image.get_mut(start..end) else {
        bail!(InvalidData, "a thread-local sequence lands past the image")
    };
    let call = TLS_GD_LEAD.len() + size_of::<u32>();
    if sequence[..TLS_GD_LEAD.len()] != TLS_GD_LEAD
        || sequence[call..call + TLS_GD_CALL.len()] != TLS_GD_CALL
    {
        bail!(
            Unsupported,
            "a TLSGD field stands outside the general-dynamic sequence"
        )
    }
    let displacement = sequence.len() - size_of::<u32>();
    let next = (origin + end).to_i64();
    sequence[..TLS_IE.len()].copy_from_slice(&TLS_IE);
    sequence[displacement..]
        .copy_from_slice(&self::narrow(slot - next)?.to_le_bytes());
    Ok(())
}

/// Answers a relocation value narrowed to the 32 bits its field holds.
fn narrow(value: i64) -> Result<i32> {
    i32::try_from(value)
        .map_err(|_| error!(InvalidData, "a relocation reaches past 32 bits"))
}

/// Answers the calling thread's thread pointer.
fn thread_pointer() -> usize {
    let pointer: usize;
    // SAFETY: the first word of the x86-64 thread control block holds the
    // thread pointer itself, and reading it changes nothing.
    unsafe {
        ::core::arch::asm!(
            "mov {}, fs:0",
            out(reg) pointer,
            options(nostack, readonly, preserves_flags)
        );
    }
    pointer
}
