//! Relocatable eBPF objects linked into a caller-owned instruction arena.
//!
//! Every integer is decoded as little endian. Sections and symbol tables are
//! borrowed from the object; no allocation, host pointer relocation, external
//! loader or interpreter is involved.

use ::polytime_machine_ebpf::Insn;
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{BigPrimitive, ShortPrimitive, SignedPrimitive},
};

use crate::{Result, consts::SECTION_LIMIT};

/// A name in the host's explicitly selected eBPF helper namespace.
pub struct HelperSymbol<'a> {
    /// The undefined ELF symbol spelling.
    pub name: &'a str,
    /// The helper ordinal the host dispatcher accepts.
    pub ordinal: u32,
}

/// A named ELF object placed in the guest address space by the caller.
pub struct DataSymbol<'a> {
    /// The data section containing the symbol.
    pub section: &'a str,
    /// The ELF symbol spelling.
    pub name: &'a str,
    /// Its guest address, apart from every native pointer.
    pub address: u64,
}

/// All external choices needed to link one eBPF ELF object.
pub struct Elf<'a> {
    /// The complete ELF64 little-endian relocatable object.
    pub bytes: &'a [u8],
    /// The entry function, or the first instruction of `.text`.
    pub entry: Option<&'a str>,
    /// Resolutions for undefined helper function symbols.
    pub helpers: &'a [HelperSymbol<'a>],
    /// Resolutions for guest data objects.
    pub data: &'a [DataSymbol<'a>],
}

#[derive(Copy, Clone, Default)]
struct Section<'a> {
    name: usize,
    kind: u32,
    flags: u64,
    bytes: &'a [u8],
    link: usize,
    info: usize,
    entry_bytes: usize,
    first: usize,
}

impl Section<'_> {
    fn executable(self) -> bool {
        self.kind == 1 && self.flags & 6 == 6
    }
}

#[derive(Copy, Clone)]
struct Symbol {
    name: usize,
    kind: u8,
    section: usize,
    value: usize,
    bytes: usize,
}

impl Symbol {
    fn read(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            name: u32::from_le_bytes(field::<4>(Field { bytes, offset: 0 })?)
                .to_usize(),
            kind: field::<1>(Field { bytes, offset: 4 })?[0] & 15,
            section: usize::from(u16::from_le_bytes(field::<2>(Field {
                bytes,
                offset: 6,
            })?)),
            value: index(u64::from_le_bytes(field::<8>(Field {
                bytes,
                offset: 8,
            })?))?,
            bytes: index(u64::from_le_bytes(field::<8>(Field {
                bytes,
                offset: 16,
            })?))?,
        })
    }
}

/// Moving the entry function first preserves every other instruction's order.
#[derive(Copy, Clone)]
struct Entry {
    first: usize,
    words: usize,
}

impl Entry {
    fn landed(self, original: usize) -> usize {
        if original < self.first {
            original + self.words
        } else if original < self.first + self.words {
            original - self.first
        } else {
            original
        }
    }
}

impl Elf<'_> {
    /// Resolves the object into the supplied arena and returns its written
    /// part.
    ///
    /// The returned program begins at the selected function. Local call
    /// displacements, including calls without ELF relocations, are recomputed
    /// after entry placement. A failed link leaves the machine records
    /// untouched.
    pub fn link(self, output: &mut [Insn]) -> Result<&[Insn]> {
        let header = span(Span {
            bytes: self.bytes,
            offset: 0,
            length: 64,
        })?;
        if header[..8] != [0x7f, b'E', b'L', b'F', 2, 1, 1, 0] {
            bail!(
                InvalidData,
                "expected ELF64 little-endian System V version one"
            )
        }
        if u16::from_le_bytes(field::<2>(Field {
            bytes: header,
            offset: 16,
        })?) != 1
            || !matches!(
                u16::from_le_bytes(field::<2>(Field {
                    bytes: header,
                    offset: 18
                })?),
                0 | 247
            )
            || u16::from_le_bytes(field::<2>(Field {
                bytes: header,
                offset: 52,
            })?) != 64
            || u16::from_le_bytes(field::<2>(Field {
                bytes: header,
                offset: 58,
            })?) != 64
        {
            bail!(
                InvalidData,
                "expected a relocatable eBPF object with ELF64 headers"
            )
        }
        let count = usize::from(u16::from_le_bytes(field::<2>(Field {
            bytes: header,
            offset: 60,
        })?));
        if count == 0 || count > SECTION_LIMIT {
            bail!(
                InvalidData,
                "the ELF section count exceeds the loader's arena"
            )
        }
        let section_offset = index(u64::from_le_bytes(field::<8>(Field {
            bytes: header,
            offset: 40,
        })?))?;
        let table = span(Span {
            bytes: self.bytes,
            offset: section_offset,
            length: count * 64,
        })?;
        let mut sections = [Section::default(); SECTION_LIMIT];
        let mut written = 0_usize;
        for (section, header) in
            sections.iter_mut().zip(table.as_chunks::<64>().0.iter())
        {
            let kind = u32::from_le_bytes(field::<4>(Field {
                bytes: header,
                offset: 4,
            })?);
            let length = index(u64::from_le_bytes(field::<8>(Field {
                bytes: header,
                offset: 32,
            })?))?;
            let offset = index(u64::from_le_bytes(field::<8>(Field {
                bytes: header,
                offset: 24,
            })?))?;
            *section = Section {
                name: u32::from_le_bytes(field::<4>(Field {
                    bytes: header,
                    offset: 0,
                })?)
                .to_usize(),
                kind,
                flags: u64::from_le_bytes(field::<8>(Field {
                    bytes: header,
                    offset: 8,
                })?),
                bytes: if kind == 8 {
                    &[]
                } else {
                    span(Span {
                        bytes: self.bytes,
                        offset,
                        length,
                    })?
                },
                link: u32::from_le_bytes(field::<4>(Field {
                    bytes: header,
                    offset: 40,
                })?)
                .to_usize(),
                info: u32::from_le_bytes(field::<4>(Field {
                    bytes: header,
                    offset: 44,
                })?)
                .to_usize(),
                entry_bytes: index(u64::from_le_bytes(field::<8>(Field {
                    bytes: header,
                    offset: 56,
                })?))?,
                first: written,
            };
            if section.executable() {
                if !length.is_multiple_of(8) {
                    bail!(
                        InvalidData,
                        "an executable section ends inside an instruction"
                    )
                }
                written = written.checked_add(length / 8).ok_or_else(|| {
                    error!(InvalidData, "ELF instruction count overflows")
                })?;
            }
        }
        let sections = &sections[..count];
        let names = sections
            .get(usize::from(u16::from_le_bytes(field::<2>(Field {
                bytes: header,
                offset: 62,
            })?)))
            .filter(|section| section.kind == 3)
            .ok_or_else(|| {
                error!(
                    InvalidData,
                    "ELF section names point outside every string table"
                )
            })?;
        for section in sections {
            name(Name {
                bytes: names.bytes,
                offset: section.name,
            })?;
            if section.kind == 2 {
                if section.entry_bytes != 24
                    || !section.bytes.len().is_multiple_of(24)
                {
                    bail!(
                        InvalidData,
                        "a symbol table has an invalid entry size"
                    )
                }
                let strings = sections
                    .get(section.link)
                    .filter(|section| section.kind == 3)
                    .ok_or_else(|| {
                        error!(
                            InvalidData,
                            "a symbol table has an invalid string table"
                        )
                    })?;
                for bytes in section.bytes.as_chunks::<24>().0.iter() {
                    let symbol = Symbol::read(bytes)?;
                    name(Name {
                        bytes: strings.bytes,
                        offset: symbol.name,
                    })?;
                    if symbol.section != 0 && symbol.section < 0xff00 {
                        let target =
                            sections.get(symbol.section).ok_or_else(|| {
                                error!(
                                    InvalidData,
                                    "an ELF symbol names an invalid section"
                                )
                            })?;
                        span(Span {
                            bytes: target.bytes,
                            offset: symbol.value,
                            length: symbol.bytes,
                        })?;
                    }
                }
            }
        }
        if written == 0 {
            bail!(
                InvalidData,
                "the ELF object contains no executable instructions"
            )
        }
        let output = output.get_mut(..written).ok_or_else(|| {
            error!(
                OutOfMemory,
                "the linked object exceeds the instruction arena"
            )
        })?;
        let mut entry = None;
        if let Some(requested) = self.entry {
            for table in sections.iter().filter(|section| section.kind == 2) {
                let strings = sections[table.link].bytes;
                for bytes in table.bytes.as_chunks::<24>().0.iter() {
                    let symbol = Symbol::read(bytes)?;
                    if symbol.kind != 2
                        || name(Name {
                            bytes: strings,
                            offset: symbol.name,
                        })? != requested.as_bytes()
                    {
                        continue;
                    }
                    let target = sections
                        .get(symbol.section)
                        .filter(|section| section.executable())
                        .ok_or_else(|| {
                            error!(
                                InvalidData,
                                "the entry function lies outside an executable section"
                            )
                        })?;
                    if entry.is_some()
                        || symbol.bytes == 0
                        || !symbol.value.is_multiple_of(8)
                        || !symbol.bytes.is_multiple_of(8)
                    {
                        bail!(
                            InvalidData,
                            "the entry function is ambiguous or has invalid instruction boundaries"
                        )
                    }
                    entry = Some(Entry {
                        first: target.first + symbol.value / 8,
                        words: symbol.bytes / 8,
                    });
                }
            }
        } else {
            for section in
                sections.iter().filter(|section| section.executable())
            {
                if name(Name {
                    bytes: names.bytes,
                    offset: section.name,
                })? == b".text"
                    && !section.bytes.is_empty()
                {
                    if entry.is_some() {
                        bail!(
                            InvalidData,
                            "the ELF object contains more than one .text entry"
                        )
                    }
                    entry = Some(Entry {
                        first: section.first,
                        words: section.bytes.len() / 8,
                    });
                }
            }
        }
        let entry = entry.ok_or_else(|| {
            error!(NotFound, "the ELF entry function is missing")
        })?;
        for (section_index, section) in sections
            .iter()
            .enumerate()
            .filter(|(_, section)| section.executable())
        {
            for (offset, bytes) in
                section.bytes.as_chunks::<8>().0.iter().enumerate()
            {
                let mut instruction = Insn::from_bytes(*bytes);
                let original = section.first + offset;
                let landed = entry.landed(original);
                if instruction.opcode == 0x85 && instruction.source() == 1 {
                    let target = i64::try_from(offset)
                        .ok()
                        .and_then(|offset| {
                            offset.checked_add(
                                i64::from(instruction.immediate) + 1,
                            )
                        })
                        .and_then(|target| usize::try_from(target).ok());
                    let relocated = sections
                        .iter()
                        .filter(|relocation| {
                            relocation.kind == 9
                                && relocation.info == section_index
                        })
                        .any(|relocation| {
                            relocation.bytes.as_chunks::<16>().0.iter().any(
                                |bytes| {
                                    u64::from_le_bytes(
                                        bytes[..8]
                                            .try_into()
                                            .unwrap_or_default(),
                                    ) == u64::from_usize(offset * 8)
                                },
                            )
                        });
                    if relocated {
                        // The relocation pass resolves this call's section.
                    } else if let Some(target) = target
                        .filter(|target| *target < section.bytes.len() / 8)
                    {
                        instruction.immediate = displacement(Displacement {
                            target: entry.landed(section.first + target),
                            source: landed,
                        })?;
                    } else {
                        bail!(
                            InvalidData,
                            "an unrelocated local call leaves its original section"
                        )
                    }
                }
                output[landed] = instruction;
            }
        }
        for relocation_section in sections
            .iter()
            .filter(|section| matches!(section.kind, 4 | 9))
        {
            let target =
                sections.get(relocation_section.info).ok_or_else(|| {
                    error!(
                        InvalidData,
                        "a relocation names an invalid target section"
                    )
                })?;
            if !target.executable() {
                continue;
            }
            if relocation_section.kind != 9
                || relocation_section.entry_bytes != 16
                || !relocation_section.bytes.len().is_multiple_of(16)
            {
                bail!(
                    InvalidData,
                    "executable eBPF relocations must be ELF64 REL entries"
                )
            }
            let symbols = sections
                .get(relocation_section.link)
                .filter(|section| section.kind == 2)
                .ok_or_else(|| {
                    error!(
                        InvalidData,
                        "a relocation names an invalid symbol table"
                    )
                })?;
            let strings = sections[symbols.link].bytes;
            for relocation in
                relocation_section.bytes.as_chunks::<16>().0.iter()
            {
                let offset = index(u64::from_le_bytes(field::<8>(Field {
                    bytes: relocation,
                    offset: 0,
                })?))?;
                if !offset.is_multiple_of(8) || offset >= target.bytes.len() {
                    bail!(
                        InvalidData,
                        "a relocation names a byte outside every instruction"
                    )
                }
                let information = u64::from_le_bytes(field::<8>(Field {
                    bytes: relocation,
                    offset: 8,
                })?);
                let symbol_index = index(information >> 32)?;
                let symbol_bytes =
                    symbol_index.checked_mul(24).ok_or_else(|| {
                        error!(
                            InvalidData,
                            "a relocation symbol offset overflows"
                        )
                    })?;
                let symbol = Symbol::read(span(Span {
                    bytes: symbols.bytes,
                    offset: symbol_bytes,
                    length: 24,
                })?)?;
                let symbol_name = name(Name {
                    bytes: strings,
                    offset: symbol.name,
                })?;
                let source = entry.landed(target.first + offset / 8);
                match u32::from_le_bytes(field::<4>(Field {
                    bytes: relocation,
                    offset: 8,
                })?) {
                    2 | 10 => {
                        let instruction = &mut output[source];
                        if instruction.opcode != 0x85 {
                            bail!(
                                InvalidData,
                                "a call relocation targets another instruction"
                            )
                        }
                        if symbol.section == 0 {
                            if instruction.source() != 0 {
                                bail!(
                                    InvalidData,
                                    "an undefined helper symbol is encoded as a local call"
                                )
                            }
                            let ordinal = self
                                .helpers
                                .iter()
                                .find(|helper| {
                                    helper.name.as_bytes() == symbol_name
                                })
                                .ok_or_else(|| {
                                    error!(
                                        NotFound,
                                        "an ELF helper symbol is unresolved"
                                    )
                                })?
                                .ordinal;
                            instruction.immediate = i32::try_from(ordinal).map_err(|_| error!(InvalidData, "the helper ordinal exceeds its immediate"))?;
                        } else {
                            let destination = sections.get(symbol.section).filter(|section| section.executable())
                                .ok_or_else(|| error!(InvalidData, "a local call names a non-executable section"))?;
                            let original =
                                Insn::from_bytes(field::<8>(Field {
                                    bytes: target.bytes,
                                    offset,
                                })?);
                            let addend =
                                (i64::from(original.immediate) + 1) * 8;
                            let resolved = i64::try_from(symbol.value).ok().and_then(|value| value.checked_add(addend))
                                .and_then(|value| usize::try_from(value).ok())
                                .filter(|value| value.is_multiple_of(8) && *value < destination.bytes.len())
                                .ok_or_else(|| error!(InvalidData, "a relocated local call leaves its section"))?;
                            if instruction.source() != 1 {
                                bail!(
                                    InvalidData,
                                    "a defined function call lacks the local-call source"
                                )
                            }
                            instruction.immediate =
                                displacement(Displacement {
                                    target: entry.landed(
                                        destination.first + resolved / 8,
                                    ),
                                    source,
                                })?;
                        }
                    }
                    1 => {
                        let destination = sections.get(symbol.section).filter(|section| section.kind == 1 && section.flags & 6 == 2)
                            .ok_or_else(|| error!(InvalidData, "a data relocation names no allocated data section"))?;
                        let original = Insn::from_bytes(field::<8>(Field {
                            bytes: target.bytes,
                            offset,
                        })?);
                        if original.opcode != 0x18
                            || offset
                                .checked_add(16)
                                .is_none_or(|end| end > target.bytes.len())
                        {
                            bail!(
                                InvalidData,
                                "a data relocation needs a complete wide immediate"
                            )
                        }
                        let addend = if symbol.kind == 3 {
                            u64::from(original.immediate.to_unsigned())
                        } else {
                            0
                        };
                        let bound = symbol
                            .value
                            .checked_add(index(addend)?)
                            .and_then(|value| value.checked_add(symbol.bytes))
                            .ok_or_else(|| {
                                error!(
                                    InvalidData,
                                    "the data relocation overflows its section"
                                )
                            })?;
                        if bound > destination.bytes.len() {
                            bail!(
                                InvalidData,
                                "the data relocation leaves its section"
                            )
                        }
                        let section_name = name(Name {
                            bytes: names.bytes,
                            offset: destination.name,
                        })?;
                        let binding = self
                            .data
                            .iter()
                            .find(|binding| {
                                binding.name.as_bytes() == symbol_name
                                    && binding.section.as_bytes()
                                        == section_name
                            })
                            .ok_or_else(|| {
                                error!(
                                    NotFound,
                                    "an ELF data symbol has no guest address"
                                )
                            })?;
                        let address = binding
                            .address
                            .checked_add(addend)
                            .ok_or_else(|| {
                                error!(
                                    InvalidData,
                                    "the relocated guest address overflows"
                                )
                            })?;
                        let continuation =
                            entry.landed(target.first + offset / 8 + 1);
                        let encoded_address = address.to_le_bytes();
                        let halves = encoded_address.as_chunks::<4>().0;
                        output[source].immediate =
                            i32::from_le_bytes(halves[0]);
                        output[continuation].immediate =
                            i32::from_le_bytes(halves[1]);
                    }
                    _ => bail!(
                        InvalidData,
                        "the executable ELF relocation type lies outside the supported set"
                    ),
                }
            }
        }
        Ok(output)
    }
}

struct Displacement {
    target: usize,
    source: usize,
}

fn displacement(position: Displacement) -> Result<i32> {
    let distance = i64::try_from(position.target).ok().and_then(|target| {
        i64::try_from(position.source)
            .ok()
            .and_then(|source| target.checked_sub(source)?.checked_sub(1))
    });
    distance
        .and_then(|distance| i32::try_from(distance).ok())
        .ok_or_else(|| {
            error!(InvalidData, "a linked call exceeds its signed displacement")
        })
}

struct Span<'a> {
    bytes: &'a [u8],
    offset: usize,
    length: usize,
}

fn span(value: Span<'_>) -> Result<&[u8]> {
    value
        .offset
        .checked_add(value.length)
        .and_then(|end| value.bytes.get(value.offset..end))
        .ok_or_else(|| error!(InvalidData, "an ELF range exceeds the object"))
}

struct Field<'a> {
    bytes: &'a [u8],
    offset: usize,
}

fn field<const BYTES: usize>(value: Field<'_>) -> Result<[u8; BYTES]> {
    span(Span {
        bytes: value.bytes,
        offset: value.offset,
        length: BYTES,
    })?
    .try_into()
    .map_err(|_| error!(InvalidData, "an ELF integer is truncated"))
}

fn index(value: u64) -> Result<usize> {
    usize::try_from(value).map_err(|_| {
        error!(InvalidData, "an ELF integer exceeds the host address width")
    })
}

struct Name<'a> {
    bytes: &'a [u8],
    offset: usize,
}

fn name(value: Name<'_>) -> Result<&[u8]> {
    value
        .bytes
        .get(value.offset..)
        .and_then(|bytes| {
            bytes
                .iter()
                .position(|byte| *byte == 0)
                .map(|end| &bytes[..end])
        })
        .ok_or_else(|| {
            error!(InvalidData, "an ELF string has no terminating zero")
        })
}
