//! The objects of native code a frontend compiles for the host processor:
//! relocatable objects of the executable and linkable format of x86-64, whose
//! sections the process takes lie in one mapping, linked by the relocations
//! of the System V ABI.

use ::alloc::{collections::BTreeMap, vec, vec::Vec};

use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::{Error, bail, error},
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
};

use crate::{
    Code,
    consts::{
        ABSOLUTE, COUNT, EMPTY, ENDING, GLOBAL, HEADERS, RELOCATION,
        RELOCATIONS, SECTION, STUB, SYMBOL, SYMBOLS, TAKEN, UNWIND,
    },
};

/// One kind of relocation of the System V ABI of x86-64.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Relocation {
    /// The 64 bits of the address.
    Absolute,
    /// The 32 bits of the address less the place, its sign above them.
    Relative,
    /// The 32 bits of the address of a function less the place.
    Call,
    /// The 32 bits of the address, zero above them.
    Low,
    /// The 32 bits of the address, its sign above them.
    Signed,
    /// The 64 bits of the address less the place.
    Distance,
}

/// Reads the kind of a relocation from its number.
impl TryFrom<u32> for Relocation {
    type Error = Error;

    fn try_from(kind: u32) -> Result<Self> {
        Ok(match kind {
            1 => Self::Absolute,
            2 => Self::Relative,
            4 => Self::Call,
            10 => Self::Low,
            11 => Self::Signed,
            24 => Self::Distance,
            _ => bail!(Unsupported, "relocation {kind} lies outside x86-64"),
        })
    }
}

/// One section header.
#[derive(Copy, Clone, Debug)]
struct Section {
    kind: u32,
    flags: u64,
    offset: usize,
    size: usize,
    link: usize,
    info: usize,
    align: usize,
}

/// One object and the place of each section of it the process takes.
#[derive(Debug)]
struct Unit<'o> {
    object: &'o [u8],
    sections: Vec<Section>,
    places: Vec<Option<usize>>,
    symbols: Vec<Symbol<'o>>,
}

/// One symbol of an object: its name, the index of its section, its value,
/// and whether every object of the mapping reaches it.
#[derive(Copy, Clone, Debug)]
struct Symbol<'o> {
    name: &'o [u8],
    index: usize,
    value: u64,
    global: bool,
}

/// Lays each section of `objects` the process takes in one mapping, the
/// unwind tables of each object ending in a zero length, links every
/// relocation of those sections, each symbol an object leaves undefined
/// taking the global symbol of that name, maps the mapping executable, and
/// answers it, the addresses of the functions `e<k>` and `r<k>` of each of the
/// first `records` ordinals, zero where the objects hold none, and the address
/// of the unwind tables of each object. Each function of the C library the
/// objects call enters through a stub past the sections.
pub(crate) fn link(
    objects: &[Vec<u8>],
    records: usize,
) -> Result<(Code, Vec<[usize; 2]>, Vec<usize>)> {
    let mut length = 0;
    let units = objects.iter().map(|each| Unit::lay(each, &mut length));
    let units = units.collect::<Result<Vec<_>>>()?;
    let symbols = units.iter().map(|each| each.symbols.len()).sum::<usize>();
    let mut stub = length.next_multiple_of(16);
    let code = crate::fresh(stub + symbols * 16)?;
    let base = code.at.to_u64();
    let mut image = vec![0; code.length];
    let (mut defined, mut frames) = (BTreeMap::new(), Vec::new());
    for unit in &units {
        unit.copy(&mut image);
        let tables = unit.sections.iter().zip(&unit.places);
        let tables = tables.filter(|(each, _)| each.kind == UNWIND);
        frames.extend(tables.filter_map(|(_, &at)| Some(code.at + at?)));
        for each in unit.symbols.iter().filter(|each| each.global) {
            if let Some(address) = unit.address(each, base) {
                defined.insert(each.name, address);
            }
        }
    }
    for unit in &units {
        let mut addresses = Vec::with_capacity(unit.symbols.len());
        for each in &unit.symbols {
            let mut address = unit.address(each, base);
            if each.index == 0 {
                address = defined.get(each.name).copied();
            }
            if let (None, 0, Some(target)) =
                (address, each.index, self::external(each.name))
            {
                let (at, field) = (stub, stub + STUB.len());
                image[at..field].copy_from_slice(&STUB);
                image[field..field + 8].copy_from_slice(&target.to_le_bytes());
                (address, stub) = (Some(base + at.to_u64()), stub + 16);
            }
            addresses.push(address);
        }
        unit.relocate(&mut image, &addresses, base)?;
    }
    let mut entries = vec![[0; 2]; records];
    for (name, &address) in &defined {
        for (side, prefix) in [b"e", b"r"].into_iter().enumerate() {
            let ordinal = name.strip_prefix(prefix).and_then(self::ordinal);
            if let Some(entry) = ordinal.and_then(|k| entries.get_mut(k)) {
                entry[side] = address.to_usize();
            }
        }
    }
    Ok((crate::fill(code, &image)?, entries, frames))
}

impl<'o> Unit<'o> {
    /// Reads the sections and the symbols of `object` and places each section
    /// the process takes from `length` on, which moves past them.
    fn lay(object: &'o [u8], length: &mut usize) -> Result<Self> {
        let headers = self::number::<8>(object, HEADERS)?.to_usize();
        let count = self::number::<2>(object, COUNT)?.to_usize();
        let read = |k| Section::read(object, headers + k * SECTION);
        let sections = (0..count).map(read).collect::<Result<Vec<_>>>()?;
        let mut places = Vec::with_capacity(count);
        for each in &sections {
            let taken = each.flags & TAKEN != 0;
            let align = each.align.max(1);
            let place = taken.then(|| length.next_multiple_of(align));
            if let Some(place) = place {
                let ending = if each.kind == UNWIND { ENDING } else { 0 };
                *length = place + each.size + ending;
            }
            places.push(place);
        }
        let symbols = sections.iter().find(|each| each.kind == SYMBOLS);
        let Some(table) = symbols else {
            bail!(InvalidData, "the object holds zero symbols")
        };
        let names = sections.get(table.link).map_or(0, |each| each.offset);
        let symbols = (0..table.size / SYMBOL).map(|k| {
            let at = table.offset + k * SYMBOL;
            let name = self::number::<4>(object, at)?.to_usize();
            Ok(Symbol {
                name: self::name(object, names + name)?,
                index: self::number::<2>(object, at + 6)?.to_usize(),
                value: self::number::<8>(object, at + 8)?,
                global: self::number::<1>(object, at + 4)? >> 4 == GLOBAL,
            })
        });
        Ok(Self {
            object,
            symbols: symbols.collect::<Result<Vec<_>>>()?,
            sections,
            places,
        })
    }

    /// Copies each section the process takes into its place in `image`.
    fn copy(&self, image: &mut [u8]) {
        for (each, &place) in self.sections.iter().zip(&self.places) {
            let bytes = self.object.get(each.offset..each.offset + each.size);
            if let (Some(place), Some(bytes)) = (place, bytes)
                && each.kind != EMPTY
            {
                image[place..place + each.size].copy_from_slice(bytes);
            }
        }
    }

    /// Answers the address `symbol` holds in the mapping at `base`, where the
    /// object defines it.
    fn address(&self, symbol: &Symbol<'_>, base: u64) -> Option<u64> {
        match symbol.index {
            0 => None,
            ABSOLUTE => Some(symbol.value),
            index => {
                let place = self.places.get(index).copied().flatten()?;
                Some(base + place.to_u64() + symbol.value)
            }
        }
    }

    /// Links every relocation of the sections the process takes in `image`
    /// at `base`, the symbols at `addresses`.
    fn relocate(
        &self,
        image: &mut [u8],
        addresses: &[Option<u64>],
        base: u64,
    ) -> Result<()> {
        let object = self.object;
        for each in self.sections.iter().filter(|it| it.kind == RELOCATIONS) {
            let Some(&Some(target)) = self.places.get(each.info) else {
                continue;
            };
            for k in 0..each.size / RELOCATION {
                let at = each.offset + k * RELOCATION;
                let offset = self::number::<8>(object, at)?.to_usize();
                let info = self::number::<8>(object, at + 8)?;
                let addend = self::number::<8>(object, at + 16)?;
                let symbol = addresses.get((info >> 32).to_usize()).copied();
                let Some(Some(address)) = symbol else {
                    bail!(InvalidData, "relocation {k} names an absent symbol")
                };
                let place = target + offset;
                let value = address.wrapping_add(addend);
                let distance = value.wrapping_sub(base + place.to_u64());
                let narrow = |bits: u64| {
                    let narrow = i32::try_from(bits.cast_signed()).ok();
                    narrow.map(|each| each.to_le_bytes().to_vec())
                };
                let bytes = match Relocation::try_from(info.low_half())? {
                    Relocation::Absolute => Some(value.to_le_bytes().to_vec()),
                    Relocation::Distance => {
                        Some(distance.to_le_bytes().to_vec())
                    }
                    Relocation::Relative | Relocation::Call => narrow(distance),
                    Relocation::Signed => narrow(value),
                    Relocation::Low => {
                        let low = u32::try_from(value).ok();
                        low.map(|each| each.to_le_bytes().to_vec())
                    }
                };
                let span = bytes.as_ref().map_or(0, Vec::len);
                let field = image.get_mut(place..place + span);
                let (Some(bytes), Some(field)) = (bytes, field) else {
                    bail!(InvalidData, "relocation {k} passes its field")
                };
                field.copy_from_slice(&bytes);
            }
        }
        Ok(())
    }
}

impl Section {
    /// Reads the section header at `at` of `object`.
    fn read(object: &[u8], at: usize) -> Result<Self> {
        Ok(Self {
            kind: self::number::<4>(object, at + 4)?.low_half(),
            flags: self::number::<8>(object, at + 8)?,
            offset: self::number::<8>(object, at + 24)?.to_usize(),
            size: self::number::<8>(object, at + 32)?.to_usize(),
            link: self::number::<4>(object, at + 40)?.to_usize(),
            info: self::number::<4>(object, at + 44)?.to_usize(),
            align: self::number::<8>(object, at + 48)?.to_usize(),
        })
    }
}

/// Answers the little-endian number of `N` bytes at `at` of `object`.
fn number<const N: usize>(object: &[u8], at: usize) -> Result<u64> {
    let Some(bytes) = object.get(at..at + N) else {
        bail!(InvalidData, "the object ends ahead of byte {at}")
    };
    let mut word = [0; 8];
    word[..N].copy_from_slice(bytes);
    Ok(u64::from_le_bytes(word))
}

/// Answers the name at `at` of `object`, up to its zero byte.
fn name(object: &[u8], at: usize) -> Result<&[u8]> {
    let rest = object.get(at..);
    let name = rest.and_then(|rest| rest.split(|&each| each == 0).next());
    name.ok_or_else(|| error!(InvalidData, "a name lies past the object"))
}

/// Answers the ordinal the decimal digits `digits` spell.
fn ordinal(digits: &[u8]) -> Option<usize> {
    ::core::str::from_utf8(digits).ok()?.parse().ok()
}

/// Answers the address of the function of the C library `name` names, of the
/// three the code generation of LLVM calls for the moves of memory, `memset`
/// as the fill of the machine.
#[expect(
    clippy::as_conversions,
    reason = "`as` takes the address of a function"
)]
fn external(name: &[u8]) -> Option<u64> {
    let function = match name {
        b"memcpy" => ::libc::memcpy as *const (),
        b"memmove" => ::libc::memmove as *const (),
        b"memset" => crate::memory::set as *const (),
        _ => return None,
    };
    Some(function.expose_provenance().to_u64())
}
