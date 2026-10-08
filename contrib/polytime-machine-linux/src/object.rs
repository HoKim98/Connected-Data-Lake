//! The machine's ELF64 `EM_BPF` data-object profile.

use ::alloc::{vec, vec::Vec};
use ::wasm_direct_core::{
    error::bail,
    primitive::{BigPrimitive, Primitive},
    result::Result,
};

use crate::{
    LinkedData, LinkedProgram, MapValueRelocation, Program,
    consts::object::{ELF_HEADER, NAMES, SECTION_BYTES, SECTION_COUNT},
};

struct Section<'a> {
    bytes: &'a [u8],
    name: u32,
    kind: u32,
    flags: u64,
    link: u32,
    info: u32,
    alignment: usize,
    entry_bytes: u64,
}

pub(super) fn encode(program: &Program, data: &LinkedData) -> Vec<u8> {
    let mut instructions = program.instructions().to_vec();
    let mut relocations = Vec::with_capacity(data.relocations.len() * 16);
    for relocation in &data.relocations {
        instructions[relocation.instruction].immediate =
            relocation.data_offset.cast_signed();
        relocations.extend_from_slice(
            &(u64::from_usize(relocation.instruction) * 8).to_le_bytes(),
        );
        relocations.extend_from_slice(&0x1_0000_0001_u64.to_le_bytes());
    }
    let text: Vec<_> =
        instructions.iter().flat_map(|word| word.bytes()).collect();
    let mut symbols = [0_u8; 48];
    symbols[28] = 3; // STB_LOCAL | STT_SECTION
    symbols[30..32].copy_from_slice(&2_u16.to_le_bytes());
    let sections = [
        Section {
            bytes: &text,
            name: 1,
            kind: 1,
            flags: 6,
            link: 0,
            info: 0,
            alignment: 8,
            entry_bytes: 0,
        },
        Section {
            bytes: &data.bytes,
            name: 7,
            kind: 1,
            flags: 3,
            link: 0,
            info: 0,
            alignment: 8,
            entry_bytes: 0,
        },
        Section {
            bytes: &relocations,
            name: 13,
            kind: 9,
            flags: 0,
            link: 4,
            info: 1,
            alignment: 8,
            entry_bytes: 16,
        },
        Section {
            bytes: &symbols,
            name: 23,
            kind: 2,
            flags: 0,
            link: 5,
            info: 2,
            alignment: 8,
            entry_bytes: 24,
        },
        Section {
            bytes: b"\0",
            name: 31,
            kind: 3,
            flags: 0,
            link: 0,
            info: 0,
            alignment: 1,
            entry_bytes: 0,
        },
        Section {
            bytes: NAMES,
            name: 39,
            kind: 3,
            flags: 0,
            link: 0,
            info: 0,
            alignment: 1,
            entry_bytes: 0,
        },
    ];
    let mut image = vec![0_u8; ELF_HEADER];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    image[16..18].copy_from_slice(&1_u16.to_le_bytes()); // ET_REL
    image[18..20].copy_from_slice(&247_u16.to_le_bytes()); // EM_BPF
    image[20..24].copy_from_slice(&1_u32.to_le_bytes());
    for (field, value) in
        [(52, ELF_HEADER), (58, SECTION_BYTES), (60, SECTION_COUNT)]
    {
        let value = value.try_to_u16().unwrap_or(u16::MAX);
        image[field..field + 2].copy_from_slice(&value.to_le_bytes());
    }
    image[62..64].copy_from_slice(&6_u16.to_le_bytes());
    let mut headers = vec![0_u8; SECTION_BYTES];
    for section in sections {
        while !image.len().is_multiple_of(section.alignment) {
            image.push(0);
        }
        let mut header = [0_u8; SECTION_BYTES];
        header[0..4].copy_from_slice(&section.name.to_le_bytes());
        header[4..8].copy_from_slice(&section.kind.to_le_bytes());
        header[8..16].copy_from_slice(&section.flags.to_le_bytes());
        header[24..32]
            .copy_from_slice(&u64::from_usize(image.len()).to_le_bytes());
        header[32..40].copy_from_slice(
            &u64::from_usize(section.bytes.len()).to_le_bytes(),
        );
        header[40..44].copy_from_slice(&section.link.to_le_bytes());
        header[44..48].copy_from_slice(&section.info.to_le_bytes());
        header[48..56]
            .copy_from_slice(&u64::from_usize(section.alignment).to_le_bytes());
        header[56..64].copy_from_slice(&section.entry_bytes.to_le_bytes());
        headers.extend_from_slice(&header);
        image.extend_from_slice(section.bytes);
    }
    while !image.len().is_multiple_of(8) {
        image.push(0);
    }
    let section_offset = u64::from_usize(image.len());
    image[40..48].copy_from_slice(&section_offset.to_le_bytes());
    image.extend_from_slice(&headers);
    image
}

struct Field<'a> {
    bytes: &'a [u8],
    offset: usize,
}

fn unsigned(field: Field<'_>) -> Result<usize> {
    let value = field
        .bytes
        .get(field.offset..)
        .and_then(|tail| tail.get(..8))
        .and_then(|value| <[u8; 8]>::try_from(value).ok())
        .and_then(|value| usize::try_from(u64::from_le_bytes(value)).ok());
    let Some(value) = value else {
        bail!(
            InvalidData,
            "ELF field is truncated or outside the address domain"
        )
    };
    Ok(value)
}

struct Contents<'a> {
    image: &'a [u8],
    headers: &'a [u8],
    section: usize,
}

fn contents(request: Contents<'_>) -> Result<&[u8]> {
    let header = request.section * SECTION_BYTES;
    let offset = unsigned(Field {
        bytes: request.headers,
        offset: header + 24,
    })?;
    let size = unsigned(Field {
        bytes: request.headers,
        offset: header + 32,
    })?;
    let Some(bytes) = request
        .image
        .get(offset..)
        .and_then(|tail| tail.get(..size))
    else {
        bail!(InvalidData, "ELF section extends outside the artifact")
    };
    Ok(bytes)
}

pub(super) fn decode(image: &[u8]) -> Result<Program> {
    if image.get(..7) != Some(b"\x7fELF\x02\x01\x01") {
        bail!(
            InvalidData,
            "Linux linked artifacts require little-endian ELF64"
        )
    }
    let offset = unsigned(Field {
        bytes: image,
        offset: 40,
    })?;
    let Some(headers) = image
        .get(offset..)
        .and_then(|tail| tail.get(..SECTION_BYTES * SECTION_COUNT))
    else {
        bail!(InvalidData, "ELF section table is truncated")
    };
    let text = contents(Contents {
        image,
        headers,
        section: 1,
    })?;
    let bytes = contents(Contents {
        image,
        headers,
        section: 2,
    })?
    .to_vec();
    let relocation_bytes = contents(Contents {
        image,
        headers,
        section: 3,
    })?;
    if !relocation_bytes.len().is_multiple_of(16) {
        bail!(InvalidData, "ELF data relocation is incomplete")
    }
    let mut instructions = crate::program::decode_instructions(text)?;
    let mut relocations = Vec::with_capacity(relocation_bytes.len() / 16);
    for entry in relocation_bytes.as_chunks::<16>().0 {
        let offset = unsigned(Field {
            bytes: entry,
            offset: 0,
        })?;
        if !offset.is_multiple_of(8)
            || entry[8..] != 0x1_0000_0001_u64.to_le_bytes()
        {
            bail!(
                InvalidData,
                "ELF relocation must name .data with R_BPF_64_64"
            )
        }
        let instruction = offset / 8;
        let Some(word) = instructions.get_mut(instruction) else {
            bail!(InvalidData, "ELF relocation names an absent instruction")
        };
        let Ok(data_offset) = u32::try_from(word.immediate) else {
            bail!(InvalidData, "ELF data relocation has a negative addend")
        };
        word.immediate = 0;
        relocations.push(MapValueRelocation {
            instruction,
            data_offset,
        });
    }
    let program = Program::linked(LinkedProgram {
        instructions,
        data: LinkedData { bytes, relocations },
    })?;
    // The profile has one canonical section/symbol layout. Checking the whole
    // reconstruction also rejects overlaps, altered flags, ambiguous symbols,
    // nonzero padding, trailing bytes, and unsupported ELF sections.
    if program.encode() != image {
        bail!(
            InvalidData,
            "ELF artifact does not match the Linux data-object profile"
        )
    }
    Ok(program)
}
