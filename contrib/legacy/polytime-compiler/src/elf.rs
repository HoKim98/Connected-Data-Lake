extern crate alloc;

#[cfg(feature = "cranelift")]
use alloc::{vec, vec::Vec};

#[cfg(feature = "cranelift")]
use crate::target::NativeArchitecture;
use ::wasm_direct_core::primitive::{U64Primitive};

pub(crate) const ELF_HEADER_SIZE: usize = 64;
pub(crate) const SECTION_HEADER_SIZE: usize = 64;
pub(crate) const SYMBOL_SIZE: usize = 24;

/// Wraps relocation-free Cranelift code in a deterministic ELF64 object.
#[cfg(feature = "cranelift")]
pub fn object(architecture: NativeArchitecture, code: &[u8]) -> Vec<u8> {
    const SECTION_NAMES: &[u8] = b"\0.text\0.shstrtab\0.strtab\0.symtab\0";
    const SYMBOL_NAMES: &[u8] = b"\0polyasm_fn\0";
    let text = align(ELF_HEADER_SIZE, 16);
    let section_names = text + code.len();
    let symbol_names = section_names + SECTION_NAMES.len();
    let symbols = align(symbol_names + SYMBOL_NAMES.len(), 8);
    let sections = align(symbols + SYMBOL_SIZE * 2, 8);
    let mut output = vec![0; sections + SECTION_HEADER_SIZE * 5];
    output[text..text + code.len()].copy_from_slice(code);
    output[section_names..section_names + SECTION_NAMES.len()]
        .copy_from_slice(SECTION_NAMES);
    output[symbol_names..symbol_names + SYMBOL_NAMES.len()]
        .copy_from_slice(SYMBOL_NAMES);

    write_header(&mut output, machine(architecture), sections, 5, 2);
    write_function_symbol(&mut output, symbols, 1, 1, code.len());
    elf64_sections!(&mut output, sections;
        1 => (1, 1, 0x6, text, code.len(), 0, 0, 16, 0),
        2 => (7, 3, 0, section_names, SECTION_NAMES.len(), 0, 0, 1, 0),
        3 => (17, 3, 0, symbol_names, SYMBOL_NAMES.len(), 0, 0, 1, 0),
        4 => (25, 2, 0, symbols, SYMBOL_SIZE * 2, 3, 1, 8, SYMBOL_SIZE),
    );
    output
}

#[derive(Copy, Clone)]
pub(crate) struct Section {
    pub(crate) name: u32,
    pub(crate) ty: u32,
    pub(crate) flags: u64,
    pub(crate) offset: usize,
    pub(crate) size: usize,
    pub(crate) link: u32,
    pub(crate) info: u32,
    pub(crate) alignment: usize,
    pub(crate) entry_size: usize,
}

pub(crate) fn write_section(
    output: &mut [u8],
    offset: usize,
    section: Section,
) {
    let mut writer = Writer::new(output, offset);
    writer.u32(section.name);
    writer.u32(section.ty);
    writer.u64(section.flags);
    writer.u64(0);
    writer.u64(section.offset.to_u64());
    writer.u64(section.size.to_u64());
    writer.u32(section.link);
    writer.u32(section.info);
    writer.u64(section.alignment.to_u64());
    writer.u64(section.entry_size.to_u64());
}

#[inline]
pub(crate) const fn align(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

#[cfg(feature = "cranelift")]
const fn machine(architecture: NativeArchitecture) -> u16 {
    match architecture {
        NativeArchitecture::Aarch64 => 183,
        NativeArchitecture::Riscv64 => 243,
        NativeArchitecture::X86_64 => 62,
    }
}

pub(crate) struct Writer<'a> {
    bytes: &'a mut [u8],
    offset: usize,
}

macro_rules! integers {
    ($($name:ident($integer:ty)),+ $(,)?) => {
        $(
            fn $name(&mut self, value: $integer) {
                self.bytes(&value.to_le_bytes());
            }
        )+
    };
}

impl<'a> Writer<'a> {
    integers!(u16(u16), u32(u32), u64(u64));

    #[inline]
    pub(crate) const fn new(bytes: &'a mut [u8], offset: usize) -> Self {
        Self { bytes, offset }
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) {
        let end = self.offset + value.len();
        self.bytes[self.offset..end].copy_from_slice(value);
        self.offset = end;
    }
}

pub(crate) fn write_header(
    output: &mut [u8],
    machine: u16,
    sections: usize,
    section_count: u16,
    section_names_index: u16,
) {
    let mut header = Writer::new(output, 0);
    header.bytes(b"\x7fELF");
    header.bytes(&[2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    header.u16(1);
    header.u16(machine);
    header.u32(1);
    header.u64(0);
    header.u64(0);
    header.u64(sections.to_u64());
    header.u32(0);
    header.u16(ELF_HEADER_SIZE as u16);
    header.u16(0);
    header.u16(0);
    header.u16(SECTION_HEADER_SIZE as u16);
    header.u16(section_count);
    header.u16(section_names_index);
}

pub(crate) fn write_function_symbol(
    output: &mut [u8],
    symbols: usize,
    name: u32,
    section: u16,
    size: usize,
) {
    let mut symbol = Writer::new(output, symbols + SYMBOL_SIZE);
    symbol.u32(name);
    symbol.bytes(&[0x12, 0]);
    symbol.u16(section);
    symbol.u64(0);
    symbol.u64(size.to_u64());
}

macro_rules! elf64_sections {
    ($output:expr, $sections:expr;
        $($index:literal =>
            ($name:expr, $ty:expr, $flags:expr, $offset:expr, $size:expr,
             $link:expr, $info:expr, $alignment:expr, $entry_size:expr)),+
        $(,)?
    ) => {
        $(
            $crate::elf::write_section(
                $output,
                $sections + $crate::elf::SECTION_HEADER_SIZE * $index,
                $crate::elf::Section {
                    name: $name,
                    ty: $ty,
                    flags: $flags,
                    offset: $offset,
                    size: $size,
                    link: $link,
                    info: $info,
                    alignment: $alignment,
                    entry_size: $entry_size,
                },
            );
        )+
    };
}

pub(crate) use elf64_sections;

#[cfg(all(test, feature = "cranelift"))]
mod tests {
    use crate::{elf::object, target::NativeArchitecture};

    #[test]
    fn emits_all_elf64_machine_ids_and_symbol() {
        for (architecture, machine) in [
            (NativeArchitecture::Aarch64, 183_u16),
            (NativeArchitecture::Riscv64, 243),
            (NativeArchitecture::X86_64, 62),
        ] {
            let object = object(architecture, &[0xaa, 0xbb]);
            assert_eq!(&object[..4], b"\x7fELF");
            assert_eq!(u16::from_le_bytes([object[18], object[19]]), machine);
            assert!(object.windows(11).any(|name| name == b"polyasm_fn\0"));
        }
    }
}
