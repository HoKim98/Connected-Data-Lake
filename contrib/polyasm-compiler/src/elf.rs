extern crate alloc;

use alloc::{vec, vec::Vec};

use crate::target::NativeArchitecture;

const ELF_HEADER_SIZE: usize = 64;
const SECTION_HEADER_SIZE: usize = 64;
const SYMBOL_SIZE: usize = 24;

/// Wraps relocation-free Cranelift code in a deterministic ELF64 object.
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

    let mut header = Writer::new(&mut output, 0);
    header.bytes(b"\x7fELF");
    header.bytes(&[2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    header.u16(1);
    header.u16(machine(architecture));
    header.u32(1);
    header.u64(0);
    header.u64(0);
    header.u64(sections as u64);
    header.u32(0);
    header.u16(ELF_HEADER_SIZE as u16);
    header.u16(0);
    header.u16(0);
    header.u16(SECTION_HEADER_SIZE as u16);
    header.u16(5);
    header.u16(2);

    let mut symbol = Writer::new(&mut output, symbols + SYMBOL_SIZE);
    symbol.u32(1);
    symbol.bytes(&[0x12, 0]);
    symbol.u16(1);
    symbol.u64(0);
    symbol.u64(code.len() as u64);

    section(
        &mut output,
        sections + SECTION_HEADER_SIZE,
        Section {
            name: 1,
            ty: 1,
            flags: 0x6,
            offset: text,
            size: code.len(),
            link: 0,
            info: 0,
            alignment: 16,
            entry_size: 0,
        },
    );
    section(
        &mut output,
        sections + SECTION_HEADER_SIZE * 2,
        Section {
            name: 7,
            ty: 3,
            flags: 0,
            offset: section_names,
            size: SECTION_NAMES.len(),
            link: 0,
            info: 0,
            alignment: 1,
            entry_size: 0,
        },
    );
    section(
        &mut output,
        sections + SECTION_HEADER_SIZE * 3,
        Section {
            name: 17,
            ty: 3,
            flags: 0,
            offset: symbol_names,
            size: SYMBOL_NAMES.len(),
            link: 0,
            info: 0,
            alignment: 1,
            entry_size: 0,
        },
    );
    section(
        &mut output,
        sections + SECTION_HEADER_SIZE * 4,
        Section {
            name: 25,
            ty: 2,
            flags: 0,
            offset: symbols,
            size: SYMBOL_SIZE * 2,
            link: 3,
            info: 1,
            alignment: 8,
            entry_size: SYMBOL_SIZE,
        },
    );
    output
}

#[derive(Copy, Clone)]
struct Section {
    name: u32,
    ty: u32,
    flags: u64,
    offset: usize,
    size: usize,
    link: u32,
    info: u32,
    alignment: usize,
    entry_size: usize,
}

fn section(output: &mut [u8], offset: usize, section: Section) {
    let mut writer = Writer::new(output, offset);
    writer.u32(section.name);
    writer.u32(section.ty);
    writer.u64(section.flags);
    writer.u64(0);
    writer.u64(section.offset as u64);
    writer.u64(section.size as u64);
    writer.u32(section.link);
    writer.u32(section.info);
    writer.u64(section.alignment as u64);
    writer.u64(section.entry_size as u64);
}

#[inline]
const fn align(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

const fn machine(architecture: NativeArchitecture) -> u16 {
    match architecture {
        NativeArchitecture::Aarch64 => 183,
        NativeArchitecture::Riscv64 => 243,
        NativeArchitecture::X86_64 => 62,
    }
}

struct Writer<'a> {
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
    #[inline]
    const fn new(bytes: &'a mut [u8], offset: usize) -> Self {
        Self { bytes, offset }
    }

    fn bytes(&mut self, value: &[u8]) {
        let end = self.offset + value.len();
        self.bytes[self.offset..end].copy_from_slice(value);
        self.offset = end;
    }

    integers!(u16(u16), u32(u32), u64(u64));
}

#[cfg(test)]
mod tests {
    use super::object;
    use crate::target::NativeArchitecture;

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
