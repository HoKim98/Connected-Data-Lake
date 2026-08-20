extern crate alloc;

use alloc::{vec, vec::Vec};

use super::EbpfProgramKind;

const ELF_HEADER_SIZE: usize = 64;
const SECTION_HEADER_SIZE: usize = 64;
const SYMBOL_SIZE: usize = 24;

/// Wraps a relocation-free eBPF stream in a loader-compatible ELF64 object.
pub(super) fn object(kind: EbpfProgramKind, code: &[u8]) -> Vec<u8> {
    let mut section_names = Vec::new();
    section_names.push(0);
    let program_name = name(
        &mut section_names,
        match kind {
            EbpfProgramKind::Ebpf => b"socket",
            EbpfProgramKind::Xdp => b"xdp",
        },
    );
    let license_name = name(&mut section_names, b"license");
    let btf_name = name(&mut section_names, b".BTF");
    let section_names_name = name(&mut section_names, b".shstrtab");
    let symbol_names_name = name(&mut section_names, b".strtab");
    let symbols_name = name(&mut section_names, b".symtab");

    const LICENSE: &[u8] = b"GPL\0";
    const SYMBOL_NAMES: &[u8] = b"\0polyasm_fn\0";
    let btf = btf();
    let program = align(ELF_HEADER_SIZE, 8);
    let license = program + code.len();
    let btf_offset = align(license + LICENSE.len(), 4);
    let section_names_offset = btf_offset + btf.len();
    let symbol_names = section_names_offset + section_names.len();
    let symbols = align(symbol_names + SYMBOL_NAMES.len(), 8);
    let sections = align(symbols + SYMBOL_SIZE * 2, 8);
    let mut output = vec![0; sections + SECTION_HEADER_SIZE * 7];
    output[program..program + code.len()].copy_from_slice(code);
    output[license..license + LICENSE.len()].copy_from_slice(LICENSE);
    output[btf_offset..btf_offset + btf.len()].copy_from_slice(&btf);
    output[section_names_offset..section_names_offset + section_names.len()]
        .copy_from_slice(&section_names);
    output[symbol_names..symbol_names + SYMBOL_NAMES.len()]
        .copy_from_slice(SYMBOL_NAMES);

    let mut header = Writer::new(&mut output, 0);
    header.bytes(b"\x7fELF");
    header.bytes(&[2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    header.u16(1);
    header.u16(247);
    header.u32(1);
    header.u64(0);
    header.u64(0);
    header.u64(sections as u64);
    header.u32(0);
    header.u16(ELF_HEADER_SIZE as u16);
    header.u16(0);
    header.u16(0);
    header.u16(SECTION_HEADER_SIZE as u16);
    header.u16(7);
    header.u16(4);

    let mut symbol = Writer::new(&mut output, symbols + SYMBOL_SIZE);
    symbol.u32(1);
    symbol.bytes(&[0x12, 0]);
    symbol.u16(1);
    symbol.u64(0);
    symbol.u64(code.len() as u64);

    macro_rules! section {
        ($index:literal, $name:expr, $ty:literal, $flags:literal,
            $offset:expr, $size:expr, $link:literal, $info:literal,
            $alignment:literal, $entry_size:expr) => {
            write_section(
                &mut output,
                sections + SECTION_HEADER_SIZE * $index,
                Section {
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
        };
    }

    section!(1, program_name, 1, 0x6, program, code.len(), 0, 0, 8, 8);
    section!(2, license_name, 1, 0x3, license, LICENSE.len(), 0, 0, 1, 0);
    section!(3, btf_name, 1, 0, btf_offset, btf.len(), 0, 0, 4, 0);
    section!(
        4,
        section_names_name,
        3,
        0,
        section_names_offset,
        section_names.len(),
        0,
        0,
        1,
        0
    );
    section!(
        5,
        symbol_names_name,
        3,
        0,
        symbol_names,
        SYMBOL_NAMES.len(),
        0,
        0,
        1,
        0
    );
    section!(
        6,
        symbols_name,
        2,
        0,
        symbols,
        SYMBOL_SIZE * 2,
        5,
        1,
        8,
        SYMBOL_SIZE
    );
    output
}

fn btf() -> Vec<u8> {
    const STRINGS: &[u8] = b"\0int\0polyasm_fn\0";
    const TYPE_BYTES: u32 = 40;
    let mut output =
        Vec::with_capacity(24 + TYPE_BYTES as usize + STRINGS.len());
    let mut writer = PushWriter(&mut output);
    writer.u16(0xeb9f);
    writer.bytes(&[1, 0]);
    writer.u32(24);
    writer.u32(0);
    writer.u32(TYPE_BYTES);
    writer.u32(TYPE_BYTES);
    writer.u32(STRINGS.len() as u32);

    writer.u32(1);
    writer.u32(1 << 24);
    writer.u32(4);
    writer.u32((1 << 24) | 32);
    writer.u32(0);
    writer.u32(13 << 24);
    writer.u32(1);
    writer.u32(5);
    writer.u32((12 << 24) | 1);
    writer.u32(2);
    writer.bytes(STRINGS);
    output
}

fn name(names: &mut Vec<u8>, value: &[u8]) -> u32 {
    let offset = names.len() as u32;
    names.extend_from_slice(value);
    names.push(0);
    offset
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

fn write_section(output: &mut [u8], offset: usize, section: Section) {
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

struct Writer<'a> {
    bytes: &'a mut [u8],
    offset: usize,
}

struct PushWriter<'a>(&'a mut Vec<u8>);

macro_rules! integers {
    ($writer:ident; $($name:ident($integer:ty)),+ $(,)?) => {
        impl $writer<'_> {
            $(
                fn $name(&mut self, value: $integer) {
                    self.bytes(&value.to_le_bytes());
                }
            )+
        }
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
}

impl PushWriter<'_> {
    #[inline]
    fn bytes(&mut self, value: &[u8]) {
        self.0.extend_from_slice(value);
    }
}

integers!(Writer; u16(u16), u32(u32), u64(u64));
integers!(PushWriter; u16(u16), u32(u32));

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::format;
    use std::{fs, process::Command, string::String};

    use super::{EbpfProgramKind, object};

    #[test]
    fn emits_btf_elf_for_both_program_kinds() {
        for (kind, section_name) in [
            (EbpfProgramKind::Ebpf, b"socket\0".as_slice()),
            (EbpfProgramKind::Xdp, b"xdp\0".as_slice()),
        ] {
            let object = object(
                kind,
                &[0xb7, 0, 0, 0, 2, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0],
            );
            assert_eq!(&object[..4], b"\x7fELF");
            assert_eq!(u16::from_le_bytes([object[18], object[19]]), 247);
            assert!(
                object
                    .windows(section_name.len())
                    .any(|value| value == section_name)
            );
            assert!(object.windows(4).any(|value| value == b"GPL\0"));
            validate_with_tools(kind, &object);
        }
    }

    fn validate_with_tools(kind: EbpfProgramKind, object: &[u8]) {
        let path = std::env::temp_dir()
            .join(format!("polyasm-ebpf-{}-{kind:?}.o", std::process::id()));
        let linked = std::env::temp_dir().join(format!(
            "polyasm-ebpf-linked-{}-{kind:?}.o",
            std::process::id()
        ));
        fs::write(&path, object).unwrap();
        for (tool, args) in [
            ("llvm-readelf", ["--all", path.to_str().unwrap()]),
            ("llvm-objdump", ["--disassemble", path.to_str().unwrap()]),
        ] {
            let Ok(output) = Command::new(tool).args(args).output() else {
                continue;
            };
            assert!(
                output.status.success(),
                "{tool} rejected eBPF ELF: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            match tool {
                "llvm-readelf" => {
                    assert!(stdout.contains(".BTF"));
                    assert!(stdout.contains(match kind {
                        EbpfProgramKind::Ebpf => "socket",
                        EbpfProgramKind::Xdp => "xdp",
                    }));
                }
                "llvm-objdump" => assert!(stdout.contains("exit")),
                _ => unreachable!(),
            }
        }
        if let Ok(output) = Command::new("bpftool")
            .args(["btf", "dump", "file", path.to_str().unwrap()])
            .output()
        {
            assert!(
                output.status.success(),
                "bpftool rejected BTF: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        if let Ok(output) = Command::new("bpftool")
            .args(["gen", "skeleton", path.to_str().unwrap()])
            .output()
        {
            assert!(
                output.status.success(),
                "libbpf could not generate a skeleton: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(!output.stdout.is_empty());
        }
        if let Ok(output) = Command::new("bpftool")
            .args([
                "gen",
                "object",
                linked.to_str().unwrap(),
                path.to_str().unwrap(),
            ])
            .output()
        {
            assert!(
                output.status.success(),
                "libbpf rejected eBPF ELF: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(linked.is_file());
            fs::remove_file(&linked).unwrap();
        }
        fs::remove_file(path).unwrap();
    }
}
