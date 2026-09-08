//! Data ownership is preserved before any operating-system resource exists.

use ::polytime_machine_linux::{
    Insn, LinkedData, LinkedProgram, MapValueRelocation, Program,
};

fn image() -> LinkedProgram {
    LinkedProgram {
        instructions: vec![
            Insn {
                opcode: 0x18,
                registers: 1,
                offset: 0,
                immediate: 0,
            },
            Insn::EMPTY,
            Insn {
                opcode: 0x61,
                registers: 0x10,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x95,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
        ],
        data: LinkedData {
            bytes: vec![0xa5; 17],
            relocations: vec![MapValueRelocation {
                instruction: 0,
                data_offset: 8,
            }],
        },
    }
}

#[test]
fn data_artifact_owns_and_round_trips_every_byte_and_site() {
    for length in [1, 7, 8, 9, 17, 256, 65536] {
        for offset in [0, length - 1] {
            let mut request = image();
            request.data.bytes = (0..length).map(|index| index as u8).collect();
            request.data.relocations[0].data_offset = offset as u32;
            let program = Program::linked(request).expect("valid owned data");
            let encoded = program.encode();
            assert_eq!(&encoded[..7], b"\x7fELF\x02\x01\x01");
            assert_eq!(Program::decode(&encoded).unwrap(), program);
            assert_eq!(program.instructions()[0].immediate, 0);
            assert_eq!(program.instructions()[1], Insn::EMPTY);
        }
    }
}

#[test]
fn data_artifact_is_a_real_elf64_bpf_relocatable_object() {
    let program = Program::linked(image()).unwrap();
    let path = ::std::env::temp_dir()
        .join(format!("polytime-linux-data-{}.o", ::std::process::id()));
    ::std::fs::write(&path, program.encode()).unwrap();
    let output = ::std::process::Command::new("readelf")
        .args(["-h", "-S", "-r", "-s"])
        .arg(&path)
        .output()
        .expect("readelf inspects the independently encoded ELF");
    ::std::fs::remove_file(&path).unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("REL (Relocatable file)"));
    assert!(text.contains("Linux BPF"));
    assert!(text.contains("R_BPF_64_64"), "{text}");
    assert!(text.contains(".data"));
    assert!(text.contains(".rel.text"));
}

#[test]
fn raw_images_remain_exact_eight_byte_words_and_reject_external_bindings() {
    let words = vec![
        Insn {
            opcode: 0xb7,
            immediate: 42,
            ..Insn::EMPTY
        },
        Insn {
            opcode: 0x95,
            ..Insn::EMPTY
        },
    ];
    let program = Program::from_instructions(words.clone()).unwrap();
    assert_eq!(
        program.encode(),
        words.iter().flat_map(Insn::bytes).collect::<Vec<_>>()
    );
    assert_eq!(Program::decode(&program.encode()).unwrap(), program);
    for pseudo in 1..=15 {
        let mut request = image();
        request.instructions[0].registers |= pseudo << 4;
        assert!(
            Program::from_instructions(request.instructions.clone()).is_err()
        );
        assert!(Program::linked(request).is_err());
    }
}

#[test]
fn invalid_or_ambiguous_data_sites_are_refused_before_loading() {
    for instruction in [1, 2, 3, 4, usize::MAX] {
        let mut request = image();
        request.data.relocations[0].instruction = instruction;
        assert!(Program::linked(request).is_err());
    }
    for offset in [17, 18, i32::MAX as u32, u32::MAX] {
        let mut request = image();
        request.data.relocations[0].data_offset = offset;
        assert!(Program::linked(request).is_err());
    }
    let mut request = image();
    request.data.bytes.clear();
    assert!(Program::linked(request).is_err());
    let mut request = image();
    request.data.relocations.push(request.data.relocations[0]);
    assert!(Program::linked(request).is_err());
}

#[test]
fn polluted_native_pairs_are_refused_in_each_field() {
    for field in 0..8 {
        let mut request = image();
        match field {
            0 => request.instructions[0].opcode = 0xb7,
            1 => request.instructions[0].registers = 10,
            2 => request.instructions[0].offset = 1,
            3 => request.instructions[0].immediate = 5,
            4 => request.instructions[1].opcode = 0xb7,
            5 => request.instructions[1].registers = 1,
            6 => request.instructions[1].offset = 1,
            7 => request.instructions[1].immediate = 5,
            _ => unreachable!(),
        }
        assert!(Program::linked(request).is_err());
    }
    let mut request = image();
    request.instructions.truncate(1);
    assert!(Program::linked(request).is_err());
}

#[test]
fn truncated_polluted_and_overlapping_elf_metadata_is_refused() {
    let program = Program::linked(image()).unwrap();
    let encoded = program.encode();
    for length in 0..encoded.len() {
        assert!(
            Program::decode(&encoded[..length]).is_err(),
            "prefix {length}"
        );
    }
    let headers =
        u64::from_le_bytes(encoded[40..48].try_into().unwrap()) as usize;
    for offset in (4..64).chain(headers..encoded.len()) {
        let mut polluted = encoded.clone();
        polluted[offset] ^= 0x80;
        assert!(
            Program::decode(&polluted).is_err(),
            "metadata byte {offset}"
        );
    }
    let mut polluted = encoded.clone();
    polluted.extend_from_slice(&[0; 8]);
    assert!(Program::decode(&polluted).is_err());
    let relocation_offset = u64::from_le_bytes(
        encoded[headers + 3 * 64 + 24..headers + 3 * 64 + 32]
            .try_into()
            .unwrap(),
    ) as usize;
    for offset in relocation_offset..relocation_offset + 16 {
        let mut polluted = encoded.clone();
        polluted[offset] ^= 0x80;
        assert!(Program::decode(&polluted).is_err());
    }
}

#[test]
fn multiple_sites_share_one_owned_allocation_without_aliasing_artifacts() {
    let mut request = image();
    request
        .instructions
        .splice(2..2, [request.instructions[0], Insn::EMPTY]);
    request.data.relocations.push(MapValueRelocation {
        instruction: 2,
        data_offset: 16,
    });
    let program = Program::linked(request).unwrap();
    let first = Program::decode(&program.encode()).unwrap();
    let second = Program::decode(&program.encode()).unwrap();
    assert_eq!(first, second);
    assert_ne!(
        first.linked_data().unwrap().bytes.as_ptr(),
        second.linked_data().unwrap().bytes.as_ptr()
    );
}
