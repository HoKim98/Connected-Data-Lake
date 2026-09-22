use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction::*;

#[test]
fn all_variants_match_original_isolated_serializer() {
    let evidence: serde_json::Value = serde_json::from_str(include_str!(
        "reference/rngd-instruction-set.json"
    ))
    .unwrap();
    let mut count = 0;
    for variant in evidence["variants"].as_array().unwrap() {
        let tag = variant["tag"].as_u64().unwrap();
        for case in variant["examples"].as_array().unwrap() {
            let raw = u64::from_str_radix(
                case["internal_operand"]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("0x"),
                16,
            )
            .unwrap();
            let bytes = raw.to_le_bytes();
            let regs =
                [bytes[1] & 63, bytes[2] & 63, bytes[3] & 63, bytes[4] & 63];
            let high = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
            let id = u16::from_le_bytes([bytes[4], bytes[5]]);
            let instruction = match tag {
                0 => Nop,
                1 => ImmToSfr {
                    operand: regs[0],
                    immediate: high & 0x7ffff,
                },
                2 => SetSfrFromRegister([regs[0], regs[1]]),
                3 => LoadSfrFromMemory(regs[0]),
                4 => LoadSfr([regs[0], regs[1]]),
                5 => Stall(regs[0]),
                6 => ParallelMemSet([regs[0], regs[1], regs[2]]),
                7 => ParallelCopy([regs[0], regs[1]]),
                8 => LoadTable([regs[0], regs[1]]),
                9 => LoadRegisterFile(regs),
                10 => LoadVectorRegisterFile(regs),
                11 => Execute {
                    context: bytes[1] & 1 != 0,
                    main: bytes[2],
                    units: id,
                },
                12 => Wait {
                    context: bytes[1] & 1 != 0,
                    selector: bytes[2],
                    id,
                },
                13 => Interrupt,
                14 => Profile(regs[0]),
                15 => ProfileImmediate {
                    kind: u16::from_le_bytes([bytes[2], bytes[3]]) & 511,
                    id,
                },
                16 => ProfileFlush,
                17 => SetProfileId,
                18 => SetProfileIdImmediate {
                    kind: bytes[1],
                    context: bytes[2] & 1 != 0,
                    id,
                },
                19 => Add([regs[0], regs[1], regs[2]]),
                20 => AddImmediate {
                    operands: [regs[0], regs[1]],
                    immediate: id & 8191,
                },
                _ => panic!("unknown reference tag"),
            };
            let expected = u32::from_str_radix(
                case["word"].as_str().unwrap().trim_start_matches("0x"),
                16,
            )
            .unwrap();
            assert_eq!(
                u32::from_le_bytes(instruction.encode().unwrap()),
                expected,
                "tag={tag} operand={raw:x}"
            );
            count += 1;
        }
    }
    assert_eq!(count, 21 * 64);
}

#[test]
fn fields_do_not_silently_truncate() {
    for instruction in [
        LoadSfrFromMemory(64),
        ParallelCopy([0, 255]),
        ImmToSfr {
            operand: 0,
            immediate: 1 << 19,
        },
        ProfileImmediate { kind: 512, id: 0 },
        AddImmediate {
            operands: [1, 2],
            immediate: 8192,
        },
    ] {
        assert!(instruction.encode().is_err());
    }
}
