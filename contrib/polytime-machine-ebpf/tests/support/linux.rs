//! Linux v7.0 verifier cases requiring no external maps, BTF or generated code.

use ::polytime_machine_ebpf::Insn;
use ::std::{string::String, vec::Vec};

pub struct Case {
    pub index: u32,
    pub description: String,
    pub accepted: bool,
    pub result: u32,
    pub flags: u32,
    pub error: String,
    pub memory: Vec<u8>,
    pub instructions: Vec<Insn>,
}

fn bytes(encoded: &str) -> Vec<u8> {
    assert!(encoded.len().is_multiple_of(2));
    encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap()
        })
        .collect()
}

pub fn cases() -> Vec<Case> {
    include_str!("../fixtures/linux7-verifier.data")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let columns: Vec<_> = line.split('|').collect();
            let [
                index,
                description,
                boundary,
                result,
                flags,
                runs,
                error,
                memory,
                instructions,
            ] = columns.as_slice()
            else {
                panic!("invalid Linux verifier fixture columns")
            };
            assert_eq!(
                *runs, "0",
                "the fixture unexpectedly acquired additional input sets"
            );
            Case {
                index: index.parse().unwrap(),
                description: String::from_utf8(bytes(description)).unwrap(),
                accepted: match *boundary {
                    "accept" => true,
                    "reject" => false,
                    _ => panic!("unknown verifier outcome"),
                },
                result: u32::from_str_radix(result, 16).unwrap(),
                flags: flags.parse().unwrap(),
                error: String::from_utf8(bytes(error)).unwrap(),
                memory: bytes(memory),
                instructions: bytes(instructions)
                    .chunks_exact(8)
                    .map(|bytes| Insn::from_bytes(bytes.try_into().unwrap()))
                    .collect(),
            }
        })
        .collect()
}
