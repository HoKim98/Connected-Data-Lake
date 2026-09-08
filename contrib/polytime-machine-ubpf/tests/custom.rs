//! Upstream API scenarios mapped to the independent Rust interpreter API.
//!
//! This is an interpreter boundary check. It does not claim the upstream JIT,
//! constant-blinding, safe-profile, debug callback or memory-protection APIs.

use ::polyasm_format::register::Register;
use ::polytime_machine_ebpf::Insn;
use ::polytime_machine_ubpf::{
    Environment, Helper, HelperCalling, Result, UbpfMachine, UbpfMachineOptions,
};
use ::std::sync::atomic::{AtomicUsize, Ordering};

static CONTEXT_ADDRESS: AtomicUsize = AtomicUsize::new(0);

fn program(name: &str) -> Vec<Insn> {
    let identifier = format!("ubpf_test_{name}");
    let (_, encoded) = include_str!("fixtures/ubpf-custom.data")
        .lines()
        .filter_map(|line| line.split_once('|'))
        .find(|(name, _)| *name == identifier)
        .unwrap();
    let bytes: Vec<_> = encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap()
        })
        .collect();
    bytes
        .chunks_exact(8)
        .map(|bytes| Insn::from_bytes(bytes.try_into().unwrap()))
        .collect()
}

fn context(calling: HelperCalling<'_>) -> Result<u64> {
    assert_eq!(calling.ordinal, 1);
    assert_eq!(
        calling.memory.as_ptr().addr(),
        CONTEXT_ADDRESS.load(Ordering::SeqCst)
    );
    Ok(u64::from_le_bytes(calling.memory[..8].try_into().unwrap()))
}

#[test]
fn helper_context_survives_argument_register_overwrite() {
    for name in [
        "default_dispatcher_helper_context",
        "external_dispatcher_simple_context",
        "external_dispatcher_context_overwrite",
    ] {
        let mut memory = 0x0000_0001_2345_6789_u64.to_le_bytes();
        CONTEXT_ADDRESS.store(memory.as_ptr().addr(), Ordering::SeqCst);
        let mut machine = UbpfMachine::<10, 32, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        machine.serve_helpers(context);
        machine.adopt(0, &program(name)).unwrap();
        machine.enter(0).unwrap();
        assert_eq!(
            machine.registers()[usize::from(Register::R0.number())],
            0x0000_0001_2345_6789,
            "{name}"
        );
    }
}

#[test]
fn replacing_the_dispatcher_changes_already_loaded_code() {
    let first: Helper =
        |calling| Ok(if calling.ordinal == 1 { 42 } else { 40 });
    let second: Helper =
        |calling| Ok(if calling.ordinal == 1 { 43 } else { 41 });
    let mut memory = [0; 8];
    let mut machine = UbpfMachine::<10, 32, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    );
    machine.serve_helpers(first);
    machine.adopt(0, &program("update_dispatcher")).unwrap();
    assert_eq!(machine.enter(0).unwrap(), 42);
    machine.serve_helpers(second);
    assert_eq!(machine.enter(0).unwrap(), 43);
}

#[test]
fn replacing_each_registered_helper_changes_already_loaded_code() {
    let pairs: [(Helper, Helper); 6] = [
        (|_| Ok(42), |_| Ok(43)),
        (|_| Ok(44), |_| Ok(45)),
        (|_| Ok(46), |_| Ok(47)),
        (|_| Ok(48), |_| Ok(49)),
        (|_| Ok(50), |_| Ok(51)),
        (|_| Ok(52), |_| Ok(53)),
    ];
    let mut memory = [0; 8];
    let mut machine = UbpfMachine::<10, 32, 8>::new(
        &mut memory,
        UbpfMachineOptions::default(),
    );
    machine.adopt(0, &program("update_helpers")).unwrap();
    for (ordinal, (first, second)) in pairs.into_iter().enumerate() {
        machine.serve_helpers(first);
        assert_eq!(machine.enter(0).unwrap(), 42 + ordinal as u32 * 2);
        machine.serve_helpers(second);
        assert_eq!(machine.enter(0).unwrap(), 43 + ordinal as u32 * 2);
    }
}

#[test]
fn frame_pointer_separation_and_zero_size_match_upstream() {
    for (frame_bytes, expected) in [(16, 5), (0, 55)] {
        let mut memory = [0; 32];
        let mut machine = UbpfMachine::<10, 32, 8>::new(
            &mut memory,
            UbpfMachineOptions {
                frame_bytes,
                ..UbpfMachineOptions::default()
            },
        );
        machine.adopt(0, &program("frame_pointer")).unwrap();
        assert_eq!(machine.enter(0).unwrap(), expected);
    }
}

#[test]
fn unaligned_local_function_stack_use_is_refused_before_adoption() {
    let mut memory = [0; 8192];
    let mut machine = UbpfMachine::<10, 32, 8>::new(
        &mut memory,
        UbpfMachineOptions {
            frame_bytes: 17,
            ..UbpfMachineOptions::default()
        },
    );
    let error = machine
        .adopt(0, &program("custom_local_function_stack_size"))
        .unwrap_err();
    assert_eq!(
        error.kind(),
        &::wasm_direct_core::error::ErrorKind::InvalidInput
    );
    assert!(machine.instructions().is_empty());
    assert!(machine.opened().is_empty());
}

#[test]
fn custom_and_default_frame_bytes_preserve_the_exact_stack_images() {
    for frame_bytes in [0, 16, 256] {
        let mut memory = [0; 8192];
        {
            let mut machine = UbpfMachine::<10, 32, 8>::new(
                &mut memory,
                UbpfMachineOptions {
                    frame_bytes,
                    ..UbpfMachineOptions::default()
                },
            );
            let name = match frame_bytes {
                0 => "custom_local_function_stack_size_zero",
                16 => "custom_local_function_stack_size",
                256 => "default_local_function_stack_size",
                _ => unreachable!(),
            };
            machine.adopt(0, &program(name)).unwrap();
            assert_eq!(machine.enter(0).unwrap(), 0);
        }
        let mut expected = [0; 8192];
        match frame_bytes {
            0 => expected[8188..].copy_from_slice(&[5, 6, 7, 8]),
            16 => {
                expected[8188..].copy_from_slice(&[1, 2, 3, 4]);
                expected[8172..8176].copy_from_slice(&[5, 6, 7, 8]);
            }
            256 => {
                expected[8188..].copy_from_slice(&[4, 3, 2, 1]);
                expected[7932..7936].copy_from_slice(&[20, 19, 18, 17]);
            }
            _ => unreachable!(),
        }
        assert_eq!(memory, expected, "frame bytes {frame_bytes}");
    }
}

#[test]
fn invalid_atomic_and_unknown_instruction_inputs_are_refused() {
    for name in ["atomic_validate", "jit_unexpected_instruction"] {
        let mut memory = [0; 32];
        let mut machine = UbpfMachine::<10, 32, 8>::new(
            &mut memory,
            UbpfMachineOptions::default(),
        );
        assert!(machine.adopt(0, &program(name)).is_err(), "{name}");
        assert!(machine.instructions().is_empty());
    }
}

#[test]
fn unloading_reuses_the_instruction_arena_and_adoption_copies_the_source() {
    let mut memory = [0; 32];
    let mut machine = UbpfMachine::<10, 32, 8>::new(
        &mut memory,
        UbpfMachineOptions {
            frame_bytes: 16,
            ..UbpfMachineOptions::default()
        },
    );
    let reload = [
        Insn::from_bytes([0xb7, 0, 0, 0, 0, 0, 0, 0]),
        Insn::from_bytes([0x95, 0, 0, 0, 0, 0, 0, 0]),
    ];
    for _ in 0..1000 {
        machine.adopt(0, &reload).unwrap();
        assert_eq!(machine.enter(0).unwrap(), 0);
        machine.forget();
        assert!(machine.instructions().is_empty());
        assert!(machine.opened().is_empty());
    }
    let mut source = program("frame_pointer");
    machine.adopt(0, &source).unwrap();
    source.fill(Insn::EMPTY);
    assert_eq!(machine.enter(0).unwrap(), 5);
}
