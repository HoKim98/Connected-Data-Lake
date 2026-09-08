//! The low sixteen bits are reversed and every upper result bit is zero.

use polyasm_format::{
    bank::IntegerFile,
    operands::{OpCode, carried},
    register::{Banked, Register},
    spill::Slot,
};
use polytime_core::machine::Emitter;
use polytime_machine_wasm::{WasmMachine, WasmMachineOptions};
use wasmtime::{Engine, Module, Store};

mod common;

const R0: Banked<IntegerFile> = Banked {
    register: Register::R0,
    file: IntegerFile,
};
const R1: Banked<IntegerFile> = Banked {
    register: Register::R1,
    file: IntegerFile,
};
const R2: Banked<IntegerFile> = Banked {
    register: Register::R2,
    file: IntegerFile,
};
const R3: Banked<IntegerFile> = Banked {
    register: Register::R3,
    file: IntegerFile,
};
const POISON: u64 = 0xa55a_5aa5_dead_beef;
const UPPER: [u64; 4] = [
    0,
    0xffff_ffff_ffff_0000,
    0x8000_0000_0000_0000,
    0x1234_5678_9abc_0000,
];

#[test]
fn every_low16_value_ignores_upper_poison_and_preserves_private_full64() {
    for options in [WasmMachineOptions::wasm32(), WasmMachineOptions::wasm64()]
    {
        let mut machine = WasmMachine::<32, 4096, 2, 8>::new(options);
        for (record, into) in [(0, R0), (1, R1)] {
            machine.open(record).unwrap();
            for opcode in [
                OpCode::Xconst64(carried::Xconst64 {
                    into: R2,
                    immediate: 0,
                }),
                OpCode::XLoad64LeO32(carried::XLoad64LeO32 {
                    value: R1,
                    base: R2,
                    displacement: 0,
                }),
                OpCode::Xconst64(carried::Xconst64 {
                    into: R0,
                    immediate: POISON.cast_signed(),
                }),
                OpCode::XSpill64(carried::XSpill64 {
                    value: R1,
                    slot: Slot { index: u16::MAX },
                }),
                OpCode::Bswap16(carried::Bswap16 { into, from: R1 }),
                OpCode::Xmov(carried::Xmov {
                    into: R0,
                    from: into,
                }),
                OpCode::XStore64LeO32(carried::XStore64LeO32 {
                    value: R1,
                    base: R2,
                    displacement: 8,
                }),
                OpCode::XRestore64(carried::XRestore64 {
                    answer: R3,
                    slot: Slot { index: u16::MAX },
                }),
                OpCode::XStore64LeO32(carried::XStore64LeO32 {
                    value: R3,
                    base: R2,
                    displacement: 16,
                }),
                OpCode::Ret(carried::Ret {}),
            ] {
                machine.emit(&opcode).unwrap();
            }
            machine.close().unwrap();
        }
        let mut bytes = vec![0; 32768];
        let size = machine.module(&mut bytes).unwrap();
        bytes.truncate(size);
        std::fs::write(
            std::env::temp_dir().join(format!(
                "bswap16-exhaustive-{}.wasm",
                options.address_bits
            )),
            &bytes,
        )
        .unwrap();
        let engine = Engine::default();
        Module::validate(&engine, &bytes).unwrap();
        let module = Module::new(&engine, &bytes).unwrap();
        let mut store = Store::new(&engine, ());
        let instance = common::runtime_linker(&engine)
            .instantiate(&mut store, &module)
            .unwrap();
        let memory = instance.get_memory(&mut store, "memory").unwrap();
        let answer = instance.get_global(&mut store, "answer").unwrap();
        for record in 0..2 {
            let entry = instance
                .get_typed_func::<(), ()>(&mut store, &format!("r{record}"))
                .unwrap();
            for upper in UPPER {
                for low in 0..=u16::MAX {
                    let input = upper | u64::from(low);
                    let expected = u64::from(low.swap_bytes());
                    memory.write(&mut store, 0, &input.to_le_bytes()).unwrap();
                    entry.call(&mut store, ()).unwrap();
                    assert_eq!(
                        answer.get(&mut store).i64().unwrap().cast_unsigned(),
                        expected
                    );
                    let source = u64::from_le_bytes(
                        memory.data(&store)[8..16].try_into().unwrap(),
                    );
                    assert_eq!(
                        source,
                        if record == 0 { input } else { expected }
                    );
                    let restored = u64::from_le_bytes(
                        memory.data(&store)[16..24].try_into().unwrap(),
                    );
                    assert_eq!(restored, input);
                }
            }
        }
    }
}

#[test]
fn every_typed_register_pair_preserves_every_other_global() {
    std::thread::Builder::new().stack_size(16 * 1024 * 1024).spawn(|| {
        for options in [WasmMachineOptions::wasm32(), WasmMachineOptions::wasm64()] {
            let mut machine = WasmMachine::<32, 131072, 1057, 8>::new(options);
            machine.open(0).unwrap();
            for number in 0..32 {
                let into = Banked { register: Register::named(number).unwrap(), file: IntegerFile };
                machine.emit(&OpCode::Xconst64(carried::Xconst64 { into, immediate: POISON.cast_signed() })).unwrap();
            }
            machine.emit(&OpCode::Xconst64(carried::Xconst64 { into: R0, immediate: 0 })).unwrap();
            machine.emit(&OpCode::XLoad64LeO32(carried::XLoad64LeO32 { value: R0, base: R0, displacement: 0 })).unwrap();
            machine.emit(&OpCode::Ret(carried::Ret {})).unwrap();
            machine.close().unwrap();
            for destination in 0..32 {
                for source in 0..32 {
                    let into = Banked { register: Register::named(destination).unwrap(), file: IntegerFile };
                    let from = Banked { register: Register::named(source).unwrap(), file: IntegerFile };
                    machine.open(1 + u32::from(destination) * 32 + u32::from(source)).unwrap();
                    machine.emit(&OpCode::Xmov(carried::Xmov { into: from, from: R0 })).unwrap();
                    machine.emit(&OpCode::Bswap16(carried::Bswap16 { into, from })).unwrap();
                    machine.emit(&OpCode::Ret(carried::Ret {})).unwrap();
                    machine.close().unwrap();
                }
            }
            for number in 1..32 {
                let from = Banked { register: Register::named(number).unwrap(), file: IntegerFile };
                machine.open(1025 + u32::from(number)).unwrap();
                machine.emit(&OpCode::Xmov(carried::Xmov { into: R0, from })).unwrap();
                machine.emit(&OpCode::Ret(carried::Ret {})).unwrap();
                machine.close().unwrap();
            }
            let mut bytes = vec![0; 2 * 1024 * 1024];
            let size = machine.module(&mut bytes).unwrap();
            bytes.truncate(size);
            std::fs::write(std::env::temp_dir().join(format!("bswap16-all-register-pairs-{}.wasm", options.address_bits)), &bytes).unwrap();
            let engine = Engine::default();
            Module::validate(&engine, &bytes).unwrap();
            let module = Module::new(&engine, &bytes).unwrap();
            let mut store = Store::new(&engine, ());
            let instance = common::runtime_linker(&engine).instantiate(&mut store, &module).unwrap();
            let initialize = instance.get_typed_func::<(), ()>(&mut store, "r0").unwrap();
            let answer = instance.get_global(&mut store, "answer").unwrap();
            let memory = instance.get_memory(&mut store, "memory").unwrap();
            let getters: Vec<_> = (1..32).map(|number| instance.get_typed_func::<(), ()>(&mut store, &format!("r{}", 1025 + number)).unwrap()).collect();
            for destination in 0..32 {
                for source in 0..32 {
                    let record = 1 + destination * 32 + source;
                    let entry = instance.get_typed_func::<(), ()>(&mut store, &format!("r{record}")).unwrap();
                    for upper in UPPER {
                        for low in [0_u16, 1, 0x80, 0x100, 0x8000, 0xffff] {
                            let input = upper | u64::from(low);
                            let swapped = u64::from(low.swap_bytes());
                            memory.write(&mut store, 0, &input.to_le_bytes()).unwrap();
                            initialize.call(&mut store, ()).unwrap();
                            entry.call(&mut store, ()).unwrap();
                            for number in 0..32 {
                                if number > 0 { getters[number - 1].call(&mut store, ()).unwrap(); }
                                let expected = if number == destination { swapped } else if number == source || number == 0 { input } else { POISON };
                                assert_eq!(answer.get(&mut store).i64().unwrap().cast_unsigned(), expected, "destination={destination},source={source},observed={number}");
                            }
                        }
                    }
                }
            }
        }
    }).unwrap().join().unwrap();
}
