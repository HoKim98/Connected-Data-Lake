//! The emitted module at the boundary `wasm-direct run` and `bench` consume.
//!
//! Bare Wasmtime execution proves that the WebAssembly instructions validate
//! and run, but those commands impose a second contract: discoverable work
//! names, a guest layout handshake, allocation and five lifecycle functions.
//! This fixture enters through the same public loader, discovers the same
//! symbols and reuses one instance the way a benchmark does.

use ::polyasm_format::{
    executable::Opcode, operands::carried, register::Register,
};
use ::polytime_core::machine::Emitter;
use ::polytime_machine_wasm::{WasmMachine, WasmMachineOptions};
use ::wasm_direct_core::{
    block_on,
    dylib::{
        Symbol,
        handle::{GuestWorkHandleExt, TypedGuestWork},
        wasmtime::WasmtimeEngineBuilder,
    },
};

mod common;

const CODE: usize = 512;
const MODULE: usize = 4096;
const RECORDS: usize = 4;
const REGISTERS: usize = 2;
const STEPS: usize = 8;
const VALIDATION_ARTIFACT: &str = "POLYTIME_MACHINE_WASM_ARTIFACT";

type Fixture = WasmMachine<REGISTERS, CODE, RECORDS, STEPS>;

/// Writes one small work whose arithmetic is independently covered by the
/// instruction-level execution fixtures and whose lifecycle reaches `Ret`.
fn record(machine: &mut Fixture, ordinal: u32) {
    Emitter::open(machine, ordinal).expect("a record opened");
    common::constant(machine, Opcode::Xconst64, Register::R0, 7)
        .expect("the left operand was written");
    common::constant(machine, Opcode::Xconst64, Register::R1, 35)
        .expect("the right operand was written");
    common::binary(
        machine,
        Opcode::Xadd64,
        Register::R0,
        Register::R0,
        Register::R1,
    )
    .expect("the sum was written");
    Emitter::emit_Ret(machine, &carried::Ret {})
        .expect("the record return was written");
    Emitter::close(machine).expect("the record closed");
}

/// Writes every requested record into one standalone module.
fn module(records: &[u32]) -> Vec<u8> {
    let mut machine = Fixture::new(WasmMachineOptions::wasm32());
    for ordinal in records {
        record(&mut machine, *ordinal);
    }

    let mut bytes = [0_u8; MODULE];
    let written = machine.module(&mut bytes).expect("the module was written");
    bytes[..written].to_vec()
}

#[test]
fn wasm_direct_run_and_bench_accept_the_emitted_module() {
    let bytes = module(&[0]);
    let directory =
        ::tempfile::tempdir().expect("an artifact directory opened");
    let artifact = ::std::env::var_os(VALIDATION_ARTIFACT)
        .map(::std::path::PathBuf::from)
        .unwrap_or_else(|| directory.path().join("record.wasm"));
    ::std::fs::write(&artifact, bytes).expect("the emitted module was saved");
    let engine = WasmtimeEngineBuilder::default()
        .build()
        .expect("the command engine was built");
    let module = engine
        .load::<u32>(&artifact)
        .expect("the command loader accepted the module");
    let symbols: Vec<_> = module.symbols().collect();
    assert_eq!(
        symbols,
        [Symbol {
            namespace: "polytime",
            name: "record-0",
        }],
        "the command discovers exactly the emitted work",
    );

    let template = module
        .get("polytime".into(), "record-0".into())
        .expect("the discovered work has a template");
    let mut instance: TypedGuestWork<(), (), _> = template
        .instantiate()
        .expect("the complete work ABI instantiated")
        .typed()
        .expect("the emitted layout describes a unit work");

    block_on(instance());
    block_on(instance());
}

#[test]
fn ordinal_gaps_are_not_advertised_as_runnable_works() {
    let engine = WasmtimeEngineBuilder::default()
        .build()
        .expect("the command engine was built");
    let bytes = module(&[0, 2]);
    let module = engine
        .load_bytes::<u32>(&bytes)
        .expect("the sparse module was accepted");
    let symbols: Vec<_> = module.symbols().collect();
    assert_eq!(
        symbols,
        [
            Symbol {
                namespace: "polytime",
                name: "record-0",
            },
            Symbol {
                namespace: "polytime",
                name: "record-2",
            },
        ],
        "a declared gap is not a work an unfiltered command would run",
    );

    for symbol in symbols {
        let template = module
            .get(symbol.namespace.into(), symbol.name.into())
            .expect("each published record has a template");
        let mut instance: TypedGuestWork<(), (), _> = template
            .instantiate()
            .expect("each published record instantiated")
            .typed()
            .expect("each published record has the unit layout");
        block_on(instance());
    }
}
