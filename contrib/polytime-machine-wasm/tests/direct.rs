//! The emitted module at the boundary `wasm-direct run` and `bench` consume.
//!
//! Bare Wasmtime execution proves that the WebAssembly instructions validate
//! and run, but those commands impose a second contract: discoverable work
//! names, a guest layout handshake, allocation and five lifecycle functions.
//! This fixture enters through the same public loader, discovers the same
//! symbols and reuses one instance the way a benchmark does.

use ::polyasm_format::{
    bank::IntegerFile,
    executable::Opcode,
    operands::{OpCode, carried},
    register::{Banked, Register},
    spill::Slot,
    syscall::PointerWidth,
    work::{Table, Work},
};
use ::polytime_core::machine::Emitter;
use ::polytime_machine_wasm::{LinkedModule, WasmMachine, WasmMachineOptions};
use ::wasm_direct_core::{
    block_on,
    dylib::{
        Symbol,
        handle::{GuestWorkHandleExt, TypedGuestWork},
        wasmtime::WasmtimeEngineBuilder,
    },
};

mod common;

const CODE: usize = 2048;
const MODULE: usize = 8192;
const RECORDS: usize = 8;
const REGISTERS: usize = 2;
const STEPS: usize = 8;
const VALIDATION_ARTIFACT: &str = "POLYTIME_MACHINE_WASM_ARTIFACT";

type Fixture = WasmMachine<REGISTERS, CODE, RECORDS, STEPS>;

#[cfg(feature = "std")]
#[test]
fn compiler_sized_machine_is_initialized_in_its_heap_allocation() {
    let mut machine = Fixture::boxed(WasmMachineOptions::wasm32());
    assert!(machine.instructions().is_empty());
    assert!(machine.opened().is_empty());
    assert_eq!(machine.declared(), 0);
    assert_eq!(machine.options(), &WasmMachineOptions::wasm32());
    let answer = Banked {
        register: Register::R0,
        file: IntegerFile,
    };
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::XSpill64(carried::XSpill64 {
            value: answer,
            slot: Slot { index: u16::MAX },
        }))
        .unwrap();
    machine
        .emit(&OpCode::Bswap16(carried::Bswap16 {
            into: answer,
            from: answer,
        }))
        .unwrap();
    machine
        .emit(&OpCode::XRestore64(carried::XRestore64 {
            answer,
            slot: Slot { index: u16::MAX },
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(carried::Ret {})).unwrap();
    machine.close().unwrap();
    assert_eq!(machine.opened()[0].private_slots, 1);
    let mut bytes = [0; MODULE];
    let size = machine.module(&mut bytes).unwrap();
    wasmtime::Module::validate(&wasmtime::Engine::default(), &bytes[..size])
        .unwrap();
}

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
    // Preserve the actual ABI answer through invocation-local storage while
    // executing the dedicated narrow byte reversal before restoring it.
    let answer = Banked {
        register: Register::R0,
        file: IntegerFile,
    };
    machine
        .emit(&OpCode::XSpill64(carried::XSpill64 {
            value: answer,
            slot: Slot { index: u16::MAX },
        }))
        .unwrap();
    machine
        .emit(&OpCode::Bswap16(carried::Bswap16 {
            into: answer,
            from: answer,
        }))
        .unwrap();
    machine
        .emit(&OpCode::XRestore64(carried::XRestore64 {
            answer,
            slot: Slot { index: u16::MAX },
        }))
        .unwrap();
    Emitter::emit(
        machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the record return was written");
    Emitter::close(machine).expect("the record closed");
}

/// Closes one record after `write` has spelled its body.
fn linked_record(
    machine: &mut Fixture,
    ordinal: u32,
    write: impl FnOnce(&mut Fixture),
) {
    Emitter::open(machine, ordinal).expect("a linked record opened");
    write(machine);
    // Preserve the actual ABI answer through invocation-local storage while
    // executing the dedicated narrow byte reversal before restoring it.
    let answer = Banked {
        register: Register::R0,
        file: IntegerFile,
    };
    machine
        .emit(&OpCode::XSpill64(carried::XSpill64 {
            value: answer,
            slot: Slot { index: u16::MAX },
        }))
        .unwrap();
    machine
        .emit(&OpCode::Bswap16(carried::Bswap16 {
            into: answer,
            from: answer,
        }))
        .unwrap();
    machine
        .emit(&OpCode::XRestore64(carried::XRestore64 {
            answer,
            slot: Slot { index: u16::MAX },
        }))
        .unwrap();
    Emitter::emit(
        machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the linked record return was written");
    Emitter::close(machine).expect("the linked record closed");
}

/// Places one integer constant in one lifecycle record.
fn linked_constant(machine: &mut Fixture, register: Register, value: u64) {
    common::constant(machine, Opcode::Xconst64, register, u128::from(value))
        .expect("a lifecycle constant was written");
}

/// Stores one word from `register` relative to `base`.
fn linked_store(
    machine: &mut Fixture,
    operation: Opcode,
    register: Register,
    base: Register,
    offset: i64,
) {
    common::access(machine, operation, register, base, offset)
        .expect("a lifecycle store was written");
}

/// Writes a lifecycle record that proves its wrapper passed the state in R0.
fn linked_role(machine: &mut Fixture, ordinal: u32, marker: u64, ready: bool) {
    linked_record(machine, ordinal, |machine| {
        common::moved(machine, Opcode::Xmov, Register::R1, Register::R0)
            .expect("the state address was saved");
        linked_constant(machine, Register::R0, marker);
        linked_store(
            machine,
            Opcode::XStore32LeO32,
            Register::R0,
            Register::R1,
            8,
        );
        if ordinal == 3 {
            linked_constant(machine, Register::R0, 2);
            linked_store(
                machine,
                Opcode::XStore8O32,
                Register::R0,
                Register::R1,
                0,
            );
        }
        if ready {
            linked_constant(machine, Register::R0, 1);
        }
    });
}

/// Writes seven distinct records and the work table that names their roles.
fn linked_fixture(machine: &mut Fixture) -> Table {
    linked_record(machine, 0, |machine| {
        linked_constant(machine, Register::R0, 128);
    });
    linked_record(machine, 1, |_| {});
    linked_record(machine, 2, |machine| {
        common::moved(machine, Opcode::Xmov, Register::R1, Register::R0)
            .expect("the layout address was saved");
        for (field, value) in [0_u64, 1, 0, 1, 2, 1].iter().enumerate() {
            linked_constant(machine, Register::R0, *value);
            linked_store(
                machine,
                Opcode::XStore32LeO32,
                Register::R0,
                Register::R1,
                i64::try_from(field * 4).expect("a layout offset fits"),
            );
        }
        linked_constant(machine, Register::R0, 256);
    });
    linked_role(machine, 3, 11, true);
    linked_role(machine, 4, 12, true);
    linked_role(machine, 5, 13, false);
    linked_role(machine, 6, 14, false);
    Table {
        heap_alloc: 0,
        heap_dealloc: 1,
        works: vec![Work {
            alloc: 2,
            dealloc: 6,
            drop: 5,
            id: 9,
            manifest: b"{\"path\":\"^/build$\"}\0".to_vec(),
            poll: 4,
            start: 3,
        }],
    }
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

#[test]
fn linked_module_preserves_data_names_and_every_lifecycle_role() {
    use ::wasmtime::{Engine, Instance, Linker, Module, Store};

    let mut machine = Fixture::new(WasmMachineOptions {
        stack_base: 64 * 1024,
        ..WasmMachineOptions::wasm32()
    });
    let lifecycle = linked_fixture(&mut machine);
    let data = [9_u8, 8, 7];
    let mut bytes = [0_u8; MODULE];
    let written = machine
        .module_linked(
            LinkedModule {
                data: &data,
                lifecycle: &lifecycle,
                names: &[(
                    3,
                    "wasm-direct::guest::build::linked::start",
                )],
                pointer_width: PointerWidth::Bits32,
            },
            &mut bytes,
        )
        .expect("the linked module was written");

    let engine = Engine::default();
    let module = Module::new(&engine, &bytes[..written])
        .expect("the linked module validates");
    let mut store = Store::new(&engine, ());
    let linker: Linker<()> = common::runtime_linker(&engine);
    let instance: Instance = linker
        .instantiate(&mut store, &module)
        .expect("the linked module instantiated");
    let memory = instance
        .get_memory(&mut store, "memory")
        .expect("the linked memory is exported");
    let mut planted = [0_u8; 3];
    memory
        .read(&store, 0, &mut planted)
        .expect("the linked data is readable");
    assert_eq!(planted, data, "the relocated bytes changed in the module");

    let symbol =
        |kind: &str| format!("wasm-direct::guest::build::linked::{kind}");
    let alloc = instance
        .get_typed_func::<u32, u32>(&mut store, &symbol("alloc"))
        .expect("the original linked work allocator is exported");
    let state = alloc
        .call(&mut store, 64)
        .expect("the heap and work allocators ran");
    assert_eq!(state, 256, "the work allocator's R0 answer was lost");
    let mut layout = [0_u8; 24];
    memory
        .read(&store, 64, &mut layout)
        .expect("the copied layout is readable");
    assert_eq!(
        layout,
        [
            0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0,
            0, 0,
        ],
        "the guest layout block was not copied field-for-field",
    );

    for (kind, marker) in [("start", 11_u32), ("poll", 12)] {
        let role = instance
            .get_typed_func::<u32, u32>(&mut store, &symbol(kind))
            .expect("a linked status role is exported");
        assert_eq!(
            role.call(&mut store, state)
                .expect("the linked status role ran"),
            1,
            "the nonzero R0 result was not reported ready",
        );
        let mut held = [0_u8; 4];
        memory
            .read(&store, 264, &mut held)
            .expect("the status marker is readable");
        assert_eq!(u32::from_le_bytes(held), marker);
    }
    for (kind, marker) in [("drop", 13_u32), ("dealloc", 14)] {
        let role = instance
            .get_typed_func::<u32, ()>(&mut store, &symbol(kind))
            .expect("a linked release role is exported");
        role.call(&mut store, state)
            .expect("the linked release role ran");
        let mut held = [0_u8; 4];
        memory
            .read(&store, 264, &mut held)
            .expect("the release marker is readable");
        assert_eq!(u32::from_le_bytes(held), marker);
    }

    let manifest_ptr = instance
        .get_typed_func::<(), u32>(&mut store, &symbol("manifest-ptr"))
        .expect("the manifest pointer is exported")
        .call(&mut store, ())
        .expect("the manifest pointer was read");
    assert_eq!(
        manifest_ptr,
        128 * 1024,
        "the manifest must begin beyond guest data, heap, and stack",
    );
    let manifest_len = instance
        .get_typed_func::<(), u32>(&mut store, &symbol("manifest-len"))
        .expect("the manifest length is exported")
        .call(&mut store, ())
        .expect("the manifest length was read");
    let mut manifest = vec![
        0_u8;
        usize::try_from(manifest_len)
            .expect("the manifest length is host-sized")
    ];
    memory
        .read(
            &store,
            usize::try_from(manifest_ptr)
                .expect("the manifest pointer is host-sized"),
            &mut manifest,
        )
        .expect("the carried manifest is readable");
    assert_eq!(
        manifest,
        br#"{"path":"^/build$"}"#,
        "the module carries what the work declared, and the work is named \
         from the record it begins at"
    );
}
