//! Replays symbolic data addresses from retained compiler outputs.
#![cfg(all(feature = "std", target_arch = "x86_64"))]

use std::{fs, mem::MaybeUninit, path::PathBuf};
use wasm_direct_core::buf::{Buf, BufMut};

use polyasm_format::operands::{OpCode, carried};
use polytime_backend_jit::analysis::Bodies;
use polytime_core::{
    capability::Capabilities,
    machine::Emitter as _,
    portable::{container, link},
};
use polytime_machine_host::{
    NativeDataBindings, NativeMachine, NativeMachineInput, NativeMachineOptions,
};

/// Each address uses its original ordinal and the actual linker's placement.
/// The executable projection checks this instruction alone, not a whole work.
#[test]
#[ignore = "requires POLYTIME_DYLIB_FIXTURE and POLYTIME_DYLIB_ARTIFACTS"]
fn retained_compiler_data_addresses_execute_at_linked_offsets() {
    let source =
        PathBuf::from(std::env::var_os("POLYTIME_DYLIB_FIXTURE").unwrap());
    let directory =
        PathBuf::from(std::env::var_os("POLYTIME_DYLIB_ARTIFACTS").unwrap());
    fs::create_dir_all(&directory).unwrap();
    let bytes = fs::read(&source).unwrap();
    let container = container::decode(&bytes).unwrap();
    let linked = link::link(link::Linkable {
        sections: &container.sections,
        header: container.header,
        heap_end: polytime_machine_host::portable::memory::stack_base(),
    })
    .unwrap();
    let bodies = Bodies::open(&bytes).unwrap();
    let mut observed = Vec::new();
    for step in bodies.steps().iter().filter(|step| {
        step.opcode == polyasm_format::executable::Opcode::DataAddress
    }) {
        let placement = linked
            .data_placement(link::DataOrdinal {
                ordinal: step.target_index,
            })
            .unwrap();
        let expected = placement
            .start
            .address
            .checked_add(step.target_offset)
            .unwrap();
        assert!(expected <= placement.end.address);
        let mut code = vec![0; 4096];
        let mut file = vec![0; 2048];
        let mut linear = [];
        let mut landings = [None; 16];
        let mut waiting = [None; 16];
        let mut pending = [None; 16];
        let mut machine = NativeMachine::create(NativeMachineInput {
            capabilities: Capabilities::NATIVE,
            code: &mut code,
            landings: &mut landings,
            linear_memory: &mut linear,
            options: NativeMachineOptions::default(),
            pending_relocations: &mut pending,
            register_file: &mut file,
            waiting_transfers: &mut waiting,
        })
        .unwrap();
        machine.open(0).unwrap();
        let address = OpCode::DataAddress(carried::DataAddress {
            into: polyasm_format::register::Banked {
                register: polyasm_format::register::Register::R0,
                file: polyasm_format::bank::IntegerFile,
            },
            target_index: step.target_index,
            target_offset: step.target_offset,
        });
        assert!(
            machine.emit(&address).is_err(),
            "an unbound ordinal must be refused"
        );
        machine.bind_data(NativeDataBindings {
            placements: &linked.data_placements,
        });
        machine.emit(&address).unwrap();
        machine.emit(&OpCode::Ret(carried::Ret {})).unwrap();
        let written = machine.close().unwrap();
        drop(machine);
        let mut memory = polytime_machine_host::sys::linux::virtual_memory::VirtualMemory::anonymous(4096).unwrap();
        for (cell, byte) in
            memory.as_mut_slice().iter_mut().zip(&code[..written])
        {
            *cell = MaybeUninit::new(*byte);
        }
        let executable = memory.into_executable().unwrap();
        // SAFETY: this mapping contains the completed record above and uses
        // the native record ABI with a full register file and no memory load.
        let enter: extern "C" fn(*mut u64, *mut u8) -> u32 =
            unsafe { std::mem::transmute(executable.as_ptr()) };
        assert_eq!(enter(file.as_mut_ptr(), linear.as_mut_ptr()), 0);
        assert_eq!(file[0], u64::from(expected));
        observed.push(format!(
            "ordinal={} offset={} start={} end={} observed={}\n",
            step.target_index,
            step.target_offset,
            placement.start.address,
            placement.end.address,
            file[0]
        ));
    }
    assert!(
        !observed.is_empty(),
        "the fixture must contain actual DataAddress instructions"
    );
    fs::write(directory.join("addresses.txt"), observed.concat()).unwrap();
    assert_eq!(fs::read(source).unwrap(), bytes);
}

#[test]
#[ignore = "requires a work container in POLYTIME_DYLIB_FIXTURE"]
fn retained_work_compiles_through_trial_and_final_emission() {
    let source =
        PathBuf::from(std::env::var_os("POLYTIME_DYLIB_FIXTURE").unwrap());
    let directory =
        PathBuf::from(std::env::var_os("POLYTIME_DYLIB_ARTIFACTS").unwrap());
    fs::create_dir_all(&directory).unwrap();
    let bytes = fs::read(&source).unwrap();
    let container =
        container::decode(&bytes).expect("current container format");
    let linked = link::link(link::Linkable {
        sections: &container.sections,
        header: container.header,
        heap_end: polytime_machine_host::portable::memory::stack_base(),
    })
    .expect("current linker accepts the retained work");
    assert!(
        linked.lifecycle.is_some(),
        "a work lifecycle must be present"
    );
    Bodies::open(&bytes).expect("symbolic shaping accepts the retained work");
    wasm_direct_dylib_polytime::compile_shared_object(
        &source,
        &directory.join("guest.so"),
        wasm_direct_dylib_polytime::Emitter::MachineHost,
        &polytime_backend_jit::analysis::ShapeOptions::default(),
    )
    .unwrap();
}
