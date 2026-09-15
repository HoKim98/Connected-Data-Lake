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

/// Reports which opcodes a container's data references actually ride on.
///
/// The projection test above checks `DataAddress` alone, and a container that
/// carries none of that opcode fails it for want of coverage rather than for a
/// wrong address. Which reference form a producer emits is therefore a fact
/// this suite has to read off the container instead of assuming, and reading
/// it is what tells a producer that names no data apart from one that names
/// its data another way. The census stands beside the projection and never
/// stands in for it: a relocation on another opcode is reported as what it is
/// and is never counted as a `DataAddress` execution.
#[test]
#[ignore = "requires POLYTIME_DYLIB_FIXTURE and POLYTIME_DYLIB_ARTIFACTS"]
fn retained_compiler_data_references_name_their_carrier() {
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

    let data_address_steps = bodies
        .steps()
        .iter()
        .filter(|step| {
            step.opcode == polyasm_format::executable::Opcode::DataAddress
        })
        .count();
    let data_relocations: Vec<_> = bodies
        .address_relocations()
        .iter()
        .filter(|relocation| {
            relocation.relocation.target
                == polyasm_format::executable::RelocationTarget::Data
        })
        .collect();

    // A data relocation names a record the linker placed, whichever opcode
    // carries it. Checking that here keeps the census from reporting a
    // reference the image cannot resolve as though it were a working one.
    for relocation in &data_relocations {
        let placement = linked
            .data_placement(link::DataOrdinal {
                ordinal: relocation.relocation.target_index,
            })
            .expect("a data relocation names a placed record");
        assert!(placement.start.address <= placement.end.address);
    }

    // Where the placed records landed, and every relocation namespace the
    // image uses. A container that names no data still names something, and
    // the difference between "this producer relocates nothing at all" and
    // "this producer relocates data through another namespace" is the whole
    // question the census exists to answer.
    let mut report = format!(
        "data_placements={}\ndata_address_steps={}\ndata_relocations={}\n\
         all_address_relocations={}\nsteps={}\nsymbolic_data_reference={}\n",
        linked.data_placements.len(),
        data_address_steps,
        data_relocations.len(),
        bodies.address_relocations().len(),
        bodies.steps().len(),
        if data_relocations.is_empty() {
            "absent"
        } else {
            "present"
        },
    );
    for placement in &linked.data_placements {
        report.push_str(&format!(
            "placement ordinal={} start={} end={} writable={}\n",
            placement.record.ordinal,
            placement.start.address,
            placement.end.address,
            placement.writable,
        ));
    }
    for relocation in bodies.address_relocations() {
        report.push_str(&format!(
            "relocation target={:?} ordinal={} effective={} name={}\n",
            relocation.relocation.target,
            relocation.relocation.target_index,
            relocation.effective_address,
            relocation.relocation.name,
        ));
    }
    // For an image small enough to read whole, the steps themselves. A record
    // that reaches a placed address while relocating nothing reaches it as a
    // number, and the number is only visible here.
    if bodies.steps().len() <= 64 {
        for (index, step) in bodies.steps().iter().enumerate() {
            report.push_str(&format!(
                "step {index} opcode={:?} immediate={} target_index={} \
                 target_offset={}\n",
                step.opcode,
                step.immediate,
                step.target_index,
                step.target_offset,
            ));
        }
    }
    for relocation in &data_relocations {
        report.push_str(&format!(
            "carrier_record={} carrier_index={} ordinal={} offset={} \
             addend={} effective={} name={}\n",
            relocation.site.record,
            relocation.site.index,
            relocation.relocation.target_index,
            relocation.relocation.target_offset,
            relocation.relocation.addend,
            relocation.effective_address,
            relocation.relocation.name,
        ));
    }
    fs::write(directory.join("data-references.txt"), report).unwrap();

    // Every `DataAddress` step is a symbolic reference, so an image holding
    // more of them than it holds data relocations has lost provenance the
    // binding needs. Whether a producer emits symbolic references at all is
    // its own property and is reported rather than asserted: a container that
    // reaches its records through plain immediates fails no contract stated
    // here, and the report is what says so.
    assert!(
        data_address_steps <= data_relocations.len(),
        "every DataAddress step carries a data relocation"
    );
    assert_eq!(fs::read(source).unwrap(), bytes);
}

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
