//! That a `DataAddress` row keeps the record the image declared.
//!
//! The linker resolves the relocation pinned on a `DataAddress` operand by
//! overwriting its record field with the placed address, so the bytes door
//! decodes an address where every consumer of the row reads a record. The
//! opening reads the identity back out of the linker's own placements, and
//! this file is what measures that: a guest with two data objects whose
//! ordinals and addresses cannot be confused, read through `Program::at`,
//! written through `Program::replace`, walked to a machine and carried
//! through allocation — and a real LLVM-compiled guest, whose one
//! `DataAddress` row stood as linked address 40064 in a machine that holds
//! records and refused it.

use ::polyasm_format::{
    Header,
    bank::IntegerFile,
    container::Container,
    encode_container,
    executable::{
        self, CallingConvention, Data, DefinedFunction, Function, Image,
        InstructionRecord, InstructionStream, Linkage, Opcode, OperandSite,
        Relocation, RelocationKind, RelocationTarget,
    },
    ir::{Program, Site},
    operands::{OpCode, carried},
    register::{Banked, Register},
};
use ::polytime_backend_jit::{
    Capabilities,
    allocation::{self, Allocating, Target},
    analysis::{
        recording::{Directive, RecordingMachine},
        steps::Bodies,
    },
    walk::{self, Shape},
};
use ::polytime_core::portable::link;

mod common;

/// The variable naming the LLVM-compiled guest the last assertion reads.
///
/// A separate variable and not [`common::GUEST`], because the claim is about
/// the one frontend that writes `DataAddress` rows against real relocations,
/// and the guest that variable names is compiled another way.
const LLVM_GUEST: &str = "POLYTIME_LLVM_GUEST_POLY";

/// What to run when the variable names nothing.
const LLVM_HOW: &str = "point POLYTIME_LLVM_GUEST_POLY at an LLVM-frontend \
     compiled guest, such as the coordinator validation cache's \
     cpu/llvm/MEMORY_GUEST/polyasm_cpu_guest.poly";

/// How many bytes the first data object carries.
///
/// Enough that the second object's placed address cannot equal its ordinal,
/// which is what makes every assertion below tell an ordinal from an address:
/// a guest whose object one sat at address one would hold the claim vacuously.
const FIRST_OBJECT_BYTES: usize = 40;

/// How many bytes the second data object carries.
const SECOND_OBJECT_BYTES: usize = 16;

/// The record the reference names, in the image's own data numbering.
const NAMED_ORDINAL: u32 = 1;

/// The distance into that record the reference names, in bytes.
///
/// Not zero, so an opening that dropped the distance and answered the
/// record's start would fail here rather than pass by coincidence.
const NAMED_OFFSET: u32 = 8;

/// One guest whose entry takes the address of its second data object.
///
/// Built through the format's own encoders and not by hand-writing container
/// bytes, because the encoders are the only correct writers of the format.
/// The body is two rows — the address is taken into `R2`, then the record
/// answers — and the relocation beside it is exactly what a frontend writes:
/// `Absolute32` on the operand's record field, naming ordinal one at a
/// distance of eight.
fn guest_with_two_objects() -> Vec<u8> {
    let register = Register::R2.number();
    let target_index = NAMED_ORDINAL.to_le_bytes();
    let target_offset = NAMED_OFFSET.to_le_bytes();
    let records = [
        InstructionRecord {
            advance: 11,
            opcode: Opcode::DataAddress,
            operand_offset: 2,
            operands: vec![
                register,
                target_index[0],
                target_index[1],
                target_index[2],
                target_index[3],
                target_offset[0],
                target_offset[1],
                target_offset[2],
                target_offset[3],
            ],
        },
        InstructionRecord {
            advance: 2,
            opcode: Opcode::Ret,
            operand_offset: 2,
            operands: Vec::new(),
        },
    ];
    let stream = InstructionStream::try_encoded(&records)
        .expect("the two-row body frames");
    let offset = stream
        .operand_wire_offset(OperandSite {
            instruction: 0,
            operand: 1,
        })
        .expect("the record field of the data address is on the wire");
    let mut image = Image::empty(Some(0));
    image.push_function(Function::defined(DefinedFunction {
        alignment: 4,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: String::from("entry"),
        params: Vec::new(),
        relocations: vec![Relocation {
            addend: 0,
            kind: RelocationKind::Absolute32,
            name: String::new(),
            offset,
            place_offset: 0,
            target: RelocationTarget::Data,
            target_index: NAMED_ORDINAL,
            target_offset: NAMED_OFFSET,
        }],
        returns: Vec::new(),
        stream,
    }));
    image.push_data(Data {
        alignment: None,
        bytes: vec![7; FIRST_OBJECT_BYTES],
        linkage: Linkage::Export,
        name: String::from("alpha"),
        relocations: Vec::new(),
        tls: false,
        writable: false,
    });
    image.push_data(Data {
        alignment: None,
        bytes: vec![9; SECOND_OBJECT_BYTES],
        linkage: Linkage::Export,
        name: String::from("beta"),
        relocations: Vec::new(),
        tls: false,
        writable: true,
    });
    let section =
        executable::encode(&image).expect("the two-object image encodes");
    let header = Header {
        entry: Some(0),
        function_count: 1,
        memory_bytes: 64 << 10,
        source_count: 0,
    };
    encode_container(Container {
        domain: &[],
        header,
        sections: ::core::slice::from_ref(&section),
    })
    .expect("the two-object container encodes")
}

/// Where the linker placed the named record of one guest.
///
/// Read through the linker itself and against the same heap boundary the
/// opening links with, so an expectation here is the placement the opening
/// saw and not a second layout computed another way.
fn named_placement(bytes: &[u8]) -> link::DataPlacement {
    let opened = ::polytime_core::portable::container::decode(bytes)
        .expect("the guest is a container");
    let linked = link::link(link::Linkable {
        sections: &opened.sections,
        header: opened.header,
        heap_end: ::polytime_core::geometry::stack_base(),
    })
    .expect("the guest links");
    linked
        .data_placement(link::DataOrdinal {
            ordinal: NAMED_ORDINAL,
        })
        .expect("the named record is placed")
}

/// The opening answers the record the image declared, not the address the
/// linker wrote, and keeps the address beside it.
#[test]
fn opening_reads_the_record_back_out_of_the_linked_address() {
    let bytes = guest_with_two_objects();
    let placement = named_placement(&bytes);
    assert_ne!(
        placement.start.address, NAMED_ORDINAL,
        "the guest places its second object where ordinal and address \
         cannot be told apart, so every assertion here is vacuous",
    );

    let bodies = Bodies::open(&bytes).expect("the guest opens");
    let Some(OpCode::DataAddress(row)) = Program::at(
        &bodies,
        Site {
            record: 0,
            index: 0,
        },
    ) else {
        panic!("the data address changed rows")
    };
    assert_eq!(
        row.target_index, NAMED_ORDINAL,
        "the record field holds {} where the image declares record {}",
        row.target_index, NAMED_ORDINAL,
    );
    assert_eq!(row.target_offset, NAMED_OFFSET);
    assert_eq!(row.into.register, Register::R2);

    let step = &bodies.steps()[0];
    assert_eq!(
        step.address,
        placement.start.address + NAMED_OFFSET,
        "the linked address is kept beside the identity, not dropped",
    );
}

/// A symbolic rewrite through `Program::replace` reads back symbolically.
#[test]
fn a_replaced_data_address_reads_back_symbolically() {
    let bytes = guest_with_two_objects();
    let mut bodies = Bodies::open(&bytes).expect("the guest opens");
    Program::replace(
        &mut bodies,
        Site {
            record: 0,
            index: 0,
        },
        &OpCode::DataAddress(carried::DataAddress {
            into: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            target_index: 0,
            target_offset: 3,
        }),
    )
    .expect("the data address writes back");
    let Some(OpCode::DataAddress(row)) = Program::at(
        &bodies,
        Site {
            record: 0,
            index: 0,
        },
    ) else {
        panic!("the replaced data address changed rows")
    };
    assert_eq!(row.target_index, 0);
    assert_eq!(row.target_offset, 3);
    assert_eq!(row.into.register, Register::R3);
}

/// The walk hands the row to a machine as the row the image declared.
#[test]
fn the_walk_issues_the_data_address_row() {
    let bytes = guest_with_two_objects();
    let bodies = Bodies::open(&bytes).expect("the guest opens");
    let mut recorder = RecordingMachine::<32>::default();
    recorder.capabilities = Capabilities::NATIVE;
    let mut scratch: Vec<(u32, Shape)> = Vec::new();
    let body = &bodies.bodies()[0];
    walk::direct(walk::Directing {
        bodies: &bodies,
        body,
        plugin: &(),
        machine: &mut recorder,
        scratch: &mut scratch,
        placed: &[],
        here: 0,
        forwarding: true,
        widening: true,
        turning: true,
        ending: true,
    })
    .expect("the two-row body issues through the walk");
    assert_eq!(
        recorder.record(0),
        Some(
            [
                Directive::DataAddress(
                    ::polyasm_format::operands::DataAddress {
                        into: Banked {
                            register: Register::R2,
                            file: IntegerFile
                        },
                        target_index: NAMED_ORDINAL,
                        target_offset: NAMED_OFFSET,
                    }
                ),
                Directive::Directed {
                    opcode: Opcode::Ret,
                    reached: None,
                },
            ]
            .as_slice(),
        ),
    );
}

/// Allocation carries the identity through untouched.
#[test]
fn allocation_carries_the_identity_through() {
    let bytes = guest_with_two_objects();
    let bodies = Bodies::open(&bytes).expect("the guest opens");
    let allocated = allocation::allocate(Allocating {
        program: &bodies,
        target: Target::IndependentBpf,
        entry: 0,
    })
    .expect("the two-row body allocates");
    let step = allocated
        .program
        .steps()
        .iter()
        .find(|step| step.live && step.opcode == Opcode::DataAddress)
        .expect("the data address survives allocation");
    assert_eq!(step.target_index, NAMED_ORDINAL);
    assert_eq!(step.target_offset, NAMED_OFFSET);
}

/// Every `DataAddress` row of a real LLVM-compiled guest names a record the
/// image places, at a distance its extent holds.
///
/// The guest is the artifact whose one such row reached a record-holding
/// machine as linked address 40064 and was refused, so at least one row has
/// to be here for the claim to be about anything.
#[test]
fn every_llvm_data_address_names_a_placed_record() {
    let bytes = common::guest_named(LLVM_GUEST, LLVM_HOW);
    let opened = ::polytime_core::portable::container::decode(&bytes)
        .expect("the LLVM guest is a container");
    let linked = link::link(link::Linkable {
        sections: &opened.sections,
        header: opened.header,
        heap_end: ::polytime_core::geometry::stack_base(),
    })
    .expect("the LLVM guest links");
    let bodies = Bodies::open(&bytes).expect("the LLVM guest opens");
    let mut rows = 0_usize;
    for step in bodies.steps() {
        if step.opcode != Opcode::DataAddress {
            continue;
        }
        rows += 1;
        let placement = linked
            .data_placement(link::DataOrdinal {
                ordinal: step.target_index,
            })
            .unwrap_or_else(|| {
                panic!(
                    "a data address names record {} and the image places \
                     no record there",
                    step.target_index,
                )
            });
        let length = placement.end.address - placement.start.address;
        assert!(
            step.target_offset <= length,
            "a data address leaves record {} at distance {} of {}",
            step.target_index,
            step.target_offset,
            length,
        );
        assert_eq!(
            step.address,
            placement.start.address + step.target_offset,
            "the address kept beside record {} is not where the record \
             was placed",
            step.target_index,
        );
    }
    assert_ne!(
        rows, 0,
        "the LLVM guest carries no data address at all, so this measures \
         nothing",
    );
}
