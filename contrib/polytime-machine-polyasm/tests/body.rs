//! What a frontend builds through this crate, checked by loading it.
//!
//! [`Body`] is the encoder a frontend drives while it is still lowering: it
//! hands out labels before it knows where they land, and it names relocations
//! against symbols it has not placed. So the fixtures here bind labels late,
//! call records that do not exist yet, and reach host operations, and then end
//! the way every fixture in this crate ends, by loading the container and
//! asserting on what the loader saw.
//!
//! Nothing here is about a source language. That is the point of the module
//! being here rather than in a frontend: a frontend stops at PolyASM
//! operations and registers, and everything these fixtures exercise is after
//! that line.

use ::polyasm_format::{
    bank::{IntegerFile, VectorFile},
    decode_container, decode_sections,
    executable::{
        AbiParam, CallingConvention, DefinedFunction, Function, Image, Linkage,
        Opcode, ScalarType, SyscallFunction,
    },
    operands::{self, OpCode},
    register::{Banked, Register},
    syscall::Id,
};
use ::polytime_core::{
    machine::Emitter,
    portable::{
        decode::{Instruction, Program, decode},
        link::{Linkable, LinkedImage, link},
    },
};
use ::polytime_machine_polyasm::{
    Body, Emitted, OPERAND_OFFSET, RECORD_ALIGNMENT, image,
};

/// Opens a body at the pitch every producer in this tree writes at.
fn body() -> Body {
    Body::new(OPERAND_OFFSET)
}

/// Wraps finished bodies as one image and answers the file it spells.
///
/// The names are the caller's here, which is the whole difference between
/// this road and the one a directed machine takes: a frontend knows what its
/// records are called and does not need one synthesised.
fn file(records: Vec<(&str, Emitted)>) -> Vec<u8> {
    let mut built = Image::empty(Some(0));
    for (name, emitted) in records {
        built.push_function(Function::defined(DefinedFunction {
            alignment: RECORD_ALIGNMENT,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: name.to_owned(),
            params: Vec::new(),
            relocations: emitted.relocations,
            returns: vec![AbiParam::normal(ScalarType::I64)],
            stream: emitted.stream,
        }));
    }
    image::envelope(&built, 1).expect("a file is written")
}

/// Where a heap this image never names would end.
///
/// Absent, and absence is what these fixtures mean: a body here addresses the
/// memory the header declares and asks the linker for no boundary above it.
const NAMES_NO_HEAP: Option<u64> = None;

/// Loads one container the way the runtime loads one.
fn loaded(bytes: &[u8]) -> (LinkedImage, Program) {
    let view = decode_container(bytes).expect("the bytes are a container");
    let header = view.header();
    let sections =
        decode_sections(view.payload()).expect("the payload has sections");
    let linked = link(Linkable {
        sections: &sections,
        header,
        heap_end: NAMES_NO_HEAP,
    })
    .expect("the image links");
    let program = decode(&linked.functions).expect("the image decodes");
    (linked, program)
}

/// Answers every instruction one record decoded to.
fn steps<'a>(program: &'a Program, record: u32) -> Vec<&'a Instruction> {
    let function = program
        .function_by_record(record)
        .expect("the image defines that record");
    (0..function.count)
        .map(|step| {
            program
                .at(function.first + step)
                .expect("the record names a step it has")
        })
        .collect()
}

/// A label a branch named before it is bound lands where it is bound.
#[test]
fn a_forward_label_is_bound_once_every_instruction_is_placed() {
    let mut body = body();
    let past = body.label();
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            immediate: 1,
        }),
    )
    .expect("a constant is written");
    Emitter::emit(
        &mut body,
        &OpCode::BrIfNot(operands::BrIfNot {
            condition: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            target: u32::try_from(past).expect("the label fits a step"),
        }),
    )
    .expect("a branch is written");
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: 2,
        }),
    )
    .expect("a constant is written");
    body.bind(past).expect("a label is bound");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    let emitted = body.finish().expect("the body closed");

    let bytes = file(vec![("entry", emitted)]);
    let (_, program) = loaded(&bytes);

    let function = program
        .function_by_record(0)
        .expect("the image defines that record");
    let body = steps(&program, 0);
    assert_eq!(body[1].opcode, Opcode::BrIfNot);
    assert_eq!(body[1].target_index, Some(function.first + 3));
}

/// A backward transfer is measured from the instruction it leaves.
#[test]
fn a_backward_transfer_is_measured_from_the_instruction_it_leaves() {
    let mut body = body();
    let again = body.label();
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            immediate: 10,
        }),
    )
    .expect("a constant is written");
    body.bind(again).expect("a label is bound");
    Emitter::emit(
        &mut body,
        &OpCode::Xsub64U8(operands::Xsub64U8 {
            into: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            immediate: 1,
        }),
    )
    .expect("a decrement is written");
    Emitter::emit(
        &mut body,
        &OpCode::BrIf(operands::BrIf {
            condition: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            target: u32::try_from(again).expect("the label fits a step"),
        }),
    )
    .expect("a branch is written");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    let emitted = body.finish().expect("the body closed");

    let bytes = file(vec![("entry", emitted)]);
    let (_, program) = loaded(&bytes);

    let function = program
        .function_by_record(0)
        .expect("the image defines that record");
    let body = steps(&program, 0);
    assert_eq!(body[2].target_index, Some(function.first + 1));
}

/// A call names a record through a relocation, and never through a distance.
#[test]
fn a_call_names_a_record_through_a_relocation_rather_than_a_distance() {
    let mut caller = body();
    Emitter::emit(&mut caller, &OpCode::Call(operands::Call { record: 1 }))
        .expect("a call is written");
    Emitter::emit(&mut caller, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    let caller = caller.finish().expect("the body closed");

    let mut callee = body();
    Emitter::emit(
        &mut callee,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            immediate: 42,
        }),
    )
    .expect("a constant is written");
    Emitter::emit(&mut callee, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    let callee = callee.finish().expect("the body closed");

    assert_eq!(caller.relocations.len(), 1);
    let bytes = file(vec![("aentry", caller), ("callee", callee)]);
    let (linked, program) = loaded(&bytes);

    assert_eq!(linked.functions.len(), 2);
    let target = program
        .function_by_record(1)
        .expect("the image defines the callee");
    assert_eq!(steps(&program, 0)[0].target_index, Some(target.first));
}

/// A host call carries the relocation the loader reads it through.
#[test]
fn a_host_call_carries_the_relocation_the_loader_reads_it_through() {
    let ordinal = Id::ClockWallClockNowRaw.to_byte();
    let mut entry = body();
    Emitter::emit(
        &mut entry,
        &OpCode::CallIndirectHost(operands::CallIndirectHost {
            syscall: ordinal,
        }),
    )
    .expect("a host call is written");
    Emitter::emit(&mut entry, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    let entry = entry.finish().expect("the body closed");

    assert_eq!(entry.relocations.len(), 1);
    let mut built = Image::empty(Some(0));
    built.push_function(Function::defined(DefinedFunction {
        alignment: RECORD_ALIGNMENT,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: "Aentry".to_owned(),
        params: Vec::new(),
        relocations: entry.relocations,
        returns: Vec::new(),
        stream: entry.stream,
    }));
    let descriptor = ::polyasm_format::syscall::by_id(ordinal)
        .expect("the id is registered");
    built.push_function(Function::syscall(SyscallFunction {
        call_conv: CallingConvention::Fast,
        name: descriptor.name().to_owned(),
        params: descriptor
            .params()
            .iter()
            .map(|slot| {
                slot.at(::polyasm_format::syscall::PointerWidth::Bits64)
            })
            .collect(),
        returns: descriptor
            .returns()
            .iter()
            .map(|slot| {
                slot.at(::polyasm_format::syscall::PointerWidth::Bits64)
            })
            .collect(),
        syscall_id: ordinal,
    }));
    let bytes = image::envelope(&built, 1).expect("a file is written");
    let (linked, program) = loaded(&bytes);

    assert_eq!(linked.imports, [Id::ClockWallClockNowRaw]);
    assert_eq!(steps(&program, 0)[0].opcode, Opcode::CallIndirectHost);
}

/// Frontend bodies encode dedicated ePipe and work-lifecycle rows directly,
/// without manufacturing a host-call relocation beside them.
#[test]
fn dedicated_epipe_and_runtime_rows_need_no_body_relocation() {
    let mut entry = body();
    Emitter::emit(
        &mut entry,
        &OpCode::EpipeRunHost(operands::EpipeRunHost {
            answer: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            return_slot: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            command_pointer: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            command_length: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
        }),
    )
    .expect("an ePipe host run is written");
    Emitter::emit(
        &mut entry,
        &OpCode::RuntimeWorkRead(operands::RuntimeWorkRead {
            answer: Banked {
                register: Register::R4,
                file: IntegerFile,
            },
        }),
    )
    .expect("a work read is written");
    Emitter::emit(
        &mut entry,
        &OpCode::RuntimeWorkAbort(operands::RuntimeWorkAbort {
            target: Banked {
                register: Register::R5,
                file: IntegerFile,
            },
        }),
    )
    .expect("a work abort is written");
    Emitter::emit(
        &mut entry,
        &OpCode::RuntimeWorkWake(operands::RuntimeWorkWake {
            target: Banked {
                register: Register::R6,
                file: IntegerFile,
            },
        }),
    )
    .expect("a work wake is written");
    Emitter::emit(
        &mut entry,
        &OpCode::RuntimeWorkWakeCurrent(operands::RuntimeWorkWakeCurrent {}),
    )
    .expect("a current-work wake is written");
    Emitter::emit(&mut entry, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    let entry = entry.finish().expect("the body closed");

    assert!(entry.relocations.is_empty());
    let bytes = file(vec![("Aentry", entry)]);
    let (linked, program) = loaded(&bytes);
    let instructions = steps(&program, 0);

    assert!(linked.imports.is_empty());
    assert_eq!(
        instructions
            .iter()
            .map(|instruction| instruction.opcode)
            .collect::<Vec<_>>(),
        [
            Opcode::EpipeRunHost,
            Opcode::RuntimeWorkRead,
            Opcode::RuntimeWorkAbort,
            Opcode::RuntimeWorkWake,
            Opcode::RuntimeWorkWakeCurrent,
            Opcode::Ret,
        ]
    );
    assert_eq!(
        instructions[0].regs[..4],
        [
            Some(Register::R0),
            Some(Register::R1),
            Some(Register::R2),
            Some(Register::R3),
        ]
    );
    assert_eq!(instructions[1].regs[0], Some(Register::R4));
    assert_eq!(instructions[2].regs[0], Some(Register::R5));
    assert_eq!(instructions[3].regs[0], Some(Register::R6));
    assert!(instructions[4].regs.iter().all(Option::is_none));
}

/// A lane index rides in the field its schema names, and no register does.
///
/// Two schemas carry a lane index and they carry it one byte apart. The
/// two-register spelling puts it where the third register would stand, so a
/// decoder reads it as an immediate; the three-register one puts it after
/// three registers, so a decoder reads it as `aux`. A body that wrote the
/// index at the two-register distance would name a register by a lane number
/// and a lane by whatever register the caller meant, and both readings
/// decode — which is why what is asserted here is not that the bytes came
/// back, but *which field each one came back in*.
///
/// The insertion and the extraction are written together for that reason.
/// One of each schema, side by side, and the numbers chosen so no two of
/// them are equal: the lane is a number no register in either instruction
/// carries, so an operand written one byte out lands somewhere this can see.
#[test]
fn a_lane_index_lands_in_the_field_its_schema_names() {
    let mut body = body();
    Emitter::emit(
        &mut body,
        &OpCode::VInsertX32(operands::VInsertX32 {
            into: Banked {
                register: Register::R3,
                file: VectorFile,
            },
            from: Banked {
                register: Register::R4,
                file: VectorFile,
            },
            lane_source: Banked {
                register: Register::R5,
                file: IntegerFile,
            },
            lane: 9,
        }),
    )
    .expect("an insertion is written");
    Emitter::emit(
        &mut body,
        &OpCode::XExtractV32x4(operands::XExtractV32x4 {
            into: Banked {
                register: Register::R6,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R7,
                file: VectorFile,
            },
            immediate: 2,
        }),
    )
    .expect("an extraction is written");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    let emitted = body.finish().expect("the body closed");

    let bytes = file(vec![("entry", emitted)]);
    let (_, program) = loaded(&bytes);
    let placed = steps(&program, 0);

    assert_eq!(placed[0].opcode, Opcode::VInsertX32);
    assert_eq!(
        placed[0].regs[..3],
        [Register::named(3), Register::named(4), Register::named(5)],
        "an insertion named registers this body did not write",
    );
    assert_eq!(
        placed[0].aux, 9,
        "an insertion's lane is not in the field its schema names",
    );
    assert_eq!(
        placed[0].immediate, 0,
        "an insertion placed its lane in the immediate, which is the \
         two-register schema's field and not this one's",
    );

    assert_eq!(placed[1].opcode, Opcode::XExtractV32x4);
    assert_eq!(
        placed[1].regs[..2],
        [Register::named(6), Register::named(7)],
        "an extraction named registers this body did not write",
    );
    assert_eq!(
        placed[1].immediate, 2,
        "an extraction's lane is not in the field its schema names",
    );
}

/// A packed operand carries the upper half of the file as well as the lower.
///
/// Three register numbers ride in one word at five bits each, and every
/// fixture that ever wrote one named a register below sixteen. Sixteen
/// numbers fit four bits, so the fifth bit of every field stood at zero in
/// every one of them: a reader recovering four bits instead of five answers
/// exactly what a reader recovering five answers, at every value any fixture
/// had ever put on the line, and the whole set stays green while the top half
/// of the register file is unreadable.
///
/// So the three named here are all at or above sixteen and no two of them
/// carry the same low four bits. A reader one bit short answers `1`, `8` and
/// `15` for them, which is three registers this body did not write and three
/// this body cannot be confused with.
#[test]
fn a_packed_operand_carries_a_register_from_the_upper_half_of_the_file() {
    let mut body = body();
    Emitter::emit(
        &mut body,
        &OpCode::Xadd64(operands::Xadd64 {
            into: Banked {
                register: Register::R17,
                file: IntegerFile,
            },
            lhs: Banked {
                register: Register::R24,
                file: IntegerFile,
            },
            rhs: Banked {
                register: Register::R31,
                file: IntegerFile,
            },
        }),
    )
    .expect("a packed step is written");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    let emitted = body.finish().expect("the body closed");

    let bytes = file(vec![("entry", emitted)]);
    let (_, program) = loaded(&bytes);
    let placed = steps(&program, 0);

    assert_eq!(placed[0].opcode, Opcode::Xadd64);
    assert_eq!(
        placed[0].regs[..3],
        [
            Register::named(17),
            Register::named(24),
            Register::named(31)
        ],
        "a packed operand lost the fifth bit of a register's name, so every \
         register at or above sixteen reads as the one fifteen below it",
    );
}

/// A branch naming a label nothing bound is refused when the body closes.
#[test]
fn a_branch_naming_a_label_nothing_bound_is_refused_when_the_body_closes() {
    let mut body = body();
    let never = body.label();
    Emitter::emit(
        &mut body,
        &OpCode::Jump(operands::Jump {
            target: u32::try_from(never).expect("a label fits the target"),
        }),
    )
    .expect("a jump is written");
    assert!(body.finish().is_err());
}

/// A data object's address is placed in a field the registry reads as signed.
///
/// [`Body::address_of`] lands `RelocationKind::Absolute32`, which
/// [`::polyasm_format::immediate::relocated`] calls unsigned, on `Xconst32`,
/// whose field [`::polyasm_format::immediate::immediate`] calls signed. The
/// two answers are about the same four bytes, and the registry holds no
/// unsigned four-byte integer constant to land them on instead, which
/// `polyasm-format`'s own
/// `the_registry_holds_no_unsigned_four_byte_integer_constant` states and
/// holds.
///
/// So this pins the disagreement and pins its bound. The bound is what makes
/// the row the right one to keep: a data object is placed below the end of
/// the initialized data, an address there is far under what the signed field
/// reaches, and the linker refuses a placement it cannot write rather than
/// wrapping one. The addresses that can carry a top bit are the heap
/// boundaries the host answers for, and the LLVM lane clears the top on those
/// and on nothing else, which
/// `benchmarks/progressing/agent-mach-unsigned-pointer-cost.sh` counts at 225
/// masked addresses in 2645944 instructions.
///
/// Moving this row to `Xconst64` closes the disagreement and spends four more
/// immediate bytes at every symbol address in the image, which the measured
/// figure above does not buy back. This turning red is a producer changing
/// which row it places an address on, and that is a decision, not a detail.
#[test]
fn a_data_objects_address_is_placed_in_a_field_the_registry_reads_as_signed() {
    use ::polyasm_format::{
        executable::{Data, RelocationKind},
        immediate::{Immediate, immediate, relocated},
    };

    let mut reader = body();
    Emitter::emit(
        &mut reader,
        &OpCode::Xconst32(operands::Xconst32 {
            into: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            immediate: 0,
        }),
    )
    .expect("an address is written");
    Emitter::emit(&mut reader, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    let emitted = reader.finish().expect("the body closed");

    let mut built = Image::empty(Some(0));
    built.push_function(Function::defined(DefinedFunction {
        alignment: RECORD_ALIGNMENT,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: "entry".to_owned(),
        params: Vec::new(),
        relocations: emitted.relocations,
        returns: vec![AbiParam::normal(ScalarType::I64)],
        stream: emitted.stream,
    }));
    built.push_data(Data {
        alignment: Some(1),
        bytes: vec![7, 7, 7, 7],
        linkage: Linkage::Local,
        name: "object".to_owned(),
        relocations: Vec::new(),
        tls: false,
        writable: false,
    });
    let bytes = image::envelope(&built, 1).expect("a file is written");
    let (linked, program) = loaded(&bytes);

    let placed = steps(&program, 0);
    assert_eq!(
        placed[0].opcode,
        Opcode::Xconst32,
        "an address is no longer placed on the four-byte signed constant, \
         which is the row this whole claim is about",
    );
    assert_eq!(
        (
            immediate(Opcode::Xconst32),
            relocated(RelocationKind::Absolute32),
        ),
        (Some(Immediate::Signed), Immediate::Unsigned),
        "the row and the relocation stopped disagreeing about the four bytes \
         they share, so the mask the LLVM lane spends is no longer buying \
         anything",
    );

    assert!(
        !linked.data.is_empty(),
        "the linker placed no data, so the address below is not an address",
    );
    let address = placed[0].immediate;
    assert!(
        (0..=i64::from(i32::MAX)).contains(&address),
        "the address this record carries is {address}, which is outside what \
         the signed field reaches; a data object placed there is the guest \
         reading a negative pointer, and it is the placement the LLVM lane's \
         mask exists for",
    );
}
