//! What this crate writes, checked by loading it.
//!
//! Every fixture here is named for the shape it exercises, and each one ends
//! the same way: the bytes are handed to the container decoder, the section
//! decoder, the linker and the instruction decoder, the path a `.poly` takes to
//! become runnable, and the same one `polytime-backend-aot` and the portable
//! runtime take. A test that checked the bytes against a table this crate also
//! wrote would agree with itself and with nothing else, so what is asserted is
//! what the loader saw: which instruction, which register, which landing.

use ::wasm_direct_core::primitive::ShortPrimitive;

use ::polyasm_format::{
    Header, Section, SectionKind, decode_container, decode_sections,
    executable::{self, Image, Linkage, Opcode},
    operands,
    syscall::{self, Id},
};
use ::polytime_core::machine::Emitter;
use ::polytime_core::portable::{
    abi::REGISTER_SET_WIDTH,
    decode::{Instruction, Program, decode},
    link::{LinkedImage, link},
};
use ::polytime_machine_polyasm::{
    PolyasmMachine, PolyasmMachineOptions, image,
};

/// A machine wide enough for every body these fixtures write.
type Fixture = PolyasmMachine<REGISTER_SET_WIDTH, 4096, 256>;

/// Answers a machine that takes no spelling choice it does not have to.
///
/// The plain policy, so a fixture that asserts on an opcode names the
/// instruction the directive asked for rather than the narrowest one that
/// held the value.
fn machine() -> Box<Fixture> {
    Box::new(Fixture::new(PolyasmMachineOptions::plain()))
}

/// Where a heap this image never names would end.
///
/// Absent, and absence is what these fixtures mean: a body here addresses the
/// memory the header declares and asks the linker for no boundary above it.
/// The linker gained this parameter and the fixtures below did not follow, so
/// every test target of this crate stopped building and nothing said so.
const NAMES_NO_HEAP: Option<u64> = None;

/// Loads one container the way the runtime loads one, and answers what it
/// saw.
///
/// Four steps and no shortcut: the envelope, the section table, the linker
/// and the instruction decoder. Anything this crate got wrong about a frame,
/// a relocation, a name or a header is a refusal in one of them.
fn loaded(bytes: &[u8]) -> (LinkedImage, Program) {
    let view = decode_container(bytes).expect("the bytes are a container");
    let header = view.header();
    let sections =
        decode_sections(view.payload()).expect("the payload has sections");
    let linked =
        link(&sections, header, NAMES_NO_HEAP).expect("the image links");
    let program = decode(&linked.functions).expect("the image decodes");
    (linked, program)
}

/// Reads one container the way an ahead-of-time backend reads one.
///
/// Three steps, which are the whole body of
/// `polytime_backend_aot::decode_program`: the envelope, the section table, and
/// the one section that is a PolyASM executable. It is spelled here against
/// `polyasm-format` rather than taken as a dependency so that a fixture about
/// this crate fails for reasons in this crate.
fn decoded(bytes: &[u8]) -> (Header, Image) {
    let view = decode_container(bytes).expect("the bytes are a container");
    let sections: Vec<Section> =
        decode_sections(view.payload()).expect("the payload has sections");
    let section = sections
        .iter()
        .find(|section| {
            section.standardized_kind() == SectionKind::PolytimeExecutable
        })
        .expect("the container carries a PolyASM executable");
    let image = executable::decode(section).expect("the executable decodes");
    (view.header(), image)
}

/// Answers every instruction one record decoded to.
fn body<'a>(program: &'a Program, record: u32) -> Vec<&'a Instruction> {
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

/// Answers every opcode one record decoded to.
fn opcodes(program: &Program, record: u32) -> Vec<Opcode> {
    body(program, record)
        .iter()
        .map(|instruction| instruction.opcode)
        .collect()
}

/// A file this crate wrote is one an ahead-of-time backend can read.
///
/// The header has to agree with the executable section about the entry and
/// about how many functions there are, or the linker refuses the pair; and
/// every record a call names has to be defined, or the relocation resolves to
/// nothing. Both are asserted on the decoded image rather than on the bytes.
#[test]
fn a_file_this_crate_wrote_is_one_a_backend_can_read() {
    let ordinal = Id::RuntimeCurrentId.to_byte();
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_Call(&mut machine, &operands::Call { record: 2 })
        .expect("a call is written");
    Emitter::emit_CallIndirectHost(&mut machine, &operands::CallIndirectHost {
        syscall: ordinal,
    })
    .expect("a host call is written");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let bytes = image::encode(&machine).expect("a file is written");
    let (header, decoded) = decoded(&bytes);

    assert_eq!(header.entry, decoded.entry());
    assert_eq!(header.function_count.to_usize(), decoded.functions().len());
    assert_eq!(decoded.functions().len(), 4);
    assert!(
        decoded.functions()[..3]
            .iter()
            .all(|function| function.is_defined())
    );
    assert_eq!(decoded.functions()[3].linkage(), Linkage::Import);
    assert_eq!(decoded.functions()[3].syscall_id(), Some(ordinal));
    let names: Vec<&str> = decoded
        .functions()
        .iter()
        .map(|function| function.name())
        .collect();
    assert!(names.windows(2).all(|pair| pair[0] < pair[1]));
}

/// A record that only computes is written as one run of instructions.
#[test]
fn a_record_without_transfers_is_one_run() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_Xconst64(&mut machine, &operands::Xconst64 {
        into: 0,
        immediate: 7,
    })
    .expect("a constant is placed");
    Emitter::emit_Xconst64(&mut machine, &operands::Xconst64 {
        into: 1,
        immediate: 35,
    })
    .expect("a constant is placed");
    Emitter::emit_Xadd64(&mut machine, &operands::Xadd64 {
        into: 2,
        lhs: 0,
        rhs: 1,
    })
    .expect("a sum is written");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let bytes = image::encode(&machine).expect("a file is written");
    let (linked, program) = loaded(&bytes);

    assert_eq!(linked.entry, Some(0));
    assert_eq!(linked.functions.len(), 1);
    assert_eq!(
        opcodes(&program, 0),
        [
            Opcode::Xconst64,
            Opcode::Xconst64,
            Opcode::Xadd64,
            Opcode::Ret
        ]
    );
    let steps = body(&program, 0);
    assert_eq!(steps[0].immediate, 7);
    assert_eq!(steps[1].immediate, 35);
    assert_eq!(&steps[2].regs[..3], &[2, 0, 1]);
}

/// A record that branches backward lands where the label is marked.
#[test]
fn a_record_that_branches_backward_lands_where_it_was_marked() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_Xconst64(&mut machine, &operands::Xconst64 {
        into: 0,
        immediate: 10,
    })
    .expect("a constant is placed");
    Emitter::emit_label(&mut machine, 1).expect("a landing is marked");
    Emitter::emit_Xsub64U8(&mut machine, &operands::Xsub64U8 {
        into: 0,
        from: 0,
        immediate: 1,
    })
    .expect("a decrement is written");
    Emitter::emit_BrIf(&mut machine, &operands::BrIf {
        condition: 0,
        target: 1,
    })
    .expect("a branch is written");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let bytes = image::encode(&machine).expect("a file is written");
    let (_, program) = loaded(&bytes);

    assert_eq!(
        opcodes(&program, 0),
        [
            Opcode::Xconst64,
            Opcode::Xsub64U8,
            Opcode::BrIf,
            Opcode::Ret
        ]
    );
    let function = program
        .function_by_record(0)
        .expect("the image defines that record");
    let steps = body(&program, 0);
    assert_eq!(steps[2].target_index, Some(function.first + 1));
}

/// A record that branches forward reaches a landing directed after it.
#[test]
fn a_record_that_branches_forward_reaches_a_later_landing() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_Xconst64(&mut machine, &operands::Xconst64 {
        into: 0,
        immediate: 1,
    })
    .expect("a constant is placed");
    Emitter::emit_BrIfNot(&mut machine, &operands::BrIfNot {
        condition: 0,
        target: 3,
    })
    .expect("a branch is written");
    Emitter::emit_Xconst64(&mut machine, &operands::Xconst64 {
        into: 1,
        immediate: 2,
    })
    .expect("a constant is placed");
    Emitter::emit_label(&mut machine, 3).expect("a landing is marked");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let bytes = image::encode(&machine).expect("a file is written");
    let (_, program) = loaded(&bytes);

    let function = program
        .function_by_record(0)
        .expect("the image defines that record");
    let steps = body(&program, 0);
    assert_eq!(steps[1].opcode, Opcode::BrIfNot);
    assert_eq!(steps[1].target_index, Some(function.first + 3));
}

/// A load and a store do not share an operand order.
///
/// PolyASM spells a store's value register after its address and a load's
/// before it, so an encoder that treated one as the other with two operands
/// swapped would produce a body that reads and writes the wrong registers.
/// This is the fixture that would catch it.
#[test]
fn a_load_and_a_store_do_not_share_an_operand_order() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_XLoad64LeO32(&mut machine, &operands::XLoad64LeO32 {
        value: 3,
        base: 1,
        displacement: 24,
    })
    .expect("a load is written");
    Emitter::emit_XStore64LeO32(&mut machine, &operands::XStore64LeO32 {
        value: 4,
        base: 2,
        displacement: -8,
    })
    .expect("a store is written");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let bytes = image::encode(&machine).expect("a file is written");
    let (_, program) = loaded(&bytes);

    let steps = body(&program, 0);
    assert_eq!(steps[0].regs[0], 3);
    assert_eq!(steps[0].regs[1], 1);
    assert_eq!(steps[0].immediate, 24);
    assert_eq!(steps[1].regs[0], 4);
    assert_eq!(steps[1].regs[1], 2);
    assert_eq!(steps[1].immediate, -8);
}

/// A call between two records is linked rather than guessed.
#[test]
fn a_call_between_two_records_is_linked_rather_than_guessed() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_Call(&mut machine, &operands::Call { record: 1 })
        .expect("a call is written");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    Emitter::open(&mut machine, 1).expect("a record opened");
    Emitter::emit_Xconst64(&mut machine, &operands::Xconst64 {
        into: 0,
        immediate: 42,
    })
    .expect("a constant is placed");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let bytes = image::encode(&machine).expect("a file is written");
    let (linked, program) = loaded(&bytes);

    assert_eq!(linked.functions.len(), 2);
    let callee = program
        .function_by_record(1)
        .expect("the image defines the callee");
    let steps = body(&program, 0);
    assert_eq!(steps[0].opcode, Opcode::Call);
    assert_eq!(steps[0].target_index, Some(callee.first));
}

/// A call naming a record nothing opened still produces a file that links.
///
/// The record exists and this image cannot run it, which is a refusal at the
/// call, and the container still builds.
#[test]
fn a_call_naming_a_record_nothing_opened_still_links() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_Call(&mut machine, &operands::Call { record: 1 })
        .expect("a call is written");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let bytes = image::encode(&machine).expect("a file is written");
    let (linked, program) = loaded(&bytes);

    assert_eq!(linked.functions.len(), 2);
    assert_eq!(opcodes(&program, 1), [Opcode::Trap]);
}

/// A host call is imported by the image that reaches it.
///
/// The loader refuses a program naming a host call the image did not import,
/// so the import is derived from the instruction rather than declared beside
/// it, and this is what proves the derivation happened.
#[test]
fn a_host_call_is_imported_by_the_image_that_reaches_it() {
    let ordinal = Id::RuntimeCurrentId.to_byte();
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_CallIndirectHost(&mut machine, &operands::CallIndirectHost {
        syscall: ordinal,
    })
    .expect("a host call is written");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let bytes = image::encode(&machine).expect("a file is written");
    let (linked, program) = loaded(&bytes);

    assert_eq!(linked.imports, [Id::RuntimeCurrentId]);
    assert_eq!(
        opcodes(&program, 0),
        [Opcode::CallIndirectHost, Opcode::Ret]
    );
    assert_eq!(
        body(&program, 0)[0].aux,
        u32::from(
            syscall::by_id(ordinal)
                .expect("the id is registered")
                .id()
                .to_byte()
        )
    );
}

/// A frame this machine opens is the pair PolyASM spells it in.
#[test]
fn a_frame_is_opened_and_closed_as_the_pair_it_is_spelled_in() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_PushFrame(&mut machine, &operands::PushFrame {})
        .expect("a frame opened");
    Emitter::emit_StackAlloc32(&mut machine, &operands::StackAlloc32 {
        word: 64,
    })
    .expect("a reservation is written");
    Emitter::emit_XmovFp(&mut machine, &operands::XmovFp { into: 1 })
        .expect("a frame pointer is read");
    Emitter::emit_StackFree32(&mut machine, &operands::StackFree32 {
        word: 64,
    })
    .expect("a release is written");
    Emitter::emit_PopFrame(&mut machine, &operands::PopFrame {})
        .expect("a frame closed");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let bytes = image::encode(&machine).expect("a file is written");
    let (_, program) = loaded(&bytes);

    assert_eq!(
        opcodes(&program, 0),
        [
            Opcode::PushFrame,
            Opcode::StackAlloc32,
            Opcode::XmovFp,
            Opcode::StackFree32,
            Opcode::PopFrame,
            Opcode::Ret,
        ]
    );
    let steps = body(&program, 0);
    assert_eq!(steps[1].aux, 64);
    assert_eq!(steps[2].regs[0], 1);
}

/// A register the packed halfword cannot hold is refused where it is named.
#[test]
fn a_register_the_packed_halfword_cannot_hold_is_refused() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    assert!(
        Emitter::emit_Xadd64(&mut machine, &operands::Xadd64 {
            into: 40,
            lhs: 0,
            rhs: 1,
        })
        .is_err()
    );
}

/// An entry naming a record nothing wrote is refused before anything encodes.
#[test]
fn an_entry_naming_a_record_nothing_wrote_is_refused() {
    let mut machine = Box::new(Fixture::new(PolyasmMachineOptions {
        entry: 4,
        ..PolyasmMachineOptions::plain()
    }));
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    assert!(image::encode(&machine).is_err());
}

/// A container written into a slice is the same file as the one answered.
#[test]
fn a_container_written_into_a_slice_is_the_file_that_was_answered() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let bytes = image::encode(&machine).expect("a file is written");
    let mut lent = vec![0_u8; bytes.len()];
    let written = image::container(&machine, &mut lent)
        .expect("a file is written into the slice");

    assert_eq!(written, bytes.len());
    assert_eq!(lent, bytes);
    assert!(image::container(&machine, &mut lent[..bytes.len() - 1]).is_err());
}
