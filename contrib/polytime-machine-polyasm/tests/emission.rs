//! What this crate writes, checked by loading it.
//!
//! Every fixture here is named for the shape it exercises, and each one ends
//! the same way: the bytes are handed to the container decoder, the section
//! decoder, the linker and the instruction decoder -- the path a `.poly`
//! takes to become runnable, and the same one `polytime-backend-aot` and the
//! portable runtime take. A test that checked the bytes against a table this
//! crate also wrote would agree with itself and with nothing else, so what is
//! asserted is what the loader saw: which instruction, which register, which
//! landing.

use ::polyasm_format::{
    Header, Section, SectionKind, decode_container, decode_sections,
    executable::{self, Image, Linkage, Opcode},
    syscall::{self, Id},
};
use ::polytime_core::machine::Machine;
use ::polytime_machine_polyasm::{
    PolyasmImageOptions, PolyasmMachine, PolyasmMachineOptions, image,
};
use ::polytime_portable::portable::{
    abi::REGISTER_SET_WIDTH,
    decode::{Instruction, Program, decode},
    link::{LinkedImage, link},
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

/// Answers the container policy every fixture writes under.
fn policy() -> PolyasmImageOptions {
    PolyasmImageOptions::fixed()
}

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
    let linked = link(&sections, header).expect("the image links");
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
            section.standardized_kind() == Some(SectionKind::PolytimeExecutable)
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
    let ordinal = Id::RuntimeCurrentId as u8;
    let mut machine = machine();
    machine.open(0).expect("a record opened");
    machine.emit_call(2).expect("a call was written");
    machine
        .emit_host_call(u32::from(ordinal))
        .expect("a host call was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");

    let bytes = image::encode(&machine, &policy()).expect("a file was written");
    let (header, decoded) = decoded(&bytes);

    assert_eq!(header.entry(), decoded.entry());
    assert_eq!(header.function_count() as usize, decoded.functions().len());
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
    machine.open(0).expect("a record opened");
    machine.emit_const(0, 7).expect("a constant was placed");
    machine.emit_const(1, 35).expect("a constant was placed");
    machine
        .emit_binary(u32::from(Opcode::Xadd64.tag()), 2, 0, 1)
        .expect("a sum was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");

    let bytes = image::encode(&machine, &policy()).expect("a file was written");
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

/// A record that branches backward lands where the label was marked.
#[test]
fn a_record_that_branches_backward_lands_where_it_was_marked() {
    let mut machine = machine();
    machine.open(0).expect("a record opened");
    machine.emit_const(0, 10).expect("a constant was placed");
    machine.emit_label(1).expect("a landing was marked");
    machine
        .emit_binary_constant(u32::from(Opcode::Xsub64U8.tag()), 0, 0, 1)
        .expect("a decrement was written");
    machine
        .emit_branch(u32::from(Opcode::BrIf.tag()), 0, 0, 0, 1)
        .expect("a branch was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");

    let bytes = image::encode(&machine, &policy()).expect("a file was written");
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
    machine.open(0).expect("a record opened");
    machine.emit_const(0, 1).expect("a constant was placed");
    machine
        .emit_branch(u32::from(Opcode::BrIfNot.tag()), 0, 0, 0, 3)
        .expect("a branch was written");
    machine.emit_const(1, 2).expect("a constant was placed");
    machine.emit_label(3).expect("a landing was marked");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");

    let bytes = image::encode(&machine, &policy()).expect("a file was written");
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
    machine.open(0).expect("a record opened");
    machine
        .emit_load(u32::from(Opcode::XLoad64LeO32.tag()), 3, 1, 24)
        .expect("a load was written");
    machine
        .emit_store(u32::from(Opcode::XStore64LeO32.tag()), 4, 2, -8)
        .expect("a store was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");

    let bytes = image::encode(&machine, &policy()).expect("a file was written");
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
    machine.open(0).expect("a record opened");
    machine.emit_call(1).expect("a call was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    machine.open(1).expect("a record opened");
    machine.emit_const(0, 42).expect("a constant was placed");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");

    let bytes = image::encode(&machine, &policy()).expect("a file was written");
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
/// call rather than a container that would not build.
#[test]
fn a_call_naming_a_record_nothing_opened_still_links() {
    let mut machine = machine();
    machine.open(0).expect("a record opened");
    machine.emit_call(1).expect("a call was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");

    let bytes = image::encode(&machine, &policy()).expect("a file was written");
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
    let ordinal = Id::RuntimeCurrentId as u8;
    let mut machine = machine();
    machine.open(0).expect("a record opened");
    machine
        .emit_host_call(u32::from(ordinal))
        .expect("a host call was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");

    let bytes = image::encode(&machine, &policy()).expect("a file was written");
    let (linked, program) = loaded(&bytes);

    assert_eq!(linked.imports, [Id::RuntimeCurrentId]);
    assert_eq!(
        opcodes(&program, 0),
        [Opcode::CallIndirectHost, Opcode::Ret]
    );
    assert_eq!(
        body(&program, 0)[0].aux,
        u32::from(
            syscall::by_id(ordinal).expect("the id is registered").id() as u8
        )
    );
}

/// A frame this machine opens is the pair PolyASM spells it in.
#[test]
fn a_frame_is_opened_and_closed_as_the_pair_it_is_spelled_in() {
    let mut machine = machine();
    machine.open(0).expect("a record opened");
    machine.emit_frame_open(64).expect("a frame opened");
    machine
        .emit_frame_pointer(1)
        .expect("a frame pointer was read");
    machine.emit_frame_close(64).expect("a frame closed");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");

    let bytes = image::encode(&machine, &policy()).expect("a file was written");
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

/// A register the packed halfword cannot hold is refused where it was named.
#[test]
fn a_register_the_packed_halfword_cannot_hold_is_refused() {
    let mut machine = machine();
    machine.open(0).expect("a record opened");
    assert!(
        machine
            .emit_binary(u32::from(Opcode::Xadd64.tag()), 40, 0, 1)
            .is_err()
    );
}

/// An entry naming a record nothing wrote is refused before anything encodes.
#[test]
fn an_entry_naming_a_record_nothing_wrote_is_refused() {
    let mut machine = machine();
    machine.open(0).expect("a record opened");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");

    let options = PolyasmImageOptions {
        entry: 4,
        ..policy()
    };
    assert!(image::encode(&machine, &options).is_err());
}

/// A container written into a slice is the same file as the one answered.
#[test]
fn a_container_written_into_a_slice_is_the_file_that_was_answered() {
    let mut machine = machine();
    machine.open(0).expect("a record opened");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");

    let bytes = image::encode(&machine, &policy()).expect("a file was written");
    let mut lent = vec![0_u8; bytes.len()];
    let written = image::container(&machine, &policy(), &mut lent)
        .expect("a file was written into the slice");

    assert_eq!(written, bytes.len());
    assert_eq!(lent, bytes);
    assert!(
        image::container(&machine, &policy(), &mut lent[..bytes.len() - 1])
            .is_err()
    );
}
