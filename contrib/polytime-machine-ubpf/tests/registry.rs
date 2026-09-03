//! Every opcode the registry holds, put to this machine and to its runtime.
//!
//! The fixtures in `emission.rs` each name one shape and check it, and the
//! shapes are the ones somebody thought of. A gap is an opcode nobody thought
//! of, so this file writes no fixture: it walks the whole wire-tag space,
//! keeps every tag `polyasm-format` answers an opcode for, and puts each one
//! to the machine.
//!
//! # What is actually this machine's to answer
//!
//! Not the lowering. Every `emit_*` here, and `select` and `finish` with
//! them, are delegated to [`::polytime_machine_ebpf::BpfMachine`], and that
//! is the crate's whole claim: one instruction set, one encoder, two
//! machines. A census of what this machine refuses would therefore be a
//! second copy of `polytime-machine-ebpf`'s census, and a copy of a list is
//! not a check on anything.
//!
//! So the two censuses here are the two things delegation does not give for
//! free.
//!
//! The first is that the delegation is total.
//! [`the_two_machines_answer_the_same_opcode_the_same_way`] walks the whole
//! registry against both machines under one policy and holds them to the same
//! answer for every opcode. Nothing here writes down which opcodes those are:
//! the kernel machine's own census does that, and this asserts that the list
//! is about both of them.
//!
//! The second is that the difference is only the policy.
//! [`the_only_opcodes_a_userspace_policy_adds_are_the_ones_named_here`] walks
//! the registry against this machine's default policy and against
//! [`UbpfMachineOptions::as_the_kernel_would`], and the opcodes that separate
//! them are written down whole with the reason beside them.
//!
//! # And that the words it writes are words it can run
//!
//! [`every_word_this_machine_writes_is_one_its_own_runtime_decodes`] is the
//! census the pair exists for. A kernel machine that emits a word it cannot
//! run has emitted a word for a kernel to run; this machine *is* the runtime,
//! so a word `run::shape` refuses is a word this crate writes and then cannot
//! execute, and the only thing that would notice is a fixture for exactly
//! that opcode. There was such a gap: the atomic family was written with a
//! width the runtime never read, and it stood because no fixture ran one.

use ::polyasm_format::{
    bank::Bank,
    executable::Opcode,
    ir::{STEP_REGISTERS, Step},
    register::named,
    transfer::calls,
};
use ::polytime_core::{Result, machine::Emitter};
use ::polytime_machine_ebpf::{BpfMachine, INSTRUCTION_BYTES, Insn, Selected};
use ::polytime_machine_ubpf::{
    UbpfMachine, UbpfMachineOptions,
    run::{Shape, shape},
};
use ::wasm_direct_core::error::ErrorKind;

/// The guest register file this walk directs.
///
/// Eight, which is the width the fixtures beside this file direct: it leaves
/// eBPF registers above the guest's own file to stage a left operand in, so a
/// refusal seen here is the instruction set's and not the allocator running
/// out of room.
const REGISTERS: usize = 8;

/// How many instruction slots one opcode's lowering may take.
const ARENA: usize = 256;

/// How deep the return stack a walked machine carries is.
///
/// Nothing here enters a record, so it is the smallest depth that names a
/// stack at all.
const DEPTH: usize = 1;

/// How many bytes of memory a walked machine is lent.
///
/// A window rather than none, because `linear_bytes` is one of the fields
/// this machine answers differently from the kernel one and a machine lent
/// nothing would answer the kernel's number by accident.
const LINEAR: usize = 1 << 12;

/// The registers a step's slots are filled with.
///
/// Distinct and all inside the guest file, so a step whose destination
/// happens to equal an operand is not what a refusal is about. Slot zero
/// takes register one rather than register zero for the same reason: a
/// destination of zero and an unnamed slot of zero read alike.
const SLOTS: [u8; STEP_REGISTERS] = [1, 2, 3, 4, 5, 6];

/// The immediate every step carries.
///
/// Small, positive and inside every field the registry names, so no opcode is
/// refused here for an operand that does not fit.
const IMMEDIATE: i64 = 1;

/// Answers every opcode `polyasm-format` holds, in wire order.
///
/// Walked over the whole tag space rather than read from a list this file
/// keeps, because a list would be a second statement of the registry and
/// would be short by exactly the opcodes added since anybody last looked.
fn registry() -> Vec<Opcode> {
    (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
}

/// Answers one step naming this opcode, filled so nothing is refused for the
/// shape of its operands.
fn step_of(opcode: Opcode) -> Step {
    Step {
        opcode,
        registers: named(SLOTS),
        immediate: IMMEDIATE,
        auxiliary: 1,
        target: (!calls(opcode)).then_some(0),
        callee: calls(opcode).then_some(0),
        pc: 0,
    }
}

/// Answers whether this opcode names a register file BPF has not got.
///
/// Read off `Opcode::banks`, which is the registry's own declaration, so an
/// opcode added naming the float file is counted here without this file being
/// touched.
fn names_another_file(opcode: Opcode) -> bool {
    opcode
        .banks()
        .slots()
        .iter()
        .flatten()
        .any(|bank| !matches!(bank, Bank::Integer))
}

/// Answers the words one opcode becomes, or the refusal it drew.
///
/// Read back as [`Insn`] rather than left as bytes, because what the census
/// below asks of them is what the runtime asks of them, and the runtime reads
/// instructions. [`Insn::from_bytes`] is the encoder's own inverse, so
/// nothing here restates the word layout.
fn words(
    machine: &impl Emitter<Emit = Selected>,
    opcode: Opcode,
) -> Result<Vec<Insn>> {
    let mut emits = [Selected::default(); 1];
    let count = machine.select(step_of(opcode), &mut emits)?;
    let mut bytes = [0_u8; ARENA * INSTRUCTION_BYTES];
    let written = machine.finish(&emits[..count], &mut bytes)?;
    Ok(bytes
        .chunks_exact(INSTRUCTION_BYTES)
        .take(written / INSTRUCTION_BYTES)
        .filter_map(|word| <[u8; INSTRUCTION_BYTES]>::try_from(word).ok())
        .map(Insn::from_bytes)
        .collect())
}

/// Answers whether this machine refused an opcode because the target has no
/// instruction for it, rather than because this walk's operands did not suit
/// the one it has.
///
/// The two are different claims and the error already separates them:
/// `Unsupported` is the target, and everything else is the step.
fn absent(machine: &impl Emitter<Emit = Selected>, opcode: Opcode) -> bool {
    matches!(
        words(machine, opcode),
        Err(error) if matches!(error.kind(), ErrorKind::Unsupported)
    )
}

/// The opcodes a userspace policy spells and the kernel's numbers do not.
///
/// Four, and one absence: eBPF's baseline arithmetic has an unsigned divide
/// and an unsigned remainder and no signed pair, and the signed pair was
/// added later as the same opcode with its offset field set. Whether they can
/// be written is therefore a question about which revision of the instruction
/// set is underneath, and the runtime underneath this machine is the one in
/// this crate, so the default answers yes.
/// [`UbpfMachineOptions::as_the_kernel_would`] answers what a kernel of
/// unknown revision answers, which is no.
///
/// Nothing else may be in this difference. Every other field
/// `as_the_kernel_would` changes is a number a `Capabilities` reader weighs
/// (the frame, the window, whether loops must be shown to end) and not a word
/// the encoder writes, so an opcode joining this list means a policy started
/// deciding a lowering.
fn spelled_only_by_a_userspace_policy() -> Vec<Opcode> {
    Vec::from([
        Opcode::XDiv32S,
        Opcode::XDiv64S,
        Opcode::XRem32S,
        Opcode::XRem64S,
    ])
}

/// Not one opcode in the registry makes this machine panic, hang or write
/// past the room it was lent.
///
/// The weakest claim here and the one nothing else can make: every fixture
/// beside this file names an opcode somebody chose, and this one names the
/// hundreds nobody did.
#[test]
fn every_opcode_in_the_registry_is_answered_and_none_of_them_is_a_panic() {
    let mut linear = vec![0_u8; LINEAR];
    let machine = UbpfMachine::<REGISTERS, ARENA, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    let opcodes = registry();
    assert!(
        opcodes.len() > 600,
        "the registry walk found {} opcodes, which is fewer than the \
         registry holds; the tag space is not being walked",
        opcodes.len(),
    );
    for opcode in &opcodes {
        let mut emits = [Selected::default(); 1];
        if let Ok(count) = machine.select(step_of(*opcode), &mut emits) {
            assert!(
                count <= emits.len(),
                "{opcode:?} claims {count} emits and was lent {}",
                emits.len(),
            );
        }
    }
}

/// The two machines answer every opcode in the registry alike.
///
/// The delegation, asserted over the registry rather than over the directives
/// somebody wrote a fixture for. `emission.rs` holds the pair to the same
/// *bytes* for a handful of shapes; this holds them to the same *answer* for
/// every opcode there is, which is what catches a directive that stopped
/// being delegated. The policy is one policy, so a difference seen here is a
/// difference in a code path and not in a number.
#[test]
fn the_two_machines_answer_the_same_opcode_the_same_way() {
    let options = UbpfMachineOptions::default();
    let mut linear = vec![0_u8; LINEAR];
    let user =
        UbpfMachine::<REGISTERS, ARENA, DEPTH>::new(&mut linear, options);
    let kernel = BpfMachine::<REGISTERS, ARENA>::new(options.emission());
    let mut apart = Vec::new();
    for opcode in registry() {
        let here = words(&user, opcode).ok();
        let there = words(&kernel, opcode).ok();
        if here != there {
            apart.push(opcode);
        }
    }
    assert!(
        apart.is_empty(),
        "{} opcodes are spelled differently by two machines that share one \
         encoder: {:?}",
        apart.len(),
        apart,
    );
}

/// What a userspace policy spells and the kernel's numbers do not is exactly
/// the list above.
///
/// The other half of the claim. The pair is supposed to differ in what
/// `Capabilities` states and in the revision of the instruction set the
/// policy names, and this reads the second of those off the registry: every
/// opcode one policy writes and the other refuses, with no reading of a
/// refusal's text.
#[test]
fn the_only_opcodes_a_userspace_policy_adds_are_the_ones_named_here() {
    let mut linear = vec![0_u8; LINEAR];
    let user = UbpfMachine::<REGISTERS, ARENA, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    let mut kernel_linear = vec![0_u8; LINEAR];
    let kernel = UbpfMachine::<REGISTERS, ARENA, DEPTH>::new(
        &mut kernel_linear,
        UbpfMachineOptions::as_the_kernel_would(),
    );
    let mut observed = Vec::new();
    for opcode in registry() {
        if words(&user, opcode).is_ok() && words(&kernel, opcode).is_err() {
            observed.push(opcode);
        }
    }
    assert_eq!(
        observed,
        spelled_only_by_a_userspace_policy(),
        "the opcodes a userspace policy adds are not the ones written down \
         beside this walk",
    );
    let mut lost = Vec::new();
    for opcode in registry() {
        if words(&kernel, opcode).is_ok() && words(&user, opcode).is_err() {
            lost.push(opcode);
        }
    }
    assert!(
        lost.is_empty(),
        "{} opcodes the kernel's numbers spell are refused by the policy \
         that is supposed to spell more: {:?}",
        lost.len(),
        lost,
    );
}

/// Every word this machine writes for any opcode is a word its own runtime
/// reads.
///
/// The census the pair exists for. `run::shape` is the whole of this
/// runtime's decoding, and it refuses a word it does not know rather than
/// skipping it, so a word the encoder writes and `shape` refuses is a word
/// this crate emits and then cannot execute. Nothing but a fixture for that
/// exact opcode would notice, and a fixture is written for a shape somebody
/// thought of.
///
/// Every opcode is walked and not a chosen few, because the gap this is here
/// to catch is the opcode nobody chose. The wide constant is the one word
/// that carries a second: its continuation holds a bare immediate and no
/// opcode byte at all, so it is stepped over rather than decoded, which is
/// what the runtime's own fetch loop does with it.
#[test]
fn every_word_this_machine_writes_is_one_its_own_runtime_decodes() {
    let mut linear = vec![0_u8; LINEAR];
    let machine = UbpfMachine::<REGISTERS, ARENA, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    let mut undecoded = Vec::new();
    let mut spelled = 0_usize;
    for opcode in registry() {
        let Ok(written) = words(&machine, opcode) else {
            continue;
        };
        spelled += 1;
        let mut slot = 0;
        while let Some(word) = written.get(slot) {
            match shape(*word) {
                Ok(Shape::Wide) => slot += 1,
                Ok(_) => {}
                Err(_) => {
                    undecoded.push((opcode, slot));
                }
            }
            slot += 1;
        }
    }
    assert!(
        spelled > 100,
        "only {spelled} opcodes were spelled at all, so this walk is \
         asserting about almost nothing",
    );
    assert!(
        undecoded.is_empty(),
        "{} words this machine wrote are words its own runtime cannot run, \
         at (opcode, slot): {:?}",
        undecoded.len(),
        undecoded,
    );
}

/// No opcode naming a file BPF has not got is written by this machine.
///
/// A userspace run has no verifier above it, so a float constant written into
/// an integer register here would not merely emit a wrong word, it would
/// execute one: the run would carry the bit pattern of a double through an
/// integer register and answer with it. `emission.rs` asks this of three
/// opcodes somebody chose; this asks it of every one the registry declares.
#[test]
fn no_step_naming_a_file_this_target_has_not_got_is_written() {
    let mut linear = vec![0_u8; LINEAR];
    let machine = UbpfMachine::<REGISTERS, ARENA, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    let mut written = Vec::new();
    let mut refused_for_the_step = Vec::new();
    for opcode in registry() {
        if !names_another_file(opcode) {
            continue;
        }
        if words(&machine, opcode).is_ok() {
            written.push(opcode);
        } else if !absent(&machine, opcode) {
            refused_for_the_step.push(opcode);
        }
    }
    assert!(
        written.is_empty(),
        "{} opcodes naming a file this target has not got were written \
         anyway: {:?}",
        written.len(),
        written,
    );
    assert!(
        refused_for_the_step.is_empty(),
        "{} opcodes naming another file were refused for the shape of this \
         walk's operands rather than for the file: {:?}",
        refused_for_the_step.len(),
        refused_for_the_step,
    );
}
