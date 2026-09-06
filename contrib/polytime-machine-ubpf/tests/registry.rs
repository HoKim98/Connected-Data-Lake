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
//! that opcode. One such gap is the atomic family, written with a width the
//! runtime reads nowhere, which stands wherever no fixture runs one.
//!
//! # And what none of the four says
//!
//! Every census here is bounded by what the shared encoder writes. The decoder
//! is not: `run` is this crate's alone, nothing above holds it to the
//! instruction set, and a program handed to this runtime does not have to have
//! come from the encoder beside it. `vocabulary.rs` is where that is asked, by
//! sweeping the whole opcode byte and putting each word to LLVM as well as to
//! `run`. It answers in both directions, and both answers separate this
//! runtime from eBPF: fifteen words it executes are words the set has not got,
//! among them a one-byte and a two-byte atomic, a thirty-two-bit call and a
//! thirty-two-bit answer; and seventeen the set holds are words it refuses,
//! among them every store of a constant and every `jset`.

use ::polyasm_format::{
    bank::Bank,
    executable::Opcode,
    ir::{STEP_REGISTERS, Step},
    place::{self, Placement},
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
        mask: 0,
        target: (!calls(opcode)).then_some(0),
        callee: calls(opcode).then_some(0),
        pc: 0,
    }
}

/// Answers whether one opcode names a given register file in any slot.
///
/// Read off `Opcode::banks`, which is the registry's own declaration, so an
/// opcode added naming the vector file is counted here without this file
/// being touched.
fn names(opcode: Opcode, file: Bank) -> bool {
    opcode
        .banks()
        .slots()
        .iter()
        .flatten()
        .any(|bank| *bank == file)
}

/// Answers whether this opcode names a register file BPF has not got.
///
/// Every file but the integer one. The two it has not got are counted apart
/// in the census below, because one number covering both is met by a machine
/// that stopped spelling half of one file and started spelling half of the
/// other.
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
/// The two are different claims and the error separates them:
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
/// and an unsigned remainder and no signed pair, and a later revision spells
/// the signed pair as the same opcode with its offset field set. Whether they
/// can be written is therefore a question about which revision of the
/// instruction set is underneath, and the runtime underneath this machine is
/// the one in this crate, so the default answers yes.
/// [`UbpfMachineOptions::as_the_kernel_would`] answers what a kernel of
/// unknown revision answers, which is no.
///
/// Nothing else belongs in this difference. Every other field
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
/// past the room it is lent.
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
                "{opcode:?} claims {count} emits and is lent {}",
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

/// The census of this machine, held against the kernel machine's own.
///
/// The tests above read differences: which opcodes one policy adds, which
/// words the runtime decodes. Neither says how many rows there are or how
/// many of them either policy writes, so this says both, as one table.
///
/// It is deliberately the same shape as the eBPF machine's census beside it,
/// because the claim this crate exists to make is that the two tables are one
/// table with four rows moved: the registry is the same registry, the target
/// is the same target, and the only opcodes that separate the two policies
/// are the four [`spelled_only_by_a_userspace_policy`] names.
///
/// # The two files neither policy reaches
///
/// The float rows and the vector rows are counted apart and asserted at
/// nothing spelled under *both* policies. A policy is the one thing that
/// separates these two machines, so a file a policy could open is a file this
/// crate's whole claim runs through: `as_the_kernel_would` differing from the
/// default over a vector row would mean the userspace runtime executes
/// packed words the kernel verifier has never seen, and nothing else here
/// reads that.
#[test]
fn the_census_of_this_machine_is_this() {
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
    let rows = registry();
    let integers: Vec<Opcode> = rows
        .iter()
        .filter(|opcode| !names_another_file(**opcode))
        .copied()
        .collect();
    let vectors: Vec<Opcode> = rows
        .iter()
        .filter(|opcode| names(**opcode, Bank::Vector))
        .copied()
        .collect();
    let floats: Vec<Opcode> = rows
        .iter()
        .filter(|opcode| names(**opcode, Bank::Float))
        .filter(|opcode| !names(**opcode, Bank::Vector))
        .copied()
        .collect();
    let spelled = |machine: &UbpfMachine<'_, REGISTERS, ARENA, DEPTH>| {
        integers
            .iter()
            .filter(|opcode| words(machine, **opcode).is_ok())
            .count()
    };
    let written = |machine: &UbpfMachine<'_, REGISTERS, ARENA, DEPTH>,
                   these: &[Opcode]| {
        these
            .iter()
            .filter(|opcode| words(machine, **opcode).is_ok())
            .count()
    };
    let missing = integers
        .iter()
        .filter(|opcode| absent(&user, **opcode))
        .count();

    assert_eq!(
        (
            rows.len(),
            floats.len(),
            written(&user, &floats),
            written(&kernel, &floats),
            floats
                .iter()
                .filter(|opcode| absent(&user, **opcode))
                .count(),
            vectors.len(),
            written(&user, &vectors),
            written(&kernel, &vectors),
            vectors
                .iter()
                .filter(|opcode| absent(&user, **opcode))
                .count(),
        ),
        (701, 87, 0, 0, 87, 240, 0, 0, 240),
        "the census of the two files neither policy reaches",
    );
    assert_eq!(
        rows.len(),
        integers.len() + floats.len() + vectors.len(),
        "every row this machine is put names the integer file, the float \
         file or the vector file",
    );

    assert_eq!(
        (
            rows.len(),
            floats.len() + vectors.len(),
            integers.len(),
            spelled(&user),
            spelled(&kernel),
            missing,
        ),
        (701, 327, 374, 172, 168, 192),
        "the userspace census",
    );
    assert_eq!(
        spelled(&user) - spelled(&kernel),
        spelled_only_by_a_userspace_policy().len(),
        "the two policies differ by the opcodes written down beside this walk \
         and by no others",
    );
    assert_eq!(
        integers.len() - spelled(&user) - missing,
        10,
        "ten rows are refused for the shape of this walk's own step, which is \
         the count the eBPF machine's census names them one by one at",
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
        "only {spelled} opcodes are spelled at all, so this walk is \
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
        "{} opcodes naming a file this target has not got are written \
         anyway: {:?}",
        written.len(),
        written,
    );
    assert!(
        refused_for_the_step.is_empty(),
        "{} opcodes naming another file are refused for the shape of this \
         walk's operands rather than for the file: {:?}",
        refused_for_the_step.len(),
        refused_for_the_step,
    );
}

/// One named directive of the road below, and the way to put an opcode to it.
///
/// A name and a function together, so a walk reports which of the sixteen
/// answered apart and leaves a reader nothing to look for.
type Directive = (&'static str, fn(&mut dyn Directed, u32) -> Result<()>);

/// The value `emit_const` is handed for one opcode tag.
///
/// Two rows of the registry name their value in the opcode and carry no field
/// for one, and a directive handed some other number for either of them is
/// directing a row that does not exist. The registry answers which, so this
/// walk hands `Xone` a one without knowing that it is `Xone`.
fn placed(operation: u32) -> u128 {
    match u16::try_from(operation).ok().and_then(Opcode::from_tag) {
        Some(opcode) => match place::placement(opcode) {
            Some(Placement::Opcode(named)) => named,
            _ => 1,
        },
        None => 1,
    }
}

/// Every directive that carries a PolyASM opcode tag, named.
///
/// The whole surface of the road [`Emitter::select`] is not on. A walk
/// holding a program hands these to a machine and never passes through a
/// selection, so a directive that stopped being delegated would be a second
/// encoder this crate exists to not have, and no walk over `select` would
/// see it. The directives carrying no tag are left out because there is no
/// opcode in them to ask about.
const DIRECTIVES: [Directive; 16] = [
    ("emit_const", |machine, operation| {
        machine.const_of(operation, 1, placed(operation))
    }),
    ("emit_move", |machine, operation| {
        machine.move_of(operation, 1, 2)
    }),
    ("emit_select", |machine, operation| {
        machine.select_of(operation, 1, 2, 3, 4)
    }),
    ("emit_binary", |machine, operation| {
        machine.binary_of(operation, 1, 2, 3)
    }),
    ("emit_binary_constant", |machine, operation| {
        machine.binary_constant_of(operation, 1, 2, IMMEDIATE)
    }),
    ("emit_unary", |machine, operation| {
        machine.unary_of(operation, 1, 2)
    }),
    ("emit_multiply_add", |machine, operation| {
        machine.multiply_add_of(operation, 1, 2, 3, 4)
    }),
    ("emit_multiply_wide", |machine, operation| {
        machine.multiply_wide_of(operation, 1, 2, 3, 4)
    }),
    ("emit_add_wide", |machine, operation| {
        machine.add_wide_of(operation, 1, 2, 3, 4, 5, 6)
    }),
    ("emit_load", |machine, operation| {
        machine.load_of(operation, 1, 2, IMMEDIATE)
    }),
    ("emit_store", |machine, operation| {
        machine.store_of(operation, 1, 2, IMMEDIATE)
    }),
    ("emit_branch", |machine, operation| {
        machine.branch_of(operation, 1, 2, IMMEDIATE, 0)
    }),
    ("emit_atomic", |machine, operation| {
        machine.atomic_of(operation, 1, 2, IMMEDIATE, 3)
    }),
    ("emit_vector", |machine, operation| {
        machine.vector_of(operation, 1, 2, 3)
    }),
    ("emit_shuffle", |machine, operation| {
        machine.shuffle_of(operation, 1, 2, 3, 0)
    }),
    ("emit_lane", |machine, operation| {
        machine.lane_of(operation, 1, 2, 3, 0)
    }),
];

/// One directive road, reachable without naming which machine is behind it.
///
/// The pair is two concrete types and [`Emitter`] carries an associated type,
/// so a walk that puts one opcode to both of them cannot hold them behind one
/// `dyn Emitter`. This names the sixteen directives that carry a tag and
/// nothing else, which is exactly what the walk below asks of each, and the
/// blanket implementation makes it the trait's own method every time.
trait Directed {
    fn const_of(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()>;
    fn move_of(&mut self, operation: u32, into: u8, from: u8) -> Result<()>;
    fn select_of(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()>;
    fn binary_of(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()>;
    fn binary_constant_of(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()>;
    fn unary_of(&mut self, operation: u32, into: u8, from: u8) -> Result<()>;
    fn multiply_add_of(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()>;
    fn multiply_wide_of(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()>;
    #[expect(clippy::too_many_arguments, reason = "the directive names six")]
    fn add_wide_of(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left_low: u8,
        left_high: u8,
        right_low: u8,
        right_high: u8,
    ) -> Result<()>;
    fn load_of(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()>;
    fn store_of(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()>;
    fn branch_of(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()>;
    fn atomic_of(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
        operand: u8,
    ) -> Result<()>;
    fn vector_of(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()>;
    fn shuffle_of(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        mask: u128,
    ) -> Result<()>;
    fn lane_of(
        &mut self,
        operation: u32,
        into: u8,
        vector: u8,
        value: u8,
        lane: u32,
    ) -> Result<()>;
    fn opened(&mut self, record: u32) -> Result<()>;
}

impl<T: Emitter> Directed for T {
    fn const_of(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        Emitter::emit_const(self, operation, register, value)
    }

    fn move_of(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        Emitter::emit_move(self, operation, into, from)
    }

    fn select_of(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        Emitter::emit_select(
            self, operation, into, condition, when_true, when_false,
        )
    }

    fn binary_of(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        Emitter::emit_binary(self, operation, into, left, right)
    }

    fn binary_constant_of(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        Emitter::emit_binary_constant(self, operation, into, left, immediate)
    }

    fn unary_of(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        Emitter::emit_unary(self, operation, into, from)
    }

    fn multiply_add_of(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        Emitter::emit_multiply_add(self, operation, into, left, right, addend)
    }

    fn multiply_wide_of(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        Emitter::emit_multiply_wide(self, operation, low, high, left, right)
    }

    fn add_wide_of(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left_low: u8,
        left_high: u8,
        right_low: u8,
        right_high: u8,
    ) -> Result<()> {
        Emitter::emit_add_wide(
            self, operation, low, high, left_low, left_high, right_low,
            right_high,
        )
    }

    fn load_of(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        Emitter::emit_load(self, operation, into, base, offset)
    }

    fn store_of(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        Emitter::emit_store(self, operation, from, base, offset)
    }

    fn branch_of(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        Emitter::emit_branch(self, operation, left, right, immediate, target)
    }

    fn atomic_of(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
        operand: u8,
    ) -> Result<()> {
        Emitter::emit_atomic(self, operation, into, base, offset, operand)
    }

    fn vector_of(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        Emitter::emit_vector(self, operation, into, left, right)
    }

    fn shuffle_of(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        mask: u128,
    ) -> Result<()> {
        Emitter::emit_shuffle(self, operation, into, left, right, mask)
    }

    fn lane_of(
        &mut self,
        operation: u32,
        into: u8,
        vector: u8,
        value: u8,
        lane: u32,
    ) -> Result<()> {
        Emitter::emit_lane(self, operation, into, vector, value, lane)
    }

    fn opened(&mut self, record: u32) -> Result<()> {
        Emitter::open(self, record)
    }
}

/// The two machines answer every directive of every opcode alike, and no
/// directive writes a step naming a file this target has not got.
///
/// [`the_two_machines_answer_the_same_opcode_the_same_way`] walks `select`
/// and `finish`, which is one of the two roads into this pair. This is the
/// other one, and it is the road a walk holding a program actually takes: a
/// directive that stopped being delegated is a second encoder for one
/// instruction set, which is the one thing this crate exists to not have, and
/// nothing above would report it.
///
/// The bank claim rides along, because it costs one predicate and because a
/// userspace run has no verifier above it: a float constant written into an
/// integer register here would not merely be a wrong word, it would execute,
/// and the run would answer with the bit pattern of a double.
#[test]
fn the_two_machines_answer_every_directive_alike_and_neither_writes_another_file()
 {
    let options = UbpfMachineOptions::default();
    let mut apart: Vec<(Opcode, &str)> = Vec::new();
    let mut written: Vec<(Opcode, &str)> = Vec::new();
    let mut spelled = 0_usize;
    for opcode in registry() {
        let operation = u32::from(opcode.tag());
        let mut answered = false;
        for (name, act) in DIRECTIVES {
            let mut linear = vec![0_u8; LINEAR];
            let mut user =
                Box::new(UbpfMachine::<REGISTERS, ARENA, DEPTH>::new(
                    &mut linear,
                    options,
                ));
            let mut kernel = Box::new(BpfMachine::<REGISTERS, ARENA>::new(
                options.emission(),
            ));
            let here = user
                .opened(0)
                .and_then(|()| act(&mut *user, operation))
                .is_ok();
            let there = kernel
                .opened(0)
                .and_then(|()| act(&mut *kernel, operation))
                .is_ok();
            if here != there {
                apart.push((opcode, name));
            }
            if here {
                answered = true;
                if names_another_file(opcode) {
                    written.push((opcode, name));
                }
            }
        }
        if answered {
            spelled += 1;
        }
    }
    assert!(
        apart.is_empty(),
        "{} directives are answered differently by two machines that share \
         one encoder: {apart:?}",
        apart.len(),
    );
    assert!(
        written.is_empty(),
        "{} directives wrote a step naming a file BPF has not got: \
         {written:?}",
        written.len(),
    );
    assert!(
        spelled > 100,
        "the directive road spells {spelled} opcodes, so the two claims above \
         are about a road nobody can reach",
    );
}

/// Nothing this machine's selection road refuses for the target is written by
/// any directive of it.
///
/// The two roads held against each other, on the machine that runs what it
/// writes. It is not the delegation the walk above asserts: that one says the
/// pair answers alike, and two machines answering alike are still two
/// machines that write an instruction the target has not got. This says the
/// directive road refuses what the selection road refuses, and the reading of
/// "refuses for the target" is [`absent`]'s, which is `Unsupported` and never
/// the text of an error.
///
/// This machine matters more than the kernel one for the claim, because it
/// executes the words: a directive that wrote an instruction eBPF has not got
/// is a word `run` either refuses or performs, and the second of those is a
/// guest given an answer no eBPF would have given it.
#[test]
fn no_directive_writes_what_this_machines_selection_road_has_not_got() {
    let options = UbpfMachineOptions::default();
    let mut written: Vec<(Opcode, &str)> = Vec::new();
    let mut walked = 0_usize;
    for opcode in registry() {
        let mut linear = vec![0_u8; LINEAR];
        let judge =
            UbpfMachine::<REGISTERS, ARENA, DEPTH>::new(&mut linear, options);
        if !absent(&judge, opcode) {
            continue;
        }
        walked += 1;
        let operation = u32::from(opcode.tag());
        for (name, act) in DIRECTIVES {
            let mut arena = vec![0_u8; LINEAR];
            let mut machine =
                Box::new(UbpfMachine::<REGISTERS, ARENA, DEPTH>::new(
                    &mut arena, options,
                ));
            let wrote = machine
                .opened(0)
                .and_then(|()| act(&mut *machine, operation))
                .is_ok();
            if wrote {
                written.push((opcode, name));
            }
        }
    }
    assert!(
        walked > 100,
        "the selection road calls only {walked} rows absent, so this walk is \
         asserting about almost nothing",
    );
    assert!(
        written.is_empty(),
        "{} directives wrote a row the selection road says this target has \
         no instruction for, at (opcode, directive): {written:?}",
        written.len(),
    );
}
