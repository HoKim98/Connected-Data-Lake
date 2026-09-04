//! Every opcode the registry holds, put to this machine, one by one.
//!
//! The fixtures beside this file each name one shape and check it. That is
//! how a spelling is pinned, and it is not how a *gap* is found: a gap is an
//! opcode nobody wrote a fixture for, and no fixture can be written for an
//! opcode nobody thought of. So this file writes none. It walks the whole
//! wire-tag space, keeps every tag `polyasm-format` answers an opcode for,
//! and puts each one to the machine.
//!
//! # What separates a refusal that is the target from a refusal that is a gap
//!
//! Every refusal here is read against the registry's own declarations and
//! never against the refusal's text. `Opcode::banks` says which register file
//! each slot names, and eBPF has one file, so an opcode naming the float or
//! the vector file is a refusal eBPF's own shape produced. What is left after
//! those are removed is the interesting set, and it is small enough to be
//! written down whole, with the reason beside each entry.
//!
//! That list is the claim. An opcode this machine stops spelling joins it and
//! turns this file red; an opcode this machine learns to spell leaves it and
//! turns this file red the other way. Neither can happen quietly, which is
//! what a fixture-per-shape file cannot say.
//!
//! # A predicate is this crate agreeing with itself
//!
//! Forty-three of the hundred and eighty-six refusals below are written down
//! by name. The other hundred and forty-three are answered by a predicate
//! reading the registry, and a predicate saying "eBPF spells six atomic
//! operations" is a sentence in this crate and never a fact about eBPF: it
//! reads exactly as true whether the target holds six or fourteen.
//!
//! `vocabulary.rs` beside this file is what settles them. It sweeps the atomic
//! modifier field and the memory opcode byte, hands every word to LLVM's
//! decoder, and reads the vocabulary back out of the answer. The eighty-six
//! atomic rows and the fifty-seven memory rows are then split against it, and
//! not one of them is a word the target holds.

use ::polyasm_format::{
    access::{AddressFamily, access},
    bank::Bank,
    executable::{AtomicOperation, ByteOrder, Opcode},
    ir::{STEP_REGISTERS, Step},
    register::named,
    transfer::{calls, calls_direct},
};
use ::polytime_core::{Result, machine::Emitter};
use ::polytime_machine_ebpf::{
    BpfMachine, BpfMachineOptions, Selected, consts::ADDRESS_BYTES,
};
use ::wasm_direct_core::error::ErrorKind;

/// The guest register file this walk directs.
///
/// Eight, which is the width the fixtures beside this file call `Narrow`: it
/// leaves eBPF registers above the guest's own file to stage a left operand
/// in, so a refusal seen here is the instruction set's and not the allocator
/// running out of room.
const REGISTERS: usize = 8;

/// How many instructions one opcode's lowering may take.
///
/// A widening multiply is the longest run this machine writes and it is four
/// partial products, their shifts and their sums; two hundred and fifty-six
/// is past every one of them by a wide margin, so nothing here is refused for
/// want of arena.
const ARENA: usize = 256;

/// The machine every walk below directs.
type Walked = BpfMachine<REGISTERS, ARENA>;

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
/// refused here for an operand that does not fit. What happens to a value
/// that does not fit is the business of the fixtures beside this file.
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

/// Answers whether this opcode names a register file eBPF has not got.
///
/// Every file but the integer one, which is the whole of what this target
/// holds. The two it has not got are counted apart in the census below,
/// because a machine that stopped writing the float file and a machine that
/// stopped writing the vector file are two different failures and one number
/// covering both says neither.
fn names_another_file(opcode: Opcode) -> bool {
    opcode
        .banks()
        .slots()
        .iter()
        .flatten()
        .any(|bank| !matches!(bank, Bank::Integer))
}

/// Answers what this machine says when it is put one opcode.
fn answered(machine: &Walked, opcode: Opcode) -> Result<()> {
    let mut emits = [Selected::default(); 1];
    let count = Emitter::select(machine, step_of(opcode), &mut emits)?;
    let mut bytes = [0_u8; ARENA * ::polytime_machine_ebpf::INSTRUCTION_BYTES];
    Emitter::finish(machine, &emits[..count], &mut bytes)?;
    Ok(())
}

/// Answers whether this machine writes anything at all for one opcode.
fn spells(machine: &Walked, opcode: Opcode) -> bool {
    answered(machine, opcode).is_ok()
}

/// Answers whether this machine refused an opcode because the target has no
/// instruction for it, rather than because this walk's operands did not suit
/// the one it has.
///
/// The two are different claims and the error separates them:
/// `Unsupported` is the target, and everything else is the step. Reading the
/// kind is what lets the list below be about eBPF and never about the
/// registers this file happens to fill a step with.
fn absent(machine: &Walked, opcode: Opcode) -> bool {
    matches!(
        answered(machine, opcode),
        Err(error) if matches!(error.kind(), ErrorKind::Unsupported)
    )
}

/// The opcodes this machine refuses while naming nothing but the integer
/// file.
///
/// Every entry is a refusal eBPF's instruction set produced, and the doc
/// above each group says which absence it is. An opcode that leaves this list
/// or joins it fails
/// [`the_integer_opcodes_this_target_refuses_are_the_ones_named_here`], which
/// is the whole point of writing it down.
fn refused_though_integer() -> Vec<Opcode> {
    registry()
        .into_iter()
        .filter(|opcode| !names_another_file(*opcode))
        .filter(|opcode| {
            reaches_what_a_value_chose(*opcode)
                || enters_a_record_this_road_cannot_place(*opcode)
                || addresses_what_ebpf_cannot(*opcode)
                || is_an_atomic_ebpf_has_not(*opcode)
                || has_no_instruction_at_all(*opcode)
                || is_gated_behind_a_policy(*opcode)
                || needs_more_registers_than_this_file_leaves(*opcode)
                || moves_a_run_this_target_counts_no_instruction_for(*opcode)
        })
        .collect()
}

/// eBPF moves no run of bytes whose length is in a register.
///
/// The four bulk rows, and the refusal is the target's and not this road's.
/// A verifier admits only a program whose every memory access it can bound
/// before it runs, and a run counted by a register is exactly the access it
/// cannot: there is no repeated string move in the instruction set and the
/// loop that would stand for one is bounded by a value the verifier has no
/// range for. That is the same claim
/// [`::polytime_machine_ebpf`] makes of itself by leaving
/// `Instructions::BULK_MEMORY` out of its capabilities, so a record carrying
/// one of these rows is never placed here in the first place; this names the
/// refusal for the census that walks every row regardless of placement.
///
/// Read off [`Opcode::bulk`] and not written out as four names, so a fifth
/// bulk row joins this group by existing rather than by being remembered.
fn moves_a_run_this_target_counts_no_instruction_for(opcode: Opcode) -> bool {
    opcode.bulk().is_some()
}

/// eBPF's call replaces the caller and its branches reach a fixed
/// displacement, so nothing here transfers to a place a value chose.
///
/// A tail call never returns, a transfer through a register has no spelling,
/// and a jump table is a run of them.
fn reaches_what_a_value_chose(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::BrTable32 | Opcode::CallIndirect | Opcode::XJump
    )
}

/// eBPF spells a call into another body of the same program as a
/// displacement from the calling instruction to the callee's first slot.
///
/// The one refusal in this list that is the *road* and not the instruction
/// set. eBPF has the instruction and this machine writes it: the directive
/// family emits the pseudo-call and records a
/// [`::polytime_machine_ebpf::Relocation`] naming the record, and a link step
/// fills the displacement in once every record's first slot is known. A
/// selection cannot, because it is handed one record's steps and the callee's
/// first slot is a fact about all of them, and it has no relocation channel
/// to defer through: `finish` takes `&self` and answers a byte count.
///
/// Writing the word anyway is worse than the refusal. Its immediate stays at
/// zero and nothing patches it, and a pseudo-call whose displacement is zero
/// is a call to the instruction after it: a well-formed word `llvm-mc` names
/// and the verifier admits, entering whichever body follows. The fixtures in
/// `call.rs` hold this road to the refusal and hold the directive road to
/// writing the call.
fn enters_a_record_this_road_cannot_place(opcode: Opcode) -> bool {
    calls_direct(opcode)
}

/// eBPF forms one address: a whole base register and a signed displacement.
///
/// Read off the registry's own access declaration and never off the opcode's
/// spelling, and read against the instruction set itself in
/// `vocabulary.rs`, which sweeps the memory word and answers what the target
/// holds: every decode addresses through one register and a displacement, and
/// the thirty-two immediate bits change nothing about what the instruction
/// does. Fifty-seven of the refusals this census makes are this predicate's,
/// and that sweep is what separates them from spellings this machine is
/// missing.
///
/// Three shapes are refused and each is a field the word has no room for. A
/// guarded access carries a bound register beside the base, and the immediate
/// those bits would ride in names nothing the instruction reads. A big-endian
/// access carries an order, and no decode in the sweep names one: the swap is
/// an arithmetic instruction of its own, so a big-endian access is the
/// little-endian one and a second step. And an access forming a four-byte
/// address asks for the low half of a register eBPF reads whole, which no
/// memory word says how to do.
///
/// The zero-based family is refused for the address width and never for the
/// base. [`::polyasm_format::access::AddressFamily::Zero`] names a base
/// register and faults on a null one, exactly as the offset family does with
/// no fault, and eBPF's verifier refuses a load through a pointer it
/// cannot prove; what leaves those ten rows here is the four bytes their
/// address is formed in.
fn addresses_what_ebpf_cannot(opcode: Opcode) -> bool {
    let Some(shape) = access(opcode) else {
        return false;
    };
    if shape.atomic.is_some() {
        return false;
    }
    shape.address_bytes != ADDRESS_BYTES
        || !matches!(shape.family, AddressFamily::Offset)
        || matches!(shape.order, Some(ByteOrder::Big))
}

/// eBPF spells six atomic operations at two widths in one byte order.
///
/// Add, and, or and xor, plus exchange and compare-and-swap; at four bytes
/// and at eight; little-endian, which is the running machine's order. Every
/// other row of the atomic run is refused rather than expanded, because an
/// expansion without a lock would not be atomic, and rather than widened,
/// because a wider word touches bytes the guest never named. There is no
/// fence, since every atomic eBPF spells carries its own order.
///
/// Eighty-six of the refusals this census makes are this predicate's, and the
/// sentence above is this crate agreeing with itself. `vocabulary.rs` sweeps
/// the whole modifier field at all four widths and reads back what an outside
/// decoder names: six operations, at four bytes and at eight, and a word for
/// each of the twelve rows this machine writes and for none of the
/// eighty-six it refuses. The word carries a size and a modifier and nothing
/// else, so there is no order to name and no narrower width to reach.
fn is_an_atomic_ebpf_has_not(opcode: Opcode) -> bool {
    if opcode == Opcode::AtomicFence {
        return true;
    }
    let Some(shape) = access(opcode) else {
        return false;
    };
    let Some(operation) = shape.atomic else {
        return false;
    };
    !matches!(
        operation,
        AtomicOperation::Add
            | AtomicOperation::And
            | AtomicOperation::CompareAndSwap
            | AtomicOperation::Exchange
            | AtomicOperation::Or
            | AtomicOperation::Xor
    ) || !matches!(shape.width, 4 | 8)
        || !matches!(shape.order, Some(ByteOrder::Little))
}

/// The steps eBPF has no instruction for and no run of instructions this
/// machine will write in their place.
///
/// Each one is expressible out of the instructions eBPF does have, and each
/// expansion is a decision about how many instructions a step costs that
/// belongs to whatever is choosing the spelling, not to the machine writing
/// it down. A rotate is two shifts and an or and needs a register to hold the
/// second half in; a minimum is a comparison and a conditional move; a
/// population count is a loop or a table. Naming them here says the target
/// has no instruction, which is the claim, and says nothing about whether one
/// could be built.
fn has_no_instruction_at_all(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::XAbs32
            | Opcode::XAbs64
            | Opcode::XMulHi64S
            | Opcode::XMulHi64U
            | Opcode::Xadd32UoverflowTrap
            | Opcode::Xadd64UoverflowTrap
            | Opcode::Xbmask32
            | Opcode::Xbmask64
            | Opcode::Xclz32
            | Opcode::Xclz64
            | Opcode::Xctz32
            | Opcode::Xctz64
            | Opcode::Xmax32S
            | Opcode::Xmax32U
            | Opcode::Xmax64S
            | Opcode::Xmax64U
            | Opcode::Xmin32S
            | Opcode::Xmin32U
            | Opcode::Xmin64S
            | Opcode::Xmin64U
            | Opcode::XmovLr
            | Opcode::Xpcadd
            | Opcode::Xpopcnt32
            | Opcode::Xpopcnt64
            | Opcode::Xrotl32
            | Opcode::Xrotl64
            | Opcode::Xrotr32
            | Opcode::Xrotr64
    )
}

/// The signed divide and remainder, which the newer instruction set spells as
/// the unsigned opcode with its offset set.
///
/// Not an absence in the target so much as an absence in the kernel a caller
/// says it has, which is why it is a policy and not a refusal compiled in.
/// The walk directs the default, which does not claim it;
/// [`a_policy_that_synthesises_more_refuses_nothing_the_plain_one_spells`]
/// is what says these four leave the list when it is claimed.
fn is_gated_behind_a_policy(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::XDiv32S | Opcode::XDiv64S | Opcode::XRem32S | Opcode::XRem64S
    )
}

/// A widening multiply is four partial products and needs four registers
/// above the guest file to build them in.
///
/// This walk directs eight guest registers and eBPF has ten writable ones, so
/// there are two, and the refusal is the file's width rather than the
/// instruction set's. It is here rather than under
/// [`has_no_instruction_at_all`] because a narrower guest file spells it, and
/// the fixtures beside this file pin both sides of that.
fn needs_more_registers_than_this_file_leaves(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Xwidemul64S | Opcode::Xwidemul64U)
}

/// Not one opcode in the registry makes this machine panic, hang or write
/// past the room it is lent.
///
/// The weakest claim here and the one nothing else can make: every fixture
/// beside this file names an opcode somebody chose, and this one names the
/// six hundred and eighty-five nobody did.
#[test]
fn every_opcode_in_the_registry_is_answered_and_none_of_them_is_a_panic() {
    let machine = Walked::new(BpfMachineOptions::default());
    let opcodes = registry();
    assert!(
        opcodes.len() > 600,
        "the registry walk found {} opcodes, which is fewer than the \
         registry holds; the tag space is not being walked",
        opcodes.len(),
    );
    for opcode in &opcodes {
        let mut emits = [Selected::default(); 1];
        let selected = Emitter::select(&machine, step_of(*opcode), &mut emits);
        if let Ok(count) = selected {
            assert!(
                count <= emits.len(),
                "{opcode:?} claims {count} emits and is lent {}",
                emits.len(),
            );
        }
    }
}

/// The opcodes eBPF refuses are exactly the ones the list above names.
///
/// Two declarations meet here and neither is this file's own reading of a
/// refusal message. `Opcode::banks` says which file a slot names, so every
/// float and vector opcode is removed by the registry itself; the list above
/// names what is left. A machine that quietly stops spelling an integer
/// opcode lands in the difference and this fails.
#[test]
fn the_integer_opcodes_this_target_refuses_are_the_ones_named_here() {
    let machine = Walked::new(BpfMachineOptions::default());
    let declared = refused_though_integer();
    let mut observed = Vec::new();
    for opcode in registry() {
        if names_another_file(opcode) {
            continue;
        }
        if absent(&machine, opcode) {
            observed.push(opcode);
        }
    }
    let unnamed: Vec<Opcode> = observed
        .iter()
        .filter(|opcode| !declared.contains(opcode))
        .copied()
        .collect();
    let stale: Vec<Opcode> = declared
        .iter()
        .filter(|opcode| !observed.contains(opcode))
        .copied()
        .collect();
    assert!(
        unnamed.is_empty(),
        "{} integer opcodes are refused and nothing above says why: {:?}",
        unnamed.len(),
        unnamed,
    );
    assert!(
        stale.is_empty(),
        "{} opcodes are named above as refused and this machine spells \
         them: {:?}",
        stale.len(),
        stale,
    );
}

/// The census of this machine, row by row and refusal by refusal.
///
/// The test above holds one list against another, which says nothing about
/// how many rows the registry has or how the refusals divide. This says both,
/// as one table, so what this machine *is* reads in one place and never out
/// of seven predicates a reader has to assemble.
///
/// Every number is counted off the registry through the same predicates that
/// test uses, and the sum is asserted beside them: seven groups that add to
/// something other than the refusals are seven groups where one has begun
/// swallowing another's rows.
///
/// # Three files and not one file and a remainder
///
/// The registry names three register files and this target holds one, so the
/// rows divide three ways. The float file and the vector file are counted
/// apart from each other, because a single number covering both is met by a
/// machine that stopped spelling half of one and started spelling half of the
/// other, and the two halves are different failures: a float row written into
/// the integer file reads a bit pattern as a number, and a vector row written
/// there reads sixteen bytes out of a register holding eight.
///
/// Both answer the same two numbers here: nothing spelled, and every refusal
/// the target's. That is the claim and never an accident of the walk. A
/// refusal whose kind is anything but `Unsupported` among them would be a row
/// this walk built badly wearing a refusal that reads like the instruction
/// set's.
#[test]
fn the_census_of_this_machine_is_this() {
    let machine = Walked::new(BpfMachineOptions::default());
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
    let counted = |group: fn(Opcode) -> bool| -> usize {
        integers.iter().filter(|opcode| group(**opcode)).count()
    };
    let spelled = integers
        .iter()
        .filter(|opcode| spells(&machine, **opcode))
        .count();
    let written = |these: &[Opcode]| -> usize {
        these
            .iter()
            .filter(|opcode| spells(&machine, **opcode))
            .count()
    };
    let missing = |these: &[Opcode]| -> usize {
        these
            .iter()
            .filter(|opcode| absent(&machine, **opcode))
            .count()
    };

    assert_eq!(
        (
            rows.len(),
            floats.len(),
            written(&floats),
            missing(&floats),
            vectors.len(),
            written(&vectors),
            missing(&vectors),
        ),
        (701, 87, 0, 87, 240, 0, 240),
        "the census of the two files this target has not got",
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
            spelled,
            counted(reaches_what_a_value_chose),
            counted(enters_a_record_this_road_cannot_place),
            counted(addresses_what_ebpf_cannot),
            counted(is_an_atomic_ebpf_has_not),
            counted(has_no_instruction_at_all),
            counted(is_gated_behind_a_policy),
            counted(needs_more_registers_than_this_file_leaves),
            counted(moves_a_run_this_target_counts_no_instruction_for),
        ),
        (701, 327, 374, 168, 3, 5, 63, 87, 28, 4, 2, 4),
        "the eBPF census",
    );
    assert_eq!(
        3 + 5 + 63 + 87 + 28 + 4 + 2 + 4,
        integers
            .iter()
            .filter(|opcode| absent(&machine, **opcode))
            .count(),
        "the seven groups divide the target's refusals and share none of them",
    );
    assert_eq!(
        integers
            .iter()
            .filter(|opcode| !spells(&machine, **opcode))
            .filter(|opcode| !absent(&machine, **opcode))
            .copied()
            .collect::<Vec<Opcode>>(),
        refused_for_the_shape_of_this_walks_step(),
        "the rows refused for this walk's own step are not the ones named \
         beside it",
    );
}

/// The rows this walk refuses for the step it built and not for the target.
///
/// Ten, and every refusal above them is `Unsupported`, which is the kind that
/// says eBPF has no instruction. These ten answer a different kind, so they
/// belong to this file and not to the instruction set, and counting them
/// among the target's absences would make the census say eBPF is missing ten
/// things it has.
///
/// Two are the frame directives. `PopFrameRestore` and `StackFree32` close a
/// frame, and what they close is the reservation the record opened; a walk
/// handing one step to a machine with no open reservation is asking a
/// question about a program and not about an opcode.
///
/// Eight are the fetching atomics, at four operations and two widths. eBPF
/// spells every one of them and this machine writes every one of them. What
/// it refuses is the *slots*: a fetching atomic answers the value the cell
/// held into its own source register, so a step whose destination differs
/// from its operand is asking for the value the cell held in one register and
/// the operand out of another, which the instruction has no room to say.
/// [`SLOTS`] fills distinct registers into every slot on purpose, so this
/// walk asks for exactly that.
///
/// The list is the claim, the same way the target's groups are. A row joining
/// it is a row this machine stopped spelling for a reason this walk chose,
/// which is the failure the whole census would otherwise hide.
fn refused_for_the_shape_of_this_walks_step() -> Vec<Opcode> {
    Vec::from([
        Opcode::PopFrameRestore,
        Opcode::StackFree32,
        Opcode::AtomicAddI32Little,
        Opcode::AtomicAddI64Little,
        Opcode::AtomicAndI32Little,
        Opcode::AtomicAndI64Little,
        Opcode::AtomicOrI32Little,
        Opcode::AtomicOrI64Little,
        Opcode::AtomicXorI32Little,
        Opcode::AtomicXorI64Little,
    ])
}

/// Every opcode naming the float or the vector file is refused, and the
/// refusal is the register file and never the operand shape.
///
/// eBPF has one register file. A machine that answered anything at all for a
/// step naming another one would be writing the integer file with a
/// floating-point value, which is the exact fault that stood in `emit_const`
/// and `emit_move` and that neither the disassembler nor the kernel verifier
/// could see: both halves decode, and the wrong one is read.
#[test]
fn no_step_naming_a_file_this_target_has_not_got_is_written() {
    let machine = Walked::new(BpfMachineOptions::default());
    let mut named_another = 0_usize;
    for opcode in registry() {
        if !names_another_file(opcode) {
            continue;
        }
        named_another += 1;
        assert!(
            !spells(&machine, opcode),
            "{opcode:?} names a file eBPF has not got and this machine wrote \
             words for it",
        );
    }
    assert!(
        named_another > 200,
        "only {named_another} opcodes name another file, and the registry \
         holds far more; the bank reading is wrong",
    );
}

/// Turning the two synthesis policies on moves opcodes out of the refused
/// set and never into it.
///
/// The policies are the one place this machine chooses, and a policy that
/// only ever adds spellings is what makes the list above readable: it is the
/// refusals under the plainest policy, so a caller reading it knows the set
/// can only shrink.
#[test]
fn a_policy_that_synthesises_more_refuses_nothing_the_plain_one_spells() {
    let plain = Walked::new(BpfMachineOptions::literal());
    let full = Walked::new(BpfMachineOptions {
        signed_division: true,
        synthesise_compares: true,
        ..BpfMachineOptions::literal()
    });
    let mut gained = 0_usize;
    for opcode in registry() {
        let under_plain = spells(&plain, opcode);
        let under_full = spells(&full, opcode);
        assert!(
            !(under_plain && !under_full),
            "{opcode:?} is spelled under the plainest policy and refused \
             under the one that synthesises more",
        );
        if under_full && !under_plain {
            gained += 1;
        }
    }
    assert!(
        gained >= 4,
        "turning both policies on gained {gained} spellings, and the signed \
         divides alone are four",
    );
}

/// Puts one opcode to one directive, on a machine of its own.
///
/// A machine per ask, because a directive that wrote something left the arena
/// holding it and the record open over it, so the next ask would be answered
/// by the room that is left rather than by the opcode it names.
fn directed(
    opcode: Opcode,
    act: fn(&mut Walked, u32) -> Result<()>,
) -> Result<()> {
    let mut machine = Box::new(Walked::new(BpfMachineOptions::default()));
    Emitter::open(&mut machine, 0)?;
    act(&mut machine, u32::from(opcode.tag()))
}

/// One named directive of the road below, and the way to put an opcode to it.
///
/// A name and a function together, so a walk reports which of the sixteen
/// wrote something and leaves a reader nothing to look for.
type Directive = (&'static str, fn(&mut Walked, u32) -> Result<()>);

/// Every directive that carries a PolyASM opcode tag, named.
///
/// The whole surface of the road [`Emitter::select`] is not on. A walk above
/// this machine reaches it through these and through nothing else, each is
/// handed the tag the step named, and each is therefore a place
/// [`::polytime_machine_ebpf::select::integral`] has to be asked. The
/// directives carrying no tag are left out because there is no opcode in them
/// to ask about.
///
/// The registers are inside [`REGISTERS`] and distinct, so nothing here is
/// refused for an operand this list chose badly.
const DIRECTIVES: [Directive; 16] = [
    ("emit_const", |machine, operation| {
        Emitter::emit_const(machine, operation, 1, 1)
    }),
    ("emit_move", |machine, operation| {
        Emitter::emit_move(machine, operation, 1, 2)
    }),
    ("emit_select", |machine, operation| {
        Emitter::emit_select(machine, operation, 1, 2, 3, 4)
    }),
    ("emit_binary", |machine, operation| {
        Emitter::emit_binary(machine, operation, 1, 2, 3)
    }),
    ("emit_binary_constant", |machine, operation| {
        Emitter::emit_binary_constant(machine, operation, 1, 2, IMMEDIATE)
    }),
    ("emit_unary", |machine, operation| {
        Emitter::emit_unary(machine, operation, 1, 2)
    }),
    ("emit_multiply_add", |machine, operation| {
        Emitter::emit_multiply_add(machine, operation, 1, 2, 3, 4)
    }),
    ("emit_multiply_wide", |machine, operation| {
        Emitter::emit_multiply_wide(machine, operation, 1, 2, 3, 4)
    }),
    ("emit_add_wide", |machine, operation| {
        Emitter::emit_add_wide(machine, operation, 1, 2, 3, 4, 5, 6)
    }),
    ("emit_load", |machine, operation| {
        Emitter::emit_load(machine, operation, 1, 2, IMMEDIATE)
    }),
    ("emit_store", |machine, operation| {
        Emitter::emit_store(machine, operation, 1, 2, IMMEDIATE)
    }),
    ("emit_branch", |machine, operation| {
        Emitter::emit_branch(machine, operation, 1, 2, IMMEDIATE, 0)
    }),
    ("emit_atomic", |machine, operation| {
        Emitter::emit_atomic(machine, operation, 1, 2, IMMEDIATE, 3)
    }),
    ("emit_vector", |machine, operation| {
        Emitter::emit_vector(machine, operation, 1, 2, 3)
    }),
    ("emit_shuffle", |machine, operation| {
        Emitter::emit_shuffle(machine, operation, 1, 2, 3, 0)
    }),
    ("emit_lane", |machine, operation| {
        Emitter::emit_lane(machine, operation, 1, 2, 3, 0)
    }),
];

/// Not one directive writes a step naming a file this target has not got.
///
/// [`no_step_naming_a_file_this_target_has_not_got_is_written`] above asserts
/// the same claim of [`Emitter::select`] and [`Emitter::finish`], which is one
/// of the two roads into this machine. The other one is this list: a walk
/// holding a program hands directives straight to the machine and never
/// passes through a selection, so nothing that census asserts says anything
/// about it.
///
/// A road covered by the table the lowering consults next having no row for
/// the opcode is covered by a coincidence and not by a check:
/// `Assembler::arithmetic` refusing `VectorCompareEq8X128` reads as true
/// whether the step names the vector file or the integer one, so a row added
/// to that table is enough to make this machine write an eBPF `add` for a
/// packed compare with the registry's own declaration standing unread. This
/// walk asks the question of the road itself.
#[test]
fn no_directive_writes_a_step_naming_a_file_this_target_has_not_got() {
    let mut admitted: Vec<(Opcode, &str)> = Vec::new();
    let mut walked = 0_usize;
    for opcode in registry() {
        if !names_another_file(opcode) {
            continue;
        }
        walked += 1;
        for (name, act) in DIRECTIVES {
            if directed(opcode, act).is_ok() {
                admitted.push((opcode, name));
            }
        }
    }
    assert!(
        walked > 200,
        "only {walked} opcodes name another file, and the registry holds far \
         more; the bank reading is wrong",
    );
    assert!(
        admitted.is_empty(),
        "{} directives wrote a step naming a file eBPF has not got: \
         {admitted:?}",
        admitted.len(),
    );
}

/// The directive road spells the integer steps the selection road spells.
///
/// The other half of the claim above. A road where every directive answered
/// `Err` for its own reasons would pass that walk while asking nothing, so
/// this reads the same sixteen directives over the file eBPF does hold and
/// asserts that the road writes words for most of it.
#[test]
fn the_directive_road_spells_the_integer_steps_the_selection_road_spells() {
    let mut spelled = 0_usize;
    for opcode in registry() {
        if names_another_file(opcode) {
            continue;
        }
        if DIRECTIVES
            .into_iter()
            .any(|(_, act)| directed(opcode, act).is_ok())
        {
            spelled += 1;
        }
    }
    assert!(
        spelled > 100,
        "the directive road spells {spelled} of the integer steps, so the \
         walk beside this one is asserting that a road nobody can reach \
         writes nothing",
    );
}
