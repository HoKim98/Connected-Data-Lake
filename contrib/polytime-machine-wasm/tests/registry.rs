//! Every opcode the registry holds, put to this machine, one by one.
//!
//! The fixtures beside this file each name one shape and hand the bytes to a
//! validator. That is how a spelling is pinned, and it is not how a *gap* is
//! found: a gap is an opcode nobody wrote a fixture for, and no fixture can
//! be written for an opcode nobody thought of. So this file writes none. It
//! walks the whole wire-tag space, keeps every tag `polyasm-format` answers
//! an opcode for, and puts each one to the machine.
//!
//! # A refusal that is the target and a refusal that is a gap
//!
//! Both are written down here and they are not the same claim. A refusal
//! that is the target is one WebAssembly has no instruction for, and it is
//! read off the registry's own declarations: `Opcode::banks` says which
//! register file a slot names, the access table says how an address is
//! formed and how wide it is, and the transfer table says what a step
//! reaches. A refusal that is a *gap* is one WebAssembly spells and this
//! machine does not, and each of those is named individually with what the
//! target has, because a gap written down is a gap somebody can close and a
//! gap discovered by a body failing to place is a gap nobody knew about.
//!
//! The lists are the claim. An opcode this machine stops spelling joins one
//! and turns this file red; an opcode this machine learns to spell leaves one
//! and turns this file red the other way. Neither can happen quietly.
//!
//! # And against what the machine says about itself
//!
//! [`::polytime_core::capability::Capabilities`] is what a placement reads
//! before a record is sent here, and nothing above this machine checks it
//! against what the machine then emits: a flag claimed and not spelled sends
//! a record a placement then has refused, and a flag spelled and not claimed
//! keeps a record away from a machine that takes it.
//! [`what_this_machine_claims_is_what_it_spells`] reads the two against each
//! other over the whole registry, and it is not hypothetical. Two answers go
//! wrong the moment nothing holds them together:
//!
//! * `banks` answering no float bank and no vector bank, while the module
//!   declares the guest file once per bank and spells every float step below.
//! * `VectorLoadX256`, `VectorStoreX256`, `VectorLoadX512` and
//!   `VectorStoreX512` emitted as `v128.load` and `v128.store`, which move
//!   sixteen bytes. The guest names thirty-two or sixty-four, the module
//!   validates, an engine runs it, and the bytes past the first sixteen stay
//!   where they are. `Capabilities` says as much by carrying `VECTOR128` and
//!   neither wider flag, and only a walk reading the two together hears it.

use ::polyasm_format::{
    access::{Access, AddressFamily, Value, access},
    bank::{Bank, SCHEMA_SLOTS},
    executable::{ByteOrder, Opcode},
    operands::OpCode,
    register::Register,
    transfer::calls_direct,
};
use ::polytime_core::{
    Result,
    capability::Instructions,
    environment::Environment,
    machine::{Emitter, Finishing, Selecting},
};
use ::polytime_machine_wasm::{
    Selected, WasmMachine, WasmMachineOptions,
    consts::{ADDRESSED_BYTES, VECTOR_BYTES},
};
use ::wasm_direct_core::error::ErrorKind;

mod common;

use crate::common::Operands;

/// The guest register file this walk directs.
///
/// Eight, which is what the widest fixture beside this file names, so a
/// refusal seen here is the target's and not a file that ran out of room.
const REGISTERS: usize = 8;

/// How many instruction bytes one opcode's lowering may take.
const CODE: usize = 4096;

/// How many records one walk opens.
const RECORDS: usize = 4;

/// How many landings and transfers one record may carry.
const STEPS: usize = 64;

/// The machine every walk directs.
type Walked = WasmMachine<REGISTERS, CODE, RECORDS, STEPS>;

/// The registers a step's slots are filled with.
///
/// Distinct and all inside the guest file, so a step whose destination
/// happens to equal an operand is not what a refusal is about. Slot zero
/// takes register one rather than register zero for the same reason: a
/// destination of zero and an unnamed slot of zero read alike.
const SLOTS: [Register; SCHEMA_SLOTS] = [
    Register::R1,
    Register::R2,
    Register::R3,
    Register::R4,
    Register::R5,
    Register::R6,
];

/// The immediate every step carries.
///
/// Small, positive and inside every field the registry names, so no opcode is
/// refused here for an operand that does not fit. What happens to a value
/// that does not fit is the business of the fixtures beside this file.
const IMMEDIATE: i64 = 1;

/// The hundred-and-twenty-eight-bit immediate every step carries.
///
/// The identity permutation: output lane `i` reads byte `i` of the first
/// source. Every index is inside the two operands laid end to end, so a
/// shuffle refused here is refused for the target and never for a lane this
/// walk chose badly, and the same sixteen bytes are an ordinary vector
/// constant.
const MASK: u128 =
    u128::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);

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
fn step_of(opcode: Opcode) -> OpCode<'static> {
    common::instruction(opcode, carried())
}

/// Answers whether one opcode names a given register file in any slot.
fn names(opcode: Opcode, file: Bank) -> bool {
    opcode
        .banks()
        .slots()
        .iter()
        .flatten()
        .any(|bank| *bank == file)
}

/// The policy a walk directs, with the vector proposal as `simd` says.
fn policy(simd: bool) -> WasmMachineOptions {
    WasmMachineOptions {
        simd,
        ..WasmMachineOptions::default()
    }
}

/// Answers what this machine says when it is put one opcode.
fn answered(machine: &Walked, opcode: Opcode) -> Result<usize> {
    let mut emits = [Selected::default(); 1];
    let opcode = step_of(opcode);
    let count = machine.select(Selecting {
        into: &mut emits,
        opcode: &opcode,
    })?;
    let mut bytes = [0_u8; CODE];
    machine.finish(Finishing {
        emits: &emits[..count],
        into: &mut bytes,
    })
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
/// kind is what lets the lists below be about WebAssembly and never about
/// the registers this file happens to fill a step with.
fn absent(machine: &Walked, opcode: Opcode) -> bool {
    matches!(
        answered(machine, opcode),
        Err(error) if matches!(error.kind(), ErrorKind::Unsupported)
    )
}

/// Answers the difference between two sets of opcodes, in wire order.
fn without(these: &[Opcode], those: &[Opcode]) -> Vec<Opcode> {
    these
        .iter()
        .filter(|opcode| !those.contains(opcode))
        .copied()
        .collect()
}

/// The integer-file opcodes this machine refuses, and the reason for each.
///
/// Every entry is a refusal WebAssembly's own shape produced, and the doc
/// above each group says which absence it is.
fn refused_though_integer() -> Vec<Opcode> {
    registry()
        .into_iter()
        .filter(|opcode| !names(*opcode, Bank::Float))
        .filter(|opcode| !names(*opcode, Bank::Vector))
        .filter(|opcode| {
            enters_a_record_a_step_does_not_place(*opcode)
                || reaches_what_a_value_chose(*opcode)
                || addresses_what_this_module_cannot(*opcode)
                || runs_beside_something(*opcode)
                || reads_a_site_no_module_holds(*opcode)
                || materializes_a_linked_image_address(*opcode)
                || compares_two_runs_of_bytes(*opcode)
                || requires_the_host_epipe_abi(*opcode)
                || requires_the_runtime_work_result_abi(*opcode)
                || requires_the_runtime_work_abort_abi(*opcode)
                || requires_the_runtime_work_wake_abi(*opcode)
                || requires_the_current_work_wake_abi(*opcode)
                || has_no_instruction_at_all(*opcode)
        })
        .collect()
}

/// WebAssembly's `call` names a function index, and a step does not carry
/// one.
///
/// The record a call enters is an ordinal in the program, and which function
/// index the module gave that record is settled when the module is laid out,
/// which is after every record is written. The directive road is handed the
/// record by the walk that owns the program and writes the call; a selection
/// is handed one step, and [`::polyasm_format::ir::Step::callee`] gives it
/// the record ordinal and never the index that record is placed at.
///
/// This is the one entry in this list that is a road and not the target, and
/// it is the same shape `polytime-machine-ebpf` refuses for the same reason.
fn enters_a_record_a_step_does_not_place(opcode: Opcode) -> bool {
    calls_direct(opcode)
}

/// WebAssembly's branches leave the block they stand in and reach nothing a
/// value chose.
///
/// There is no transfer to an address, so a jump through a register has no
/// spelling at all. A jump table is a `br_table` and *is* spelled, as the
/// record's own dispatch; what is refused is the step that asks for one as a
/// step, because the dispatch is the record's shape and not one instruction
/// inside it.
fn reaches_what_a_value_chose(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::BrTable32)
}

/// The access one opcode performs, where what refuses it could be the
/// address or the value and never the ordering.
///
/// The atomic run is filtered out here and nowhere below, because what
/// refuses an atomic is [`runs_beside_something`] and reading its address
/// would make two groups answer for one row.
fn addressed(opcode: Opcode) -> Option<Access> {
    access(opcode).filter(|shape| shape.atomic.is_none())
}

/// A WebAssembly memory argument names an offset of the module's own address
/// width.
///
/// Read off the registry's own access declaration and never off the opcode's
/// spelling. An access of another address width names an offset this module's
/// memory index does not take.
fn addresses_at_a_width_this_module_does_not_index(opcode: Opcode) -> bool {
    addressed(opcode)
        .is_some_and(|shape| shape.address_bytes != ADDRESSED_BYTES)
}

/// A guarded access carries a bound beside the address, and WebAssembly
/// bounds-checks every access itself.
///
/// An access written from those registers would be checked twice against two
/// different limits, so the bound names nothing here and the row is refused
/// for carrying one.
fn carries_a_bound_this_module_checks_itself(opcode: Opcode) -> bool {
    addressed(opcode)
        .is_some_and(|shape| matches!(shape.family, AddressFamily::Guarded))
}

/// A big-endian access is the little-endian access and a byte swap.
///
/// Named apart from the two above because it is **not** about the address at
/// all: a big-endian load forms its address exactly as its little-endian
/// neighbour does, and what this machine has no instruction for is the order
/// the *value*'s bytes come back in. Standing in one group with the address
/// refusals made three claims share one predicate, which is the shape that
/// let three refusals pass a walk that only ever proved one of them.
///
/// It is a refusal and not an expansion for the reason
/// [`has_no_instruction_at_all`] states: a swap is a run of shifts and masks,
/// and how many instructions a step costs is a decision that belongs to
/// whatever chose the step. `Bswap32` and `Bswap64` are the rows where the
/// guest chose it, and this machine writes those.
fn orders_the_value_the_other_way(opcode: Opcode) -> bool {
    addressed(opcode)
        .is_some_and(|shape| matches!(shape.order, Some(ByteOrder::Big)))
}

/// The three refusals above, as the one group [`refused_though_integer`] and
/// [`refused_though_float`] are written out of.
///
/// A union and never a fourth reading: the census below counts the three
/// separately and holds their union to this, so a row cannot be refused here
/// for a reason none of the three names.
fn addresses_what_this_module_cannot(opcode: Opcode) -> bool {
    addresses_at_a_width_this_module_does_not_index(opcode)
        || carries_a_bound_this_module_checks_itself(opcode)
        || orders_the_value_the_other_way(opcode)
}

/// Nothing runs beside a module without the threads proposal.
///
/// Which is what [`::polytime_core::capability::Ordering::Single`] states. An
/// atomic is then a plain step and a fence is a wasted one, and both are
/// refused rather than written as the plain step: a body that asked for an
/// atomic asked because something else touches that memory, and answering it
/// with an ordinary access would be answering a different question.
fn runs_beside_something(opcode: Opcode) -> bool {
    if opcode == Opcode::AtomicFence {
        return true;
    }
    access(opcode).is_some_and(|shape| shape.atomic.is_some())
}

/// A module holds no reachable program counter and no reachable return
/// address.
///
/// Both are the engine's. A WebAssembly function returns to its caller
/// without naming where, and there is no instruction that answers the address
/// of the instruction asking, so a step that reads either cannot be spelled
/// at all rather than spelled approximately.
fn reads_a_site_no_module_holds(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Xpcadd | Opcode::XmovLr)
}

/// A standalone module possesses neither kind of linked-image address.
///
/// Data lives in the module's own indexed linear memory and functions are
/// reached through its function table. Neither index is the native address
/// the linked PolyASM image assigned, so materializing either value would
/// produce a valid module holding a false address.
fn materializes_a_linked_image_address(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::DataAddress | Opcode::FunctionAddress)
}

/// The steps WebAssembly has no instruction for and no run of instructions
/// this machine will write in their place.
///
/// Each one is expressible out of the instructions WebAssembly does have, and
/// each expansion is a decision about how many instructions a step costs that
/// belongs to whatever is choosing the spelling and not to the machine
/// writing it down. A trapping add is an add, a comparison and an
/// `unreachable`; a high half of a widening multiply is the whole widening
/// multiply and a shift; a bit mask is a comparison and a negate. Naming them
/// here says the target has no instruction, which is the claim, and says
/// nothing about whether one could be built.
/// WebAssembly moves and fills a run of bytes and compares none.
///
/// The four counted-run rows are one column of the registry and do not answer
/// together here. `memory.copy` and `memory.fill` are single instructions, so
/// [`Opcode::MemoryCopy`], [`Opcode::MemoryMove`] and [`Opcode::MemorySet`]
/// are spelled and are on the other side of this line; `memory.copy` is
/// defined to read the whole source before writing the destination, which is
/// what the move promises, so the two rows differing only in that promise
/// reach one instruction.
///
/// The comparison has none. It is a loop over the two runs in any spelling,
/// and writing that loop here is exactly the byte loop these rows exist to
/// remove, so the row is refused and the guest keeps whatever body it already
/// had. That this stands alone is the point: the count is what says a
/// counted run was left in software on this target.
fn compares_two_runs_of_bytes(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::MemoryCompare)
}

/// The standalone module imports no host-side ePipe command ABI.
fn requires_the_host_epipe_abi(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::EpipeRunHost)
}

/// The standalone module imports no runtime work-result ABI.
fn requires_the_runtime_work_result_abi(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::RuntimeWorkRead)
}

/// The standalone module imports no runtime work-abort ABI.
fn requires_the_runtime_work_abort_abi(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::RuntimeWorkAbort)
}

/// The standalone module imports no runtime work-wake ABI.
fn requires_the_runtime_work_wake_abi(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::RuntimeWorkWake)
}

/// The standalone module imports no ABI for waking the current work.
fn requires_the_current_work_wake_abi(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::RuntimeWorkWakeCurrent)
}

fn has_no_instruction_at_all(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::XMulHi64S
            | Opcode::XMulHi64U
            | Opcode::Xadd32UoverflowTrap
            | Opcode::Xadd64UoverflowTrap
            | Opcode::Xbmask32
            | Opcode::Xbmask64
    )
}

/// The float-file opcodes this machine refuses, each for the module's own
/// addressing.
///
/// Every float row left is one [`addresses_what_this_module_cannot`]
/// answers for, and the predicate is the claim: the four big-endian rows are
/// the little-endian access and a byte swap, which is two steps and no
/// addressing mode, and the four guarded rows carry a bound beside the address
/// where WebAssembly bounds-checks every access itself.
///
/// The constants and the eight plain accesses are on the other side of this
/// line. `FConst32` and `FConst64` are one `i64.const` into the float global
/// the registry names, and the offset and zero-based rows are `f32.load`,
/// `f64.load`, `f32.store` and `f64.store` with the memory argument the
/// integer accesses beside them carry.
fn refused_though_float() -> Vec<Opcode> {
    registry()
        .into_iter()
        .filter(|opcode| names(*opcode, Bank::Float))
        .filter(|opcode| !names(*opcode, Bank::Vector))
        .filter(|opcode| addresses_what_this_module_cannot(*opcode))
        .collect()
}

/// The vector-file opcodes this machine refuses, and the reason for each.
///
/// Written as what is refused and never as what is spelled, because
/// `simd128` and PolyASM's named packed family are two spellings of one
/// sixteen-byte lane vocabulary: a hundred and ninety-seven of the two hundred
/// and thirty-five rows are one instruction each, and the thirty-eight here
/// are the list a reader finishes.
///
/// Twenty-six rows leave this list the moment the registry declares what they
/// name. Each of the four things they lack is a fact about the *step* and
/// none is a fact about WebAssembly: an access the registry describes
/// nowhere, a constant a step has no field for, a lane index no schema names,
/// a mask no slot is named as. `simd128` spells `v128.load`, `v128.const`,
/// `i8x16.extract_lane_u` and `v128.bitselect` throughout.
fn refused_though_vector() -> Vec<Opcode> {
    registry()
        .into_iter()
        .filter(|opcode| names(*opcode, Bank::Vector))
        .filter(|opcode| {
            carries_a_bound_this_module_does_not_take(*opcode)
                || permutes_more_than_one_vector(*opcode)
                || is_wider_than_one_vector_register(*opcode)
        })
        .collect()
}

/// The two packed accesses handed a bound this module has no use for.
///
/// A guarded access carries the base of the linear memory and the byte limit
/// beside the address, so a machine that has no bounds check of its own can
/// write one. WebAssembly bounds-checks every access itself against the
/// memory it declares, so those three registers name nothing here and an
/// access written from them would be checked twice against two different
/// limits. It is the same refusal the guarded integer and guarded float rows
/// meet, read off [`AddressFamily::Guarded`] and not off a list.
fn carries_a_bound_this_module_does_not_take(opcode: Opcode) -> bool {
    access(opcode).is_some_and(|shape| {
        matches!(shape.value, Value::Vector { .. })
            && matches!(shape.family, AddressFamily::Guarded)
    })
}

/// The two byte shuffles that permute a register wider than one vector.
///
/// All three shuffles carry the same `ThreeRegistersU128` operands and the
/// same sixteen-byte constant, and one of them permutes sixteen bytes.
/// `VectorShuffle8X256` and `VectorShuffle8X512` permute thirty-two and
/// sixty-four, so their constant names lanes of a register `simd128` has not
/// got.
///
/// `i8x16.shuffle` written for one of them is wrong twice over, and the
/// second way is the one a reader misses. Sixteen bytes of constant carry one
/// index per output lane, so a thirty-two-lane permutation states half its
/// lanes and the machine invents the other half. And every index it does
/// state changes meaning: index twenty names byte twenty of the first source
/// where the sources are thirty-two bytes each, and byte four of the *second*
/// source where they are sixteen. A module built that way validates and runs,
/// and the sixteen bytes it stores are the second source's, which is a value
/// the guest never named.
///
/// They stand apart from [`is_wider_than_one_vector_register`] because the
/// group they name is the one a step's narrow fields could not carry.
/// [`Selected::mask`] holds that constant, `VShuffle` and
/// `VectorShuffle8X128` are written out of it, and the width is the whole of
/// what keeps these two here.
fn permutes_more_than_one_vector(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::VectorShuffle8X256 | Opcode::VectorShuffle8X512
    )
}

/// The packed steps wider than the one register `simd128` holds.
///
/// Two hundred and fifty-six and five hundred and twelve bits, against a
/// proposal of one width. The four accesses among them are read off the
/// registry, which declares how many bytes each moves; the rest carry their
/// width in the name and nowhere else, so they are named.
///
/// None is synthesised out of pairs or quadruples of the narrow spelling. A
/// machine that did would report [`Instructions::VECTOR256`] and then run at a
/// fraction of the rate a caller reading that flag planned for.
fn is_wider_than_one_vector_register(opcode: Opcode) -> bool {
    if access(opcode)
        .is_some_and(|shape| u32::from(shape.width.bytes()) > VECTOR_BYTES)
    {
        return true;
    }
    matches!(
        opcode,
        Opcode::VectorSplat8X256
            | Opcode::VectorCompareEq8X256
            | Opcode::VectorAndX256
            | Opcode::VectorOrX256
            | Opcode::VectorBitmask8X256
            | Opcode::VectorSwizzle8X256
            | Opcode::VectorShiftLeft8X256
            | Opcode::VectorShiftRightUnsigned8X256
            | Opcode::VectorShiftRightSigned8X256
            | Opcode::VectorSplat8X512
            | Opcode::VectorCompareEq8X512
            | Opcode::VectorAndX512
            | Opcode::VectorOrX512
            | Opcode::VectorBitmask8X512
            | Opcode::VectorSwizzle8X512
            | Opcode::VectorShiftLeft8X512
            | Opcode::VectorShiftRightUnsigned8X512
            | Opcode::VectorShiftRightSigned8X512
    )
}

/// Not one opcode in the registry makes this machine panic, hang or write
/// past the room it is lent.
///
/// The weakest claim here and the one nothing else can make: every fixture
/// beside this file names an opcode somebody chose, and this one names the
/// hundreds nobody did.
#[test]
fn every_opcode_in_the_registry_is_answered_and_none_of_them_is_a_panic() {
    let machine = Walked::new(policy(true));
    let opcodes = registry();
    assert!(
        opcodes.len() > 500,
        "the registry walk found {} opcodes, which is fewer than the \
         registry holds; the tag space is not being walked",
        opcodes.len(),
    );
    for opcode in &opcodes {
        let mut emits = [Selected::default(); 1];
        let instruction = step_of(*opcode);
        if let Ok(count) = machine.select(Selecting {
            into: &mut emits,
            opcode: &instruction,
        }) {
            assert!(
                count <= emits.len(),
                "{opcode:?} claims {count} emits and is lent {}",
                emits.len(),
            );
        }
    }
}

/// The rows this walk refuses for the step it built and not for the target.
///
/// Two, and every refusal beside them is `Unsupported`, which is the kind
/// that says WebAssembly has no instruction. These two answer a different
/// kind, so they belong to this file and not to the instruction set, and
/// counting them among the target's absences would make the census say this
/// module is missing two things it writes.
///
/// Both are frame directives. `PopFrameRestore` and `StackFree32` release
/// frame bytes, [`::polyasm_format::frame::released`] says a release names
/// bytes the body reserved, and a walk handing one step to a machine with no
/// open reservation is asking a question about a program and not about an
/// opcode. They join the rows this machine spells the moment the walk directs
/// a reservation first, which is what `emission.rs` beside this file does.
///
/// The list is the claim, the same way the target's groups are. A row joining
/// it is a row this machine stopped spelling for a reason this walk chose,
/// which is the failure the whole census would otherwise hide.
fn refused_for_the_shape_of_this_walks_step() -> Vec<Opcode> {
    Vec::from([Opcode::PopFrameRestore, Opcode::StackFree32])
}

/// Every refusal this machine makes is a refusal about the target, apart from
/// the ones named for the operands this walk happened to fill a step with.
///
/// The check that the lists below are about WebAssembly. A refusal whose kind
/// is anything but `Unsupported` is a step this walk built badly, and one of
/// those hiding in a list would make the list say something about this file.
/// The two that are about this walk are named, and the walk is held to that
/// exact list rather than to it being empty, because a row that stopped being
/// spelled for a reason this file chose would otherwise read the same as a
/// row WebAssembly has no instruction for.
#[test]
fn nothing_is_refused_for_the_shape_of_this_walks_operands() {
    for simd in [false, true] {
        let machine = Walked::new(policy(simd));
        let confused: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| {
                !spells(&machine, *opcode) && !absent(&machine, *opcode)
            })
            .collect();
        assert_eq!(
            confused,
            refused_for_the_shape_of_this_walks_step(),
            "simd={simd}: the rows refused for this walk's own step are not \
             the ones named beside it",
        );
    }
}

/// The ePipe host command row is refused as its own missing ABI.
#[test]
fn epipe_run_host_is_refused_as_its_own_runtime_abi() {
    let machine = Walked::new(policy(true));
    assert!(matches!(
        answered(&machine, Opcode::EpipeRunHost),
        Err(error) if matches!(error.kind(), ErrorKind::Unsupported)
    ));
}

/// Reading a work result is refused independently of every other work role.
#[test]
fn runtime_work_read_is_refused_as_its_own_runtime_abi() {
    let machine = Walked::new(policy(true));
    assert!(matches!(
        answered(&machine, Opcode::RuntimeWorkRead),
        Err(error) if matches!(error.kind(), ErrorKind::Unsupported)
    ));
}

/// Aborting work is refused independently of every other work role.
#[test]
fn runtime_work_abort_is_refused_as_its_own_runtime_abi() {
    let machine = Walked::new(policy(true));
    assert!(matches!(
        answered(&machine, Opcode::RuntimeWorkAbort),
        Err(error) if matches!(error.kind(), ErrorKind::Unsupported)
    ));
}

/// Waking named work is refused independently of every other work role.
#[test]
fn runtime_work_wake_is_refused_as_its_own_runtime_abi() {
    let machine = Walked::new(policy(true));
    assert!(matches!(
        answered(&machine, Opcode::RuntimeWorkWake),
        Err(error) if matches!(error.kind(), ErrorKind::Unsupported)
    ));
}

/// Waking current work is refused independently of every other work role.
#[test]
fn runtime_work_wake_current_is_refused_as_its_own_runtime_abi() {
    let machine = Walked::new(policy(true));
    assert!(matches!(
        answered(&machine, Opcode::RuntimeWorkWakeCurrent),
        Err(error) if matches!(error.kind(), ErrorKind::Unsupported)
    ));
}

/// The integer-file opcodes this target refuses are the ones named above.
///
/// Two declarations meet here and neither is this file's own reading of a
/// refusal message. `Opcode::banks` says which file a slot names, so every
/// float and vector opcode is removed by the registry itself; the groups
/// above name what is left, each read off the registry's own access and
/// transfer tables where it can be. A machine that quietly stops spelling an
/// integer opcode lands in the difference and this fails.
#[test]
fn the_integer_opcodes_this_target_refuses_are_the_ones_named_here() {
    let machine = Walked::new(policy(true));
    let declared = refused_though_integer();
    let observed: Vec<Opcode> = registry()
        .into_iter()
        .filter(|opcode| !names(*opcode, Bank::Float))
        .filter(|opcode| !names(*opcode, Bank::Vector))
        .filter(|opcode| absent(&machine, *opcode))
        .collect();
    let unnamed = without(&observed, &declared);
    let stale = without(&declared, &observed);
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

/// The float-file opcodes this target refuses are the ones named above.
///
/// The same shape the integer census takes, over the other bank. A float step
/// that stops being spelled lands in the difference and this fails; a
/// big-endian or guarded row that starts being spelled lands in the other
/// difference and this fails the other way.
#[test]
fn the_float_opcodes_this_target_refuses_are_the_ones_named_here() {
    let machine = Walked::new(policy(true));
    let declared = refused_though_float();
    let observed: Vec<Opcode> = registry()
        .into_iter()
        .filter(|opcode| names(*opcode, Bank::Float))
        .filter(|opcode| !names(*opcode, Bank::Vector))
        .filter(|opcode| absent(&machine, *opcode))
        .collect();
    assert_eq!(
        observed, declared,
        "the float steps this machine refuses are not the ones the module's \
         own addressing refuses",
    );
    let spelled = registry()
        .into_iter()
        .filter(|opcode| names(*opcode, Bank::Float))
        .filter(|opcode| spells(&machine, *opcode))
        .count();
    assert!(
        spelled > 75,
        "only {spelled} float steps are spelled, so the census above is a \
         list of the few things that work rather than of the few that do not",
    );
}

/// Both float constants and every plain float access are spelled.
///
/// Named separately from the census because the census is a difference and a
/// difference is satisfied by two lists that are both wrong. These ten rows
/// are most of what a float body does: a constant into the bank, and a value
/// between the bank and memory at each of the two widths and each of the two
/// address families this module addresses by.
#[test]
fn a_float_body_gets_its_constants_and_its_accesses() {
    let machine = Walked::new(policy(true));
    let named = [
        Opcode::FConst32,
        Opcode::FConst64,
        Opcode::Fload32LeO32,
        Opcode::Fload64LeO32,
        Opcode::Fstore32LeO32,
        Opcode::Fstore64LeO32,
        Opcode::Fload32LeZ,
        Opcode::Fload64LeZ,
        Opcode::Fstore32LeZ,
        Opcode::Fstore64LeZ,
    ];
    let missing: Vec<Opcode> = named
        .into_iter()
        .filter(|opcode| !spells(&machine, *opcode))
        .collect();
    assert!(
        missing.is_empty(),
        "{} of the ten steps a float body is written out of are refused: \
         {missing:?}",
        missing.len(),
    );
}

/// The vector-file opcodes this target refuses are the ones named above.
///
/// The census inverted, because the spelled side is a hundred and ninety-seven
/// names and this side is thirty-eight. Each of the four groups above says
/// which absence it is, and an opcode this machine stops spelling joins the
/// observed side without joining a group, which fails here by name.
#[test]
fn the_vector_opcodes_this_target_refuses_are_the_ones_named_here() {
    let machine = Walked::new(policy(true));
    let declared = refused_though_vector();
    let observed: Vec<Opcode> = registry()
        .into_iter()
        .filter(|opcode| names(*opcode, Bank::Vector))
        .filter(|opcode| !spells(&machine, *opcode))
        .collect();
    let unnamed = without(&observed, &declared);
    let stale = without(&declared, &observed);
    assert!(
        unnamed.is_empty(),
        "{} vector opcodes are refused and nothing above says why: {:?}",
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
    let spelled = registry()
        .into_iter()
        .filter(|opcode| names(*opcode, Bank::Vector))
        .filter(|opcode| spells(&machine, *opcode))
        .count();
    assert!(
        spelled > 40,
        "only {spelled} vector steps are spelled, so the groups above are a \
         census of a machine that writes a handful of them",
    );
}

/// The census of this machine, bank by bank and refusal by refusal.
///
/// The three tests above each hold one bank's refusals against one list, which
/// says nothing about how many rows there are or how the refusals divide. This
/// says both, as one table, so what this machine *is* reads in one place and
/// never out of six predicates a reader has to assemble.
///
/// Every number is counted off the registry and none is a second statement of
/// anything above: the predicates are the same functions those tests use. What
/// this adds is that the parts sum to the whole and that no group quietly
/// swallows another's rows.
#[test]
fn the_census_of_this_machine_is_this() {
    let machine = Walked::new(policy(true));
    let rows = registry();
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

    let counted = |these: &[Opcode], group: fn(Opcode) -> bool| -> usize {
        these.iter().filter(|opcode| group(**opcode)).count()
    };
    let spelled = |these: &[Opcode]| -> usize {
        these
            .iter()
            .filter(|opcode| spells(&machine, **opcode))
            .count()
    };

    assert_eq!(
        [
            vectors.len(),
            spelled(&vectors),
            counted(&vectors, carries_a_bound_this_module_does_not_take),
            counted(&vectors, permutes_more_than_one_vector),
            counted(&vectors, is_wider_than_one_vector_register),
        ],
        [68, 42, 2, 2, 22],
        "the vector census",
    );
    assert_eq!(
        2 + 2 + 22,
        vectors.len() - spelled(&vectors),
        "the three vector groups divide the refusals and share none of them",
    );

    let integers: Vec<Opcode> = rows
        .iter()
        .filter(|opcode| !names(**opcode, Bank::Float))
        .filter(|opcode| !names(**opcode, Bank::Vector))
        .copied()
        .collect();
    assert_eq!(
        (
            floats.len(),
            spelled(&floats),
            counted(&floats, addresses_what_this_module_cannot),
            counted(&floats, addresses_at_a_width_this_module_does_not_index),
            counted(&floats, carries_a_bound_this_module_checks_itself),
            counted(&floats, orders_the_value_the_other_way),
        ),
        (87, 79, 8, 0, 4, 4),
        "the float census",
    );
    assert_eq!(
        [
            integers.len(),
            spelled(&integers),
            counted(&integers, enters_a_record_a_step_does_not_place),
            counted(&integers, reaches_what_a_value_chose),
            counted(&integers, addresses_what_this_module_cannot),
            counted(&integers, runs_beside_something),
            counted(&integers, reads_a_site_no_module_holds),
            counted(&integers, compares_two_runs_of_bytes),
            counted(&integers, requires_the_host_epipe_abi),
            counted(&integers, requires_the_runtime_work_result_abi),
            counted(&integers, requires_the_runtime_work_abort_abi),
            counted(&integers, requires_the_runtime_work_wake_abi),
            counted(&integers, requires_the_current_work_wake_abi),
            counted(&integers, materializes_a_linked_image_address),
            counted(&integers, has_no_instruction_at_all),
        ],
        [428, 242, 5, 1, 63, 99, 2, 1, 1, 1, 1, 1, 1, 2, 6],
        "the integer census",
    );
    assert_eq!(
        5 + 1 + 63 + 99 + 2 + 1 + 1 + 1 + 1 + 1 + 1 + 2 + 6,
        integers
            .iter()
            .filter(|opcode| absent(&machine, **opcode))
            .count(),
        "the integer groups divide the target's refusals and share \
         none of them",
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
    assert_eq!(
        (
            counted(&integers, addresses_at_a_width_this_module_does_not_index),
            counted(&integers, carries_a_bound_this_module_checks_itself),
            counted(&integers, orders_the_value_the_other_way),
        ),
        (33, 33, 8),
        "the three refusals the address group holds, each on its own",
    );
    assert_eq!(
        counted(&integers, addresses_what_this_module_cannot)
            + counted(&floats, addresses_what_this_module_cannot),
        registry()
            .into_iter()
            .filter(|opcode| !names(*opcode, Bank::Vector))
            .filter(|opcode| {
                addresses_at_a_width_this_module_does_not_index(*opcode)
                    || carries_a_bound_this_module_checks_itself(*opcode)
                    || orders_the_value_the_other_way(*opcode)
            })
            .count(),
        "the address group is the union of the three and holds no row none \
         of them names",
    );
    assert_eq!(
        rows.len(),
        integers.len() + floats.len() + vectors.len(),
        "every row this machine is put names the integer file, the float \
         file or the vector file",
    );
}

/// A module without the simd proposal spells no vector step at all.
///
/// Not a narrower vector file: none. A `v128` global is refused *whole* by an
/// engine without the proposal and takes every record in the module with it,
/// so the bank is not declared and every step naming it is refused before
/// anything is written.
#[test]
fn a_module_without_the_proposal_spells_no_vector_step() {
    let machine = Walked::new(policy(false));
    let spelled: Vec<Opcode> = registry()
        .into_iter()
        .filter(|opcode| names(*opcode, Bank::Vector))
        .filter(|opcode| spells(&machine, *opcode))
        .collect();
    assert!(
        spelled.is_empty(),
        "{} vector steps are written into a module that declares no vector \
         global: {:?}",
        spelled.len(),
        spelled,
    );
}

/// What this machine claims it can do is what it actually spells.
///
/// The check nothing above this machine makes. `Capabilities` is read by a
/// placement before a record is sent, and the machine that answers it is the
/// machine that then refuses the record; until this walk, the two could
/// disagree in either direction and the only report would be a body that
/// fails to place after a placement chooses it.
///
/// Each pair is a claim and its emission, read over the whole registry rather
/// than over an opcode somebody picked. Both directions are asserted, because
/// a flag claimed and unspelled and a flag spelled and unclaimed are
/// different faults with the same silence.
#[test]
fn what_this_machine_claims_is_what_it_spells() {
    for simd in [false, true] {
        let machine = Walked::new(policy(simd));
        let claimed = machine.capabilities();
        let float = registry().into_iter().any(|opcode| {
            names(opcode, Bank::Float) && spells(&machine, opcode)
        });
        let vector = registry().into_iter().any(|opcode| {
            names(opcode, Bank::Vector) && spells(&machine, opcode)
        });
        let wider = registry().into_iter().any(|opcode| {
            access(opcode).is_some_and(|shape| {
                matches!(shape.value, Value::Vector { .. })
                    && u32::from(shape.width.bytes())
                        > claimed.windows.max_access_bytes
            }) && spells(&machine, opcode)
        });
        assert_eq!(
            claimed.instructions.contains(Instructions::FLOATING),
            float,
            "simd={simd}: the floating claim and the floating emission \
             disagree",
        );
        assert_eq!(
            claimed.instructions.contains(Instructions::VECTOR128),
            vector,
            "simd={simd}: the vector claim and the vector emission disagree",
        );
        assert_eq!(
            claimed.banks.floating.is_some(),
            float,
            "simd={simd}: this machine spells float steps and answers {:?} \
             for the float bank they are held in",
            claimed.banks.floating,
        );
        assert_eq!(
            claimed.banks.vector.is_some(),
            vector,
            "simd={simd}: this machine spells vector steps and answers {:?} \
             for the vector bank they are held in",
            claimed.banks.vector,
        );
        assert!(
            !wider,
            "simd={simd}: an access wider than the {} bytes this machine \
             says it moves at once is written anyway, so the bytes past \
             that many stay where they are",
            claimed.windows.max_access_bytes,
        );
        assert!(
            !claimed.instructions.contains(Instructions::VECTOR256),
            "simd={simd}: no vector step here is wider than a v128",
        );
        assert!(
            !claimed.instructions.contains(Instructions::FUSED_BRANCH),
            "simd={simd}: a comparison and a br_if are two instructions",
        );
    }
}

/// The landings a jump table is handed, which is the one this walk marks.
const ARMS: [Option<u32>; 1] = [Some(0)];

/// The operands every ask below hands whichever row it names.
///
/// The registers are inside [`REGISTERS`] and distinct, and the lane, the
/// constants and the landing are the ones every walk in this file uses, so
/// nothing below is refused for an operand this walk chose badly.
fn carried() -> Operands {
    Operands {
        registers: SLOTS,
        immediate: IMMEDIATE,
        word: 1,
        byte: 1,
        displacement: 1,
        mask: MASK,
        target: 0,
        site: 0,
        preserved: 0,
        arms: &ARMS,
    }
}

/// Puts one opcode to the method its own row carries, on a module of its own.
///
/// A module per ask, because a directive that wrote something left the arena
/// holding it and the record open over it, so the next ask would be answered
/// by the room that is left rather than by the opcode it names.
///
/// There is no list of directives to walk any more, and that is the point:
/// the trait holds one method per row and none that takes a tag, so a row
/// naming the vector file has exactly one place it could be written and this
/// is that place. `common::directed` reads the registry to reach it, so a row
/// added to the registry is asked here without an edit.
fn directed(simd: bool, opcode: Opcode) -> Result<()> {
    let mut machine = Box::new(Walked::new(policy(simd)));
    Emitter::open(&mut machine, 0)?;
    common::directed(&mut machine, opcode, carried())
}

/// Not one directive writes a step naming the file this module declares none
/// of.
///
/// The census above walks [`Emitter::select`] and [`Emitter::finish`], which
/// is one of the two roads into this machine, and [`crate::select::banked`]
/// stands at its head. The other road is one method per row: a walk holding a
/// program calls the row's own method and never passes through a selection,
/// so nothing the census asserts says anything about it.
///
/// A directive road covered by `Assembler::global` refusing to name a `v128`
/// global is covered only for the lowerings that read or write one, which is
/// the shape this tree keeps finding: the question is answered by whatever
/// table the lowering consults next, and the answer reads as true for a
/// reason that is not the question. This walk asks the question of the road
/// itself.
#[test]
fn no_directive_writes_a_step_naming_the_file_this_module_has_none_of() {
    let mut admitted: Vec<(Opcode, &str)> = Vec::new();
    let mut walked = 0_usize;
    for opcode in registry() {
        if !names(opcode, Bank::Vector) {
            continue;
        }
        walked += 1;
        if directed(false, opcode).is_ok() {
            admitted.push((opcode, "the row's own method"));
        }
    }
    assert!(
        walked > 60,
        "only {walked} opcodes name the vector file, and the registry holds \
         far more; the bank reading is wrong",
    );
    assert!(
        admitted.is_empty(),
        "{} directives wrote a step naming the vector file into a module \
         that declares no vector global: {admitted:?}",
        admitted.len(),
    );
}

/// The directive road spells the vector rows that carry an operand schema.
///
/// The other half of the claim above. A road where every row answered `Err`
/// for its own reasons would pass that test while asking nothing, so this
/// reads the same rows with the vector bank *declared* and asserts that the
/// road spells vector steps.
///
/// The number is the registry's and not this machine's: every vector row the
/// registry holds carries an operand list and therefore a method, and every
/// one of those this target has an instruction for is written here.
#[test]
fn the_directive_road_spells_the_vector_steps_the_selection_road_spells() {
    let mut spelled = 0_usize;
    for opcode in registry() {
        if !names(opcode, Bank::Vector) {
            continue;
        }
        if directed(true, opcode).is_ok() {
            spelled += 1;
        }
    }
    assert!(
        spelled > 30,
        "the directive road spells {spelled} of the vector steps a schema \
         reaches, so the walk beside this one is asserting that a road \
         nobody can reach writes nothing",
    );
}
