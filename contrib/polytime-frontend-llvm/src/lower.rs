use std::collections::{HashMap, HashSet};

use ::inkwell::{
    IntPredicate,
    basic_block::BasicBlock,
    targets::TargetData,
    types::{AsTypeRef, BasicTypeEnum},
    values::{
        AnyValue, AsValueRef, BasicValueEnum, FunctionValue, InstructionOpcode,
        InstructionValue, Operand, PhiValue, PointerValue, VectorValue,
    },
};
use ::polyasm_format::{
    access::access, bank::Bank, executable::Opcode, saved,
};
use ::polytime_core::{Result, portable::abi::STACK_POINTER};
use ::polytime_machine_polyasm::{
    Body, BrIf, FrameWord, PopFrameRestore, PushFrameSave, Retracted,
    StackAlloc32, StackFree32,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

use crate::options::LlvmFrontendOptions;

/// Reading one operand where the value a register could hold is the answer.
///
/// `inkwell` answers every operand as a basic value and reaches an
/// `unreachable` for one whose type is none: a metadata argument, a token, a
/// label used as a value. LLVM writes those, and a real module reaches this
/// frontend holding them — `llvm.experimental.noalias.scope.decl` carries a
/// metadata argument and the inliner writes one per inlined `&mut`. Whether a
/// type is a basic one is a fact the type itself answers, so it is asked here
/// and an operand no register could ever hold is absent rather than fatal.
pub(crate) trait BasicOperand<'ctx> {
    /// Answers operand `index`, or nothing where no register holds it.
    fn basic_operand(self, index: u32) -> Option<Operand<'ctx>>;
}

impl<'ctx> BasicOperand<'ctx> for InstructionValue<'ctx> {
    fn basic_operand(self, index: u32) -> Option<Operand<'ctx>> {
        use ::llvm_sys::LLVMTypeKind;
        use ::llvm_sys::core::{
            LLVMGetOperand, LLVMGetTypeKind, LLVMIsABasicBlock, LLVMTypeOf,
        };

        if index >= self.get_num_operands() {
            return None;
        }
        // SAFETY: the index is inside the count the instruction just gave,
        // and every pointer below is this module's own.
        unsafe {
            let held = LLVMGetOperand(self.as_value_ref(), index);
            if held.is_null() {
                return None;
            }
            if LLVMIsABasicBlock(held).is_null()
                && !matches!(
                    LLVMGetTypeKind(LLVMTypeOf(held)),
                    LLVMTypeKind::LLVMHalfTypeKind
                        | LLVMTypeKind::LLVMBFloatTypeKind
                        | LLVMTypeKind::LLVMFloatTypeKind
                        | LLVMTypeKind::LLVMDoubleTypeKind
                        | LLVMTypeKind::LLVMX86_FP80TypeKind
                        | LLVMTypeKind::LLVMFP128TypeKind
                        | LLVMTypeKind::LLVMPPC_FP128TypeKind
                        | LLVMTypeKind::LLVMIntegerTypeKind
                        | LLVMTypeKind::LLVMStructTypeKind
                        | LLVMTypeKind::LLVMPointerTypeKind
                        | LLVMTypeKind::LLVMArrayTypeKind
                        | LLVMTypeKind::LLVMVectorTypeKind
                        | LLVMTypeKind::LLVMScalableVectorTypeKind
                )
            {
                return None;
            }
            self.get_operand_unchecked(index)
        }
    }
}

#[derive(Copy, Clone, Debug)]
/// What one callee resolves to.
pub enum Callee {
    Record(u32),
    Host(u8),
}

#[derive(Copy, Clone, Debug)]
/// Where one global ended up in the emitted image.
pub struct Placed {
    pub index: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
/// Which side of an ordering one narrow comparison asks about.
///
/// A predicate over two floats asks at most one of the two, and the two are
/// the same step with its sources named the other way round. Naming which is
/// wanted, rather than computing both and choosing, is what keeps a
/// comparison that asks about neither from emitting one at all.
enum Ordering {
    /// The predicate asks about no ordering, only equality or unorderedness.
    Neither,

    /// Whether the value named first stands below the other.
    Below,

    /// Whether it stands above.
    Above,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
/// One of the three vector register widths the registry settles.
///
/// A closed set of three and not a number, because the registry names twelve
/// operations at each width and nothing in between: a body asking for a
/// register of some other width is asking for an opcode that does not exist,
/// and a number would let it ask. The two hundred and fifty-six and five
/// hundred and twelve bit swizzle and shuffle are outside what a width alone
/// settles and are refused by name wherever they would be reached, because a
/// lane order is a hundred and twenty-eight bits whatever the register is.
enum Vector {
    X128,
    X256,
    X512,
}

impl Vector {
    /// Every width, narrowest first.
    ///
    /// One statement of the set, so a lookup by bits and a lowering by
    /// operation walk the same three and cannot go short of each other.
    #[inline]
    const fn widths() -> [Self; 3] {
        [Self::X128, Self::X256, Self::X512]
    }

    /// Answers the load whose declared access states this width.
    ///
    /// How wide a vector register is, is not written down in this crate at
    /// all: it is read off the access the registry attaches to each width's
    /// own load, which is the same reading the interpreter makes.
    #[inline]
    const fn load(self) -> Opcode {
        match self {
            Self::X128 => Opcode::VectorLoadX128,
            Self::X256 => Opcode::VectorLoadX256,
            Self::X512 => Opcode::VectorLoadX512,
        }
    }

    /// Answers the store that writes a register of this width.
    #[inline]
    const fn store(self) -> Opcode {
        match self {
            Self::X128 => Opcode::VectorStoreX128,
            Self::X256 => Opcode::VectorStoreX256,
            Self::X512 => Opcode::VectorStoreX512,
        }
    }

    /// Answers the splat that fills a register of this width with one byte.
    #[inline]
    const fn splat(self) -> Opcode {
        match self {
            Self::X128 => Opcode::VectorSplat8X128,
            Self::X256 => Opcode::VectorSplat8X256,
            Self::X512 => Opcode::VectorSplat8X512,
        }
    }

    /// Answers the conjunction over a register of this width.
    #[inline]
    const fn conjunction(self) -> Opcode {
        match self {
            Self::X128 => Opcode::VectorAndX128,
            Self::X256 => Opcode::VectorAndX256,
            Self::X512 => Opcode::VectorAndX512,
        }
    }

    /// Answers the disjunction over a register of this width.
    #[inline]
    const fn disjunction(self) -> Opcode {
        match self {
            Self::X128 => Opcode::VectorOrX128,
            Self::X256 => Opcode::VectorOrX256,
            Self::X512 => Opcode::VectorOrX512,
        }
    }

    /// Answers the lane-wise byte equality over a register of this width.
    ///
    /// The one comparison the vector registry carries. It answers a whole
    /// lane or none of it, which is why the LLVM pair it stands for is an
    /// equality followed by a sign extension and never a zero extension:
    /// widening a bit with zeroes answers one, and no step here writes that.
    #[inline]
    const fn equality(self) -> Opcode {
        match self {
            Self::X128 => Opcode::VectorCompareEq8X128,
            Self::X256 => Opcode::VectorCompareEq8X256,
            Self::X512 => Opcode::VectorCompareEq8X512,
        }
    }

    /// Answers the step that gathers each lane's high bit into an integer.
    #[inline]
    const fn bitmask(self) -> Opcode {
        match self {
            Self::X128 => Opcode::VectorBitmask8X128,
            Self::X256 => Opcode::VectorBitmask8X256,
            Self::X512 => Opcode::VectorBitmask8X512,
        }
    }

    /// Answers the step that takes each lane from a second register's byte.
    #[inline]
    const fn swizzle(self) -> Opcode {
        match self {
            Self::X128 => Opcode::VectorSwizzle8X128,
            Self::X256 => Opcode::VectorSwizzle8X256,
            Self::X512 => Opcode::VectorSwizzle8X512,
        }
    }

    /// Answers the step that takes each lane from a constant lane order.
    #[inline]
    const fn shuffle(self) -> Opcode {
        match self {
            Self::X128 => Opcode::VectorShuffle8X128,
            Self::X256 => Opcode::VectorShuffle8X256,
            Self::X512 => Opcode::VectorShuffle8X512,
        }
    }

    /// Answers the lane-wise shift this LLVM opcode names, or nothing.
    ///
    /// Three directions and one width each. The count is an integer register
    /// in every one of them, which is what makes a vector shift here a
    /// different shape from the LLVM instruction it comes from: LLVM names a
    /// count per lane and PolyASM names one for the whole register.
    #[inline]
    const fn shift(self, opcode: InstructionOpcode) -> Option<Opcode> {
        Some(match (opcode, self) {
            (InstructionOpcode::Shl, Self::X128) => {
                Opcode::VectorShiftLeft8X128
            }
            (InstructionOpcode::Shl, Self::X256) => {
                Opcode::VectorShiftLeft8X256
            }
            (InstructionOpcode::Shl, Self::X512) => {
                Opcode::VectorShiftLeft8X512
            }
            (InstructionOpcode::LShr, Self::X128) => {
                Opcode::VectorShiftRightUnsigned8X128
            }
            (InstructionOpcode::LShr, Self::X256) => {
                Opcode::VectorShiftRightUnsigned8X256
            }
            (InstructionOpcode::LShr, Self::X512) => {
                Opcode::VectorShiftRightUnsigned8X512
            }
            (InstructionOpcode::AShr, Self::X128) => {
                Opcode::VectorShiftRightSigned8X128
            }
            (InstructionOpcode::AShr, Self::X256) => {
                Opcode::VectorShiftRightSigned8X256
            }
            (InstructionOpcode::AShr, Self::X512) => {
                Opcode::VectorShiftRightSigned8X512
            }
            _ => return None,
        })
    }

    /// Answers how many bits one register of this width carries.
    ///
    /// Nothing where the registry declares no access for the load, which is
    /// the registry saying it settles no such width, and never a guess.
    #[inline]
    fn bits(self) -> Option<u32> {
        Some(access(self.load())?.width.bits())
    }

    /// Answers how many byte lanes one register of this width holds.
    ///
    /// Read off the access the width's own load declares, like the bit count
    /// beside it, so a width the registry restates differently carries this
    /// with it. It is the count a lane order has to name in full before a
    /// shuffle over this register is settled.
    #[inline]
    fn lanes(self) -> Option<usize> {
        Some(usize::from(access(self.load())?.width.bytes()))
    }

    /// Answers the gather in which every one of this width's lanes answered.
    ///
    /// A bitmask writes one bit per lane and leaves the rest of the register
    /// clear, so this is the largest gather such a register can answer and it
    /// is what a gather of the negated comparison is one exclusive
    /// disjunction away from: a lane an equality left clear is a lane its
    /// inequality sets. The count is the width's own, read where [`lanes`]
    /// reads it, so nothing here writes a lane count down.
    ///
    /// [`lanes`]: Self::lanes
    #[inline]
    fn gathered(self) -> Option<u64> {
        let lanes = u32::try_from(self.lanes()?).ok()?;
        u64::MAX.checked_shr(u64::BITS.checked_sub(lanes)?)
    }

    /// Answers the width whose register carries exactly this many bits.
    #[inline]
    fn holding(bits: u32) -> Option<Self> {
        Self::widths()
            .into_iter()
            .find(|held| held.bits() == Some(bits))
    }
}

/// One value the plan is weighing for a register.
///
/// It carries where the value is defined as well as what it is, because two
/// values read the same number of times have to be separated somehow and the
/// only other thing to hand is the address LLVM happened to allocate them at.
/// An address is a different number on every run, so ordering by one makes one
/// run lower a body the run beside it refuses.
struct Candidate {
    /// Which of the three register files holds it.
    bank: Bank,
    /// The value, keyed the way every map in this selection keys one.
    key: usize,
    /// Where it is defined, counted from the body's first parameter.
    ordinal: usize,
    /// How many registers it occupies.
    spread: usize,
    /// How many reads the body makes of it.
    uses: u32,
    /// How wide one register of it is, in bits.
    width: u32,
}

/// Everything one body's selection needs from the image around it.
pub struct Environment<'a> {
    pub callees: &'a HashMap<String, (Callee, String)>,
    pub globals: &'a HashMap<String, Placed>,
    pub layout: &'a TargetData,
    pub options: &'a LlvmFrontendOptions,
}

/// What one body's register file is opened against.
///
/// Three readings that decide the same list and read nothing alike, so they
/// are named rather than ordered: a window and a file width are both counts
/// of registers, and handing one where the other was meant is a mistake no
/// signature of three positions can refuse.
struct Opening<'a> {
    /// Whether this body enters another, which is the only thing that makes
    /// the bank worth its cost.
    calls: bool,

    /// How wide the file is and where the first allocatable register stands.
    options: &'a LlvmFrontendOptions,

    /// The leading registers this body's own calls pass arguments in.
    window: u8,
}

/// The guest register file one body allocates out of.
struct Registers {
    assigned: HashMap<usize, u8>,
    free: Vec<u8>,
    handed: u32,
    preserved: u32,
    banked: usize,
}

impl Registers {
    /// Opens a file over every register the machine names.
    fn new(options: &LlvmFrontendOptions) -> Self {
        let mut free = Vec::new();
        let mut register = options.registers;
        while register > options.first_allocatable() {
            register -= 1;
            if usize::from(register) != STACK_POINTER {
                free.push(register);
            }
        }
        Self {
            assigned: HashMap::new(),
            free,
            handed: 0,
            preserved: 0,
            banked: 0,
        }
    }

    /// Rebuilds the free list above a body's own argument window.
    ///
    /// Reserving the whole ABI argument file in every body starves the
    /// general allocator in bodies that call nothing with that many
    /// arguments, so the window is the widest call one body actually makes.
    ///
    /// A body that calls hands the saved bank out first. PolyASM's register
    /// file is one region of memory every body of the image reads and writes,
    /// so a callee that touches a register destroys it for its caller, and the
    /// bank is the only part of the file a callee gives back. Handing it out
    /// first is what puts a body's longest-lived values where a call cannot
    /// reach them: the prologue seats parameters, then constants, then
    /// everything the plan holds across a block, and only what is left over is
    /// the working register one instruction borrows and gives back before the
    /// next call.
    ///
    /// The registers below the bank stay in the file rather than being
    /// withheld. Withholding them left one instruction's own working values
    /// competing for the same fifteen registers the plan had already seated,
    /// and a body that ran out of working registers is a body this selection
    /// refuses outright. They are the right place for a value that is read
    /// before the next call and never after it, which is most of them.
    ///
    /// A body that calls nothing is handed no bank register at all, and
    /// therefore owes none. The promise is collected by this body's caller and
    /// never by this body, so a leaf that *took* the bank would owe it exactly
    /// as any other body does: a caller seated a value in the bank because a
    /// call stood between the seating and the reading, this body is that call,
    /// and a leaf that took the bank as volatile wrote over exactly the seats
    /// its caller had been promised. What decides the debt is what a body
    /// writes, never what it enters, and a caller cannot tell a leaf callee
    /// from any other.
    ///
    /// So the debt is not narrowed here — it is not incurred. Nothing can
    /// destroy a register inside a body that enters no other, so the bank
    /// buys such a body nothing at all and costs it a save and a restore for
    /// every register of it that is taken; withholding it leaves the leaf the
    /// volatile registers, its frame, and no promise to write.
    ///
    /// Withholding rather than measuring, because measuring is what fails.
    /// Promising exactly what a first selection destroyed and writing that
    /// save on a second was tried: the shared object came out 586 kibibytes
    /// smaller, two of the six names answered an illegal instruction, and
    /// `lli` disagreed with a different body on each run of one unchanged
    /// tree, because the second selection is not the first one repeated. A
    /// leaf too crowded for the volatile registers is refused here and
    /// answered by the narrowing ladder or, at the end of it, by a stub —
    /// which the census counts. That is the whole difference: this can cost
    /// a body, and it cannot cost a caller a seat.
    ///
    /// # What withholding it costs, measured, and what closes when it stops
    ///
    /// Both statements above are true and neither is the whole reading. The
    /// file is one region and both halves of it are somebody's seats, so
    /// withholding the bank from a leaf costs two things at once and they are
    /// the whole of what `tests/against_lli.rs` reports red:
    ///
    /// A leaf handed only the volatile half runs out of the volatile half.
    /// `__divti3` and `__modti3` of `tests/fixtures/divide-pair.ll`, which fix
    /// a sign around the same long division the two unsigned records carry, are
    /// refused with the whole bank standing idle — every exhaustion refusal in
    /// the whole judgement says `a bank of no call` — and the four entries that
    /// reach them answer forty arguments with a stub.
    ///
    /// And a leaf handed only the volatile half *writes* the volatile half,
    /// which is the half its caller was forced to overflow into.
    /// [`Lowering::seat_across`] seats a value read past a call in the bank,
    /// and a leaf callee is then aimed at exactly those seats. So withholding
    /// does not protect a caller's seats, it is what destroys them.
    /// `quad_ordering`, which holds twelve orderings past each other,
    /// answered all eleven of its arguments with bits no comparison of it had
    /// written.
    ///
    /// Handing the leaf the bank and the debt that comes with it — this
    /// function's two arms made one — closes both groups together, and the
    /// second closes because a body that spends the bank first and gives it
    /// back never reaches the volatile half at all unless it is crowded.
    /// `against_lli` went from 40 refused and 11 answered otherwise of 1791
    /// arguments over 5 of 208 bodies to 1791 agreed with nothing refused, and
    /// `tests/steps.rs` recorded nine of ten bodies spelled *shorter* for it,
    /// `right_low` at 48 steps where 54 stood, because fifteen more seats is
    /// fifteen fewer evictions.
    ///
    /// What it cost was the frame. Every body of the image wrote a bank save
    /// and a restore, an empty body included, and `tests/scenarios.rs`
    /// held four statements that said otherwise — a body doing nothing never
    /// touches the stack pointer, a one-word copy needs no frame. Those were
    /// about what a call costs and not about what an answer is, so the count
    /// that decides them is a benchmark and not a judgement, and the arms
    /// stayed two until one was taken.
    ///
    /// # What the benchmark answered
    ///
    /// It was taken, over `demo-guest-yield`, four arms with every gate green:
    /// the same emitter run twice against the same emitter with this
    /// function's two arms made one, both objects measured before and after,
    /// ABBA, pinned to one pair and one memory node. **No name the two arms
    /// share moves.** `noop` reads 19.259 and 19.268 against 19.351 and
    /// 19.275, `copy-8` 20.186 and 20.102 against 20.103 and 20.087,
    /// `regex-stage-1` 138.47 and 139.31 against 139.16 and 138.84,
    /// `epipe-stage-1` 2.1642 and 2.1528 against 2.1576 and 2.1539. Five more
    /// names split against their own repeats and the band throws them out —
    /// `epipe-stage-2` read 6.6123 ms and 11.103 ms on one arm alone. So the
    /// save and the restore cost nothing this guest can measure, and the four
    /// statements in `tests/scenarios.rs` are rewritten to say what the frame
    /// now holds rather than that it is empty.
    ///
    /// One sentence narrows how far that reaches. The two arms emitted the
    /// same 7,190,372 bytes and their `.poly` differed by two bytes, so this
    /// handle barely applies in `demo-guest-yield` at all. What the
    /// measurement ruled out is the cost; what it could not rule out is the
    /// cost in a guest with more leaves in it, and a guest whose bodies are
    /// mostly leaves has yet to be put on the same four arms.
    /// # Why the order below is not the withholding this closed
    ///
    /// The two groups above are what withholding the bank from a leaf cost,
    /// and neither of them is what an order costs. Withholding took the bank
    /// out of a leaf's file: the leaf then ran out of the volatile half and
    /// was refused, and where it did reach a bank register it wrote one it had
    /// promised nothing about. The order below takes nothing out of anybody's
    /// file. Every body still holds every register, a crowded leaf still
    /// reaches the bank and `divide-pair.ll` still finds it, and every bank
    /// register any body is handed is promised and saved — by
    /// [`Lowering::settle_promises`], which reads what the finished selection
    /// took rather than what the file could have given. What moves is which
    /// end of the list the first value is served from.
    ///
    /// # Why only a body that calls hands the bank out first
    ///
    /// The bank is worth something to a body exactly when something can
    /// destroy a register, and the only thing that destroys one is entering
    /// another body. A body that enters none is handed a file nothing can
    /// reach into, so every register in it is as safe as every other and the
    /// bank's one property buys nothing.
    ///
    /// What it costs is not nothing. A register of the bank is one this body
    /// then owes its caller a reading of, so touching one is a store at
    /// entry, a load at exit and the frame to hold them — and the allocator
    /// takes from the end of this list, so a bank-first order handed the
    /// bank's highest register to the very first value every leaf defined.
    /// Every leaf in the tree paid a frame for a promise it made only because
    /// the list was in that order.
    ///
    /// So a leaf takes its volatile registers first and reaches the bank only
    /// where its own pressure runs the volatile half out. The file is the
    /// same size either way and no body loses a register: what moves is which
    /// register a body is handed first, and for a leaf that is the whole
    /// difference between a frame and none.
    fn reserve(&mut self, opening: Opening<'_>) {
        let Opening {
            calls,
            options,
            window,
        } = opening;
        self.free.clear();
        self.handed = 0;
        self.preserved = 0;
        self.banked = 0;
        let mut volatile = Vec::new();
        let mut bank = Vec::new();
        let mut promised = 0_u32;
        let mut register = options.registers;
        while register > window {
            register -= 1;
            let named = usize::from(register);
            if named == STACK_POINTER {
                continue;
            }
            match saved::naming(named) {
                Some(bit) => {
                    promised |= bit;
                    bank.push(register);
                }
                None => volatile.push(register),
            }
        }
        bank.sort_unstable();
        volatile.sort_unstable();
        self.preserved = promised;
        self.banked = bank.len();
        match calls {
            true => {
                self.free = volatile;
                self.free.extend(bank);
            }
            false => {
                self.free = bank;
                self.free.extend(volatile);
            }
        }
    }

    /// Answers the mask of registers this body promises to give back, and
    /// nothing where it promises none.
    ///
    /// A body owes its caller exactly the bank registers it destroys. Which
    /// those are is not known until the body is selected, and the prologue
    /// that carries the promise is written before that, so a selection told
    /// nothing promises every register of the bank the file may hand out:
    /// the wider promise is never the wrong one, and what it costs is stores
    /// and loads the body may not need rather than a register a caller loses.
    ///
    /// A file that hands the bank out to nobody promises nothing, and a body
    /// that owes nothing writes no row at all, so the emptiness is answered
    /// as absence rather than as a mask of no bits: a save of no registers
    /// and no save are the same instruction count only when the second one is
    /// what gets written.
    ///
    /// Measuring the promise against what one selection actually handed out
    /// was tried, by selecting each body twice and telling the second what
    /// the first destroyed. It answered a shared object 586 kibibytes smaller
    /// and two of the six names an illegal instruction, because the second
    /// selection is not the first one repeated: `lli` disagreed with a
    /// different body on every run of the same tree. A promise measured off a
    /// selection nobody can reproduce is a promise about another body.
    #[inline]
    const fn preserving(&self) -> Option<u32> {
        match self.preserved {
            0 => None,
            held => Some(held),
        }
    }

    /// Answers how many of the free registers a call cannot destroy.
    ///
    /// What the plan may seat. Seating more than this would place a value the
    /// plan holds across a block below the bank, where the first call the body
    /// makes overwrites it, and the plan is the one decision selection cannot
    /// take back.
    #[inline]
    const fn banked(&self) -> usize {
        self.banked
    }

    /// Answers a free register none of `beside` names, or nothing when the
    /// file has none.
    ///
    /// This asks rather than refuses. A caller that runs out here goes on to
    /// evict something, so a refusal raised at this point would be a refusal
    /// nobody acted on, and it would still be reported, which is what made
    /// every later refusal in a crowded body read as an exhausted file.
    ///
    /// # Why a free register is not always one that may be handed out
    ///
    /// A register in the free list is not thereby a register nothing is owed
    /// a reading of. [`Lowering::define`] retires an instruction's operands
    /// before that instruction's own steps are written, so an operand whose
    /// last reading is the step under construction sits in the free list
    /// while the step that reads it does not exist yet. Popping it there
    /// hands one value's register to another value's working copy, and what
    /// the step then reads is what the working copy wrote.
    ///
    /// That is not a refusal and not a fault the census can see. A GEP whose
    /// base was retired this way had its base register handed straight back
    /// as the register the index is widened into: the widening destroyed the
    /// base, the address add read the widened index twice, and the address
    /// that came out was the index scaled and nothing else — a pointer with
    /// no base under it, storing a live heap pointer at seventy-two. It
    /// links, it runs, and it writes somewhere else.
    ///
    /// [`Lowering::evict`] already asks this question of the same set, so
    /// the answer here is the same set asked one door earlier. Nothing is
    /// guarded during ordinary selection, and this then pops the same
    /// register the list's end held before.
    #[inline]
    fn take(&mut self, beside: &[u8]) -> Option<u8> {
        let position = self
            .free
            .iter()
            .rposition(|register| !beside.contains(register))?;
        let register = self.free.remove(position);
        self.hand(register);
        Some(register)
    }


    /// Records that one register has been given to a value of this body.
    ///
    /// A body destroys every register it is ever handed, and it owes its
    /// caller a reading of the ones the bank promises back. This is the only
    /// place that fact is written down, and both doors out of the free list
    /// pass through it, so the set cannot be one door's opinion.
    ///
    /// It never forgets. A register handed out and given back is still a
    /// register this body wrote, so the set only grows: what
    /// [`Self::release`] returns is a seat, not the writing that happened in
    /// it.
    #[inline]
    fn hand(&mut self, register: u8) {
        if let Some(bit) = saved::naming(usize::from(register)) {
            self.handed |= bit;
        }
    }

    /// Answers the bank registers this body actually destroyed, and nothing
    /// where it destroyed none.
    ///
    /// [`Self::preserving`] is what the file *may* hand out and this is what
    /// it *did*, so the two are the same question asked before and after the
    /// selection. The prologue is written before the answer exists, which is
    /// why the row it writes is come back to rather than decided here.
    #[inline]
    const fn handed_bank(&self) -> Option<u32> {
        match self.handed {
            0 => None,
            held => Some(held),
        }
    }

    /// Answers a free register of the bank a call gives back that none of
    /// `beside` names, or nothing.
    ///
    /// The file hands the bank out first, so this differs from [`Self::take`]
    /// only after something has been given back: a released register goes to
    /// the end of the list and is the next one taken, and a register released
    /// below the bank would otherwise be handed to a value that has to survive
    /// the next call. It asks rather than refuses for the same reason
    /// [`Self::take`] does, and it passes over what is owed a reading for the
    /// reason [`Self::take`] gives.
    #[inline]
    fn take_banked(&mut self, beside: &[u8]) -> Option<u8> {
        let position = self.free.iter().rposition(|register| {
            saved::naming(usize::from(*register)).is_some()
                && !beside.contains(register)
        })?;
        let register = self.free.remove(position);
        self.hand(register);
        Some(register)
    }

    /// Hands one register back, ignoring a free register.
    #[inline]
    fn release(&mut self, register: u8) {
        if !self.free.contains(&register) {
            self.free.push(register);
        }
    }
}

/// One comparison over byte lanes, recorded where it is met.
///
/// LLVM answers a lane comparison as a vector of bits, and no PolyASM
/// register holds one: the third file's narrowest lane is a byte. So a
/// comparison alone has no spelling at all and nothing is emitted where it
/// stands. What it is the first half of is decided by what reads it, a sign
/// extension makes it the lane-wise equality and a bitcast to an integer
/// makes it the bitmask, and this is what the second half needs to know.
///
/// A comparison nothing reads in either shape finds no register for itself
/// and is refused where it is asked for, which is what keeps this from being
/// a lowering that quietly drops a comparison.
#[derive(Copy, Clone, Debug)]
struct Compared<'ctx> {
    /// The value on the left of the comparison.
    left: BasicValueEnum<'ctx>,

    /// The value on the right of the comparison.
    right: BasicValueEnum<'ctx>,

    /// Which comparison LLVM named.
    predicate: IntPredicate,

    /// The register width both sides occupy.
    width: Vector,
}

/// The two blocks one edge of the control flow stands between.
///
/// Both halves are blocks of the same body, so a positional pair let a caller
/// name the block an edge leaves where the block it enters belonged and carry
/// the phi moves of the wrong side. Named fields make that exchange a
/// compile error rather than a body that links and answers a value no path
/// ever wrote.
#[derive(Copy, Clone, Debug)]
struct Crossed<'ctx> {
    /// The block the edge leaves.
    from: BasicBlock<'ctx>,

    /// The block the edge enters.
    to: BasicBlock<'ctx>,
}

/// The place one taken edge is given to carry its phi moves in.
///
/// The pair this replaces was `(usize, bool)`, where the reader of a call site
/// had nothing but the position to say which half was the label. The label of
/// a block and the answer to "has this still to be bound" are two different
/// facts about one place, and only one of them is a number.
#[derive(Copy, Clone, Debug)]
struct Landing {
    /// The label the edge reaches.
    label: usize,

    /// Whether the label is one this edge has still to bind itself.
    ///
    /// False where the label is the entered block's own, which the block's
    /// own selection binds; true where the edge opened a place of its own
    /// because the block it enters carries phis.
    binding: bool,
}

/// One taken edge, and the place it was given.
#[derive(Copy, Clone, Debug)]
struct Settling<'ctx> {
    /// The two blocks the edge stands between.
    crossed: Crossed<'ctx>,

    /// The place the edge carries its phi moves in.
    landing: Landing,
}

/// Two blocks of one layout, asked which of them the other is entered
/// through.
///
/// Both are indices into the same layout, so the question reads the same
/// either way round and answers the opposite thing.
#[derive(Copy, Clone, Debug)]
struct Dominating {
    /// The block every path is asked to pass through.
    above: usize,

    /// The block those paths are asked to reach.
    below: usize,
}

/// Two blocks of one layout, asked for the nearest block both are entered
/// through.
struct Meeting<'a> {
    /// Each block's immediate dominator, by the layout's own numbering.
    idom: &'a [Option<usize>],

    /// One of the two blocks.
    left: usize,

    /// The other.
    right: usize,
}

/// One frame slot, asked for by what it holds and what it is rounded to.
///
/// Both are byte counts of the same type, and a call that exchanged them
/// reserved an alignment's worth of bytes rounded up to a value's width —
/// which is a frame that lays out, links, and overlaps two values.
#[derive(Copy, Clone, Debug)]
struct Reserving {
    /// How many bits the value the slot holds occupies.
    width: u32,

    /// The byte alignment the slot's offset is rounded up to.
    align: u32,
}

/// One register written into the frame slot a value is given.
///
/// The offset and the width are both byte counts of one type, and a call that
/// exchanged them stored a value at the offset its own width names — which is
/// a frame that lays out and holds a value nobody can read back.
#[derive(Copy, Clone, Debug)]
struct Spilling {
    /// Where in the frame the slot stands.
    offset: u32,

    /// How many bits the value occupies.
    width: u32,

    /// Which register file the value is read out of.
    bank: Bank,

    /// The register holding it.
    register: u8,
}

/// One value copied from one register to another, in the file its class
/// names.
///
/// The two registers are one type and the class travelled as an unnamed pair,
/// so a call site said neither which register was written nor which half of
/// the pair was the width.
#[derive(Copy, Clone, Debug)]
struct Moving {
    /// How many bits the value occupies.
    width: u32,

    /// Which register file holds it.
    bank: Bank,

    /// The register the value is written to.
    destination: u8,

    /// The register the value is read from.
    source: u8,
}

/// The two types one bitcast stands between.
#[derive(Copy, Clone, Debug)]
struct Crossing<'ctx> {
    /// The type the value is read as.
    from: Option<BasicTypeEnum<'ctx>>,

    /// The type it is written as.
    into: Option<BasicTypeEnum<'ctx>>,
}

/// One address in hand, and the signed distance added to it.
#[derive(Copy, Clone, Debug)]
struct Displacing {
    /// The register the sum is written to.
    destination: u8,

    /// The register the address is read from.
    base: u8,

    /// The distance added to it.
    constant: i64,
}

/// One narrow float made into the integer its ordering is read from.
#[derive(Copy, Clone, Debug)]
struct Keying {
    /// The register the float's bits stand in.
    held: u8,

    /// The register the key is written to.
    into: u8,
}

/// One low word and the sign standing above it, spread over a whole value.
#[derive(Copy, Clone, Debug)]
struct Spreading {
    /// The value's lowest half.
    low: i64,

    /// The half every register above the lowest carries.
    sign: i64,

    /// How many halves the value occupies.
    halves: usize,
}

/// How one call's arguments divide between the window and the caller's frame.
///
/// Both halves are counts, and the pair this replaces said which was which by
/// position alone at three call sites that each named them differently.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Divided {
    /// How many arguments the window carries.
    pub(crate) carried: usize,

    /// How many stand in the block the last window register addresses.
    pub(crate) spilled: usize,
}

/// What the plan's seating budget was spent on before a body was selected.
///
/// The budget is one subtraction of four terms and the refusal that follows a
/// spent file used to carry only its answer, which named the arithmetic and
/// none of its parts: a body refused at nought seats says the same thing
/// whether the file was narrow, the scratch wide, the parameters many or the
/// narrowing at its last attempt, and those are four different bodies to
/// answer. Each term is kept as it was read so the refusal names which one
/// took the file, and none of them is recomputed anywhere.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Priced {
    /// How many registers the file held above this body's argument window.
    file: usize,

    /// How many of them the options keep back for one selection's working
    /// values.
    scratch: usize,

    /// The bank a call cannot destroy, where this body calls anything.
    ///
    /// Nothing where the body calls nothing at all, which is the statement
    /// that the whole file is seatable and never a bank of no registers.
    banked: Option<usize>,

    /// How many seats the parameters take before anything else is seated.
    parameters: usize,

    /// How many seats this attempt gave up so that the last one gives up all
    /// of them.
    narrowing: usize,

    /// How many values a turn of a loop reads were given the frame at their
    /// definition rather than a register.
    ///
    /// A narrowed attempt gives up seats, and which seats it gives up is what
    /// separates a rung from the same rung again. Counting them here is what
    /// lets a refusal say whether the attempt that wrote it had aimed the
    /// narrowing at the values selection cannot evict or had merely held back
    /// six more registers from the same ranking.
    replayed: usize,
}

/// One emitted frame row, and the two words it may end up carrying.
///
/// A frame row is written before the body is selected and states a promise
/// only the finished selection knows the truth of. Both readings are settled
/// here at the point the row is emitted, so the pass that comes back to it
/// asks one question — did this body destroy any of the bank — and never has
/// to work out again what the row was for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Promise {
    /// Which emitted row this is, as `Body::position` answered it.
    at: usize,

    /// The frame extent the row carries where the body destroyed some of the
    /// bank, which is the extent it was emitted with.
    promised_extent: u32,

    /// What becomes of the row where the body destroyed none of the bank:
    /// the frame extent it is written again with, or its absence where the
    /// row has nothing left to do.
    unpromised_extent: Option<u32>,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
/// What one lowered body answers about its own frame and calls.
pub struct Shape {
    pub frame_bytes: u32,
    pub calls: bool,
    pub parameter_moves: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
/// What one selection did to a frame slot.
///
/// The two are kept apart rather than counted together because the question
/// asked of them is an ordering and not a total: a slot written once and read
/// twenty-seven times is right, and a slot read once before it is ever
/// written is a body that reads whatever the frame happened to hold.
enum Touch {
    /// The slot was written.
    Written,

    /// The slot was read.
    Read,
}

/// One function being selected.
pub struct Lowering<'a, 'ctx> {
    body: Body,
    environment: &'a Environment<'a>,
    function: FunctionValue<'ctx>,
    aggregates: HashMap<usize, Vec<u8>>,
    aggregates_held: HashSet<usize>,
    constant_plan: Vec<i64>,
    constants: HashMap<i64, u8>,
    crossing: HashSet<usize>,
    escaping: HashSet<usize>,
    /// Values whose reading a loop reaches again after their last one.
    ///
    /// A last reading is a position in the layout, and a loop is a path
    /// through it: a value defined before a loop and read inside it is read
    /// once in the text and once per turn of the loop, and the release the
    /// last textual reading makes hands its register to whatever is defined
    /// next. That register is what the following turn reads, and what it
    /// holds by then is the other value. So the values a turn reaches again
    /// are held rather than released, and what cannot be held that long is
    /// written to the frame at its definition by a narrower plan.
    replayed: HashSet<usize>,

    /// Values a turn of a loop carries through that no turn of it defines.
    ///
    /// [`Lowering::writable`] refuses to write a value to the frame wherever
    /// the selection stands inside a turn the value's own definition is
    /// outside of, and it is right to: the store is reached again on the next
    /// turn, by which time the register it stores has been handed to
    /// something else. So a register holding such a value is a register the
    /// body never gets back for as long as the value is live, and no amount
    /// of narrowing the plan reaches it — every rung hands the value the same
    /// seat and the same turn runs out at the same place.
    ///
    /// This is that set, read off the layout rather than off the readings:
    /// a value is in it where some turning block neither defines it nor
    /// stands wholly outside the span from its definition to its last
    /// reading. [`Lowering::replayed`] is the part of it a turn actually
    /// reads, and it is not the whole, because a value defined above a loop
    /// and read only below it is live across every turn while being read by
    /// none — which is exactly the shape `divide-pair.ll` answered a negated
    /// quotient for.
    ///
    /// What it is for is the plan: a narrowed attempt gives these the frame
    /// at their definition, where a store stands once above the loop or once
    /// per turn beside a definition made once per turn, and both are right.
    held_through: HashSet<usize>,

    /// Which blocks a turn of a loop reaches again.
    ///
    /// [`Lowering::turning`] answers it once and this is that answer kept, so
    /// the selection can ask of the block it stands in what the survey asked
    /// of the block a reading stood in.
    turning: Vec<bool>,

    /// Which block of the layout each value is defined in.
    ///
    /// The survey knows it and the selection needs it for one question: a
    /// writing to the frame standing inside a turn of a loop is made again
    /// every turn, and what makes that harmless is the definition being made
    /// again beside it.
    defined_in: HashMap<usize, usize>,
    guarded: Vec<u8>,
    layout: Vec<BasicBlock<'ctx>>,
    ordinal: HashMap<usize, usize>,
    narrowing: usize,
    held: Vec<(usize, usize)>,
    labels: HashMap<usize, usize>,
    lanes: HashMap<usize, (BasicValueEnum<'ctx>, usize)>,
    compared: HashMap<usize, Compared<'ctx>>,
    compared_uses: HashMap<usize, usize>,
    compared_last: HashMap<usize, usize>,
    deferred: HashSet<usize>,
    masked: HashMap<usize, Vector>,
    counted: HashMap<usize, (BasicValueEnum<'ctx>, usize)>,
    count_only: HashSet<usize>,
    last_use: HashMap<usize, usize>,
    pending: Option<(u8, u32, u32, Bank)>,

    /// The value spread over more than one register that the last selection
    /// built, where the plan gave it frame slots rather than seats.
    ///
    /// The key is kept beside the registers so that a second call of
    /// [`Lowering::define_spread`] for one instruction answers the registers
    /// the first call took rather than taking a second set and leaking the
    /// first.
    pending_spread: Option<(usize, Vec<u8>, Vec<(u32, u32, Bank)>)>,
    pinned: HashMap<usize, u8>,
    /// Every frame row whose promise is written again once the body is
    /// selected, in the order they were emitted.
    ///
    /// A body has one prologue and as many epilogues as it has returns, and
    /// all of them state the same promise, so all of them are here and all of
    /// them are settled together. A row missing from this list is a row that
    /// would keep the promise the file could have made rather than the one
    /// the body made.
    promises: Vec<Promise>,
    registers: Registers,
    /// How many frame bytes the promise of the whole bank reserved.
    ///
    /// [`Lowering::reserve_saves`] widened the frame by this much so that the
    /// saved registers would land above every slot the plan handed out. A
    /// body that promises nothing wants none of it back, and this is what
    /// says how much that is.
    saved_bytes: u32,
    shape: Shape,
    slots: HashMap<usize, u32>,
    /// Where the frame's one lane window sits, and how wide it is.
    ///
    /// The registry carries thirteen rows that read or write one lane
    /// (`XExtractV8x16`, `VInsertX8` and their eleven neighbours). They were
    /// declared and unwalked, so a body emitting one was a body no
    /// interpreter and no machine could perform, and every lane went instead
    /// through the whole register's own load and store, which every machine
    /// carries: a body naming a lane at all is given one window in its frame,
    /// wide enough for the widest register it names, and every lane it reads
    /// or writes goes through that one window rather than through a slot of
    /// its own.
    ///
    /// The thirteen are walked now, by the interpreter and by the host
    /// machine both, so the window is no longer the only way a lane can be
    /// reached. It is still the only way a lane named by a register can be:
    /// each of the thirteen carries its lane as an immediate, so a lane whose
    /// index is computed rather than written has no row and the window is its
    /// answer. What the rows would replace is the constant-index half, and
    /// what that is worth is a step count `tests/steps.rs` records: two of
    /// its bodies are lane bodies, and a change that reaches for the rows has
    /// to move those two numbers down or say why it did not.
    lane_window: Option<(u32, Vector)>,
    arena: u32,
    arena_used: u32,
    /// How many bytes of this body's frame eviction may write, and nothing
    /// where the plan gave the body no arena at all.
    ///
    /// The two are different answers and not one number: an arena of zero
    /// bytes and no arena read the same as a count, and a selection that
    /// asks for a slot has to be able to tell "the arena this body was given
    /// is full" from "this body was given none". The first is a body that
    /// evicted more than its ceiling allowed and is answered by the
    /// narrowing ladder; the second is a plan that decided nothing here
    /// could ever need the frame, and a selection that reaches it has found
    /// that decision wrong. Naming them apart is what puts the second in the
    /// census instead of letting it read as the first.
    arena_limit: Option<u32>,
    capacity: usize,
    priced: Priced,
    demand: usize,
    classes: HashMap<usize, (u32, Bank)>,
    shapes: HashMap<usize, Vec<(u32, bool)>>,
    strewn: HashMap<usize, Vec<(u32, u32, Bank)>>,
    edged: HashSet<usize>,
    spilled: HashMap<usize, (u32, u32, Bank)>,
    /// Which block of the layout each block is dominated by, one step up.
    ///
    /// The entry answers itself and a block no edge reaches answers nothing,
    /// so a walk up the chain either arrives at the block asked about or ends,
    /// and neither ever runs on. It is the whole of what
    /// [`Lowering::writable`] asks: a writing made in one block is read by
    /// every reading in a block this chain reaches that block from.
    idom: Vec<Option<usize>>,
    /// Values a later pass reads again in a block no survey names.
    ///
    /// What [`defers`] answers, gathered once so the eviction that has to
    /// refuse such a value can ask about it without walking the body.
    deferring: HashSet<usize>,
    /// Which blocks read each value, and at what position of the survey.
    ///
    /// A last use is one position and this is every one of them, because the
    /// question a frame writing has to answer is not where a value dies but
    /// where it is read, and a value read in three blocks is written to its
    /// slot correctly only where the writing stands above all three.
    read_in: HashMap<usize, Vec<(usize, usize)>>,
    /// Which block of the layout the selection is emitting into.
    ///
    /// Nothing before the first block is bound: the prologue stands above
    /// every block, so a writing it makes reaches every reading there is.
    witnessing: Option<usize>,
    /// Which instruction of the survey the selection stands at.
    staged: usize,
    /// Every frame slot writing and reading, in the order it was emitted.
    witnessed: Vec<(Option<usize>, u32, Touch)>,
    overflow: u32,
    window: u8,
}

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    /// Opens a selection over one LLVM function definition.
    pub fn new(
        function: FunctionValue<'ctx>,
        environment: &'a Environment<'a>,
    ) -> Self {
        Self {
            body: Body::new(environment.options.operand_offset),
            environment,
            aggregates: HashMap::new(),
            aggregates_held: HashSet::new(),
            constant_plan: Vec::new(),
            constants: HashMap::new(),
            crossing: HashSet::new(),
            escaping: HashSet::new(),
            replayed: HashSet::new(),
            held_through: HashSet::new(),
            turning: Vec::new(),
            defined_in: HashMap::new(),
            function,
            guarded: Vec::new(),
            held: Vec::new(),
            layout: Vec::new(),
            narrowing: 0,
            ordinal: HashMap::new(),
            labels: HashMap::new(),
            lanes: HashMap::new(),
            compared: HashMap::new(),
            compared_uses: HashMap::new(),
            compared_last: HashMap::new(),
            deferred: HashSet::new(),
            masked: HashMap::new(),
            counted: HashMap::new(),
            count_only: HashSet::new(),
            last_use: HashMap::new(),
            pending: None,
            pending_spread: None,
            pinned: HashMap::new(),
            promises: Vec::new(),
            registers: Registers::new(environment.options),
            saved_bytes: 0,
            shape: Shape::default(),
            slots: HashMap::new(),
            lane_window: None,
            arena: 0,
            arena_used: 0,
            arena_limit: None,
            capacity: 0,
            priced: Priced::default(),
            demand: 0,
            classes: HashMap::new(),
            shapes: HashMap::new(),
            strewn: HashMap::new(),
            edged: HashSet::new(),
            spilled: HashMap::new(),
            idom: Vec::new(),
            deferring: HashSet::new(),
            read_in: HashMap::new(),
            witnessing: None,
            staged: 0,
            witnessed: Vec::new(),
            overflow: 0,
            window: environment.options.first_allocatable(),
        }
    }

    /// Promises this many fewer registers than the file could hold.
    ///
    /// A caller re-selects a body the file ran out under, and this is what it
    /// changes between attempts: every register withheld from the plan is one
    /// the selection has left over for the working values no plan can
    /// foresee. A narrowed plan also buys the frame room to evict into,
    /// unasked, because a body that ran out once is a body whose first plan
    /// is wrong about what it would need.
    #[inline]
    pub const fn narrowing(mut self, registers: usize) -> Self {
        self.narrowing = registers;
        self
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "llvm_lower_record",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    /// Selects the whole body and answers the instructions it becomes.
    ///
    /// The order is fixed: what a body needs is surveyed, the register file is
    /// planned against it, and only then is anything emitted, because the
    /// frame's size is written in the prologue and cannot be revised once the
    /// body has begun.
    pub fn build(mut self) -> Result<(Body, Shape)> {
        self.arrange();
        self.survey()?;
        self.window = self.window()?;
        self.registers.reserve(Opening {
            calls: self.shape.calls,
            options: self.environment.options,
            window: self.window,
        });
        self.plan();
        self.open_labels();
        self.prologue()?;
        self.preload()?;
        self.blocks()?;
        self.settle_promises()?;
        self.dominated()?;
        Ok((self.body, self.shape))
    }

    /// Refuses a body with a frame reading no writing of that slot reaches.
    ///
    /// Every frame slot this selection writes and reads is marked where it
    /// stands, and the marks are read back here as one question per slot: is
    /// there a path from the body's entry to this reading along which no
    /// writing of the slot was made. A slot holds one value and is written by
    /// one selection, so a reading such a path reaches is a reading of
    /// whatever the frame happened to hold, which is what a released pointer
    /// coming back as `0` and as the bytes `4849` both were.
    ///
    /// It is a must-analysis over the blocks and not a dominance test,
    /// because a phi the plan framed is written by every edge into its block
    /// and by no single block above it: the writings together reach the
    /// reading where no one of them does. A block reached by nothing is
    /// answered as though it were written, because a block the layout never
    /// enters is a block no run performs.
    ///
    /// What it does not see is the control flow the selection emits inside
    /// one block — the loops a byte copy is, the arms a comparison is. A
    /// writing inside one of those is counted as though the block always made
    /// it, so this can call a body green that a path through such an arm
    /// would still find unwritten. It can never call a body red that is not:
    /// every reading it refuses has a path from the entry that reaches no
    /// writing at the granularity of blocks, and a finer granularity only
    /// removes writings.
    fn dominated(&self) -> Result<()> {
        let count = self.layout.len();
        let mut blocks = HashMap::new();
        for (index, block) in self.layout.iter().enumerate() {
            blocks.insert(key_block(*block), index);
        }
        let mut predecessors: Vec<Vec<usize>> = vec![Vec::new(); count];
        for (index, block) in self.layout.iter().enumerate() {
            let Some(terminator) = block.get_terminator() else {
                continue;
            };
            for operand in 0..terminator.get_num_operands() {
                let Some(reached) = terminator
                    .basic_operand(operand)
                    .and_then(|held| held.block())
                    .and_then(|held| blocks.get(&key_block(held)).copied())
                else {
                    continue;
                };
                let Some(held) = predecessors.get_mut(reached) else {
                    continue;
                };
                if !held.contains(&index) {
                    held.push(index);
                }
            }
        }
        let mut asked = Vec::new();
        for (_, offset, touch) in &self.witnessed {
            if *touch == Touch::Read && !asked.contains(offset) {
                asked.push(*offset);
            }
        }
        for offset in asked {
            self.reaching(offset, count, &predecessors)?;
        }
        Ok(())
    }

    /// Refuses one slot whose reading a writing does not reach.
    fn reaching(
        &self,
        offset: u32,
        count: usize,
        predecessors: &[Vec<usize>],
    ) -> Result<()> {
        let mut writes = vec![false; count];
        let mut above = false;
        for (block, held, touch) in &self.witnessed {
            if *held != offset || *touch != Touch::Written {
                continue;
            }
            match block {
                None => above = true,
                Some(index) => {
                    if let Some(slot) = writes.get_mut(*index) {
                        *slot = true;
                    }
                }
            }
        }
        let mut entry = vec![true; count];
        if let Some(first) = entry.first_mut() {
            *first = above;
        }
        let mut exit: Vec<bool> = entry
            .iter()
            .zip(&writes)
            .map(|(held, written)| *held || *written)
            .collect();
        for _ in 0..count.saturating_add(1) {
            let mut moved = false;
            for index in 1..count {
                let Some(preds) = predecessors.get(index) else {
                    continue;
                };
                let reaching = preds
                    .iter()
                    .all(|held| exit.get(*held).copied().unwrap_or(true));
                if entry.get(index).copied() != Some(reaching) {
                    moved = true;
                }
                if let Some(slot) = entry.get_mut(index) {
                    *slot = reaching;
                }
                let leaving =
                    reaching || writes.get(index).copied().unwrap_or_default();
                if let Some(slot) = exit.get_mut(index) {
                    *slot = leaving;
                }
            }
            if !moved {
                break;
            }
        }
        let mut state = above;
        let mut standing = None;
        let mut readings = 0_usize;
        for (block, held, touch) in &self.witnessed {
            if let Some(index) = block
                && standing != Some(*index)
            {
                standing = Some(*index);
                state = entry.get(*index).copied().unwrap_or(true);
            }
            if *held != offset {
                continue;
            }
            match touch {
                Touch::Written => state = true,
                Touch::Read => {
                    readings += 1;
                    if !state {
                        bail!(
                            Unsupported,
                            "the frame slot at {offset} is read where no \
                             writing of it reaches: the reading stands in \
                             block {} of the body's {count}, the body writes \
                             the slot in {} of them and reads it {readings} \
                             times up to here",
                            match standing {
                                None => "the prologue".to_string(),
                                Some(index) => index.to_string(),
                            },
                            writes.iter().filter(|held| **held).count(),
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Settles the order every pass of this selection walks the blocks in.
    ///
    /// Reverse post-order over the edges the terminators name. It is the one
    /// walk where a block reaching another is walked first, and SSA says
    /// every definition outside a phi is reached before every reading of it,
    /// so this is what makes an operand's register exist by the time the
    /// block that reads it is selected. LLVM's own layout promises no such
    /// thing: it is free to write the arms of a branch in either order and to
    /// leave a loop's body above its own header, and a selection walking that
    /// layout meets readings whose operands nothing has computed yet.
    ///
    /// A block no edge reaches keeps its place at the end, in the order it
    /// arrived in, because a block dropped here is a block whose instructions
    /// are never selected and whose label nothing ever binds.
    ///
    /// Nothing about control flow changes: every edge this frontend emits
    /// names a label and no block falls through into the next one, so the
    /// order blocks are written in is a layout and not a meaning.
    fn arrange(&mut self) {
        let blocks = self.function.get_basic_blocks();
        let mut seen = HashSet::new();
        let mut posted = Vec::new();
        let mut walking = Vec::new();
        if let Some(entry) = self.function.get_first_basic_block() {
            seen.insert(key_block(entry));
            walking.push((entry, 0_u32));
        }
        while let Some((block, from)) = walking.pop() {
            let Some(terminator) = block.get_terminator() else {
                posted.push(block);
                continue;
            };
            let mut next = from;
            let mut stepped = None;
            while next < terminator.get_num_operands() {
                let successor = terminator
                    .basic_operand(next)
                    .and_then(|operand| operand.block());
                next = next.saturating_add(1);
                if let Some(held) = successor
                    && seen.insert(key_block(held))
                {
                    stepped = Some(held);
                    break;
                }
            }
            match stepped {
                Some(held) => {
                    walking.push((block, next));
                    walking.push((held, 0));
                }
                None => posted.push(block),
            }
        }
        posted.reverse();
        for block in blocks {
            if seen.insert(key_block(block)) {
                posted.push(block);
            }
        }
        self.layout = posted;
    }

    /// Gives every value this body defines a position of its own.
    ///
    /// Parameters first, in the order the call passes them, then every
    /// instruction in block order. It is the one ordering of a body's values
    /// that is the same on every run, so it is what every tie between two
    /// otherwise equal values is settled by.
    fn number(&mut self) {
        let mut next = 0_usize;
        for index in 0..self.function.count_params() {
            let Some(parameter) = self.function.get_nth_param(index) else {
                continue;
            };
            self.ordinal.insert(key_basic(parameter), next);
            next += 1;
        }
        for block in self.layout.clone() {
            for instruction in block.get_instructions() {
                self.ordinal.insert(key_value(instruction), next);
                next += 1;
            }
        }
    }

    /// Answers which block each block of a layout is entered through.
    ///
    /// Every path from the entry to a block passes through that block's
    /// dominators, so a value written in one of them is written before the
    /// block is reached however the block was reached. That is the whole of
    /// what a frame slot needs: the slot holds one value, SSA writes it once,
    /// and a reading of it is right exactly when a writing of it stands above
    /// the reading on every path.
    ///
    /// The answer is the chain and not the set because the question is asked
    /// of one pair at a time and a chain answers a pair in the depth of the
    /// block rather than in the width of the body, which is what keeps a body
    /// of four thousand blocks from costing sixteen million bits to ask one
    /// question of.
    ///
    /// The entry answers itself, so a walk that reaches it stops; a block no
    /// edge reaches answers nothing, so a walk that reaches one stops too. A
    /// body whose layout is empty answers an empty chain, which every
    /// question over it declines rather than reaches past.
    fn dominating(
        layout: &[BasicBlock<'ctx>],
        blocks: &HashMap<usize, usize>,
    ) -> Vec<Option<usize>> {
        let count = layout.len();
        let mut predecessors: Vec<Vec<usize>> = vec![Vec::new(); count];
        for (index, block) in layout.iter().enumerate() {
            let Some(terminator) = block.get_terminator() else {
                continue;
            };
            for operand in 0..terminator.get_num_operands() {
                let Some(reached) = terminator
                    .basic_operand(operand)
                    .and_then(|held| held.block())
                    .and_then(|held| blocks.get(&key_block(held)).copied())
                else {
                    continue;
                };
                let Some(held) = predecessors.get_mut(reached) else {
                    continue;
                };
                if !held.contains(&index) {
                    held.push(index);
                }
            }
        }
        let mut idom: Vec<Option<usize>> = vec![None; count];
        if let Some(entry) = idom.first_mut() {
            *entry = Some(0);
        }
        for _ in 0..count.saturating_add(1) {
            let mut moved = false;
            for index in 1..count {
                let Some(preds) = predecessors.get(index) else {
                    continue;
                };
                let mut settled = None;
                for above in preds {
                    if idom.get(*above).copied().flatten().is_none() {
                        continue;
                    }
                    settled = match settled {
                        None => Some(*above),
                        Some(held) => Self::meeting(Meeting {
                            idom: &idom,
                            left: held,
                            right: *above,
                        }),
                    };
                }
                if settled.is_some()
                    && idom.get(index).copied().flatten() != settled
                {
                    moved = true;
                    if let Some(slot) = idom.get_mut(index) {
                        *slot = settled;
                    }
                }
            }
            if !moved {
                break;
            }
        }
        idom
    }

    /// Answers the nearest block both of two blocks are entered through.
    ///
    /// The two walks climb whichever side stands later in the layout, which
    /// is the reverse post-order the layout is, so the two meet at the block
    /// that dominates both and at no block below it.
    fn meeting(meeting: Meeting<'_>) -> Option<usize> {
        let Meeting { idom, left, right } = meeting;
        let mut below = left;
        let mut above = right;
        for _ in 0..idom.len().saturating_mul(2).saturating_add(2) {
            if below == above {
                return Some(below);
            }
            if below > above {
                let next = idom.get(below).copied().flatten()?;
                if next == below {
                    return Some(below);
                }
                below = next;
                continue;
            }
            let next = idom.get(above).copied().flatten()?;
            if next == above {
                return Some(above);
            }
            above = next;
        }
        None
    }

    /// Answers whether every path to one block passes through another.
    fn dominates(&self, dominating: Dominating) -> bool {
        let Dominating { above, below } = dominating;
        let mut walk = below;
        for _ in 0..self.idom.len().saturating_add(1) {
            if walk == above {
                return true;
            }
            match self.idom.get(walk).copied().flatten() {
                None => return false,
                Some(next) if next == walk => return false,
                Some(next) => walk = next,
            }
        }
        false
    }

    /// Answers which blocks of a layout a turn of a loop reaches again.
    ///
    /// [`Lowering::arrange`] lays a body out by walking the entry's
    /// successors and reversing the walk, so a block stands before every
    /// block it reaches except where a loop closes. An edge that reaches a
    /// block at or before the one it leaves is therefore that closing, and
    /// every block from the one it reaches to the one it leaves stands inside
    /// the turn: whatever the turn reads, it reads again.
    ///
    /// It is spans and not a set of loops because what the answer is for is
    /// one question asked of one block, and a span is what a walk over
    /// terminators can answer without a second walk over dominance. A block
    /// no edge closes over answers `false`, which is a body with no loop
    /// answering nothing for every block it has.
    fn turning(
        layout: &[BasicBlock<'ctx>],
        blocks: &HashMap<usize, usize>,
    ) -> Vec<bool> {
        let mut turning = vec![false; layout.len()];
        for (index, block) in layout.iter().enumerate() {
            let Some(terminator) = block.get_terminator() else {
                continue;
            };
            for operand in 0..terminator.get_num_operands() {
                let Some(reached) = terminator
                    .basic_operand(operand)
                    .and_then(|held| held.block())
                    .and_then(|held| blocks.get(&key_block(held)).copied())
                else {
                    continue;
                };
                if reached > index {
                    continue;
                }
                let mut inside = reached;
                while inside <= index {
                    if let Some(held) = turning.get_mut(inside) {
                        *held = true;
                    }
                    inside = inside.saturating_add(1);
                }
            }
        }
        turning
    }

    /// Walks the body once to learn what it needs before anything is emitted.
    ///
    /// Frame slots, last uses and which values escape their block are all
    /// decided here, because the prologue is emitted before the first block and
    /// cannot be revisited.
    fn survey(&mut self) -> Result<()> {
        self.number();
        let align = self.environment.options.frame_align.max(1);
        let mut frame = 0_u32;
        let mut order = 0_usize;
        let layout = self.layout.clone();
        let mut blocks = HashMap::new();
        for (index, block) in layout.iter().enumerate() {
            blocks.insert(key_block(*block), index);
        }
        let mut defined_in = HashMap::new();
        for (index, block) in layout.iter().enumerate() {
            for instruction in block.get_instructions() {
                defined_in.insert(key_value(instruction), index);
            }
        }
        self.defined_in.clone_from(&defined_in);
        let turning = Self::turning(&layout, &blocks);
        self.turning.clone_from(&turning);
        self.idom = Self::dominating(&layout, &blocks);
        let mut reads: HashMap<usize, (u32, u32)> = HashMap::new();
        let mut terminators = Vec::new();
        let mut entered = Vec::new();
        let mut defined_at: HashMap<usize, usize> = HashMap::new();
        for (index, block) in layout.iter().enumerate() {
            for instruction in block.get_instructions() {
                let opcode = instruction.get_opcode();
                defined_at.insert(key_value(instruction), order);
                if opcode == InstructionOpcode::Call
                    && transparent(instruction)
                {
                    order += 1;
                    continue;
                }
                if enters_another_body(instruction) {
                    self.shape.calls = true;
                    entered.push(order);
                }
                if opcode == InstructionOpcode::Alloca {
                    let Ok(allocated) = instruction.get_allocated_type() else {
                        bail!(Unsupported, "an alloca names no allocated type");
                    };
                    let size = self.store_size(allocated)?;
                    let rounded = size.next_multiple_of(align);
                    self.slots.insert(key_value(instruction), frame);
                    match frame.checked_add(rounded) {
                        None => bail!(OutOfMemory, "the frame overflows"),
                        Some(next) => frame = next,
                    }
                }
                for operand in 0..instruction.get_num_operands() {
                    let Some(held) = instruction.basic_operand(operand) else {
                        continue;
                    };
                    if let Some(value) = held.value() {
                        let key = key_basic(value);
                        self.last_use.insert(key, order);
                        let reading = counts_a_shift(instruction, operand);
                        let seen = reads.entry(key).or_insert((0_u32, 0_u32));
                        seen.0 = seen.0.saturating_add(1);
                        if reading {
                            seen.1 = seen.1.saturating_add(1);
                        }
                        let outside =
                            defined_in.get(&key).copied() != Some(index);
                        if opcode == InstructionOpcode::Phi || outside {
                            self.escaping.insert(key);
                        }
                        if opcode != InstructionOpcode::Phi {
                            let held =
                                self.read_in.entry(key).or_insert_with(
                                    Vec::new,
                                );
                            held.push((index, order));
                        }
                        if defers(instruction, operand) {
                            self.deferring.insert(key);
                        }
                        if outside
                            && turning.get(index).copied().unwrap_or(false)
                        {
                            self.replayed.insert(key);
                        }
                    }
                }
                order += 1;
            }
            terminators.push(order);
        }
        for (key, (all, counting)) in &reads {
            if *counting > 0 && counting == all {
                self.count_only.insert(*key);
            }
        }
        for block in self.layout.clone() {
            for instruction in block.get_instructions() {
                if instruction.get_opcode() != InstructionOpcode::Phi {
                    continue;
                }
                let Ok(phi) = PhiValue::try_from(instruction) else {
                    bail!(Unsupported, "a phi does not read as one");
                };
                for incoming in 0..phi.count_incoming() {
                    let Some((value, from)) = phi.get_incoming(incoming) else {
                        continue;
                    };
                    let Some(index) = blocks.get(&key_block(from)).copied()
                    else {
                        bail!(Unsupported, "a phi names a foreign block");
                    };
                    let Some(edge) = terminators.get(index).copied() else {
                        continue;
                    };
                    self.escaping.insert(key_basic(value));
                    let held = self
                        .read_in
                        .entry(key_basic(value))
                        .or_insert_with(Vec::new);
                    held.push((index, edge));
                    let entry =
                        self.last_use.entry(key_basic(value)).or_default();
                    *entry = (*entry).max(edge);
                }
            }
        }
        self.held_through(&defined_in, &defined_at, &terminators, &turning);
        self.cross(&defined_at, &entered);
        let mut overflow = 0_u32;
        for block in self.layout.clone() {
            for instruction in block.get_instructions() {
                if !enters_another_body(instruction) {
                    continue;
                }
                let count = self.flattened(instruction);
                let window =
                    usize::from(self.environment.options.first_allocatable());
                let Divided { spilled, .. } = split(count, window);
                let Ok(bytes) = u32::try_from(spilled) else {
                    continue;
                };
                overflow = overflow
                    .max(bytes.saturating_mul(crate::consts::OVERFLOW_STRIDE));
            }
        }
        let align = self.environment.options.frame_align.max(1);
        self.overflow = frame;
        let frame = frame.saturating_add(overflow.next_multiple_of(align));
        self.shape.frame_bytes = frame;
        Ok(())
    }

    /// Records which values a turn of a loop carries through without
    /// defining.
    ///
    /// [`Lowering::held_through`] is what it fills and says why the set
    /// matters. This says how it is read, which is off the layout: the survey
    /// numbers every instruction of every block in one sequence, so a block
    /// is a span of that sequence and a value is a span from its definition
    /// to its last reading. A value is carried through a turning block where
    /// the two spans meet and the block is not the one that defines it.
    ///
    /// A parameter is defined by its arrival and not by any instruction, so
    /// its span opens at nought and it is carried through every turning block
    /// its last reading reaches or passes. That is the whole of why the four
    /// halves of `__divti3`'s two `i128` parameters could never be written to
    /// the frame from anywhere in the body.
    ///
    /// The span is not a live range: a value defined in one arm of a branch
    /// and read in the other's successor is spanned across a turning block
    /// standing between them that no path reaches with the value live. What
    /// that costs is a frame slot for a value that did not need one, on a
    /// narrowed attempt, in a body that has already been refused once. What
    /// the other direction would cost is the refusal standing, so the reading
    /// is the wide one.
    fn held_through(
        &mut self,
        defined_in: &HashMap<usize, usize>,
        defined_at: &HashMap<usize, usize>,
        terminators: &[usize],
        turning: &[bool],
    ) {
        let mut spans = Vec::new();
        let mut start = 0_usize;
        for (index, end) in terminators.iter().copied().enumerate() {
            if turning.get(index).copied().unwrap_or_default() {
                spans.push((index, start, end));
            }
            start = end;
        }
        if spans.is_empty() {
            return;
        }
        for (key, reach) in &self.last_use {
            let opened = defined_at.get(key).copied().unwrap_or_default();
            let defining = defined_in.get(key).copied();
            let carried = spans.iter().any(|(index, start, end)| {
                defining != Some(*index) && opened < *end && *reach >= *start
            });
            if carried {
                self.held_through.insert(*key);
            }
        }
    }

    /// Records which values are still owed a reading after a call is made.
    ///
    /// PolyASM's register file is one region of memory every body of the image
    /// shares, so a callee writing a register destroys it for its caller, and
    /// the saved bank is the only part of the file a callee gives back. A
    /// value read after a call it was defined before therefore cannot be left
    /// wherever selection happened to put it.
    ///
    /// The reading a value is owed at the call itself does not count. A value
    /// whose last read *is* the call is an argument the call consumes, and a
    /// value the call defines is written after the call has returned; neither
    /// is live while the callee runs.
    ///
    /// What this is not is a live range. The reach it measures is a position
    /// in the layout rather than a path through it: a value defined before a
    /// loop and read at its head is read again after every call the loop
    /// makes, which a position cannot see. That is why the set is a
    /// preference and not a rule, and why [`Lowering::plan`] does not seat on
    /// it: seating every value in this set was measured, and it holds a
    /// register from entry to exit for a value that is live over three
    /// instructions, which starved the bank and answered `139` for a name the
    /// bank-first order alone answers `0` for.
    fn cross(
        &mut self,
        defined_at: &HashMap<usize, usize>,
        entered: &[usize],
    ) {
        if entered.is_empty() {
            return;
        }
        for (key, reach) in &self.last_use {
            let Some(made) = defined_at.get(key).copied() else {
                continue;
            };
            if entered.iter().any(|call| made < *call && *call < *reach) {
                self.crossing.insert(*key);
            }
        }
    }

    /// Answers whether one value is still owed a reading after a call.
    ///
    /// What [`Lowering::cross`] recorded, asked at the one place a register is
    /// handed out: a value in this set is given the saved bank ahead of a
    /// value that is not, because the bank is what a call gives back.
    #[inline]
    fn crosses(&self, key: usize) -> bool {
        self.crossing.contains(&key)
    }

    /// Answers whether a frame writing made where the selection stands is
    /// read by every reading of one value that is still to come.
    ///
    /// SSA writes a value once and the eviction arena hands each value a slot
    /// of its own, so a slot written once holds that value for the rest of
    /// the body: the only reading that can be wrong is one reached before the
    /// writing is. A reading already emitted was emitted as a register
    /// reading and is not one of those, so the question is asked of the
    /// readings at or after where the selection stands, and of those it is
    /// the plain dominance question over the blocks they stand in.
    ///
    /// A value a turn of a loop reads again is refused whatever the dominance
    /// answers. Its earlier readings are register readings the turn performs
    /// a second time, and the register is what this eviction hands away.
    ///
    /// # What may be written to the frame from inside a turn, and what may not
    ///
    /// The paragraph above holds "a slot written once holds that value for
    /// the rest of the body", and a writing standing inside a loop is the one
    /// place that is false: control reaches the same store again, and by then
    /// the register it stores has been handed to whatever the eviction was
    /// asked for. So the second turn writes the working value over the slot
    /// and every reading after the loop reads that. It is not about which
    /// readings the writing reaches — the writing reaches all of them, with
    /// the wrong bytes.
    ///
    /// [`Lowering::replayed`] is the same fault seen from the reading side and
    /// covers only a value the turn itself reads. A parameter read once after
    /// the loop is read by no turn and is exactly what the loop evicted:
    /// `__divti3` and `__modti3` of `tests/fixtures/divide-pair.ll` answered
    /// their own sign out of a slot the turn had written over, which is a body
    /// that links, runs and answers the negation of the right number, and
    /// `lli` reads all fourteen of those arguments as such.
    ///
    /// What makes the second writing harmless is the definition standing
    /// beside it. A value defined in this same block is written into its
    /// register again on every turn, before the store the turn reaches after
    /// it, so the store carries that turn's own value however many other
    /// values the register has held in between. That is why the question is
    /// the defining block and not the loop: a value defined above the loop is
    /// computed once and stored many times, and it is the only shape that
    /// goes wrong. Refusing every eviction inside a turn instead was measured
    /// and it costs the four long divisions of that same fixture, which evict
    /// nothing but what their own turn defines — 116 arguments refused where
    /// 14 answered otherwise.
    ///
    /// Nothing is writable before the first block is bound, because there is
    /// no block to ask the question of and the prologue evicts nothing.
    fn writable(&self, key: usize) -> bool {
        let Some(standing) = self.witnessing else {
            return false;
        };
        if self.turning.get(standing).copied().unwrap_or_default()
            && self.defined_in.get(&key).copied() != Some(standing)
        {
            return false;
        }
        if self.replayed.contains(&key) || self.deferring.contains(&key) {
            return false;
        }
        match self.read_in.get(&key) {
            None => true,
            Some(held) => held.iter().all(|(block, order)| {
                *order < self.staged
                    || self.dominates(Dominating {
                        above: standing,
                        below: *block,
                    })
            }),
        }
    }

    /// Answers how many registers one call's arguments flatten into.
    ///
    /// An operator this frontend emits as a call is counted the same way as a
    /// call the module wrote. It names no callee among its operands, which is
    /// the whole of the difference: a call's last operand is the record it
    /// enters and a division's last operand is its divisor.
    fn flattened(&self, instruction: InstructionValue<'ctx>) -> usize {
        let named = instruction.get_num_operands();
        let arity = if entered_as_operator(instruction) {
            named
        } else {
            named.saturating_sub(1)
        };
        let mut count = 0_usize;
        for index in 0..arity {
            let Some(operand) =
                instruction.basic_operand(index).and_then(|held| held.value())
            else {
                continue;
            };
            count += self
                .spread_widths(operand.get_type())
                .map_or(1, |held| held.len());
        }
        count
    }

    /// Answers how many leading registers this body keeps for calls.
    ///
    /// Reserving the whole ABI argument file in every body starves the general
    /// allocator, so the window is the widest call this body actually makes.
    ///
    /// A division of a pair is one of those calls even though the module
    /// wrote no call for it. A window narrower than its four halves would
    /// place an argument over a register the plan had already seated a value
    /// in, so what the selection places and what this counts are asked of the
    /// same predicate.
    fn window(&self) -> Result<u8> {
        let mut widest = 0_usize;
        for index in 0..self.function.count_params() {
            let Some(parameter) = self.function.get_nth_param(index) else {
                continue;
            };
            widest += self
                .spread_widths(parameter.get_type())
                .map_or(1, |held| held.len());
        }
        for block in self.layout.clone() {
            for instruction in block.get_instructions() {
                if !enters_another_body(instruction) {
                    continue;
                }
                let passed = self.flattened(instruction);
                let answered = BasicTypeEnum::try_from(instruction.get_type())
                    .ok()
                    .and_then(|ty| self.spread_widths(ty))
                    .map_or(1, |held| held.len());
                widest = widest.max(passed).max(answered);
            }
        }
        let ceiling = self.environment.options.first_allocatable();
        let narrowed = u8::from_usize_or_max(widest).min(ceiling);
        Ok(narrowed)
    }

    /// Decides what the register file holds and what the frame holds.
    ///
    /// There are more values that outlive their block than there are registers,
    /// so they compete: a phi is asked first because an edge writes it and
    /// selection can never take it back, a constant used twice earns one
    /// because it is never reloaded, and the rest are ranked by how often they
    /// are read. Losing means a frame slot, not a refusal, for a phi as much as
    /// for anything else, because a body whose phis alone outnumber the file is
    /// otherwise a body that cannot be compiled at all.
    ///
    /// # Who gets an eviction arena, and who is refused one by name
    ///
    /// A body where every candidate fit is planned no arena, and a selection
    /// there that runs out of working registers is refused rather than given
    /// a slot. That refusal is the first rung of the narrowing ladder and not
    /// the end of the body: the next attempt carries a narrowing, a body that
    /// narrows is crowded by that alone, and a crowded body is given the
    /// arena. So the absence is a rung and the census has to be able to read
    /// it as one.
    ///
    /// Handing every such body an arena up front was measured and gives
    /// nothing back: the stub census did not move, the six names answered
    /// the same, and two bodies that had needed no frame at all grew one,
    /// because the count of values a body defines is not the count it holds
    /// at once and a straight run of loads and stores defines many and holds
    /// two. What the absence needed was a name, not a frame.
    fn plan(&mut self) {
        let options = self.environment.options;
        let mut uses = HashMap::new();
        let mut constant_uses: HashMap<i64, u32> = HashMap::new();
        for block in self.layout.clone() {
            for instruction in block.get_instructions() {
                if instruction.get_opcode() == InstructionOpcode::Call
                    && transparent(instruction)
                {
                    continue;
                }
                for index in 0..instruction.get_num_operands() {
                    let Some(value) = instruction
                        .basic_operand(index)
                        .and_then(|operand| operand.value())
                    else {
                        continue;
                    };
                    *uses.entry(key_basic(value)).or_insert(0_u32) += 1;
                    if let BasicValueEnum::IntValue(integer) = value
                        && integer.is_const()
                        && !integer.is_undef()
                        && !integer.is_poison()
                        && let Some(constant) =
                            integer.get_sign_extended_constant()
                    {
                        *constant_uses.entry(constant).or_insert(0_u32) += 1;
                    }
                }
            }
        }

        let mut defines = 0_usize;
        let mut widest = 0_u32;
        let mut phis = Vec::new();
        let mut others = Vec::new();
        for block in self.layout.clone() {
            for instruction in block.get_instructions() {
                if instruction.get_type().is_void_type() {
                    continue;
                }
                let key = key_value(instruction);
                let held = BasicTypeEnum::try_from(instruction.get_type()).ok();
                let (width, bank) =
                    held.and_then(|ty| self.classed(ty)).unwrap_or((
                        crate::consts::SPREAD_SLOT_BITS,
                        Bank::Integer,
                    ));
                let fields = held.and_then(|ty| self.spread_fields(ty));
                let spread =
                    fields.as_ref().map(|held| held.len()).unwrap_or(1).max(1);
                defines += spread;
                widest = widest.max(Self::slot_bytes(width, bank).unwrap_or(0));
                let phi = instruction.get_opcode() == InstructionOpcode::Phi;
                if !phi && !self.escaping.contains(&key) {
                    continue;
                }
                if let Some(fields) = fields
                    && fields.len() > 1
                {
                    self.shapes.insert(key, fields);
                }
                self.classes.insert(key, (width, bank));
                let candidate = Candidate {
                    bank,
                    key,
                    ordinal: self
                        .ordinal
                        .get(&key)
                        .copied()
                        .unwrap_or_default(),
                    spread,
                    uses: uses.get(&key).copied().unwrap_or(0),
                    width,
                };
                if phi {
                    phis.push(candidate);
                } else {
                    others.push(candidate);
                }
            }
        }
        others.sort_by(|left, right| {
            right
                .uses
                .cmp(&left.uses)
                .then(left.ordinal.cmp(&right.ordinal))
        });

        let align = options.frame_align.max(1);
        let turned = self.narrowing != 0 && options.narrowed_frames;
        let room = self
            .registers
            .free
            .len()
            .saturating_sub(usize::from(options.scratch_registers));
        let seatable = match self.shape.calls {
            true => room.min(self.registers.banked()),
            false => room,
        };
        let (framed_parameters, seated_parameters) =
            self.frame_parameters(turned, align, &uses, seatable);
        self.priced = Priced {
            file: self.registers.free.len(),
            scratch: usize::from(options.scratch_registers),
            banked: self.shape.calls.then(|| self.registers.banked()),
            parameters: self
                .shape
                .calls
                .then_some(seated_parameters)
                .unwrap_or_default(),
            narrowing: self.narrowing,
            replayed: 0,
        };
        let mut budget = room;
        if self.shape.calls {
            budget = budget
                .min(self.registers.banked())
                .saturating_sub(seated_parameters);
        }
        budget = budget.saturating_sub(self.narrowing);
        let capacity = budget;
        let mut left = budget;
        let mut crowded = false;
        let mut replayed = framed_parameters;
        for candidate in phis {
            if turned && self.held_through.contains(&candidate.key) {
                crowded = true;
                replayed += 1;
                self.frame_planned(&candidate, align);
                continue;
            }
            if candidate.spread <= left {
                left -= candidate.spread;
                self.edged.insert(candidate.key);
                self.held.push((candidate.key, candidate.spread));
                continue;
            }
            crowded = true;
            self.frame_planned(&candidate, align);
        }

        let mut wanted: Vec<(i64, u32)> = constant_uses
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .collect();
        wanted.sort_by(|left, right| {
            right.1.cmp(&left.1).then(left.0.cmp(&right.0))
        });
        let room = left.min(usize::from(options.constant_registers));
        self.constant_plan
            .extend(wanted.into_iter().take(room).map(|(value, _)| value));
        left = left.saturating_sub(self.constant_plan.len());

        for candidate in others {
            if turned && self.held_through.contains(&candidate.key) {
                crowded = true;
                replayed += 1;
                self.frame_planned(&candidate, align);
                continue;
            }
            if candidate.spread <= left {
                left -= candidate.spread;
                self.held.push((candidate.key, candidate.spread));
                continue;
            }
            crowded = true;
            if candidate.spread != 1 {
                continue;
            }
            let offset = self.reserve_slot(Reserving {
                width: candidate.width,
                align,
            });
            self.spilled.insert(
                candidate.key,
                (offset, candidate.width, candidate.bank),
            );
        }
        self.priced.replayed = replayed;
        if let Some(width) = self.widest_lane_register()
            && let Some(bits) = width.bits()
        {
            let offset = self.reserve_slot(Reserving { width: bits, align });
            self.lane_window = Some((offset, width));
        }
        self.arena = self.shape.frame_bytes;
        let crowded =
            crowded || self.shape.frame_bytes != 0 || self.narrowing != 0;
        self.demand = defines;
        self.capacity = capacity;
        if crowded {
            let slots =
                u32::from_usize_or_max(defines).min(options.spill_slots);
            let limit = slots.saturating_mul(widest);
            self.arena_limit = (limit != 0).then_some(limit);
            let arena = limit.next_multiple_of(align);
            self.shape.frame_bytes =
                self.shape.frame_bytes.saturating_add(arena);
        }
        self.reserve_saves(align);
    }

    /// Decides which parameters arrive into a frame slot rather than into a
    /// register, and answers how many of each.
    ///
    /// A parameter is not an instruction, so [`Lowering::plan`] never sees
    /// one: the prologue reads it out of the argument window into a register
    /// of its own and it holds that register until the body returns. Where
    /// the parameter is one a loop reads, [`Lowering::writable`] refuses to
    /// write it to the frame wherever the selection stands, so that register
    /// is one the body never gets back and the narrowing ladder cannot reach
    /// it — every rung hands the same parameter the same seat and runs out at
    /// the same place.
    ///
    /// That is the whole of what `__divti3` and `__modti3` of
    /// `tests/fixtures/divide-pair.ll` are. Two `i128` parameters are four
    /// registers, the long division reads all four on every turn, and the
    /// refusal they answered counted nought at every door it names because
    /// the file's whole content was those four halves and none of them is in
    /// the two maps the refusal reads.
    ///
    /// So a narrowed attempt gives them slots here instead. The store stands
    /// in the prologue, which no loop reaches twice, and every reading is a
    /// load — which is what [`Lowering::frame_seat`] says of a definition and
    /// a parameter's definition is its arrival.
    ///
    /// # The second parameter this frames, which no loop is behind
    ///
    /// `core::fmt::Formatter::debug_struct_field5_finish` arrives with
    /// nineteen fields into a file of sixteen registers above its window. The
    /// prologue reads every one of them out of the window into a register of
    /// its own, because the first call the body makes writes the window over,
    /// so the file is spent before the body's first instruction and
    /// [`Lowering::expire`] never releases a parameter's seat however long
    /// ago its last reading stood. Narrowing the plan reaches none of that:
    /// the plan seats what is left over and there is nothing left over.
    ///
    /// So a narrowed attempt keeps the parameters the file can hold above the
    /// window and frames the rest, warmest kept and coldest framed, counting
    /// in registers rather than in parameters because a pair takes two of
    /// them. A parameter carried through a turn is framed before any of that
    /// is counted, since a register holding one is a register the body never
    /// gets back at all.
    ///
    /// A first attempt frames nothing. Every body that lowers today lowers
    /// with its parameters in registers, and a load per reading is a cost no
    /// body should pay for a file it never ran out of; the ladder is where
    /// the cost belongs, because a body that reaches its second rung has
    /// already been refused once.
    fn frame_parameters(
        &mut self,
        turned: bool,
        align: u32,
        uses: &HashMap<usize, u32>,
        seatable: usize,
    ) -> (usize, usize) {
        let count = self.function.count_params().to_usize();
        if !turned {
            return (0, count);
        }
        let mut ranked = Vec::new();
        for index in 0..self.function.count_params() {
            let Some(parameter) = self.function.get_nth_param(index) else {
                continue;
            };
            let key = key_basic(parameter);
            let fields = self
                .spread_fields(parameter.get_type())
                .map_or(1, |held| held.len().max(1));
            ranked.push((
                self.held_through.contains(&key),
                uses.get(&key).copied().unwrap_or_default(),
                index,
                key,
                fields,
            ));
        }
        ranked.sort_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then(right.1.cmp(&left.1))
                .then(left.2.cmp(&right.2))
        });
        let mut framing = HashSet::new();
        let mut taken = 0_usize;
        for (held, _, _, key, fields) in &ranked {
            if !*held && taken.saturating_add(*fields) <= seatable {
                taken += *fields;
                continue;
            }
            framing.insert(*key);
        }
        let mut framed = 0_usize;
        for index in 0..self.function.count_params() {
            let Some(parameter) = self.function.get_nth_param(index) else {
                continue;
            };
            let key = key_basic(parameter);
            if !framing.contains(&key) {
                continue;
            }
            let ty = parameter.get_type();
            let Some(spread) = self.spread_fields(ty) else {
                continue;
            };
            framed += 1;
            if spread.len() == 1 {
                let (width, bank) = self.classed(ty).unwrap_or((
                    crate::consts::SPREAD_SLOT_BITS,
                    Bank::Integer,
                ));
                let offset = self.reserve_slot(Reserving { width, align });
                self.classes.insert(key, (width, bank));
                self.spilled.insert(key, (offset, width, bank));
                continue;
            }
            let mut placed = Vec::new();
            for (_, float) in &spread {
                let offset = self.reserve_slot(Reserving {
                    width: crate::consts::SPREAD_SLOT_BITS,
                    align,
                });
                placed.push((
                    offset,
                    crate::consts::SPREAD_SLOT_BITS,
                    banked(*float),
                ));
            }
            self.shapes.insert(key, spread);
            self.strewn.insert(key, placed);
        }
        (framed, count.saturating_sub(framed))
    }

    /// Widens the frame by the bank the prologue promises to give back.
    ///
    /// The machine writes a saved register below the frame's own base, and the
    /// base is the stack pointer as it stood before the allocation, so the
    /// saves land on the frame's highest bytes. Every offset this plan handed
    /// out was counted upward from zero, so the bytes added here are above all
    /// of them and no slot and no saved register name the same address.
    ///
    /// The widening is what makes the promise safe rather than what makes it
    /// cheaper. A body that saves and allocates nothing would write its bank
    /// below its own stack pointer, into the bytes the next call it makes
    /// claims for its frame, so the count is added whether the body wanted a
    /// frame or not.
    fn reserve_saves(&mut self, align: u32) {
        let Some(preserved) = self.registers.preserving() else {
            return;
        };
        let word = u32::from_usize_or_max(
            ::polyasm_format::executable::STACK_SLOT_BYTES,
        );
        let bank = saved::counted(preserved).saturating_mul(word);
        let Some(bytes) = bank.checked_next_multiple_of(align) else {
            return;
        };
        self.saved_bytes = bytes;
        self.shape.frame_bytes = self.shape.frame_bytes.saturating_add(bytes);
    }

    /// Answers the widest vector register this body reads or writes a lane
    /// of, or nothing where it names no lane at all.
    ///
    /// A body that never asks for a lane is given no window and pays nothing
    /// for one, which is what keeps an empty frame empty.
    fn widest_lane_register(&self) -> Option<Vector> {
        let mut widest = None;
        for block in self.layout.clone() {
            for instruction in block.get_instructions() {
                let held = match instruction.get_opcode() {
                    InstructionOpcode::ExtractElement => instruction
                        .basic_operand(0)
                        .and_then(|operand| operand.value())
                        .map(|value| value.get_type()),
                    InstructionOpcode::InsertElement => {
                        BasicTypeEnum::try_from(instruction.get_type()).ok()
                    }
                    _ => continue,
                };
                let Some((width, _)) = held.and_then(laned) else {
                    continue;
                };
                let Some(bits) = width.bits() else {
                    continue;
                };
                let wider = widest
                    .and_then(Vector::bits)
                    .is_none_or(|held| bits > held);
                if wider {
                    widest = Some(width);
                }
            }
        }
        widest
    }

    /// Gives one phi the frame, where a register would otherwise hold it.
    ///
    /// A phi is the one value selection cannot evict once it has begun: an
    /// edge writes it before the block that reads it is reached, so a
    /// register holding one is live along every path into that block. A body
    /// with more phis than the file has registers is therefore decided here
    /// or not at all, and this is the deciding: what the budget cannot seat
    /// is given frame slots, an edge stores into them, and a use loads out of
    /// them.
    ///
    /// # The second reason a planned value is framed
    ///
    /// A phi is not the only value selection cannot evict. A value a turn of
    /// a loop reads again is refused by [`Lowering::writable`] wherever the
    /// selection stands, so a register holding one is a register the body
    /// never gets back either, and the two are one decision made for two
    /// reasons. So this is asked of any candidate and not only of a phi, and
    /// what it writes is the same three lines in both cases: a slot as wide
    /// as the value's own class, or one slot per field where the value is
    /// spread over more than one register.
    ///
    /// The store into that slot stands at the value's definition and never
    /// where the selection happens to run out, which is what makes it right
    /// inside a loop as much as outside one. A definition inside a turn is
    /// reached again on the next turn and writes that turn's own value over
    /// the slot before anything reads it; a definition above the loop is
    /// reached once and the slot is written once. It is the eviction standing
    /// apart from the definition that the turn rule refuses, and this is not
    /// that.
    fn frame_planned(&mut self, candidate: &Candidate, align: u32) {
        if candidate.spread == 1 {
            let offset = self.reserve_slot(Reserving {
                width: candidate.width,
                align,
            });
            self.spilled.insert(
                candidate.key,
                (offset, candidate.width, candidate.bank),
            );
            return;
        }
        let fields =
            self.shapes.get(&candidate.key).cloned().unwrap_or_default();
        let mut placed = Vec::new();
        for index in 0..candidate.spread {
            let (width, bank) = fields
                .get(index)
                .copied()
                .map(|(width, float)| (width, banked(float)))
                .unwrap_or((crate::consts::SPREAD_SLOT_BITS, Bank::Integer));
            let offset = self.reserve_slot(Reserving {
                width: crate::consts::SPREAD_SLOT_BITS,
                align,
            });
            placed.push((offset, width, bank));
        }
        self.strewn.insert(candidate.key, placed);
    }

    /// Reserves one frame slot wide enough to hold a value of that width.
    ///
    /// The slot is rounded to the frame's alignment rather than to the
    /// value's, so that the next slot's offset is known without reading what
    /// the previous one held.
    fn reserve_slot(&mut self, reserving: Reserving) -> u32 {
        let Reserving { width, align } = reserving;
        let bytes = (width / 8).max(1).next_multiple_of(align);
        let offset = self.shape.frame_bytes;
        self.shape.frame_bytes = self.shape.frame_bytes.saturating_add(bytes);
        offset
    }

    /// Answers a free register, making one if the file has none left.
    ///
    /// The plan cannot see every working value a selection will need, so a
    /// body that runs out is not a body that cannot be compiled. Something
    /// holding a register is written to the frame and read back at its
    /// following use, which is what an allocator does when it runs out.
    #[inline]
    fn take(&mut self) -> Result<u8> {
        match self.registers.take(&self.guarded) {
            Some(register) => Ok(register),
            None => self.evict(),
        }
    }

    /// Answers a register for one value, asking for the bank where a call
    /// stands between the value and its last reading.
    ///
    /// The preference is made here, at the definition, and never at the plan:
    /// a value the plan seats holds its register from the body's entry to its
    /// exit, which is the whole body for a value that lives over three
    /// instructions, and the bank is fifteen registers wide. Asked here, the
    /// value takes a bank register if one is free and is refused a seat
    /// otherwise.
    ///
    /// # Why the exhausted bank is a refusal and not a volatile seat
    ///
    /// It stood here that taking whatever the file had left "costs nothing
    /// when the bank is exhausted". That is false, and it is false in the one
    /// direction nothing counts. A value in this set is read after a call;
    /// PolyASM's file is one region every body of the image reads and writes,
    /// so a callee destroys every register outside the bank; and nothing here
    /// writes the value to the frame, so what the reading after the call
    /// picks up is whatever the callee left. The body links, it runs, and it
    /// answers a different number.
    ///
    /// A ladder measured it. One predicate list truncated at five lengths,
    /// with nothing changing from rung to rung but how many results stand at
    /// once, answered every argument the way LLVM does at four, five and six
    /// live values, and answered wrong at seven and eight. Nothing about
    /// which comparison is asked moves, so it is not a predicate. And the
    /// frontend's own report says the frame is empty on every rung of it —
    /// no load, no store, no stack — so it is not the eviction arena and not
    /// the narrowing ladder either. What runs out between the sixth and the
    /// seventh is the bank: each of those comparisons is a call, so every
    /// earlier result has to survive every later one, and a body of `n` of
    /// them holds its two operands and `n - 1` answers across a call at once.
    ///
    /// # What refusing the exhausted bank was measured to cost
    ///
    /// Refusing here, so that the narrowing ladder selects the body again
    /// with fewer seats promised to the plan, was tried against the standing
    /// guest and backed out. It fired 1168 times over the six attempts, took
    /// the stub census from 16 of 5711 records to 60 of 5712, and moved not
    /// one of the six names: three answered before it and the same three
    /// answer after, with `epipe-stage-2` turning from a run that never ended
    /// into an illegal instruction. So the ladder does not free the bank —
    /// narrowing gives seats back to the *plan*, and what runs out here is
    /// the half of the file a call gives back, which narrowing does not
    /// widen.
    ///
    /// What that measurement rules out is the cheap repair, and not the
    /// fault. The fault stands where the ladder in
    /// `tests/fixtures/quad-orderings-between.ll` put it, and the repair it
    /// asks for is an eviction that can be pointed at the bank: a value that
    /// crosses no call, holding a bank seat, written to the frame so that the
    /// seat goes to the value that does cross one. That is
    /// [`Lowering::evict_banked`], and it is the second thing asked here. It
    /// answers nothing where the bank holds no such value, and this answers
    /// nothing in turn — which sends [`Lowering::define`] to the frame, and
    /// which is the whole of the repair this function's last line used to
    /// stand in the way of.
    ///
    /// # How far the second door reaches
    ///
    /// Measured by refusing the volatile seat for one lowering of the standing
    /// guest and counting the refusal by the sentence only it writes. Without
    /// the bank eviction that refusal fired 1168 times and took the stub
    /// census from 16 of 5712 to 60; with it, 344 times and to 21. So the
    /// eviction seats 824 of the 1168, and the 344 that remain are the values
    /// this still hands a volatile seat and a callee still writes over.
    ///
    /// What the seated 824 are worth is read where a wrong answer is visible:
    /// `tests/against_lli.rs` agreed on 1693 of 1791 arguments without the
    /// door and 1702 with it, over 9 wrong bodies rather than 10.
    /// `quad_eight_orderings` answered all eleven of its arguments wrongly and
    /// now answers all eleven the way LLVM's own evaluator does;
    /// `quad_ordering`, whose body asks twelve predicates where that one asks
    /// eight, went the other way by two. The guest is unmoved by it: the stub
    /// census stands at 16 of 5712 and the six names answer what they
    /// answered.
    ///
    /// # The volatile seat was the whole of what this frontend answered
    /// wrongly, and it is gone
    ///
    /// That the volatile seat *was* the whole of it was measured by refusing
    /// it — one `bail!` in place of what used to be the last line — and asking
    /// `tests/against_lli.rs` for all 1791 arguments over 208 bodies. Every
    /// argument that answered otherwise stopped answering otherwise: 11 of 11
    /// wrong answers, all of them `quad_ordering`'s, and the tally read 0
    /// wrong with nothing left to name. So a wrong answer from this frontend
    /// was a value seated where a call reaches it, and never a predicate, a
    /// width or a spelling.
    ///
    /// The same run said what refusing costs: `half_class` and `quad_class`
    /// turned from agreeing on all 33 of their arguments into refusing all 33
    /// of them, because they hold more past a call than the bank seats and the
    /// callees they enter happen not to reach that far. So the answer here
    /// could not be a refusal either. It is neither: a value that crosses a
    /// call and finds no seat a callee preserves is given a slot in the frame
    /// at its definition, which is [`Lowering::frame_seat`], and a frame slot
    /// is a place no callee can reach at all.
    ///
    /// That was measured the same way, over 1972 arguments and 225 bodies.
    /// The eleven wrong answers went to none — the tally reads 0 apart with
    /// nothing left to name — and the 33 the refusal would have cost were not
    /// paid: the count of refused arguments stood at exactly the 40 it stood
    /// at before, every one of them a body of `tests/fixtures/divide-pair.ll`
    /// exhausting a file with no bank to seat from. So the wall this function
    /// was one end of is down from this end, and what remains at the other end
    /// is a matter of how many seats [`Registers::reserve`] hands out and not
    /// of whether a value read past a call has anywhere to go.
    ///
    /// The guest paid nothing for it either. The frame seat can refuse where
    /// the arena is spent, and on the standing guest it refused nowhere new:
    /// the stub census read 10 of 5712 with the seat and the nine bodies it
    /// gives up for a register are the same nine names it gave up before.
    #[inline]
    fn seat_across(&mut self, key: usize) -> Result<Option<u8>> {
        if !(self.shape.calls && self.crosses(key)) {
            return self.take().map(Some);
        }
        if let Some(register) = self.registers.take_banked(&self.guarded) {
            return Ok(Some(register));
        }
        self.evict_banked()
    }

    /// Whether one register is an argument place a call would write over.
    ///
    /// The window is the leading registers a call passes its arguments in, so
    /// a value seated there in a body that calls is a value the next call
    /// destroys. Eviction passes such a register over: handing it to a working
    /// value would be seating that value where the call it is read across
    /// writes its own argument.
    ///
    /// A body that enters no other body makes no such call, and the window
    /// there names nothing after the prologue has read it. Its parameters
    /// arrive in those registers and stay in them because nothing can destroy
    /// them, which is the same statement read the other way: a leaf's argument
    /// places are ordinary seats, and the coldest of them is as evictable as
    /// anything else the file holds.
    ///
    /// What that closes is not a corner. Every exhaustion refusal the whole
    /// `lli` judgement answered — 25882 of them over the narrowing ladder,
    /// each one a body that calls nothing — had no candidate at all outside
    /// this set: 20070 were refused with eight, 3240 with four, and the rest
    /// with the parameters spread across an aggregate the same guard hid. The
    /// counter [`Lowering::evict`] prints for it was the whole of what was
    /// left.
    /// Whether the block this selection stands in is one a loop turns through.
    ///
    /// Asked by the refusal so that a body refused for
    /// [`Lowering::writable`]'s loop rule says so, rather than saying its
    /// candidates all had readings out of reach when what they had was a
    /// writing that would be made twice over a definition made once.
    #[inline]
    fn turning_here(&self) -> bool {
        self.witnessing
            .and_then(|standing| self.turning.get(standing).copied())
            .unwrap_or_default()
    }

    #[inline]
    fn windowed(&self, register: u8) -> bool {
        self.shape.calls && usize::from(register) < usize::from(self.window)
    }

    /// Writes one held value to the frame and answers its register.
    ///
    /// A value an edge reads is passed over however cold it is:
    /// its register is a source the edge is still owed, and handing that
    /// register to something else would leave the move reading whatever
    /// replaced it.
    ///
    /// Two values whose last read is the same instruction are separated by
    /// where they are defined rather than by whichever the map answered
    /// first, because a body that lowers on one run and is refused on the
    /// next is a body nobody can measure.
    ///
    /// # Which value the write this makes is allowed to be of
    ///
    /// The write stands at one point of one block, and every reading of the
    /// value after it is a load from the slot. That is an answer only where
    /// the point the write stands at is on every path to every one of those
    /// readings: selection reaches the point down one path, a branch reaches
    /// a reading down another, and the load takes a slot nothing ever wrote.
    /// A body whose released pointer came back as a null was one store and
    /// twenty-seven loads of a slot the store never reached, and the
    /// allocator refused the release rather than the frontend refusing the
    /// body.
    ///
    /// What that rules out is not a value read past its own block. Refusing
    /// every such value was measured and it turned nineteen bodies into
    /// stubs, all of them down the whole narrowing ladder, which is a
    /// frontend answering a wrong body with no body at all. What it rules out
    /// is a value with a reading this write does not stand above, and
    /// [`Lowering::writable`] is that question asked of the block the
    /// selection stands in. A value read in three blocks the current one
    /// dominates is evicted here and read back from its slot in all three.
    ///
    /// A value a turn of a loop reads again is passed over whatever the
    /// dominance says, because its readings before this point were emitted as
    /// register readings and the register is handed away here: the next turn
    /// would read whatever took it. Those are [`Lowering::replayed`], and
    /// what they cost is what [`Lowering::plan`] seats in the frame at their
    /// definition on a narrower attempt.
    ///
    /// # Why the refusal counts the spread values apart
    ///
    /// A value wider than one register is held in [`Lowering::aggregates`]
    /// and in neither of the two maps the first loop reads, so a body whose
    /// whole file is spent on pairs answered a refusal saying every door held
    /// nothing and no register was assigned at all. `__divti3` of
    /// `tests/fixtures/divide-pair.ll` is that body: two `i128` parameters
    /// are four registers held from the prologue to the return, the loop that
    /// divides them reads all four, and the refusal named none of them. So
    /// the second loop's doors are counted the same way the first loop's are,
    /// and a reader can tell a file that holds nothing from a file that holds
    /// four halves nothing may write to the frame.
    fn evict(&mut self) -> Result<u8> {
        let mut chosen = None;
        let mut held_by_an_edge = 0_usize;
        let mut already_framed = 0_usize;
        let mut inside_the_window = 0_usize;
        let mut owed_to_an_edge = 0_usize;
        let mut read_past_their_block = 0_usize;
        for (key, register) in
            self.registers.assigned.iter().chain(self.pinned.iter())
        {
            if self.edged.contains(key) {
                held_by_an_edge += 1;
                continue;
            }
            if self.spilled.contains_key(key) {
                already_framed += 1;
                continue;
            }
            if !self.writable(*key) {
                read_past_their_block += 1;
                continue;
            }
            if self.windowed(*register) {
                inside_the_window += 1;
                continue;
            }
            if self.guarded.contains(register) {
                owed_to_an_edge += 1;
                continue;
            }
            let live = self.last_use.get(key).copied().unwrap_or_default();
            let place = self.ordinal.get(key).copied().unwrap_or_default();
            if chosen
                .is_none_or(|(_, _, reach, held)| (live, place) > (reach, held))
            {
                chosen = Some((*key, *register, live, place));
            }
        }
        let mut spread = None;
        let mut spread_values = 0_usize;
        let mut spread_read_past_their_block = 0_usize;
        let mut spread_held_by_a_call = 0_usize;
        for (key, registers) in &self.aggregates {
            spread_values += 1;
            if self.edged.contains(key) || self.strewn.contains_key(key) {
                continue;
            }
            if !self.writable(*key) {
                spread_read_past_their_block += 1;
                continue;
            }
            if registers
                .iter()
                .any(|held| self.windowed(*held) || self.guarded.contains(held))
            {
                spread_held_by_a_call += 1;
                continue;
            }
            let live = self.last_use.get(key).copied().unwrap_or_default();
            let place = self.ordinal.get(key).copied().unwrap_or_default();
            if spread
                .is_none_or(|(_, reach, held)| (live, place) > (reach, held))
            {
                spread = Some((*key, live, place));
            }
        }
        let takes_more = match (chosen, spread) {
            (None, Some(_)) => true,
            (Some((_, _, one, _)), Some((_, many, _))) => many >= one,
            _ => false,
        };
        if takes_more && let Some((key, _, _)) = spread {
            return self.evict_spread(key);
        }
        let Some((key, register, _, _)) = chosen else {
            bail!(
                OutOfMemory,
                "the guest register file is exhausted: of {} registers, {} \
                 are phis an edge writes, {} hold a frame slot, {} have a \
                 reading a writing made here would not reach ({}), {} are \
                 argument places below the window at {}, {} are sources an \
                 edge has still to read; of {} values spread over more than \
                 one register, {} have a reading a writing made here would \
                 not reach and {} hold an argument place or a guarded \
                 register; and the frame holds {} of {} \
                 eviction bytes for {} values; the plan seated {} of the \
                 file's {} above the window, keeping {} for scratch, {} for \
                 parameters, {} given up by this attempt, {} framed for a \
                 turn that reads them, and a bank of {}",
                self.capacity,
                held_by_an_edge,
                already_framed,
                read_past_their_block,
                match self.turning_here() {
                    true => "the selection stands inside a turn of a loop, \
                             where only a value this block defines may be \
                             written to the frame",
                    false => "the selection stands in no turn",
                },
                inside_the_window,
                self.window,
                owed_to_an_edge,
                spread_values,
                spread_read_past_their_block,
                spread_held_by_a_call,
                self.arena_used,
                self.named_arena(),
                self.demand,
                self.capacity,
                self.priced.file,
                self.priced.scratch,
                self.priced.parameters,
                self.priced.narrowing,
                self.priced.replayed,
                match self.priced.banked {
                    None => "no call".to_string(),
                    Some(held) => held.to_string(),
                }
            );
        };
        self.surrender(key, register)
    }

    /// Writes one named value to the frame and answers the register it held.
    ///
    /// The choosing is the whole of what separates one eviction from another,
    /// and the writing is not: whichever door picked the value, the frame slot
    /// is as wide as the value's own class, the store is the one that class
    /// names, and the value moves from the register file to the spilled map in
    /// the same three lines. Keeping the writing in one place is what lets a
    /// second door be opened without a second opinion about how wide a slot
    /// is.
    ///
    /// The register is answered rather than released, because every caller of
    /// this is asking for a register to hand to something else. Releasing it
    /// and taking it again would let [`Registers::take`] answer with a
    /// different one and leave this one free beside it.
    fn surrender(&mut self, key: usize, register: u8) -> Result<u8> {
        let (width, bank) = self
            .classes
            .get(&key)
            .copied()
            .unwrap_or((crate::consts::SPREAD_SLOT_BITS, Bank::Integer));
        let Some(bytes) = Self::slot_bytes(width, bank) else {
            bail!(
                OutOfMemory,
                "no frame slot holds a {width}-bit value of the {bank:?} file"
            );
        };
        let Some(offset) = self.slot(bytes)? else {
            bail!(
                OutOfMemory,
                "the frame holds {} of {} eviction bytes for {} values in {} registers",
                self.arena_used,
                self.named_arena(),
                self.demand,
                self.capacity
            );
        };
        let opcode = match bank {
            Bank::Float => float_store_opcode(crate::consts::SPREAD_SLOT_BITS)?,
            Bank::Integer => store_opcode(crate::consts::SPREAD_SLOT_BITS)?,
            Bank::Vector => match Vector::holding(width) {
                Some(held) => held.store(),
                None => bail!(
                    Unsupported,
                    "no vector register carries {width} bits"
                ),
            },
        };
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(OutOfMemory, "a frame slot sits past the end of a frame");
        };
        self.body
            .store(opcode, stack_pointer()?, displacement, register)?;
        self.witness(offset, Touch::Written);
        self.registers.assigned.remove(&key);
        self.pinned.remove(&key);
        self.spilled.insert(key, (offset, width, bank));
        Ok(register)
    }

    /// Writes to the frame one value that holds a bank seat and does not need
    /// one, and answers the seat; nothing where the bank holds no such value.
    ///
    /// [`Lowering::evict`] weighs the whole file and answers the coldest value
    /// in it. That is the right answer to "this body has no register left" and
    /// the wrong one to "this body has no register a call gives back left":
    /// the coldest value of the whole file is almost never one of the fifteen
    /// the bank holds, so the volatile seat it frees is handed to a value that
    /// is read after a call, and a callee writes over it. What was missing was
    /// not an eviction but a way to ask the existing one for one half of the
    /// file.
    ///
    /// So this asks the same question of a narrower set. A value is a
    /// candidate here only where it holds a bank register and
    /// [`Lowering::crosses`] says no call stands between it and its last
    /// reading — that is, a value sitting in the one place a call cannot
    /// destroy while owing nothing to any call. Every guard
    /// [`Lowering::evict`] applies applies here for the reason it gives
    /// there, and the coldest of the narrowed set is chosen by the same reach
    /// and the same definition order, so a body that lowers on one run lowers
    /// on the next.
    ///
    /// A value that crosses a call is passed over rather than merely weighed
    /// cold, because evicting one to seat another is a trade of nothing: both
    /// sides of it need the seat past the same call, and the one written to
    /// the frame here would be read back into a register the next call
    /// destroys again.
    ///
    /// Aggregates are not candidates. One occupies a register per field and
    /// [`Lowering::evict_spread`] frees all of them at once, which is a
    /// different question from freeing the one seat this door was opened for,
    /// and the fields of one aggregate are not all of the bank.
    ///
    /// This answers nothing rather than refusing, because the caller has an
    /// answer left after it: [`Lowering::seat_across`] answers nothing in
    /// turn and [`Lowering::define`] gives the value a frame slot, which is
    /// a place no callee reaches.
    /// Refusing instead was measured on the whole-file eviction and backed
    /// out — the narrowing ladder gives seats back to the plan and never to
    /// the bank, and it took the stub census from 16 to 60 while moving not
    /// one of the six names.
    fn evict_banked(&mut self) -> Result<Option<u8>> {
        let mut chosen = None;
        for (key, register) in
            self.registers.assigned.iter().chain(self.pinned.iter())
        {
            if saved::naming(usize::from(*register)).is_none() {
                continue;
            }
            if self.crossing.contains(key) {
                continue;
            }
            if self.edged.contains(key) || self.spilled.contains_key(key) {
                continue;
            }
            if !self.writable(*key) {
                continue;
            }
            if self.windowed(*register) {
                continue;
            }
            if self.guarded.contains(register) {
                continue;
            }
            let live = self.last_use.get(key).copied().unwrap_or_default();
            let place = self.ordinal.get(key).copied().unwrap_or_default();
            if chosen
                .is_none_or(|(_, _, reach, held)| (live, place) > (reach, held))
            {
                chosen = Some((*key, *register, live, place));
            }
        }
        let Some((key, register, _, _)) = chosen else {
            return Ok(None);
        };
        self.surrender(key, register).map(Some)
    }

    /// Writes one aggregate to the frame and answers a register it held.
    ///
    /// An aggregate occupies one register per field, so evicting one frees as
    /// many as it had. Each field is written to its own slot and read back
    /// together, which is the same spreading the value is built by.
    fn evict_spread(&mut self, key: usize) -> Result<u8> {
        let Some(registers) = self.aggregates.get(&key).cloned() else {
            bail!(OutOfMemory, "the guest register file is exhausted");
        };
        let shape = self.shapes.get(&key).cloned().unwrap_or_default();
        let mut placed = Vec::new();
        for (index, register) in registers.iter().enumerate() {
            let (width, bank) = shape
                .get(index)
                .copied()
                .map(|(width, float)| (width, banked(float)))
                .unwrap_or((crate::consts::SPREAD_SLOT_BITS, Bank::Integer));
            let Some(bytes) = Self::slot_bytes(width, bank) else {
                bail!(
                    OutOfMemory,
                    "no frame slot holds a {width}-bit field of the \
                     {bank:?} file"
                );
            };
            let Some(offset) = self.slot(bytes)? else {
                bail!(
                    OutOfMemory,
                    "the frame holds {} of {} eviction bytes for {} values in {} registers",
                    self.arena_used,
                    self.named_arena(),
                    self.demand,
                    self.capacity
                );
            };
            let opcode = match bank {
                Bank::Float => {
                    float_store_opcode(crate::consts::SPREAD_SLOT_BITS)?
                }
                Bank::Integer => store_opcode(crate::consts::SPREAD_SLOT_BITS)?,
                Bank::Vector => match Vector::holding(width) {
                    Some(held) => held.store(),
                    None => bail!(
                        Unsupported,
                        "no vector register carries {width} bits"
                    ),
                },
            };
            let Ok(displacement) = i32::try_from(offset) else {
                bail!(OutOfMemory, "a frame slot sits past the end of a frame");
            };
            self.body.store(
                opcode,
                stack_pointer()?,
                displacement,
                *register,
            )?;
            self.witness(offset, Touch::Written);
            placed.push((offset, width, bank));
        }
        self.aggregates.remove(&key);
        self.strewn.insert(key, placed);
        for register in registers {
            self.registers.release(register);
        }
        match self.registers.take(&self.guarded) {
            None => bail!(OutOfMemory, "the guest register file is exhausted"),
            Some(register) => Ok(register),
        }
    }

    /// Answers the next free eviction slot's frame offset.
    ///
    /// The slot is as wide as the value it takes and never a fixed width. A
    /// slot narrower than the register it holds is how an evicted value comes
    /// back as part of itself: the store writes what fits and the load beside
    /// it reads a neighbour's bytes for the rest. So the caller states what
    /// the value needs, [`Lowering::slot_bytes`] answers it from the
    /// registry, and the arena advances by that.
    fn slot(&mut self, bytes: u32) -> Result<Option<u32>> {
        let Some(limit) = self.arena_limit else {
            bail!(
                OutOfMemory,
                "this body was planned with no eviction arena, so a value \
                 has nowhere to go: it defines {} values and holds {} \
                 registers, and a plan that gives no arena is a plan stating \
                 those two never meet",
                self.demand,
                self.capacity
            )
        };
        if self.arena_used.saturating_add(bytes) > limit {
            return Ok(None);
        }
        let offset = self.arena.saturating_add(self.arena_used);
        self.arena_used = self.arena_used.saturating_add(bytes);
        Ok(Some(offset))
    }

    /// Answers what a refusal should say this body's eviction arena is.
    ///
    /// A census reader counts the number it is given, so a body that was
    /// planned no arena has to say that in words rather than in a zero a
    /// full arena could also have written.
    fn named_arena(&self) -> String {
        match self.arena_limit {
            None => String::from("no arena"),
            Some(limit) => limit.to_string(),
        }
    }

    /// Answers how many frame bytes one evicted value of this class takes.
    ///
    /// A vector is a whole register, and how many bytes that is is the
    /// registry's answer, read off the access its own width's load declares,
    /// which is the same reading every other vector path here makes.
    /// Everything else is evicted through the spread slot the frame is
    /// measured in, so the two are one figure and not two.
    ///
    /// Nothing where the class names a vector register the registry settles
    /// no width for, because there is no honest slot size for one.
    fn slot_bytes(width: u32, bank: Bank) -> Option<u32> {
        match bank {
            Bank::Vector => Vector::holding(width)
                .and_then(Vector::lanes)
                .and_then(|lanes| u32::try_from(lanes).ok()),
            _ => crate::consts::SPREAD_SLOT_BITS.checked_div(u8::BITS),
        }
    }

    /// Materializes the constants the plan gave a register, once, at entry.
    fn preload(&mut self) -> Result<()> {
        for value in ::core::mem::take(&mut self.constant_plan) {
            let register = self.take()?;
            match i32::try_from(value) {
                Ok(narrow) => self.body.constant32(register, narrow)?,
                Err(_) => self.body.constant64(register, value)?,
            }
            self.constants.insert(value, register);
        }
        Ok(())
    }

    /// Gives every block a label before any transfer needs to name one.
    #[inline]
    fn open_labels(&mut self) {
        for block in self.layout.clone() {
            let label = self.body.label();
            self.labels.insert(key_block(block), label);
        }
    }

    /// Records the row about to be pushed as the one that opens or closes
    /// this body's whole frame.
    ///
    /// It carries the frame's extent as well as the bank, so what it becomes
    /// where the bank goes unpromised depends on whether anything but the
    /// bank asked for that frame. Where nothing did — no call to make and no
    /// slot to hold — there is no frame either and the row goes away, which
    /// is the two steps a leaf body stops paying.
    #[inline]
    fn fused_promise(&self) -> Promise {
        let bare = self.shape.frame_bytes.saturating_sub(self.saved_bytes);
        Promise {
            at: self.body.position(),
            promised_extent: self.shape.frame_bytes,
            unpromised_extent: (bare != 0 || self.shape.calls).then_some(bare),
        }
    }

    /// Records the row about to be pushed as the one that carries this
    /// body's bank and nothing else.
    ///
    /// The frame beside it is its own row, emitted whether or not the bank is
    /// promised, so a body that promises nothing wants this row gone rather
    /// than emptied: an emptied one would open a second frame over the first.
    #[inline]
    fn bare_promise(&self) -> Promise {
        Promise {
            at: self.body.position(),
            promised_extent: 0,
            unpromised_extent: None,
        }
    }

    /// Writes every frame row again against the promise the body actually
    /// made, and takes back the ones left with nothing to say.
    ///
    /// # Why the promise is settled here and not written correctly the first
    /// time
    ///
    /// A body owes its caller the bank registers it destroys, and it has
    /// destroyed none of them at the point its prologue is emitted. So the
    /// prologue promised every register the file could hand out, which is
    /// never the wrong promise and is very often a much larger one than the
    /// body earns: a leaf that reads three argument registers and returns
    /// promised fifteen, which is fifteen stores at entry, fifteen loads at
    /// exit and a hundred and twenty bytes of frame to hold them, for a body
    /// that writes none of the fifteen.
    ///
    /// Selecting the body twice and telling the second selection what the
    /// first destroyed answers a promise about another body — two selections
    /// of one function are not one function twice, and that is what it
    /// measured. This is one selection, read after it finished, so the set is
    /// the set of the body that is being emitted.
    fn settle_promises(&mut self) -> Result<()> {
        let handed = self.registers.handed_bank();
        for promise in ::core::mem::take(&mut self.promises) {
            let Some(mask) = handed else {
                let Some(extent) = promise.unpromised_extent else {
                    self.body.retract(Retracted { at: promise.at })?;
                    continue;
                };
                let Some(word) = saved::carried(saved::FrameSave {
                    extent_bytes: extent,
                    preserved_mask: 0,
                }) else {
                    bail!(
                        Unsupported,
                        "a frame of {extent} bytes carries no empty promise"
                    );
                };
                self.body.rewrite_frame_word(FrameWord {
                    at: promise.at,
                    carried: word,
                })?;
                continue;
            };
            let Some(word) = saved::carried(saved::FrameSave {
                extent_bytes: promise.promised_extent,
                preserved_mask: mask,
            }) else {
                bail!(
                    Unsupported,
                    "a frame of {} bytes carries no promise of {mask:#x}",
                    promise.promised_extent
                );
            };
            self.body.rewrite_frame_word(FrameWord {
                at: promise.at,
                carried: word,
            })?;
        }
        Ok(())
    }

    /// Emits the frame and binds the body's parameters.
    ///
    /// Arguments past the register window arrive through the caller's frame,
    /// and where they sit is read from the one function both sides of a
    /// call consult, so neither can hold a different opinion.
    ///
    /// The three rows are in the order a machine needs and not in the order
    /// they read: the save is written before the allocation because a machine
    /// places what it saves below the frame base, and the frame base is the
    /// stack pointer as it stood *before* the allocation. A save written after
    /// the allocation lands on top of the body's own locals.
    ///
    /// A parameter the plan gave a frame slot is read out of the window the
    /// same way and then written straight into that slot, and the register it
    /// arrived in is handed back. Which parameters those are is
    /// [`Lowering::frame_replayed_parameters`]; the reading is not skipped,
    /// because the window is where the caller put the bytes and the first
    /// call this body makes writes over it.
    fn prologue(&mut self) -> Result<()> {
        let preserving = self.registers.preserving();
        if let Some(preserved) = preserving
            && let Some(word) = saved::carried(saved::FrameSave {
                extent_bytes: self.shape.frame_bytes,
                preserved_mask: preserved,
            })
        {
            self.promises.push(self.fused_promise());
            self.body.push_frame_save(PushFrameSave { carried: word })?;
        } else {
            if self.shape.calls || self.shape.frame_bytes != 0 {
                self.body.push_frame()?;
            }
            if let Some(preserved) = preserving
                && let Some(word) = saved::carried(saved::FrameSave {
                    extent_bytes: 0,
                    preserved_mask: preserved,
                })
            {
                self.promises.push(self.bare_promise());
                self.body.push_frame_save(PushFrameSave { carried: word })?;
            }
            if self.shape.frame_bytes != 0 {
                self.body.stack_alloc32(StackAlloc32 {
                    bytes: self.shape.frame_bytes,
                })?;
            }
        }
        let mut fields = Vec::new();
        for index in 0..self.function.count_params() {
            let Some(parameter) = self.function.get_nth_param(index) else {
                continue;
            };
            let Some(spread) = self.spread_fields(parameter.get_type()) else {
                bail!(Unsupported, "a parameter has no PolyASM registers");
            };
            fields.push((key_basic(parameter), spread));
        }
        let total: usize = fields.iter().map(|(_, held)| held.len()).sum();
        let window = usize::from(self.window);
        let Divided { carried, spilled } = split(total, window);
        let block = if spilled == 0 {
            None
        } else {
            let register = self.take()?;
            let slot = u8::from_usize_or_max(carried);
            self.body.binary(Opcode::Xmov, register, slot)?;
            Some(register)
        };
        let mut incoming = 0_usize;
        for (key, spread) in fields {
            let mut held = Vec::new();
            let mut taken = Vec::new();
            for (_, float) in &spread {
                if incoming < carried {
                    let slot = u8::from_usize_or_max(incoming);
                    if self.shape.calls {
                        let register = self.take()?;
                        self.shift(register, slot, *float)?;
                        self.shape.parameter_moves += 1;
                        taken.push(register);
                        held.push(register);
                    } else {
                        held.push(slot);
                    }
                } else {
                    let Some(block) = block else {
                        bail!(Unsupported, "an argument reaches no frame");
                    };
                    let Some(step) =
                        u32::try_from_usize(incoming.saturating_sub(carried))
                    else {
                        bail!(OutOfMemory, "an argument sits past the frame");
                    };
                    let Ok(at) = i32::try_from(
                        step.saturating_mul(crate::consts::OVERFLOW_STRIDE),
                    ) else {
                        bail!(OutOfMemory, "an argument sits past the frame");
                    };
                    let opcode = if *float {
                        Opcode::Fload64LeO32
                    } else {
                        Opcode::XLoad64LeO32
                    };
                    let register = self.take()?;
                    self.body.load(opcode, register, block, at)?;
                    taken.push(register);
                    held.push(register);
                }
                incoming += 1;
            }
            let framed = match self.spilled.get(&key).copied() {
                Some(slot) => Some(vec![slot]),
                None => self.strewn.get(&key).cloned(),
            };
            if let Some(placed) = framed {
                if placed.len() != held.len() {
                    bail!(
                        Unsupported,
                        "a parameter's frame slots and its registers are of \
                         unlike shape"
                    );
                }
                for ((offset, width, bank), register) in
                    placed.into_iter().zip(held)
                {
                    self.spill(Spilling {
                        offset,
                        width,
                        bank,
                        register,
                    })?;
                }
                for register in taken {
                    self.registers.release(register);
                }
                continue;
            }
            match held[..] {
                [register] => {
                    self.registers.assigned.insert(key, register);
                    self.pinned.insert(key, register);
                }
                _ => {
                    self.shapes.insert(
                        key,
                        spread.iter().map(|(w, f)| (*w, *f)).collect(),
                    );
                    self.aggregates.insert(key, held);
                    self.aggregates_held.insert(key);
                }
            }
        }
        if let Some(block) = block {
            self.registers.release(block);
        }
        Ok(())
    }

    /// Selects every block, holding whatever outlives the block that made it.
    fn blocks(&mut self) -> Result<()> {
        for (key, spread) in ::core::mem::take(&mut self.held) {
            if spread == 1 {
                let register = self.take()?;
                self.pinned.insert(key, register);
                continue;
            }
            let mut fields = Vec::new();
            for _ in 0..spread {
                fields.push(self.take()?);
            }
            self.aggregates.insert(key, fields);
            self.aggregates_held.insert(key);
        }
        let mut order = 0_usize;
        for (index, block) in self.layout.clone().into_iter().enumerate() {
            let Some(label) = self.labels.get(&key_block(block)).copied()
            else {
                bail!(Unsupported, "a block is never given a label");
            };
            self.witnessing = Some(index);
            self.body.bind(label)?;
            for instruction in block.get_instructions() {
                self.staged = order;
                self.instruction(block, instruction, order)?;
                order += 1;
            }
        }
        Ok(())
    }

    /// Selects one instruction and settles whatever it owes its frame slot.
    #[inline]
    fn instruction(
        &mut self,
        block: BasicBlock<'ctx>,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        self.selection(block, instruction, order)?;
        self.flush()
    }

    /// Writes back the value the last selection left in a scratch register.
    ///
    /// A value spread over more than one register is written back the same
    /// way and one field at a time, because the slots the plan reserved for
    /// it are one per field and [`Lowering::spread_value`] reads them back
    /// one per field.
    fn flush(&mut self) -> Result<()> {
        if let Some((_, registers, placed)) = self.pending_spread.take() {
            for ((offset, width, bank), register) in
                placed.into_iter().zip(registers)
            {
                self.spill(Spilling {
                    offset,
                    width,
                    bank,
                    register,
                })?;
                self.registers.release(register);
            }
        }
        let Some((register, offset, width, bank)) = self.pending.take() else {
            return Ok(());
        };
        self.spill(Spilling {
            offset,
            width,
            bank,
            register,
        })?;
        self.registers.release(register);
        Ok(())
    }

    /// Writes one register into the frame slot a value is given.
    ///
    /// The width decides the store, so a value read back through
    /// [`Lowering::value`] sees the same bytes it is written with: a
    /// narrower store beside a wider load is how a spilled byte becomes a
    /// neighbour's.
    fn spill(&mut self, spilling: Spilling) -> Result<()> {
        let Spilling {
            offset,
            width,
            bank,
            register,
        } = spilling;
        let opcode = match bank {
            Bank::Float => float_store_opcode(crate::consts::SPREAD_SLOT_BITS)?,
            Bank::Vector => match Vector::holding(width) {
                Some(held) => held.store(),
                None => bail!(
                    Unsupported,
                    "no vector register carries {width} bits"
                ),
            },
            Bank::Integer => store_opcode(width)?,
        };
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(OutOfMemory, "a frame slot sits past the end of a frame");
        };
        self.body
            .store(opcode, stack_pointer()?, displacement, register)?;
        self.witness(offset, Touch::Written);
        Ok(())
    }

    /// Records one frame slot's writing or reading where it stands.
    ///
    /// The block is the selection's own, so a mark carries the one thing
    /// [`Lowering::dominated`] cannot recover afterwards: which block emitted
    /// it. The marks arrive in emission order and the blocks are emitted in
    /// layout order, so the marks of one block are a run of the list.
    #[inline]
    fn witness(&mut self, offset: u32, touch: Touch) {
        self.witnessed.push((self.witnessing, offset, touch));
    }

    /// Selects one instruction by opcode.
    ///
    /// A wide type is routed before the scalar paths look at it, so a pair
    /// never reaches a selection that would ask for its width as a single
    /// register.
    fn selection(
        &mut self,
        block: BasicBlock<'ctx>,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let opcode = instruction.get_opcode();
        if self.touches_broad(instruction) {
            return self.broad(instruction, order);
        }
        if self.is_wide(instruction.get_type().try_into().ok())
            && !entered_as_operator(instruction)
            && !matches!(
                opcode,
                InstructionOpcode::Phi
                    | InstructionOpcode::Load
                    | InstructionOpcode::Store
                    | InstructionOpcode::Call
                    | InstructionOpcode::Return
                    | InstructionOpcode::ExtractValue
                    | InstructionOpcode::InsertValue
                    | InstructionOpcode::Add
                    | InstructionOpcode::Sub
                    | InstructionOpcode::Mul
                    | InstructionOpcode::And
                    | InstructionOpcode::Or
                    | InstructionOpcode::Xor
                    | InstructionOpcode::Freeze
                    | InstructionOpcode::Select
                    | InstructionOpcode::FNeg
                    | InstructionOpcode::FAdd
                    | InstructionOpcode::FSub
                    | InstructionOpcode::FMul
                    | InstructionOpcode::FDiv
                    | InstructionOpcode::FRem
                    | InstructionOpcode::FPExt
                    | InstructionOpcode::FPTrunc
                    | InstructionOpcode::SIToFP
                    | InstructionOpcode::UIToFP
                    | InstructionOpcode::FPToSI
                    | InstructionOpcode::FPToUI
                    | InstructionOpcode::Shl
                    | InstructionOpcode::LShr
                    | InstructionOpcode::AShr
                    | InstructionOpcode::ZExt
                    | InstructionOpcode::SExt
                    | InstructionOpcode::Trunc
                    | InstructionOpcode::BitCast
                    | InstructionOpcode::PtrToInt
                    | InstructionOpcode::IntToPtr
            )
        {
            if matches!(
                BasicTypeEnum::try_from(instruction.get_type()),
                Ok(BasicTypeEnum::FloatType(float))
                    if crate::is_wide_float(&float)
            ) {
                bail!(
                    Unsupported,
                    "LLVM {opcode:?} answers a float wider than any PolyASM \
                     register, and a pair of them is two doubles and never \
                     one quad, so this is a software body and not a spelling"
                );
            }
            bail!(Unsupported, "LLVM {opcode:?} has no PolyASM pair spelling");
        }
        if matches!(
            opcode,
            InstructionOpcode::SExt
                | InstructionOpcode::ZExt
                | InstructionOpcode::BitCast
                | InstructionOpcode::Trunc
        ) && let Some(source) =
            instruction.basic_operand(0).and_then(|held| held.value())
            && (self.compared.contains_key(&key_basic(source))
                || self.masked.contains_key(&key_basic(source)))
        {
            return self.from_comparison(instruction, order);
        }
        if matches!(opcode, InstructionOpcode::And | InstructionOpcode::Or)
            && let Some(width) = BasicTypeEnum::try_from(instruction.get_type())
                .ok()
                .and_then(lane_mask)
        {
            return self.lane_bitwise(instruction, order, width);
        }
        if self.touches_vector(instruction)
            && !matches!(
                opcode,
                InstructionOpcode::Load
                    | InstructionOpcode::Store
                    | InstructionOpcode::And
                    | InstructionOpcode::Or
                    | InstructionOpcode::InsertElement
                    | InstructionOpcode::ShuffleVector
                    | InstructionOpcode::ICmp
                    | InstructionOpcode::Shl
                    | InstructionOpcode::LShr
                    | InstructionOpcode::AShr
                    | InstructionOpcode::Call
                    | InstructionOpcode::Phi
                    | InstructionOpcode::ExtractElement
                    | InstructionOpcode::BitCast
            )
        {
            bail!(
                Unsupported,
                "LLVM {opcode:?} has no PolyASM vector spelling"
            );
        }
        match opcode {
            InstructionOpcode::Phi => Ok(()),
            InstructionOpcode::InsertElement => {
                self.insert_lane(instruction, order)
            }
            InstructionOpcode::ExtractElement => {
                self.extract_lane(instruction, order)
            }
            InstructionOpcode::ShuffleVector => {
                self.lane_order(instruction, order)
            }
            InstructionOpcode::Alloca => self.alloca(instruction, order),
            InstructionOpcode::Load => self.load(instruction, order),
            InstructionOpcode::Store => self.store(instruction, order),
            InstructionOpcode::GetElementPtr => {
                self.element_pointer(instruction, order)
            }
            InstructionOpcode::Add
            | InstructionOpcode::Sub
            | InstructionOpcode::Mul
            | InstructionOpcode::And
            | InstructionOpcode::Or
            | InstructionOpcode::Xor
            | InstructionOpcode::Shl
            | InstructionOpcode::LShr
            | InstructionOpcode::AShr
            | InstructionOpcode::SDiv
            | InstructionOpcode::UDiv
            | InstructionOpcode::SRem
            | InstructionOpcode::URem => {
                if divides_a_pair(instruction) {
                    return self.wide_divide(instruction, order);
                }
                if self.is_wide(instruction.get_type().try_into().ok()) {
                    return self.wide_arithmetic(instruction, order);
                }
                self.arithmetic(instruction, order)
            }
            InstructionOpcode::FAdd
            | InstructionOpcode::FSub
            | InstructionOpcode::FMul
            | InstructionOpcode::FDiv
            | InstructionOpcode::FRem => self.floating(instruction, order),
            InstructionOpcode::FNeg => self.unary_float(instruction, order),
            InstructionOpcode::FCmp => self.compare_float(instruction, order),
            InstructionOpcode::FPExt
            | InstructionOpcode::FPTrunc
            | InstructionOpcode::FPToSI
            | InstructionOpcode::FPToUI
            | InstructionOpcode::SIToFP
            | InstructionOpcode::UIToFP => self.retype(instruction, order),
            InstructionOpcode::ICmp => {
                let compared = instruction
                    .basic_operand(0)
                    .and_then(|held| held.value())
                    .map(|held| held.get_type());
                if compared.is_some_and(|ty| self.is_wide(Some(ty))) {
                    return self.wide_compare(instruction, order);
                }
                if let Some(width) = compared
                    .and_then(|ty| BasicTypeEnum::try_from(ty).ok())
                    .and_then(vectored)
                {
                    return self.record_comparison(instruction, order, width);
                }
                self.compare(instruction, order)
            }
            InstructionOpcode::Select => self.select(instruction, order),
            InstructionOpcode::ExtractValue => self.extract(instruction, order),
            InstructionOpcode::InsertValue => self.insert(instruction, order),
            InstructionOpcode::ZExt
            | InstructionOpcode::SExt
            | InstructionOpcode::Trunc
            | InstructionOpcode::BitCast
            | InstructionOpcode::PtrToInt
            | InstructionOpcode::IntToPtr => {
                let from = instruction
                    .basic_operand(0)
                    .and_then(|held| held.value())
                    .map(|held| held.get_type());
                let into = instruction.get_type().try_into().ok();
                if self.is_wide(from) || self.is_wide(into) {
                    return self.wide_convert(instruction, order);
                }
                self.convert(instruction, order)
            }
            InstructionOpcode::Call => self.call(instruction, order),
            InstructionOpcode::Br => self.branch(block, instruction, order),
            InstructionOpcode::Switch => self.switch(block, instruction, order),
            InstructionOpcode::Return => self.ret(instruction, order),
            InstructionOpcode::Freeze => self.freeze(instruction, order),
            InstructionOpcode::AtomicRMW => self.atomic_rmw(instruction, order),
            InstructionOpcode::AtomicCmpXchg => {
                self.atomic_swap(instruction, order)
            }
            InstructionOpcode::Fence => self.body.atomic_fence(),
            InstructionOpcode::Unreachable => self.body.trap(),
            other => {
                bail!(Unsupported, "LLVM {other:?} has no PolyASM spelling")
            }
        }
    }

    /// Whether one instruction names a value the vector file would hold.
    ///
    /// Its own type or any operand's. A store answers void and carries the
    /// vector it writes as an operand, so a gate reading only the answer
    /// would hand every vector store to a scalar path that goes on to ask a
    /// vector for a scalar width.
    fn touches_vector(&self, instruction: InstructionValue<'ctx>) -> bool {
        if BasicTypeEnum::try_from(instruction.get_type())
            .ok()
            .and_then(vectored)
            .is_some()
        {
            return true;
        }
        (0..instruction.get_num_operands()).any(|index| {
            instruction
                .basic_operand(index)
                .and_then(|operand| operand.value())
                .and_then(|value| vectored(value.get_type()))
                .is_some()
        })
    }

    /// Remembers the byte one insertion wrote into the lowest lane.
    ///
    /// Nothing is emitted. PolyASM has no step that writes one lane, so an
    /// insertion standing alone has no spelling at all; the only shape it
    /// carries here is the first half of a splat, and the splat is one step
    /// that reads the byte directly. So this records the byte and the step is
    /// emitted where the shuffle that broadcasts it is selected.
    ///
    /// A use of the insertion that is not that shuffle finds no register for
    /// it and is refused where it asks, which is what keeps this from being
    /// a lowering that quietly drops a lane.
    fn insert_lane(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        if BasicTypeEnum::try_from(instruction.get_type())
            .ok()
            .and_then(vectored)
            .is_none()
        {
            return self.place_lane(instruction, order);
        }
        let (Some(base), Some(lane), Some(at)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
            instruction.basic_operand(2).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "an insertion names fewer than three operands");
        };
        let BasicValueEnum::VectorValue(held) = base else {
            bail!(Unsupported, "an insertion writes into no vector");
        };
        let blank = held.is_undef() || held.is_null() || held.is_poison();
        let lowest = matches!(at, BasicValueEnum::IntValue(index)
            if index.get_sign_extended_constant() == Some(lowest_lane()));
        if !blank || !lowest || !spread_by_a_broadcast(instruction) {
            return self.place_lane(instruction, order);
        }
        self.lanes.insert(key_value(instruction), (lane, order));
        Ok(())
    }

    /// Answers a register holding the address of one lane of the window.
    ///
    /// The window's own address plus however far into it the lane sits. A
    /// lane named by a constant is folded into the one address step; a lane
    /// named by a register is cut down to the lanes the register holds first,
    /// because LLVM answers poison for a lane index reaching past the vector
    /// and an address reaching past the window would be reading somebody
    /// else's frame. Any lane at all is a refinement of poison and reading
    /// outside the window is not, so the cut is what makes the two agree.
    fn lane_address(
        &mut self,
        held: Vector,
        offset: u32,
        stride: u32,
        at: BasicValueEnum<'ctx>,
        temporary: &mut Vec<u8>,
    ) -> Result<u8> {
        let Some(lanes) = held.lanes() else {
            bail!(Unsupported, "no vector register states its own lane count");
        };
        let Ok(lanes) = u32::try_from(lanes) else {
            bail!(Unsupported, "a vector register holds uncountable lanes");
        };
        let address = self.take()?;
        temporary.push(address);
        if let Some(index) = literal(at) {
            let Ok(index) = u32::try_from(index) else {
                bail!(Unsupported, "a lane index is no place in a register");
            };
            let Some(place) = index
                .checked_rem(lanes)
                .and_then(|lane| lane.checked_mul(stride))
                .and_then(|into| offset.checked_add(into))
            else {
                bail!(OutOfMemory, "a lane sits past the end of a frame");
            };
            self.body.binary_immediate(
                Opcode::Xadd64U32,
                address,
                stack_pointer()?,
                place,
            )?;
            return Ok(address);
        }
        let mut named = Vec::new();
        let index = self.value(at, &mut named)?;
        let Some(mask) = lanes.checked_sub(1) else {
            bail!(Unsupported, "a vector register holds no lanes");
        };
        self.body.binary_immediate(
            Opcode::Xband64S32,
            address,
            index,
            mask,
        )?;
        if stride != 1 {
            self.body.binary_immediate(
                Opcode::Xmul64S32,
                address,
                address,
                stride,
            )?;
        }
        self.body
            .packed(Opcode::Xadd64, address, address, stack_pointer()?)?;
        self.body.binary_immediate(
            Opcode::Xadd64U32,
            address,
            address,
            offset,
        )?;
        self.discard(named);
        Ok(address)
    }

    /// Answers how many bytes apart two neighbouring lanes sit.
    ///
    /// The lane's own width says it, and nothing here divides a register by a
    /// lane count: a vector states its lane type and that type states its
    /// width, which is both how far one lane is from the next and what the
    /// scalar step moving one has to name.
    fn lane_stride(&self, width: u32) -> Result<u32> {
        let Some(stride) = width.checked_div(u8::BITS).filter(|held| *held != 0)
        else {
            bail!(Unsupported, "a lane narrower than a byte has no place");
        };
        Ok(stride)
    }

    /// Reads one lane of a vector register out through the frame.
    ///
    /// The whole register is written into the body's one lane window and the
    /// lane is read back out of it as a scalar. That is the same pair of
    /// steps the source this comes from wrote before the mid-end folded them
    /// away: a vector stored into an array and one element of that array read
    /// back. What it costs is a store and a load, and what it costs to refuse
    /// it is every body that reads a lane at all.
    fn extract_lane(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let (Some(source), Some(at)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "an extraction names fewer than two operands");
        };
        let Some((held, width)) = laned(source.get_type()) else {
            bail!(Unsupported, "no vector register holds this extraction");
        };
        let Some((offset, window)) = self.lane_window else {
            bail!(Unsupported, "this body reserved no window for a lane");
        };
        if window.bits() < held.bits() {
            bail!(
                Unsupported,
                "a lane window narrower than the register it holds is one \
                 this body never counted"
            );
        }
        let stride = self.lane_stride(width)?;
        let mut temporary = Vec::new();
        let register = self.value(source, &mut temporary)?;
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(OutOfMemory, "a lane window sits past the end of a frame");
        };
        self.body
            .store(held.store(), stack_pointer()?, displacement, register)?;
        let address =
            self.lane_address(held, offset, stride, at, &mut temporary)?;
        let destination = self.define(instruction, order)?;
        self.body.load(load_opcode(width)?, destination, address, 0)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Writes one lane of a vector register out through the frame.
    ///
    /// The other end of [`Lowering::extract_lane`], and three steps rather
    /// than two: the register the insertion writes into goes to the window,
    /// the lane is written over it, and the whole register is read back.
    fn place_lane(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let (Some(base), Some(lane), Some(at)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
            instruction.basic_operand(2).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "an insertion names fewer than three operands");
        };
        let Some((held, width)) = BasicTypeEnum::try_from(
            instruction.get_type(),
        )
        .ok()
        .and_then(laned) else {
            bail!(Unsupported, "no vector register holds this insertion");
        };
        let Some((offset, window)) = self.lane_window else {
            bail!(Unsupported, "this body reserved no window for a lane");
        };
        if window.bits() < held.bits() {
            bail!(
                Unsupported,
                "a lane window narrower than the register it holds is one \
                 this body never counted"
            );
        }
        let stride = self.lane_stride(width)?;
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(OutOfMemory, "a lane window sits past the end of a frame");
        };
        let mut temporary = Vec::new();
        let blank = matches!(base, BasicValueEnum::VectorValue(vector)
            if vector.is_undef() || vector.is_poison());
        if !blank {
            let written = self.value(base, &mut temporary)?;
            self.body.store(
                held.store(),
                stack_pointer()?,
                displacement,
                written,
            )?;
        }
        let address =
            self.lane_address(held, offset, stride, at, &mut temporary)?;
        let byte = self.value(lane, &mut temporary)?;
        self.body.store(store_opcode(width)?, address, 0, byte)?;
        let destination = self.define(instruction, order)?;
        self.body
            .load(held.load(), destination, stack_pointer()?, displacement)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one lane order, whichever of the two shapes it is.
    ///
    /// LLVM writes one instruction here and PolyASM has two rows for it, so
    /// the order itself decides. An order that takes every lane from the
    /// lowest one is a broadcast and reaches the splat, which reads a byte
    /// out of an integer register and is settled at every width; any other
    /// order is carried in the instruction and reaches the shuffle, which is
    /// settled only where the order names every lane the register holds.
    fn lane_order(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let Some(width) = BasicTypeEnum::try_from(instruction.get_type())
            .ok()
            .and_then(vectored)
        else {
            bail!(Unsupported, "no vector register holds this shuffle");
        };
        if broadcasts(instruction) {
            return self.splat(instruction, order, width);
        }
        self.vector_shuffle(instruction, order, width)
    }

    /// Selects one broadcast of the lowest lane across a whole register.
    ///
    /// The one lane order PolyASM spells at every width. A shuffle taking
    /// every lane from the lowest one is exactly what `VectorSplat8` does, so
    /// the pair LLVM writes a broadcast as (an insertion into the lowest lane
    /// and a shuffle whose order is all zeroes) becomes one step.
    ///
    /// A broadcast every one of whose readers is a lane-wise shift's count is
    /// not materialized at all. PolyASM names a shift's count once for the
    /// whole register where LLVM names one per lane, so the step reads the
    /// byte the broadcast spreads and the broadcast itself is a value
    /// nothing asks for. The byte is recorded here and released by the last
    /// shift that reads it; a broadcast with any other reader is emitted
    /// exactly as one that never met a shift.
    fn splat(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        width: Vector,
    ) -> Result<()> {
        let Some(source) =
            instruction.basic_operand(0).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a shuffle names no first source");
        };
        let Some((lane, seen)) = self.lanes.get(&key_basic(source)).copied()
        else {
            if wrote_a_lane(source) {
                bail!(
                    Unsupported,
                    "a broadcast reads a lane no insertion wrote"
                );
            }
            return self.spread_register(instruction, order, width, source);
        };
        if self.count_only.contains(&key_value(instruction)) {
            self.counted.insert(key_value(instruction), (lane, seen));
            return Ok(());
        }
        let mut temporary = Vec::new();
        let register = self.value(lane, &mut temporary)?;
        let destination = self.define(instruction, order)?;
        self.body.binary(width.splat(), destination, register)?;
        self.discard(temporary);
        self.expire(instruction, order);
        self.retire(lane, seen);
        Ok(())
    }

    /// Selects one broadcast of a register that arrived whole.
    ///
    /// The splat reads its byte out of an *integer* register, so it answers a
    /// broadcast only where this body held the lane as a scalar first, which
    /// is what the insertion beside it did. A register that arrived whole —
    /// loaded from memory, joined at a phi, answered by a row — never held
    /// its lowest lane as a scalar, and that shape stood refused.
    ///
    /// It needs no scalar. A broadcast's order names the lowest lane once per
    /// lane, which is a constant lane order like any other, so the shuffle
    /// row answers it with the register standing as both of its sources: no
    /// index in an order of all zeroes counts past the left one, so the right
    /// one is named and never read. The order travels as the number LLVM
    /// wrote, read off the instruction rather than spelled here, so a
    /// shuffle that reaches this having stopped being a broadcast carries its
    /// own order and not an assumption about it.
    ///
    /// Settled only where the order names every lane, which is the same bound
    /// [`Lowering::vector_shuffle`] states and for the same reason.
    fn spread_register(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        width: Vector,
        source: BasicValueEnum<'ctx>,
    ) -> Result<()> {
        let Some(lanes) = width.lanes() else {
            bail!(Unsupported, "no vector register states its own lane count");
        };
        if lanes != ordered_lanes() {
            bail!(
                Unsupported,
                "a broadcast of a register that arrived whole is spelled over \
                 {} lanes and this register holds {lanes}",
                ordered_lanes()
            );
        }
        let Some(named) = lane_order(instruction, lanes) else {
            bail!(
                Unsupported,
                "a broadcast names a lane order nothing here answers"
            );
        };
        let mut temporary = Vec::new();
        let register = self.value(source, &mut temporary)?;
        let destination = self.define(instruction, order)?;
        self.body.shuffle(
            width.shuffle(),
            destination,
            register,
            register,
            named,
        )?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one constant lane order over two whole registers.
    ///
    /// The order counts the left register's lanes first and the right one's
    /// after them, which is LLVM's own numbering and PolyASM's alike, so it
    /// travels as the number LLVM wrote rather than being renumbered here.
    ///
    /// It is settled only where the order names every lane the register
    /// holds. The order is a hundred and twenty-eight bits whatever the
    /// register is, so at the two wider widths it names a fraction of the
    /// lanes, and nothing in this tree writes down what the rest take. An
    /// order naming an undefined lane is refused for the same reason: LLVM
    /// leaves that lane to whoever reads it and this has nothing to answer.
    fn vector_shuffle(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        width: Vector,
    ) -> Result<()> {
        let Some(lanes) = width.lanes() else {
            bail!(Unsupported, "no vector register states its own lane count");
        };
        if lanes != ordered_lanes() {
            bail!(
                Unsupported,
                "a lane order names {} lanes and this register holds {lanes}",
                ordered_lanes()
            );
        }
        let Some(named) = lane_order(instruction, lanes) else {
            bail!(
                Unsupported,
                "a lane order this shuffle names is one nothing here answers"
            );
        };
        let (Some(left), Some(right)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "a shuffle names fewer than two sources");
        };
        let mut temporary = Vec::new();
        let first = self.value(left, &mut temporary)?;
        let second = self.value(right, &mut temporary)?;
        let destination = self.define(instruction, order)?;
        self.body.shuffle(
            width.shuffle(),
            destination,
            first,
            second,
            named,
        )?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one arithmetic instruction over whole vector registers.
    ///
    /// Two shapes stand here. A conjunction and a disjunction are stated over
    /// bits and never over lanes, so width and nothing else decides them. A
    /// shift is stated over lanes and carries a count, and the count is what
    /// separates the two: LLVM names one per lane and PolyASM names one for
    /// the whole register, so a shift is reached only where every lane's
    /// count is the same value.
    ///
    /// Everything else in the family is refused, because the rest are
    /// lane-wise operations the vector registry does not carry.
    fn vector_arithmetic(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        width: Vector,
    ) -> Result<()> {
        let opcode = match instruction.get_opcode() {
            InstructionOpcode::And => width.conjunction(),
            InstructionOpcode::Or => width.disjunction(),
            InstructionOpcode::Shl
            | InstructionOpcode::LShr
            | InstructionOpcode::AShr => {
                if BasicTypeEnum::try_from(instruction.get_type())
                    .ok()
                    .and_then(vectored)
                    .is_none()
                {
                    bail!(
                        Unsupported,
                        "a lane-wise shift over lanes wider than a byte is \
                         one no PolyASM row states"
                    );
                }
                return self.vector_shift(instruction, order, width);
            }
            other => bail!(
                Unsupported,
                "LLVM {other:?} has no PolyASM vector spelling"
            ),
        };
        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = self.operand(instruction, 1, &mut temporary)?;
        let destination = self.define(instruction, order)?;
        self.body.ternary(opcode, destination, left, right)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one lane-wise shift whose count is one value for the register.
    ///
    /// The count reaches an integer register two ways and no third. A
    /// constant vector every lane of which carries the same byte becomes that
    /// byte, materialized where the shift is; a broadcast becomes the byte it
    /// spreads, which is the register the splat beside it reads.
    /// A vector whose lanes disagree is refused by name, because PolyASM
    /// states one count for the whole register and choosing a lane's count to
    /// stand for the rest would be this frontend answering a question the
    /// source asked differently.
    fn vector_shift(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        width: Vector,
    ) -> Result<()> {
        let Some(opcode) = width.shift(instruction.get_opcode()) else {
            bail!(
                Unsupported,
                "LLVM {:?} names no lane-wise shift",
                instruction.get_opcode()
            );
        };
        let Some(counted) =
            instruction.basic_operand(1).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a shift names no count");
        };
        let mut temporary = Vec::new();
        let (count, released) =
            match self.counted.get(&key_basic(counted)).copied() {
                Some((lane, seen)) => {
                    (self.value(lane, &mut temporary)?, Some((lane, seen)))
                }
                None => {
                    let Some(byte) = every_lane(counted) else {
                        bail!(
                            Unsupported,
                            "a lane-wise shift counts each lane apart, and \
                         PolyASM counts one shift for the register"
                        );
                    };
                    let register = self.take()?;
                    temporary.push(register);
                    self.body.constant32(register, i32::from(byte))?;
                    (register, None)
                }
            };
        let source = self.operand(instruction, 0, &mut temporary)?;
        let destination = self.define(instruction, order)?;
        self.body.ternary(opcode, destination, source, count)?;
        self.discard(temporary);
        self.expire(instruction, order);
        if let Some((lane, seen)) = released
            && self.last_use.get(&key_basic(counted)).copied() == Some(order)
        {
            self.retire(lane, seen);
        }
        Ok(())
    }

    /// Selects one lane order carried in a second register.
    ///
    /// The one settled operation with no LLVM instruction behind it. A lane
    /// order held in a register cannot be a `shufflevector` (that instruction
    /// carries its order as a constant and LLVM refuses any other), so the
    /// only spelling a module has for it is an intrinsic, and this reaches
    /// the one whose statement is the step's statement: each order byte
    /// carrying its high bit answers a zero lane and every other byte names a
    /// lane over the register's own count. An intrinsic that zeroes a lane
    /// the other way round is a different operation and is not read here.
    ///
    /// Answering `false` where the name is some other intrinsic leaves the
    /// caller to go on to whatever else that name spells, and a refusal here
    /// would take every one of them with it.
    fn vector_swizzle(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        head: &str,
    ) -> Result<bool> {
        if head != "x86.ssse3.pshuf.b.128" {
            return Ok(false);
        }
        let Some(width) = BasicTypeEnum::try_from(instruction.get_type())
            .ok()
            .and_then(vectored)
        else {
            bail!(Unsupported, "no vector register holds this swizzle");
        };
        let Some(lanes) = width.lanes() else {
            bail!(Unsupported, "no vector register states its own lane count");
        };
        if lanes != ordered_lanes() {
            bail!(
                Unsupported,
                "a swizzle over {lanes} lanes reads the register one way on \
                 one machine and another on the next, and nothing here \
                 settles which"
            );
        }
        let mut temporary = Vec::new();
        let source = self.operand(instruction, 0, &mut temporary)?;
        let named = self.operand(instruction, 1, &mut temporary)?;
        let destination = self.define(instruction, order)?;
        self.body
            .ternary(width.swizzle(), destination, source, named)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Records one comparison over byte lanes, emitting nothing.
    ///
    /// No PolyASM register holds a vector of bits, so a comparison standing
    /// alone has no spelling. What it becomes is decided by what reads it, so
    /// the operands and the predicate are kept and
    /// [`Lowering::from_comparison`] emits the step.
    ///
    /// What each side is owed is counted in readers and not in comparisons.
    /// A comparison two steps read is emitted twice and both emissions read
    /// its sides, which is how a rare-byte prefilter is written: four windows
    /// are combined into one mask that says whether the needle is anywhere in
    /// them, and each comparison is then gathered again on its own to say
    /// which window holds it. Counting comparisons hands the sides back at the
    /// first of the two readings and leaves the second with no register to
    /// read, so what is counted is how many instructions read the comparison.
    fn record_comparison(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        width: Vector,
    ) -> Result<()> {
        let (Some(left), Some(right)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "a comparison names fewer than two sides");
        };
        let Some(predicate) = instruction.get_icmp_predicate() else {
            bail!(Unsupported, "a comparison names no predicate");
        };
        self.compared.insert(
            key_value(instruction),
            Compared {
                left,
                right,
                predicate,
                width,
            },
        );
        let readers = readers_of(instruction);
        for side in [left, right] {
            let key = key_basic(side);
            *self.compared_uses.entry(key).or_insert(0) += readers;
            self.compared_last
                .entry(key)
                .and_modify(|held| *held = (*held).max(order))
                .or_insert(order);
        }
        Ok(())
    }

    /// Releases what one comparison read, once every comparison has read it.
    ///
    /// A comparison is emitted where its answer is consumed and not where it
    /// stands, so the order comparisons are emitted in is the order their
    /// readers stand in and not their own. A needle compared against four
    /// windows is read by four comparisons whose registers are written in
    /// whatever order the combination names them, and releasing it at the
    /// first one to be emitted takes it away from three that have not run
    /// yet. So the count of comparisons still owing a read is what decides,
    /// and the order the release is asked at is the last comparison's, which
    /// is the only order the value's own last use can be if no other
    /// instruction reads it at all.
    fn spent(&mut self, value: BasicValueEnum<'ctx>) {
        let key = key_basic(value);
        let Some(owing) = self.compared_uses.get_mut(&key) else {
            return;
        };
        *owing = owing.saturating_sub(1);
        if *owing != 0 {
            return;
        }
        if self.deferred.remove(&key) {
            self.released(key);
            return;
        }
        let Some(order) = self.compared_last.get(&key).copied() else {
            return;
        };
        self.retire(value, order);
    }

    /// Hands one value's register back where nothing else will read it.
    #[inline]
    fn released(&mut self, key: usize) {
        if self.pinned.contains_key(&key) || self.spilled.contains_key(&key) {
            return;
        }
        if let Some(register) = self.registers.assigned.remove(&key) {
            self.registers.release(register);
        }
    }

    /// Selects the step one comparison over byte lanes is the first half of.
    ///
    /// Two shapes reach here and each names rows of the registry. A sign
    /// extension back to byte lanes is the lane-wise equality, which answers
    /// a whole lane or none of it; a bitcast of the bits into one integer is
    /// the bitmask, which gathers each lane's high bit with the lowest lane
    /// in the lowest bit.
    ///
    /// A bitcast reads `<N x i1>`, one bit per lane, and what it gathers is
    /// each lane's own answer to the comparison rather than a byte's high
    /// bit. So it is two steps and not always one. A sign comparison against
    /// zero asks for the bit a lane already carries, and there the gather
    /// stands alone. An equality asks for a bit no lane carries yet, and the
    /// registry names the step that writes it: the lane-wise equality fills
    /// an agreeing lane with ones, whose high bit is the answer, and the
    /// gather reads that. Both are the same bit; they differ only in whether
    /// a step had to put it there. That pair is what a byte search is
    /// written as, so refusing it would leave every such search with no
    /// spelling here at all.
    ///
    /// An inequality is the equality's gather with every lane flipped, which
    /// is one exclusive disjunction the width's own lane count states, so it
    /// is spelled here too rather than refused: a byte search that asks which
    /// lanes did *not* agree is the same search read the other way round.
    ///
    /// Everything else is refused by name. A zero extension answers one where
    /// the equality answers all ones, an ordering comparison has no vector
    /// row at all, and a sign comparison against a register is no reading of
    /// a lane's own sign.
    fn from_comparison(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let Some(source) =
            instruction.basic_operand(0).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a conversion names no operand");
        };
        if let Some(width) = self.masked.get(&key_basic(source)).copied() {
            return self.from_lane_mask(instruction, order, source, width);
        }
        let Some(held) = self.compared.get(&key_basic(source)).copied() else {
            bail!(Unsupported, "a conversion reads no recorded comparison");
        };
        match instruction.get_opcode() {
            InstructionOpcode::SExt => {
                let widened = BasicTypeEnum::try_from(instruction.get_type())
                    .ok()
                    .and_then(vectored);
                if widened != Some(held.width) {
                    bail!(
                        Unsupported,
                        "a comparison is widened to a register its own sides \
                         do not fill"
                    );
                }
                if held.predicate != IntPredicate::EQ {
                    bail!(
                        Unsupported,
                        "the vector registry carries one comparison and \
                         LLVM {:?} is not it",
                        held.predicate
                    );
                }
                let mut temporary = Vec::new();
                let left = self.value(held.left, &mut temporary)?;
                let right = self.value(held.right, &mut temporary)?;
                let destination = self.define(instruction, order)?;
                self.body.ternary(
                    held.width.equality(),
                    destination,
                    left,
                    right,
                )?;
                self.discard(temporary);
                self.expire(instruction, order);
                self.spent(held.left);
                self.spent(held.right);
                Ok(())
            }
            InstructionOpcode::BitCast => {
                if !matches!(
                    instruction.get_type().try_into(),
                    Ok(BasicTypeEnum::IntType(_))
                ) {
                    bail!(
                        Unsupported,
                        "a comparison is cast to something that is no integer"
                    );
                }
                match held.predicate {
                    IntPredicate::SLT => {
                        if !is_zeroed(held.right) {
                            bail!(
                                Unsupported,
                                "a lane's own high bit is what a sign \
                                 comparison against zero answers, and this \
                                 one is answered against a register"
                            );
                        }
                        let mut temporary = Vec::new();
                        let source = self.value(held.left, &mut temporary)?;
                        let destination = self.define(instruction, order)?;
                        self.body.binary(
                            held.width.bitmask(),
                            destination,
                            source,
                        )?;
                        self.discard(temporary);
                        self.expire(instruction, order);
                        self.spent(held.left);
                        Ok(())
                    }
                    IntPredicate::EQ | IntPredicate::NE => {
                        let flipped = match held.predicate {
                            IntPredicate::EQ => None,
                            _ => Some(
                                self.lane_negation(instruction, held.width)?,
                            ),
                        };
                        let mut temporary = Vec::new();
                        let lanes = self.take()?;
                        temporary.push(lanes);
                        let left = self.value(held.left, &mut temporary)?;
                        let right = self.value(held.right, &mut temporary)?;
                        let destination = self.define(instruction, order)?;
                        self.body.ternary(
                            held.width.equality(),
                            lanes,
                            left,
                            right,
                        )?;
                        self.body.binary(
                            held.width.bitmask(),
                            destination,
                            lanes,
                        )?;
                        if let Some(form) = flipped {
                            self.immediate_step(
                                form,
                                destination,
                                destination,
                            )?;
                        }
                        self.discard(temporary);
                        self.expire(instruction, order);
                        self.spent(held.left);
                        self.spent(held.right);
                        Ok(())
                    }
                    other => bail!(
                        Unsupported,
                        "a bitmask gathers each lane's high bit, and LLVM \
                         {other:?} neither reads that bit nor names a step \
                         that writes it"
                    ),
                }
            }
            other => bail!(
                Unsupported,
                "LLVM {other:?} reads a lane comparison in a shape no \
                 PolyASM step spells"
            ),
        }
    }

    /// Answers the step that turns a gather of an equality into its negation.
    ///
    /// A lane is equal or it is unequal and never neither, so the gather of
    /// an inequality differs from the gather of the equality in every lane
    /// and in no bit above them. Flipping exactly the lanes is the whole of
    /// it, and the lanes come from the width's own count rather than from a
    /// number written here.
    ///
    /// The flip is spelled as the exclusive disjunction's own immediate, so a
    /// negated gather costs one instruction and no register at all, which is
    /// what keeps a body full of them from running the file down.
    ///
    /// The constant is stated at the width the gather is read at: sixteen
    /// lanes gathered into a thirty-two bit register leave the bits above
    /// them clear, and a flip that reached those would answer a number no
    /// lane spoke for.
    fn lane_negation(
        &self,
        instruction: InstructionValue<'ctx>,
        width: Vector,
    ) -> Result<Immediate> {
        let Some(gathered) = width.gathered() else {
            bail!(
                Unsupported,
                "the vector registry declares no lane count for the register \
                 a bitmask gathers"
            );
        };
        let bits = self.width(instruction.get_type().try_into().ok())?;
        let wide = bits > 32;
        let held = if wide {
            gathered.cast_signed()
        } else {
            let Ok(narrow) = u32::try_from(gathered) else {
                bail!(
                    Unsupported,
                    "a gather names more lanes than the integer reading it \
                     carries bits"
                );
            };
            i64::from(narrow.cast_signed())
        };
        let Some(form) = immediate(InstructionOpcode::Xor, wide, held) else {
            bail!(
                Unsupported,
                "no PolyASM exclusive disjunction carries this width's lanes \
                 inside itself"
            );
        };
        Ok(form)
    }

    /// Selects the step two lane comparisons combined bit by bit become.
    ///
    /// LLVM writes a prefilter that wants two bytes at once as two byte-lane
    /// equalities and one bitwise operation over the `<N x i1>` each answers.
    /// PolyASM has no register of bits, so the mask each comparison answers is
    /// materialized as the whole byte lanes the registry's equality writes,
    /// and the registry's own conjunction or disjunction combines them. Both
    /// spellings answer the same thing lane by lane, because a lane is all
    /// ones or all zeroes in either reading, and the gather that follows reads
    /// each lane's high bit either way.
    ///
    /// The result is recorded as a mask living in a register, so the gather
    /// that reads it finds it where [`Lowering::from_lane_mask`] looks. A
    /// combination of anything but two comparisons this frontend spells is
    /// refused by name in [`Lowering::lane_register`].
    fn lane_bitwise(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        width: Vector,
    ) -> Result<()> {
        let opcode = match instruction.get_opcode() {
            InstructionOpcode::And => width.conjunction(),
            InstructionOpcode::Or => width.disjunction(),
            other => bail!(
                Unsupported,
                "the vector registry combines masks by conjunction and by \
                 disjunction, and LLVM {other:?} is neither"
            ),
        };
        let (Some(left), Some(right)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "a mask combines fewer than two sides");
        };
        let mut temporary = Vec::new();
        let left = self.lane_register(left, width, &mut temporary)?;
        let right = self.lane_register(right, width, &mut temporary)?;
        let destination = self.define(instruction, order)?;
        self.body.ternary(opcode, destination, left, right)?;
        self.discard(temporary);
        self.masked.insert(key_value(instruction), width);
        self.expire(instruction, order);
        Ok(())
    }

    /// Answers a vector register holding one mask as whole byte lanes.
    ///
    /// A recorded comparison holds no register, so its equality is emitted
    /// here into one; a mask another combination leaves in a register is read
    /// out of it. Anything else, a constant mask among them, holds no
    /// register and names no step that writes one, and is refused by name.
    fn lane_register(
        &mut self,
        value: BasicValueEnum<'ctx>,
        width: Vector,
        temporary: &mut Vec<u8>,
    ) -> Result<u8> {
        if let Some(held) = self.compared.get(&key_basic(value)).copied() {
            if held.width != width {
                bail!(
                    Unsupported,
                    "a mask combines a comparison whose own sides fill a \
                     register of another width"
                );
            }
            if held.predicate != IntPredicate::EQ {
                bail!(
                    Unsupported,
                    "the vector registry carries one comparison and \
                     LLVM {:?} is not it",
                    held.predicate
                );
            }
            let register = self.take()?;
            temporary.push(register);
            let left = self.value(held.left, temporary)?;
            let right = self.value(held.right, temporary)?;
            self.body
                .ternary(held.width.equality(), register, left, right)?;
            self.spent(held.left);
            self.spent(held.right);
            return Ok(register);
        }
        if self.masked.get(&key_basic(value)).copied() == Some(width) {
            return self.value(value, temporary);
        }
        bail!(Unsupported, "no vector register holds this mask")
    }

    /// Selects the step one combined mask's reader becomes.
    ///
    /// The mask stands in a register as whole byte lanes, so the gather is
    /// one step and nothing writes the bit it reads. That is the one reading
    /// spelled: widening a combined mask back to byte lanes names the bytes
    /// the register holds, which no step here copies, and every other
    /// conversion asks for something no lane carries.
    fn from_lane_mask(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        source: BasicValueEnum<'ctx>,
        width: Vector,
    ) -> Result<()> {
        if instruction.get_opcode() != InstructionOpcode::BitCast {
            bail!(
                Unsupported,
                "LLVM {:?} reads a combined mask in a shape no PolyASM step \
                 spells",
                instruction.get_opcode()
            );
        }
        if !matches!(
            instruction.get_type().try_into(),
            Ok(BasicTypeEnum::IntType(_))
        ) {
            bail!(
                Unsupported,
                "a combined mask is cast to something that is no integer"
            );
        }
        let mut temporary = Vec::new();
        let held = self.value(source, &mut temporary)?;
        let destination = self.define(instruction, order)?;
        self.body.binary(width.bitmask(), destination, held)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Releases one value's register where nothing else will.
    ///
    /// A broadcast is two LLVM instructions and one PolyASM step, so the
    /// insertion is never selected and never expires the byte it read.
    /// This is that expiry, made where the step the pair becomes is emitted,
    /// and it is what keeps a body full of broadcasts from running the file
    /// down one register at a time.
    fn retire(&mut self, value: BasicValueEnum<'ctx>, order: usize) {
        let key = key_basic(value);
        if self.replayed.contains(&key) {
            return;
        }
        if self.last_use.get(&key).copied() != Some(order) {
            return;
        }
        self.released(key);
    }

    /// Selects one stack allocation as an offset from the frame pointer.
    fn alloca(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let Some(offset) = self.slots.get(&key_value(instruction)).copied()
        else {
            bail!(Unsupported, "an alloca is never given a frame slot");
        };
        let destination = self.define(instruction, order)?;
        self.body.binary_immediate(
            Opcode::Xadd64U32,
            destination,
            stack_pointer()?,
            offset,
        )
    }

    /// Selects one load, field by field when the value needs more than one
    /// register.
    fn load(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let address = self.operand(instruction, 0, &mut temporary)?;
        if let Ok(ty) = BasicTypeEnum::try_from(instruction.get_type())
            && let Some(width) = whole_register(ty)
        {
            let destination = self.define(instruction, order)?;
            self.body.load(width.load(), destination, address, 0)?;
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        if let Ok(ty) = BasicTypeEnum::try_from(instruction.get_type())
            && let Some(fields) = self.placed_fields(ty)
            && fields.len() > 1
        {
            let held = self.define_spread(instruction, fields.len())?;
            for (index, (width, float, offset)) in fields.iter().enumerate() {
                let Some(register) = held.get(index).copied() else {
                    bail!(Unsupported, "an aggregate carries no field {index}");
                };
                let opcode = if *float {
                    float_load_opcode(*width)?
                } else {
                    load_opcode(*width)?
                };
                self.body.load(opcode, register, address, *offset)?;
            }
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let width = self.width(instruction.get_type().try_into().ok())?;
        let held = BasicTypeEnum::try_from(instruction.get_type()).ok();
        let opcode = match (held.is_some_and(is_float), width) {
            (true, 32) => Opcode::Fload32LeO32,
            (true, 64) => Opcode::Fload64LeO32,
            (false, 8) => Opcode::XLoad8U32O32,
            (false, 16) => Opcode::XLoad16LeU32O32,
            (false, 32) => Opcode::XLoad32LeO32,
            (false, 64) => Opcode::XLoad64LeO32,
            (_, other) => bail!(Unsupported, "no {other}-bit PolyASM load"),
        };
        let destination = self.define(instruction, order)?;
        self.body.load(opcode, destination, address, 0)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one store, field by field when the value needs more than one
    /// register.
    fn store(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let Some(kept) = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
        else {
            bail!(Unsupported, "a store names no value");
        };
        if let Some(width) = whole_register(kept.get_type()) {
            let value = self.operand(instruction, 0, &mut temporary)?;
            let address = self.operand(instruction, 1, &mut temporary)?;
            self.body.store(width.store(), address, 0, value)?;
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        if let Some(fields) = self.placed_fields(kept.get_type())
            && fields.len() > 1
        {
            let held = self.spread_value(kept, &mut temporary)?;
            let address = self.operand(instruction, 1, &mut temporary)?;
            for (index, (width, float, offset)) in fields.iter().enumerate() {
                let Some(register) = held.get(index).copied() else {
                    bail!(Unsupported, "an aggregate carries no field {index}");
                };
                let opcode = if *float {
                    float_store_opcode(*width)?
                } else {
                    store_opcode(*width)?
                };
                self.body.store(opcode, address, *offset, register)?;
            }
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let value = self.operand(instruction, 0, &mut temporary)?;
        let address = self.operand(instruction, 1, &mut temporary)?;
        let stored = Some(kept.get_type());
        let width = self.width(stored)?;
        let opcode = match (floating(kept), width) {
            (true, 32) => Opcode::Fstore32LeO32,
            (true, 64) => Opcode::Fstore64LeO32,
            (false, 8) => Opcode::XStore8O32,
            (false, 16) => Opcode::XStore16LeO32,
            (false, 32) => Opcode::XStore32LeO32,
            (false, 64) => Opcode::XStore64LeO32,
            (_, other) => bail!(Unsupported, "no {other}-bit PolyASM store"),
        };
        self.body.store(opcode, address, 0, value)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one address computation, scaled the way LLVM means it.
    ///
    /// A GEP's indices are not byte offsets. The first strides over the
    /// source element type and every later one descends into whatever the
    /// previous one selected, so an index into `[n x i32]` moves four bytes
    /// at a time and an index into a struct moves by that field's offset.
    /// Reading an index as a byte count is what an `i8` GEP happens to make
    /// look right and what every other GEP makes silently wrong.
    ///
    /// # Why the base and the index are named as owed
    ///
    /// This is the one selection that asks the file for a working register
    /// after it has asked for its answer's, and [`Self::define`] retires the
    /// instruction's operands on the way to answering. A base whose last
    /// reading is this GEP is therefore in the free list by the time the
    /// index's widening asks for somewhere to go, and the file hands the
    /// same register straight back: the widening writes the index over the
    /// base, and the add that follows reads the widened index on both sides.
    /// What comes out is the index scaled and no base under it.
    ///
    /// That was not a refusal. `dlmalloc`'s `free` formed a small-bin
    /// address this way and stored a live heap pointer at seventy-two, which
    /// the stepping lane refused and a compiled lane would have written.
    /// Naming both registers as owed for the length of this selection is
    /// what keeps the file from handing either of them out, and it costs
    /// nothing wherever the file has anything else to give.
    fn element_pointer(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let base = self.operand(instruction, 0, &mut temporary)?;
        let Ok(source) = instruction.get_gep_source_element_type() else {
            bail!(Unsupported, "a GEP names no source element type");
        };
        let mut walked = source;
        let mut constant = 0_i64;
        let mut moving = None;
        for index in 1..instruction.get_num_operands() {
            let Some(operand) = instruction
                .basic_operand(index)
                .and_then(|value| value.value())
            else {
                continue;
            };
            let BasicValueEnum::IntValue(integer) = operand else {
                bail!(Unsupported, "a GEP index is not an integer");
            };
            let selected = integer.get_sign_extended_constant();
            if index == 1 {
                let stride = self.stride(walked)?;
                self.scale(
                    &mut constant,
                    &mut moving,
                    operand,
                    selected,
                    stride,
                )?;
                continue;
            }
            match walked {
                BasicTypeEnum::ArrayType(array) => {
                    let element = array.get_element_type();
                    let stride = self.stride(element)?;
                    self.scale(
                        &mut constant,
                        &mut moving,
                        operand,
                        selected,
                        stride,
                    )?;
                    walked = element;
                }
                BasicTypeEnum::VectorType(vector) => {
                    let element = vector.get_element_type();
                    let stride = self.stride(element)?;
                    self.scale(
                        &mut constant,
                        &mut moving,
                        operand,
                        selected,
                        stride,
                    )?;
                    walked = element;
                }
                BasicTypeEnum::StructType(structure) => {
                    let Some(field) = selected else {
                        bail!(
                            Unsupported,
                            "a GEP selects a struct field by a moving index"
                        );
                    };
                    let Ok(field) = u32::try_from(field) else {
                        bail!(Unsupported, "a GEP names no field {field}");
                    };
                    let Some(offset) = self
                        .environment
                        .layout
                        .offset_of_element(&structure, field)
                    else {
                        bail!(Unsupported, "a struct carries no field {field}");
                    };
                    let Ok(offset) = i64::try_from(offset) else {
                        bail!(
                            OutOfMemory,
                            "a field offset is larger than an image"
                        );
                    };
                    constant = constant.saturating_add(offset);
                    let Some(next) = structure.get_field_type_at_index(field)
                    else {
                        bail!(Unsupported, "a struct carries no field {field}");
                    };
                    walked = next;
                }
                other => {
                    bail!(Unsupported, "no PolyASM GEP descends into {other:?}")
                }
            }
        }
        let held = match moving {
            None => None,
            Some((value, stride)) => {
                Some((self.value(value, &mut temporary)?, value, stride))
            }
        };
        let owed = match held {
            None => self.holding(&[base]),
            Some((register, _, _)) => self.holding(&[base, register]),
        };
        let destination = self.define(instruction, order)?;
        match held {
            None => self.displace(Displacing {
                destination,
                base,
                constant,
            })?,
            Some((register, value, stride)) => {
                let scaled = self.take()?;
                self.grounded(&[base], &[scaled])?;
                let widen = match self.width(Some(value.get_type()))? {
                    8 => Opcode::Sext8,
                    16 => Opcode::Sext16,
                    32 => Opcode::Sext32,
                    span if span <= crate::consts::SPREAD_SLOT_BITS => {
                        Opcode::Xmov
                    }
                    span => bail!(
                        Unsupported,
                        "a GEP index of {span} bits is wider than the word a \
                         move copies whole, and taking its low half would \
                         index somewhere it does not name"
                    ),
                };
                self.body.binary(widen, scaled, register)?;
                if stride != 1 {
                    let factor = self.take()?;
                    self.grounded(&[base, scaled], &[factor])?;
                    self.body.constant64(factor, stride)?;
                    self.body.packed(Opcode::XMul64, scaled, scaled, factor)?;
                    self.registers.release(factor);
                }
                self.body
                    .packed(Opcode::Xadd64, destination, base, scaled)?;
                self.registers.release(scaled);
                self.displace(Displacing {
                    destination,
                    base: destination,
                    constant,
                })?;
            }
        }
        self.unhold(owed);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Refuses one address computation a working register of its own would
    /// destroy the base of.
    ///
    /// An address this frontend forms is one add of a base and something
    /// scaled, and the scaling needs registers of its own. Those registers
    /// are asked for after the answer's, which is after
    /// [`Self::define`] has retired the instruction's operands, so a base
    /// whose last reading is this instruction is in the free list while the
    /// add that reads it does not exist yet. A register handed out there is
    /// the base's own, the scaling writes over it, and the add reads the
    /// scaled index on both sides: the address that comes out is the index
    /// and nothing under it.
    ///
    /// This asks that question of the registers themselves rather than
    /// trusting the file to have answered it. It is the same question
    /// [`Registers::take`] now answers one door earlier, and it is asked
    /// again here because a base is lost silently: no step is missing, the
    /// order is right, the record links, the guest runs, and one store lands
    /// somewhere else. A guest that reached this way stored a live heap
    /// pointer at seventy-two.
    ///
    /// What it names is the site and never the record, because a record
    /// carries as many address computations as it carries GEPs and the one
    /// that lost its base is the one under construction.
    fn grounded(&self, reads: &[u8], writes: &[u8]) -> Result<()> {
        for register in writes {
            if !reads.contains(register) {
                continue;
            }
            bail!(
                Unsupported,
                "an address computation takes register {register} to scale \
                 its index in, and the add that forms the address has still \
                 to read that register as its base: what the address would \
                 carry is the index and nothing under it"
            )
        }
        Ok(())
    }

    /// Folds one index into the displacement or the one moving index.
    fn scale(
        &self,
        constant: &mut i64,
        moving: &mut Option<(BasicValueEnum<'ctx>, i64)>,
        operand: BasicValueEnum<'ctx>,
        selected: Option<i64>,
        stride: i64,
    ) -> Result<()> {
        match selected {
            Some(value) => {
                *constant =
                    constant.saturating_add(value.saturating_mul(stride));
                Ok(())
            }
            None if moving.is_none() => {
                *moving = Some((operand, stride));
                Ok(())
            }
            None => bail!(Unsupported, "a GEP names two moving indices"),
        }
    }

    /// Adds one signed byte displacement to an address in hand.
    ///
    /// The wide arm needs a register to build the displacement in, and the
    /// base is still owed a reading when it asks for one. A base whose value
    /// died at the instruction this stands in was handed back to the file by
    /// [`Self::define`] before any of these steps were written, so the
    /// register the constant is built in is the base's own unless the base is
    /// named as owed first.
    fn displace(&mut self, displacing: Displacing) -> Result<()> {
        let Displacing {
            destination,
            base,
            constant,
        } = displacing;
        if constant == 0 {
            if destination == base {
                return Ok(());
            }
            return self.body.binary(Opcode::Xmov, destination, base);
        }
        if let Ok(displacement) = u32::try_from(constant) {
            return self.body.binary_immediate(
                Opcode::Xadd64U32,
                destination,
                base,
                displacement,
            );
        }
        let owed = self.holding(&[base]);
        let held = self.take()?;
        self.unhold(owed);
        self.grounded(&[base], &[held])?;
        self.body.constant64(held, constant)?;
        self.body.packed(Opcode::Xadd64, destination, base, held)?;
        self.registers.release(held);
        Ok(())
    }

    /// Selects one integer arithmetic instruction.
    fn arithmetic(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        if let Ok(ty) = BasicTypeEnum::try_from(instruction.get_type())
            && let Some(width) = whole_register(ty)
        {
            return self.vector_arithmetic(instruction, order, width);
        }
        if self.environment.options.fold_immediates
            && self.folded(instruction, order)?
        {
            return Ok(());
        }
        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = self.operand(instruction, 1, &mut temporary)?;
        let wide = self.width(instruction.get_type().try_into().ok())? > 32;
        let opcode = match (instruction.get_opcode(), wide) {
            (InstructionOpcode::Add, false) => Opcode::Xadd32,
            (InstructionOpcode::Add, true) => Opcode::Xadd64,
            (InstructionOpcode::Sub, false) => Opcode::Xsub32,
            (InstructionOpcode::Sub, true) => Opcode::Xsub64,
            (InstructionOpcode::Mul, false) => Opcode::XMul32,
            (InstructionOpcode::Mul, true) => Opcode::XMul64,
            (InstructionOpcode::And, false) => Opcode::XBand32,
            (InstructionOpcode::And, true) => Opcode::XBand64,
            (InstructionOpcode::Or, false) => Opcode::XBor32,
            (InstructionOpcode::Or, true) => Opcode::XBor64,
            (InstructionOpcode::Xor, false) => Opcode::XBxor32,
            (InstructionOpcode::Xor, true) => Opcode::XBxor64,
            (InstructionOpcode::Shl, false) => Opcode::Xshl32,
            (InstructionOpcode::Shl, true) => Opcode::Xshl64,
            (InstructionOpcode::LShr, false) => Opcode::Xshr32U,
            (InstructionOpcode::LShr, true) => Opcode::Xshr64U,
            (InstructionOpcode::AShr, false) => Opcode::Xshr32S,
            (InstructionOpcode::AShr, true) => Opcode::Xshr64S,
            (InstructionOpcode::SDiv, false) => Opcode::XDiv32S,
            (InstructionOpcode::SDiv, true) => Opcode::XDiv64S,
            (InstructionOpcode::UDiv, false) => Opcode::XDiv32U,
            (InstructionOpcode::UDiv, true) => Opcode::XDiv64U,
            (InstructionOpcode::SRem, false) => Opcode::XRem32S,
            (InstructionOpcode::SRem, true) => Opcode::XRem64S,
            (InstructionOpcode::URem, false) => Opcode::XRem32U,
            (InstructionOpcode::URem, true) => Opcode::XRem64U,
            (other, _) => {
                bail!(Unsupported, "LLVM {other:?} is not arithmetic here")
            }
        };
        let destination = self.define(instruction, order)?;
        self.body.packed(opcode, destination, left, right)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one arithmetic instruction with its constant operand folded in.
    ///
    /// PolyASM spells an immediate inside the instruction that reads it, so a
    /// constant costs nothing, and never a register and an instruction of its
    /// own. Answering `false` leaves the caller to select the register form.
    fn folded(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<bool> {
        let opcode = instruction.get_opcode();
        let Some(left) = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
        else {
            return Ok(false);
        };
        let Some(right) = instruction
            .basic_operand(1)
            .and_then(|operand| operand.value())
        else {
            return Ok(false);
        };
        let commutes = matches!(
            opcode,
            InstructionOpcode::Add
                | InstructionOpcode::Mul
                | InstructionOpcode::And
                | InstructionOpcode::Or
                | InstructionOpcode::Xor
        );
        let (varying, constant) = match (literal(left), literal(right)) {
            (_, Some(value)) => (left, value),
            (Some(value), None) if commutes => (right, value),
            _ => return Ok(false),
        };
        let wide = self.width(instruction.get_type().try_into().ok())? > 32;
        let Some(form) = immediate(opcode, wide, constant) else {
            return Ok(false);
        };
        let mut temporary = Vec::new();
        let source = self.value(varying, &mut temporary)?;
        let destination = self.define(instruction, order)?;
        self.immediate_step(form, destination, source)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Emits one instruction carrying its constant operand inside itself.
    ///
    /// Each spelling names its own operand shape and nothing here chooses
    /// between them, so a second caller that has worked out a constant of its
    /// own reaches this rather than restating the four.
    fn immediate_step(
        &mut self,
        form: Immediate,
        destination: u8,
        source: u8,
    ) -> Result<()> {
        match form {
            Immediate::Byte { row, value } => {
                self.body.binary_byte(row, destination, source, value)
            }
            Immediate::Signed { row, value } => {
                self.body
                    .binary_signed_byte(row, destination, source, value)
            }
            Immediate::Word { row, value } => {
                self.body.binary_immediate(row, destination, source, value)
            }
            Immediate::Shift { row, amount } => {
                self.body.packed_shift(row, destination, source, amount)
            }
        }
    }

    /// Selects one floating arithmetic instruction.
    fn floating(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        if let Some(symbol) = remainder_record(instruction) {
            return self.enter_record(instruction, order, symbol);
        }
        if self.is_narrow(instruction.get_type().try_into().ok()) {
            let Some(symbol) = narrow_float_record(instruction) else {
                bail!(
                    Unsupported,
                    "a float narrower than any PolyASM register is arithmetic \
                     no step here rounds and no record of this tree names"
                );
            };
            if symbol == crate::consts::HALF_QUOTIENT {
                return self.half_quotient(instruction, order);
            }
            return self.enter_record(instruction, order, symbol);
        }
        if self.is_wide(instruction.get_type().try_into().ok()) {
            let Some(symbol) = quad_float_record(instruction) else {
                bail!(
                    Unsupported,
                    "a float wider than any PolyASM register is arithmetic no \
                     step here rounds and no record of this tree names"
                );
            };
            return self.enter_record(instruction, order, symbol);
        }
        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = self.operand(instruction, 1, &mut temporary)?;
        let wide = self.width(instruction.get_type().try_into().ok())? > 32;
        let opcode = match (instruction.get_opcode(), wide) {
            (InstructionOpcode::FAdd, false) => Opcode::Fadd32,
            (InstructionOpcode::FAdd, true) => Opcode::Fadd64,
            (InstructionOpcode::FSub, false) => Opcode::Fsub32,
            (InstructionOpcode::FSub, true) => Opcode::Fsub64,
            (InstructionOpcode::FMul, false) => Opcode::Fmul32,
            (InstructionOpcode::FMul, true) => Opcode::Fmul64,
            (InstructionOpcode::FDiv, false) => Opcode::Fdiv32,
            (InstructionOpcode::FDiv, true) => Opcode::Fdiv64,
            (other, _) => {
                bail!(Unsupported, "LLVM {other:?} is not floating arithmetic")
            }
        };
        let destination = self.define(instruction, order)?;
        self.body.packed(opcode, destination, left, right)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects a half's quotient, which no record of this image answers.
    ///
    /// `__divhf3` is the one name of the half's five that no image in this
    /// tree carries — read off the image's own symbols, which spell
    /// `__addhf3`, `__subhf3` and `__mulhf3` and stop there. So a half's
    /// quotient is not one entering but three around one step: both halves
    /// widen to a double by `__extendhfdf2`, the double divides, and
    /// `__truncdfhf2` narrows the quotient back.
    ///
    /// Two roundings stand where the format names one and they are the same
    /// answer. Every pair of halves there is, four thousand two hundred and
    /// ninety-four million of them, has been walked with the quotient taken at
    /// single precision and at double precision and narrowed from each, and
    /// the two answer the same bits at every pair
    /// (`benchmarks/progressing/agent-llvm-half-divide-rounding.sh`). A double
    /// keeps fifty-three bits against a half's eleven, which clears twice
    /// eleven and two by a wide margin, so the double route is the correctly
    /// rounded quotient.
    ///
    /// # What this holds across a record entry, and where
    ///
    /// Three entries with one step between them means two values of this
    /// selection's own standing where a callee runs: the second operand's
    /// bits while the first widens, and the first widened double while the
    /// second widens. Neither is an LLVM value, so neither is seated by the
    /// plan, and a scratch register is exactly what a callee is free to write
    /// over. Both therefore take a bank seat through
    /// [`Lowering::take_saved`], which refuses by its own sentence where the
    /// bank holds none rather than answering a seat the callee destroys.
    ///
    /// The second operand is copied into its seat before the first entry
    /// rather than read again after it, because reading it again is reading
    /// whatever the callee left in the register it sat in.
    ///
    /// Judged at 33 arguments over the three bodies of
    /// `tests/fixtures/half-quotient.ll`, which divide the same pair of halves
    /// both ways round and read one operand again after the answer, so a seat
    /// a callee reached would show as the other operand or as a quotient of
    /// something a callee left behind. All 33 answer what LLVM's own
    /// evaluator answers. On the standing guest `fmodf16`, the one body this
    /// refusal stubbed, is stubbed no longer: the bank refused a seat on one
    /// attempt of it and the narrowing ladder seated it on a later one.
    fn half_quotient(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let (widening, widening_name) =
            self.record_named(crate::consts::HALF_INTO_DOUBLE)?;
        let (narrowing, narrowing_name) =
            self.record_named(crate::consts::DOUBLE_INTO_HALF)?;
        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = self.operand(instruction, 1, &mut temporary)?;
        let divisor = self.take_saved()?;
        let dividend = self.take_saved()?;
        self.body.binary(Opcode::Xmov, divisor, right)?;
        self.place_registers(
            widening,
            widening_name.as_str(),
            &[left],
            &[false],
        )?;
        self.discard(temporary);
        self.read_answer(&[dividend], &[true])?;
        self.place_registers(
            widening,
            widening_name.as_str(),
            &[divisor],
            &[false],
        )?;
        let held = self.take()?;
        self.read_answer(&[held], &[true])?;
        self.body.packed(Opcode::Fdiv64, held, dividend, held)?;
        self.place_registers(
            narrowing,
            narrowing_name.as_str(),
            &[held],
            &[true],
        )?;
        self.registers.release(held);
        self.registers.release(dividend);
        self.registers.release(divisor);
        self.expire(instruction, order);
        self.answer_record(instruction, order, crate::consts::HALF_QUOTIENT)
    }

    /// Takes one register a record entry cannot destroy.
    ///
    /// [`Lowering::take`] answers a scratch seat, and a scratch seat is
    /// exactly what the convention makes a callee free to write over. A
    /// selection that enters two records with a value of its own standing
    /// between them cannot use one: what it needs is a seat in the bank,
    /// which the convention makes the callee's business to preserve.
    ///
    /// The bank is asked twice, the second time through
    /// [`Lowering::evict_banked`], which is the ladder
    /// [`Lowering::seat_across`] climbs for a value an LLVM instruction
    /// defines. Where both answer nothing this refuses instead of falling
    /// back to a scratch seat, because here a scratch seat is not a worse
    /// answer but a wrong one, and the sentence names the reason so a body
    /// refused for a seat can be told from one refused for a spelling.
    ///
    /// A frame slot is not the answer here that it is for a value
    /// [`Lowering::define`] seats. That one is written back by
    /// [`Lowering::flush`] once the whole selection is finished and read from
    /// its slot everywhere after; this one is written and read *inside* one
    /// selection, between two entries the same selection makes, and the
    /// frontend has one pending write and not two.
    fn take_saved(&mut self) -> Result<u8> {
        if let Some(register) = self.registers.take_banked(&self.guarded) {
            return Ok(register);
        }
        if let Some(register) = self.evict_banked()? {
            return Ok(register);
        }
        bail!(
            OutOfMemory,
            "this stands a value of its own across a record entry and the \
             bank holds no seat a callee preserves"
        )
    }

    /// Selects one floating negation.
    ///
    /// A quadruple is negated where it stands rather than by entering a
    /// record. Negation is the one floating operator that reads no bit but
    /// the sign and rounds nothing, so it is the same answer at every value
    /// including the NaNs, and the record `compiler_builtins` would be
    /// entered for spells exactly this. The sign of a quadruple carried as
    /// two halves is the high half's own top bit, which is the bit
    /// [`crate::consts::WIDE_FLOAT_MAGNITUDE`] leaves out, so it is
    /// complemented from that mask rather than named a second time.
    fn unary_float(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        if self.is_wide(instruction.get_type().try_into().ok()) {
            return self.wide_unary_float(instruction, order);
        }
        let mut temporary = Vec::new();
        let source = self.operand(instruction, 0, &mut temporary)?;
        if self.is_narrow(instruction.get_type().try_into().ok()) {
            let destination = self.define(instruction, order)?;
            self.body.binary_immediate(
                Opcode::Xbxor32S32,
                destination,
                source,
                crate::consts::NARROW_FLOAT_SIGN.cast_unsigned(),
            )?;
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let wide = self.width(instruction.get_type().try_into().ok())? > 32;
        let opcode = if wide { Opcode::Fneg64 } else { Opcode::Fneg32 };
        let destination = self.define(instruction, order)?;
        self.body.binary(opcode, destination, source)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Emits the negation of a quadruple float carried as two halves.
    ///
    /// The low half is the operand's own and the high half is that operand's
    /// with its sign bit turned over. Both halves are written, because an
    /// answer is a pair whether or not either half changed and a reader that
    /// found only one of them would read whatever the other register held.
    fn wide_unary_float(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let Some(held) =
            instruction.basic_operand(0).and_then(|operand| operand.value())
        else {
            bail!(Unsupported, "a negation names no operand");
        };
        let mut temporary = Vec::new();
        let spread = self.spread_value(held, &mut temporary)?;
        let [low, high] = halves(&spread)?;
        let mask = self.take()?;
        self.body.constant64(mask, crate::consts::WIDE_FLOAT_MAGNITUDE)?;
        self.body.binary(Opcode::XBnot64, mask, mask)?;
        let answer = self.define_spread(instruction, 2)?;
        let [answer_low, answer_high] = halves(&answer)?;
        self.body.binary(Opcode::Xmov, answer_low, low)?;
        self.body.packed(Opcode::XBxor64, answer_high, high, mask)?;
        self.registers.release(mask);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Whether one type is a float carried in the integer bank as its bits.
    ///
    /// The gate every floating path here asks before it names a floating
    /// opcode. PolyASM addresses its two register files with the same field
    /// and the opcode says which one is meant, so a step spelled `Fadd32` over
    /// a value living in the integer file reads the floating register that
    /// happens to be numbered the same and answers whatever sits there. That
    /// is the one wrong answer no shape assertion can see, because the shape
    /// is right and the file is not.
    #[inline]
    fn is_narrow(&self, ty: Option<BasicTypeEnum<'ctx>>) -> bool {
        matches!(
            ty,
            Some(BasicTypeEnum::FloatType(float))
                if crate::is_narrow_float(&float)
        )
    }

    /// The sign bit's place in a narrow float's own bits.
    ///
    /// The highest bit the value occupies, which is its width less one. The
    /// width is the one [`crate::consts::NARROW_FLOAT_BITS`] states and never
    /// a second statement of it.
    fn narrow_sign_shift() -> Result<u8> {
        match u8::try_from(crate::consts::NARROW_FLOAT_BITS.saturating_sub(1)) {
            Ok(shift) => Ok(shift),
            Err(_) => bail!(
                Unsupported,
                "a narrow float's sign sits past any shift PolyASM spells"
            ),
        }
    }

    /// Turns one narrow float's bits into a number ordered the way the float
    /// is.
    ///
    /// A float's bits are sign and magnitude, and a machine compares whole
    /// registers. Two positive floats compare correctly as integers,
    /// and two negative ones compare backwards, because a larger magnitude
    /// below zero is a smaller number. So the sign decides which of two
    /// things is done to the bits: a positive value takes its sign bit set,
    /// which lifts every positive above every negative, and a negative one
    /// takes every bit flipped, which both lifts it below every positive and
    /// reverses the order of the magnitudes among themselves. The two masks
    /// are the sign alone and the whole width, and the sign itself picks
    /// between them, so nothing here branches.
    ///
    /// The two zeroes are not settled by this: they carry different bits and
    /// the format says they are one number, so the caller hands this a value
    /// whose negative zero is the positive one.
    fn narrow_key(&mut self, keying: Keying) -> Result<()> {
        let Keying { held, into } = keying;
        self.body.packed_shift(
            Opcode::Xshr32UU6,
            into,
            held,
            Self::narrow_sign_shift()?,
        )?;
        self.body.binary_immediate(
            Opcode::Xmul32S32,
            into,
            into,
            crate::consts::NARROW_FLOAT_MAGNITUDE.cast_unsigned(),
        )?;
        self.body.binary_immediate(
            Opcode::Xbor32S32,
            into,
            into,
            crate::consts::NARROW_FLOAT_SIGN.cast_unsigned(),
        )?;
        self.body.packed(Opcode::XBxor32, into, held, into)
    }

    /// Selects one comparison between two floats the integer bank carries.
    ///
    /// PolyASM names no comparison at this width, and it needs none: an
    /// ordering between two floats is an ordering between two integers once
    /// the bits are read the way [`Lowering::narrow_key`] reads them, and
    /// every predicate LLVM spells is a disjunction of three questions with
    /// an optional negation over it. The three are whether either value is
    /// not a number, whether the two are equal, and whether the one named
    /// first stands below or above the other. Which of the two orderings is
    /// asked is decided by the predicate and answered by naming the keys the
    /// other way round, so only one is ever computed.
    ///
    /// Both are cut down to the float's own width first. The register is
    /// wider than the float and what sits above it belongs to whatever wrote
    /// the register, so a sign read out of an uncut register is somebody
    /// else's bit.
    ///
    /// A negative zero is made the positive one before anything is keyed. The
    /// format says the two are one number and their bits disagree, so a
    /// keying that kept them apart would answer that the negative one stands
    /// below the positive.
    ///
    /// Only the format this tree has a type for is spelled. A brain float is
    /// the same width and a different arrangement of it, and nothing here
    /// states where its exponent ends.
    fn compare_narrow_float(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        left: u8,
        right: u8,
        temporary: Vec<u8>,
    ) -> Result<()> {
        use ::inkwell::FloatPredicate;

        let Some(predicate) = instruction.get_fcmp_predicate() else {
            bail!(Unsupported, "a comparison names no predicate");
        };
        let (unordered, equal, ordering, negated) = match predicate {
            FloatPredicate::OEQ => (false, true, Ordering::Neither, false),
            FloatPredicate::OGT => (false, false, Ordering::Above, false),
            FloatPredicate::OGE => (false, true, Ordering::Above, false),
            FloatPredicate::OLT => (false, false, Ordering::Below, false),
            FloatPredicate::OLE => (false, true, Ordering::Below, false),
            FloatPredicate::ONE => (true, true, Ordering::Neither, true),
            FloatPredicate::ORD => (true, false, Ordering::Neither, true),
            FloatPredicate::UNO => (true, false, Ordering::Neither, false),
            FloatPredicate::UEQ => (true, true, Ordering::Neither, false),
            FloatPredicate::UGT => (true, false, Ordering::Above, false),
            FloatPredicate::UGE => (true, true, Ordering::Above, false),
            FloatPredicate::ULT => (true, false, Ordering::Below, false),
            FloatPredicate::ULE => (true, true, Ordering::Below, false),
            FloatPredicate::UNE => (false, true, Ordering::Neither, true),
            other => {
                bail!(Unsupported, "no PolyASM answers {other:?}")
            }
        };

        let mask = crate::consts::NARROW_FLOAT_BITS_MASK.cast_unsigned();
        let magnitude = crate::consts::NARROW_FLOAT_MAGNITUDE.cast_unsigned();
        let bits_left = self.take()?;
        let bits_right = self.take()?;
        let held = self.take()?;
        let other = self.take()?;
        let scratch = self.take()?;
        let apart = self.take()?;

        self.body.binary_immediate(
            Opcode::Xband32S32,
            bits_left,
            left,
            mask,
        )?;
        self.body.binary_immediate(
            Opcode::Xband32S32,
            bits_right,
            right,
            mask,
        )?;
        self.body.binary_immediate(
            Opcode::Xband32S32,
            held,
            bits_left,
            magnitude,
        )?;
        self.body.binary_immediate(
            Opcode::Xband32S32,
            other,
            bits_right,
            magnitude,
        )?;

        let nan = self.take()?;
        self.body.constant32(
            scratch,
            i32::from(crate::consts::HALF_FLOAT_INFINITE),
        )?;
        self.body.packed(Opcode::Xult32, nan, scratch, held)?;
        self.body.packed(Opcode::Xult32, apart, scratch, other)?;
        self.body.packed(Opcode::XBor32, nan, nan, apart)?;

        self.body.constant32(scratch, 0)?;
        self.body.packed(Opcode::Xult32, apart, scratch, held)?;
        self.body.binary_immediate(Opcode::Xmul32S32, apart, apart, mask)?;
        self.body.packed(Opcode::XBand32, bits_left, bits_left, apart)?;
        self.body.packed(Opcode::Xult32, apart, scratch, other)?;
        self.body.binary_immediate(Opcode::Xmul32S32, apart, apart, mask)?;
        self.body.packed(Opcode::XBand32, bits_right, bits_right, apart)?;

        self.body.packed(Opcode::Xeq32, scratch, bits_left, bits_right)?;
        self.narrow_key(Keying {
            held: bits_left,
            into: held,
        })?;
        self.narrow_key(Keying {
            held: bits_right,
            into: other,
        })?;
        self.registers.release(bits_right);
        self.registers.release(bits_left);
        match ordering {
            Ordering::Neither => {}
            Ordering::Below => {
                self.body.packed(Opcode::Xult32, apart, held, other)?;
            }
            Ordering::Above => {
                self.body.packed(Opcode::Xult32, apart, other, held)?;
            }
        }
        self.registers.release(other);

        self.body.binary_immediate(Opcode::Xbxor32S32, held, nan, 1)?;
        self.body.packed(Opcode::XBand32, scratch, scratch, held)?;
        if ordering != Ordering::Neither {
            self.body.packed(Opcode::XBand32, apart, apart, held)?;
        }
        self.registers.release(held);

        let destination = self.define(instruction, order)?;
        let mut written = false;
        for (wanted, register) in [
            (unordered, nan),
            (equal, scratch),
            (ordering != Ordering::Neither, apart),
        ] {
            if !wanted {
                continue;
            }
            if written {
                self.body.packed(
                    Opcode::XBor32,
                    destination,
                    destination,
                    register,
                )?;
                continue;
            }
            self.body.binary(Opcode::Xmov, destination, register)?;
            written = true;
        }
        if !written {
            bail!(Unsupported, "no PolyASM answers {predicate:?}");
        }
        if negated {
            self.body.binary_immediate(
                Opcode::Xbxor32S32,
                destination,
                destination,
                1,
            )?;
        }
        self.registers.release(apart);
        self.registers.release(scratch);
        self.registers.release(nan);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one floating comparison.
    ///
    /// PolyASM offers equality, inequality and the two ordered relations, and
    /// the rest are those with their operands the other way round. An
    /// unordered predicate is not one of them, because a comparison that
    /// answers true for a NaN is a different question.
    fn compare_float(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        use ::inkwell::FloatPredicate;

        let compared = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
            .map(|operand| operand.get_type());
        let held = compared.and_then(|ty| BasicTypeEnum::try_from(ty).ok());
        if let Some(BasicTypeEnum::FloatType(float)) = held
            && crate::is_wide_float(&float)
        {
            return self.compare_wide_float(instruction, order);
        }
        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = self.operand(instruction, 1, &mut temporary)?;
        if let Some(BasicTypeEnum::FloatType(float)) = held
            && crate::is_narrow_float(&float)
        {
            if !crate::is_half_float(&float) {
                bail!(
                    Unsupported,
                    "a float this tree states no format for is one no \
                     ordering here reads the bits of"
                );
            }
            return self.compare_narrow_float(
                instruction,
                order,
                left,
                right,
                temporary,
            );
        }
        let wide = self.width(compared)? > 32;
        let Some(predicate) = instruction.get_fcmp_predicate() else {
            bail!(Unsupported, "a comparison names no predicate");
        };
        let equal = if wide { Opcode::Feq64 } else { Opcode::Feq32 };
        let unequal = if wide { Opcode::Fneq64 } else { Opcode::Fneq32 };
        let below = if wide { Opcode::Flt64 } else { Opcode::Flt32 };
        let at_or_below = if wide {
            Opcode::Flteq64
        } else {
            Opcode::Flteq32
        };
        let plan = match predicate {
            FloatPredicate::OEQ => plan_of(Some((equal, false)), false, false),
            FloatPredicate::UNE => {
                plan_of(Some((unequal, false)), false, false)
            }
            FloatPredicate::OLT => plan_of(Some((below, false)), false, false),
            FloatPredicate::OLE => {
                plan_of(Some((at_or_below, false)), false, false)
            }
            FloatPredicate::OGT => plan_of(Some((below, true)), false, false),
            FloatPredicate::OGE => {
                plan_of(Some((at_or_below, true)), false, false)
            }
            FloatPredicate::UGT => {
                plan_of(Some((at_or_below, false)), false, true)
            }
            FloatPredicate::UGE => plan_of(Some((below, false)), false, true),
            FloatPredicate::ULT => {
                plan_of(Some((at_or_below, true)), false, true)
            }
            FloatPredicate::ULE => plan_of(Some((below, true)), false, true),
            FloatPredicate::UEQ => plan_of(Some((equal, false)), true, false),
            FloatPredicate::ONE => plan_of(Some((equal, false)), true, true),
            FloatPredicate::UNO => plan_of(None, true, false),
            FloatPredicate::ORD => plan_of(None, true, true),
            other => {
                bail!(Unsupported, "no PolyASM answers {other:?}")
            }
        };
        let unordered = if plan.unordered {
            let held = self.take()?;
            let other = self.take()?;
            self.body.ternary(unequal, held, left, left)?;
            self.body.ternary(unequal, other, right, right)?;
            self.body.packed(Opcode::XBor32, held, held, other)?;
            self.registers.release(other);
            Some(held)
        } else {
            None
        };
        let destination = self.define(instruction, order)?;
        match (plan.ordered, unordered) {
            (Some((opcode, swap)), None) => {
                let (first, second) =
                    if swap { (right, left) } else { (left, right) };
                self.body.ternary(opcode, destination, first, second)?;
            }
            (Some((opcode, swap)), Some(held)) => {
                let (first, second) =
                    if swap { (right, left) } else { (left, right) };
                self.body.ternary(opcode, destination, first, second)?;
                self.body.packed(
                    Opcode::XBor32,
                    destination,
                    destination,
                    held,
                )?;
            }
            (None, Some(held)) => {
                self.body.binary(Opcode::Xmov, destination, held)?;
            }
            (None, None) => {
                bail!(Unsupported, "no PolyASM answers {predicate:?}")
            }
        }
        if let Some(held) = unordered {
            self.registers.release(held);
        }
        if plan.negated {
            self.body.binary_immediate(
                Opcode::Xbxor32S32,
                destination,
                destination,
                1,
            )?;
        }
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one conversion between the integer and floating banks.
    fn retype(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let from = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
            .map(|operand| operand.get_type());
        if self.is_narrow(from.and_then(|ty| ty.try_into().ok()))
            || self.is_narrow(instruction.get_type().try_into().ok())
        {
            if let Some(symbol) = narrow_float_record(instruction) {
                return self.enter_record(instruction, order, symbol);
            }
            if let Some(signed) = half_from_integer(instruction) {
                return self.half_from_integer(instruction, order, signed);
            }
            if let Some(signed) = integer_from_half(instruction) {
                return self.integer_from_half(instruction, order, signed);
            }
            let spelled = from
                .map_or_else(|| String::from("nothing"), |ty| spelled_type(ty));
            bail!(
                Unsupported,
                "LLVM {:?} from {spelled} answers a float narrower than any \
                 PolyASM register, which is no step here and no record this \
                 tree names",
                instruction.get_opcode()
            );
        }
        if self.is_wide(from)
            || self.is_wide(instruction.get_type().try_into().ok())
        {
            let Some(symbol) = converting_record(instruction) else {
                let spelled = from.map_or_else(
                    || String::from("nothing"),
                    |ty| spelled_type(ty),
                );
                let answered = BasicTypeEnum::try_from(instruction.get_type())
                    .map_or_else(|_| String::from("nothing"), spelled_type);
                bail!(
                    Unsupported,
                    "LLVM {:?} from {spelled} to {answered} names an end no \
                     single PolyASM register holds, and no record of this \
                     tree converts between those two",
                    instruction.get_opcode()
                );
            };
            if let Some((bits, signed)) = converting_widening(instruction) {
                return self.enter_record_widened(
                    instruction,
                    order,
                    symbol,
                    bits,
                    signed,
                );
            }
            return self.enter_record(instruction, order, symbol);
        }
        let mut temporary = Vec::new();
        let source = self.operand(instruction, 0, &mut temporary)?;
        let narrow = self.width(from)?;
        let wide = self.width(instruction.get_type().try_into().ok())? > 32;
        let opcode = match (instruction.get_opcode(), wide, narrow) {
            (InstructionOpcode::FPExt, _, _) => Opcode::F64FromF32,
            (InstructionOpcode::FPTrunc, _, _) => Opcode::F32FromF64,
            (InstructionOpcode::SIToFP, false, 64) => Opcode::F32FromX64S,
            (InstructionOpcode::SIToFP, false, _) => Opcode::F32FromX32S,
            (InstructionOpcode::SIToFP, true, 64) => Opcode::F64FromX64S,
            (InstructionOpcode::SIToFP, true, _) => Opcode::F64FromX32S,
            (InstructionOpcode::UIToFP, false, 64) => Opcode::F32FromX64U,
            (InstructionOpcode::UIToFP, false, _) => Opcode::F32FromX32U,
            (InstructionOpcode::UIToFP, true, 64) => Opcode::F64FromX64U,
            (InstructionOpcode::UIToFP, true, _) => Opcode::F64FromX32U,
            (InstructionOpcode::FPToSI, _, 64) => {
                if wide {
                    Opcode::X64FromF64SSat
                } else {
                    Opcode::X32FromF64SSat
                }
            }
            (InstructionOpcode::FPToSI, _, _) => {
                if wide {
                    Opcode::X64FromF32SSat
                } else {
                    Opcode::X32FromF32SSat
                }
            }
            (InstructionOpcode::FPToUI, _, 64) => {
                if wide {
                    Opcode::X64FromF64USat
                } else {
                    Opcode::X32FromF64USat
                }
            }
            (InstructionOpcode::FPToUI, _, _) => {
                if wide {
                    Opcode::X64FromF32USat
                } else {
                    Opcode::X32FromF32USat
                }
            }
            (other, _, _) => {
                bail!(Unsupported, "LLVM {other:?} is no PolyASM conversion")
            }
        };
        let destination = self.define(instruction, order)?;
        self.body.binary(opcode, destination, source)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one conversion of an integer into a half, through a double.
    ///
    /// The image carries a record for every conversion between a half and a
    /// wider float and none at all between a half and an integer: the twelve
    /// names `__float…` and `__fix…` are spelled for single, double and
    /// quadruple precision and for no narrower float, which was read off the
    /// image's own symbols and not guessed. So this conversion is not one
    /// record but a step and a record: the integer becomes a double by the
    /// same row [`Lowering::retype`] names for every other integer widened
    /// into the floating file, and `__truncdfhf2` narrows that double to the
    /// half.
    ///
    /// Two roundings stand where the format names one, and they answer the
    /// same bits. A double keeps fifty-three significant bits and a half
    /// eleven, and a value rounded first to more than twice the target's
    /// significand plus two bits and then to the target lands where one
    /// rounding of the original would have: fifty-three stands well above the
    /// twenty-four that asks for.
    ///
    /// That argument was counted rather than trusted. Five hundred and
    /// sixty-two million integers were walked with the half taken both ways
    /// and held as bits, and none answered otherwise: the whole range that
    /// can answer a finite half walked entire, every integer of at most
    /// twenty-two significant bits at every place those bits sit in a word,
    /// and both ends of both signednesses entire
    /// (`benchmarks/progressing/agent-llvm-half-from-integer-rounding.sh`).
    /// A half's largest finite value is sixty-five thousand five hundred and
    /// four, so everything the walk leaves out is an infinity by either route
    /// and the walk covers every argument that is not.
    ///
    /// The double is placed as a floating argument and the half comes back as
    /// an integer one, because this frontend carries a half as the sixteen
    /// bits it is and a double in the file its own type names. That is the
    /// one thing the two ends of this do not share.
    ///
    /// The other end, [`Lowering::integer_from_half`], is judged at 38
    /// arguments against LLVM's own evaluator and agrees at every one. This
    /// end is not, and cannot be yet: the judgement steps its own side, and
    /// that interpreter walks no float-from-integer row at any width, so a run
    /// of it reaches a refusal that is not this lane's. What stands for it
    /// instead is the walk above and the standing guest, where `f16`'s parser,
    /// the one body this refusal stubbed, is stubbed no longer.
    fn half_from_integer(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        signed: bool,
    ) -> Result<()> {
        let (record, named) =
            self.record_named(crate::consts::DOUBLE_INTO_HALF)?;
        let from = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
            .map(|operand| operand.get_type());
        let opcode = match (signed, self.width(from)?) {
            (true, 64) => Opcode::F64FromX64S,
            (true, _) => Opcode::F64FromX32S,
            (false, 64) => Opcode::F64FromX64U,
            (false, _) => Opcode::F64FromX32U,
        };
        let mut temporary = Vec::new();
        let source = self.operand(instruction, 0, &mut temporary)?;
        let widened = self.take()?;
        self.body.binary(opcode, widened, source)?;
        self.place_registers(record, named.as_str(), &[widened], &[true])?;
        self.registers.release(widened);
        self.discard(temporary);
        self.expire(instruction, order);
        self.answer_record(instruction, order, crate::consts::DOUBLE_INTO_HALF)
    }

    /// Selects one conversion of a half into an integer, through a double.
    ///
    /// The other end of [`Lowering::half_from_integer`], and the same reason
    /// stands behind it. Here the two roundings question does not arise at
    /// all: `__extendhfdf2` is exact, because every half is a double, so the
    /// only rounding in this is the truncation towards zero the integer row
    /// makes, and it reads exactly the value the half named.
    ///
    /// The record is entered before the answer's own register is taken, which
    /// is the order every entering here keeps: what a selection borrows after
    /// a call it borrows out of a file the call has already been over.
    fn integer_from_half(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        signed: bool,
    ) -> Result<()> {
        let (record, named) =
            self.record_named(crate::consts::HALF_INTO_DOUBLE)?;
        let wide = self.width(instruction.get_type().try_into().ok())? > 32;
        let opcode = match (signed, wide) {
            (true, true) => Opcode::X64FromF64SSat,
            (true, false) => Opcode::X32FromF64SSat,
            (false, true) => Opcode::X64FromF64USat,
            (false, false) => Opcode::X32FromF64USat,
        };
        let mut temporary = Vec::new();
        let source = self.operand(instruction, 0, &mut temporary)?;
        self.place_registers(record, named.as_str(), &[source], &[false])?;
        self.discard(temporary);
        self.expire(instruction, order);
        let widened = self.take()?;
        self.read_answer(&[widened], &[true])?;
        let destination = self.define(instruction, order)?;
        self.body.binary(opcode, destination, widened)?;
        self.registers.release(widened);
        Ok(())
    }

    /// Whether one type is held as a pair of sixty-four bit halves.
    #[inline]
    fn is_wide(&self, ty: Option<BasicTypeEnum<'ctx>>) -> bool {
        match ty {
            Some(BasicTypeEnum::IntType(integer)) => {
                integer.get_bit_width() > 64
            }
            Some(BasicTypeEnum::FloatType(float)) => {
                crate::is_wide_float(&float)
            }
            _ => false,
        }
    }

    /// Whether one type is held as four sixty-four bit halves.
    ///
    /// The wider question [`Self::is_wide`] cannot answer. A broad integer
    /// answers both, because it is wider than one register and so every pair
    /// path would take it; asking this first is what keeps a value of four
    /// halves out of a selection that would read two of them and call that the
    /// value.
    ///
    /// Broad and never quad: a quad in this frontend is the hundred and
    /// twenty-eight bit float, which is a pair.
    #[inline]
    fn is_broad(&self, ty: Option<BasicTypeEnum<'ctx>>) -> bool {
        matches!(
            ty,
            Some(BasicTypeEnum::IntType(integer))
                if integer
                    .get_bit_width()
                    .div_ceil(crate::consts::WIDE_HALF_BITS)
                    == crate::consts::BROAD_HALVES
        )
    }

    /// Whether one instruction names a broad integer, as its answer or as an
    /// operand.
    ///
    /// Asked of the operands as well as the answer for the reason
    /// [`Self::touches_vector`] asks of both: a truncation out of four halves
    /// answers a pair, and a gate reading only the answer would hand it to
    /// the pair selection, which would read the first two halves of four and
    /// answer them as the whole value.
    fn touches_broad(&self, instruction: InstructionValue<'ctx>) -> bool {
        if self.is_broad(instruction.get_type().try_into().ok()) {
            return true;
        }
        (0..instruction.get_num_operands()).any(|index| {
            instruction
                .basic_operand(index)
                .and_then(|operand| operand.value())
                .is_some_and(|value| self.is_broad(Some(value.get_type())))
        })
    }

    /// Selects one arithmetic instruction over a pair of halves.
    ///
    /// Addition and subtraction are one instruction because the ISA
    /// carries the carry between halves. The bitwise operations are two, one
    /// per half. Everything else would have to be synthesised, and none of it
    /// is built until a guest is measured needing it.
    ///
    /// A wide product is the school multiplication of the halves with
    /// everything above the hundred and twenty-eighth bit dropped: the low
    /// halves give the low answer and the carry out of it, and the two cross
    /// products give the rest. The fourth partial product lands entirely above
    /// the width and is not computed at all.
    ///
    /// Every partial lands in a register of its own and the answer is moved in
    /// at the end, because the answer's halves are not known to be distinct
    /// from the operands' and a sequence that writes them early reads what
    /// it replaces.
    fn wide_arithmetic(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let opcode = instruction.get_opcode();
        let Some(first) =
            instruction.basic_operand(0).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a wide operation names no operand");
        };
        let Some(second) =
            instruction.basic_operand(1).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a wide operation names one operand");
        };
        let mut temporary = Vec::new();
        let left = self.spread_value(first, &mut temporary)?;
        let right = self.spread_value(second, &mut temporary)?;
        let [low, high] = halves(&left)?;
        let [other_low, other_high] = halves(&right)?;
        let held = self.define_spread(instruction, 2)?;
        let [answer_low, answer_high] = halves(&held)?;
        let guarded = self.holding(&[
            low,
            high,
            other_low,
            other_high,
            answer_low,
            answer_high,
        ]);
        match opcode {
            InstructionOpcode::Add | InstructionOpcode::Sub => {
                let wide = if opcode == InstructionOpcode::Add {
                    Opcode::Xadd128
                } else {
                    Opcode::Xsub128
                };
                self.body.senary(
                    wide,
                    [answer_low, answer_high, low, high, other_low, other_high],
                )?;
            }
            InstructionOpcode::Mul => {
                let held_low = self.take()?;
                let held_high = self.take()?;
                let cross = self.take()?;
                self.pair_product(
                    [held_low, held_high],
                    [low, high],
                    [other_low, other_high],
                    cross,
                )?;
                self.body.binary(Opcode::Xmov, answer_low, held_low)?;
                self.body.binary(Opcode::Xmov, answer_high, held_high)?;
                self.registers.release(cross);
                self.registers.release(held_high);
                self.registers.release(held_low);
            }
            InstructionOpcode::Shl => {
                self.wide_shift(
                    [low, high],
                    [other_low, other_high],
                    [answer_low, answer_high],
                )?;
            }
            InstructionOpcode::LShr | InstructionOpcode::AShr => {
                self.wide_shift_right(
                    opcode == InstructionOpcode::AShr,
                    [low, high],
                    [other_low, other_high],
                    [answer_low, answer_high],
                )?;
            }
            InstructionOpcode::And
            | InstructionOpcode::Or
            | InstructionOpcode::Xor => {
                let half = match opcode {
                    InstructionOpcode::And => Opcode::XBand64,
                    InstructionOpcode::Or => Opcode::XBor64,
                    InstructionOpcode::Xor => Opcode::XBxor64,
                    other => bail!(
                        Unsupported,
                        "LLVM {other:?} is no bitwise step over halves"
                    ),
                };
                let (into, moves) = self.unspoiled(
                    &[answer_low, answer_high],
                    &[&[low, other_low], &[high, other_high]],
                )?;
                let (Some(into_low), Some(into_high)) =
                    (into.first().copied(), into.get(1).copied())
                else {
                    bail!(Unsupported, "a wide value is not two halves");
                };
                self.body.packed(half, into_low, low, other_low)?;
                self.body.packed(half, into_high, high, other_high)?;
                self.unspoil(moves)?;
            }
            other => {
                bail!(Unsupported, "no PolyASM pair answers {other:?}")
            }
        }
        self.unhold(guarded);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one byte reversal of a pair of halves.
    ///
    /// Reversing the bytes of a value two registers wide is reversing each
    /// half and exchanging the two, because the byte that stood lowest has to
    /// end highest and the half it sits in changes with it.
    ///
    /// The image does carry `__bswapti2`, and this does not enter it. That
    /// record's own body is this same reversal, so a lowering that entered it
    /// would leave the record answerable only by itself: the record refused,
    /// and every guest reversal entering a refusal. Spelled here it is two
    /// steps at each use and `__bswapti2` lowers with everything else.
    ///
    /// Both reversals land in working registers before either answer half is
    /// written, because the answer's halves are not known to be distinct from
    /// the operand's and writing one early would reverse a half already
    /// replaced.
    ///
    /// The operand and the answer are both held against eviction for the
    /// length of this. Two working registers are taken after the answer has
    /// been entered in the aggregate map, and a take is where an eviction
    /// happens: the answer would be written to the frame out of registers
    /// nothing has reversed yet, and the reading afterwards would load that
    /// slot. It is the shape [`Self::guard`] is for, met here rather than
    /// waited for.
    fn wide_bswap(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let Some(operand) =
            instruction.basic_operand(0).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a byte reversal names no operand");
        };
        let mut temporary = Vec::new();
        let source = self.spread_value(operand, &mut temporary)?;
        let [low, high] = halves(&source)?;
        let guarded = self.holding(&source);
        let held = self.define_spread(instruction, 2)?;
        self.guard(&held);
        let [answer_low, answer_high] = halves(&held)?;
        let reversed_low = self.take()?;
        let reversed_high = self.take()?;
        self.body.binary(Opcode::Bswap64, reversed_low, high)?;
        self.body.binary(Opcode::Bswap64, reversed_high, low)?;
        self.body.binary(Opcode::Xmov, answer_low, reversed_low)?;
        self.body.binary(Opcode::Xmov, answer_high, reversed_high)?;
        self.registers.release(reversed_low);
        self.registers.release(reversed_high);
        self.unhold(guarded);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Emits the unsigned comparison of two pairs into one register.
    ///
    /// A pair stands below another when its high half does, or when the two
    /// high halves are the same and its low half does. PolyASM compares one
    /// register against one, so this is the whole of what a wide unsigned
    /// comparison is, and it is written once because the carry out of a wide
    /// sum, the borrow out of a wide difference and both unsigned saturations
    /// are all this same question asked of different pairs.
    ///
    /// The answering register is never one of the four read, because it is
    /// taken after all four are held and the first step writes it.
    fn wide_below(
        &mut self,
        flag: u8,
        left: [u8; 2],
        right: [u8; 2],
    ) -> Result<()> {
        let [low, high] = left;
        let [other_low, other_high] = right;
        let same = self.take()?;
        let under = self.take()?;
        self.body.packed(Opcode::Xult64, flag, high, other_high)?;
        self.body.packed(Opcode::Xeq64, same, high, other_high)?;
        self.body.packed(Opcode::Xult64, under, low, other_low)?;
        self.body.packed(Opcode::XBand64, same, same, under)?;
        self.body.packed(Opcode::XBor64, flag, flag, same)?;
        self.registers.release(under);
        self.registers.release(same);
        Ok(())
    }

    /// Selects one arithmetic intrinsic answering a pair and a flag.
    ///
    /// The value is one step, because the ISA carries the carry between the
    /// halves itself. What the narrow selection reads out of that step's
    /// flags this has to ask for separately, and the question is the same one
    /// at either width: an unsigned sum overflowed when it stands below the
    /// operand it was made from, and an unsigned difference when the
    /// subtrahend stood above the minuend. Both are [`Self::wide_below`].
    ///
    /// A signed overflow is decided by three sign bits and a pair keeps its
    /// sign in the high half alone, so the signed forms are the narrow
    /// conjunction read of the high halves and nothing else: the low halves
    /// say nothing about it and are not consulted.
    ///
    /// A wide product asks for the whole two hundred and fifty-six bit
    /// product, because its overflow is whether anything stands above the low
    /// pair. That whole product is four `Xwidemul64U` steps over the four
    /// pairings of the halves and a carry walked up through them, which is
    /// [`Self::wide_product`], and it is straight-line code rather than a
    /// record: `__muloti4` is the nearest the image carries and it answers its
    /// flag through a frame slot a caller places, which is not the convention
    /// a pair-answering record is entered under here.
    ///
    /// The signed product is the unsigned one corrected in its high pair
    /// alone. A pair read as signed is the same bits less two to the hundred
    /// and twenty-eighth for each operand whose top bit stands, so the signed
    /// product is the unsigned product less that much of the *other* operand
    /// shifted a pair up, and the term in two to the two hundred and
    /// fifty-sixth falls off the width. So each correction is one masked pair
    /// subtracted from the high pair, and the low pair is the same bits
    /// whichever way the operands are read.
    ///
    /// The flag is then one question at either signedness: whether the high
    /// pair is the low pair's sign carried up. Signed, that sign is the low
    /// pair's top bit spread over a word; unsigned, it is nothing, and the
    /// question becomes whether the high pair is empty. One spelling answers
    /// both because the only difference between them is what stands in that
    /// register.
    ///
    /// Judged at 78 arguments over the six bodies of
    /// `tests/fixtures/pair-product-overflow.ll`, every one of which answers
    /// what LLVM's own evaluator answers, and on the standing guest, where the
    /// three bodies this refusal used to stub — a rounding by a duration and
    /// the two `NonZero` parsers of a pair — are stubbed no longer.
    fn wide_overflowing(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        stem: &str,
    ) -> Result<bool> {
        let Some(first) =
            instruction.basic_operand(0).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a wide {stem} names no operand");
        };
        let Some(second) =
            instruction.basic_operand(1).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a wide {stem} names one operand");
        };
        let mut temporary = Vec::new();
        let left = self.spread_value(first, &mut temporary)?;
        let right = self.spread_value(second, &mut temporary)?;
        let [low, high] = halves(&left)?;
        let [other_low, other_high] = halves(&right)?;
        let value_low = self.take()?;
        let value_high = self.take()?;
        let flag = self.take()?;
        let adding = matches!(stem, "uadd" | "sadd");
        let arithmetic = if adding {
            Opcode::Xadd128
        } else {
            Opcode::Xsub128
        };
        match stem {
            "uadd" | "usub" => {
                self.body.senary(
                    arithmetic,
                    [
                        value_low, value_high, low, high, other_low,
                        other_high,
                    ],
                )?;
                let (below, above) = if adding {
                    ([value_low, value_high], [low, high])
                } else {
                    ([low, high], [other_low, other_high])
                };
                self.wide_below(flag, below, above)?;
            }
            "sadd" | "ssub" => {
                let held = self.take()?;
                let other = self.take()?;
                self.body.senary(
                    arithmetic,
                    [
                        value_low, value_high, low, high, other_low,
                        other_high,
                    ],
                )?;
                let (first_sign, second_sign) = if adding {
                    (other_high, value_high)
                } else {
                    (other_high, high)
                };
                self.body.packed(Opcode::XBxor64, held, high, value_high)?;
                self.body.packed(
                    Opcode::XBxor64,
                    other,
                    first_sign,
                    second_sign,
                )?;
                self.body.packed(Opcode::XBand64, held, held, other)?;
                self.body.packed_shift(
                    Opcode::Xshr64UU6,
                    flag,
                    held,
                    crate::consts::WIDE_SIGN_SHIFT,
                )?;
                self.registers.release(other);
                self.registers.release(held);
            }
            "umul" | "smul" => {
                let signed = stem == "smul";
                let above_low = self.take()?;
                let above_high = self.take()?;
                let held = self.take()?;
                let other = self.take()?;
                self.wide_product(
                    [value_low, value_high, above_low, above_high],
                    [low, high],
                    [other_low, other_high],
                    [held, other],
                )?;
                if signed {
                    self.wide_signed_product(
                        [above_low, above_high],
                        [low, high],
                        [other_low, other_high],
                        [held, other],
                    )?;
                    self.body.packed_shift(
                        Opcode::Xshr64SU6,
                        held,
                        value_high,
                        crate::consts::WIDE_SIGN_SHIFT,
                    )?;
                } else {
                    self.body.constant32(held, 0)?;
                }
                self.body.packed(
                    Opcode::XBxor64,
                    above_low,
                    above_low,
                    held,
                )?;
                self.body.packed(
                    Opcode::XBxor64,
                    above_high,
                    above_high,
                    held,
                )?;
                self.body.packed(
                    Opcode::XBor64,
                    above_low,
                    above_low,
                    above_high,
                )?;
                self.body.constant32(held, 0)?;
                self.body.packed(Opcode::Xneq64, flag, above_low, held)?;
                self.registers.release(other);
                self.registers.release(held);
                self.registers.release(above_high);
                self.registers.release(above_low);
            }
            _ => {
                self.registers.release(flag);
                self.registers.release(value_high);
                self.registers.release(value_low);
                self.discard(temporary);
                bail!(
                    Unsupported,
                    "a wide {stem} names an overflow this selection does not \
                     read"
                )
            }
        }
        self.aggregates
            .insert(key_value(instruction), vec![value_low, value_high, flag]);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Writes the whole unsigned product of two pairs, four halves of it.
    ///
    /// [`Lowering::wide_arithmetic`] multiplies two pairs and keeps the low
    /// pair, and it drops the fourth partial product because that one lands
    /// entirely above the width it answers. Here nothing is dropped: the
    /// question the flag asks is exactly what stands in the halves that one
    /// dropped, so all four pairings of the halves are taken and the carry is
    /// walked all the way up.
    ///
    /// `Xwidemul64U` is what makes each pairing one step instead of two. It
    /// answers a half's product in two registers, low first, so the partial
    /// products arrive already split at the place the accumulation needs them
    /// split.
    ///
    /// Every carry is read the same way, as the sum standing below the term
    /// last added to it, which is the one thing an unsigned addition of a word
    /// can say about having left the width. Nothing here can carry past the
    /// fourth half: the largest product of two pairs is short of two to the
    /// two hundred and fifty-sixth, so the last accumulation is exact and
    /// needs no carry read of its own.
    ///
    /// The first write of the third half is a sum rather than an accumulation
    /// because nothing has reached it yet, and it cannot leave the width: the
    /// high half of a product of two words stands at most two below every bit
    /// set, so one carry added to it still fits.
    fn wide_product(
        &mut self,
        answer: [u8; 4],
        left: [u8; 2],
        right: [u8; 2],
        scratch: [u8; 2],
    ) -> Result<()> {
        let [first, second, third, fourth] = answer;
        let [low, high] = left;
        let [other_low, other_high] = right;
        let [held, other] = scratch;
        self.body
            .quaternary(Opcode::Xwidemul64U, first, second, low, other_low)?;
        self.body.constant32(fourth, 0)?;
        self.body
            .quaternary(Opcode::Xwidemul64U, held, other, low, other_high)?;
        self.body.packed(Opcode::Xadd64, second, second, held)?;
        self.body.packed(Opcode::Xult64, held, second, held)?;
        self.body.packed(Opcode::Xadd64, third, other, held)?;
        self.body
            .quaternary(Opcode::Xwidemul64U, held, other, high, other_low)?;
        self.body.packed(Opcode::Xadd64, second, second, held)?;
        self.body.packed(Opcode::Xult64, held, second, held)?;
        self.body.packed(Opcode::Xadd64, third, third, held)?;
        self.body.packed(Opcode::Xult64, held, third, held)?;
        self.body.packed(Opcode::Xadd64, fourth, fourth, held)?;
        self.body.packed(Opcode::Xadd64, third, third, other)?;
        self.body.packed(Opcode::Xult64, held, third, other)?;
        self.body.packed(Opcode::Xadd64, fourth, fourth, held)?;
        self.body
            .quaternary(Opcode::Xwidemul64U, held, other, high, other_high)?;
        self.body.packed(Opcode::Xadd64, third, third, held)?;
        self.body.packed(Opcode::Xult64, held, third, held)?;
        self.body.packed(Opcode::Xadd64, fourth, fourth, held)?;
        self.body.packed(Opcode::Xadd64, fourth, fourth, other)?;
        Ok(())
    }

    /// Turns the high pair of an unsigned product into the signed one's.
    ///
    /// A pair read as signed is the same bits less two to the hundred and
    /// twenty-eighth wherever its top bit stands, so the signed product of two
    /// pairs is the unsigned product less that much of each operand taken
    /// against the other's sign, and the term where both signs stand lands at
    /// two to the two hundred and fifty-sixth and falls off the width
    /// altogether. So the whole correction is two pairs subtracted from the
    /// high pair, and the low pair is untouched — a pair's low half of a
    /// product is the same bits whichever way the operands are read.
    ///
    /// Each subtrahend is the other operand masked by a sign spread over a
    /// word, so no branch decides whether a correction happens: the mask is
    /// every bit or none, and subtracting nothing is the same step as
    /// subtracting something.
    fn wide_signed_product(
        &mut self,
        above: [u8; 2],
        left: [u8; 2],
        right: [u8; 2],
        scratch: [u8; 2],
    ) -> Result<()> {
        let [above_low, above_high] = above;
        let [held, other] = scratch;
        for ([_, sign], [subtrahend_low, subtrahend_high]) in
            [(left, right), (right, left)]
        {
            self.body.packed_shift(
                Opcode::Xshr64SU6,
                held,
                sign,
                crate::consts::WIDE_SIGN_SHIFT,
            )?;
            self.body.packed(Opcode::XBand64, other, subtrahend_low, held)?;
            self.body.packed(Opcode::XBand64, held, subtrahend_high, held)?;
            self.body.senary(
                Opcode::Xsub128,
                [above_low, above_high, above_low, above_high, other, held],
            )?;
        }
        Ok(())
    }

    /// Selects one unsigned saturating sum or difference of two pairs.
    ///
    /// What the format means by saturating is which value stands in for the
    /// one outside the range, and for the unsigned pair those are the two
    /// ends the type itself names: a sum that carried out answers every bit
    /// set, and a difference that borrowed answers nothing set. Neither end
    /// is written here as a number; both are asked of `u64`, and both halves
    /// take the same one because every bit of the answer is the same bit at
    /// either end.
    ///
    /// The test is [`Self::wide_below`] both times, asked of the sum against
    /// the operand it was made from when adding and of the minuend against
    /// the subtrahend when subtracting.
    fn wide_unsigned_saturating(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        stem: &str,
    ) -> Result<bool> {
        let Some(first) =
            instruction.basic_operand(0).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a wide saturating {stem} names no operand");
        };
        let Some(second) =
            instruction.basic_operand(1).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a wide saturating {stem} names one operand");
        };
        let mut temporary = Vec::new();
        let left = self.spread_value(first, &mut temporary)?;
        let right = self.spread_value(second, &mut temporary)?;
        let [low, high] = halves(&left)?;
        let [other_low, other_high] = halves(&right)?;
        let subtracting = stem == "usub";
        let raw_low = self.take()?;
        let raw_high = self.take()?;
        let flag = self.take()?;
        let bound = self.take()?;
        self.body.senary(
            if subtracting {
                Opcode::Xsub128
            } else {
                Opcode::Xadd128
            },
            [raw_low, raw_high, low, high, other_low, other_high],
        )?;
        let (below, above) = if subtracting {
            ([low, high], [other_low, other_high])
        } else {
            ([raw_low, raw_high], [low, high])
        };
        self.wide_below(flag, below, above)?;
        let limit = if subtracting { u64::MIN } else { u64::MAX };
        self.body.constant64(bound, limit.cast_signed())?;
        let held = self.define_spread(instruction, 2)?;
        let [answer_low, answer_high] = halves(&held)?;
        self.choose(Opcode::XSelect64, answer_low, flag, bound, raw_low)?;
        self.choose(Opcode::XSelect64, answer_high, flag, bound, raw_high)?;
        self.registers.release(bound);
        self.registers.release(flag);
        self.registers.release(raw_high);
        self.registers.release(raw_low);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects `llvm.sadd.sat` and `llvm.ssub.sat` over a pair of halves.
    ///
    /// The signed half of what [`Lowering::wide_unsigned_saturating`] answers,
    /// and it stood nowhere: the arm answering the two signed forms read its
    /// operand's width before asking whether the operand was a pair, which is
    /// the same reading the four choice intrinsics made one arm over, so a
    /// pair fell past the open-coding and was left as a call to a record no
    /// sysroot carries. `tests/fixtures/signs-and-limits.ll` stood refused at
    /// all twenty-four of its arguments over four bodies saying so.
    ///
    /// A signed sum overflows when the two operands share a sign the answer
    /// does not, and a signed difference overflows when the operands differ in
    /// sign and the answer takes the subtrahend's. Both are one conjunction
    /// whose sign bit is the whole test, which is [`Lowering::signed_saturating`]'s
    /// reading, and at this width every register it names is a high half: a
    /// pair's sign is its high half's own and a low half carries none. So the
    /// pair's own addition writes the answer and the test above it is three
    /// steps over two registers rather than over four.
    ///
    /// What it saturates to is the pair either end of the signed range, and
    /// the two are one register apart from each other rather than two
    /// constants. The high half is the largest signed word turned over by the
    /// left operand's sign, exactly as at a word; the low half is that same
    /// sign complemented, which is every bit where the answer is the largest
    /// pair and nothing where it is the smallest. Naming a second constant
    /// there would be a second place for the two ends to disagree about which
    /// end they are.
    fn wide_signed_saturating(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        stem: &str,
    ) -> Result<bool> {
        let Some(first) =
            instruction.basic_operand(0).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a wide saturating {stem} names no operand");
        };
        let Some(second) =
            instruction.basic_operand(1).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a wide saturating {stem} names one operand");
        };
        let mut temporary = Vec::new();
        let left = self.spread_value(first, &mut temporary)?;
        let right = self.spread_value(second, &mut temporary)?;
        let [low, high] = halves(&left)?;
        let [other_low, other_high] = halves(&right)?;
        let adding = stem == "sadd";
        let raw_low = self.take()?;
        let raw_high = self.take()?;
        let flag = self.take()?;
        let held = self.take()?;
        let bound_low = self.take()?;
        let bound_high = self.take()?;
        self.body.senary(
            if adding {
                Opcode::Xadd128
            } else {
                Opcode::Xsub128
            },
            [raw_low, raw_high, low, high, other_low, other_high],
        )?;
        self.body.packed(Opcode::XBxor64, flag, high, raw_high)?;
        let (against, beside) = if adding {
            (other_high, raw_high)
        } else {
            (other_high, high)
        };
        self.body.packed(Opcode::XBxor64, held, against, beside)?;
        self.body.packed(Opcode::XBand64, flag, flag, held)?;
        self.body.packed_shift(
            Opcode::Xshr64UU6,
            flag,
            flag,
            crate::consts::WIDE_SIGN_SHIFT,
        )?;
        self.body.packed_shift(
            Opcode::Xshr64SU6,
            held,
            high,
            crate::consts::WIDE_SIGN_SHIFT,
        )?;
        self.body
            .constant64(bound_high, crate::consts::WIDE_SIGNED_LIMIT)?;
        self.body
            .packed(Opcode::XBxor64, bound_high, held, bound_high)?;
        self.body.binary(Opcode::XBnot64, bound_low, held)?;
        let answer = self.define_spread(instruction, 2)?;
        let [answer_low, answer_high] = halves(&answer)?;
        self.choose(Opcode::XSelect64, answer_low, flag, bound_low, raw_low)?;
        self.choose(
            Opcode::XSelect64,
            answer_high,
            flag,
            bound_high,
            raw_high,
        )?;
        self.registers.release(bound_high);
        self.registers.release(bound_low);
        self.registers.release(held);
        self.registers.release(flag);
        self.registers.release(raw_high);
        self.registers.release(raw_low);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects one division of a pair by entering the body that divides.
    ///
    /// PolyASM's divide names one register on each side and a pair is two, so
    /// nothing here spells this. The long division it needs is already in
    /// every image: the sysroot's `compiler_builtins` is compiled for the
    /// guest and defines the four records every other target divides a pair
    /// through, so this places the two pairs where the convention says an
    /// argument goes, enters the record, and reads the answer's halves back
    /// out of the first two. Spelling the division here instead would put a
    /// hundred and twenty-eight iterations of it at every place a guest
    /// divides, to answer what one record already answers.
    ///
    /// The record is refused by name when the image carries none, which is a
    /// guest built without those builtins and not a division this cannot
    /// express. What zero divides into is whatever that body answers: LLVM
    /// calls the quotient poison there, and every value refines poison.
    fn wide_divide(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let Some(symbol) = dividing_record(instruction.get_opcode()) else {
            bail!(Unsupported, "no record divides a pair this way");
        };
        self.enter_record(instruction, order, symbol)
    }

    /// Selects one operator by entering the record that answers it.
    ///
    /// An operator LLVM spells inline and PolyASM has no step for is a call,
    /// and the calls this makes are the ones every other soft-float and
    /// soft-integer target makes: a body already compiled into the image
    /// under the name the whole toolchain reaches it by. So the operands are
    /// placed where the convention says an argument goes, the record is
    /// entered, and the answer's registers are read back out of the first
    /// places. One reading of the convention serves every such operator,
    /// which is why a pair's division, a half's arithmetic and a half's two
    /// conversions all arrive here rather than each writing the placement out
    /// again and being able to disagree about it.
    ///
    /// The record is refused by its own name when the image carries none.
    /// That is a guest built without those builtins, and not an operator this
    /// cannot express, and the two read differently only if the refusal says
    /// which name was looked for.
    ///
    /// An answer of one register is defined the way every other single-
    /// register answer is, and only an answer of several is registered as a
    /// spread. A spread of one is found by everything that reads a value as
    /// fields and by nothing that reads it as a register, so a half's product
    /// published that way reached its next reader as a value with no register
    /// at all.
    ///
    /// Each argument goes to the file its own type names, and not to the
    /// integer file because the first record reached this way took two halves
    /// and a half is carried there. A record narrowing a double takes a
    /// double, and PolyASM addresses the two files with the same field, so a
    /// double placed as an integer names the integer register of that number
    /// and hands the record whatever sits in it.
    fn enter_record(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        symbol: &str,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        self.place_record(instruction, symbol, &mut temporary)?;
        self.discard(temporary);
        self.expire(instruction, order);
        self.answer_record(instruction, order, symbol)
    }

    /// Defines what a record answered out of the places the convention names.
    ///
    /// The half of [`Lowering::enter_record`] that says nothing about what
    /// went in. It is its own step because a record entered with a widened
    /// operand reads its answer exactly as one entered with the instruction's
    /// own operands does, and two readings of one convention are two
    /// opinions about where an answer sits.
    fn answer_record(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        symbol: &str,
    ) -> Result<()> {
        let answering = BasicTypeEnum::try_from(instruction.get_type())
            .ok()
            .and_then(|ty| self.spread_fields(ty))
            .unwrap_or_default();
        if answering.is_empty() {
            bail!(
                Unsupported,
                "no PolyASM register holds what {symbol} answers"
            );
        }
        let held = match answering.len() {
            1 => vec![self.define(instruction, order)?],
            count => self.define_spread(instruction, count)?,
        };
        let banks: Vec<bool> =
            answering.iter().map(|(_, held)| *held).collect();
        self.read_answer(&held, &banks)
    }

    /// Enters one record with its integer operand widened to the narrowest
    /// width the convention names.
    ///
    /// [`Lowering::place_record`] places an instruction's own operands, which
    /// is every entering but this one. A register holding an integer narrower
    /// than a word says nothing at all about the bits above the integer's own,
    /// and the record reads a whole word, so what a record entered with such
    /// an operand reads as the operand's high half is whatever last wrote the
    /// register. The widening is therefore not an improvement on the entering,
    /// it is the entering: without it there is no argument to place.
    ///
    /// The spelling is the shift pair [`Lowering::convert`] writes for the
    /// same question, at the operand's own declared width, so every width
    /// below a word reaches the record by one spelling and none needs a case
    /// of its own.
    ///
    /// The pair is what carries the answer and not a tidiness. Shifting by
    /// nothing instead — the same two steps at an amount of zero, which is the
    /// register moved whole — was measured against `tests/against_lli.rs` and
    /// answered `quad_from_unsigned_byte_low` and
    /// `quad_from_unsigned_halfword_low` at the argument of all ones with the
    /// record's function of minus one where `lli` answers its function of two
    /// hundred and fifty-five. A byte cut out of a word leaves the bits above
    /// it standing, so the register a narrow operand sits in is the whole
    /// word until this writes over it.
    fn enter_record_widened(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        symbol: &str,
        bits: u32,
        signed: bool,
    ) -> Result<()> {
        let Some(amount) = u64::BITS
            .checked_sub(bits)
            .and_then(|amount| u8::try_from(amount).ok())
        else {
            bail!(
                Unsupported,
                "an integer of {bits} bits is widened by a shift no register \
                 answers"
            );
        };
        let (record, named) = self.record_named(symbol)?;
        let mut temporary = Vec::new();
        let source = self.operand(instruction, 0, &mut temporary)?;
        let widened = self.take()?;
        self.body
            .packed_shift(Opcode::Xshl64U6, widened, source, amount)?;
        let closing = if signed {
            Opcode::Xshr64SU6
        } else {
            Opcode::Xshr64UU6
        };
        self.body.packed_shift(closing, widened, widened, amount)?;
        self.place_registers(record, named.as_str(), &[widened], &[false])?;
        self.registers.release(widened);
        self.discard(temporary);
        self.expire(instruction, order);
        self.answer_record(instruction, order, symbol)
    }

    /// Reads what a record left in the places the convention names.
    ///
    /// One reading, so a comparison of quadruples and every other entering
    /// cannot come to different opinions about where a record leaves its
    /// answer or which file it leaves it in.
    fn read_answer(&mut self, held: &[u8], banks: &[bool]) -> Result<()> {
        for (index, register) in held.iter().enumerate() {
            let float = banks.get(index).copied().unwrap_or(false);
            self.shift(*register, u8::from_usize_or_max(index), float)?;
        }
        Ok(())
    }

    /// Selects one comparison of two quadruple floats.
    ///
    /// A quadruple occupies no floating register, so no floating comparison
    /// reads one: how the two stand is a record's answer, and that answer is
    /// a whole number whose sign and whose being zero carry the ordering.
    /// So this is one entering and one integer comparison of what came back
    /// against nothing, and which record and which comparison is
    /// [`quad_ordering`]'s single reading.
    ///
    /// The record's answer is read out of the place the convention names
    /// before anything else is taken, because everything a selection borrows
    /// after a call it borrows out of a file the call has already been over.
    fn compare_wide_float(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let Some(predicate) = instruction.get_fcmp_predicate() else {
            bail!(Unsupported, "a comparison names no predicate");
        };
        let Some(ordering) = quad_ordering(predicate) else {
            bail!(
                Unsupported,
                "{predicate:?} over quadruples is true both for two numbers \
                 and for a pair that is not ordered, and no one record of \
                 this convention separates those two"
            );
        };
        let mut temporary = Vec::new();
        self.place_record(instruction, ordering.record, &mut temporary)?;
        self.discard(temporary);
        self.expire(instruction, order);
        let answered = self.take()?;
        self.read_answer(&[answered], &[false])?;
        let empty = self.take()?;
        self.body.constant32(empty, 0)?;
        let destination = self.define(instruction, order)?;
        let (left, right) = if ordering.below {
            (empty, answered)
        } else {
            (answered, empty)
        };
        self.body.packed(ordering.opcode, destination, left, right)?;
        self.registers.release(empty);
        self.registers.release(answered);
        Ok(())
    }

    /// Places one instruction's operands where the convention names and
    /// enters the record.
    ///
    /// The half of [`Lowering::enter_record`] that says nothing about what
    /// comes back. It is its own step because a comparison of two quadruples
    /// enters a record whose answer is not the comparison's answer: the
    /// record says how the two values stand and the comparison is what that
    /// number is then held against, so the reading of the answer is the one
    /// part of entering that such a comparison writes for itself.
    fn place_record(
        &mut self,
        instruction: InstructionValue<'ctx>,
        symbol: &str,
        temporary: &mut Vec<u8>,
    ) -> Result<()> {
        let (record, named) = self.record_named(symbol)?;
        let mut placed = Vec::new();
        let mut classes = Vec::new();
        for index in 0..instruction.get_num_operands() {
            let Some(operand) =
                instruction.basic_operand(index).and_then(|held| held.value())
            else {
                bail!(Unsupported, "{symbol} is given no operand {index}");
            };
            placed.extend(self.spread_value(operand, temporary)?);
            match self.spread_fields(operand.get_type()) {
                None => classes.push(false),
                Some(fields) => {
                    classes.extend(fields.into_iter().map(|(_, held)| held));
                }
            }
        }
        self.place_registers(record, named.as_str(), &placed, &classes)
    }

    /// Answers which record of this image one name reaches, refusing where it
    /// reaches none it may.
    ///
    /// The lookup and its three refusals stand apart from the placement
    /// because two callers place different registers into the same
    /// convention — one an instruction's own operands and one a register it
    /// widened first — and which names this image carries is not a question
    /// either of them may answer for itself.
    fn record_named(&self, symbol: &str) -> Result<(u32, String)> {
        let Some((callee, named)) = self
            .environment
            .callees
            .get(symbol)
            .map(|(callee, named)| (*callee, named.clone()))
        else {
            bail!(
                Unsupported,
                "this is answered by entering {symbol} and this image \
                 carries no such record"
            );
        };
        let Callee::Record(record) = callee else {
            bail!(
                Unsupported,
                "{symbol} answers as a host operation and an operator is a \
                 body of this image"
            );
        };
        if self.function.get_name().to_string_lossy() == symbol {
            bail!(
                Unsupported,
                "{symbol} is the body this is selecting, so entering it for \
                 an operator this body spells is a record that calls itself \
                 and never an answer"
            );
        }
        Ok((record, named))
    }

    /// Places registers where the convention names and enters the record.
    ///
    /// The one reading of where an argument goes. Whether the registers are
    /// the ones an instruction's operands already sit in or ones a widening
    /// wrote, the window's ceiling is the same ceiling and the file each
    /// argument goes to is named the same way, so a caller that placed them
    /// itself could disagree with this about a convention neither side owns.
    fn place_registers(
        &mut self,
        record: u32,
        named: &str,
        placed: &[u8],
        classes: &[bool],
    ) -> Result<()> {
        if placed.len() > usize::from(self.window) {
            bail!(
                OutOfMemory,
                "{named} is given {} registers and the window holds {}",
                placed.len(),
                self.window
            );
        }
        for (index, value) in placed.iter().enumerate() {
            let slot = u8::from_usize_or_max(index);
            let float = classes.get(index).copied().unwrap_or(false);
            self.shift(slot, *value, float)?;
        }
        self.body.call_record(record, named)
    }

    /// Emits a left shift of one pair by another's low half.
    ///
    /// A shift of less than sixty-four moves the low half up and carries the
    /// bits it loses into the high one; a shift of sixty-four or more moves
    /// the low half into the high one and leaves nothing behind. Both are
    /// computed and the answer chosen, because a branch here would be a
    /// branch inside an expression and the select is the cheaper shape.
    /// The carry is chosen too, since a shift of zero would otherwise ask
    /// for a shift of sixty-four to produce it.
    ///
    /// The amount is finished with, so what named it names the test for a
    /// shift past one half, and the carry register is free to be the empty
    /// half such a shift leaves behind.
    fn wide_shift(
        &mut self,
        value: [u8; 2],
        amount: [u8; 2],
        answer: [u8; 2],
    ) -> Result<()> {
        let [low, high] = value;
        let [places, _] = amount;
        let [answer_low, answer_high] = answer;
        let held = self.take()?;
        let aux = self.take()?;
        let carry = self.take()?;
        let shifted = self.take()?;
        let raised = self.take()?;

        self.body
            .binary_signed_byte(Opcode::Xband64S8, held, places, 63)?;
        self.body.constant32(aux, 64)?;
        self.body.packed(Opcode::Xsub64, aux, aux, held)?;
        self.body.packed(Opcode::Xshr64U, carry, low, aux)?;
        self.body.constant32(aux, 0)?;
        self.body.packed(Opcode::Xeq64, aux, held, aux)?;
        self.body.constant32(shifted, 0)?;
        self.choose(Opcode::XSelect64, carry, aux, shifted, carry)?;
        self.body.packed(Opcode::Xshl64, shifted, low, held)?;
        self.body.packed(Opcode::Xshl64, raised, high, held)?;
        self.body.packed(Opcode::XBor64, raised, raised, carry)?;

        self.body
            .binary_signed_byte(Opcode::Xband64S8, held, places, 64)?;
        self.body.constant32(carry, 0)?;
        self.body.packed(Opcode::Xneq64, held, held, carry)?;
        self.choose(Opcode::XSelect64, answer_high, held, shifted, raised)?;
        self.choose(Opcode::XSelect64, answer_low, held, carry, shifted)?;

        self.registers.release(raised);
        self.registers.release(shifted);
        self.registers.release(carry);
        self.registers.release(aux);
        self.registers.release(held);
        Ok(())
    }

    /// Emits a right shift of one pair by another's low half.
    ///
    /// The mirror of [`Self::wide_shift`]: a shift of less than sixty-four
    /// moves the high half down and carries the bits it loses into the low one;
    /// a shift of sixty-four or more moves the high half into the low one and
    /// leaves the high one filled. What fills it is the whole difference
    /// between the two right shifts (nothing for a logical one, the sign for an
    /// arithmetic one), so both are the same sequence with one operand chosen
    /// differently.
    ///
    /// The amount is finished with, so what named it names the test for a
    /// shift past one half, and the carry register is free to hold what fills
    /// the high half.
    fn wide_shift_right(
        &mut self,
        arithmetic: bool,
        value: [u8; 2],
        amount: [u8; 2],
        answer: [u8; 2],
    ) -> Result<()> {
        let [low, high] = value;
        let [places, _] = amount;
        let [answer_low, answer_high] = answer;
        let within = self.take()?;
        let held = self.take()?;
        let carry = self.take()?;
        let shifted = self.take()?;
        let lowered = self.take()?;

        self.body
            .binary_signed_byte(Opcode::Xband64S8, within, places, 63)?;
        self.body.constant32(held, 64)?;
        self.body.packed(Opcode::Xsub64, held, held, within)?;
        self.body.packed(Opcode::Xshl64, carry, high, held)?;
        self.body.constant32(held, 0)?;
        self.body.packed(Opcode::Xeq64, held, within, held)?;
        self.body.constant32(shifted, 0)?;
        self.choose(Opcode::XSelect64, carry, held, shifted, carry)?;
        self.body.packed(
            if arithmetic {
                Opcode::Xshr64S
            } else {
                Opcode::Xshr64U
            },
            shifted,
            high,
            within,
        )?;
        self.body.packed(Opcode::Xshr64U, lowered, low, within)?;
        self.body.packed(Opcode::XBor64, lowered, lowered, carry)?;

        self.body
            .binary_signed_byte(Opcode::Xband64S8, held, places, 64)?;
        self.body.constant32(within, 0)?;
        self.body.packed(Opcode::Xneq64, held, held, within)?;
        if arithmetic {
            self.body.packed_shift(
                Opcode::Xshr64SU6,
                carry,
                high,
                crate::consts::WIDE_SIGN_SHIFT,
            )?;
        } else {
            self.body.constant32(carry, 0)?;
        }
        self.choose(Opcode::XSelect64, answer_low, held, shifted, lowered)?;
        self.choose(Opcode::XSelect64, answer_high, held, carry, shifted)?;

        self.registers.release(lowered);
        self.registers.release(shifted);
        self.registers.release(carry);
        self.registers.release(held);
        self.registers.release(within);
        Ok(())
    }

    /// Selects one equality over a pair of halves.
    ///
    /// An ordering over a pair is one question about the high halves and, where
    /// those are equal, the same question about the low ones. Eight of the ten
    /// predicates ask it: the four unsigned and the four signed, which differ
    /// only in how the high halves compare, a low half carries no sign whatever
    /// the whole value's is. The other four fall out of that one by taking the
    /// operands the other way round, by negating the answer, or by both, so
    /// only "less than" is spelled.
    ///
    /// # Why the answer is defined after the last half is read
    ///
    /// [`Lowering::define`]'s first statement is [`Lowering::expire`], so an
    /// operand whose last reading is this comparison is back in the free list
    /// before any of this body's steps exist, and the register the answer is
    /// then taken out of can be that operand's own. Both arms here read the
    /// halves in steps that stand after the first write of the answer, so an
    /// answer seated on a half destroyed the half a later step still owed a
    /// reading: `icmp eq i128 %x, 2` came out as `(low == 2) & ((low == 2) ==
    /// 0)`, which is nothing at every argument.
    ///
    /// It is not a refusal and no step count sees it. The body links, it runs,
    /// and it answers a different number, so what found it was two evaluators
    /// and never this tree reading itself: `tests/fixtures/wide-comparison.ll`
    /// stood red at thirty arguments over ten bodies, at exactly the two
    /// places the destroyed half decides — two pairs that are equal, and two
    /// whose high halves agree and whose low halves do not.
    ///
    /// `tests/fixtures/operands-that-die.ll` is what says it was the retiring
    /// and not the ordering. Every body there asks one of the same
    /// comparisons over the same two pairs with one difference: a second
    /// comparison or a sum stands after it and names the pairs again, so
    /// nothing retires where the answer is taken. The comparison standing
    /// first agreed at every argument and the one standing last was wrong at
    /// the same places `wide-comparison.ll` is, which is the ordering
    /// answering rightly wherever its operands survived it.
    ///
    /// So both arms take a working register for every comparison they make
    /// and ask for the answer's only after the last half is read. The one
    /// step that writes the answer reads nothing but those working registers,
    /// and they were taken before the answer was, so the answer cannot be any
    /// of them. [`Lowering::wide_convert`]'s pair-to-pair arm holds its
    /// operand across the same door; this one moves the door instead, because
    /// a comparison answers one register and has nowhere to move a half back
    /// from.
    fn wide_compare(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let Some(predicate) = instruction.get_icmp_predicate() else {
            bail!(Unsupported, "a comparison names no predicate");
        };
        let ordered = !matches!(predicate, IntPredicate::EQ | IntPredicate::NE);
        let signed = matches!(
            predicate,
            IntPredicate::SLT
                | IntPredicate::SLE
                | IntPredicate::SGT
                | IntPredicate::SGE
        );
        let swapped = matches!(
            predicate,
            IntPredicate::UGT
                | IntPredicate::ULE
                | IntPredicate::SGT
                | IntPredicate::SLE
        );
        let inverted = matches!(
            predicate,
            IntPredicate::UGE
                | IntPredicate::ULE
                | IntPredicate::SGE
                | IntPredicate::SLE
        );
        let equal = match predicate {
            IntPredicate::EQ => true,
            _ => false,
        };
        let (Some(first), Some(second)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "a comparison names too few operands");
        };
        let mut temporary = Vec::new();
        let left = self.spread_value(first, &mut temporary)?;
        let right = self.spread_value(second, &mut temporary)?;
        let (Some(&[left_low, left_high]), Some(&[right_low, right_high])) =
            (left.first_chunk::<2>(), right.first_chunk::<2>())
        else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        if left.len() != 2 || right.len() != 2 {
            bail!(Unsupported, "a wide value is not two halves");
        }
        if ordered {
            let (low, high, other_low, other_high) = if swapped {
                (right_low, right_high, left_low, left_high)
            } else {
                (left_low, left_high, right_low, right_high)
            };
            let held = self.take()?;
            let other = self.take()?;
            let above = self.take()?;
            self.body.packed(
                if signed {
                    Opcode::Xslt64
                } else {
                    Opcode::Xult64
                },
                above,
                high,
                other_high,
            )?;
            self.body.packed(Opcode::Xeq64, held, high, other_high)?;
            self.body.packed(Opcode::Xult64, other, low, other_low)?;
            self.body.packed(Opcode::XBand32, held, held, other)?;
            let destination = self.define(instruction, order)?;
            self.body.packed(Opcode::XBor32, destination, above, held)?;
            if inverted {
                self.body.binary_signed_byte(
                    Opcode::Xbxor32S8,
                    destination,
                    destination,
                    crate::consts::FLAG_BIT,
                )?;
            }
            self.registers.release(above);
            self.registers.release(other);
            self.registers.release(held);
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let opcode = if equal { Opcode::Xeq64 } else { Opcode::Xneq64 };
        let join = if equal {
            Opcode::XBand32
        } else {
            Opcode::XBor32
        };
        let below = self.take()?;
        let other = self.take()?;
        self.body.packed(opcode, below, left_low, right_low)?;
        self.body.packed(opcode, other, left_high, right_high)?;
        let destination = self.define(instruction, order)?;
        self.body.packed(join, destination, below, other)?;
        self.registers.release(other);
        self.registers.release(below);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one conversion into or out of a pair of halves.
    ///
    /// Both sides are pairs, so the conversion changes what the bits are called
    /// and not what they are, a quadruple float read as a wide integer is the
    /// one case that reaches here. Each half moves to the answer's matching
    /// half and nothing is widened.
    ///
    /// # A truncation both of whose ends are wider than a word
    ///
    /// The only refusal in this whole frontend that the standing guest still
    /// reaches for a reason that is not a seat: the stub census reads 10 of
    /// 5712 and nine of the ten give up for a register. This is the tenth. What
    /// it is
    /// is a value of four halves and not of two.
    /// [`Lowering::placed_fields`] spreads an integer over two registers and
    /// over exactly two, so a value of more than a hundred and twenty-eight
    /// bits has no shape here at all, and a truncation of one down to a pair
    /// is refused because the source it would read the low pair out of is not
    /// a thing this frontend carries.
    ///
    /// Where it comes from is not a guest that wrote it. `core`'s whole use of
    /// such a width is nine instructions in one body,
    /// `<u128 as Display>::__fmt_inner`, and every one of them belongs to one
    /// shape: `zext i128 to i256`, a multiplication by a constant of a hundred
    /// and twenty-six bits, a shift right by a hundred and seventy-nine, and a
    /// truncation back to a pair. That is LLVM's own expansion of a division of
    /// a pair by a constant into a multiplication by its reciprocal, so the
    /// width is the mid-end's and the source says `x / 10000000000000000`.
    ///
    /// What the shape asks for, if it is opened, is a value of four halves:
    /// the widening writes two and zeroes two, the shift by a constant is a
    /// fixed choice of halves and two shifts, the truncations read the low one
    /// or the low two, and the multiplication is the widening product of two
    /// pairs — which [`Lowering::wide_product`] already writes — plus the two
    /// cross products of the pairs added a pair up. None of that is a new
    /// step; all of it is a second spread width, and every dispatch that asks
    /// [`Lowering::is_wide`] would have to be asked the wider question first.
    ///
    /// # What the guard over the pair-to-pair arm holds
    ///
    /// That arm reads its operand's two halves after
    /// [`Lowering::define_spread`] has taken the answer's, and takes a
    /// detour register after the answer is already in the aggregate map.
    /// Both are doors an eviction comes through: the operand's register is
    /// handed to the answer and read as though it still held the operand, or
    /// the answer is written to the frame out of registers nothing has
    /// written yet and loaded back from that slot at its first reading.
    /// Neither refuses and neither is a step a census can see — the body
    /// links, runs, and answers a different number — so the operand is held
    /// from before the answer is defined and the answer from the moment it
    /// exists, and both are given back at the end.
    fn wide_convert(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let opcode = instruction.get_opcode();
        let Some(source) =
            instruction.basic_operand(0).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a conversion names no operand");
        };
        let into = instruction.get_type().try_into().ok();
        let mut temporary = Vec::new();
        if self.is_wide(Some(source.get_type())) && !self.is_wide(into) {
            let held = self.spread_value(source, &mut temporary)?;
            let Some(low) = held.first().copied() else {
                bail!(Unsupported, "a wide value is not two halves");
            };
            let destination = self.define(instruction, order)?;
            self.body.binary(Opcode::Xmov, destination, low)?;
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        if !matches!(
            opcode,
            InstructionOpcode::ZExt
                | InstructionOpcode::SExt
                | InstructionOpcode::BitCast
                | InstructionOpcode::IntToPtr
                | InstructionOpcode::PtrToInt
        ) {
            let spelled = spelled_type(source.get_type());
            let answered = BasicTypeEnum::try_from(instruction.get_type())
                .map_or_else(|_| String::from("nothing"), spelled_type);
            bail!(
                Unsupported,
                "LLVM {opcode:?} from {spelled} to {answered} names a value \
                 of more halves than the two this spreads an integer over, so \
                 there is no source to read a pair out of"
            )
        }
        if self.is_wide(Some(source.get_type())) {
            let source = self.spread_value(source, &mut temporary)?;
            let Some(&[low, high]) = source.first_chunk::<2>() else {
                bail!(Unsupported, "a wide value is not two halves");
            };
            let guarded = self.holding(&source);
            let held = self.define_spread(instruction, 2)?;
            self.guard(&held);
            let (Some(answer_low), Some(answer_high)) =
                (held.first().copied(), held.get(1).copied())
            else {
                bail!(Unsupported, "a wide value is not two halves");
            };
            let (into, moves) = self.unspoiled(
                &[answer_low, answer_high],
                &[&[low], &[high]],
            )?;
            self.guard(&into);
            let (Some(into_low), Some(into_high)) =
                (into.first().copied(), into.get(1).copied())
            else {
                bail!(Unsupported, "a wide value is not two halves");
            };
            self.body.binary(Opcode::Xmov, into_low, low)?;
            self.body.binary(Opcode::Xmov, into_high, high)?;
            self.unspoil(moves)?;
            self.unhold(guarded);
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let low = self.value(source, &mut temporary)?;
        let held = self.define_spread(instruction, 2)?;
        let (Some(answer_low), Some(answer_high)) =
            (held.first().copied(), held.get(1).copied())
        else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        self.body.binary(Opcode::Xmov, answer_low, low)?;
        if opcode == InstructionOpcode::SExt {
            self.body
                .packed_shift(Opcode::Xshr64SU6, answer_high, low, 63)?;
        } else {
            self.body.constant32(answer_high, 0)?;
        }
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one instruction naming a value of four sixty-four bit halves.
    ///
    /// The second spread width, asked before every question
    /// [`Lowering::is_wide`] answers, because a broad integer answers that one
    /// too and a pair selection reading one would read two of its four halves
    /// and answer them as the whole value.
    ///
    /// Broad and never quad. A quad in this frontend is the hundred and
    /// twenty-eight bit float, which is a pair and is answered by records; the
    /// width here is twice that and is answered by steps, and one word naming
    /// both would make a census of either read as a census of the other.
    ///
    /// What reaches here is one shape and not an integer's whole arithmetic.
    /// `core`'s entire use of such a width is nine instructions in one body,
    /// `<u128 as Display>::__fmt_inner`, and they are LLVM's own expansion of
    /// a pair divided by a constant into a multiplication by that constant's
    /// reciprocal: a widening into four halves, a multiplication by a constant
    /// of a hundred and twenty-six bits, a shift right by a hundred and
    /// seventy-nine places, and a truncation back to a pair. Those four are
    /// spelled here, and the bitwise three and a sum and a difference beside
    /// them because those are their halves' own with a carry walked up and
    /// cost nothing to write once the halves are named.
    ///
    /// Everything else is refused by name. A broad integer has no signature
    /// ([`crate::flatten`] says so), so it never crosses a call or a return,
    /// and a comparison, a selection or a join over one is a shape no guest in
    /// this tree has written. A refusal here is a body stubbed and read in the
    /// census; a wrong spelling is a body that links, runs, and answers
    /// something else.
    fn broad(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        match instruction.get_opcode() {
            InstructionOpcode::ZExt
            | InstructionOpcode::SExt
            | InstructionOpcode::Trunc
            | InstructionOpcode::BitCast => {
                self.broad_convert(instruction, order)
            }
            InstructionOpcode::Shl
            | InstructionOpcode::LShr
            | InstructionOpcode::AShr => self.broad_shift(instruction, order),
            InstructionOpcode::Add
            | InstructionOpcode::Sub
            | InstructionOpcode::Mul
            | InstructionOpcode::And
            | InstructionOpcode::Or
            | InstructionOpcode::Xor => {
                self.broad_arithmetic(instruction, order)
            }
            other => bail!(
                Unsupported,
                "LLVM {other:?} names a value of four halves and this spells \
                 the shapes LLVM's own reciprocal expansion writes and no \
                 others"
            ),
        }
    }

    /// Selects one conversion into or out of four halves.
    ///
    /// One spread is read and another is written, and the widths decide which
    /// way: a narrowing takes the low halves of what it read and drops the
    /// rest, a widening moves every half it read and fills what stands above
    /// them. What fills them is the sign of the highest half read for a signed
    /// extension and nothing for an unsigned one, which is the same reading
    /// [`Lowering::wide_convert`] makes one half further down.
    ///
    /// The filling register is written before the answer's own registers are
    /// taken apart, because the half it is read off may be a half the answer
    /// stands in.
    ///
    /// An answer of one register is not a spread and is defined as the scalar
    /// it is: writing it through [`Lowering::define_spread`] would enter it in
    /// the aggregate map, and every later reading of a scalar asks the
    /// register map instead.
    fn broad_convert(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let opcode = instruction.get_opcode();
        let Some(operand) =
            instruction.basic_operand(0).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a broad conversion names no operand");
        };
        let Ok(answered) = BasicTypeEnum::try_from(instruction.get_type())
        else {
            bail!(Unsupported, "a broad conversion answers no value");
        };
        let count = self.spread(answered)?.len();
        let mut temporary = Vec::new();
        let held = self.spread_value(operand, &mut temporary)?;
        let Some(top) = held.last().copied() else {
            bail!(Unsupported, "a broad conversion reads no half at all");
        };
        if count == 1 {
            let Some(low) = held.first().copied() else {
                bail!(Unsupported, "a broad conversion reads no low half");
            };
            let destination = self.define(instruction, order)?;
            self.body.binary(Opcode::Xmov, destination, low)?;
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let guarded = self.holding(&held);
        let sign = if count > held.len() {
            let sign = self.take()?;
            if opcode == InstructionOpcode::SExt {
                self.body.packed_shift(
                    Opcode::Xshr64SU6,
                    sign,
                    top,
                    crate::consts::WIDE_SIGN_SHIFT,
                )?;
            } else {
                self.body.constant32(sign, 0)?;
            }
            Some(sign)
        } else {
            None
        };
        let mut sources = Vec::new();
        for index in 0..count {
            let Some(source) = held.get(index).copied().or(sign) else {
                bail!(Unsupported, "a broad conversion reads no half {index}");
            };
            sources.push(source);
        }
        let answer = self.define_spread(instruction, count)?;
        self.guard(&answer);
        let (into, moves) = self.undisturbed(&answer, &sources)?;
        self.guard(&into);
        for (destination, source) in into.iter().zip(&sources) {
            self.body.binary(Opcode::Xmov, *destination, *source)?;
        }
        self.unspoil(moves)?;
        if let Some(sign) = sign {
            self.registers.release(sign);
        }
        self.unhold(guarded);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one arithmetic instruction over four halves.
    ///
    /// The bitwise three are the halves' own, one step each. A sum and a
    /// difference are the pair's step taken twice with the carry between the
    /// two pairs walked by hand: the ISA carries a carry across a pair and
    /// nothing carries it across two, so what stands between them is the same
    /// question [`Lowering::wide_below`] answers of the low pair.
    ///
    /// A product is [`Lowering::wide_product`] and two pair products added a
    /// pair up. The whole product of the two low pairs is two hundred and
    /// fifty-six bits and every bit of it stands inside the answer; each cross
    /// product of a low pair with a high one is shifted a pair up, so only its
    /// own low pair survives the width, and the fourth pairing lands entirely
    /// above it and is not taken at all.
    ///
    /// The answer is written where nothing this reads stands, which
    /// [`Lowering::undisturbed`] settles: a broad product writes its highest
    /// half before it has taken either cross product, so an answer register
    /// naming any operand is spoiled wherever in the answer it stands, and the
    /// field-by-field question [`Lowering::unspoiled`] asks would let the last
    /// one through.
    fn broad_arithmetic(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let opcode = instruction.get_opcode();
        let (Some(first), Some(second)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
        ) else {
            bail!(
                Unsupported,
                "a broad operation names fewer than two operands"
            );
        };
        let Ok(answered) = BasicTypeEnum::try_from(instruction.get_type())
        else {
            bail!(Unsupported, "a broad operation answers no value");
        };
        let count = self.spread(answered)?.len();
        let mut temporary = Vec::new();
        let left = self.spread_value(first, &mut temporary)?;
        let guarded = self.holding(&left);
        let right = self.spread_value(second, &mut temporary)?;
        self.guard(&right);
        let (Some(&left), Some(&right)) =
            (left.first_chunk::<4>(), right.first_chunk::<4>())
        else {
            bail!(Unsupported, "a broad operand is not four halves");
        };
        let mut read = Vec::from(left);
        read.extend_from_slice(&right);
        let answer = self.define_spread(instruction, count)?;
        self.guard(&answer);
        let (into, moves) = self.undisturbed(&answer, &read)?;
        self.guard(&into);
        let Some(&placed) = into.first_chunk::<4>() else {
            bail!(Unsupported, "a broad answer is not four halves");
        };
        let [first_half, second_half, third_half, fourth_half] = placed;
        let [low, high, above_low, above_high] = left;
        let [other_low, other_high, other_above_low, other_above_high] = right;
        match opcode {
            InstructionOpcode::And
            | InstructionOpcode::Or
            | InstructionOpcode::Xor => {
                let half = match opcode {
                    InstructionOpcode::And => Opcode::XBand64,
                    InstructionOpcode::Or => Opcode::XBor64,
                    InstructionOpcode::Xor => Opcode::XBxor64,
                    other => bail!(
                        Unsupported,
                        "LLVM {other:?} is no bitwise step over halves"
                    ),
                };
                for ((destination, one), other) in
                    placed.iter().zip(left.iter()).zip(right.iter())
                {
                    self.body.packed(half, *destination, *one, *other)?;
                }
            }
            InstructionOpcode::Add => {
                let carry = self.take()?;
                self.body.senary(
                    Opcode::Xadd128,
                    [first_half, second_half, low, high, other_low, other_high],
                )?;
                self.wide_below(
                    carry,
                    [first_half, second_half],
                    [other_low, other_high],
                )?;
                self.body.senary(
                    Opcode::Xadd128,
                    [
                        third_half,
                        fourth_half,
                        above_low,
                        above_high,
                        other_above_low,
                        other_above_high,
                    ],
                )?;
                self.body.packed(Opcode::Xadd64, third_half, third_half, carry)?;
                self.body.packed(Opcode::Xult64, carry, third_half, carry)?;
                self.body
                    .packed(Opcode::Xadd64, fourth_half, fourth_half, carry)?;
                self.registers.release(carry);
            }
            InstructionOpcode::Sub => {
                let borrow = self.take()?;
                let carried = self.take()?;
                self.body.senary(
                    Opcode::Xsub128,
                    [first_half, second_half, low, high, other_low, other_high],
                )?;
                self.wide_below(borrow, [low, high], [other_low, other_high])?;
                self.body.senary(
                    Opcode::Xsub128,
                    [
                        third_half,
                        fourth_half,
                        above_low,
                        above_high,
                        other_above_low,
                        other_above_high,
                    ],
                )?;
                self.body.packed(Opcode::Xult64, carried, third_half, borrow)?;
                self.body
                    .packed(Opcode::Xsub64, third_half, third_half, borrow)?;
                self.body.packed(
                    Opcode::Xsub64,
                    fourth_half,
                    fourth_half,
                    carried,
                )?;
                self.registers.release(carried);
                self.registers.release(borrow);
            }
            InstructionOpcode::Mul => {
                let held = self.take()?;
                let other = self.take()?;
                let carried = self.take()?;
                self.wide_product(
                    placed,
                    [low, high],
                    [other_low, other_high],
                    [held, other],
                )?;
                self.pair_product(
                    [held, other],
                    [low, high],
                    [other_above_low, other_above_high],
                    carried,
                )?;
                self.broad_carried(
                    [third_half, fourth_half],
                    [held, other],
                    carried,
                )?;
                self.pair_product(
                    [held, other],
                    [above_low, above_high],
                    [other_low, other_high],
                    carried,
                )?;
                self.broad_carried(
                    [third_half, fourth_half],
                    [held, other],
                    carried,
                )?;
                self.registers.release(carried);
                self.registers.release(other);
                self.registers.release(held);
            }
            other => {
                bail!(Unsupported, "no PolyASM four halves answer {other:?}")
            }
        }
        self.unspoil(moves)?;
        self.unhold(guarded);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Adds one pair into a broad value's high pair, dropping what leaves the
    /// width.
    ///
    /// The carry out of the low half is read the way every carry here is read,
    /// as the sum standing below the term last added to it, and the carry out
    /// of the high half is what leaves the two hundred and fifty-sixth bit and
    /// is not carried anywhere.
    fn broad_carried(
        &mut self,
        into: [u8; 2],
        added: [u8; 2],
        scratch: u8,
    ) -> Result<()> {
        let [third, fourth] = into;
        let [low, high] = added;
        self.body.packed(Opcode::Xadd64, third, third, low)?;
        self.body.packed(Opcode::Xult64, scratch, third, low)?;
        self.body.packed(Opcode::Xadd64, fourth, fourth, high)?;
        self.body.packed(Opcode::Xadd64, fourth, fourth, scratch)?;
        Ok(())
    }

    /// Writes the low pair of the product of two pairs.
    ///
    /// The school multiplication of the halves with everything above the
    /// hundred and twenty-eighth bit dropped: the low halves give the low
    /// answer and the carry out of it, and the two cross products give the
    /// rest. The fourth partial product lands entirely above the width and is
    /// not computed at all.
    ///
    /// The answer's registers are written before every operand has been read,
    /// so they have to be registers no operand names; every caller takes them
    /// fresh and moves the answer home afterwards.
    fn pair_product(
        &mut self,
        answer: [u8; 2],
        left: [u8; 2],
        right: [u8; 2],
        scratch: u8,
    ) -> Result<()> {
        let [answer_low, answer_high] = answer;
        let [low, high] = left;
        let [other_low, other_high] = right;
        self.body
            .packed(Opcode::XMulHi64U, answer_high, low, other_low)?;
        self.body.packed(Opcode::XMul64, scratch, low, other_high)?;
        self.body
            .packed(Opcode::Xadd64, answer_high, answer_high, scratch)?;
        self.body.packed(Opcode::XMul64, scratch, high, other_low)?;
        self.body
            .packed(Opcode::Xadd64, answer_high, answer_high, scratch)?;
        self.body.packed(Opcode::XMul64, answer_low, low, other_low)?;
        Ok(())
    }

    /// Selects one shift of four halves by a constant count of places.
    ///
    /// A constant count makes which half each answering half is cut from a
    /// choice this makes and never a choice the guest makes, so what is
    /// emitted is two shifts and a join per half and no test at all. The count
    /// LLVM's reciprocal expansion writes is such a constant, which is why
    /// this is the shift that stands: a variable count over four halves is a
    /// barrel that picks a half by comparing an amount, and nothing in this
    /// tree has asked for one.
    ///
    /// What stands beyond the value is one register, and it is the whole
    /// difference between the three shifts: nothing for either shift that
    /// fills with nothing, and the top half's sign spread over a word for an
    /// arithmetic one. Reading the answer's top half through it is what makes
    /// the arithmetic shift the same sequence as the logical one — the bits
    /// the top half's own logical shift drops are exactly the bits that
    /// register carries back in.
    fn broad_shift(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let opcode = instruction.get_opcode();
        let (Some(operand), Some(amount)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "a broad shift names fewer than two operands");
        };
        let BasicValueEnum::IntValue(amount) = amount else {
            bail!(Unsupported, "four halves are turned by no integer");
        };
        let places = crate::consts::BROAD_HALVES
            .checked_mul(crate::consts::WIDE_HALF_BITS)
            .and_then(|width| {
                constant_halves(amount, 1)
                    .and_then(|held| held.first().copied())
                    .and_then(|held| u32::try_from(held).ok())
                    .filter(|places| *places < width)
            });
        let Some(places) = places else {
            bail!(
                Unsupported,
                "four halves are turned here by a constant count of places \
                 inside their own width and these are turned by {}, so what \
                 would answer it is the barrel a variable count asks for and \
                 that is written nowhere",
                printed(amount.as_value_ref())
            )
        };
        let word = places / crate::consts::WIDE_HALF_BITS;
        let (Ok(bit), Ok(rest)) = (
            u8::try_from(places % crate::consts::WIDE_HALF_BITS),
            u8::try_from(
                crate::consts::WIDE_HALF_BITS
                    - places % crate::consts::WIDE_HALF_BITS,
            ),
        ) else {
            bail!(
                Unsupported,
                "four halves are turned through no count of bits"
            );
        };
        let Ok(answered) = BasicTypeEnum::try_from(instruction.get_type())
        else {
            bail!(Unsupported, "a broad shift answers no value");
        };
        let count = self.spread(answered)?.len();
        let mut temporary = Vec::new();
        let held = self.spread_value(operand, &mut temporary)?;
        let Some(top) = held.last().copied() else {
            bail!(Unsupported, "a broad shift reads no half at all");
        };
        let guarded = self.holding(&held);
        let fill = self.take()?;
        if opcode == InstructionOpcode::AShr {
            self.body.packed_shift(
                Opcode::Xshr64SU6,
                fill,
                top,
                crate::consts::WIDE_SIGN_SHIFT,
            )?;
        } else {
            self.body.constant32(fill, 0)?;
        }
        let mut read = held.clone();
        read.push(fill);
        let answer = self.define_spread(instruction, count)?;
        self.guard(&answer);
        let (into, moves) = self.undisturbed(&answer, &read)?;
        self.guard(&into);
        let scratch = self.take()?;
        let upward = opcode == InstructionOpcode::Shl;
        let (taking, carrying) = if upward {
            (Opcode::Xshl64U6, Opcode::Xshr64UU6)
        } else {
            (Opcode::Xshr64UU6, Opcode::Xshl64U6)
        };
        for index in 0..count {
            let Some(destination) = into.get(index).copied() else {
                bail!(Unsupported, "a broad answer names no half {index}");
            };
            let (taken, carried) = if upward {
                (
                    usize::try_from(word).ok().and_then(|word| {
                        index.checked_sub(word).and_then(|at| held.get(at))
                    }),
                    usize::try_from(word).ok().and_then(|word| {
                        index
                            .checked_sub(word)
                            .and_then(|at| at.checked_sub(1))
                            .and_then(|at| held.get(at))
                    }),
                )
            } else {
                (
                    usize::try_from(word).ok().and_then(|word| {
                        index.checked_add(word).and_then(|at| held.get(at))
                    }),
                    usize::try_from(word).ok().and_then(|word| {
                        index
                            .checked_add(word)
                            .and_then(|at| at.checked_add(1))
                            .and_then(|at| held.get(at))
                    }),
                )
            };
            let taken = taken.copied().unwrap_or(fill);
            let carried = carried.copied().unwrap_or(fill);
            if bit == 0 {
                self.body.binary(Opcode::Xmov, destination, taken)?;
                continue;
            }
            self.body.packed_shift(taking, destination, taken, bit)?;
            self.body.packed_shift(carrying, scratch, carried, rest)?;
            self.body
                .packed(Opcode::XBor64, destination, destination, scratch)?;
        }
        self.unspoil(moves)?;
        self.registers.release(scratch);
        self.registers.release(fill);
        self.unhold(guarded);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one integer comparison.
    ///
    /// PolyASM names the two orderings one way round, so the other two are the
    /// same opcodes with the operands exchanged.
    fn compare(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = self.operand(instruction, 1, &mut temporary)?;
        let compared = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
            .map(|operand| operand.get_type());
        let wide = self.width(compared)? > 32;
        let Some(predicate) = instruction.get_icmp_predicate() else {
            bail!(Unsupported, "a comparison names no predicate");
        };
        let (opcode, swap) = match (predicate, wide) {
            (IntPredicate::EQ, false) => (Opcode::Xeq32, false),
            (IntPredicate::EQ, true) => (Opcode::Xeq64, false),
            (IntPredicate::NE, false) => (Opcode::Xneq32, false),
            (IntPredicate::NE, true) => (Opcode::Xneq64, false),
            (IntPredicate::SLT, false) => (Opcode::Xslt32, false),
            (IntPredicate::SLT, true) => (Opcode::Xslt64, false),
            (IntPredicate::SLE, false) => (Opcode::Xslteq32, false),
            (IntPredicate::SLE, true) => (Opcode::Xslteq64, false),
            (IntPredicate::SGT, false) => (Opcode::Xslt32, true),
            (IntPredicate::SGT, true) => (Opcode::Xslt64, true),
            (IntPredicate::SGE, false) => (Opcode::Xslteq32, true),
            (IntPredicate::SGE, true) => (Opcode::Xslteq64, true),
            (IntPredicate::ULT, false) => (Opcode::Xult32, false),
            (IntPredicate::ULT, true) => (Opcode::Xult64, false),
            (IntPredicate::ULE, false) => (Opcode::Xulteq32, false),
            (IntPredicate::ULE, true) => (Opcode::Xulteq64, false),
            (IntPredicate::UGT, false) => (Opcode::Xult32, true),
            (IntPredicate::UGT, true) => (Opcode::Xult64, true),
            (IntPredicate::UGE, false) => (Opcode::Xulteq32, true),
            (IntPredicate::UGE, true) => (Opcode::Xulteq64, true),
        };
        let destination = self.define(instruction, order)?;
        let (left, right) = if swap { (right, left) } else { (left, right) };
        self.body.packed(opcode, destination, left, right)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Emits one choice between two values.
    ///
    /// PolyASM spells a choice `select into, condition, when_true,
    /// when_false`: the condition is the first source and the two values
    /// follow it. That is what
    /// [`::polyasm_format::executable::Opcode::banks`] declares by giving
    /// `FSelect32` an integer slot between three floating ones, and it is
    /// what every machine in this tree reads.
    ///
    /// It is written once, here, because it is not the order LLVM names the
    /// three in. A lowering that passed them the way `select i1 %c, %a, %b`
    /// reads still lowers, still links and still runs; it tests the taken
    /// value and answers the condition wherever the two differ, which is a
    /// wrong answer and never a refusal.
    fn choose(
        &mut self,
        opcode: Opcode,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        self.body
            .quaternary(opcode, into, condition, when_true, when_false)
    }

    /// Selects one conditional choice, field by field for an aggregate.
    ///
    /// A pair is chosen a half at a time, the same way an aggregate is. The
    /// condition is one register and both halves read it, so the two choices
    /// cannot disagree about which value is taken.
    fn select(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let condition = self.operand(instruction, 0, &mut temporary)?;
        if self.is_wide(instruction.get_type().try_into().ok()) {
            let Some(first) =
                instruction.basic_operand(1).and_then(|held| held.value())
            else {
                bail!(Unsupported, "a selection names no taken value");
            };
            let Some(second) =
                instruction.basic_operand(2).and_then(|held| held.value())
            else {
                bail!(Unsupported, "a selection names no untaken value");
            };
            let taken = self.spread_value(first, &mut temporary)?;
            let other = self.spread_value(second, &mut temporary)?;
            let (
                Some(&[taken_low, taken_high]),
                Some(&[other_low, other_high]),
            ) = (taken.first_chunk::<2>(), other.first_chunk::<2>())
            else {
                bail!(Unsupported, "a wide value is not two halves");
            };
            let held = self.define_spread(instruction, 2)?;
            let (Some(answer_low), Some(answer_high)) =
                (held.first().copied(), held.get(1).copied())
            else {
                bail!(Unsupported, "a wide value is not two halves");
            };
            let (into, moves) = self.unspoiled(
                &[answer_low, answer_high],
                &[
                    &[condition, taken_low, other_low],
                    &[condition, taken_high, other_high],
                ],
            )?;
            let (Some(into_low), Some(into_high)) =
                (into.first().copied(), into.get(1).copied())
            else {
                bail!(Unsupported, "a wide value is not two halves");
            };
            self.choose(
                Opcode::XSelect64,
                into_low,
                condition,
                taken_low,
                other_low,
            )?;
            self.choose(
                Opcode::XSelect64,
                into_high,
                condition,
                taken_high,
                other_high,
            )?;
            self.unspoil(moves)?;
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        if let Ok(BasicTypeEnum::StructType(structure)) =
            BasicTypeEnum::try_from(instruction.get_type())
        {
            let Some(first) =
                instruction.basic_operand(1).and_then(|held| held.value())
            else {
                bail!(Unsupported, "a selection names no taken value");
            };
            let Some(second) =
                instruction.basic_operand(2).and_then(|held| held.value())
            else {
                bail!(Unsupported, "a selection names no untaken value");
            };
            let taken = self.spread_value(first, &mut temporary)?;
            let other = self.spread_value(second, &mut temporary)?;
            let count = structure.count_fields().to_usize();
            let held = self.define_spread(instruction, count)?;
            let mut reads = Vec::new();
            for index in 0..structure.count_fields() {
                let slot = index.to_usize();
                let (Some(one), Some(two)) =
                    (taken.get(slot).copied(), other.get(slot).copied())
                else {
                    bail!(Unsupported, "an aggregate carries no field {index}");
                };
                reads.push(vec![condition, one, two]);
            }
            let borrowed: Vec<&[u8]> =
                reads.iter().map(Vec::as_slice).collect();
            let (into, moves) = self.unspoiled(&held, &borrowed)?;
            for index in 0..structure.count_fields() {
                let (field, _) = self.placed_field(structure, index)?;
                let opcode = if self.width(Some(field))? > 32 {
                    Opcode::XSelect64
                } else {
                    Opcode::XSelect32
                };
                let slot = index.to_usize();
                let (Some(one), Some(two), Some(destination)) = (
                    taken.get(slot).copied(),
                    other.get(slot).copied(),
                    into.get(slot).copied(),
                ) else {
                    bail!(Unsupported, "an aggregate carries no field {index}");
                };
                self.choose(opcode, destination, condition, one, two)?;
            }
            self.unspoil(moves)?;
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let taken = self.operand(instruction, 1, &mut temporary)?;
        let other = self.operand(instruction, 2, &mut temporary)?;
        let held = BasicTypeEnum::try_from(instruction.get_type()).ok();
        let wide = self.width(held)? > 32;
        let opcode = match (held.is_some_and(is_float), wide) {
            (true, true) => Opcode::FSelect64,
            (true, false) => Opcode::FSelect32,
            (false, true) => Opcode::XSelect64,
            (false, false) => Opcode::XSelect32,
        };
        let destination = self.define(instruction, order)?;
        self.choose(opcode, destination, condition, taken, other)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Answers one struct field's type and its byte offset.
    fn placed_field(
        &self,
        structure: ::inkwell::types::StructType<'ctx>,
        index: u32,
    ) -> Result<(BasicTypeEnum<'ctx>, i32)> {
        let Some(field) = structure.get_field_type_at_index(index) else {
            bail!(Unsupported, "a struct carries no field {index}");
        };
        let Some(offset) =
            self.environment.layout.offset_of_element(&structure, index)
        else {
            bail!(Unsupported, "a struct carries no field {index}");
        };
        let Ok(offset) = i32::try_from(offset) else {
            bail!(OutOfMemory, "a field sits past the end of an image");
        };
        Ok((field, offset))
    }

    /// Moves one value between registers of whichever bank holds it.
    #[inline]
    fn shift(
        &mut self,
        destination: u8,
        source: u8,
        float: bool,
    ) -> Result<()> {
        if destination == source {
            return Ok(());
        }
        let opcode = if float { Opcode::Fmov } else { Opcode::Xmov };
        self.body.binary(opcode, destination, source)
    }

    /// Holds registers a selection still needs against eviction, for as long
    /// as that selection is being emitted.
    ///
    /// Eviction asks which value's next reading is furthest away and takes
    /// that one's register, and it asks it of every value the file holds.
    /// That includes a value this selection has already been handed a
    /// register for and has not finished writing: a pair whose answer
    /// registers are taken before the working ones it needs, and every wide
    /// step is that shape, because a pair's answer is two registers and its
    /// spelling borrows five more.
    ///
    /// Evicted there, the value is stored out of a register nothing has
    /// written yet and read back off the frame at its first use, so the
    /// selection writes its answer into registers the file has already
    /// stopped calling the answer, and what the next step reads is whatever
    /// stood in that frame slot. It links, it runs, and it answers a
    /// different number, which is the one kind of fault a census cannot see.
    ///
    /// The file already names a set for exactly this: the registers an edge's
    /// moves have still to read. A selection's operands and its answer are
    /// the same claim over the length of one instruction rather than one
    /// edge, so they are named in the same place. What stood guarded before
    /// is answered back rather than cleared, because a selection is emitted
    /// inside an edge's span and never instead of one.
    fn holding(&mut self, registers: &[u8]) -> Vec<u8> {
        let held = self.guarded.clone();
        self.guard(registers);
        held
    }

    /// Adds registers to the guard, keeping whatever it already held.
    ///
    /// [`Self::holding`] answers the guard it replaced, which is what the
    /// caller that restores it needs. A caller guarding a second value has
    /// kept that answer already and needs only the addition, and answering it
    /// a second guard to restore would be two answers to one question.
    ///
    /// What this is for is a value defined here and read here. A spread answer
    /// is entered in the aggregate map the moment
    /// [`Self::define_spread`] hands its registers back, which makes it a
    /// value [`Self::evict`] may choose; a selection that then asks for a
    /// working register can have its own answer written to the frame under it,
    /// out of registers nothing has written yet. The reading afterwards loads
    /// that frame slot and answers whatever stood in those registers before
    /// the answer took them, which links, runs, and is a wrong number.
    fn guard(&mut self, registers: &[u8]) {
        self.guarded.extend(registers.iter().copied());
    }

    /// Puts back what [`Self::holding`] answered.
    fn unhold(&mut self, held: Vec<u8>) {
        self.guarded = held;
    }

    /// Answers where each field of a spread answer may be written, and what
    /// has to be moved home once every step has read what it reads.
    ///
    /// An answer's registers are not known to be distinct from the registers
    /// it is computed from. A value whose last reading is this instruction
    /// hands its register straight on, and a spread answer is written one
    /// field at a time, so a step that writes the low half can destroy a high
    /// half a later step has not read yet. What comes out then is a low half
    /// that is right beside a high half computed from what the low write left
    /// behind, which is a wrong number and never a refusal: it links, it runs,
    /// and it answers something else.
    ///
    /// Whether that happens is asked of the registers and never assumed. A
    /// destination no later step reads is written where it stands and costs
    /// nothing, which is nearly always. One a later step still owes a reading
    /// is written into a working register and moved home afterwards.
    ///
    /// Moved rather than reordered. Reordering answers the arrangement where
    /// one half's destination is the other half's operand and not the one
    /// where both are, and a rule that is right most of the time is what this
    /// is here to stop being.
    ///
    /// The moves are handed back rather than made, because they belong after
    /// the steps and this is asked before them.
    fn unspoiled(
        &mut self,
        answer: &[u8],
        reads: &[&[u8]],
    ) -> Result<(Vec<u8>, Vec<(u8, u8)>)> {
        let mut into = Vec::new();
        let mut moves = Vec::new();
        for (index, destination) in answer.iter().copied().enumerate() {
            let owed = reads
                .iter()
                .skip(index.saturating_add(1))
                .any(|held| held.contains(&destination));
            if owed {
                let scratch = self.take()?;
                into.push(scratch);
                moves.push((destination, scratch));
                continue;
            }
            into.push(destination);
        }
        Ok((into, moves))
    }

    /// Answers where a spread answer may be written when every step writing it
    /// may still read every operand.
    ///
    /// [`Self::unspoiled`] asks the question field by field, which is the
    /// right question where each field is written by steps reading that
    /// field's own operands and the fields are written in order. A broad
    /// product is not that shape: its highest half is written before either
    /// cross product has been taken, so an answer register naming any operand
    /// is spoiled wherever in the answer it stands, and a question that lets
    /// the last field through would let exactly that one through.
    ///
    /// So the reads are one set rather than a list and a destination inside it
    /// is detoured whichever field it is. The moves are handed back rather
    /// than made, for the reason [`Self::unspoiled`] hands its back: they
    /// belong after the steps and this is asked before them.
    fn undisturbed(
        &mut self,
        answer: &[u8],
        reads: &[u8],
    ) -> Result<(Vec<u8>, Vec<(u8, u8)>)> {
        let mut into = Vec::new();
        let mut moves = Vec::new();
        for destination in answer.iter().copied() {
            if reads.contains(&destination) {
                let scratch = self.take()?;
                into.push(scratch);
                moves.push((destination, scratch));
                continue;
            }
            into.push(destination);
        }
        Ok((into, moves))
    }

    /// Makes the moves [`Self::unspoiled`] held back and frees what carried
    /// them.
    fn unspoil(&mut self, moves: Vec<(u8, u8)>) -> Result<()> {
        for (destination, scratch) in moves {
            self.body.binary(Opcode::Xmov, destination, scratch)?;
            self.registers.release(scratch);
        }
        Ok(())
    }

    /// Answers the registers one aggregate result is built in.
    ///
    /// # Where the plan gave the value frame slots instead
    ///
    /// [`Lowering::define`] reads [`Lowering::spilled`] before it takes a
    /// register, so a scalar the plan framed is built in a working register
    /// and written to its slot by [`Lowering::flush`]. This read nothing and
    /// always kept the registers, so a value spread over more than one of
    /// them was built in registers it never gave back *and* given slots
    /// nothing ever wrote — a body then held every wide value it defined from
    /// the definition to the return, which is the whole file in a body of
    /// pairs, and the frame slots stood beside it unread because
    /// [`Lowering::spread_value`] answers the registers first.
    ///
    /// So the two are made one shape: the registers are working registers,
    /// [`Lowering::flush`] writes each into its slot and releases it, and the
    /// value is never entered into [`Lowering::aggregates`] at all, which is
    /// what sends every later reading to the slot.
    fn define_spread(
        &mut self,
        instruction: InstructionValue<'ctx>,
        count: usize,
    ) -> Result<Vec<u8>> {
        let key = key_value(instruction);
        if let Some((held, registers, _)) = self.pending_spread.as_ref()
            && *held == key
            && registers.len() == count
        {
            return Ok(registers.clone());
        }
        if let Some(held) = self.aggregates.get(&key).cloned()
            && held.len() == count
        {
            return Ok(held);
        }
        let mut held = Vec::new();
        for _ in 0..count {
            held.push(self.take()?);
        }
        if let Ok(ty) = BasicTypeEnum::try_from(instruction.get_type())
            && let Some(fields) = self.spread_fields(ty)
            && fields.len() == count
        {
            self.shapes.insert(key, fields);
        }
        match self.strewn.get(&key).cloned() {
            Some(placed) if placed.len() == count => {
                self.pending_spread = Some((key, held.clone(), placed));
            }
            _ => {
                self.aggregates.insert(key, held.clone());
            }
        }
        Ok(held)
    }

    /// Answers the flattened widths, refusing a type that has none.
    #[inline]
    fn spread(&self, ty: BasicTypeEnum<'ctx>) -> Result<Vec<u32>> {
        match self.spread_widths(ty) {
            Some(held) => Ok(held),
            None => bail!(Unsupported, "no PolyASM registers hold {ty:?}"),
        }
    }

    /// Answers the flattened widths, or nothing when the type has none.
    fn spread_widths(&self, ty: BasicTypeEnum<'ctx>) -> Option<Vec<u32>> {
        Some(
            self.spread_fields(ty)?
                .into_iter()
                .map(|(width, _)| width)
                .collect(),
        )
    }

    /// Answers each flattened field's width and whether it is floating.
    ///
    /// The order is the order the calling convention places them in, so a
    /// value's fields stay adjacent wherever they land.
    fn spread_fields(
        &self,
        ty: BasicTypeEnum<'ctx>,
    ) -> Option<Vec<(u32, bool)>> {
        Some(
            self.placed_fields(ty)?
                .into_iter()
                .map(|(width, float, _)| (width, float))
                .collect(),
        )
    }

    /// Answers each flattened field's width, bank and byte offset.
    ///
    /// A wide integer is two sixty-four bit halves at zero and eight, little
    /// end first, which is the shape `Xadd128` takes its operands in.
    /// Keeping it in the integer bank rather than the vector one means no
    /// value ever crosses banks and the allocator stays one file.
    ///
    /// A broad integer is the same shape carried twice as far, four halves at
    /// zero, eight, sixteen and twenty-four. It is the second spread width and
    /// the last one: [`crate::consts::BROAD_HALVES`] says where it comes from,
    /// and a width between the two or above the broad one is answered by
    /// nothing here, so it is refused wherever it is asked for rather than
    /// seated in a count no arithmetic below reads.
    fn placed_fields(
        &self,
        ty: BasicTypeEnum<'ctx>,
    ) -> Option<Vec<(u32, bool, i32)>> {
        match ty {
            BasicTypeEnum::StructType(structure) => {
                let mut held = Vec::new();
                for index in 0..structure.count_fields() {
                    let field = structure.get_field_type_at_index(index)?;
                    let offset = self
                        .environment
                        .layout
                        .offset_of_element(&structure, index)?;
                    let offset = i32::try_from(offset).ok()?;
                    for (width, float, inner) in self.placed_fields(field)? {
                        held.push((width, float, offset.checked_add(inner)?));
                    }
                }
                Some(held)
            }
            BasicTypeEnum::IntType(integer)
                if integer.get_bit_width() > crate::consts::WIDE_HALF_BITS =>
            {
                let halves = integer
                    .get_bit_width()
                    .div_ceil(crate::consts::WIDE_HALF_BITS);
                if halves != crate::consts::WIDE_HALVES
                    && halves != crate::consts::BROAD_HALVES
                {
                    return None;
                }
                let mut held = Vec::new();
                for index in 0..halves {
                    let index = i32::try_from(index).ok()?;
                    held.push((
                        crate::consts::WIDE_HALF_BITS,
                        false,
                        index.checked_mul(crate::consts::WIDE_HALF_BYTES)?,
                    ));
                }
                Some(held)
            }
            BasicTypeEnum::FloatType(float) if crate::is_wide_float(&float) => {
                Some(vec![
                    (64, false, 0),
                    (64, false, crate::consts::WIDE_HALF_BYTES),
                ])
            }
            other => self
                .measure(other)
                .map(|width| vec![(width, is_float(other), 0)]),
        }
    }

    /// Answers the registers one value occupies, however many that is.
    fn spread_value(
        &mut self,
        value: BasicValueEnum<'ctx>,
        temporary: &mut Vec<u8>,
    ) -> Result<Vec<u8>> {
        if let Some(held) = self.aggregates.get(&key_basic(value)).cloned() {
            return Ok(held);
        }
        if let Some(placed) = self.strewn.get(&key_basic(value)).cloned() {
            let mut held = Vec::new();
            for (offset, width, bank) in placed {
                let opcode = match bank {
                    Bank::Float => {
                        float_load_opcode(crate::consts::SPREAD_SLOT_BITS)?
                    }
                    Bank::Integer => {
                        load_opcode(crate::consts::SPREAD_SLOT_BITS)?
                    }
                    Bank::Vector => match Vector::holding(width) {
                        Some(held) => held.load(),
                        None => bail!(
                            Unsupported,
                            "no vector register carries {width} bits"
                        ),
                    },
                };
                let Ok(displacement) = i32::try_from(offset) else {
                    bail!(
                        OutOfMemory,
                        "a frame slot sits past the end of a frame"
                    );
                };
                let register = self.take()?;
                temporary.push(register);
                self.body.load(
                    opcode,
                    register,
                    stack_pointer()?,
                    displacement,
                )?;
                self.witness(offset, Touch::Read);
                held.push(register);
            }
            return Ok(held);
        }
        let wide_bits = match value {
            BasicValueEnum::IntValue(integer)
                if integer.get_type().get_bit_width()
                    > crate::consts::WIDE_HALF_BITS =>
            {
                Some(
                    self.spread_widths(integer.get_type().into()).and_then(
                        |held| constant_halves(integer, held.len()),
                    ),
                )
            }
            BasicValueEnum::FloatValue(float)
                if float.is_const()
                    && crate::is_wide_float(&float.get_type()) =>
            {
                Some(
                    wide_float_constant(float)
                        .map(|(low, high)| vec![low, high]),
                )
            }
            _ => None,
        };
        if let Some(halves) = wide_bits {
            let Some(halves) = halves else {
                bail!(
                    Unsupported,
                    "no PolyASM spread holds the wide constant {}",
                    printed(value.as_value_ref())
                );
            };
            let mut spread = Vec::new();
            for half in halves {
                let register = self.take()?;
                temporary.push(register);
                self.body.constant64(register, half)?;
                spread.push(register);
            }
            return Ok(spread);
        }
        let BasicValueEnum::StructValue(structure) = value else {
            return Ok(vec![self.value(value, temporary)?]);
        };
        let widths = self.spread(structure.get_type().into())?;
        if structure.is_null() || structure.is_undef() {
            let mut held = Vec::new();
            for _ in &widths {
                let register = self.take()?;
                temporary.push(register);
                self.body.constant32(register, 0)?;
                held.push(register);
            }
            return Ok(held);
        }
        if !structure.is_const() {
            bail!(Unsupported, "an aggregate is held in no PolyASM register");
        }
        let mut held = Vec::new();
        for index in 0..structure.count_fields() {
            let Some(field) = structure.get_field_at_index(index) else {
                bail!(Unsupported, "a struct carries no field {index}");
            };
            held.extend(self.spread_value(field, temporary)?);
        }
        Ok(held)
    }

    /// Answers where one `extractvalue` index path lands in a flattened value.
    ///
    /// [`Self::placed_fields`] flattens a nested aggregate into one list of
    /// registers, so an index path is not a register number: an index names a
    /// field of a field, and the register it reaches is wherever every earlier
    /// field's own flattening left it. Reading the first index as a register
    /// number is what a struct of scalars happens to make look right and what
    /// every struct holding a struct makes silently wrong, which is why this
    /// walks the path instead.
    ///
    /// The answer is the first register the selected element occupies and how
    /// many it occupies, because a path may stop at an aggregate and that is
    /// several registers rather than one.
    ///
    /// Nothing is answered for a type [`Self::placed_fields`] does not place,
    /// and for an array, which PolyASM holds in no register at all. Both are
    /// refused by the caller, which is where the site the refusal names is.
    fn field_path(
        &self,
        ty: BasicTypeEnum<'ctx>,
        indices: &[u32],
    ) -> Option<(usize, usize)> {
        let Some((first, rest)) = indices.split_first() else {
            return Some((0, self.placed_fields(ty)?.len()));
        };
        let BasicTypeEnum::StructType(structure) = ty else {
            return None;
        };
        let mut start = 0_usize;
        for earlier in 0..*first {
            let field = structure.get_field_type_at_index(earlier)?;
            start = start.checked_add(self.placed_fields(field)?.len())?;
        }
        let field = structure.get_field_type_at_index(*first)?;
        let (inner, count) = self.field_path(field, rest)?;
        Some((start.checked_add(inner)?, count))
    }

    /// Selects one aggregate built by replacing a field of another.
    ///
    /// The index path is walked by [`Self::field_path`], so an insertion
    /// reaches a nested field and an inserted value may itself be an aggregate
    /// occupying several registers. The refusal that is left names a value
    /// whose register count is not the count its place holds, which is a
    /// disagreement between two readings of the same type and so a guard: a
    /// module LLVM's verifier passed cannot carry one.
    fn insert(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let indices = instruction.get_indices();
        let Some(source) = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
        else {
            bail!(Unsupported, "a field insertion names no aggregate");
        };
        let Some(inserted) = instruction
            .basic_operand(1)
            .and_then(|operand| operand.value())
        else {
            bail!(Unsupported, "a field insertion names no value");
        };
        let Some((start, count)) = self.field_path(source.get_type(), &indices)
        else {
            bail!(Unsupported, "no PolyASM register holds this field path");
        };
        let mut temporary = Vec::new();
        let base = self.spread_value(source, &mut temporary)?;
        let held = self.spread_value(inserted, &mut temporary)?;
        if held.len() != count {
            bail!(
                Unsupported,
                "a field insertion writes {} registers where its place \
                 holds {count}",
                held.len()
            );
        }
        let fields = self
            .spread_fields(source.get_type())
            .unwrap_or_default();
        let built = self.define_spread(instruction, base.len())?;
        for (index, register) in base.iter().enumerate() {
            let Some(destination) = built.get(index).copied() else {
                bail!(Unsupported, "an aggregate carries no field {index}");
            };
            let source = match index.checked_sub(start) {
                Some(inner) if inner < count => {
                    match held.get(inner).copied() {
                        Some(register) => register,
                        None => bail!(
                            Unsupported,
                            "an inserted field carries no register {inner}"
                        ),
                    }
                }
                _ => *register,
            };
            let float = fields.get(index).is_some_and(|(_, held)| *held);
            self.shift(destination, source, float)?;
        }
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one field of a value PolyASM holds in more than one register.
    ///
    /// The index path is walked by [`Self::field_path`] rather than read as a
    /// register number, so a path of any depth is spelled and a struct holding
    /// a struct selects the register it actually names. A path that stops at
    /// an aggregate answers several registers, which is a spread and not a
    /// move.
    ///
    /// What still refuses is a path through an array, because
    /// [`Self::placed_fields`] places no array in registers at all: that is
    /// the placement's hole and not this selection's, and closing it is
    /// deciding how many registers an array of `n` is, which is a plan and not
    /// a table row.
    fn extract(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let indices = instruction.get_indices();
        let Some(source) = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
        else {
            bail!(Unsupported, "a field selection names no aggregate");
        };
        let Some((start, count)) = self.field_path(source.get_type(), &indices)
        else {
            bail!(Unsupported, "no PolyASM register holds this field path");
        };
        let Some(end) = start.checked_add(count) else {
            bail!(Unsupported, "a field selection reaches past its aggregate");
        };
        let mut temporary = Vec::new();
        let fields = self.spread_value(source, &mut temporary)?;
        let Some(taken) = fields.get(start..end).map(<[u8]>::to_vec) else {
            bail!(Unsupported, "an aggregate carries no field at {start}");
        };
        let banks = self
            .spread_fields(source.get_type())
            .unwrap_or_default();
        match taken[..] {
            [] => bail!(Unsupported, "a field selection names no register"),
            [only] => {
                let float = banks.get(start).is_some_and(|(_, held)| *held);
                let destination = self.define(instruction, order)?;
                self.shift(destination, only, float)?;
            }
            _ => {
                let built = self.define_spread(instruction, taken.len())?;
                for (index, register) in taken.iter().enumerate() {
                    let Some(destination) = built.get(index).copied() else {
                        bail!(
                            Unsupported,
                            "an aggregate carries no field {index}"
                        );
                    };
                    let float = start
                        .checked_add(index)
                        .and_then(|place| banks.get(place))
                        .is_some_and(|(_, held)| *held);
                    self.shift(destination, *register, float)?;
                }
            }
        }
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Emits the counting loop over one register's bits and answers where it
    /// left its result.
    ///
    /// The four bit-counting intrinsics differ only in what one pass does and
    /// what ends it, so they share the loop rather than four copies of it.
    /// The caller names the source and the width, because a value too wide for
    /// one register is this loop run once per half.
    fn counted_loop(
        &mut self,
        stem: &str,
        source: u8,
        span: u32,
    ) -> Result<u8> {
        let wide = span > 32;
        let (and, or, shift_down, equal, unequal) = if wide {
            (
                Opcode::XBand64,
                Opcode::XBor64,
                Opcode::Xshr64U,
                Opcode::Xeq64,
                Opcode::Xneq64,
            )
        } else {
            (
                Opcode::XBand32,
                Opcode::XBor32,
                Opcode::Xshr32U,
                Opcode::Xeq32,
                Opcode::Xneq32,
            )
        };
        let Ok(span32) = i32::try_from(span) else {
            bail!(Unsupported, "no PolyASM counts {span} bits");
        };
        let held = self.take()?;
        let count = self.take()?;
        let probe = self.take()?;
        let limit = self.take()?;
        let zero = self.take()?;
        self.body.binary(Opcode::Xmov, held, source)?;
        self.body.constant32(count, 0)?;
        self.body.constant32(zero, 0)?;
        self.body.constant32(limit, span32)?;
        let again = self.body.label();
        let done = self.body.label();
        self.body.bind(again)?;
        match stem {
            "ctpop" => {
                self.body.packed(equal, probe, held, zero)?;
                self.body.br_if(BrIf {
                    condition: probe,
                    label: done,
                })?;
                self.body.binary_byte(
                    if wide {
                        Opcode::Xsub64U8
                    } else {
                        Opcode::Xsub32U8
                    },
                    probe,
                    held,
                    1,
                )?;
                self.body.packed(and, held, held, probe)?;
                self.body.binary_byte(
                    if wide {
                        Opcode::Xadd64U8
                    } else {
                        Opcode::Xadd32U8
                    },
                    count,
                    count,
                    1,
                )?;
            }
            "ctlz" => {
                self.body.packed(equal, probe, count, limit)?;
                self.body.br_if(BrIf {
                    condition: probe,
                    label: done,
                })?;
                self.body.binary_byte(
                    if wide {
                        Opcode::Xsub64U8
                    } else {
                        Opcode::Xsub32U8
                    },
                    probe,
                    limit,
                    1,
                )?;
                self.body.packed(shift_down, probe, held, probe)?;
                self.body.packed(unequal, probe, probe, zero)?;
                self.body.br_if(BrIf {
                    condition: probe,
                    label: done,
                })?;
                self.body.packed_shift(
                    if wide {
                        Opcode::Xshl64U6
                    } else {
                        Opcode::Xshl32U6
                    },
                    held,
                    held,
                    1,
                )?;
                self.body.binary_byte(
                    if wide {
                        Opcode::Xadd64U8
                    } else {
                        Opcode::Xadd32U8
                    },
                    count,
                    count,
                    1,
                )?;
            }
            "cttz" => {
                self.body.packed(equal, probe, count, limit)?;
                self.body.br_if(BrIf {
                    condition: probe,
                    label: done,
                })?;
                self.body.binary_signed_byte(
                    if wide {
                        Opcode::Xband64S8
                    } else {
                        Opcode::Xband32S8
                    },
                    probe,
                    held,
                    1,
                )?;
                self.body.packed(unequal, probe, probe, zero)?;
                self.body.br_if(BrIf {
                    condition: probe,
                    label: done,
                })?;
                self.body.packed_shift(
                    if wide {
                        Opcode::Xshr64UU6
                    } else {
                        Opcode::Xshr32UU6
                    },
                    held,
                    held,
                    1,
                )?;
                self.body.binary_byte(
                    if wide {
                        Opcode::Xadd64U8
                    } else {
                        Opcode::Xadd32U8
                    },
                    count,
                    count,
                    1,
                )?;
            }
            _ => {
                self.body.packed(equal, probe, count, limit)?;
                self.body.br_if(BrIf {
                    condition: probe,
                    label: done,
                })?;
                self.body.packed_shift(
                    if wide {
                        Opcode::Xshl64U6
                    } else {
                        Opcode::Xshl32U6
                    },
                    zero,
                    zero,
                    1,
                )?;
                self.body.binary_signed_byte(
                    if wide {
                        Opcode::Xband64S8
                    } else {
                        Opcode::Xband32S8
                    },
                    probe,
                    held,
                    1,
                )?;
                self.body.packed(or, zero, zero, probe)?;
                self.body.packed_shift(
                    if wide {
                        Opcode::Xshr64UU6
                    } else {
                        Opcode::Xshr32UU6
                    },
                    held,
                    held,
                    1,
                )?;
                self.body.binary_byte(
                    if wide {
                        Opcode::Xadd64U8
                    } else {
                        Opcode::Xadd32U8
                    },
                    count,
                    count,
                    1,
                )?;
            }
        }
        self.body.jump(again)?;
        self.body.bind(done)?;
        let answer = if stem == "bitreverse" { zero } else { count };
        if answer == count {
            self.registers.release(zero);
        } else {
            self.registers.release(count);
        }
        self.registers.release(limit);
        self.registers.release(probe);
        self.registers.release(held);
        Ok(answer)
    }

    /// Selects one bit-counting intrinsic.
    ///
    /// A value that fits one register is one pass of the loop. A pair is two,
    /// composed the way the quantity itself composes: a population is the two
    /// populations added; a leading count is the high half's unless that half
    /// is empty, in which case it is a whole half plus the low half's; a
    /// trailing count is the same statement with the halves exchanged; and a
    /// reversal is each half reversed and the two put back the other way
    /// round. The answer is as wide as the value, so its high half is empty
    /// for every one of them but the reversal.
    fn counted_bits(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        stem: &str,
    ) -> Result<bool> {
        let ty = instruction.get_type().try_into().ok();
        if self.is_wide(ty) {
            return self.counted_pair(instruction, order, stem);
        }
        let span = self.width(ty)?;
        let mut temporary = Vec::new();
        let source = self.operand(instruction, 0, &mut temporary)?;
        let answer = self.counted_loop(stem, source, span)?;
        let destination = self.define(instruction, order)?;
        self.body.binary(Opcode::Xmov, destination, answer)?;
        self.registers.release(answer);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects one bit-counting intrinsic over a pair of halves.
    ///
    /// A leading count reads the high half first and a trailing one the low,
    /// because each asks whether the half it starts from is empty before it is
    /// willing to look at the other. The half it starts from is therefore the
    /// one whose emptiness is tested, and that test has to be taken before the
    /// loop consumes the register it reads.
    fn counted_pair(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        stem: &str,
    ) -> Result<bool> {
        let Some(held) = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
        else {
            bail!(Unsupported, "an intrinsic names no operand");
        };
        let mut temporary = Vec::new();
        let spread = self.spread_value(held, &mut temporary)?;
        let Some(&[low, high]) = spread.first_chunk::<2>() else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        let bits = crate::consts::WIDE_HALF_BITS;
        let Some(half) = bits.try_to_u8() else {
            bail!(Unsupported, "no PolyASM counts {bits} bits at once");
        };

        let leading = stem == "ctlz";
        let (first, second) = if leading { (high, low) } else { (low, high) };
        let empty = if matches!(stem, "ctlz" | "cttz") {
            let flag = self.take()?;
            let zero = self.take()?;
            self.body.constant32(zero, 0)?;
            self.body.packed(Opcode::Xeq64, flag, first, zero)?;
            self.registers.release(zero);
            Some(flag)
        } else {
            None
        };

        let counted_first = self.counted_loop(stem, first, bits)?;
        let counted_second = self.counted_loop(stem, second, bits)?;

        let answer = self.define_spread(instruction, 2)?;
        let (Some(answer_low), Some(answer_high)) =
            (answer.first().copied(), answer.get(1).copied())
        else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        match stem {
            "ctpop" => {
                self.body.packed(
                    Opcode::Xadd64,
                    answer_low,
                    counted_first,
                    counted_second,
                )?;
                self.body.constant32(answer_high, 0)?;
            }
            "bitreverse" => {
                self.body.binary(Opcode::Xmov, answer_low, counted_second)?;
                self.body.binary(Opcode::Xmov, answer_high, counted_first)?;
            }
            _ => {
                let Some(flag) = empty else {
                    bail!(Unsupported, "a count named no emptiness");
                };
                let reached = self.take()?;
                self.body.binary_byte(
                    Opcode::Xadd64U8,
                    reached,
                    counted_second,
                    half,
                )?;
                self.choose(
                    Opcode::XSelect64,
                    answer_low,
                    flag,
                    reached,
                    counted_first,
                )?;
                self.body.constant32(answer_high, 0)?;
                self.registers.release(reached);
            }
        }
        if let Some(flag) = empty {
            self.registers.release(flag);
        }
        self.registers.release(counted_second);
        self.registers.release(counted_first);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects one funnel shift over a pair of halves.
    ///
    /// A funnel shift joins two values end to end, turns the join through as
    /// many places as it is told, and answers one width of the result. So it is
    /// one left shift of the leading value, one right shift of the trailing
    /// one, and the two put together, and which of the two amounts is the one
    /// it is told apart from the width is the only difference between shifting
    /// left and shifting right.
    ///
    /// A turn of nothing is answered separately. The other shift would then be
    /// asked for a whole width, which is a place count no shift of a pair can
    /// name: the amount is read modulo the width, so a whole width reads as
    /// nothing and would hand back what should be shifted away.
    ///
    /// The answer's halves are claimed before anything else is held, and the
    /// second amount is made only for the shift that reads it, because this
    /// runs inside bodies whose own values fill most of the file.
    ///
    /// A turn of nothing answers whichever end the shift is reading towards,
    /// which is the leading value going left and the trailing one going right.
    fn wide_funnel(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        stem: &str,
    ) -> Result<bool> {
        let (Some(leading), Some(trailing), Some(places)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
            instruction.basic_operand(2).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "a funnel shift names too few operands");
        };
        let mut temporary = Vec::new();
        let leading = self.spread_value(leading, &mut temporary)?;
        let trailing = self.spread_value(trailing, &mut temporary)?;
        let places = self.spread_value(places, &mut temporary)?;
        let (Some(&[lead_low, lead_high]), Some(&[trail_low, trail_high])) =
            (leading.first_chunk::<2>(), trailing.first_chunk::<2>())
        else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        let Some(&turn) = places.first() else {
            bail!(Unsupported, "a wide value is not two halves");
        };

        let answer = self.define_spread(instruction, 2)?;
        let (Some(answer_low), Some(answer_high)) =
            (answer.first().copied(), answer.get(1).copied())
        else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        let taken = self.take()?;
        self.body.binary_signed_byte(
            Opcode::Xband64S8,
            taken,
            turn,
            crate::consts::WIDE_TURN_MASK,
        )?;

        let leftward = if stem == "fshl" {
            taken
        } else {
            let other = self.take()?;
            self.body.constant32(other, crate::consts::WIDE_BITS)?;
            self.body.packed(Opcode::Xsub64, other, other, taken)?;
            other
        };
        self.wide_shift(
            [lead_low, lead_high],
            [leftward, leftward],
            [answer_low, answer_high],
        )?;
        if leftward != taken {
            self.registers.release(leftward);
        }

        let rightward = if stem == "fshl" {
            let other = self.take()?;
            self.body.constant32(other, crate::consts::WIDE_BITS)?;
            self.body.packed(Opcode::Xsub64, other, other, taken)?;
            other
        } else {
            taken
        };
        let held_low = self.take()?;
        let held_high = self.take()?;
        self.wide_shift_right(
            false,
            [trail_low, trail_high],
            [rightward, rightward],
            [held_low, held_high],
        )?;
        if rightward != taken {
            self.registers.release(rightward);
        }
        self.body
            .packed(Opcode::XBor64, answer_low, answer_low, held_low)?;
        self.body.packed(
            Opcode::XBor64,
            answer_high,
            answer_high,
            held_high,
        )?;
        self.registers.release(held_high);

        self.body.constant32(held_low, 0)?;
        self.body.packed(Opcode::Xeq64, held_low, taken, held_low)?;
        let (still_low, still_high) = if stem == "fshl" {
            (lead_low, lead_high)
        } else {
            (trail_low, trail_high)
        };
        self.choose(
            Opcode::XSelect64,
            answer_low,
            held_low,
            still_low,
            answer_low,
        )?;
        self.choose(
            Opcode::XSelect64,
            answer_high,
            held_low,
            still_high,
            answer_high,
        )?;

        self.registers.release(held_low);
        self.registers.release(taken);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects one signed addition or subtraction that stops at its range.
    ///
    /// The overflow test is the one [`Self::overflowing`] makes, because it
    /// is the same question: a signed sum leaves the range when the operands
    /// share a sign the answer does not, and a signed difference leaves it
    /// when the operands differ in sign and the answer takes the right
    /// operand's. What is added here is which end it stopped at, and that is
    /// the sign of the left operand in both cases: an addition that overflows
    /// had two operands of that sign, and a subtraction that overflows
    /// answers past the end the left operand is nearest. Spreading that sign
    /// across every bit and taking the exclusive or with
    /// [`crate::consts::NARROW_SIGNED_LIMIT`] answers the high end where the
    /// sign is clear and the low end where it is set, so no branch and no
    /// second constant is named.
    ///
    /// A saturating multiplication is not answered here. It stops at an end
    /// too, but which end is the sign of a product this has not formed, and
    /// answering it from the same shape would answer the wrong end wherever
    /// the operands differ in sign.
    fn signed_saturating(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        stem: &str,
    ) -> Result<bool> {
        let operand = instruction
            .basic_operand(0)
            .and_then(|held| held.value())
            .map(|held| held.get_type());
        let span = self.width(operand)?;
        let wide = span > 32;
        let adding = stem == "sadd";
        let (arithmetic, exclusive, conjunction, select) = if wide {
            (
                if adding {
                    Opcode::Xadd64
                } else {
                    Opcode::Xsub64
                },
                Opcode::XBxor64,
                Opcode::XBand64,
                Opcode::XSelect64,
            )
        } else {
            (
                if adding {
                    Opcode::Xadd32
                } else {
                    Opcode::Xsub32
                },
                Opcode::XBxor32,
                Opcode::XBand32,
                Opcode::XSelect32,
            )
        };
        let (unsigned_shift, signed_shift, sign_shift) = if wide {
            (
                Opcode::Xshr64UU6,
                Opcode::Xshr64SU6,
                crate::consts::WIDE_SIGN_SHIFT,
            )
        } else {
            (
                Opcode::Xshr32UU6,
                Opcode::Xshr32SU6,
                crate::consts::NARROW_SIGN_SHIFT,
            )
        };
        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = self.operand(instruction, 1, &mut temporary)?;
        let raw = self.take()?;
        let flag = self.take()?;
        let held = self.take()?;
        let bound = self.take()?;
        self.body.packed(arithmetic, raw, left, right)?;
        let (first, second) = if adding { (right, raw) } else { (right, left) };
        self.body.packed(exclusive, held, left, raw)?;
        self.body.packed(exclusive, bound, first, second)?;
        self.body.packed(conjunction, held, held, bound)?;
        self.body
            .packed_shift(unsigned_shift, flag, held, sign_shift)?;
        self.body
            .packed_shift(signed_shift, bound, left, sign_shift)?;
        if wide {
            self.body
                .constant64(held, crate::consts::WIDE_SIGNED_LIMIT)?;
        } else {
            self.body
                .constant32(held, crate::consts::NARROW_SIGNED_LIMIT)?;
        }
        self.body.packed(exclusive, bound, bound, held)?;
        let destination = self.define(instruction, order)?;
        self.choose(select, destination, flag, bound, raw)?;
        self.registers.release(bound);
        self.registers.release(held);
        self.registers.release(flag);
        self.registers.release(raw);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects one arithmetic intrinsic that answers a value and a flag.
    ///
    /// A signed sum overflows when the two operands share a sign the answer
    /// does not, and a signed difference overflows when the operands differ in
    /// sign and the answer takes the subtrahend's. Both come out as one
    /// conjunction whose sign bit is the whole answer, so what separates the
    /// two is only which pair is exclusive-or'd; and moving that bit down to
    /// the ones place is what makes the flag without naming a zero to compare
    /// it against.
    ///
    /// The unsigned form asks whether the wide product has a high half at all.
    /// The signed one cannot: a negative product's high half is all ones and
    /// says nothing. What it asks instead is whether the product still sign-
    /// extends from bit thirty-one (the two arithmetic shifts agree exactly
    /// when every bit above the narrow sign repeats it), which is the same
    /// question stated where sign makes it answerable.
    fn overflowing(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        stem: &str,
    ) -> Result<bool> {
        let operand = instruction
            .basic_operand(0)
            .and_then(|held| held.value())
            .map(|held| held.get_type());
        if self.is_wide(operand) {
            return self.wide_overflowing(instruction, order, stem);
        }
        let span = self.width(operand)?;
        let wide = span > 32;
        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = self.operand(instruction, 1, &mut temporary)?;
        let value = self.take()?;
        let flag = self.take()?;
        match stem {
            "uadd" => {
                self.body.packed(
                    if wide { Opcode::Xadd64 } else { Opcode::Xadd32 },
                    value,
                    left,
                    right,
                )?;
                self.body.packed(
                    if wide { Opcode::Xult64 } else { Opcode::Xult32 },
                    flag,
                    value,
                    left,
                )?;
            }
            "usub" => {
                self.body.packed(
                    if wide { Opcode::Xsub64 } else { Opcode::Xsub32 },
                    value,
                    left,
                    right,
                )?;
                self.body.packed(
                    if wide { Opcode::Xult64 } else { Opcode::Xult32 },
                    flag,
                    left,
                    right,
                )?;
            }
            "umul" if !wide => {
                let widened = self.take()?;
                let other = self.take()?;
                self.body.binary(Opcode::Zext32, widened, left)?;
                self.body.binary(Opcode::Zext32, other, right)?;
                self.body.packed(Opcode::XMul64, value, widened, other)?;
                self.body.packed_shift(
                    Opcode::Xshr64UU6,
                    widened,
                    value,
                    32,
                )?;
                self.body.constant32(other, 0)?;
                self.body.packed(Opcode::Xneq64, flag, widened, other)?;
                self.registers.release(other);
                self.registers.release(widened);
            }
            "sadd" | "ssub" => {
                let adding = stem == "sadd";
                let held = self.take()?;
                let other = self.take()?;
                let exclusive = if wide {
                    Opcode::XBxor64
                } else {
                    Opcode::XBxor32
                };
                self.body.packed(
                    match (adding, wide) {
                        (true, false) => Opcode::Xadd32,
                        (true, true) => Opcode::Xadd64,
                        (false, false) => Opcode::Xsub32,
                        (false, true) => Opcode::Xsub64,
                    },
                    value,
                    left,
                    right,
                )?;
                let (first, second) = if adding {
                    (right, value)
                } else {
                    (right, left)
                };
                self.body.packed(exclusive, held, left, value)?;
                self.body.packed(exclusive, other, first, second)?;
                self.body.packed(
                    if wide {
                        Opcode::XBand64
                    } else {
                        Opcode::XBand32
                    },
                    held,
                    held,
                    other,
                )?;
                self.body.packed_shift(
                    if wide {
                        Opcode::Xshr64UU6
                    } else {
                        Opcode::Xshr32UU6
                    },
                    flag,
                    held,
                    if wide {
                        crate::consts::WIDE_SIGN_SHIFT
                    } else {
                        crate::consts::NARROW_SIGN_SHIFT
                    },
                )?;
                self.registers.release(other);
                self.registers.release(held);
            }
            "smul" if !wide => {
                let widened = self.take()?;
                let other = self.take()?;
                self.body.binary(Opcode::Sext32, widened, left)?;
                self.body.binary(Opcode::Sext32, other, right)?;
                self.body.packed(Opcode::XMul64, value, widened, other)?;
                self.body.packed_shift(
                    Opcode::Xshr64SU6,
                    widened,
                    value,
                    crate::consts::NARROW_SIGN_SHIFT,
                )?;
                self.body.packed_shift(
                    Opcode::Xshr64SU6,
                    other,
                    value,
                    crate::consts::WIDE_SIGN_SHIFT,
                )?;
                self.body.packed(Opcode::Xneq64, flag, widened, other)?;
                self.registers.release(other);
                self.registers.release(widened);
            }
            "umul" | "smul" => {
                let signed = stem == "smul";
                let high = self.take()?;
                let other = self.take()?;
                self.body.quaternary(
                    if signed {
                        Opcode::Xwidemul64S
                    } else {
                        Opcode::Xwidemul64U
                    },
                    value,
                    high,
                    left,
                    right,
                )?;
                if signed {
                    self.body.packed_shift(
                        Opcode::Xshr64SU6,
                        other,
                        value,
                        crate::consts::WIDE_SIGN_SHIFT,
                    )?;
                } else {
                    self.body.constant32(other, 0)?;
                }
                self.body.packed(Opcode::Xneq64, flag, high, other)?;
                self.registers.release(other);
                self.registers.release(high);
            }
            _ => {
                self.registers.release(flag);
                self.registers.release(value);
                self.discard(temporary);
                return Ok(false);
            }
        }
        self.aggregates
            .insert(key_value(instruction), vec![value, flag]);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects one width or representation change between integers.
    ///
    /// The extension rows name the three narrow widths they read from, and a
    /// widening out of any other width is a plain move: the source register
    /// already carries every bit the answer has, because the only widths left
    /// are a whole register and the boolean the comparison rows write as one
    /// or nothing. A truncation and the two pointer casts are moves for the
    /// same reason, from the other side.
    ///
    /// Everything else is named rather than moved. An integer move was the
    /// default here and a default is a claim about opcodes nobody listed, so
    /// a conversion this does not know answers a refusal that says which one
    /// it was instead of a register that happens to hold the right bits.
    ///
    /// The three extension rows read the register a width occupies and not
    /// the width a type states, and those two are the same number only at
    /// eight, sixteen and thirty two. Every other integer states fewer bits
    /// than its register holds, and nothing reads them at the use, so a
    /// register carrying such a width carries the stated bits and nothing
    /// above them. A truncation *into* one of those widths is what has to
    /// say so, and it says it with a pair of shifts that raise the stated top
    /// bit to the top of the register and bring it back down unsigned.
    ///
    /// Holding it at the truncation rather than at each reading is what keeps
    /// a bit cheap: a comparison already writes one or nothing, so widening
    /// one stays the single row it was, and the bodies that read a bit
    /// sixteen and thirty one times pay nothing for a bit that was never
    /// made by a truncation.
    ///
    /// A sign extension is the exception, because no row reads a sign that
    /// sits below bit seven. It answers the same pair of shifts, closed
    /// signed. That is what a one bit sign extension needs: the sign of a
    /// value whose only bit *is* its sign sits at bit zero, and the row that
    /// reads bit seven answered the bit itself instead of every bit.
    fn convert(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let source = self.operand(instruction, 0, &mut temporary)?;
        let from = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
            .map(|operand| operand.get_type());
        let into = BasicTypeEnum::try_from(instruction.get_type()).ok();
        if instruction.get_opcode() == InstructionOpcode::BitCast
            && let Some((held, _)) = into.and_then(laned)
            && let Some((source_register, _)) =
                from.and_then(|ty| ty.try_into().ok()).and_then(laned)
        {
            if held != source_register {
                bail!(
                    Unsupported,
                    "a bitcast between two vector registers of unlike width \
                     is no step the registry names"
                );
            }
            let Some(bits) = held.bits() else {
                bail!(Unsupported, "a vector register states no width");
            };
            let destination = self.define(instruction, order)?;
            self.moved(Moving {
                width: bits,
                bank: Bank::Vector,
                destination,
                source,
            })?;
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let narrow = self.width(from)?;
        let narrowing = match instruction.get_opcode() {
            InstructionOpcode::SExt => declared_bits(from)
                .filter(|stated| *stated < narrow)
                .map(|stated| (Opcode::Xshr64SU6, stated)),
            InstructionOpcode::Trunc => declared_bits(into)
                .filter(|stated| {
                    into.and_then(|held| self.measure(held))
                        .is_some_and(|held| *stated < held)
                })
                .map(|stated| (Opcode::Xshr64UU6, stated)),
            _ => None,
        };
        if let Some((closing, stated)) = narrowing {
            let Some(amount) = u64::BITS
                .checked_sub(stated)
                .and_then(|amount| u8::try_from(amount).ok())
            else {
                bail!(
                    Unsupported,
                    "a width change at {stated} bits names a shift no \
                     register answers"
                );
            };
            let destination = self.define(instruction, order)?;
            self.body.packed_shift(
                Opcode::Xshl64U6,
                destination,
                source,
                amount,
            )?;
            self.body
                .packed_shift(closing, destination, destination, amount)?;
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let opcode = match (instruction.get_opcode(), narrow) {
            (InstructionOpcode::ZExt, 8) => Opcode::Zext8,
            (InstructionOpcode::ZExt, 16) => Opcode::Zext16,
            (InstructionOpcode::ZExt, 32) => Opcode::Zext32,
            (InstructionOpcode::SExt, 8) => Opcode::Sext8,
            (InstructionOpcode::SExt, 16) => Opcode::Sext16,
            (InstructionOpcode::SExt, 32) => Opcode::Sext32,
            (InstructionOpcode::BitCast, _) => self.crossing(Crossing {
                from: from.and_then(|ty| ty.try_into().ok()),
                into: instruction.get_type().try_into().ok(),
            })?,
            (
                InstructionOpcode::Trunc
                | InstructionOpcode::PtrToInt
                | InstructionOpcode::IntToPtr
                | InstructionOpcode::AddrSpaceCast
                | InstructionOpcode::ZExt
                | InstructionOpcode::SExt,
                _,
            ) => Opcode::Xmov,
            (other, _) => bail!(
                Unsupported,
                "LLVM {other:?} is no conversion the integer file answers \
                 with a move"
            ),
        };
        let destination = self.define(instruction, order)?;
        self.body.binary(opcode, destination, source)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one call, direct or through an address.
    ///
    /// Arguments past the register window go to the caller's frame and their
    /// block's address travels in the last register of the window.
    ///
    /// The answer is taken out of as many registers as the flattening names,
    /// and never out of as many as the answer's *kind* suggests. A struct was
    /// the only answer read as more than one, so a record answering a pair
    /// left its high half in the register the callee placed it in and the
    /// caller went looking for the value as a constant it could fold. What
    /// [`Lowering::ret`] writes and what this reads are now the same count,
    /// answered by the same flattening on both sides of the call.
    fn call(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let arity = instruction.get_num_operands().saturating_sub(1);
        let Some(callee) = instruction
            .basic_operand(arity)
            .and_then(|operand| operand.value())
        else {
            bail!(Unsupported, "a call names no callee");
        };
        let BasicValueEnum::PointerValue(pointer) = callee else {
            bail!(Unsupported, "a call names an indirect callee");
        };
        if let Some(template) = inline_assembly(pointer) {
            if !template.is_empty() {
                bail!(Unsupported, "no PolyASM spells the assembly {template}");
            }
            if !instruction.get_type().is_void_type() {
                bail!(Unsupported, "an assembly barrier answers a value");
            }
            self.expire(instruction, order);
            return Ok(());
        }
        let name = pointer.get_name().to_string_lossy().into_owned();
        if crate::is_transparent(name.as_str()) {
            self.expire(instruction, order);
            return Ok(());
        }
        if crate::names_memory_copy(name.as_str()) {
            return self.memory_copy(instruction, order);
        }
        if crate::names_memory_move(name.as_str()) {
            return self.memory_move(instruction, order);
        }
        if crate::names_memory_set(name.as_str()) {
            return self.memory_set(instruction, order);
        }
        if crate::names_memory_compare(name.as_str()) {
            return self.memory_compare(instruction, order);
        }
        if name.starts_with(crate::consts::INTRINSIC_PREFIX)
            && self.intrinsic(instruction, order, name.as_str())?
        {
            return Ok(());
        }
        let intrinsic = name.starts_with(crate::consts::INTRINSIC_PREFIX);
        let mut name = name;
        let mut resolved = self
            .environment
            .callees
            .get(&name)
            .map(|(callee, symbol)| (*callee, symbol.clone()));
        let under = if intrinsic && resolved.is_none() {
            intrinsic_record(name.as_str())
        } else {
            None
        };
        if let Some(under) = under
            && let Some(held) = self
                .environment
                .callees
                .get(under)
                .map(|(callee, symbol)| (*callee, symbol.clone()))
        {
            resolved = Some(held);
            name = String::from(under);
        }
        if intrinsic && resolved.is_none() {
            match under {
                Some(under) => bail!(
                    Unsupported,
                    "{name} is answered by the record {under}, which is the \
                     name the library gives that body, and this image \
                     carries no such record"
                ),
                None => bail!(
                    Unsupported,
                    "{name} is an intrinsic this lane spells no step for, \
                     and LLVM gives an intrinsic no body, so the image holds \
                     no record to enter and no address to enter one through"
                ),
            }
        }
        let mut temporary = Vec::new();
        let through = match resolved {
            Some(_) => None,
            None => Some(self.value(callee, &mut temporary)?),
        };
        let mut placed = Vec::new();
        for index in 0..arity {
            let Some(operand) =
                instruction.basic_operand(index).and_then(|held| held.value())
            else {
                bail!(Unsupported, "a call names no operand {index}");
            };
            placed.extend(self.spread_value(operand, &mut temporary)?);
        }
        let mut classes = Vec::new();
        for index in 0..arity {
            let Some(operand) =
                instruction.basic_operand(index).and_then(|held| held.value())
            else {
                continue;
            };
            match self.spread_fields(operand.get_type()) {
                None => classes.push(false),
                Some(fields) => {
                    classes.extend(fields.into_iter().map(|(_, held)| held))
                }
            }
        }
        let window = usize::from(self.window);
        let Divided { carried, spilled } = split(placed.len(), window);
        if spilled != 0 {
            let block = self.take()?;
            self.body.binary_immediate(
                Opcode::Xadd64U32,
                block,
                stack_pointer()?,
                self.overflow,
            )?;
            for step in 0..spilled {
                let Some(value) = placed.get(carried + step).copied() else {
                    break;
                };
                let float =
                    classes.get(carried + step).copied().unwrap_or(false);
                let opcode = if float {
                    Opcode::Fstore64LeO32
                } else {
                    Opcode::XStore64LeO32
                };
                let Ok(at) = i32::try_from(
                    u32::from_usize_or_max(step)
                        .saturating_mul(crate::consts::OVERFLOW_STRIDE),
                ) else {
                    bail!(OutOfMemory, "an argument sits past the frame");
                };
                self.body.store(opcode, block, at, value)?;
            }
            let slot = u8::from_usize_or_max(carried);
            self.body.binary(Opcode::Xmov, slot, block)?;
            self.registers.release(block);
        }
        for (index, value) in placed.iter().take(carried).enumerate() {
            let slot = u8::from_usize_or_max(index);
            let float = classes.get(index).copied().unwrap_or(false);
            self.shift(slot, *value, float)?;
        }
        match (resolved, through) {
            (Some((Callee::Record(record), symbol)), _) => {
                self.body.call_record(record, symbol.as_str())?
            }
            (Some((Callee::Host(id), symbol)), _) => {
                self.body.call_host(id, symbol.as_str())?
            }
            (None, Some(register)) => self.body.call_indirect(register)?,
            (None, None) => {
                bail!(Unsupported, "{name} reaches no record and no address")
            }
        }
        self.discard(temporary);
        self.expire(instruction, order);
        if instruction.get_type().is_void_type() {
            return Ok(());
        }
        let answered = instruction.get_type().try_into().ok();
        let answering = answered
            .and_then(|ty| self.spread_fields(ty))
            .unwrap_or_default();
        if answering.len() > 1 {
            let held = self.define_spread(instruction, answering.len())?;
            for (index, register) in held.iter().enumerate() {
                let float =
                    answering.get(index).is_some_and(|(_, held)| *held);
                self.shift(*register, u8::from_usize_or_max(index), float)?;
            }
            return Ok(());
        }
        let destination = self.define(instruction, order)?;
        let float = answering.first().is_some_and(|(_, held)| *held);
        self.shift(destination, 0, float)
    }

    /// Selects [`Opcode::MemoryCopy`] where the call promises no overlap.
    ///
    /// The row names its operands in the order the call declares them — the
    /// destination, the source, and the count — so the three registers the
    /// row reads are the three the call already computed, read where they
    /// stand. Nothing is moved into an argument place, because nothing is
    /// entered: a row is a step and not a call, and moving a value into
    /// register zero to name it there would be three copies made for a
    /// spelling that reads register numbers directly.
    ///
    /// A volatile flag stands past the count on the intrinsic spelling and is
    /// not read. It states that the operation may not be elided, and this
    /// elides nothing.
    #[inline]
    fn memory_copy(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let destination = self.operand(instruction, 0, &mut temporary)?;
        let source = self.operand(instruction, 1, &mut temporary)?;
        let count = self.operand(instruction, 2, &mut temporary)?;
        self.body
            .ternary(Opcode::MemoryCopy, destination, source, count)?;
        if instruction.get_type().is_void_type() {
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let guarded = self.holding(&[destination]);
        let answered = self.define(instruction, order)?;
        self.unhold(guarded);
        self.shift(answered, destination, false)?;
        self.discard(temporary);
        Ok(())
    }

    /// Selects [`Opcode::MemoryMove`], the row that promises nothing about
    /// overlap and is the one a `memmove` spelling names.
    ///
    /// Operands and the unread volatile flag stand exactly as
    /// [`Self::memory_copy`] describes them.
    #[inline]
    fn memory_move(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let destination = self.operand(instruction, 0, &mut temporary)?;
        let source = self.operand(instruction, 1, &mut temporary)?;
        let count = self.operand(instruction, 2, &mut temporary)?;
        self.body
            .ternary(Opcode::MemoryMove, destination, source, count)?;
        if instruction.get_type().is_void_type() {
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let guarded = self.holding(&[destination]);
        let answered = self.define(instruction, order)?;
        self.unhold(guarded);
        self.shift(answered, destination, false)?;
        self.discard(temporary);
        Ok(())
    }

    /// Selects [`Opcode::MemorySet`], whose second operand is the fill byte
    /// rather than a second run.
    ///
    /// Operands and the unread volatile flag stand exactly as
    /// [`Self::memory_copy`] describes them.
    #[inline]
    fn memory_set(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let destination = self.operand(instruction, 0, &mut temporary)?;
        let fill = self.operand(instruction, 1, &mut temporary)?;
        let count = self.operand(instruction, 2, &mut temporary)?;
        self.body
            .ternary(Opcode::MemorySet, destination, fill, count)?;
        if instruction.get_type().is_void_type() {
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let guarded = self.holding(&[destination]);
        let answered = self.define(instruction, order)?;
        self.unhold(guarded);
        self.shift(answered, destination, false)?;
        self.discard(temporary);
        Ok(())
    }

    /// Selects [`Opcode::MemoryCompare`], the one memory row that writes a
    /// register.
    ///
    /// [`Self::define`] retires this instruction's operands before the step
    /// reading them exists, so the answer register may be handed the register
    /// one of the runs still stands in. That is why the three are held across
    /// the definition here and nowhere else: the three rows that answer
    /// nothing reach no definition at all, so nothing stands between their
    /// operands and the step that reads them.
    #[inline]
    fn memory_compare(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = self.operand(instruction, 1, &mut temporary)?;
        let count = self.operand(instruction, 2, &mut temporary)?;
        let guarded = self.holding(&[left, right, count]);
        let answered = self.define(instruction, order)?;
        self.unhold(guarded);
        self.body.quaternary(
            Opcode::MemoryCompare,
            answered,
            left,
            right,
            count,
        )?;
        self.discard(temporary);
        Ok(())
    }

    /// Selects `llvm.abs` over a pair of halves.
    ///
    /// A pair's sign is the sign of its high half alone, so the test is one
    /// signed comparison of that half against nothing, and the negation is
    /// the pair subtraction the ISA already carries a borrow through. Both
    /// the negation and the original are computed and the answer chosen a
    /// half at a time, because a branch here would be a branch inside an
    /// expression and both halves have to agree about which pair was taken.
    ///
    /// The second operand states whether the most negative value is poison.
    /// Nothing is read from it: the negation of that value is itself either
    /// way, so the answer this writes is a value the poison case permits.
    fn wide_abs(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<bool> {
        let Some(held) =
            instruction.basic_operand(0).and_then(|operand| operand.value())
        else {
            bail!(Unsupported, "an intrinsic names no operand");
        };
        let mut temporary = Vec::new();
        let spread = self.spread_value(held, &mut temporary)?;
        let Some(&[low, high]) = spread.first_chunk::<2>() else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        let empty = self.take()?;
        let flag = self.take()?;
        let negated_low = self.take()?;
        let negated_high = self.take()?;
        self.body.constant32(empty, 0)?;
        self.body.senary(
            Opcode::Xsub128,
            [negated_low, negated_high, empty, empty, low, high],
        )?;
        self.body.packed(Opcode::Xslt64, flag, high, empty)?;
        let answer = self.define_spread(instruction, 2)?;
        let (Some(answer_low), Some(answer_high)) =
            (answer.first().copied(), answer.get(1).copied())
        else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        self.choose(
            Opcode::XSelect64,
            answer_low,
            flag,
            negated_low,
            low,
        )?;
        self.choose(
            Opcode::XSelect64,
            answer_high,
            flag,
            negated_high,
            high,
        )?;
        self.registers.release(negated_high);
        self.registers.release(negated_low);
        self.registers.release(flag);
        self.registers.release(empty);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects `llvm.umin` and its three neighbours where the value is a pair.
    ///
    /// The arm that answers these four read its operand's width and asked
    /// only whether it was wider than a word, with no test for a pair over
    /// it, so a pair fell past the open-coding entirely and was left as a call
    /// to a record no sysroot carries. Every neighbouring arm -- the
    /// magnitude, the unsigned saturating pair, the funnel, the byte
    /// reversal -- tests for a pair first and turns aside to a body of its
    /// own, and `tests/fixtures/wide-choices.ll` stood refused at all ninety
    /// of its arguments over six bodies saying so.
    ///
    /// What the body is, is [`Lowering::wide_compare`]'s ordering and
    /// [`Lowering::select`]'s pair choice, one after the other: which pair is
    /// the smaller is one question about the high halves and, where those are
    /// equal, the unsigned question about the low ones, and the answer is the
    /// two halves of whichever pair that flag names. The low halves are always
    /// compared unsigned because a low half carries no sign whatever the whole
    /// value's is, which is the same reading the ordering makes.
    ///
    /// The flag is built before the answer's registers are asked for, for the
    /// reason [`Lowering::wide_compare`] gives: an operand whose last reading
    /// is this intrinsic is retired by the definition, and a comparison
    /// reading it after the answer had been seated on it would read the
    /// answer. The two choices then stand under [`Lowering::unspoiled`],
    /// because a pair's answer is written a half at a time and the half
    /// written first can be the half the second choice still reads.
    fn wide_choice(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        stem: &str,
    ) -> Result<bool> {
        let (Some(first), Some(second)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "an intrinsic names fewer than two operands");
        };
        let mut temporary = Vec::new();
        let left = self.spread_value(first, &mut temporary)?;
        let right = self.spread_value(second, &mut temporary)?;
        let (Some(&[left_low, left_high]), Some(&[right_low, right_high])) =
            (left.first_chunk::<2>(), right.first_chunk::<2>())
        else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        let signed = matches!(stem, "smin" | "smax");
        let flag = self.take()?;
        let held = self.take()?;
        let other = self.take()?;
        self.body.packed(
            if signed {
                Opcode::Xslt64
            } else {
                Opcode::Xult64
            },
            flag,
            left_high,
            right_high,
        )?;
        self.body.packed(Opcode::Xeq64, held, left_high, right_high)?;
        self.body.packed(Opcode::Xult64, other, left_low, right_low)?;
        self.body.packed(Opcode::XBand32, held, held, other)?;
        self.body.packed(Opcode::XBor32, flag, flag, held)?;
        self.registers.release(other);
        self.registers.release(held);
        let smaller = matches!(stem, "umin" | "smin");
        let (taken_low, taken_high, other_low, other_high) = if smaller {
            (left_low, left_high, right_low, right_high)
        } else {
            (right_low, right_high, left_low, left_high)
        };
        let guarded = self.holding(&[
            flag, left_low, left_high, right_low, right_high,
        ]);
        let answer = self.define_spread(instruction, 2)?;
        self.guard(&answer);
        let (Some(answer_low), Some(answer_high)) =
            (answer.first().copied(), answer.get(1).copied())
        else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        let (into, moves) = self.unspoiled(
            &[answer_low, answer_high],
            &[
                &[flag, taken_low, other_low],
                &[flag, taken_high, other_high],
            ],
        )?;
        self.guard(&into);
        let (Some(into_low), Some(into_high)) =
            (into.first().copied(), into.get(1).copied())
        else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        self.choose(Opcode::XSelect64, into_low, flag, taken_low, other_low)?;
        self.choose(
            Opcode::XSelect64,
            into_high,
            flag,
            taken_high,
            other_high,
        )?;
        self.unspoil(moves)?;
        self.unhold(guarded);
        self.registers.release(flag);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects `llvm.copysign` where the float is narrower than any float
    /// register the machine carries.
    ///
    /// A half is carried in the integer bank as its own bits, so the sign is
    /// moved with the two masks the width names rather than with the float
    /// instruction: the magnitude operand keeps every bit but its sign and
    /// the sign operand contributes that one bit and nothing else. Both masks
    /// name the same width, so the register this writes carries no bit above
    /// the float's own, which is what the softfloat bodies reading it expect.
    fn narrow_copysign(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<bool> {
        let mut temporary = Vec::new();
        let magnitude = self.operand(instruction, 0, &mut temporary)?;
        let sign = self.operand(instruction, 1, &mut temporary)?;
        let mask = self.take()?;
        let kept = self.take()?;
        let taken = self.take()?;
        self.body
            .constant32(mask, crate::consts::NARROW_FLOAT_MAGNITUDE)?;
        self.body.packed(Opcode::XBand32, kept, magnitude, mask)?;
        self.body.constant32(mask, crate::consts::NARROW_FLOAT_SIGN)?;
        self.body.packed(Opcode::XBand32, taken, sign, mask)?;
        let destination = self.define(instruction, order)?;
        self.body.packed(Opcode::XBor32, destination, kept, taken)?;
        self.registers.release(taken);
        self.registers.release(kept);
        self.registers.release(mask);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects `llvm.copysign` where the float is a pair of registers.
    ///
    /// A quadruple float keeps its sign in the high half, so the low half is
    /// the magnitude operand's own and the high half is that operand's bits
    /// without their sign beside the sign operand's sign bit. The sign bit is
    /// taken as the complement of the magnitude mask rather than named again,
    /// because a wide half fills its register and the two masks cannot then
    /// disagree about which bit the sign is.
    fn wide_copysign(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<bool> {
        let (Some(magnitude), Some(sign)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "an intrinsic names fewer than two operands");
        };
        let mut temporary = Vec::new();
        let magnitude = self.spread_value(magnitude, &mut temporary)?;
        let sign = self.spread_value(sign, &mut temporary)?;
        let (Some(&[low, high]), Some(signed)) =
            (magnitude.first_chunk::<2>(), sign.get(1).copied())
        else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        let mask = self.take()?;
        let kept = self.take()?;
        let taken = self.take()?;
        self.body
            .constant64(mask, crate::consts::WIDE_FLOAT_MAGNITUDE)?;
        self.body.packed(Opcode::XBand64, kept, high, mask)?;
        self.body.binary(Opcode::XBnot64, mask, mask)?;
        self.body.packed(Opcode::XBand64, taken, signed, mask)?;
        let answer = self.define_spread(instruction, 2)?;
        let (Some(answer_low), Some(answer_high)) =
            (answer.first().copied(), answer.get(1).copied())
        else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        self.body.binary(Opcode::Xmov, answer_low, low)?;
        self.body.packed(Opcode::XBor64, answer_high, kept, taken)?;
        self.registers.release(taken);
        self.registers.release(kept);
        self.registers.release(mask);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects `llvm.is.fpclass` where the float is a pair of registers.
    ///
    /// A quadruple occupies no floating register, so the registry's bitcast
    /// names no width that reaches it and there is nothing here for a bitcast
    /// to do: the value already lies in the integer bank as two halves. Every
    /// bound a classification reads is then a comparison of two pairs, which
    /// is an integer question this frontend already answers, and the whole of
    /// what was missing was a reading of it at this width.
    ///
    /// The ladder is [`Self::floating_class`]'s, step for step: the magnitude
    /// is the value without its sign, how far up the row of four classes it
    /// stands is the count of bounds it clears, a NaN is the one magnitude
    /// above infinity, and the answer is the named mask read at the place the
    /// class stands in. What differs is only that each comparison is
    /// [`Self::wide_below`] over a pair rather than one instruction over a
    /// register, and that a bound clears where the value does *not* stand
    /// below it, since PolyASM's pair comparison is spelled one way round.
    ///
    /// The sign is read off the high half alone. A pair keeps its sign there
    /// and the low half says nothing about it, which is the same reading
    /// [`Self::wide_copysign`] makes.
    fn wide_floating_class(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        value: BasicValueEnum<'ctx>,
    ) -> Result<bool> {
        let Some(chosen) = instruction
            .basic_operand(1)
            .and_then(|operand| operand.value())
            .and_then(literal)
        else {
            bail!(
                Unsupported,
                "a floating class test names no constant class mask"
            );
        };
        let Ok(mask) = i32::try_from(chosen) else {
            bail!(
                Unsupported,
                "a class mask names more classes than an immediate spells"
            );
        };
        let (
            Some((magnitude_mask_low, magnitude_mask_high)),
            Some((normal_low, normal_high)),
            Some((infinite_low, infinite_high)),
            Some((quiet_low, quiet_high)),
        ) = (
            halves_of_bits(crate::consts::QUAD_FLOAT_MAGNITUDE),
            halves_of_bits(crate::consts::QUAD_FLOAT_SMALLEST_NORMAL),
            halves_of_bits(crate::consts::QUAD_FLOAT_INFINITE),
            halves_of_bits(crate::consts::QUAD_FLOAT_QUIET),
        )
        else {
            bail!(Unsupported, "a quadruple bound is not two halves");
        };

        let mut temporary = Vec::new();
        let spread = self.spread_value(value, &mut temporary)?;
        let Some(&[low, high]) = spread.first_chunk::<2>() else {
            bail!(Unsupported, "a wide value is not two halves");
        };
        let magnitude_low = self.take()?;
        let magnitude_high = self.take()?;
        let bound_low = self.take()?;
        let bound_high = self.take()?;
        let rank = self.take()?;
        let apart = self.take()?;
        let quiet = self.take()?;
        let sign = self.take()?;

        self.body.constant64(bound_low, magnitude_mask_low)?;
        self.body.constant64(bound_high, magnitude_mask_high)?;
        self.body
            .packed(Opcode::XBand64, magnitude_low, low, bound_low)?;
        self.body
            .packed(Opcode::XBand64, magnitude_high, high, bound_high)?;

        self.body.constant64(bound_low, 0)?;
        self.body.packed(Opcode::Xslt64, sign, high, bound_low)?;

        self.body.constant64(bound_high, 0)?;
        self.wide_below(
            rank,
            [bound_low, bound_high],
            [magnitude_low, magnitude_high],
        )?;

        self.body.constant64(bound_low, normal_low)?;
        self.body.constant64(bound_high, normal_high)?;
        self.wide_below(
            apart,
            [magnitude_low, magnitude_high],
            [bound_low, bound_high],
        )?;
        self.body.binary_signed_byte(
            Opcode::Xbxor32S8,
            apart,
            apart,
            crate::consts::FLAG_BIT,
        )?;
        self.body.packed(Opcode::Xadd64, rank, rank, apart)?;

        self.body.constant64(bound_low, infinite_low)?;
        self.body.constant64(bound_high, infinite_high)?;
        self.wide_below(
            apart,
            [magnitude_low, magnitude_high],
            [bound_low, bound_high],
        )?;
        self.body.binary_signed_byte(
            Opcode::Xbxor32S8,
            apart,
            apart,
            crate::consts::FLAG_BIT,
        )?;
        self.body.packed(Opcode::Xadd64, rank, rank, apart)?;
        self.wide_below(
            apart,
            [bound_low, bound_high],
            [magnitude_low, magnitude_high],
        )?;

        self.body.constant64(bound_low, quiet_low)?;
        self.body.constant64(bound_high, quiet_high)?;
        self.body
            .packed(Opcode::XBand64, magnitude_low, low, bound_low)?;
        self.body
            .packed(Opcode::XBand64, magnitude_high, high, bound_high)?;
        self.body.packed(
            Opcode::XBor64,
            magnitude_low,
            magnitude_low,
            magnitude_high,
        )?;
        self.body.constant64(bound_low, 0)?;
        self.body
            .packed(Opcode::Xneq64, quiet, magnitude_low, bound_low)?;

        self.body.binary_byte(
            Opcode::Xadd64U8,
            bound_low,
            rank,
            crate::consts::POSITIVE_CLASS_BASE,
        )?;
        self.body.constant64(
            bound_high,
            i64::from(crate::consts::NEGATIVE_CLASS_BASE),
        )?;
        self.body
            .packed(Opcode::Xsub64, bound_high, bound_high, rank)?;
        self.choose(
            Opcode::XSelect64,
            rank,
            sign,
            bound_high,
            bound_low,
        )?;
        self.choose(Opcode::XSelect64, bound_high, apart, quiet, rank)?;
        self.body.constant64(bound_low, i64::from(mask))?;
        self.body
            .packed(Opcode::Xshr64U, bound_low, bound_low, bound_high)?;
        let destination = self.define(instruction, order)?;
        self.body.binary_signed_byte(
            Opcode::Xband64S8,
            destination,
            bound_low,
            crate::consts::FLAG_BIT,
        )?;

        self.registers.release(sign);
        self.registers.release(quiet);
        self.registers.release(apart);
        self.registers.release(rank);
        self.registers.release(bound_high);
        self.registers.release(bound_low);
        self.registers.release(magnitude_high);
        self.registers.release(magnitude_low);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Selects `llvm.is.fpclass`, which asks which of ten classes a float is
    /// in and answers whether that class is one of the ones named.
    ///
    /// PolyASM names no instruction that classifies a float, and it needs
    /// none: every class is a range of the value's magnitude, and the bits of
    /// a float are an integer the machine compares like any other. So the
    /// float is moved into the integer file once, by the registry's own
    /// bitcast, and everything after that is integer arithmetic.
    ///
    /// The classes are tested together rather than one at a time. The four a
    /// number can be in stand in a row that the mask reads upwards for a
    /// positive value and downwards for a negative one, so how far up that row
    /// the magnitude stands is counted once, by adding the three bounds it
    /// clears: above zero, at or above the smallest normal, at or above
    /// infinity. The place in the mask is that count read from whichever end
    /// the sign names. A NaN is the one magnitude above infinity and its two
    /// classes are told apart by a single mantissa bit, so it is the other arm
    /// of one choice. The answer is then the named mask, shifted down to the
    /// place the class stands in and read at its lowest bit, which is what a
    /// mask means.
    ///
    /// Testing the classes one at a time would name each of the ten and
    /// combine what they answered, which is the same answer at four times the
    /// steps and with the mask's own order restated ten times.
    fn floating_class(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<bool> {
        let Some(held) =
            instruction.basic_operand(0).and_then(|operand| operand.value())
        else {
            bail!(Unsupported, "a floating class test names no value");
        };
        let BasicValueEnum::FloatValue(float) = held else {
            bail!(
                Unsupported,
                "a floating class test reads what is no single float"
            );
        };
        let ty = float.get_type();
        if crate::is_wide_float(&ty) {
            return self.wide_floating_class(instruction, order, held);
        }
        let narrow = crate::is_narrow_float(&ty);
        if narrow && !crate::is_half_float(&ty) {
            bail!(
                Unsupported,
                "a float this tree states no format for is one this \
                 classifies no bits of"
            );
        }
        let Some(chosen) = instruction
            .basic_operand(1)
            .and_then(|operand| operand.value())
            .and_then(literal)
        else {
            bail!(
                Unsupported,
                "a floating class test names no constant class mask"
            );
        };
        let Ok(mask) = i32::try_from(chosen) else {
            bail!(
                Unsupported,
                "a class mask names more classes than an immediate spells"
            );
        };
        let wide = self.width(Some(ty.into()))? > 32;
        let (
            bitcast,
            conjoin,
            below,
            at_or_below,
            signed_below,
            add,
            add_place,
            subtract,
            shift,
            keep_bit,
            select,
        ) = if wide {
            (
                Opcode::BitcastIntFromFloat64,
                Opcode::XBand64,
                Opcode::Xult64,
                Opcode::Xulteq64,
                Opcode::Xslt64,
                Opcode::Xadd64,
                Opcode::Xadd64U8,
                Opcode::Xsub64,
                Opcode::Xshr64U,
                Opcode::Xband64S8,
                Opcode::XSelect64,
            )
        } else {
            (
                Opcode::BitcastIntFromFloat32,
                Opcode::XBand32,
                Opcode::Xult32,
                Opcode::Xulteq32,
                Opcode::Xslt32,
                Opcode::Xadd32,
                Opcode::Xadd32U8,
                Opcode::Xsub32,
                Opcode::Xshr32U,
                Opcode::Xband32S8,
                Opcode::XSelect32,
            )
        };

        let mut temporary = Vec::new();
        let source = self.operand(instruction, 0, &mut temporary)?;
        let bits = self.take()?;
        let magnitude = self.take()?;
        let rank = self.take()?;
        let apart = self.take()?;
        let bound = self.take()?;
        let scratch = self.take()?;

        if narrow {
            self.body.binary_immediate(
                Opcode::Xband32S32,
                bits,
                source,
                crate::consts::NARROW_FLOAT_BITS_MASK.cast_unsigned(),
            )?;
        } else {
            self.body.binary(bitcast, bits, source)?;
        }
        self.class_constant(bound, wide, 0, 0)?;
        self.class_constant(
            scratch,
            wide,
            if narrow {
                crate::consts::NARROW_FLOAT_MAGNITUDE
            } else {
                crate::consts::SINGLE_FLOAT_MAGNITUDE
            },
            crate::consts::DOUBLE_FLOAT_MAGNITUDE,
        )?;
        self.body.packed(conjoin, magnitude, bits, scratch)?;
        self.body.packed(below, rank, bound, magnitude)?;
        self.class_constant(
            scratch,
            wide,
            if narrow {
                i32::from(crate::consts::HALF_FLOAT_SMALLEST_NORMAL)
            } else {
                crate::consts::SINGLE_FLOAT_SMALLEST_NORMAL
            },
            crate::consts::DOUBLE_FLOAT_SMALLEST_NORMAL,
        )?;
        self.body.packed(at_or_below, apart, scratch, magnitude)?;
        self.body.packed(add, rank, rank, apart)?;
        self.class_constant(
            scratch,
            wide,
            if narrow {
                i32::from(crate::consts::HALF_FLOAT_INFINITE)
            } else {
                crate::consts::SINGLE_FLOAT_INFINITE
            },
            crate::consts::DOUBLE_FLOAT_INFINITE,
        )?;
        self.body.packed(at_or_below, apart, scratch, magnitude)?;
        self.body.packed(add, rank, rank, apart)?;
        self.body.packed(below, apart, scratch, magnitude)?;
        self.class_constant(
            scratch,
            wide,
            if narrow {
                i32::from(crate::consts::HALF_FLOAT_QUIET)
            } else {
                crate::consts::SINGLE_FLOAT_QUIET
            },
            crate::consts::DOUBLE_FLOAT_QUIET,
        )?;
        self.body.packed(conjoin, magnitude, bits, scratch)?;
        self.body.packed(below, scratch, bound, magnitude)?;
        if narrow {
            self.body.packed_shift(
                Opcode::Xshr32UU6,
                magnitude,
                bits,
                Self::narrow_sign_shift()?,
            )?;
        } else {
            self.body.packed(signed_below, magnitude, bits, bound)?;
        }
        self.body.binary_byte(
            add_place,
            bound,
            rank,
            crate::consts::POSITIVE_CLASS_BASE,
        )?;
        self.class_constant(
            bits,
            wide,
            crate::consts::NEGATIVE_CLASS_BASE,
            i64::from(crate::consts::NEGATIVE_CLASS_BASE),
        )?;
        self.body.packed(subtract, bits, bits, rank)?;
        self.choose(select, rank, magnitude, bits, bound)?;
        self.choose(select, bits, apart, scratch, rank)?;
        self.class_constant(bound, wide, mask, i64::from(mask))?;
        self.body.packed(shift, bound, bound, bits)?;
        let destination = self.define(instruction, order)?;
        self.body.binary_signed_byte(
            keep_bit,
            destination,
            bound,
            crate::consts::FLAG_BIT,
        )?;

        self.registers.release(scratch);
        self.registers.release(bound);
        self.registers.release(apart);
        self.registers.release(rank);
        self.registers.release(magnitude);
        self.registers.release(bits);
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(true)
    }

    /// Loads one register with a constant at the width the value is read at.
    ///
    /// A classification reads a float's bits at the float's own width, so
    /// every bound it compares against is stated at that width and never at
    /// a wider one: a thirty-two bit bound written into a register as sixty-
    /// four bits is a bound whose high half nothing promised anything about.
    fn class_constant(
        &mut self,
        register: u8,
        wide: bool,
        narrow: i32,
        held: i64,
    ) -> Result<()> {
        if wide {
            return self.body.constant64(register, held);
        }
        self.body.constant32(register, narrow)
    }

    /// Selects one LLVM intrinsic that PolyASM spells without a call.
    ///
    /// Only the overflow-checked form is spelled here. A signed saturating
    /// intrinsic carries the same stem and is not open-coded, so answering it
    /// from this arm would lower it as something it is not.
    ///
    /// Magnitude is the value without its sign. A float with a register of its
    /// own has an instruction that says so; one carried as bits has the same
    /// thing said as a mask, because clearing the sign bit is what the
    /// instruction does anyway.
    ///
    /// A quadruple float is two halves and its sign lives in the high one, so
    /// magnitude clears that bit and leaves the low half as it is.
    ///
    /// # Which operand each funnel shifts, and which way
    ///
    /// A funnel joins two registers into one value twice as wide and answers
    /// a window of it. Both spellings name the high operand first, so both
    /// build the window the same way: the high operand carried up into the
    /// places the shift vacates, and the low operand moved down beside it.
    /// What separates the two is the amount alone -- a left funnel raises the
    /// high operand by the amount given and lowers the low one by what is
    /// left of the width, and a right funnel does each by the other's amount.
    ///
    /// It stood here that the two operands swapped as well, which is a left
    /// funnel's arrangement wearing the right funnel's name. That is right
    /// wherever the amount is a multiple of the width, because the amount is
    /// nothing there and the choice below answers the settled operand without
    /// reading either shift; and it is wrong everywhere else, in the one way
    /// nothing refuses. `tests/fixtures/wide-choices.ll` stood red at eight of
    /// the right funnel's ten arguments and green at all ten of the left's,
    /// and at every bit set over nothing the answer owed was the high operand
    /// carried up and what came back was the high operand moved down.
    ///
    /// [`Lowering::wide_funnel`] beside this spells the same intrinsic over a
    /// pair and agreed at all forty of its arguments, so the two arrangements
    /// were never one reading: one body had it and its neighbour did not.
    fn intrinsic(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        name: &str,
    ) -> Result<bool> {
        let head = name.trim_start_matches("llvm.");
        let stem = head.split('.').next().unwrap_or(head);
        match stem {
            "trap" | "debugtrap" => {
                self.body.trap()?;
                self.expire(instruction, order);
                Ok(true)
            }
            "umin" | "umax" | "smin" | "smax" => {
                let answering = instruction.get_type().try_into().ok();
                if self.is_wide(answering) {
                    return self.wide_choice(instruction, order, stem);
                }
                let wide = self.width(answering)? > 32;
                let signed = matches!(stem, "smin" | "smax");
                let compare = match (signed, wide) {
                    (false, false) => Opcode::Xult32,
                    (false, true) => Opcode::Xult64,
                    (true, false) => Opcode::Xslt32,
                    (true, true) => Opcode::Xslt64,
                };
                let select = if wide {
                    Opcode::XSelect64
                } else {
                    Opcode::XSelect32
                };
                let mut temporary = Vec::new();
                let left = self.operand(instruction, 0, &mut temporary)?;
                let right = self.operand(instruction, 1, &mut temporary)?;
                let answer = self.take()?;
                self.body.packed(compare, answer, left, right)?;
                let smaller = matches!(stem, "umin" | "smin");
                let (when_true, when_false) = if smaller {
                    (left, right)
                } else {
                    (right, left)
                };
                let destination = self.define(instruction, order)?;
                self.choose(
                    select,
                    destination,
                    answer,
                    when_true,
                    when_false,
                )?;
                self.registers.release(answer);
                self.discard(temporary);
                self.expire(instruction, order);
                Ok(true)
            }
            "ctlz" | "cttz" | "ctpop" | "bitreverse" => {
                self.counted_bits(instruction, order, stem)
            }
            "is" => {
                if !head.starts_with("is.fpclass.") {
                    return Ok(false);
                }
                self.floating_class(instruction, order)
            }
            "x86" => self.vector_swizzle(instruction, order, head),
            "umul" => self.overflowing(instruction, order, stem),
            "sadd" | "ssub" | "smul" => {
                let tail = head.strip_prefix(stem);
                if tail.is_some_and(|rest| rest.starts_with(".with.overflow")) {
                    return self.overflowing(instruction, order, stem);
                }
                if stem != "smul"
                    && tail.is_some_and(|rest| rest.starts_with(".sat"))
                {
                    if self.is_wide(instruction.get_type().try_into().ok()) {
                        return self
                            .wide_signed_saturating(instruction, order, stem);
                    }
                    return self.signed_saturating(instruction, order, stem);
                }
                Ok(false)
            }
            "usub" | "uadd" => {
                let saturating = head.starts_with("usub.sat")
                    || head.starts_with("uadd.sat");
                if !saturating {
                    return self.overflowing(instruction, order, stem);
                }
                let answering = instruction.get_type().try_into().ok();
                if self.is_wide(answering) {
                    return self
                        .wide_unsigned_saturating(instruction, order, stem);
                }
                let wide = self.width(answering)? > 32;
                let mut temporary = Vec::new();
                let left = self.operand(instruction, 0, &mut temporary)?;
                let right = self.operand(instruction, 1, &mut temporary)?;
                let subtracting = stem == "usub";
                let arithmetic = match (subtracting, wide) {
                    (true, false) => Opcode::Xsub32,
                    (true, true) => Opcode::Xsub64,
                    (false, false) => Opcode::Xadd32,
                    (false, true) => Opcode::Xadd64,
                };
                let compare = match (subtracting, wide) {
                    (true, false) => Opcode::Xult32,
                    (true, true) => Opcode::Xult64,
                    (false, false) => Opcode::Xult32,
                    (false, true) => Opcode::Xult64,
                };
                let select = if wide {
                    Opcode::XSelect64
                } else {
                    Opcode::XSelect32
                };
                let raw = self.take()?;
                let flag = self.take()?;
                let bound = self.take()?;
                self.body.packed(arithmetic, raw, left, right)?;
                let (tested, other) = if subtracting {
                    (left, right)
                } else {
                    (raw, left)
                };
                self.body.packed(compare, flag, tested, other)?;
                let limit = if subtracting { 0 } else { -1 };
                self.body.constant64(bound, limit)?;
                let destination = self.define(instruction, order)?;
                self.choose(select, destination, flag, bound, raw)?;
                self.registers.release(bound);
                self.registers.release(flag);
                self.registers.release(raw);
                self.discard(temporary);
                self.expire(instruction, order);
                Ok(true)
            }
            "fptosi" | "fptoui" => {
                let saturating = head
                    .strip_prefix(stem)
                    .is_some_and(|rest| rest.starts_with(".sat"));
                if !saturating {
                    return Ok(false);
                }
                let from = instruction
                    .basic_operand(0)
                    .and_then(|operand| operand.value())
                    .map(|operand| operand.get_type());
                let narrow = matches!(
                    from.and_then(|ty| BasicTypeEnum::try_from(ty).ok()),
                    Some(BasicTypeEnum::FloatType(float))
                        if crate::is_narrow_float(&float)
                );
                let into = instruction.get_type().try_into().ok();
                if narrow
                    || self.is_wide(from.and_then(|ty| ty.try_into().ok()))
                    || self.is_wide(into)
                {
                    return Ok(false);
                }
                let source_wide = self.width(from)? > 32;
                let answer_wide = self.width(into)? > 32;
                let signed = stem == "fptosi";
                let opcode = match (answer_wide, source_wide, signed) {
                    (false, false, true) => Opcode::X32FromF32SSat,
                    (false, false, false) => Opcode::X32FromF32USat,
                    (false, true, true) => Opcode::X32FromF64SSat,
                    (false, true, false) => Opcode::X32FromF64USat,
                    (true, false, true) => Opcode::X64FromF32SSat,
                    (true, false, false) => Opcode::X64FromF32USat,
                    (true, true, true) => Opcode::X64FromF64SSat,
                    (true, true, false) => Opcode::X64FromF64USat,
                };
                let mut temporary = Vec::new();
                let source = self.operand(instruction, 0, &mut temporary)?;
                let destination = self.define(instruction, order)?;
                self.body.binary(opcode, destination, source)?;
                self.discard(temporary);
                self.expire(instruction, order);
                Ok(true)
            }
            "copysign" => {
                let ty = instruction.get_type().try_into().ok();
                let narrow = matches!(
                    ty,
                    Some(BasicTypeEnum::FloatType(float))
                        if crate::is_narrow_float(&float)
                );
                if self.is_wide(ty) {
                    return self.wide_copysign(instruction, order);
                }
                if narrow {
                    return self.narrow_copysign(instruction, order);
                }
                let wide = self.width(ty)? > 32;
                let mut temporary = Vec::new();
                let magnitude = self.operand(instruction, 0, &mut temporary)?;
                let sign = self.operand(instruction, 1, &mut temporary)?;
                let destination = self.define(instruction, order)?;
                self.body.packed(
                    if wide {
                        Opcode::FCopySign64
                    } else {
                        Opcode::FCopySign32
                    },
                    destination,
                    magnitude,
                    sign,
                )?;
                self.discard(temporary);
                self.expire(instruction, order);
                Ok(true)
            }
            "fabs" => {
                let ty = instruction.get_type().try_into().ok();
                let narrow = matches!(
                    ty,
                    Some(BasicTypeEnum::FloatType(float))
                        if crate::is_narrow_float(&float)
                );
                let mut temporary = Vec::new();
                if self.is_wide(ty) {
                    let Some(held) = instruction
                        .basic_operand(0)
                        .and_then(|operand| operand.value())
                    else {
                        bail!(Unsupported, "an intrinsic names no operand");
                    };
                    let spread = self.spread_value(held, &mut temporary)?;
                    let Some(&[low, high]) = spread.first_chunk::<2>() else {
                        bail!(Unsupported, "a wide value is not two halves");
                    };
                    let mask = self.take()?;
                    self.body.constant64(
                        mask,
                        crate::consts::WIDE_FLOAT_MAGNITUDE,
                    )?;
                    let answer = self.define_spread(instruction, 2)?;
                    let (Some(answer_low), Some(answer_high)) =
                        (answer.first().copied(), answer.get(1).copied())
                    else {
                        bail!(Unsupported, "a wide value is not two halves");
                    };
                    self.body.binary(Opcode::Xmov, answer_low, low)?;
                    self.body.packed(
                        Opcode::XBand64,
                        answer_high,
                        high,
                        mask,
                    )?;
                    self.registers.release(mask);
                    self.discard(temporary);
                    self.expire(instruction, order);
                    return Ok(true);
                }
                let source = self.operand(instruction, 0, &mut temporary)?;
                if narrow {
                    let mask = self.take()?;
                    self.body.constant32(
                        mask,
                        crate::consts::NARROW_FLOAT_MAGNITUDE,
                    )?;
                    let destination = self.define(instruction, order)?;
                    self.body.packed(
                        Opcode::XBand32,
                        destination,
                        source,
                        mask,
                    )?;
                    self.registers.release(mask);
                } else {
                    let wide = self.width(ty)? > 32;
                    let destination = self.define(instruction, order)?;
                    self.body.binary(
                        if wide { Opcode::Fabs64 } else { Opcode::Fabs32 },
                        destination,
                        source,
                    )?;
                }
                self.discard(temporary);
                self.expire(instruction, order);
                Ok(true)
            }
            "abs" => {
                if self.is_wide(instruction.get_type().try_into().ok()) {
                    return self.wide_abs(instruction, order);
                }
                let wide =
                    self.width(instruction.get_type().try_into().ok())? > 32;
                let (compare, subtract, select) = if wide {
                    (Opcode::Xslt64, Opcode::Xsub64, Opcode::XSelect64)
                } else {
                    (Opcode::Xslt32, Opcode::Xsub32, Opcode::XSelect32)
                };
                let mut temporary = Vec::new();
                let source = self.operand(instruction, 0, &mut temporary)?;
                let zero = self.take()?;
                let flag = self.take()?;
                let negated = self.take()?;
                self.body.constant32(zero, 0)?;
                self.body.packed(compare, flag, source, zero)?;
                self.body.packed(subtract, negated, zero, source)?;
                let destination = self.define(instruction, order)?;
                self.choose(select, destination, flag, negated, source)?;
                self.registers.release(negated);
                self.registers.release(flag);
                self.registers.release(zero);
                self.discard(temporary);
                self.expire(instruction, order);
                Ok(true)
            }
            "ucmp" | "scmp" => {
                let compared = instruction
                    .basic_operand(0)
                    .and_then(|operand| operand.value())
                    .map(|operand| operand.get_type());
                let wide = self.width(compared)? > 32;
                let below = match (stem, wide) {
                    ("ucmp", false) => Opcode::Xult32,
                    ("ucmp", true) => Opcode::Xult64,
                    (_, false) => Opcode::Xslt32,
                    (_, true) => Opcode::Xslt64,
                };
                let answered =
                    self.width(instruction.get_type().try_into().ok())? > 32;
                let subtract = if answered {
                    Opcode::Xsub64
                } else {
                    Opcode::Xsub32
                };
                let mut temporary = Vec::new();
                let left = self.operand(instruction, 0, &mut temporary)?;
                let right = self.operand(instruction, 1, &mut temporary)?;
                let above = self.take()?;
                let under = self.take()?;
                self.body.packed(below, above, right, left)?;
                self.body.packed(below, under, left, right)?;
                let destination = self.define(instruction, order)?;
                self.body.packed(subtract, destination, above, under)?;
                self.registers.release(under);
                self.registers.release(above);
                self.discard(temporary);
                self.expire(instruction, order);
                Ok(true)
            }
            "fshl" | "fshr" => {
                if self.is_wide(instruction.get_type().try_into().ok()) {
                    return self.wide_funnel(instruction, order, stem);
                }
                let span =
                    self.width(instruction.get_type().try_into().ok())?;
                let wide = span > 32;
                let (left_shift, right_shift, or, subtract, equal, select) =
                    if wide {
                        (
                            Opcode::Xshl64,
                            Opcode::Xshr64U,
                            Opcode::XBor64,
                            Opcode::Xsub64,
                            Opcode::Xeq64,
                            Opcode::XSelect64,
                        )
                    } else {
                        (
                            Opcode::Xshl32,
                            Opcode::Xshr32U,
                            Opcode::XBor32,
                            Opcode::Xsub32,
                            Opcode::Xeq32,
                            Opcode::XSelect32,
                        )
                    };
                let mask = span.saturating_sub(1);
                let mut temporary = Vec::new();
                let high = self.operand(instruction, 0, &mut temporary)?;
                let low = self.operand(instruction, 1, &mut temporary)?;
                let raw = self.operand(instruction, 2, &mut temporary)?;
                let amount = self.take()?;
                let inverse = self.take()?;
                let width = self.take()?;
                let joined = self.take()?;
                let flag = self.take()?;
                self.body.binary_immediate(
                    if wide {
                        Opcode::Xband64S32
                    } else {
                        Opcode::Xband32S32
                    },
                    amount,
                    raw,
                    mask,
                )?;
                let Ok(measure) = i32::try_from(span) else {
                    bail!(Unsupported, "no PolyASM immediate is {span} wide");
                };
                self.body.constant32(width, measure)?;
                self.body.packed(subtract, inverse, width, amount)?;
                let (up_by, down_by) = if stem == "fshl" {
                    (amount, inverse)
                } else {
                    (inverse, amount)
                };
                self.body.packed(left_shift, joined, high, up_by)?;
                self.body.packed(right_shift, width, low, down_by)?;
                self.body.packed(or, joined, joined, width)?;
                self.body.constant32(width, 0)?;
                self.body.packed(equal, flag, amount, width)?;
                let settled = if stem == "fshl" { high } else { low };
                let destination = self.define(instruction, order)?;
                self.choose(select, destination, flag, settled, joined)?;
                self.registers.release(flag);
                self.registers.release(joined);
                self.registers.release(width);
                self.registers.release(inverse);
                self.registers.release(amount);
                self.discard(temporary);
                self.expire(instruction, order);
                Ok(true)
            }
            "bswap" => {
                let answering = instruction.get_type().try_into().ok();
                if self.is_wide(answering) {
                    self.wide_bswap(instruction, order)?;
                    return Ok(true);
                }
                let wide = self.width(answering)? > 32;
                let opcode = if wide {
                    Opcode::Bswap64
                } else {
                    Opcode::Bswap32
                };
                let mut temporary = Vec::new();
                let source = self.operand(instruction, 0, &mut temporary)?;
                let destination = self.define(instruction, order)?;
                self.body.binary(opcode, destination, source)?;
                self.discard(temporary);
                self.expire(instruction, order);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Selects one freeze, which is a copy.
    ///
    /// `freeze` answers its operand unless that operand is poison or undef,
    /// in which case it answers some one fixed value. This selection
    /// refines poison to zero wherever it reads one, so by the time a value
    /// reaches here it is an ordinary value and freezing it is copying it.
    /// The copy is real, and never an aliasing of the operand's registers,
    /// because the frozen value can outlive the operand that produced it.
    fn freeze(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let Some(source) =
            instruction.basic_operand(0).and_then(|held| held.value())
        else {
            bail!(Unsupported, "a freeze names no operand");
        };
        let mut temporary = Vec::new();
        let held = self.spread_value(source, &mut temporary)?;
        let float = floating(source);
        match held[..] {
            [register] => {
                let destination = self.define(instruction, order)?;
                self.shift(destination, register, float)?;
            }
            _ => {
                let answer = self.define_spread(instruction, held.len())?;
                for (destination, register) in answer.iter().zip(held.iter()) {
                    self.shift(*destination, *register, float)?;
                }
            }
        }
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one read-modify-write.
    fn atomic_rmw(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        use ::inkwell::AtomicRMWBinOp;
        use ::polyasm_format::executable::AtomicOperation;

        let binop = rmw_operation(instruction);
        let operation = match binop {
            Some(AtomicRMWBinOp::Xchg) => AtomicOperation::Exchange,
            Some(AtomicRMWBinOp::Add) => AtomicOperation::Add,
            Some(AtomicRMWBinOp::Sub) => AtomicOperation::Sub,
            Some(AtomicRMWBinOp::And) => AtomicOperation::And,
            Some(AtomicRMWBinOp::Nand) => AtomicOperation::Nand,
            Some(AtomicRMWBinOp::Or) => AtomicOperation::Or,
            Some(AtomicRMWBinOp::Xor) => AtomicOperation::Xor,
            Some(AtomicRMWBinOp::Max) => AtomicOperation::SignedMax,
            Some(AtomicRMWBinOp::Min) => AtomicOperation::SignedMin,
            Some(AtomicRMWBinOp::UMax) => AtomicOperation::UnsignedMax,
            Some(AtomicRMWBinOp::UMin) => AtomicOperation::UnsignedMin,
            other => {
                bail!(Unsupported, "no PolyASM atomic answers {other:?}")
            }
        };
        let mut temporary = Vec::new();
        let address = self.operand(instruction, 0, &mut temporary)?;
        let source = self.operand(instruction, 1, &mut temporary)?;
        let width = self.width(instruction.get_type().try_into().ok())?;
        let opcode = atomic_opcode(operation, spelling(width)?)?;
        let destination = self.define(instruction, order)?;
        self.body.atomic(
            opcode,
            Some(destination),
            address,
            0,
            Some(source),
        )?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one compare-and-swap.
    ///
    /// PolyASM reads the expected value out of the destination register and
    /// leaves the previous one there, so the expected value is moved in
    /// first. The answer is the previous value and whether it matched, which
    /// is a pair and therefore the same two-register value every other
    /// aggregate here is.
    fn atomic_swap(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        use ::polyasm_format::executable::AtomicOperation;

        let mut temporary = Vec::new();
        let address = self.operand(instruction, 0, &mut temporary)?;
        let expected = self.operand(instruction, 1, &mut temporary)?;
        let fresh = self.operand(instruction, 2, &mut temporary)?;
        let compared = instruction
            .basic_operand(1)
            .and_then(|held| held.value())
            .map(|held| held.get_type());
        let width = self.width(compared)?;
        let opcode =
            atomic_opcode(AtomicOperation::CompareAndSwap, spelling(width)?)?;
        let held = self.define_spread(instruction, 2)?;
        let (Some(previous), Some(matched)) =
            (held.first().copied(), held.get(1).copied())
        else {
            bail!(Unsupported, "a swap answers no pair");
        };
        self.body.binary(Opcode::Xmov, previous, expected)?;
        self.body
            .atomic(opcode, Some(previous), address, 0, Some(fresh))?;
        let equal = if width > 32 {
            Opcode::Xeq64
        } else {
            Opcode::Xeq32
        };
        self.body.packed(equal, matched, previous, expected)?;
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
    }

    /// Selects one conditional or unconditional transfer.
    fn branch(
        &mut self,
        block: BasicBlock<'ctx>,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let operands = instruction.get_num_operands();
        if operands == 1 {
            let Some(target) = instruction
                .basic_operand(0)
                .and_then(|operand| operand.block())
            else {
                bail!(Unsupported, "a branch names no block");
            };
            return self.transfer(Crossed {
                from: block,
                to: target,
            });
        }
        let mut temporary = Vec::new();
        let condition = self.operand(instruction, 0, &mut temporary)?;
        let Some(taken) = instruction
            .basic_operand(2)
            .and_then(|operand| operand.block())
        else {
            bail!(Unsupported, "a branch names no taken block");
        };
        let Some(other) = instruction
            .basic_operand(1)
            .and_then(|operand| operand.block())
        else {
            bail!(Unsupported, "a branch names no untaken block");
        };
        let landing = self.arrive(taken)?;
        self.body.br_if(BrIf {
            condition,
            label: landing.label,
        })?;
        self.discard(temporary);
        self.expire(instruction, order);
        self.transfer(Crossed {
            from: block,
            to: other,
        })?;
        self.settle(Settling {
            crossed: Crossed {
                from: block,
                to: taken,
            },
            landing,
        })
    }

    /// Selects one switch as a chain of equality tests.
    ///
    /// PolyASM carries a jump table, but a table cannot hold the moves an edge
    /// into a block with phis needs. A chain can, because each arm is a place
    /// of its own.
    fn switch(
        &mut self,
        block: BasicBlock<'ctx>,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let condition = self.operand(instruction, 0, &mut temporary)?;
        let tested = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
            .map(|operand| operand.get_type());
        let wide = self.width(tested)? > 32;
        let compare = if wide { Opcode::Xeq64 } else { Opcode::Xeq32 };
        let Some(default) = instruction
            .basic_operand(1)
            .and_then(|operand| operand.block())
        else {
            bail!(Unsupported, "a switch names no default block");
        };
        let mut arms = Vec::new();
        let mut index = 2;
        while index + 1 < instruction.get_num_operands() {
            let Some(value) = instruction
                .basic_operand(index)
                .and_then(|operand| operand.value())
            else {
                bail!(Unsupported, "a switch arm names no value");
            };
            let Some(target) = instruction
                .basic_operand(index + 1)
                .and_then(|operand| operand.block())
            else {
                bail!(Unsupported, "a switch arm names no block");
            };
            let mut scratch = Vec::new();
            let held = self.value(value, &mut scratch)?;
            let answer = self.take()?;
            self.body.packed(compare, answer, condition, held)?;
            let landing = self.arrive(target)?;
            self.body.br_if(BrIf {
                condition: answer,
                label: landing.label,
            })?;
            self.registers.release(answer);
            self.discard(scratch);
            arms.push(Settling {
                crossed: Crossed {
                    from: block,
                    to: target,
                },
                landing,
            });
            index += 2;
        }
        self.discard(temporary);
        self.expire(instruction, order);
        self.transfer(Crossed {
            from: block,
            to: default,
        })?;
        for settling in arms {
            self.settle(settling)?;
        }
        Ok(())
    }

    /// Selects one return, releasing the frame the prologue took.
    ///
    /// The answer's registers are moved into the places the convention names,
    /// and those moves are simultaneous rather than sequential: a value whose
    /// halves stand in the answer places already, in any order but the one the
    /// convention wants, has one of them written over by the first move and
    /// read out of the wrong register by the second. So it is
    /// [`Lowering::parallel`], the same door an edge's phis go through, which
    /// breaks a cycle among them with one register rather than losing a half
    /// to it.
    ///
    /// That the answer can stand there at all is what
    /// [`Lowering::windowed`] opened: a body that calls nothing seats values
    /// in its argument places, so the answer places are ordinary registers
    /// here and a permutation among them is an ordinary thing to meet.
    fn ret(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        if instruction.get_num_operands() != 0 {
            let mut temporary = Vec::new();
            let Some(operand) =
                instruction.basic_operand(0).and_then(|held| held.value())
            else {
                bail!(Unsupported, "a return names no operand");
            };
            let held = self.spread_value(operand, &mut temporary)?;
            let classes = match self.spread_fields(operand.get_type()) {
                None => Vec::new(),
                Some(fields) => fields
                    .into_iter()
                    .map(|(width, float)| match float {
                        true => (width, Bank::Float),
                        false => (width, Bank::Integer),
                    })
                    .collect(),
            };
            let mut moves = Vec::new();
            for (index, value) in held.iter().enumerate() {
                let slot = u8::from_usize_or_max(index);
                let class = classes.get(index).copied().unwrap_or((
                    crate::consts::SPREAD_SLOT_BITS,
                    Bank::Integer,
                ));
                if slot != *value {
                    moves.push((slot, *value, class));
                }
            }
            let guarded = self.holding(&held);
            self.parallel(moves)?;
            self.unhold(guarded);
            self.discard(temporary);
        }
        self.expire(instruction, order);
        let preserving = self.registers.preserving();
        if let Some(preserved) = preserving
            && let Some(word) = saved::carried(saved::FrameSave {
                extent_bytes: self.shape.frame_bytes,
                preserved_mask: preserved,
            })
        {
            self.promises.push(self.fused_promise());
            self.body.pop_frame_restore(PopFrameRestore { carried: word })?;
        } else {
            if self.shape.frame_bytes != 0 {
                self.body.stack_free32(StackFree32 {
                    bytes: self.shape.frame_bytes,
                })?;
            }
            if let Some(preserved) = preserving
                && let Some(word) = saved::carried(saved::FrameSave {
                    extent_bytes: 0,
                    preserved_mask: preserved,
                })
            {
                self.promises.push(self.bare_promise());
                self.body
                    .pop_frame_restore(PopFrameRestore { carried: word })?;
            }
            if self.shape.calls || self.shape.frame_bytes != 0 {
                self.body.pop_frame()?;
            }
        }
        self.body.ret()
    }

    /// Reaches one successor, carrying whatever its phis are owed.
    #[inline]
    fn transfer(&mut self, crossed: Crossed<'ctx>) -> Result<()> {
        self.edge(crossed)?;
        let label = self.block_label(crossed.to)?;
        self.body.jump(label)
    }

    /// Opens a place for one taken edge to carry its phi moves in.
    #[inline]
    fn arrive(&mut self, to: BasicBlock<'ctx>) -> Result<Landing> {
        if phis(to) == 0 {
            return Ok(Landing {
                label: self.block_label(to)?,
                binding: false,
            });
        }
        Ok(Landing {
            label: self.body.label(),
            binding: true,
        })
    }

    /// Fills in a place one taken edge is given.
    #[inline]
    fn settle(&mut self, settling: Settling<'ctx>) -> Result<()> {
        let Settling { crossed, landing } = settling;
        if !landing.binding {
            return Ok(());
        }
        self.body.bind(landing.label)?;
        self.transfer(crossed)
    }

    /// Emits the moves one edge owes the phis of the block it enters.
    ///
    /// A phi the plan seated is a register and the edge moves into it; one
    /// the plan framed is a slot and the edge stores into it. The moves a
    /// block's phis owe are simultaneous, so nothing an edge writes can be
    /// read after it is written, and that is the whole of the ordering here.
    ///
    /// Only a phi of the block being entered owns anything this edge writes,
    /// so only a source that is one of those phis has to be read before any
    /// writing begins. Those go first and are held in registers until the
    /// last of them is read; everything else is read and written one value at
    /// a time, so a block with twenty framed phis costs one register rather
    /// than twenty. That distinction is what lets a body whose phis alone
    /// outnumber the register file still be selected.
    fn edge(&mut self, crossed: Crossed<'ctx>) -> Result<()> {
        let Crossed { from, to } = crossed;
        let mut landing = HashSet::new();
        for instruction in to.get_instructions() {
            if instruction.get_opcode() == InstructionOpcode::Phi {
                landing.insert(key_value(instruction));
            }
        }
        let mut carried = Vec::new();
        for instruction in to.get_instructions() {
            if instruction.get_opcode() != InstructionOpcode::Phi {
                continue;
            }
            let Ok(phi) = PhiValue::try_from(instruction) else {
                bail!(Unsupported, "a phi does not read as one");
            };
            let key = key_value(instruction);
            let seated = match self.pinned.get(&key).copied() {
                Some(register) => Some(vec![register]),
                None => self.aggregates.get(&key).cloned(),
            };
            let classes = self.classes_of(key, seated.as_ref());
            let framed = match self.spilled.get(&key).copied() {
                Some(slot) => Some(vec![slot]),
                None => self.strewn.get(&key).cloned(),
            };
            if seated.is_none() && framed.is_none() {
                bail!(Unsupported, "a phi is never given a register");
            }
            for incoming in 0..phi.count_incoming() {
                let Some((value, predecessor)) = phi.get_incoming(incoming)
                else {
                    continue;
                };
                if key_block(predecessor) != key_block(from) {
                    continue;
                }
                carried.push((
                    seated.clone(),
                    classes.clone(),
                    framed.clone(),
                    value,
                ));
            }
        }
        let mut moves = Vec::new();
        let mut temporary = Vec::new();
        for crossing in [true, false] {
            let mut stores = Vec::new();
            let mut deferred = Vec::new();
            for (seated, classes, framed, value) in &carried {
                if landing.contains(&key_basic(*value)) != crossing {
                    continue;
                }
                let mut scratch = Vec::new();
                let sources = self.spread_value(*value, &mut scratch)?;
                match (seated, framed) {
                    (Some(held), _) => {
                        if sources.len() != held.len()
                            || classes.len() != held.len()
                        {
                            bail!(
                                Unsupported,
                                "a phi joins values of unlike shape"
                            );
                        }
                        let owed: Vec<(u8, u8, (u32, Bank))> = held
                            .iter()
                            .zip(sources)
                            .zip(classes)
                            .filter(|((destination, source), _)| {
                                **destination != *source
                            })
                            .map(|((destination, source), class)| {
                                (*destination, source, *class)
                            })
                            .collect();
                        let settled = !crossing
                            && owed.iter().all(|(destination, _, _)| {
                                !moves
                                    .iter()
                                    .any(|(_, source, _)| source == destination)
                            });
                        if settled {
                            for (destination, source, (width, bank)) in owed {
                                self.moved(Moving {
                                    width,
                                    bank,
                                    destination,
                                    source,
                                })?;
                            }
                            self.discard(scratch);
                            continue;
                        }
                        moves.extend(owed);
                        self.guarded.extend(scratch.iter().copied());
                        temporary.extend(scratch);
                    }
                    (None, Some(held)) => {
                        if sources.len() != held.len() {
                            bail!(
                                Unsupported,
                                "a phi joins values of unlike shape"
                            );
                        }
                        for (place, source) in held.iter().zip(sources) {
                            stores.push((*place, source));
                        }
                        if crossing {
                            self.guarded.extend(scratch.iter().copied());
                            deferred.extend(scratch);
                            continue;
                        }
                        for ((offset, width, bank), register) in
                            ::core::mem::take(&mut stores)
                        {
                            self.spill(Spilling {
                                offset,
                                width,
                                bank,
                                register,
                            })?;
                        }
                        self.discard(scratch);
                    }
                    (None, None) => {}
                }
            }
            for ((offset, width, bank), register) in stores {
                self.spill(Spilling {
                    offset,
                    width,
                    bank,
                    register,
                })?;
            }
            self.discard(deferred);
        }
        self.parallel(moves)?;
        self.guarded.clear();
        self.discard(temporary);
        Ok(())
    }

    /// Emits a set of moves that may name each other's destinations.
    ///
    /// A cycle among them is broken with one scratch register, which is why the
    /// moves are collected before any is emitted. The register a cycle is
    /// broken through is written and read in the same file the value lives in,
    /// so a cycle among floating phis does not travel through the integer
    /// register carrying the same number.
    fn parallel(
        &mut self,
        mut moves: Vec<(u8, u8, (u32, Bank))>,
    ) -> Result<()> {
        while !moves.is_empty() {
            let ready = moves.iter().position(|(destination, _, _)| {
                !moves.iter().any(|(_, source, _)| source == destination)
            });
            match ready {
                Some(index) => {
                    let (destination, source, (width, bank)) =
                        moves.remove(index);
                    self.moved(Moving {
                        width,
                        bank,
                        destination,
                        source,
                    })?;
                }
                None => {
                    let (destination, source, (width, bank)) = moves.remove(0);
                    let scratch = self.take()?;
                    self.moved(Moving {
                        width,
                        bank,
                        destination: scratch,
                        source: destination,
                    })?;
                    for pending in &mut moves {
                        if pending.1 == destination {
                            pending.1 = scratch;
                        }
                    }
                    self.moved(Moving {
                        width,
                        bank,
                        destination,
                        source,
                    })?;
                    self.registers.release(scratch);
                }
            }
        }
        Ok(())
    }

    /// Answers the class of every register one seated phi occupies.
    ///
    /// A value in one register answers the class the plan recorded for it. One
    /// spread across several answers the field widths its shape names, which
    /// is where a struct of a float and an integer says which of its two
    /// registers is which. A phi the plan seated but recorded nothing about
    /// answers the widest integer register, which is what every other path
    /// here falls back to and is the one class a move cannot be wrong about:
    /// the integer file is where a value of unknown shape lives.
    fn classes_of(
        &self,
        key: usize,
        seated: Option<&Vec<u8>>,
    ) -> Vec<(u32, Bank)> {
        let count = seated.map(Vec::len).unwrap_or_default();
        if count == 1 && let Some(class) = self.classes.get(&key).copied() {
            return vec![class];
        }
        let fields = self.shapes.get(&key);
        (0..count)
            .map(|index| {
                fields
                    .and_then(|held| held.get(index))
                    .copied()
                    .map(|(width, float)| (width, banked(float)))
                    .unwrap_or((crate::consts::SPREAD_SLOT_BITS, Bank::Integer))
            })
            .collect()
    }

    /// Answers the step one bitcast is, which is a move or a crossing.
    ///
    /// A bitcast changes nothing about the bits and can still change which
    /// register file holds them: `f64::to_bits` and `f64::from_bits` are one
    /// LLVM instruction each and PolyASM keeps floats in a file of their own.
    /// A move spelled for one file over a value living in the other copies the
    /// register carrying the same number, which is a lowering that emits the
    /// right shape into the wrong file.
    ///
    /// A float narrower than any floating register is carried in the integer
    /// bank as its own bits, so a bitcast between one and an integer of the
    /// same width crosses nothing and is a move. That is why the question is
    /// asked of the bank each side lands in and never of whether the type is
    /// spelled as a float.
    ///
    /// A bitcast that would cross into or out of the vector file is refused:
    /// the registry names no step that moves a whole vector register into a
    /// scalar one, and answering a move would answer the scalar register
    /// numbered the same.
    fn crossing(&self, crossing: Crossing<'ctx>) -> Result<Opcode> {
        let Crossing { from, into } = crossing;
        let source = from.and_then(|ty| self.classed(ty));
        let answer = into.and_then(|ty| self.classed(ty));
        let (Some((_, source)), Some((width, answer))) = (source, answer)
        else {
            bail!(
                Unsupported,
                "a bitcast between {from:?} and {into:?} names a side no \
                 register class answers for, and the integer file's move is \
                 a guess and not an answer"
            );
        };
        if source == answer {
            return Ok(match answer {
                Bank::Float => Opcode::Fmov,
                Bank::Vector => bail!(
                    Unsupported,
                    "a bitcast between two vectors is no step this spells"
                ),
                Bank::Integer => Opcode::Xmov,
            });
        }
        Ok(match (source, answer, width) {
            (Bank::Integer, Bank::Float, 32) => Opcode::BitcastFloatFromInt32,
            (Bank::Integer, Bank::Float, _) => Opcode::BitcastFloatFromInt64,
            (Bank::Float, Bank::Integer, 32) => Opcode::BitcastIntFromFloat32,
            (Bank::Float, Bank::Integer, _) => Opcode::BitcastIntFromFloat64,
            _ => bail!(
                Unsupported,
                "a bitcast between the vector file and a scalar one is no \
                 step the registry names"
            ),
        })
    }

    /// Emits one register-to-register move in the file the value lives in.
    ///
    /// PolyASM numbers its three register files with the same field and the
    /// opcode decides which file a number means, so there is no move that is
    /// right for all three: one spelled for the integer file copies the
    /// integer register whatever file the value it names lives in.
    ///
    /// The vector file's move is its own disjunction with both sources the
    /// same register. Every bit of a value with itself is that value, so the
    /// step is a copy of the whole register at the width the phi occupies,
    /// and it is a step every machine in this tree that carries the vector
    /// file emits anyway.
    ///
    /// The registry names a move of its own (`Vmov`) and this does not reach
    /// it. That was once because nothing in this tree walked one; it is now
    /// walked, and what keeps the disjunction is that the two spell the same
    /// copy while one of them is settled on every machine here and the other
    /// on the two that have been taught it. Reaching for `Vmov` is a step
    /// this can take once a judgement says the machines that would perform it
    /// answer it alike, and it is worth nothing until one does: a move and a
    /// disjunction of a register with itself are one step either way.
    fn moved(&mut self, moving: Moving) -> Result<()> {
        let Moving {
            width,
            bank,
            destination,
            source,
        } = moving;
        match bank {
            Bank::Integer => {
                self.body.binary(Opcode::Xmov, destination, source)
            }
            Bank::Float => self.body.binary(Opcode::Fmov, destination, source),
            Bank::Vector => match Vector::holding(width) {
                None => {
                    bail!(Unsupported, "no vector register carries {width} bits")
                }
                Some(held) => self.body.ternary(
                    held.disjunction(),
                    destination,
                    source,
                    source,
                ),
            },
        }
    }

    /// Answers the label one block is given.
    #[inline]
    fn block_label(&self, block: BasicBlock<'ctx>) -> Result<usize> {
        match self.labels.get(&key_block(block)).copied() {
            None => {
                bail!(Unsupported, "a branch names a block outside this body")
            }
            Some(label) => Ok(label),
        }
    }

    /// Answers the register one instruction's result is built in.
    fn define(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<u8> {
        self.expire(instruction, order);
        if let Some(register) =
            self.pinned.get(&key_value(instruction)).copied()
        {
            return Ok(register);
        }
        if let Some((offset, width, bank)) =
            self.spilled.get(&key_value(instruction)).copied()
        {
            let register = self.take()?;
            self.pending = Some((register, offset, width, bank));
            return Ok(register);
        }
        if let Some(register) = self
            .registers
            .assigned
            .get(&key_value(instruction))
            .copied()
        {
            return Ok(register);
        }
        let key = key_value(instruction);
        let held = BasicTypeEnum::try_from(instruction.get_type()).ok();
        let class = held
            .and_then(|ty| self.classed(ty))
            .unwrap_or((crate::consts::SPREAD_SLOT_BITS, Bank::Integer));
        self.classes.insert(key, class);
        match self.seat_across(key)? {
            Some(register) => {
                self.registers.assigned.insert(key, register);
                Ok(register)
            }
            None => {
                let register = self.take()?;
                self.frame_seat(key, register)
            }
        }
    }

    /// Gives one value being defined a frame slot instead of a register.
    ///
    /// The register answered here holds the value only until the selection
    /// that defines it is finished: [`Lowering::flush`] writes it to the slot
    /// and hands the register back, and every reading after that is a load
    /// from the slot. So this is not an eviction of a value that already
    /// stands somewhere, it is a seat chosen at the definition.
    ///
    /// That is what makes it always right where [`Lowering::evict`] has to
    /// ask. An eviction's store stands at one point and has to be shown to
    /// stand above every reading of the value; a definition's store stands at
    /// the definition, which every reading is below by what a definition is.
    /// So no dominance question arises and none is asked.
    ///
    /// The arena is the one thing that can refuse. Its own sentence says so
    /// rather than the eviction's, because a body that ran out of frame here
    /// wanted the frame for a reason the plan can act on — a value read past a
    /// call with the bank full — and one that ran out in [`Lowering::evict`]
    /// wanted it for any reason at all.
    fn frame_seat(&mut self, key: usize, register: u8) -> Result<u8> {
        let (width, bank) = self
            .classes
            .get(&key)
            .copied()
            .unwrap_or((crate::consts::SPREAD_SLOT_BITS, Bank::Integer));
        let Some(bytes) = Self::slot_bytes(width, bank) else {
            bail!(
                OutOfMemory,
                "no frame slot holds a {width}-bit value of the {bank:?} file"
            );
        };
        let Some(offset) = self.slot(bytes)? else {
            bail!(
                OutOfMemory,
                "a value read past a call found no seat a callee preserves \
                 and the frame holds {} of {} eviction bytes for {} values in \
                 {} registers",
                self.arena_used,
                self.named_arena(),
                self.demand,
                self.capacity
            );
        };
        self.pending = Some((register, offset, width, bank));
        self.spilled.insert(key, (offset, width, bank));
        Ok(register)
    }

    /// Releases whatever this instruction is the last reader of.
    ///
    /// Except what a recorded comparison has not read yet. A byte-lane
    /// comparison is emitted where its answer is consumed rather than where
    /// it stands, so a side of it whose own last use is an instruction
    /// between the two is a register the step still to come is owed. Such a
    /// release is held back and made by [`Lowering::spent`] instead, at the
    /// last comparison that names that side.
    fn expire(&mut self, instruction: InstructionValue<'ctx>, order: usize) {
        if instruction.get_opcode() == InstructionOpcode::Call
            && transparent(instruction)
        {
            return;
        }
        for index in 0..instruction.get_num_operands() {
            let Some(value) = instruction
                .basic_operand(index)
                .and_then(|operand| operand.value())
            else {
                continue;
            };
            let key = key_basic(value);
            if self.pinned.contains_key(&key)
                || self.spilled.contains_key(&key)
                || self.replayed.contains(&key)
            {
                continue;
            }
            if self.last_use.get(&key).copied() != Some(order) {
                continue;
            }
            if self.compared_uses.get(&key).copied().unwrap_or_default() != 0 {
                self.deferred.insert(key);
                continue;
            }
            if let Some(register) = self.registers.assigned.remove(&key) {
                self.registers.release(register);
            }
            if !self.aggregates_held.contains(&key)
                && let Some(fields) = self.aggregates.remove(&key)
            {
                for register in fields {
                    self.registers.release(register);
                }
            }
        }
    }

    /// Answers the register one operand is read out of.
    fn operand(
        &mut self,
        instruction: InstructionValue<'ctx>,
        index: u32,
        temporary: &mut Vec<u8>,
    ) -> Result<u8> {
        let Some(value) = instruction
            .basic_operand(index)
            .and_then(|operand| operand.value())
        else {
            bail!(Unsupported, "an instruction names no operand {index}");
        };
        self.value(value, temporary)
    }

    /// Clears whatever a signed immediate carried past a guest pointer.
    ///
    /// A symbol's address arrives in a register through an immediate the
    /// registry states as signed, and a guest address is not: a linker that
    /// places an object in the upper half of the guest's address space writes
    /// a number whose top bit is set, and the register then holds that number
    /// with every bit above the pointer's width set too. Every engine agrees
    /// about the low half and they do not all agree about the rest, so this
    /// says which bits the address is and leaves nothing for them to differ
    /// about.
    ///
    /// A guest whose pointer fills the register has nothing above it to
    /// clear, and this emits nothing for one.
    fn unsigned_pointer(&mut self, register: u8) -> Result<()> {
        let bits = self.environment.layout.get_pointer_byte_size(None) * 8;
        if bits >= u64::BITS {
            return Ok(());
        }
        let Some(mask) =
            1_i64.checked_shl(bits).map(|held| held.wrapping_sub(1))
        else {
            return Ok(());
        };
        let scratch = self.take()?;
        self.body.constant64(scratch, mask)?;
        self.body.packed(Opcode::XBand64, register, register, scratch)?;
        self.registers.release(scratch);
        Ok(())
    }

    /// Answers a register holding one folded symbol and displacement.
    ///
    /// A symbol is left to the linker through a relocation rather than
    /// computed, because a record's and a data object's addresses are not
    /// known until placement; a fold that reached no symbol is a literal and
    /// is loaded as one.
    fn folded_register(
        &mut self,
        symbol: Option<String>,
        offset: i64,
        temporary: &mut Vec<u8>,
    ) -> Result<u8> {
        let register = self.take()?;
        temporary.push(register);
        let Some(symbol) = symbol else {
            self.body.constant64(register, offset)?;
            return Ok(register);
        };
        if let Some((Callee::Record(record), held)) =
            self.environment.callees.get(&symbol).cloned()
        {
            self.body
                .address_of_record(register, record, held.as_str())?;
            return Ok(register);
        }
        let Some(placed) = self.environment.globals.get(&symbol) else {
            bail!(Unsupported, "{symbol} names no data object");
        };
        let index = placed.index;
        let carried = !crate::is_heap_boundary(symbol.as_str());
        if carried && let Ok(displacement) = u32::try_from(offset) {
            self.body
                .address_of(register, index, symbol.as_str(), displacement)?;
            return Ok(register);
        }
        self.body.address_of(register, index, symbol.as_str(), 0)?;
        self.unsigned_pointer(register)?;
        if offset == 0 {
            return Ok(register);
        }
        let ahead = u32::try_from(offset).ok();
        let behind = offset
            .checked_neg()
            .and_then(|held| u32::try_from(held).ok());
        let (opcode, step) = match (ahead, behind) {
            (Some(step), _) => (Opcode::Xadd64U32, step),
            (None, Some(step)) => (Opcode::Xsub64U32, step),
            _ => bail!(Unsupported, "a displacement is out of reach"),
        };
        self.body
            .binary_immediate(opcode, register, register, step)?;
        Ok(register)
    }

    /// Emits one constant expression as the work it stands for.
    ///
    /// LLVM leaves a few expressions in constant position that no literal
    /// spells: an address read as an integer, and the distance between two
    /// addresses, which is how a heap's extent arrives. Each is the same
    /// arithmetic an instruction would be, so it is emitted as one rather than
    /// refused, the alternative is a trapping record for every body that asks
    /// how large the heap is.
    fn constant_expression(
        &mut self,
        held: ::llvm_sys::prelude::LLVMValueRef,
        depth: usize,
        temporary: &mut Vec<u8>,
    ) -> Result<u8> {
        use ::llvm_sys::{
            LLVMOpcode,
            core::{
                LLVMConstIntGetSExtValue, LLVMGetConstOpcode,
                LLVMGetNumOperands, LLVMGetOperand, LLVMIsAConstantExpr,
                LLVMIsAConstantInt,
            },
        };

        let Some(depth) = depth.checked_sub(1) else {
            bail!(Unsupported, "a constant expression nests past the walk");
        };
        // SAFETY: the cast answers null rather than misreading a value of
        // the wrong kind.
        if !unsafe { LLVMIsAConstantInt(held) }.is_null() {
            // SAFETY: the cast above proved this is a constant integer.
            let literal = unsafe { LLVMConstIntGetSExtValue(held) };
            let register = self.take()?;
            temporary.push(register);
            match i32::try_from(literal) {
                Ok(narrow) => self.body.constant32(register, narrow)?,
                Err(_) => self.body.constant64(register, literal)?,
            }
            return Ok(register);
        }
        // SAFETY: the cast answers null rather than misreading a value of
        // the wrong kind.
        if unsafe { LLVMIsAConstantExpr(held) }.is_null() {
            let (symbol, offset) = folded_constant(held)?;
            return self.folded_register(symbol, offset, temporary);
        }
        // SAFETY: the cast above proved this is a constant expression.
        let opcode = unsafe { LLVMGetConstOpcode(held) };
        let wide = constant_bit_width(held).is_some_and(|width| width > 32);
        let arithmetic = match (opcode, wide) {
            (LLVMOpcode::LLVMAdd, false) => Opcode::Xadd32,
            (LLVMOpcode::LLVMAdd, true) => Opcode::Xadd64,
            (LLVMOpcode::LLVMSub, false) => Opcode::Xsub32,
            (LLVMOpcode::LLVMSub, true) => Opcode::Xsub64,
            (LLVMOpcode::LLVMMul, false) => Opcode::XMul32,
            (LLVMOpcode::LLVMMul, true) => Opcode::XMul64,
            (LLVMOpcode::LLVMAnd, false) => Opcode::XBand32,
            (LLVMOpcode::LLVMAnd, true) => Opcode::XBand64,
            (LLVMOpcode::LLVMOr, false) => Opcode::XBor32,
            (LLVMOpcode::LLVMOr, true) => Opcode::XBor64,
            (LLVMOpcode::LLVMXor, false) => Opcode::XBxor32,
            (LLVMOpcode::LLVMXor, true) => Opcode::XBxor64,
            (LLVMOpcode::LLVMShl, false) => Opcode::Xshl32,
            (LLVMOpcode::LLVMShl, true) => Opcode::Xshl64,
            (LLVMOpcode::LLVMLShr, false) => Opcode::Xshr32U,
            (LLVMOpcode::LLVMLShr, true) => Opcode::Xshr64U,
            (LLVMOpcode::LLVMAShr, false) => Opcode::Xshr32S,
            (LLVMOpcode::LLVMAShr, true) => Opcode::Xshr64S,
            _ => {
                let (symbol, offset) = folded_constant(held)?;
                return self.folded_register(symbol, offset, temporary);
            }
        };
        // SAFETY: the cast above proved this is a constant expression.
        let arity = unsafe { LLVMGetNumOperands(held) };
        if arity != 2 {
            bail!(
                Unsupported,
                "a constant {opcode:?} names {arity} operands, not two"
            );
        }
        // SAFETY: the index is inside the count just read.
        let first = unsafe { LLVMGetOperand(held, 0) };
        // SAFETY: the index is inside the count just read.
        let second = unsafe { LLVMGetOperand(held, 1) };
        let left = self.constant_expression(first, depth, temporary)?;
        let right = self.constant_expression(second, depth, temporary)?;
        let register = self.take()?;
        temporary.push(register);
        self.body.packed(arithmetic, register, left, right)?;
        Ok(register)
    }

    /// Answers the register one value is read out of.
    ///
    /// `poison` and `undef` are values LLVM leaves wherever a path it proved
    /// unreachable still has to name something, the phis loop unrolling writes
    /// are full of them. Any bit pattern refines them, so zero is one, and
    /// refusing them would refuse every unrolled loop.
    ///
    /// A single-precision constant is narrowed with `as` because Rust spells
    /// a double-to-single conversion no other way: it is a rounding, not a
    /// cast between integer widths, so none of the three conversion spellings
    /// this tree otherwise converts through applies. LLVM holds the
    /// value at single precision; this only asks for it back.
    ///
    /// A float with no register of its own is carried as the bits it is, so
    /// its constant is read as the integer of the same width, and never asked
    /// for as a `double`. LLVM answers a constant float only in double
    /// precision and reads the value as though it are one, which for any
    /// other precision is not a wrong number but a walk off the end of it.
    fn value(
        &mut self,
        value: BasicValueEnum<'ctx>,
        temporary: &mut Vec<u8>,
    ) -> Result<u8> {
        let key = key_basic(value);
        if let Some(register) = self.pinned.get(&key).copied() {
            return Ok(register);
        }
        if let Some((offset, width, bank)) = self.spilled.get(&key).copied() {
            let opcode = match bank {
                Bank::Float => {
                    float_load_opcode(crate::consts::SPREAD_SLOT_BITS)?
                }
                Bank::Vector => match Vector::holding(width) {
                    Some(held) => held.load(),
                    None => bail!(
                        Unsupported,
                        "no vector register carries {width} bits"
                    ),
                },
                Bank::Integer => load_opcode(width)?,
            };
            let Ok(displacement) = i32::try_from(offset) else {
                bail!(OutOfMemory, "a frame slot sits past the end of a frame");
            };
            let register = self.take()?;
            temporary.push(register);
            self.body
                .load(opcode, register, stack_pointer()?, displacement)?;
            self.witness(offset, Touch::Read);
            return Ok(register);
        }
        if let Some(register) = self.registers.assigned.get(&key).copied() {
            return Ok(register);
        }
        if let BasicValueEnum::IntValue(integer) = value
            && integer.is_const()
            && !integer.is_undef()
            && !integer.is_poison()
            && let Some(constant) = integer.get_sign_extended_constant()
            && let Some(register) = self.constants.get(&constant).copied()
        {
            return Ok(register);
        }
        match value {
            BasicValueEnum::IntValue(integer)
                if integer.is_undef() || integer.is_poison() =>
            {
                let register = self.take()?;
                temporary.push(register);
                self.body.constant32(register, 0)?;
                Ok(register)
            }
            BasicValueEnum::IntValue(integer) if integer.is_const() => {
                let Some(constant) = integer.get_sign_extended_constant()
                else {
                    let width = integer.get_type().get_bit_width();
                    if width > 64 {
                        bail!(
                            Unsupported,
                            "no PolyASM immediate is {width} bits wide"
                        );
                    }
                    return self.constant_expression(
                        integer.as_value_ref(),
                        crate::consts::LINK_DEPTH,
                        temporary,
                    );
                };
                let register = self.take()?;
                temporary.push(register);
                match i32::try_from(constant) {
                    Ok(narrow) => self.body.constant32(register, narrow)?,
                    Err(_) => self.body.constant64(register, constant)?,
                }
                Ok(register)
            }
            BasicValueEnum::PointerValue(pointer)
                if pointer.is_null()
                    || pointer.is_undef()
                    || pointer.is_poison() =>
            {
                let register = self.take()?;
                temporary.push(register);
                self.body.constant32(register, 0)?;
                Ok(register)
            }
            BasicValueEnum::FloatValue(float)
                if (float.is_undef() || float.is_poison())
                    && !crate::is_wide_float(&float.get_type()) =>
            {
                let register = self.take()?;
                temporary.push(register);
                self.body.constant32(register, 0)?;
                Ok(register)
            }
            BasicValueEnum::FloatValue(float) if is_float_constant(float) => {
                if crate::is_narrow_float(&float.get_type()) {
                    let Some(bits) = narrow_float_constant(float) else {
                        bail!(
                            Unsupported,
                            "no PolyASM register holds this narrow float"
                        );
                    };
                    let register = self.take()?;
                    temporary.push(register);
                    self.body.constant32(register, bits)?;
                    return Ok(register);
                }
                if crate::is_wide_float(&float.get_type()) {
                    bail!(
                        Unsupported,
                        "a wide float is a pair and holds no single register"
                    );
                }
                let register = self.take()?;
                temporary.push(register);
                let Some((held, _)) = float.get_constant() else {
                    bail!(Unsupported, "a floating constant is not constant");
                };
                match self.width(Some(float.get_type().into()))? {
                    32 => self.body.float32(
                        register,
                        narrowed_to_single(held).to_bits(),
                    )?,
                    _ => self
                        .body
                        .float64(register, held.to_bits().cast_signed())?,
                }
                Ok(register)
            }
            BasicValueEnum::PointerValue(pointer)
                if pointer.get_name().is_empty() =>
            {
                let (symbol, offset) = folded_constant(pointer.as_value_ref())?;
                self.folded_register(symbol, offset, temporary)
            }
            BasicValueEnum::PointerValue(pointer) => {
                let name = pointer.get_name().to_string_lossy().into_owned();
                if let Some((Callee::Record(record), symbol)) =
                    self.environment.callees.get(&name).cloned()
                {
                    let register = self.take()?;
                    temporary.push(register);
                    self.body.address_of_record(
                        register,
                        record,
                        symbol.as_str(),
                    )?;
                    return Ok(register);
                }
                let Some(placed) = self.environment.globals.get(&name) else {
                    bail!(Unsupported, "{name} names no data object");
                };
                let index = placed.index;
                let register = self.take()?;
                temporary.push(register);
                self.body.address_of(register, index, name.as_str(), 0)?;
                Ok(register)
            }
            BasicValueEnum::VectorValue(vector)
                if vector.is_const() && vector.is_undef() =>
            {
                bail!(
                    Unsupported,
                    "a register LLVM leaves undefined is one this answers \
                     no bytes for"
                );
            }
            BasicValueEnum::VectorValue(vector) if vector.is_const() => {
                let Some(width) =
                    vectored(BasicTypeEnum::VectorType(vector.get_type()))
                else {
                    bail!(
                        Unsupported,
                        "no vector register holds the constant {}",
                        printed(vector.as_value_ref())
                    );
                };
                let Some(lane) = splatted_lane(vector) else {
                    bail!(
                        Unsupported,
                        "the splat writes one byte into every lane, and {} \
                         is no such register",
                        printed(vector.as_value_ref())
                    );
                };
                let byte = self.take()?;
                temporary.push(byte);
                self.body.constant32(byte, i32::from(lane))?;
                let register = self.take()?;
                temporary.push(register);
                self.body.binary(width.splat(), register, byte)?;
                Ok(register)
            }
            BasicValueEnum::IntValue(integer)
                if self.is_wide(Some(BasicTypeEnum::IntType(
                    integer.get_type(),
                ))) =>
            {
                bail!(
                    Unsupported,
                    "an integer this wide is a pair and no one register \
                     holds {}; what asked for one asked outside the pair \
                     paths",
                    printed(integer.as_value_ref())
                );
            }
            BasicValueEnum::FloatValue(float)
                if crate::is_wide_float(&float.get_type()) =>
            {
                bail!(
                    Unsupported,
                    "PolyASM's floating file names no register wider than \
                     the double its opcodes are spelled for, and this lane \
                     spells no software quad, so {} is answered by nothing \
                     here",
                    printed(float.as_value_ref())
                );
            }
            other => {
                bail!(Unsupported, "no PolyASM register holds {other:?}")
            }
        }
    }

    /// Hands back every register a selection borrowed.
    #[inline]
    fn discard(&mut self, temporary: Vec<u8>) {
        for register in temporary {
            self.registers.release(register);
        }
    }

    /// Answers one scalar's width, or nothing when it is not a scalar.
    ///
    /// This asks rather than refuses, so a caller with a fallback does not
    /// leave a refusal in the log for something it went on to handle.
    fn measure(&self, ty: BasicTypeEnum<'ctx>) -> Option<u32> {
        match ty {
            BasicTypeEnum::IntType(integer) => {
                match integer.get_bit_width().max(8).next_power_of_two() {
                    held if held > 64 => None,
                    held => Some(held),
                }
            }
            BasicTypeEnum::PointerType(_) => {
                Some(self.environment.layout.get_pointer_byte_size(None) * 8)
            }
            BasicTypeEnum::FloatType(float) => {
                if crate::is_narrow_float(&float) {
                    return Some(crate::consts::NARROW_FLOAT_BITS);
                }
                match self.environment.layout.get_bit_size(&float) {
                    32 => Some(32),
                    64 => Some(64),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Answers what one value's register is: its width and its file.
    ///
    /// The one place a type is turned into a register class. A scalar answers
    /// the width [`Lowering::measure`] gives it in the file its type names,
    /// and a byte-laned vector of a width the registry settles answers the
    /// vector file. Anything else answers nothing, which is what every
    /// selection path that has no vector spelling goes on to refuse by name.
    #[inline]
    fn classed(&self, ty: BasicTypeEnum<'ctx>) -> Option<(u32, Bank)> {
        if let Some(held) = laned(ty)
            .map(|(held, _)| held)
            .or_else(|| lane_mask(ty))
        {
            return held.bits().map(|bits| (bits, Bank::Vector));
        }
        self.measure(ty).map(|width| (width, banked(is_float(ty))))
    }

    /// Answers one scalar's width, refusing anything that is not one.
    ///
    /// The refusal carries its own call site, because the same message from
    /// twelve callers says which type is wrong and not which question is.
    /// That is what found a load of a wide integer reaching the scalar path.
    #[track_caller]
    fn width(&self, ty: Option<BasicTypeEnum<'ctx>>) -> Result<u32> {
        match ty {
            None => Ok(64),
            Some(held) => match self.measure(held) {
                Some(width) => Ok(width),
                None => {
                    let at = ::core::panic::Location::caller();
                    bail!(
                        Unsupported,
                        "no PolyASM width for {} at {}:{}",
                        spelled_type(held),
                        at.file(),
                        at.line()
                    )
                }
            },
        }
    }

    /// Answers how far one index of the given type moves an address.
    #[inline]
    fn stride(&self, ty: BasicTypeEnum<'ctx>) -> Result<i64> {
        let size = self.environment.layout.get_abi_size(&ty);
        match i64::try_from(size) {
            Err(_) => {
                bail!(OutOfMemory, "a GEP stride is larger than an image")
            }
            Ok(size) => Ok(size),
        }
    }

    /// Answers how many bytes one frame slot of this type takes.
    #[inline]
    fn store_size(&self, ty: BasicTypeEnum<'ctx>) -> Result<u32> {
        let size = self.environment.layout.get_store_size(&ty);
        match u32::try_from(size) {
            Err(_) => bail!(OutOfMemory, "a frame slot is larger than a frame"),
            Ok(size) => Ok(size.max(1)),
        }
    }
}

/// Counts the phis one block begins with.
fn phis(block: BasicBlock<'_>) -> usize {
    block
        .get_instructions()
        .filter(|instruction| {
            instruction.get_opcode() == InstructionOpcode::Phi
        })
        .count()
}

/// Counts what reads one instruction's answer.
///
/// The use list, walked. A debug record is no use of a value in LLVM's own
/// reading, so what this counts is instructions and nothing else, which is
/// what a value with a register is owed a reading by.
/// Whether every reader of one insertion is a broadcast of what it wrote.
///
/// An insertion into the lowest lane of an empty register is the first half
/// of a splat, and the splat is one step that reads the byte out of an
/// integer register: the insertion itself has no spelling and nothing is
/// emitted where it stands. That holds only where a broadcast is what reads
/// it. The same insertion at the head of a chain of further insertions is a
/// register being built lane by lane, and swallowing it there leaves the
/// second insertion asking for a register nothing ever wrote.
///
/// An insertion nothing reads at all is not a broadcast's first half either,
/// which is why the count is asked as well as the shape: every reader of none
/// agrees with every claim made about it.
fn spread_by_a_broadcast(instruction: InstructionValue<'_>) -> bool {
    let mut counted = 0_usize;
    let mut held = instruction.get_first_use();
    while let Some(reader) = held {
        use ::inkwell::values::BasicValue as _;

        let Ok(read_by) = BasicValueEnum::try_from(reader.get_user()) else {
            return false;
        };
        let Some(user) = read_by.as_instruction_value() else {
            return false;
        };
        if user.get_opcode() != InstructionOpcode::ShuffleVector
            || !broadcasts(user)
        {
            return false;
        }
        counted += 1;
        held = reader.get_next_use();
    }
    counted != 0
}

fn readers_of(instruction: InstructionValue<'_>) -> usize {
    let mut counted = 0;
    let mut held = instruction.get_first_use();
    while let Some(reader) = held {
        counted += 1;
        held = reader.get_next_use();
    }
    counted
}

/// Whether one call names a marker the selection simply drops.
fn transparent(instruction: InstructionValue<'_>) -> bool {
    let arity = instruction.get_num_operands().saturating_sub(1);
    let Some(BasicValueEnum::PointerValue(pointer)) = instruction
        .basic_operand(arity)
        .and_then(|operand| operand.value())
    else {
        return false;
    };
    crate::is_transparent(&pointer.get_name().to_string_lossy())
}

/// Whether one call is answered by rows this machine spells for itself.
///
/// A counted run over memory is spelled as a call in LLVM and as one
/// instruction here, and an instruction enters no body: it writes over no
/// argument place, it saves nothing and it needs no frame. So a body whose
/// only calls are these is a leaf, and everything that reads
/// [`Shape::calls`] has to read it as one.
///
/// It did not. `tests/fixtures/memory-runs.ll` stood at seven steps for a
/// copy, of which one was the copy: three were the parameters carried out of
/// the window into seats no call was going to write over, and two were the
/// frame rows that carry a promise a leaf owes nobody. That is the entry
/// convention charged for a call that never happens, and it is charged to
/// every body in this position and not only to a copy.
///
/// Only the four counted runs are read here. The set is the one
/// [`Lowering::call`] answers before it resolves any callee at all, so a name
/// that reaches a row cannot reach a record, and a name absent from it keeps
/// the reading it had. An intrinsic the selection open-codes belongs to the
/// same statement and is not claimed here: [`Lowering::intrinsic`] decides
/// that set while lowering, several of its arms answer `false` and fall
/// through to a record, and a predicate that guessed which is a miscompile
/// wherever it guessed wrong.
fn answered_by_rows(instruction: InstructionValue<'_>) -> bool {
    let arity = instruction.get_num_operands().saturating_sub(1);
    let Some(BasicValueEnum::PointerValue(pointer)) = instruction
        .basic_operand(arity)
        .and_then(|operand| operand.value())
    else {
        return false;
    };
    let name = pointer.get_name().to_string_lossy().into_owned();
    crate::names_memory_copy(name.as_str())
        || crate::names_memory_move(name.as_str())
        || crate::names_memory_set(name.as_str())
        || crate::names_memory_compare(name.as_str())
}

/// Answers the record one division of a pair of halves is answered by.
///
/// Absent for everything else, so a caller asking this question is asking
/// whether an opcode divides at all and never having to say which four of
/// LLVM's opcodes do.
const fn dividing_record(opcode: InstructionOpcode) -> Option<&'static str> {
    match opcode {
        InstructionOpcode::UDiv => {
            Some(crate::consts::DIVIDE_PAIR_UNSIGNED)
        }
        InstructionOpcode::SDiv => Some(crate::consts::DIVIDE_PAIR_SIGNED),
        InstructionOpcode::URem => {
            Some(crate::consts::REMAINDER_PAIR_UNSIGNED)
        }
        InstructionOpcode::SRem => Some(crate::consts::REMAINDER_PAIR_SIGNED),
        _ => None,
    }
}

/// Answers how one type reads in a refusal.
///
/// Inkwell renders a type as the address of the handle carrying it, so a
/// refusal that named the type named a number that differs between two runs
/// of the same lowering and said nothing about what was refused: forty-two
/// refusals about widths read as forty-two addresses. LLVM prints its own
/// types, and that spelling is the one the module was written in, so it is
/// what a refusal says.
fn spelled_type(ty: BasicTypeEnum<'_>) -> String {
    ty.print_to_string().to_string()
}

/// Whether one instruction leaves this body to be answered.
///
/// A call is the obvious one and a division of a pair is the other: it is
/// spelled as an operator and emitted as a call, so every reading of the
/// layout that a call changes has to count it. The argument window, the
/// overflow area and the set of values still owed a reading afterwards all
/// ask here, so none of them can hold a different opinion of what a call is.
fn enters_another_body(instruction: InstructionValue<'_>) -> bool {
    if instruction.get_opcode() == InstructionOpcode::Call {
        return !transparent(instruction) && !answered_by_rows(instruction);
    }
    entered_as_operator(instruction)
}

/// Answers the record one intrinsic is answered by under another name.
///
/// LLVM gives an intrinsic no body, so an image holds no record under the
/// intrinsic's own name however many places call it. What it does hold, for
/// some of them, is the library body the intrinsic stands for, compiled into
/// the guest by `compiler_builtins` under the name the library gives it. So
/// the lookup that failed is retried under that name and the ordinary call
/// path takes it from there, which is what puts each argument in the file its
/// own type names.
///
/// A fused multiply and add is here because it is one rounding. Spelling it
/// as a product and a sum is two, and the two answer differently wherever the
/// exact product needs more bits than the format keeps, so a wrong answer is
/// what a spelling would be and a refusal is what the absence of the record
/// has to stay.
fn intrinsic_record(name: &str) -> Option<&'static str> {
    match name {
        "llvm.fma.f64" => Some(crate::consts::DOUBLE_FUSED),
        "llvm.fma.f32" => Some(crate::consts::SINGLE_FUSED),
        _ => None,
    }
}

/// Whether one instruction LLVM spells as an operator is emitted as a call.
///
/// A division of a pair is one and every operation on a half is another: the
/// module writes them inline, no PolyASM step answers them, and the selection
/// enters a record. Everything a call changes about the layout has to count
/// them, and everything that reads how many operands a call names has to stop
/// naming a callee among them, because these name none.
///
/// This is the one place that set is decided, so the argument window, the
/// overflow area, the set of values still owed a reading and the guard over a
/// wide answer cannot come to four different opinions about it. They did:
/// counting a half's sum as a call while still counting its operands the way
/// a call's are counted took one argument off the window, and two halves
/// reached a body that had room for one.
fn entered_as_operator(instruction: InstructionValue<'_>) -> bool {
    divides_a_pair(instruction) || soft_float_record(instruction).is_some()
}

/// Answers the record one operation on a half is answered by.
///
/// A half has no PolyASM register, so nothing here adds, subtracts,
/// multiplies, divides, widens or narrows one; every such operator is a body
/// `compiler_builtins` compiles for the guest under the name the whole
/// toolchain reaches it by. This is the one table saying which name, so
/// [`enters_another_body`] and the two selections that enter these records
/// cannot come to different opinions about which operators leave the body.
///
/// Absent for everything else, which is what makes a caller asking this
/// question able to ask whether an instruction is one of them without
/// listing them.
///
/// A brain float answers nothing here. It shares a half's width and no other
/// part of its format, and no image in this tree carries a record for it, so
/// naming one would be inventing a body rather than reaching one.
fn narrow_float_record(
    instruction: InstructionValue<'_>,
) -> Option<&'static str> {
    use ::llvm_sys::LLVMTypeKind;

    let answering = BasicTypeEnum::try_from(instruction.get_type()).ok()?;
    let opcode = instruction.get_opcode();
    let source = instruction
        .basic_operand(0)
        .and_then(|held| held.value())
        .map(|held| held.get_type());
    match opcode {
        InstructionOpcode::FAdd
        | InstructionOpcode::FSub
        | InstructionOpcode::FMul
        | InstructionOpcode::FDiv => {
            let BasicTypeEnum::FloatType(float) = answering else {
                return None;
            };
            if !crate::is_half_float(&float) {
                return None;
            }
            match opcode {
                InstructionOpcode::FAdd => Some(crate::consts::HALF_SUM),
                InstructionOpcode::FSub => Some(crate::consts::HALF_DIFFERENCE),
                InstructionOpcode::FMul => Some(crate::consts::HALF_PRODUCT),
                _ => Some(crate::consts::HALF_QUOTIENT),
            }
        }
        InstructionOpcode::FPExt => {
            let BasicTypeEnum::FloatType(from) = source? else {
                return None;
            };
            if !crate::is_half_float(&from) {
                return None;
            }
            let BasicTypeEnum::FloatType(into) = answering else {
                return None;
            };
            match crate::float_kind(&into) {
                LLVMTypeKind::LLVMFloatTypeKind => {
                    Some(crate::consts::HALF_INTO_SINGLE)
                }
                LLVMTypeKind::LLVMDoubleTypeKind => {
                    Some(crate::consts::HALF_INTO_DOUBLE)
                }
                LLVMTypeKind::LLVMFP128TypeKind => {
                    Some(crate::consts::HALF_INTO_QUAD)
                }
                _ => None,
            }
        }
        InstructionOpcode::FPTrunc => {
            let BasicTypeEnum::FloatType(into) = answering else {
                return None;
            };
            if !crate::is_half_float(&into) {
                return None;
            }
            let BasicTypeEnum::FloatType(from) = source? else {
                return None;
            };
            match crate::float_kind(&from) {
                LLVMTypeKind::LLVMFloatTypeKind => {
                    Some(crate::consts::SINGLE_INTO_HALF)
                }
                LLVMTypeKind::LLVMDoubleTypeKind => {
                    Some(crate::consts::DOUBLE_INTO_HALF)
                }
                LLVMTypeKind::LLVMFP128TypeKind => {
                    Some(crate::consts::QUAD_INTO_HALF)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Answers the record one conversion between a half and an integer reaches.
///
/// Such a conversion is a step and a record rather than one record, because
/// this image carries no name between those two ends at all. What this
/// answers is the record half of it, and it answers it so that everything the
/// layout counts about a call counts this one: the argument window, the
/// overflow area, the set of values still owed a reading and the guard over a
/// wide answer all read [`entered_as_operator`], and a conversion whose
/// record they had not counted would stand a live value in a seat the callee
/// writes over. Which record is named matters only for the count of
/// arguments, and both of these take exactly one.
fn half_integer_record(
    instruction: InstructionValue<'_>,
) -> Option<&'static str> {
    if half_from_integer(instruction).is_some() {
        return Some(crate::consts::DOUBLE_INTO_HALF);
    }
    integer_from_half(instruction)
        .map(|_signed| crate::consts::HALF_INTO_DOUBLE)
}

/// Whether one instruction turns an integer into a half, and how it reads it.
///
/// Answers nothing for every other instruction, so a caller can ask the
/// question without naming the two opcodes itself, and nothing for a brain
/// float, which shares a half's width and no other part of its format: the
/// record this route ends at narrows a double to a half and there is no
/// double a brain float is the narrowing of.
fn half_from_integer(instruction: InstructionValue<'_>) -> Option<bool> {
    let BasicTypeEnum::FloatType(float) =
        BasicTypeEnum::try_from(instruction.get_type()).ok()?
    else {
        return None;
    };
    if !crate::is_half_float(&float) {
        return None;
    }
    match instruction.get_opcode() {
        InstructionOpcode::SIToFP => Some(true),
        InstructionOpcode::UIToFP => Some(false),
        _ => None,
    }
}

/// Whether one instruction turns a half into an integer, and how it answers.
///
/// The other end of [`half_from_integer`], read off the operand's type rather
/// than the answer's, and refusing a brain float for the same reason.
fn integer_from_half(instruction: InstructionValue<'_>) -> Option<bool> {
    let BasicTypeEnum::FloatType(float) = instruction
        .basic_operand(0)
        .and_then(|held| held.value())
        .map(|held| held.get_type())?
    else {
        return None;
    };
    if !crate::is_half_float(&float) {
        return None;
    }
    match instruction.get_opcode() {
        InstructionOpcode::FPToSI => Some(true),
        InstructionOpcode::FPToUI => Some(false),
        _ => None,
    }
}

/// Answers the record one arithmetic operation on a quadruple float is
/// answered by.
///
/// The other end of [`narrow_float_record`]. A quadruple has no PolyASM
/// register either, and the reason is the same one: the floating file
/// publishes single and double precision and nothing outside that pair. So
/// nothing here adds, subtracts, multiplies or divides one, and each of the
/// four is a body `compiler_builtins` compiles for the guest under the name
/// the whole toolchain reaches it by.
///
/// What a quadruple has that a half does not is a width the integer file
/// already carries as two halves, which is why its operands reach the record
/// through the same spread every pair reaches one through and why nothing had
/// to be added to the placement to send them.
///
/// Only the four arithmetic operators are named here. A conversion is decided
/// by both of its ends rather than by its answer alone, and half of the
/// conversions that reach a record have no quadruple at either end, so they
/// are [`converting_record`]'s and not this table's.
fn quad_float_record(
    instruction: InstructionValue<'_>,
) -> Option<&'static str> {
    let BasicTypeEnum::FloatType(float) =
        BasicTypeEnum::try_from(instruction.get_type()).ok()?
    else {
        return None;
    };
    if !crate::is_wide_float(&float) {
        return None;
    }
    match instruction.get_opcode() {
        InstructionOpcode::FAdd => Some(crate::consts::QUAD_SUM),
        InstructionOpcode::FSub => Some(crate::consts::QUAD_DIFFERENCE),
        InstructionOpcode::FMul => Some(crate::consts::QUAD_PRODUCT),
        InstructionOpcode::FDiv => Some(crate::consts::QUAD_QUOTIENT),
        _ => None,
    }
}

/// Answers the record one conversion between the two files is answered by.
///
/// A conversion reaches a record when either of its ends occupies no single
/// register: a quadruple float at the floating end, a pair at the integer
/// one, or both. Which record it reaches is decided by three questions and
/// never by two — which end is the float, how wide the integer is, and
/// whether the integer carries a sign — because each of the three separates
/// values that the other two answer alike.
///
/// A conversion with a half at either end is not here. That one is
/// [`narrow_float_record`]'s, it is asked first, and a half widened to a
/// quadruple is a record both tables could name and only one of them does.
/// Answers the width a conversion's integer operand has to be widened from
/// before the record may read it, and whether that widening reads a sign;
/// nothing where the operand is already as wide as the convention's narrowest
/// argument.
///
/// A record converting an integer into a float takes an argument of one of the
/// widths the convention names, and the narrowest of those is a word. An
/// operand narrower than a word occupies a whole register with nothing stated
/// about the bits above its own, so the record reads whatever last wrote that
/// register as the operand's high half. The widening is the whole difference
/// between entering the record and entering it with somebody else's bits, and
/// which way it reads is the operator's own signedness: a signed conversion of
/// the byte `0xff` names minus one and an unsigned one names two hundred and
/// fifty-five.
///
/// The sign decides the widening and never which record is entered. Both go to
/// the record a signed word reaches, because a byte widened without its sign
/// is a word that has no sign to read — every value it can hold is positive at
/// a word — and the convention names no record for a narrow unsigned integer
/// to reach. `lli` settles it: `uitofp i8 0xff to fp128` enters `__floatsitf`
/// there with two hundred and fifty-five in the word, and a lowering that sent
/// it to `__floatunsitf` instead answered sixteen of the thirty-two arguments
/// of `quad_from_unsigned_byte_low` and `quad_from_unsigned_halfword_low`
/// differently from every one of them.
fn converting_widening(
    instruction: InstructionValue<'_>,
) -> Option<(u32, bool)> {
    let signed = match instruction.get_opcode() {
        InstructionOpcode::SIToFP => true,
        InstructionOpcode::UIToFP => false,
        _ => return None,
    };
    let from = BasicTypeEnum::try_from(
        instruction
            .basic_operand(0)
            .and_then(|held| held.value())?
            .get_type(),
    )
    .ok()?;
    let BasicTypeEnum::IntType(integer) = from else {
        return None;
    };
    let bits = integer.get_bit_width();
    (bits < u32::BITS).then_some((bits, signed))
}

fn converting_record(
    instruction: InstructionValue<'_>,
) -> Option<&'static str> {
    let into = BasicTypeEnum::try_from(instruction.get_type()).ok()?;
    let from = BasicTypeEnum::try_from(
        instruction
            .basic_operand(0)
            .and_then(|held| held.value())?
            .get_type(),
    )
    .ok()?;
    match (instruction.get_opcode(), from, into) {
        (
            InstructionOpcode::FPExt,
            BasicTypeEnum::FloatType(narrow),
            BasicTypeEnum::FloatType(wide),
        ) if crate::is_wide_float(&wide) => widened_into_quad(&narrow),
        (
            InstructionOpcode::FPTrunc,
            BasicTypeEnum::FloatType(wide),
            BasicTypeEnum::FloatType(narrow),
        ) if crate::is_wide_float(&wide) => narrowed_from_quad(&narrow),
        (
            InstructionOpcode::SIToFP,
            BasicTypeEnum::IntType(integer),
            BasicTypeEnum::FloatType(float),
        ) => integer_into_float(integer.get_bit_width(), true, &float),
        (
            InstructionOpcode::UIToFP,
            BasicTypeEnum::IntType(integer),
            BasicTypeEnum::FloatType(float),
        ) => integer_into_float(integer.get_bit_width(), false, &float),
        (
            InstructionOpcode::FPToSI,
            BasicTypeEnum::FloatType(float),
            BasicTypeEnum::IntType(integer),
        ) => float_into_integer(integer.get_bit_width(), true, &float),
        (
            InstructionOpcode::FPToUI,
            BasicTypeEnum::FloatType(float),
            BasicTypeEnum::IntType(integer),
        ) => float_into_integer(integer.get_bit_width(), false, &float),
        _ => None,
    }
}

/// Answers the record widening one narrower float to a quadruple.
fn widened_into_quad(
    narrow: &::inkwell::types::FloatType<'_>,
) -> Option<&'static str> {
    use ::llvm_sys::LLVMTypeKind;

    match crate::float_kind(narrow) {
        LLVMTypeKind::LLVMFloatTypeKind => {
            Some(crate::consts::SINGLE_INTO_QUAD)
        }
        LLVMTypeKind::LLVMDoubleTypeKind => {
            Some(crate::consts::DOUBLE_INTO_QUAD)
        }
        _ => None,
    }
}

/// Answers the record narrowing a quadruple to one narrower float.
fn narrowed_from_quad(
    narrow: &::inkwell::types::FloatType<'_>,
) -> Option<&'static str> {
    use ::llvm_sys::LLVMTypeKind;

    match crate::float_kind(narrow) {
        LLVMTypeKind::LLVMFloatTypeKind => {
            Some(crate::consts::QUAD_INTO_SINGLE)
        }
        LLVMTypeKind::LLVMDoubleTypeKind => {
            Some(crate::consts::QUAD_INTO_DOUBLE)
        }
        _ => None,
    }
}

/// Answers the record reading one integer as one float.
///
/// Present only where an end of the conversion occupies no single register.
/// A width no word, no register and no pair states is absent rather than
/// rounded up to a neighbouring one: each record reads every bit of what it
/// is handed, so a narrower integer placed in one of them is read together
/// with whatever the register carried above it, and that is a number and not
/// a refusal.
fn integer_into_float(
    bits: u32,
    signed: bool,
    into: &::inkwell::types::FloatType<'_>,
) -> Option<&'static str> {
    use ::llvm_sys::LLVMTypeKind;

    if crate::is_wide_float(into) {
        if bits < u32::BITS {
            return Some(crate::consts::NARROW_INTO_QUAD);
        }
        return match (bits, signed) {
            (u32::BITS, true) => Some(crate::consts::NARROW_INTO_QUAD),
            (u64::BITS, true) => Some(crate::consts::WORD_INTO_QUAD),
            (u128::BITS, true) => Some(crate::consts::PAIR_INTO_QUAD),
            (u32::BITS, false) => {
                Some(crate::consts::NARROW_UNSIGNED_INTO_QUAD)
            }
            (u64::BITS, false) => Some(crate::consts::WORD_UNSIGNED_INTO_QUAD),
            (u128::BITS, false) => Some(crate::consts::PAIR_UNSIGNED_INTO_QUAD),
            _ => None,
        };
    }
    if bits != u128::BITS {
        return None;
    }
    match (crate::float_kind(into), signed) {
        (LLVMTypeKind::LLVMFloatTypeKind, true) => {
            Some(crate::consts::PAIR_INTO_SINGLE)
        }
        (LLVMTypeKind::LLVMDoubleTypeKind, true) => {
            Some(crate::consts::PAIR_INTO_DOUBLE)
        }
        (LLVMTypeKind::LLVMFloatTypeKind, false) => {
            Some(crate::consts::PAIR_UNSIGNED_INTO_SINGLE)
        }
        (LLVMTypeKind::LLVMDoubleTypeKind, false) => {
            Some(crate::consts::PAIR_UNSIGNED_INTO_DOUBLE)
        }
        _ => None,
    }
}

/// Answers the record reading one float as one integer.
///
/// The other direction of [`integer_into_float`], asked the same three
/// questions and refusing the same widths.
fn float_into_integer(
    bits: u32,
    signed: bool,
    from: &::inkwell::types::FloatType<'_>,
) -> Option<&'static str> {
    use ::llvm_sys::LLVMTypeKind;

    if crate::is_wide_float(from) {
        return match (bits, signed) {
            (u32::BITS, true) => Some(crate::consts::QUAD_INTO_NARROW),
            (u64::BITS, true) => Some(crate::consts::QUAD_INTO_WORD),
            (u128::BITS, true) => Some(crate::consts::QUAD_INTO_PAIR),
            (u32::BITS, false) => {
                Some(crate::consts::QUAD_INTO_NARROW_UNSIGNED)
            }
            (u64::BITS, false) => Some(crate::consts::QUAD_INTO_WORD_UNSIGNED),
            (u128::BITS, false) => Some(crate::consts::QUAD_INTO_PAIR_UNSIGNED),
            _ => None,
        };
    }
    if bits != u128::BITS {
        return None;
    }
    match (crate::float_kind(from), signed) {
        (LLVMTypeKind::LLVMFloatTypeKind, true) => {
            Some(crate::consts::SINGLE_INTO_PAIR)
        }
        (LLVMTypeKind::LLVMDoubleTypeKind, true) => {
            Some(crate::consts::DOUBLE_INTO_PAIR)
        }
        (LLVMTypeKind::LLVMFloatTypeKind, false) => {
            Some(crate::consts::SINGLE_INTO_PAIR_UNSIGNED)
        }
        (LLVMTypeKind::LLVMDoubleTypeKind, false) => {
            Some(crate::consts::DOUBLE_INTO_PAIR_UNSIGNED)
        }
        _ => None,
    }
}

/// How one comparison of two quadruples is answered.
///
/// The record that is entered, the integer comparison its answer is then held
/// against, and whether nothing stands on the left of that comparison rather
/// than on its right.
struct QuadOrdering {
    /// The record whose answer says how the two quadruples stand.
    record: &'static str,
    /// The integer comparison the answer is read through.
    opcode: Opcode,
    /// Whether the answer is the right hand of that comparison.
    ///
    /// PolyASM names its two orderings one way round, so an answer that has
    /// to stand above nothing is compared with nothing standing below it.
    below: bool,
}

/// Answers how one comparison of two quadruples is answered.
///
/// Every ordered predicate is one record and one reading of the whole number
/// it answers, and every unordered one is the *negation* of the opposite
/// ordered predicate's record read the other way. Reading it that way rather
/// than as an ordered comparison joined to an unordered test is what makes it
/// one record: the convention already answers a value for an unordered pair
/// that falls on the far side of the comparison the negation asks, so the two
/// questions are answered together and never joined.
///
/// Two predicates are absent, and they are the two that are neither. An
/// unordered equality is true for a pair of numbers that are equal and for a
/// pair that is not ordered at all, and an ordered inequality is the
/// complement of that; the seven records answer six of the eight arrangements
/// of the two and no single reading of any of them separates those two. So
/// they would be two records entered one after the other, which needs the
/// first answer to survive the second entering, and what survives a call is
/// the bank a caller is promised and never a register a selection takes for
/// scratch. They are refused by name.
fn quad_ordering(predicate: ::inkwell::FloatPredicate) -> Option<QuadOrdering> {
    use ::inkwell::FloatPredicate;

    let (record, opcode, below) = match predicate {
        FloatPredicate::OEQ => {
            (crate::consts::QUAD_EQUAL, Opcode::Xeq32, false)
        }
        FloatPredicate::UNE => {
            (crate::consts::QUAD_UNEQUAL, Opcode::Xneq32, false)
        }
        FloatPredicate::OLT => {
            (crate::consts::QUAD_BELOW, Opcode::Xslt32, false)
        }
        FloatPredicate::OLE => {
            (crate::consts::QUAD_AT_OR_BELOW, Opcode::Xslteq32, false)
        }
        FloatPredicate::OGT => {
            (crate::consts::QUAD_ABOVE, Opcode::Xslt32, true)
        }
        FloatPredicate::OGE => {
            (crate::consts::QUAD_AT_OR_ABOVE, Opcode::Xslteq32, true)
        }
        FloatPredicate::ULT => {
            (crate::consts::QUAD_AT_OR_ABOVE, Opcode::Xslt32, false)
        }
        FloatPredicate::ULE => {
            (crate::consts::QUAD_ABOVE, Opcode::Xslteq32, false)
        }
        FloatPredicate::UGT => {
            (crate::consts::QUAD_AT_OR_BELOW, Opcode::Xslt32, true)
        }
        FloatPredicate::UGE => {
            (crate::consts::QUAD_BELOW, Opcode::Xslteq32, true)
        }
        FloatPredicate::ORD => {
            (crate::consts::QUAD_UNORDERED, Opcode::Xeq32, false)
        }
        FloatPredicate::UNO => {
            (crate::consts::QUAD_UNORDERED, Opcode::Xneq32, false)
        }
        _ => return None,
    };
    Some(QuadOrdering {
        record,
        opcode,
        below,
    })
}

/// Answers the record one comparison of two quadruples enters.
///
/// The name alone, for the reading of the layout that only has to know
/// whether the comparison leaves this body at all.
fn comparing_record(
    instruction: InstructionValue<'_>,
) -> Option<&'static str> {
    if instruction.get_opcode() != InstructionOpcode::FCmp {
        return None;
    }
    let BasicTypeEnum::FloatType(float) = BasicTypeEnum::try_from(
        instruction
            .basic_operand(0)
            .and_then(|held| held.value())?
            .get_type(),
    )
    .ok()?
    else {
        return None;
    };
    if !crate::is_wide_float(&float) {
        return None;
    }
    Some(quad_ordering(instruction.get_fcmp_predicate()?)?.record)
}

/// Answers the record one floating remainder is answered by.
///
/// A remainder is written inline by LLVM and answered by a body everywhere,
/// so it belongs beside the other operators that leave this body rather than
/// among the intrinsics: `frem` is an operator and `llvm.fmod` is not a name
/// LLVM has.
///
/// A half's and a quadruple's remainders answer nothing here. Both have a
/// name in `libm`, and both of those bodies are ones this image carries as a
/// stub today, so entering them would answer a trap where a refusal says
/// which body is missing.
fn remainder_record(
    instruction: InstructionValue<'_>,
) -> Option<&'static str> {
    use ::llvm_sys::LLVMTypeKind;

    if instruction.get_opcode() != InstructionOpcode::FRem {
        return None;
    }
    let BasicTypeEnum::FloatType(float) =
        BasicTypeEnum::try_from(instruction.get_type()).ok()?
    else {
        return None;
    };
    match crate::float_kind(&float) {
        LLVMTypeKind::LLVMFloatTypeKind => {
            Some(crate::consts::SINGLE_REMAINDER)
        }
        LLVMTypeKind::LLVMDoubleTypeKind => {
            Some(crate::consts::DOUBLE_REMAINDER)
        }
        _ => None,
    }
}

/// Answers the record one operator no PolyASM step spells is answered by.
///
/// The three tables above are one question asked of every instruction, and it
/// is asked here so that the layout's reading of what leaves a body and the
/// selection's reading of where to send it cannot come to different answers.
/// They did once already, at a narrower width, and what it cost was an
/// argument window one place too small.
///
/// The order is the order the tables overlap in: a half widened to a
/// quadruple has a name in two of them and only the first is asked.
fn soft_float_record(
    instruction: InstructionValue<'_>,
) -> Option<&'static str> {
    narrow_float_record(instruction)
        .or_else(|| half_integer_record(instruction))
        .or_else(|| quad_float_record(instruction))
        .or_else(|| converting_record(instruction))
        .or_else(|| comparing_record(instruction))
        .or_else(|| remainder_record(instruction))
}

/// Whether one instruction divides a pair of halves.
fn divides_a_pair(instruction: InstructionValue<'_>) -> bool {
    if dividing_record(instruction.get_opcode()).is_none() {
        return false;
    }
    matches!(
        BasicTypeEnum::try_from(instruction.get_type()),
        Ok(BasicTypeEnum::IntType(integer))
            if integer.get_bit_width() > crate::consts::WIDE_HALF_BITS
    )
}

/// Reads a spread value as the two halves a wide value is carried in.
///
/// Every wide selection asks this question and none of them can proceed
/// without an answer, so the refusal is written once rather than at each
/// place a pair is taken apart.
fn halves(held: &[u8]) -> Result<[u8; 2]> {
    match <[u8; 2]>::try_from(held) {
        Ok(pair) => Ok(pair),
        Err(_) => bail!(Unsupported, "a wide value is not two halves"),
    }
}

/// Answers the identity one instruction's result is tracked by.
/// How one LLVM floating comparison is built out of the ordered ones.
///
/// PolyASM spells four ordered comparisons and one unordered inequality, and
/// LLVM names sixteen predicates. The other eleven are these three parts in
/// combination, so they are described here and emitted once rather than
/// spelled out eleven times.
struct FloatPlan {
    /// The ordered comparison underneath, and whether its operands are taken
    /// the other way round. Absent where the predicate asks only about
    /// whether the pair is ordered at all.
    ordered: Option<(Opcode, bool)>,
    /// Whether a pair that is not ordered also answers true.
    ///
    /// A value is not a number exactly when it differs from itself, which is
    /// what the unordered inequality answers, so this needs no predicate of
    /// its own.
    unordered: bool,
    /// Whether the whole answer is flipped.
    ///
    /// Every `U`-prefixed comparison but `UEQ` and `UNE` is the negation of
    /// an ordered one: a pair carrying a NaN answers false to every ordered
    /// question, so flipping one answers true, which is what unordered means.
    negated: bool,
}

/// Names one comparison plan.
const fn plan_of(
    ordered: Option<(Opcode, bool)>,
    unordered: bool,
    negated: bool,
) -> FloatPlan {
    FloatPlan {
        ordered,
        unordered,
        negated,
    }
}

fn key_value(instruction: InstructionValue<'_>) -> usize {
    instruction.as_value_ref().addr()
}

/// Answers the identity one value is tracked by.
fn key_basic(value: BasicValueEnum<'_>) -> usize {
    value.as_value_ref().addr()
}

/// Answers the identity one block is tracked by.
fn key_block(block: BasicBlock<'_>) -> usize {
    block.as_mut_ptr().addr()
}

/// The immediate spelling one instruction is given.
///
/// Every variant names its row and the constant that row carries under field
/// names rather than by position. A tuple variant here would be a tag and a
/// number standing side by side, which is the one shape that lets a value
/// name one row while carrying another's constant, and nothing at run time
/// would notice.
enum Immediate {
    Byte { row: Opcode, value: u8 },
    Shift { row: Opcode, amount: u8 },
    Signed { row: Opcode, value: i8 },
    Word { row: Opcode, value: u32 },
}

/// Answers the constant one operand is, when it is one.
fn literal(value: BasicValueEnum<'_>) -> Option<i64> {
    let BasicValueEnum::IntValue(integer) = value else {
        return None;
    };
    if !integer.is_const() || integer.is_undef() || integer.is_poison() {
        return None;
    }
    integer.get_sign_extended_constant()
}

/// Answers how one constant fits inside the instruction reading it.
fn immediate(
    opcode: InstructionOpcode,
    wide: bool,
    constant: i64,
) -> Option<Immediate> {
    let negated = constant.checked_neg();
    match opcode {
        InstructionOpcode::Add if wide => add_wide_immediate(constant, negated),
        InstructionOpcode::Add => add_narrow_immediate(constant, negated),
        InstructionOpcode::Sub if wide => sub_wide_immediate(constant, negated),
        InstructionOpcode::Sub => sub_narrow_immediate(constant, negated),
        InstructionOpcode::Mul => signed(
            if wide {
                Opcode::Xmul64S8
            } else {
                Opcode::Xmul32S8
            },
            if wide {
                Opcode::Xmul64S32
            } else {
                Opcode::Xmul32S32
            },
            constant,
        ),
        InstructionOpcode::And => signed(
            if wide {
                Opcode::Xband64S8
            } else {
                Opcode::Xband32S8
            },
            if wide {
                Opcode::Xband64S32
            } else {
                Opcode::Xband32S32
            },
            constant,
        ),
        InstructionOpcode::Or => signed(
            if wide {
                Opcode::Xbor64S8
            } else {
                Opcode::Xbor32S8
            },
            if wide {
                Opcode::Xbor64S32
            } else {
                Opcode::Xbor32S32
            },
            constant,
        ),
        InstructionOpcode::Xor => signed(
            if wide {
                Opcode::Xbxor64S8
            } else {
                Opcode::Xbxor32S8
            },
            if wide {
                Opcode::Xbxor64S32
            } else {
                Opcode::Xbxor32S32
            },
            constant,
        ),
        InstructionOpcode::Shl if wide => shl_wide_immediate(constant),
        InstructionOpcode::Shl => shl_narrow_immediate(constant),
        InstructionOpcode::LShr if wide => lshr_wide_immediate(constant),
        InstructionOpcode::LShr => lshr_narrow_immediate(constant),
        InstructionOpcode::AShr if wide => ashr_wide_immediate(constant),
        InstructionOpcode::AShr => ashr_narrow_immediate(constant),
        _ => None,
    }
}

/// Answers the immediate a sixty-four-bit addition holds its constant in.
///
/// The byte form is asked before the word form, because a constant both hold
/// is one the byte form spells in fewer bytes. A constant neither holds is
/// answered by the subtraction of its negation, which reaches the same value
/// from the other side of zero and is in range exactly where this side is
/// not.
#[inline]
fn add_wide_immediate(
    constant: i64,
    negated: Option<i64>,
) -> Option<Immediate> {
    if let Ok(value) = u8::try_from(constant) {
        return Some(Immediate::Byte {
            row: Opcode::Xadd64U8,
            value,
        });
    }
    if let Ok(value) = u32::try_from(constant) {
        return Some(Immediate::Word {
            row: Opcode::Xadd64U32,
            value,
        });
    }
    let negated = negated?;
    if let Ok(value) = u8::try_from(negated) {
        return Some(Immediate::Byte {
            row: Opcode::Xsub64U8,
            value,
        });
    }
    let value = u32::try_from(negated).ok()?;
    Some(Immediate::Word {
        row: Opcode::Xsub64U32,
        value,
    })
}

/// Answers the immediate a thirty-two-bit addition holds its constant in.
///
/// Read exactly as [`add_wide_immediate`] describes its own four rows.
#[inline]
fn add_narrow_immediate(
    constant: i64,
    negated: Option<i64>,
) -> Option<Immediate> {
    if let Ok(value) = u8::try_from(constant) {
        return Some(Immediate::Byte {
            row: Opcode::Xadd32U8,
            value,
        });
    }
    if let Ok(value) = u32::try_from(constant) {
        return Some(Immediate::Word {
            row: Opcode::Xadd32U32,
            value,
        });
    }
    let negated = negated?;
    if let Ok(value) = u8::try_from(negated) {
        return Some(Immediate::Byte {
            row: Opcode::Xsub32U8,
            value,
        });
    }
    let value = u32::try_from(negated).ok()?;
    Some(Immediate::Word {
        row: Opcode::Xsub32U32,
        value,
    })
}

/// Answers the immediate a sixty-four-bit subtraction holds its constant in.
///
/// Read exactly as [`add_wide_immediate`] describes its own four rows, with
/// the two ends of zero the other way round.
#[inline]
fn sub_wide_immediate(
    constant: i64,
    negated: Option<i64>,
) -> Option<Immediate> {
    if let Ok(value) = u8::try_from(constant) {
        return Some(Immediate::Byte {
            row: Opcode::Xsub64U8,
            value,
        });
    }
    if let Ok(value) = u32::try_from(constant) {
        return Some(Immediate::Word {
            row: Opcode::Xsub64U32,
            value,
        });
    }
    let negated = negated?;
    if let Ok(value) = u8::try_from(negated) {
        return Some(Immediate::Byte {
            row: Opcode::Xadd64U8,
            value,
        });
    }
    let value = u32::try_from(negated).ok()?;
    Some(Immediate::Word {
        row: Opcode::Xadd64U32,
        value,
    })
}

/// Answers the immediate a thirty-two-bit subtraction holds its constant in.
///
/// Read exactly as [`sub_wide_immediate`] describes its own four rows.
#[inline]
fn sub_narrow_immediate(
    constant: i64,
    negated: Option<i64>,
) -> Option<Immediate> {
    if let Ok(value) = u8::try_from(constant) {
        return Some(Immediate::Byte {
            row: Opcode::Xsub32U8,
            value,
        });
    }
    if let Ok(value) = u32::try_from(constant) {
        return Some(Immediate::Word {
            row: Opcode::Xsub32U32,
            value,
        });
    }
    let negated = negated?;
    if let Ok(value) = u8::try_from(negated) {
        return Some(Immediate::Byte {
            row: Opcode::Xadd32U8,
            value,
        });
    }
    let value = u32::try_from(negated).ok()?;
    Some(Immediate::Word {
        row: Opcode::Xadd32U32,
        value,
    })
}

/// Answers a bitwise or multiplying immediate at whichever width holds it.
fn signed(byte: Opcode, word: Opcode, constant: i64) -> Option<Immediate> {
    if let Ok(value) = i8::try_from(constant) {
        return Some(Immediate::Signed { row: byte, value });
    }
    let value = i32::try_from(constant).ok()?;
    Some(Immediate::Word {
        row: word,
        value: value.cast_unsigned(),
    })
}

/// Answers the immediate a sixty-four-bit left shift holds its amount in.
///
/// The bound is the width the row itself states, asked of the row rather than
/// written here a second time: a number of its own here would say what
/// [`::polyasm_format::width::width`] already says, and the two would be free
/// to disagree.
#[inline]
fn shl_wide_immediate(constant: i64) -> Option<Immediate> {
    let row = Opcode::Xshl64U6;
    let limit = ::polyasm_format::width::width(row)?.bits();
    let value = u8::try_from(constant).ok()?;
    (u32::from(value) < limit)
        .then_some(Immediate::Shift { row, amount: value })
}

/// Answers the immediate a thirty-two-bit left shift holds its amount in.
///
/// Read exactly as [`shl_wide_immediate`] describes its own row.
#[inline]
fn shl_narrow_immediate(constant: i64) -> Option<Immediate> {
    let row = Opcode::Xshl32U6;
    let limit = ::polyasm_format::width::width(row)?.bits();
    let value = u8::try_from(constant).ok()?;
    (u32::from(value) < limit)
        .then_some(Immediate::Shift { row, amount: value })
}

/// Answers the immediate a sixty-four-bit unsigned right shift holds its
/// amount in.
///
/// Read exactly as [`shl_wide_immediate`] describes its own row.
#[inline]
fn lshr_wide_immediate(constant: i64) -> Option<Immediate> {
    let row = Opcode::Xshr64UU6;
    let limit = ::polyasm_format::width::width(row)?.bits();
    let value = u8::try_from(constant).ok()?;
    (u32::from(value) < limit)
        .then_some(Immediate::Shift { row, amount: value })
}

/// Answers the immediate a thirty-two-bit unsigned right shift holds its
/// amount in.
///
/// Read exactly as [`shl_wide_immediate`] describes its own row.
#[inline]
fn lshr_narrow_immediate(constant: i64) -> Option<Immediate> {
    let row = Opcode::Xshr32UU6;
    let limit = ::polyasm_format::width::width(row)?.bits();
    let value = u8::try_from(constant).ok()?;
    (u32::from(value) < limit)
        .then_some(Immediate::Shift { row, amount: value })
}

/// Answers the immediate a sixty-four-bit signed right shift holds its amount
/// in.
///
/// Read exactly as [`shl_wide_immediate`] describes its own row.
#[inline]
fn ashr_wide_immediate(constant: i64) -> Option<Immediate> {
    let row = Opcode::Xshr64SU6;
    let limit = ::polyasm_format::width::width(row)?.bits();
    let value = u8::try_from(constant).ok()?;
    (u32::from(value) < limit)
        .then_some(Immediate::Shift { row, amount: value })
}

/// Answers the immediate a thirty-two-bit signed right shift holds its amount
/// in.
///
/// Read exactly as [`shl_wide_immediate`] describes its own row.
#[inline]
fn ashr_narrow_immediate(constant: i64) -> Option<Immediate> {
    let row = Opcode::Xshr32SU6;
    let limit = ::polyasm_format::width::width(row)?.bits();
    let value = u8::try_from(constant).ok()?;
    (u32::from(value) < limit)
        .then_some(Immediate::Shift { row, amount: value })
}

/// Answers the integer load one width is carried by.
fn load_opcode(width: u32) -> Result<Opcode> {
    match width {
        8 => Ok(Opcode::XLoad8U32O32),
        16 => Ok(Opcode::XLoad16LeU32O32),
        32 => Ok(Opcode::XLoad32LeO32),
        64 => Ok(Opcode::XLoad64LeO32),
        other => bail!(Unsupported, "no {other}-bit PolyASM load"),
    }
}

/// Answers the integer store one width is carried by.
fn store_opcode(width: u32) -> Result<Opcode> {
    match width {
        8 => Ok(Opcode::XStore8O32),
        16 => Ok(Opcode::XStore16LeO32),
        32 => Ok(Opcode::XStore32LeO32),
        64 => Ok(Opcode::XStore64LeO32),
        other => bail!(Unsupported, "no {other}-bit PolyASM store"),
    }
}

/// One folded address as the names it is built from and the bytes it steps.
///
/// A folded address is a sum, and a sum is what has to be carried through the
/// walk: `heap-base + (heap-end - heap-base)` is one address naming three
/// terms, and only after they are added up is it clear that it is `heap-end`.
/// Reading it a term at a time and stopping at the first name answers the
/// wrong one.
#[derive(Default)]
struct Folded {
    /// Each name this address is built from, and how many times it is added.
    ///
    /// A name subtracted from itself keeps its entry with a count of zero
    /// rather than losing it, because the two are the same address and the
    /// difference between them has to be spelled either way.
    symbols: Vec<(String, i64)>,
    /// The bytes this address steps past whatever its names answer.
    offset: i64,
}

impl Folded {
    /// Answers the address one name alone is.
    fn named(symbol: String) -> Self {
        Self {
            symbols: vec![(symbol, 1)],
            offset: 0,
        }
    }

    /// Answers the address one number alone is.
    const fn stepped(offset: i64) -> Self {
        Self {
            symbols: Vec::new(),
            offset,
        }
    }

    /// Adds another folded address to this one, `sign` times.
    ///
    /// The two are added term by term, which is what makes a name and its own
    /// negation cancel. An overflow is refused rather than wrapped, because
    /// an address that wrapped is an address at some other place entirely.
    fn adding(mut self, other: Self, sign: i64) -> Result<Self> {
        let Some(offset) = other
            .offset
            .checked_mul(sign)
            .and_then(|held| self.offset.checked_add(held))
        else {
            bail!(Unsupported, "a folded address overflows");
        };
        self.offset = offset;
        for (symbol, count) in other.symbols {
            let Some(scaled) = count.checked_mul(sign) else {
                bail!(Unsupported, "a folded address overflows");
            };
            match self.symbols.iter_mut().find(|(held, _)| *held == symbol) {
                Some((_, held)) => {
                    let Some(next) = held.checked_add(scaled) else {
                        bail!(Unsupported, "a folded address overflows");
                    };
                    *held = next;
                }
                None => self.symbols.push((symbol, scaled)),
            }
        }
        Ok(self)
    }
}

/// Answers the symbol and byte displacement one constant expression names.
///
/// LLVM leaves address arithmetic that folds to a constant as an expression
/// and never as an instruction, so it never reaches the selection as work to
/// do. One relocation carries one name, so the sum the expression is has to
/// come out naming one name once, or none at all. A sum naming more is
/// refused here, by name.
pub(crate) fn folded_constant(
    value: ::llvm_sys::prelude::LLVMValueRef,
) -> Result<(Option<String>, i64)> {
    let held = folded_terms(value, crate::consts::LINK_DEPTH)?;
    let mut named = held.symbols.into_iter().filter(|(_, count)| *count != 0);
    let Some((symbol, count)) = named.next() else {
        return Ok((None, held.offset));
    };
    if count != 1 || named.next().is_some() {
        bail!(
            Unsupported,
            "one relocation carries one symbol, and {} names more",
            printed(value)
        );
    }
    Ok((Some(symbol), held.offset))
}

/// Walks one constant expression into the sum of names and bytes it is.
///
/// `depth` is what bounds the walk: a constant expression is a tree and this
/// reads it as one, so an expression deeper than a link can carry is refused
/// rather than followed until the stack runs out.
fn folded_terms(
    value: ::llvm_sys::prelude::LLVMValueRef,
    depth: usize,
) -> Result<Folded> {
    use ::llvm_sys::{
        LLVMOpcode,
        core::{
            LLVMConstIntGetSExtValue, LLVMGetConstOpcode, LLVMGetNumOperands,
            LLVMGetOperand, LLVMGetValueName2, LLVMIsAConstantExpr,
            LLVMIsAConstantInt,
        },
    };

    let Some(depth) = depth.checked_sub(1) else {
        bail!(
            Unsupported,
            "a folded address is longer than the walk allows"
        );
    };
    let mut len = 0;
    // SAFETY: `value` belongs to the module this borrows, and the name it
    // answers is read before either is dropped.
    let name = unsafe { LLVMGetValueName2(value, &mut len) };
    if !name.is_null() && len != 0 {
        // SAFETY: LLVM answered a pointer to `len` bytes it owns.
        let bytes = unsafe { ::core::slice::from_raw_parts(name.cast(), len) };
        let Ok(symbol) = ::core::str::from_utf8(bytes) else {
            bail!(Unsupported, "a symbol is not text");
        };
        return Ok(Folded::named(symbol.to_owned()));
    }
    // SAFETY: the cast answers null rather than misreading a value of the
    // wrong kind.
    if !unsafe { LLVMIsAConstantInt(value) }.is_null() {
        // SAFETY: the cast above proved this is a constant integer.
        return Ok(Folded::stepped(unsafe { LLVMConstIntGetSExtValue(value) }));
    }
    // SAFETY: the cast answers null rather than misreading a value of the
    // wrong kind.
    if unsafe { LLVMIsAConstantExpr(value) }.is_null() {
        bail!(Unsupported, "no PolyASM address folds {}", printed(value));
    }
    // SAFETY: the cast above proved this is a constant expression.
    let opcode = unsafe { LLVMGetConstOpcode(value) };
    match opcode {
        LLVMOpcode::LLVMGetElementPtr => {
            // SAFETY: the value is a constant expression.
            let arity = unsafe { LLVMGetNumOperands(value) };
            if arity != 2 {
                bail!(Unsupported, "a folded address indexes {arity} deep");
            }
            // SAFETY: the index is inside the count just read.
            let base = folded_terms(unsafe { LLVMGetOperand(value, 0) }, depth)?;
            // SAFETY: the index is inside the count just read.
            let step = folded_terms(unsafe { LLVMGetOperand(value, 1) }, depth)?;
            base.adding(step, 1)
        }
        LLVMOpcode::LLVMAdd | LLVMOpcode::LLVMSub => {
            // SAFETY: the value is a constant expression.
            let arity = unsafe { LLVMGetNumOperands(value) };
            if arity != 2 {
                bail!(
                    Unsupported,
                    "a folded address adds {arity} terms, not two"
                );
            }
            let sign = if opcode == LLVMOpcode::LLVMSub { -1 } else { 1 };
            // SAFETY: the index is inside the count just read.
            let left = folded_terms(unsafe { LLVMGetOperand(value, 0) }, depth)?;
            // SAFETY: the index is inside the count just read.
            let right =
                folded_terms(unsafe { LLVMGetOperand(value, 1) }, depth)?;
            left.adding(right, sign)
        }
        LLVMOpcode::LLVMBitCast
        | LLVMOpcode::LLVMIntToPtr
        | LLVMOpcode::LLVMPtrToInt
        | LLVMOpcode::LLVMAddrSpaceCast => {
            // SAFETY: every one of these names exactly one operand.
            folded_terms(unsafe { LLVMGetOperand(value, 0) }, depth)
        }
        other => bail!(Unsupported, "no PolyASM folds a constant {other:?}"),
    }
}

/// Answers how wide one value's integer type is, or nothing when it has none.
///
/// A constant expression's width decides which of the two spellings of an
/// operation it becomes, so it is read off the value.
fn constant_bit_width(value: ::llvm_sys::prelude::LLVMValueRef) -> Option<u32> {
    use ::llvm_sys::{
        LLVMTypeKind,
        core::{LLVMGetIntTypeWidth, LLVMGetTypeKind, LLVMTypeOf},
    };

    // SAFETY: every LLVM value carries a type.
    let held = unsafe { LLVMTypeOf(value) };
    // SAFETY: the type just answered belongs to the same context.
    if unsafe { LLVMGetTypeKind(held) } != LLVMTypeKind::LLVMIntegerTypeKind {
        return None;
    }
    // SAFETY: the kind above proved this is an integer type.
    Some(unsafe { LLVMGetIntTypeWidth(held) })
}

/// Answers what LLVM prints one value as, for a refusal to name.
///
/// The printed form is the only description of a constant expression that
/// says which one it is, and a refusal that cannot be traced to a shape in
/// the module is a refusal nobody can act on.
fn printed(value: ::llvm_sys::prelude::LLVMValueRef) -> String {
    use ::llvm_sys::core::{LLVMDisposeMessage, LLVMPrintValueToString};

    // SAFETY: LLVM answers a string from its own allocator, released below.
    let text = unsafe { LLVMPrintValueToString(value) };
    if text.is_null() {
        return String::new();
    }
    // SAFETY: LLVM answered a NUL-terminated string it owns.
    let shown = unsafe { ::core::ffi::CStr::from_ptr(text) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: the string came from LLVM's own allocator, and nothing reads
    // `text` after this.
    unsafe { LLVMDisposeMessage(text) };
    shown
}

/// Answers the stack pointer's register number.
///
/// The number is the portable ABI's, so it is imported from there,
/// and it is asked for rather than narrowed, because a register number an
/// operand byte cannot carry is a machine this selection cannot address and
/// not a value to truncate.
#[inline]
fn stack_pointer() -> Result<u8> {
    match u8::try_from(STACK_POINTER) {
        Err(_) => bail!(InvalidInput, "the stack pointer is outside the file"),
        Ok(register) => Ok(register),
    }
}

/// Whether one type lives in the floating bank.
///
/// PolyASM keeps integers and floats in separate register files addressed by
/// the same field, so the opcode is what says which bank a register number
/// means. The type decides the opcode, so it decides the bank.
fn is_float(ty: BasicTypeEnum<'_>) -> bool {
    match ty {
        BasicTypeEnum::FloatType(float) => {
            !crate::is_narrow_float(&float) && !crate::is_wide_float(&float)
        }
        _ => false,
    }
}

/// Whether one value lives in the floating bank.
fn floating(value: BasicValueEnum<'_>) -> bool {
    is_float(value.get_type())
}

/// Whether one value is an insertion that wrote a lane of a register.
///
/// What tells a register that *arrived* whole from one this body built. A
/// broadcast reading the lowest lane of an insertion that wrote some other
/// lane is reading a lane nothing wrote, and the register it reads has no
/// answer in it; a broadcast reading a register that was loaded, joined or
/// answered by a row is reading bytes that exist, whoever placed them.
///
/// The two shapes reach the same instruction and part company only here, so
/// the refusal stays exactly where it was and the reach is added beside it.
fn wrote_a_lane(value: BasicValueEnum<'_>) -> bool {
    use ::inkwell::values::BasicValue as _;

    value.as_instruction_value().is_some_and(|held| {
        held.get_opcode() == InstructionOpcode::InsertElement
    })
}

/// Answers how many bits an integer type states it holds.
///
/// [`Lowering::measure`] answers the width of the register a type occupies,
/// which rounds every narrow integer up to a byte and every odd one up to a
/// power of two. An extension reads the width the type *states* instead,
/// because that is where its sign sits and that is the last bit a zero
/// extension keeps. The two part company below a byte, and a one bit value
/// extended from bit seven answers the bit itself where LLVM answers every
/// bit.
///
/// Anything that is not an integer answers nothing, which leaves the rows
/// that name a width to answer for it.
fn declared_bits(ty: Option<BasicTypeEnum<'_>>) -> Option<u32> {
    match ty {
        Some(BasicTypeEnum::IntType(integer)) => Some(integer.get_bit_width()),
        _ => None,
    }
}

/// Answers which of the two scalar files a flattened field's flag names.
///
/// The flag is what [`Lowering::spread_fields`] answers, and a flattened
/// field is a scalar: an aggregate holding a vector has no flattening at all,
/// because [`Lowering::placed_fields`] refuses a type
/// [`Lowering::measure`] has no width for. So the two files here are the
/// whole set, and this is the one place the flag becomes a bank.
#[inline]
const fn banked(float: bool) -> Bank {
    if float { Bank::Float } else { Bank::Integer }
}

/// The lane a broadcast reads its byte out of.
///
/// PolyASM's splat fills every lane with the low byte of an integer register,
/// so the only insertion it can stand for is one that wrote the lowest lane.
/// This is that lane's own index, which LLVM states as a number, and it is
/// never a sentinel: an insertion into any other lane is refused where this
/// is compared against.
#[inline]
const fn lowest_lane() -> i64 {
    0
}

/// Whether one shuffle takes every lane from the lowest one.
///
/// LLVM stops carrying a shuffle's lane order as an operand once the
/// instruction is built, so the order is asked of the instruction itself
/// rather than read off a third operand that is not there. An order naming
/// an undefined lane is not a broadcast: LLVM spells that lane with a value
/// of its own and this frontend has nothing that answers it.
///
/// An order naming no lane at all is no broadcast either, and it is told
/// apart by the count's own type rather than by a comparison: every lane of
/// nothing agrees with every claim made about it, so a walk that asked the
/// lanes without asking whether there are any would answer yes.
fn broadcasts(instruction: InstructionValue<'_>) -> bool {
    use ::core::num::NonZeroU32;

    use ::llvm_sys::core::{LLVMGetMaskValue, LLVMGetNumMaskElements};

    let held = instruction.as_value_ref();
    // SAFETY: the caller reached this by selecting a `ShuffleVector`, which
    // is what carries a lane order.
    let lanes = unsafe { LLVMGetNumMaskElements(held) };
    let Some(lanes) = NonZeroU32::new(lanes) else {
        return false;
    };
    (0..lanes.get()).all(|lane| {
        // SAFETY: the index is below the count LLVM just answered.
        let order = unsafe { LLVMGetMaskValue(held, lane) };
        i64::from(order) == lowest_lane()
    })
}

/// How many lanes one constant lane order names, whatever the register is.
///
/// A shuffle spells its order as sixteen bytes of one lane index each, so
/// this is what an order can name and never what a register holds. Read off
/// the type the format spells the order in, which is the same reading the
/// interpreter and the PolyASM machine make of the same field.
#[inline]
const fn ordered_lanes() -> usize {
    size_of::<u128>()
}

/// Answers the lane order one shuffle names, as the number it is spelled as.
///
/// Every index is checked against the two sources it counts across before it
/// is written down, so an order LLVM built over a wider pair cannot become an
/// order over a narrower one by narrowing. A lane LLVM left undefined answers
/// nothing: LLVM leaves it to whoever reads it, and answering zero here would
/// be this frontend choosing a lane the source did not name.
///
/// The lane count is the caller's, and an order naming a different number of
/// lanes answers nothing rather than being padded, because the padding would
/// be lanes nobody wrote.
fn lane_order(instruction: InstructionValue<'_>, lanes: usize) -> Option<u128> {
    use ::llvm_sys::core::{LLVMGetMaskValue, LLVMGetNumMaskElements};

    let held = instruction.as_value_ref();
    // SAFETY: the caller reached this by selecting a `ShuffleVector`, which
    // is what carries a lane order.
    let count = unsafe { LLVMGetNumMaskElements(held) };
    if usize::try_from(count).ok()? != lanes {
        return None;
    }
    let reach = lanes.checked_mul(2)?;
    let mut order = 0_u128;
    for lane in 0..count {
        // SAFETY: the index is below the count LLVM just answered.
        let index = unsafe { LLVMGetMaskValue(held, lane) };
        let index = usize::try_from(index).ok()?;
        if index >= reach {
            return None;
        }
        let index = u8::try_from(index).ok()?;
        let shift = lane.checked_mul(u8::BITS)?;
        order |= u128::from(index).checked_shl(shift)?;
    }
    Some(order)
}

/// Answers the byte every lane of one constant vector carries.
///
/// Nothing where the value is no constant vector, where its lanes disagree,
/// or where a lane carries no byte at all. A lane LLVM left undefined
/// disagrees with every other lane by this reading, which is what a caller
/// asking for one count for the whole register needs it to be.
fn every_lane(value: BasicValueEnum<'_>) -> Option<u8> {
    let BasicValueEnum::VectorValue(held) = value else {
        return None;
    };
    if !held.is_const() {
        return None;
    }
    let lanes = held.get_type().get_size();
    let mut agreed = None;
    for lane in 0..lanes {
        // SAFETY: the index is below the lane count the type answered.
        let element = unsafe {
            ::llvm_sys::core::LLVMGetAggregateElement(held.as_value_ref(), lane)
        };
        if element.is_null() {
            return None;
        }
        // SAFETY: LLVM answered a constant element of the vector above.
        let element = unsafe { ::inkwell::values::IntValue::new(element) };
        if !element.is_const() || element.is_undef() || element.is_poison() {
            return None;
        }
        let byte = u8::try_from(element.get_zero_extended_constant()?).ok()?;
        match agreed {
            None => agreed = Some(byte),
            Some(seen) if seen == byte => {}
            Some(_) => return None,
        }
    }
    agreed
}

/// Whether one value is a vector every lane of which is zero.
///
/// The right-hand side a bitmask's comparison is asked against. LLVM spells
/// it as the zero of the type, so this asks the value and never the lanes.
fn is_zeroed(value: BasicValueEnum<'_>) -> bool {
    match value {
        BasicValueEnum::VectorValue(held) => held.is_null(),
        _ => false,
    }
}

/// Whether one operand's reading is emitted away from where it stands.
///
/// Two selections keep a value and emit nothing where they meet it. A
/// comparison over byte lanes has no register to be held in, so
/// [`Lowering::record_comparison`] keeps both its sides and
/// [`Lowering::from_comparison`] reads them again wherever the comparison's
/// answer is consumed. A lane written into an empty vector and broadcast is
/// kept the same way and read again at the splat, or at the shift the splat
/// counts.
///
/// Every such reading stands in a block no walk over this body names, because
/// the block is the reader's and the reader is chosen by a later pass. So a
/// value one of them keeps is one no eviction can promise a frame writing
/// reaches, and [`Lowering::writable`] refuses it however the dominance over
/// the readings a survey does name comes out. It is asked of the survey and
/// not of the maps those two passes fill, because the eviction that has to
/// refuse it can stand before the selection that fills them.
fn defers(instruction: InstructionValue<'_>, operand: u32) -> bool {
    match instruction.get_opcode() {
        InstructionOpcode::ICmp => {
            operand < 2
                && instruction
                    .basic_operand(0)
                    .and_then(|held| held.value())
                    .and_then(|held| {
                        BasicTypeEnum::try_from(held.get_type()).ok()
                    })
                    .and_then(vectored)
                    .is_some()
        }
        InstructionOpcode::InsertElement => operand == 1,
        _ => false,
    }
}

/// Whether one operand slot is the count of a lane-wise shift.
///
/// PolyASM names a shift's count once for the whole register where LLVM names
/// one per lane, so the LLVM count is a broadcast and the step reads the byte
/// the broadcast spreads. A broadcast every one of whose readers is such
/// a count is never materialized at all, which is what this is asked to
/// decide; one with any other reader is materialized as a splat exactly as a
/// broadcast that never met a shift.
fn counts_a_shift(instruction: InstructionValue<'_>, operand: u32) -> bool {
    if operand != 1 {
        return false;
    }
    if !matches!(
        instruction.get_opcode(),
        InstructionOpcode::Shl
            | InstructionOpcode::LShr
            | InstructionOpcode::AShr
    ) {
        return false;
    }
    BasicTypeEnum::try_from(instruction.get_type())
        .ok()
        .and_then(vectored)
        .is_some()
}

/// Answers the vector register width one type occupies, or nothing.
///
/// Only a vector of bytes, and only at a width the registry settles. Every
/// settled vector operation but the load, the store and the two bitwise ones
/// is stated over byte lanes, and the three that are not still move whole
/// registers, so a lane of any other width has no spelling here whatever the
/// register's total width is. Answering `None` rather than refusing is what
/// lets the scalar paths go on to refuse in their own words.
/// Answers the register one vector occupies and how wide one lane of it is.
///
/// Wider than [`vectored`], which answers only the byte-laned vectors the
/// twelve settled vector steps name. A lane is a place in a register's bytes,
/// and a scalar load or store of one names its own width, so reading and
/// writing a lane is settled at whatever widths the scalar rows carry rather
/// than at a byte alone. Which those are is the registry's answer and not
/// this function's: a lane width no load spells is refused where the load is
/// asked for.
///
/// Nothing where the lanes do not fill a register the registry settles, which
/// is what keeps a vector of three shorts from being read as a register.
fn laned(ty: BasicTypeEnum<'_>) -> Option<(Vector, u32)> {
    let BasicTypeEnum::VectorType(vector) = ty else {
        return None;
    };
    let BasicTypeEnum::IntType(element) = vector.get_element_type() else {
        return None;
    };
    let bits = element.get_bit_width();
    let held = Vector::holding(vector.get_size().checked_mul(bits)?)?;
    Some((held, bits))
}

/// Answers the vector register one vector occupies, whatever its lanes are.
///
/// [`vectored`] answers only where the lanes are bytes, because every row
/// that *reads* lanes reads byte lanes, and a wider lane reaching one of them
/// would be this frontend answering a question the source asked differently.
///
/// A load, a store and the two bitwise rows read no lanes at all. They move
/// or combine every bit of a register at once, and what the source called
/// those bits is no part of the answer they give, so a vector of eight
/// sixteen-bit lanes and one of sixteen bytes are the same hundred and
/// twenty-eight bits to all four. This is the reading those four make, and
/// the lane-wise rows keep the narrower one.
fn whole_register(ty: BasicTypeEnum<'_>) -> Option<Vector> {
    laned(ty).map(|(held, _)| held)
}

fn vectored(ty: BasicTypeEnum<'_>) -> Option<Vector> {
    let BasicTypeEnum::VectorType(vector) = ty else {
        return None;
    };
    let BasicTypeEnum::IntType(element) = vector.get_element_type() else {
        return None;
    };
    if element.get_bit_width() != u8::BITS {
        return None;
    }
    Vector::holding(vector.get_size().checked_mul(u8::BITS)?)
}

/// Answers the vector register one lane mask occupies, or nothing.
///
/// A lane mask is `<N x i1>`, which is what LLVM answers a byte-lane
/// comparison with, and PolyASM holds one in the register the comparison
/// read: a lane that agreed is filled with ones and a lane that did not is
/// zero. So the register named here is the one `N` bytes occupy and never one
/// of `N` bits, and a mask over `N` lanes and the bytes it compared reach the
/// same width by the same arithmetic.
///
/// Only [`crate::consts::LANE_PREDICATE_BITS`] wide elements, because a
/// vector of any other narrow integer is no answer to a comparison and has no
/// spelling here at all.
fn lane_mask(ty: BasicTypeEnum<'_>) -> Option<Vector> {
    let BasicTypeEnum::VectorType(vector) = ty else {
        return None;
    };
    let BasicTypeEnum::IntType(element) = vector.get_element_type() else {
        return None;
    };
    if element.get_bit_width() != crate::consts::LANE_PREDICATE_BITS {
        return None;
    }
    Vector::holding(vector.get_size().checked_mul(u8::BITS)?)
}

/// Answers the byte every lane of one constant register holds, or nothing.
///
/// A whole register of one byte is what [`Vector::splat`] writes, and it is
/// the only constant register any step here writes at all. So a constant
/// whose lanes are not all the same byte answers nothing and is refused by
/// the caller by name, rather than being written as a run of insertions no
/// PolyASM step spells.
///
/// A zeroed aggregate is that same shape said differently: LLVM writes it as
/// its own constant, which is a spelling of its own, and every lane of it
/// holds zero, so it answers zero.
///
/// A lane LLVM left poisoned names no byte and is passed over. Poison stands
/// for every value at once, so a register filled with the byte the named
/// lanes agreed on is one of the registers the constant stands for, and
/// choosing one of them is what a compiler is allowed to do with poison.
/// That is not a lane count, which is why [`every_lane`] beside this reads
/// the same lane the other way: a shift asks how far and a poisoned lane
/// answers no distance, while a register asks what to hold and a poisoned
/// lane holds whatever the rest do. A constant naming no lane at all answers
/// nothing, and LLVM's own wholly undefined register is refused above it by
/// name.
fn splatted_lane(vector: VectorValue<'_>) -> Option<u8> {
    if vector.is_undef() {
        return None;
    }
    if vector.is_null() {
        return Some(0);
    }
    if !vector.is_const() {
        return None;
    }
    let mut held: Option<u8> = None;
    for lane in 0..vector.get_type().get_size() {
        // SAFETY: the index is below the lane count the type answered.
        let element = unsafe {
            ::llvm_sys::core::LLVMGetAggregateElement(
                vector.as_value_ref(),
                lane,
            )
        };
        if element.is_null() {
            return None;
        }
        // SAFETY: LLVM answered a constant element of the vector above.
        let element = unsafe { ::inkwell::values::IntValue::new(element) };
        if element.is_undef() || element.is_poison() {
            continue;
        }
        if !element.is_const() {
            return None;
        }
        let byte = u8::try_from(element.get_zero_extended_constant()?).ok()?;
        match held {
            None => held = Some(byte),
            Some(first) if first == byte => {}
            Some(_) => return None,
        }
    }
    held
}

/// Rounds one double-precision constant to the single-precision one that
/// stands for it.
///
/// LLVM answers every floating constant as an `f64` whatever its type says,
/// so a `float` constant reaches this crate widened and has to be
/// rounded back before it is written down. The rounding is LLVM's own reading
/// of the constant and not a decision this frontend makes, and it is isolated
/// in one named function so the two places that write a single-precision
/// constant read as rounding, with no conversion nobody chose.
///
/// `Primitive` has no floating member, so there is no named spelling to reach
/// for; when `wasm-direct-core` grows one this body becomes a call to it and
/// every caller stays as it is.
#[inline]
pub(crate) fn narrowed_to_single(value: f64) -> f32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "LLVM widens every floating constant to `f64`, so a `float` \
                  constant is rounded back to the type it is written at"
    )]
    let narrowed = value as f32;
    narrowed
}

/// Splits one flattened argument list between registers and the frame.
///
/// A call whose flattened arguments fit the window passes all of them in
/// registers. One that does not passes the first `window - 1` in registers
/// and, in the last register of the window, the address of a block in the
/// caller's frame holding the rest in order at
/// [`crate::consts::OVERFLOW_STRIDE`] each. A flattened value's fields stay
/// adjacent because the flattening is what produced the order.
///
/// This is the whole convention, and both the call site and the body being
/// entered read it from here, so neither can hold a different opinion of
/// where the sixteenth argument lives.
pub(crate) fn split(count: usize, window: usize) -> Divided {
    if count <= window || window == 0 {
        return Divided {
            carried: count,
            spilled: 0,
        };
    }
    let carried = window - 1;
    Divided {
        carried,
        spilled: count - carried,
    }
}

/// Answers the floating load one width is carried by.
///
/// Sixteen never arrives, though [`Lowering::measure`] answers it for a half
/// and a brain float. A narrow float has no floating register, so
/// [`is_float`] answers `false` for one and every caller reaches
/// [`load_opcode`] with it instead; the sixteen bits are then an integer load
/// of sixteen bits, which is exactly the bit pattern the softfloat bodies
/// read. The arm below is therefore a guard on a pairing no well-formed type
/// makes, not a table row waiting to be written.
fn float_load_opcode(width: u32) -> Result<Opcode> {
    match width {
        32 => Ok(Opcode::Fload32LeO32),
        64 => Ok(Opcode::Fload64LeO32),
        other => bail!(Unsupported, "no {other}-bit PolyASM floating load"),
    }
}

/// Answers the floating store one width is carried by.
///
/// Sixteen never arrives here either, for the reason
/// [`float_load_opcode`] gives.
fn float_store_opcode(width: u32) -> Result<Opcode> {
    match width {
        32 => Ok(Opcode::Fstore32LeO32),
        64 => Ok(Opcode::Fstore64LeO32),
        other => bail!(Unsupported, "no {other}-bit PolyASM floating store"),
    }
}

/// Answers the atomic spelling one width is accessed through.
fn spelling(
    width: u32,
) -> Result<::polyasm_format::executable::AtomicSpelling> {
    use ::polyasm_format::executable::AtomicSpelling;

    match width {
        8 => Ok(AtomicSpelling::I8),
        16 => Ok(AtomicSpelling::I16Little),
        32 => Ok(AtomicSpelling::I32Little),
        64 => Ok(AtomicSpelling::I64Little),
        other => bail!(Unsupported, "no {other}-bit PolyASM atomic"),
    }
}

/// Answers the opcode one atomic operation and spelling name.
///
/// Every row in the atomic run is asked what it declares, and the row whose
/// declaration is this pair is the answer. Nothing is built out of the
/// numbering: the run's first tag plus the pair's place in it is an answer
/// made of the *order* of the rows, and a row inserted anywhere in the run
/// moves every answer below it with nothing saying so. A declaration moves
/// with its row, so asking the row is the only reading that survives the
/// registry growing.
#[inline]
fn atomic_opcode(
    operation: ::polyasm_format::executable::AtomicOperation,
    spelling: ::polyasm_format::executable::AtomicSpelling,
) -> Result<Opcode> {
    use ::polyasm_format::executable::{
        AtomicOperation, AtomicSpelling, FIRST_ATOMIC_OPCODE,
        LAST_ATOMIC_OPCODE,
    };

    let named = (FIRST_ATOMIC_OPCODE.tag()..=LAST_ATOMIC_OPCODE.tag())
        .filter_map(Opcode::from_tag)
        .find(|held| {
            AtomicOperation::from_opcode(*held) == Some(operation)
                && AtomicSpelling::from_opcode(*held) == Some(spelling)
        });
    match named {
        Some(opcode) => Ok(opcode),
        None => bail!(
            Unsupported,
            "no PolyASM atomic names {operation:?} at {spelling:?}"
        ),
    }
}

/// Answers which read-modify-write one instruction names.
fn rmw_operation(
    instruction: InstructionValue<'_>,
) -> Option<::inkwell::AtomicRMWBinOp> {
    use ::inkwell::AtomicRMWBinOp;
    use ::llvm_sys::{LLVMAtomicRMWBinOp, core::LLVMGetAtomicRMWBinOp};

    // SAFETY: the caller selects this only for an `atomicrmw`.
    let held = unsafe { LLVMGetAtomicRMWBinOp(instruction.as_value_ref()) };
    Some(match held {
        LLVMAtomicRMWBinOp::LLVMAtomicRMWBinOpXchg => AtomicRMWBinOp::Xchg,
        LLVMAtomicRMWBinOp::LLVMAtomicRMWBinOpAdd => AtomicRMWBinOp::Add,
        LLVMAtomicRMWBinOp::LLVMAtomicRMWBinOpSub => AtomicRMWBinOp::Sub,
        LLVMAtomicRMWBinOp::LLVMAtomicRMWBinOpAnd => AtomicRMWBinOp::And,
        LLVMAtomicRMWBinOp::LLVMAtomicRMWBinOpNand => AtomicRMWBinOp::Nand,
        LLVMAtomicRMWBinOp::LLVMAtomicRMWBinOpOr => AtomicRMWBinOp::Or,
        LLVMAtomicRMWBinOp::LLVMAtomicRMWBinOpXor => AtomicRMWBinOp::Xor,
        LLVMAtomicRMWBinOp::LLVMAtomicRMWBinOpMax => AtomicRMWBinOp::Max,
        LLVMAtomicRMWBinOp::LLVMAtomicRMWBinOpMin => AtomicRMWBinOp::Min,
        LLVMAtomicRMWBinOp::LLVMAtomicRMWBinOpUMax => AtomicRMWBinOp::UMax,
        LLVMAtomicRMWBinOp::LLVMAtomicRMWBinOpUMin => AtomicRMWBinOp::UMin,
        _ => return None,
    })
}

/// Answers the halves one wide integer constant is, however many it has.
///
/// The C API answers only the low word of a constant wider than sixty-four
/// bits, so the words above it are recovered by asking whether the constant is
/// the one that widening the low word would produce. LLVM gives every equal
/// constant the same identity, so that question answers exactly, and a
/// constant that is neither widening is read off its printed form or refused,
/// never truncated.
///
/// How many halves is passed in rather than read off the type, because it is
/// the spread the caller is filling and not the width LLVM wrote it at: four
/// halves and a pair are one number read into a different count of registers,
/// and what stands above the low word is that word's sign whichever count is
/// asked for.
///
/// An undefined or poisoned value is every value at once, so any halves answer
/// it and the ones that cost nothing to name are the ones taken. It is not a
/// `ConstantInt`, so the check below would otherwise refuse it.
fn constant_halves(
    integer: ::inkwell::values::IntValue<'_>,
    halves: usize,
) -> Option<Vec<i64>> {
    use ::llvm_sys::core::{LLVMConstInt, LLVMConstIntGetZExtValue};

    if integer.is_null() {
        return Some(above(Spreading {
            low: 0,
            sign: 0,
            halves,
        }));
    }
    if integer.is_undef() || integer.is_poison() {
        return Some(above(Spreading {
            low: 0,
            sign: 0,
            halves,
        }));
    }
    if !integer.is_constant_int() {
        return None;
    }
    let held = integer.as_value_ref();
    let ty = integer.get_type().as_type_ref();
    // SAFETY: the check above proved this is a `ConstantInt` and not merely
    // a constant, which a constant expression also is; the C getter casts
    // without asking, so only that stronger check makes this sound.
    let low = unsafe { LLVMConstIntGetZExtValue(held) };
    // SAFETY: the type and value are this module's own.
    if unsafe { LLVMConstInt(ty, low, 0) } == held {
        return Some(above(Spreading {
            low: low.cast_signed(),
            sign: 0,
            halves,
        }));
    }
    // SAFETY: the type and value are this module's own.
    if unsafe { LLVMConstInt(ty, low, 1) } == held {
        let low = low.cast_signed();
        let sign = if low < 0 { -1 } else { 0 };
        return Some(above(Spreading { low, sign, halves }));
    }
    printed_halves(integer, halves)
}

/// Spreads one low word and the sign standing above it over a whole spread.
///
/// A spread of no halves at all answers an empty list rather than refusing,
/// because nothing asks for one: every caller states a count a type gave it.
fn above(spreading: Spreading) -> Vec<i64> {
    let Spreading { low, sign, halves } = spreading;
    let mut held = vec![sign; halves];
    if let Some(first) = held.first_mut() {
        *first = low;
    }
    held
}

/// Answers the halves of a constant too wide for the C API to hand back.
///
/// `LLVMConstIntGetZExtValue` truncates to sixty-four bits and the C API
/// offers no second word, so the value is read from the one place LLVM does
/// state it in full: its own printed form. Rust has a native hundred and
/// twenty-eight bit integer to parse it into, so every arithmetic here is one
/// LLVM does.
fn printed_halves(
    integer: ::inkwell::values::IntValue<'_>,
    halves: usize,
) -> Option<Vec<i64>> {
    use ::inkwell::values::AnyValue;

    let printed = integer.print_to_string();
    spread_of(printed.to_str().ok()?, halves)
}

/// Answers the two halves of one printed wide integer.
///
/// The pair's reading of [`spread_of`], which is the one a folded constant
/// asks for: an address difference is a pair whatever the spread around it is.
fn halves_of(text: &str) -> Option<(i64, i64)> {
    let halves = usize::try_from(crate::consts::WIDE_HALVES).ok()?;
    let &[low, high] = spread_of(text, halves)?.first_chunk::<2>()?;
    Some((low, high))
}

/// Answers the halves of one printed wide integer.
///
/// LLVM states a constant in full in its printed form and nowhere else the C
/// API reaches, so this is where every word above the first comes from. Rust
/// has no integer as wide as a broad value, so the digits are walked instead
/// of parsed: each one multiplies what stands by ten and is added to it, one
/// half at a time with the carry between them, which is the same arithmetic
/// a parser makes and is made at whatever width the caller asked for.
///
/// The sign is taken off the digits and put back by negating the whole
/// spread, which is what makes the most negative value of a width readable:
/// its magnitude is one past the width read as signed and stands inside it
/// read as unsigned, so a reading that parsed the sign with the digits would
/// leave the width on exactly the constant such code most often names.
///
/// A number that does not fit the halves asked for reaches nothing here and
/// is refused where it was asked for. A number this cannot state whole is not
/// one it may state a part of.
fn spread_of(text: &str, halves: usize) -> Option<Vec<i64>> {
    let digits = text.rsplit(' ').next()?;
    let (negative, digits) = match digits.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, digits),
    };
    if digits.is_empty() {
        return None;
    }
    let mut held = vec![0_u64; halves];
    let base = u32::from(crate::consts::PRINTED_BASE);
    for digit in digits.chars() {
        let mut carry = u128::from(digit.to_digit(base)?);
        for limb in held.iter_mut() {
            let raised = u128::from(*limb)
                .checked_mul(u128::from(base))?
                .checked_add(carry)?;
            *limb = u64::try_from(raised & u128::from(u64::MAX)).ok()?;
            carry = raised >> u64::BITS;
        }
        if carry != 0 {
            return None;
        }
    }
    if negative {
        let mut carry = u128::from(1_u8);
        for limb in held.iter_mut() {
            let raised = u128::from(!*limb).checked_add(carry)?;
            *limb = u64::try_from(raised & u128::from(u64::MAX)).ok()?;
            carry = raised >> u64::BITS;
        }
    }
    Some(held.into_iter().map(u64::cast_signed).collect())
}

/// Answers the two registers one wide value's bits occupy.
///
/// The half of [`halves_of`] that is about the machine rather than about
/// LLVM's printing. A bound stated at a format's own width is a number and
/// not a pair, and where it stands in the file is this reading and never a
/// second one written beside it.
fn halves_of_bits(bits: u128) -> Option<(i64, i64)> {
    let bytes = bits.to_le_bytes();
    let (low, high) = bytes.split_at(::core::mem::size_of::<u64>());
    let low = u64::from_le_bytes(low.try_into().ok()?);
    let high = u64::from_le_bytes(high.try_into().ok()?);
    Some((low.cast_signed(), high.cast_signed()))
}

/// Whether one float value is a number LLVM wrote down.
///
/// `is_const` answers of every constant, and `undef`, `poison` and a folded
/// expression are constants that carry no number at all. Asking one of those
/// for its number asks LLVM to read a `ConstantFP` where there is none, which
/// a release LLVM answers by walking off the value rather than by refusing.
/// So whether the value is one is asked here, of the value itself.
fn is_float_constant(float: ::inkwell::values::FloatValue<'_>) -> bool {
    use ::inkwell::values::AsValueRef;

    // SAFETY: the value is this module's own, and the cast answers null
    // rather than misreading a value of another kind.
    !unsafe { ::llvm_sys::core::LLVMIsAConstantFP(float.as_value_ref()) }
        .is_null()
}

/// Answers the bits of a constant float narrower than any PolyASM register.
///
/// Read as the integer of the same width, which LLVM folds where it stands.
/// Asking LLVM for the float itself answers only double precision and reads
/// the value as though it are one, which for a half is a walk off its end.
fn narrow_float_constant(
    float: ::inkwell::values::FloatValue<'_>,
) -> Option<i32> {
    use ::inkwell::values::AsValueRef;
    use ::llvm_sys::core::{
        LLVMConstBitCast, LLVMConstIntGetZExtValue, LLVMGetTypeContext,
        LLVMInt16TypeInContext, LLVMIsAConstantInt, LLVMTypeOf,
    };

    let held = float.as_value_ref();
    // SAFETY: the value and its type are this module's own, and the cast
    // answers null rather than misreading a value of the wrong kind.
    unsafe {
        let integer =
            LLVMInt16TypeInContext(LLVMGetTypeContext(LLVMTypeOf(held)));
        let cast = LLVMConstBitCast(held, integer);
        if LLVMIsAConstantInt(cast).is_null() {
            return None;
        }
        i32::try_from(LLVMConstIntGetZExtValue(cast)).ok()
    }
}

/// Answers the two halves of a constant quadruple float.
///
/// The C API hands back a `double` and nothing wider, so the bits are reached
/// the way LLVM itself reaches them: the constant is read as the integer of
/// the same width, which LLVM folds where it stands, and the wide integer path
/// knows how to take that apart. Nothing here parses a printed float,
/// whose hexadecimal form states its two words in an order this would have to
/// assume rather than check.
fn wide_float_constant(
    float: ::inkwell::values::FloatValue<'_>,
) -> Option<(i64, i64)> {
    use ::inkwell::values::AsValueRef;
    use ::llvm_sys::core::{
        LLVMConstBitCast, LLVMGetTypeContext, LLVMInt128TypeInContext,
        LLVMIsAConstantInt, LLVMTypeOf,
    };

    let held = float.as_value_ref();
    // SAFETY: the value and its type are this module's own, and the cast
    // below answers null rather than misreading a value of the wrong kind.
    let folded = unsafe {
        let integer =
            LLVMInt128TypeInContext(LLVMGetTypeContext(LLVMTypeOf(held)));
        let cast = LLVMConstBitCast(held, integer);
        if LLVMIsAConstantInt(cast).is_null() {
            return None;
        }
        cast
    };
    halves_of(printed(folded).as_str())
}

/// Answers the template one inline assembly callee carries, when it is one.
///
/// An empty template is a barrier: it exists so
/// that the optimizer cannot move work across it, and by the time a selection
/// runs the pipeline that respects it stands finished. `black_box` is
/// spelled this way, so every measurement loop in a guest goes through one.
/// A non-empty template is real assembly and is refused rather than dropped.
fn inline_assembly(pointer: PointerValue<'_>) -> Option<String> {
    use ::llvm_sys::core::{LLVMGetInlineAsmAsmString, LLVMIsAInlineAsm};

    let held = pointer.as_value_ref();
    // SAFETY: the cast answers null rather than misreading a value of the
    // wrong kind.
    if unsafe { LLVMIsAInlineAsm(held) }.is_null() {
        return None;
    }
    let mut len = 0;
    // SAFETY: the cast above proved this is an inline assembly value, and the
    // string it answers is owned by the module this borrows.
    let text = unsafe { LLVMGetInlineAsmAsmString(held, &mut len) };
    if text.is_null() {
        return Some(String::new());
    }
    // SAFETY: LLVM answered a pointer to `len` bytes it owns.
    let bytes = unsafe { ::core::slice::from_raw_parts(text.cast(), len) };
    Some(String::from_utf8_lossy(bytes).into_owned())
}
