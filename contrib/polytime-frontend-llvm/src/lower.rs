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
use ::polytime_machine_polyasm::Body;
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
        u32::from(access(self.load())?.width).checked_mul(u8::BITS)
    }

    /// Answers how many byte lanes one register of this width holds.
    ///
    /// Read off the access the width's own load declares, like the bit count
    /// beside it, so a width the registry restates differently carries this
    /// with it. It is the count a lane order has to name in full before a
    /// shuffle over this register is settled.
    #[inline]
    fn lanes(self) -> Option<usize> {
        Some(usize::from(access(self.load())?.width))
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

/// The guest register file one body allocates out of.
struct Registers {
    assigned: HashMap<usize, u8>,
    free: Vec<u8>,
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
    /// A body that calls nothing keeps the whole file in its old order:
    /// nothing can destroy a register it holds, so the bank would cost it a
    /// save and a restore for a promise no one collects.
    fn reserve(
        &mut self,
        window: u8,
        calls: bool,
        options: &LlvmFrontendOptions,
    ) {
        self.free.clear();
        self.preserved = 0;
        self.banked = 0;
        let mut volatile = Vec::new();
        let mut bank = Vec::new();
        let mut register = options.registers;
        while register > window {
            register -= 1;
            let named = usize::from(register);
            if named == STACK_POINTER {
                continue;
            }
            match saved::naming(named) {
                Some(bit) if calls => {
                    self.preserved |= bit;
                    bank.push(register);
                }
                _ => volatile.push(register),
            }
        }
        bank.sort_unstable();
        self.banked = bank.len();
        self.free = volatile;
        self.free.extend(bank);
    }

    /// Answers the mask of registers this body promises to give back.
    ///
    /// Every register of the bank the file may hand out, and not the ones it
    /// did hand out: what a body used is not known until it is selected, and
    /// the prologue that carries the promise is written before that. Promising
    /// the whole bank is the wider promise and never the wrong one, so what it
    /// costs is stores and loads the body may not need rather than a register
    /// a caller loses.
    #[inline]
    const fn preserving(&self) -> u32 {
        self.preserved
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

    /// Answers a free register, or nothing when the file has none.
    ///
    /// This asks rather than refuses. A caller that runs out here goes on to
    /// evict something, so a refusal raised at this point would be a refusal
    /// nobody acted on, and it would still be reported, which is what made
    /// every later refusal in a crowded body read as an exhausted file.
    #[inline]
    fn take(&mut self) -> Option<u8> {
        self.free.pop()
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

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
/// What one lowered body answers about its own frame and calls.
pub struct Shape {
    pub frame_bytes: u32,
    pub calls: bool,
    pub parameter_moves: u32,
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
    pinned: HashMap<usize, u8>,
    registers: Registers,
    shape: Shape,
    slots: HashMap<usize, u32>,
    /// Where the frame's one lane window sits, and how wide it is.
    ///
    /// PolyASM names no step that reads or writes one lane of a vector
    /// register: the rows the registry carries for it (`XExtractV8x16`,
    /// `VInsertX8` and their eleven neighbours) are declared and nothing in
    /// this tree walks one, so a body emitting them would be a body no
    /// interpreter and no machine could perform. What every machine does
    /// carry is the whole register's own load and store, and a lane is a
    /// place in the bytes those move. So a body naming a lane at all is given
    /// one window in its frame, wide enough for the widest register it names,
    /// and every lane it reads or writes goes through that one window rather
    /// than through a slot of its own.
    lane_window: Option<(u32, Vector)>,
    arena: u32,
    arena_used: u32,
    arena_limit: u32,
    capacity: usize,
    demand: usize,
    classes: HashMap<usize, (u32, Bank)>,
    shapes: HashMap<usize, Vec<(u32, bool)>>,
    strewn: HashMap<usize, Vec<(u32, u32, Bank)>>,
    edged: HashSet<usize>,
    spilled: HashMap<usize, (u32, u32, Bank)>,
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
            pinned: HashMap::new(),
            registers: Registers::new(environment.options),
            shape: Shape::default(),
            slots: HashMap::new(),
            lane_window: None,
            arena: 0,
            arena_used: 0,
            arena_limit: 0,
            capacity: 0,
            demand: 0,
            classes: HashMap::new(),
            shapes: HashMap::new(),
            strewn: HashMap::new(),
            edged: HashSet::new(),
            spilled: HashMap::new(),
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
        self.registers.reserve(
            self.window,
            self.shape.calls,
            self.environment.options,
        );
        self.plan();
        self.open_labels();
        self.prologue()?;
        self.preload()?;
        self.blocks()?;
        Ok((self.body, self.shape))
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
        let mut reads: HashMap<usize, (u32, u32)> = HashMap::new();
        let mut terminators = Vec::new();
        let mut entered = Vec::new();
        let mut defined_at: HashMap<usize, usize> = HashMap::new();
        for (index, block) in layout.iter().enumerate() {
            for instruction in block.get_instructions() {
                let opcode = instruction.get_opcode();
                defined_at.insert(key_value(instruction), order);
                if opcode == InstructionOpcode::Call {
                    if transparent(instruction) {
                        order += 1;
                        continue;
                    }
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
                        if opcode == InstructionOpcode::Phi
                            || defined_in.get(&key).copied() != Some(index)
                        {
                            self.escaping.insert(key);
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
                    let entry =
                        self.last_use.entry(key_basic(value)).or_default();
                    *entry = (*entry).max(edge);
                }
            }
        }
        self.cross(&defined_at, &entered);
        let mut overflow = 0_u32;
        for block in self.layout.clone() {
            for instruction in block.get_instructions() {
                if instruction.get_opcode() != InstructionOpcode::Call
                    || transparent(instruction)
                {
                    continue;
                }
                let count = self.flattened(instruction);
                let window =
                    usize::from(self.environment.options.first_allocatable());
                let (_, spilled) = split(count, window);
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

    /// Records which values are still owed a reading after a call is made.
    ///
    /// PolyASM's register file is one region of memory every body of the image
    /// shares, so a callee writing a register destroys it for its caller, and
    /// the saved bank is the only part of the file a callee gives back. A
    /// value read after a call it was defined before therefore cannot be left
    /// wherever selection happened to put it: it belongs in the bank or in the
    /// frame, and this is where the plan is told which values those are.
    ///
    /// The reading a value is owed at the call itself does not count. A value
    /// whose last read *is* the call is an argument the call consumes, and a
    /// value the call defines is written after the call has returned; neither
    /// is live while the callee runs, and treating either as live would seat
    /// values the file has no room for.
    ///
    /// Only values read inside the block that defines them are decided here.
    /// A value read outside it is already asked for by name in
    /// [`Lowering::plan`], because the plan seats or frames everything that
    /// outlives its own block, and the reach this walk measures is a position
    /// in the layout rather than a path through it: a value defined before a
    /// loop and read at its head is read again after every call the loop
    /// makes, which a position cannot see and a block boundary can.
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

    /// Answers how many registers one call's arguments flatten into.
    fn flattened(&self, instruction: InstructionValue<'ctx>) -> usize {
        let arity = instruction.get_num_operands().saturating_sub(1);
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
                if instruction.get_opcode() != InstructionOpcode::Call
                    || transparent(instruction)
                {
                    continue;
                }
                let arity = instruction.get_num_operands().saturating_sub(1);
                let mut passed = 0_usize;
                for index in 0..arity {
                    let Some(operand) = instruction
                        .basic_operand(index)
                        .and_then(|held| held.value())
                    else {
                        continue;
                    };
                    passed += self
                        .spread_widths(operand.get_type())
                        .map_or(1, |held| held.len());
                }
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
                if !phi
                    && !self.escaping.contains(&key)
                    && !self.crossing.contains(&key)
                {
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

        let mut budget = self
            .registers
            .free
            .len()
            .saturating_sub(usize::from(options.scratch_registers));
        if self.shape.calls {
            budget = budget
                .min(self.registers.banked())
                .saturating_sub(self.function.count_params().to_usize());
        }
        budget = budget.saturating_sub(self.narrowing);
        let capacity = budget;
        let align = options.frame_align.max(1);
        let mut left = budget;
        let mut crowded = false;
        for candidate in phis {
            if candidate.spread <= left {
                left -= candidate.spread;
                self.edged.insert(candidate.key);
                self.held.push((candidate.key, candidate.spread));
                continue;
            }
            crowded = true;
            self.frame_phi(&candidate, align);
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
            if candidate.spread <= left {
                left -= candidate.spread;
                self.held.push((candidate.key, candidate.spread));
                continue;
            }
            crowded = true;
            if candidate.spread != 1 {
                continue;
            }
            let offset = self.reserve_slot(candidate.width, align);
            self.spilled.insert(
                candidate.key,
                (offset, candidate.width, candidate.bank),
            );
        }
        if let Some(width) = self.widest_lane_register()
            && let Some(bits) = width.bits()
        {
            let offset = self.reserve_slot(bits, align);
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
            self.arena_limit = slots.saturating_mul(widest);
            let arena = self.arena_limit.next_multiple_of(align);
            self.shape.frame_bytes =
                self.shape.frame_bytes.saturating_add(arena);
        }
        self.reserve_saves(align);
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
        let preserved = self.registers.preserving();
        if preserved == 0 {
            return;
        }
        let word = u32::from_usize_or_max(
            ::polyasm_format::executable::STACK_SLOT_BYTES,
        );
        let bank = saved::counted(preserved).saturating_mul(word);
        let Some(bytes) = bank.checked_next_multiple_of(align) else {
            return;
        };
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
    fn frame_phi(&mut self, candidate: &Candidate, align: u32) {
        if candidate.spread == 1 {
            let offset = self.reserve_slot(candidate.width, align);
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
            let offset =
                self.reserve_slot(crate::consts::SPREAD_SLOT_BITS, align);
            placed.push((offset, width, bank));
        }
        self.strewn.insert(candidate.key, placed);
    }

    /// Reserves one frame slot wide enough to hold a value of that width.
    ///
    /// The slot is rounded to the frame's alignment rather than to the
    /// value's, so that the next slot's offset is known without reading what
    /// the previous one held.
    fn reserve_slot(&mut self, width: u32, align: u32) -> u32 {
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
        match self.registers.take() {
            Some(register) => Ok(register),
            None => self.evict(),
        }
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
    fn evict(&mut self) -> Result<u8> {
        let mut chosen = None;
        let mut held_by_an_edge = 0_usize;
        let mut already_framed = 0_usize;
        let mut inside_the_window = 0_usize;
        let mut owed_to_an_edge = 0_usize;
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
            if usize::from(*register) < usize::from(self.window) {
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
        for (key, registers) in &self.aggregates {
            if self.edged.contains(key) || self.strewn.contains_key(key) {
                continue;
            }
            if registers.iter().any(|held| {
                usize::from(*held) < usize::from(self.window)
                    || self.guarded.contains(held)
            }) {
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
                 are phis an edge writes, {} hold a frame slot, {} are \
                 argument places below the window at {}, {} are sources an \
                 edge has still to read, and the frame holds {} of {} \
                 eviction bytes for {} values",
                self.capacity,
                held_by_an_edge,
                already_framed,
                inside_the_window,
                self.window,
                owed_to_an_edge,
                self.arena_used,
                self.arena_limit,
                self.demand
            );
        };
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
                self.arena_limit,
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
        self.registers.assigned.remove(&key);
        self.pinned.remove(&key);
        self.spilled.insert(key, (offset, width, bank));
        Ok(register)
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
                    self.arena_limit,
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
            placed.push((offset, width, bank));
        }
        self.aggregates.remove(&key);
        self.strewn.insert(key, placed);
        for register in registers {
            self.registers.release(register);
        }
        match self.registers.take() {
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
        if self.arena_used.saturating_add(bytes) > self.arena_limit {
            return Ok(None);
        }
        let offset = self.arena.saturating_add(self.arena_used);
        self.arena_used = self.arena_used.saturating_add(bytes);
        Ok(Some(offset))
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
    fn prologue(&mut self) -> Result<()> {
        let preserving = self.registers.preserving();
        if let Some(word) = saved::carried(self.shape.frame_bytes, preserving)
            && preserving != 0
        {
            self.body.counted(Opcode::PushFrameSave, word)?;
        } else {
            if self.shape.calls || self.shape.frame_bytes != 0 {
                self.body.nullary(Opcode::PushFrame)?;
            }
            if let Some(word) = saved::carried(0, preserving)
                && preserving != 0
            {
                self.body.counted(Opcode::PushFrameSave, word)?;
            }
            if self.shape.frame_bytes != 0 {
                self.body
                    .counted(Opcode::StackAlloc32, self.shape.frame_bytes)?;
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
        let (carried, spilled) = split(total, window);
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
            for (_, float) in &spread {
                if incoming < carried {
                    let slot = u8::from_usize_or_max(incoming);
                    if self.shape.calls {
                        let register = self.take()?;
                        self.shift(register, slot, *float)?;
                        self.shape.parameter_moves += 1;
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
                    held.push(register);
                }
                incoming += 1;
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
        for block in self.layout.clone() {
            let Some(label) = self.labels.get(&key_block(block)).copied()
            else {
                bail!(Unsupported, "a block is never given a label");
            };
            self.body.bind(label)?;
            for instruction in block.get_instructions() {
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
    fn flush(&mut self) -> Result<()> {
        let Some((register, offset, width, bank)) = self.pending.take() else {
            return Ok(());
        };
        self.spill(offset, width, bank, register)?;
        self.registers.release(register);
        Ok(())
    }

    /// Writes one register into the frame slot a value is given.
    ///
    /// The width decides the store, so a value read back through
    /// [`Lowering::value`] sees the same bytes it is written with: a
    /// narrower store beside a wider load is how a spilled byte becomes a
    /// neighbour's.
    fn spill(
        &mut self,
        offset: u32,
        width: u32,
        bank: Bank,
        register: u8,
    ) -> Result<()> {
        let opcode = match bank {
            Bank::Float => float_store_opcode(crate::consts::SPREAD_SLOT_BITS)?,
            Bank::Vector => match Vector::holding(width) {
                Some(held) => held.store(),
                None => bail!(
                    Unsupported,
                    "no vector register carries {width} bits"
                ),
            },
            Bank::Integer => match width {
                8 => Opcode::XStore8O32,
                16 => Opcode::XStore16LeO32,
                32 => Opcode::XStore32LeO32,
                _ => Opcode::XStore64LeO32,
            },
        };
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(OutOfMemory, "a frame slot sits past the end of a frame");
        };
        self.body
            .store(opcode, stack_pointer()?, displacement, register)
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
        if self.is_wide(instruction.get_type().try_into().ok())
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
                if self.is_wide(instruction.get_type().try_into().ok()) {
                    return self.wide_arithmetic(instruction, order);
                }
                self.arithmetic(instruction, order)
            }
            InstructionOpcode::FAdd
            | InstructionOpcode::FSub
            | InstructionOpcode::FMul
            | InstructionOpcode::FDiv => self.floating(instruction, order),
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
            InstructionOpcode::Fence => self.body.nullary(Opcode::AtomicFence),
            InstructionOpcode::Unreachable => self.body.nullary(Opcode::Trap),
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
            bail!(Unsupported, "a broadcast reads a lane no insertion wrote");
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
            && let Some(width) = vectored(ty)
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
        if let Some(width) = vectored(kept.get_type()) {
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
        let destination = self.define(instruction, order)?;
        match held {
            None => self.displace(destination, base, constant)?,
            Some((register, value, stride)) => {
                let scaled = self.take()?;
                let widen = match self.width(Some(value.get_type()))? {
                    8 => Opcode::Sext8,
                    16 => Opcode::Sext16,
                    32 => Opcode::Sext32,
                    _ => Opcode::Xmov,
                };
                self.body.binary(widen, scaled, register)?;
                if stride != 1 {
                    let factor = self.take()?;
                    self.body.constant64(factor, stride)?;
                    self.body.packed(Opcode::XMul64, scaled, scaled, factor)?;
                    self.registers.release(factor);
                }
                self.body
                    .packed(Opcode::Xadd64, destination, base, scaled)?;
                self.registers.release(scaled);
                self.displace(destination, destination, constant)?;
            }
        }
        self.discard(temporary);
        self.expire(instruction, order);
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
    fn displace(
        &mut self,
        destination: u8,
        base: u8,
        constant: i64,
    ) -> Result<()> {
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
        let held = self.take()?;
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
            && let Some(width) = vectored(ty)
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
            Immediate::Byte(opcode, value) => {
                self.body.binary_byte(opcode, destination, source, value)
            }
            Immediate::Signed(opcode, value) => {
                self.body
                    .binary_signed_byte(opcode, destination, source, value)
            }
            Immediate::Word(opcode, value) => {
                self.body.binary_immediate(opcode, destination, source, value)
            }
            Immediate::Shift(opcode, value) => {
                self.body.packed_shift(opcode, destination, source, value)
            }
        }
    }

    /// Selects one floating arithmetic instruction.
    fn floating(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        if self.is_narrow(instruction.get_type().try_into().ok()) {
            bail!(
                Unsupported,
                "a float narrower than any PolyASM register is arithmetic no \
                 step here rounds"
            );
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

    /// Selects one floating negation.
    fn unary_float(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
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
    fn narrow_key(&mut self, held: u8, into: u8) -> Result<()> {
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
        self.narrow_key(bits_left, held)?;
        self.narrow_key(bits_right, other)?;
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

        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = self.operand(instruction, 1, &mut temporary)?;
        let compared = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
            .map(|operand| operand.get_type());
        let held = compared.and_then(|ty| BasicTypeEnum::try_from(ty).ok());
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
        let mut temporary = Vec::new();
        let source = self.operand(instruction, 0, &mut temporary)?;
        let from = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
            .map(|operand| operand.get_type());
        if self.is_narrow(from.and_then(|ty| ty.try_into().ok()))
            || self.is_narrow(instruction.get_type().try_into().ok())
        {
            bail!(
                Unsupported,
                "a float narrower than any PolyASM register is one no \
                 conversion here rounds to or from"
            );
        }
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
        let ([low, high], [other_low, other_high]) = (
            <[u8; 2]>::try_from(&left[..]).map_err(|_| {
                ::wasm_direct_core::error::Error::Unsupported(format_args!(
                    "a wide value is not two halves"
                ))
            })?,
            <[u8; 2]>::try_from(&right[..]).map_err(|_| {
                ::wasm_direct_core::error::Error::Unsupported(format_args!(
                    "a wide value is not two halves"
                ))
            })?,
        );
        let held = self.define_spread(instruction, 2)?;
        let ([answer_low, answer_high],) = (<[u8; 2]>::try_from(&held[..])
            .map_err(|_| {
                ::wasm_direct_core::error::Error::Unsupported(format_args!(
                    "a wide value is not two halves"
                ))
            })?,);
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
                self.body.packed(Opcode::XMul64, held_low, low, other_low)?;
                self.body.packed(
                    Opcode::XMulHi64U,
                    held_high,
                    low,
                    other_low,
                )?;
                self.body.packed(Opcode::XMul64, cross, low, other_high)?;
                self.body.packed(
                    Opcode::Xadd64,
                    held_high,
                    held_high,
                    cross,
                )?;
                self.body.packed(Opcode::XMul64, cross, high, other_low)?;
                self.body.packed(
                    Opcode::Xadd64,
                    held_high,
                    held_high,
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
                    _ => Opcode::XBxor64,
                };
                self.body.packed(half, answer_low, low, other_low)?;
                self.body.packed(half, answer_high, high, other_high)?;
            }
            other => {
                bail!(Unsupported, "no PolyASM pair answers {other:?}")
            }
        }
        self.discard(temporary);
        self.expire(instruction, order);
        Ok(())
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
            let destination = self.define(instruction, order)?;
            self.body.packed(
                if signed {
                    Opcode::Xslt64
                } else {
                    Opcode::Xult64
                },
                destination,
                high,
                other_high,
            )?;
            self.body.packed(Opcode::Xeq64, held, high, other_high)?;
            self.body.packed(Opcode::Xult64, other, low, other_low)?;
            self.body.packed(Opcode::XBand32, held, held, other)?;
            self.body
                .packed(Opcode::XBor32, destination, destination, held)?;
            if inverted {
                self.body.binary_signed_byte(
                    Opcode::Xbxor32S8,
                    destination,
                    destination,
                    crate::consts::FLAG_BIT,
                )?;
            }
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
        let other = self.take()?;
        let destination = self.define(instruction, order)?;
        self.body.packed(opcode, destination, left_low, right_low)?;
        self.body.packed(opcode, other, left_high, right_high)?;
        self.body.packed(join, destination, destination, other)?;
        self.registers.release(other);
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
            bail!(Unsupported, "no PolyASM pair answers {opcode:?}")
        }
        if self.is_wide(Some(source.get_type())) {
            let source = self.spread_value(source, &mut temporary)?;
            let (Some(&[low, high]), held) = (
                source.first_chunk::<2>(),
                self.define_spread(instruction, 2)?,
            ) else {
                bail!(Unsupported, "a wide value is not two halves");
            };
            let (Some(answer_low), Some(answer_high)) =
                (held.first().copied(), held.get(1).copied())
            else {
                bail!(Unsupported, "a wide value is not two halves");
            };
            self.body.binary(Opcode::Xmov, answer_low, low)?;
            self.body.binary(Opcode::Xmov, answer_high, high)?;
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
            self.choose(
                Opcode::XSelect64,
                answer_low,
                condition,
                taken_low,
                other_low,
            )?;
            self.choose(
                Opcode::XSelect64,
                answer_high,
                condition,
                taken_high,
                other_high,
            )?;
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
                    held.get(slot).copied(),
                ) else {
                    bail!(Unsupported, "an aggregate carries no field {index}");
                };
                self.choose(opcode, destination, condition, one, two)?;
            }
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

    /// Answers the registers one aggregate result is built in.
    fn define_spread(
        &mut self,
        instruction: InstructionValue<'ctx>,
        count: usize,
    ) -> Result<Vec<u8>> {
        let key = key_value(instruction);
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
        self.aggregates.insert(key, held.clone());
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
            BasicTypeEnum::IntType(integer) if integer.get_bit_width() > 64 => {
                let halves = integer.get_bit_width().div_ceil(64);
                (halves == 2).then(|| {
                    vec![
                        (64, false, 0),
                        (64, false, crate::consts::WIDE_HALF_BYTES),
                    ]
                })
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
                held.push(register);
            }
            return Ok(held);
        }
        let wide_bits = match value {
            BasicValueEnum::IntValue(integer)
                if integer.get_type().get_bit_width() > 64 =>
            {
                Some(wide_constant(integer))
            }
            BasicValueEnum::FloatValue(float)
                if float.is_const()
                    && crate::is_wide_float(&float.get_type()) =>
            {
                Some(wide_float_constant(float))
            }
            _ => None,
        };
        if let Some(halves) = wide_bits {
            let Some((low, high)) = halves else {
                bail!(Unsupported, "no PolyASM pair holds this wide constant");
            };
            let first = self.take()?;
            temporary.push(first);
            self.body.constant64(first, low)?;
            let second = self.take()?;
            temporary.push(second);
            self.body.constant64(second, high)?;
            return Ok(vec![first, second]);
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
            self.body.binary(Opcode::Xmov, destination, source)?;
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
        match taken[..] {
            [] => bail!(Unsupported, "a field selection names no register"),
            [only] => {
                let destination = self.define(instruction, order)?;
                self.body.binary(Opcode::Xmov, destination, only)?;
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
                    self.body.binary(Opcode::Xmov, destination, *register)?;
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
        let (and, or, shift_up, shift_down, add, sub, equal, unequal) = if wide
        {
            (
                Opcode::XBand64,
                Opcode::XBor64,
                Opcode::Xshl64,
                Opcode::Xshr64U,
                Opcode::Xadd64,
                Opcode::Xsub64,
                Opcode::Xeq64,
                Opcode::Xneq64,
            )
        } else {
            (
                Opcode::XBand32,
                Opcode::XBor32,
                Opcode::Xshl32,
                Opcode::Xshr32U,
                Opcode::Xadd32,
                Opcode::Xsub32,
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
                self.body.branch(Opcode::BrIf, probe, done)?;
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
                self.body.branch(Opcode::BrIf, probe, done)?;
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
                self.body.branch(Opcode::BrIf, probe, done)?;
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
                let _ = shift_up;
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
                self.body.branch(Opcode::BrIf, probe, done)?;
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
                self.body.branch(Opcode::BrIf, probe, done)?;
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
                self.body.branch(Opcode::BrIf, probe, done)?;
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
        self.body.jump(Opcode::Jump, again)?;
        self.body.bind(done)?;
        let answer = if stem == "bitreverse" { zero } else { count };
        let _ = (add, sub);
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
            self.moved((bits, Bank::Vector), destination, source)?;
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(());
        }
        let narrow = self.width(from)?;
        let opcode = match (instruction.get_opcode(), narrow) {
            (InstructionOpcode::ZExt, 8) => Opcode::Zext8,
            (InstructionOpcode::ZExt, 16) => Opcode::Zext16,
            (InstructionOpcode::ZExt, 32) => Opcode::Zext32,
            (InstructionOpcode::SExt, 8) => Opcode::Sext8,
            (InstructionOpcode::SExt, 16) => Opcode::Sext16,
            (InstructionOpcode::SExt, 32) => Opcode::Sext32,
            (InstructionOpcode::BitCast, _) => self.crossing(
                from.and_then(|ty| ty.try_into().ok()),
                instruction.get_type().try_into().ok(),
            )?,
            _ => Opcode::Xmov,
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
        if name.starts_with("llvm.")
            && self.intrinsic(instruction, order, name.as_str())?
        {
            return Ok(());
        }
        let name = crate::called_symbol(name);
        let resolved = self
            .environment
            .callees
            .get(&name)
            .map(|(callee, symbol)| (*callee, symbol.clone()));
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
        let (carried, spilled) = split(placed.len(), window);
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
        if let Some(BasicTypeEnum::StructType(structure)) = answered {
            let widths = self.spread(structure.into())?;
            let held = self.define_spread(instruction, widths.len())?;
            for (index, register) in held.iter().enumerate() {
                self.body.binary(
                    Opcode::Xmov,
                    *register,
                    u8::from_usize_or_max(index),
                )?;
            }
            return Ok(());
        }
        let destination = self.define(instruction, order)?;
        if destination != 0 {
            self.body.binary(Opcode::Xmov, destination, 0)?;
        }
        Ok(())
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
            bail!(
                Unsupported,
                "a float wider than the registry's bitcast names is one this \
                 classifies no bits of"
            );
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
                self.body.nullary(Opcode::Trap)?;
                self.expire(instruction, order);
                Ok(true)
            }
            "umin" | "umax" | "smin" | "smax" => {
                let wide =
                    self.width(instruction.get_type().try_into().ok())? > 32;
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
                let wide =
                    self.width(instruction.get_type().try_into().ok())? > 32;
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
                let (up, down) = if stem == "fshl" {
                    (high, low)
                } else {
                    (low, high)
                };
                let (up_by, down_by) = if stem == "fshl" {
                    (amount, inverse)
                } else {
                    (inverse, amount)
                };
                self.body.packed(left_shift, joined, up, up_by)?;
                self.body.packed(right_shift, width, down, down_by)?;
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
                let wide =
                    self.width(instruction.get_type().try_into().ok())? > 32;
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
            return self.transfer(block, target);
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
        let place = self.arrive(taken)?;
        self.body.branch(Opcode::BrIf, condition, place.0)?;
        self.discard(temporary);
        self.expire(instruction, order);
        self.transfer(block, other)?;
        self.settle(block, taken, place)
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
            let place = self.arrive(target)?;
            self.body.branch(Opcode::BrIf, answer, place.0)?;
            self.registers.release(answer);
            self.discard(scratch);
            arms.push((target, place));
            index += 2;
        }
        self.discard(temporary);
        self.expire(instruction, order);
        self.transfer(block, default)?;
        for (target, place) in arms {
            self.settle(block, target, place)?;
        }
        Ok(())
    }

    /// Selects one return, releasing the frame the prologue took.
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
                Some(fields) => {
                    fields.into_iter().map(|(_, held)| held).collect()
                }
            };
            for (index, value) in held.iter().enumerate() {
                let slot = u8::from_usize_or_max(index);
                let float = classes.get(index).copied().unwrap_or(false);
                self.shift(slot, *value, float)?;
            }
            self.discard(temporary);
        }
        self.expire(instruction, order);
        let preserving = self.registers.preserving();
        if let Some(word) = saved::carried(self.shape.frame_bytes, preserving)
            && preserving != 0
        {
            self.body.counted(Opcode::PopFrameRestore, word)?;
        } else {
            if self.shape.frame_bytes != 0 {
                self.body
                    .counted(Opcode::StackFree32, self.shape.frame_bytes)?;
            }
            if let Some(word) = saved::carried(0, preserving)
                && preserving != 0
            {
                self.body.counted(Opcode::PopFrameRestore, word)?;
            }
            if self.shape.calls || self.shape.frame_bytes != 0 {
                self.body.nullary(Opcode::PopFrame)?;
            }
        }
        self.body.nullary(Opcode::Ret)
    }

    /// Reaches one successor, carrying whatever its phis are owed.
    #[inline]
    fn transfer(
        &mut self,
        from: BasicBlock<'ctx>,
        to: BasicBlock<'ctx>,
    ) -> Result<()> {
        self.edge(from, to)?;
        let label = self.block_label(to)?;
        self.body.jump(Opcode::Jump, label)
    }

    /// Opens a place for one taken edge to carry its phi moves in.
    #[inline]
    fn arrive(&mut self, to: BasicBlock<'ctx>) -> Result<(usize, bool)> {
        if phis(to) == 0 {
            return Ok((self.block_label(to)?, false));
        }
        Ok((self.body.label(), true))
    }

    /// Fills in a place one taken edge is given.
    #[inline]
    fn settle(
        &mut self,
        from: BasicBlock<'ctx>,
        to: BasicBlock<'ctx>,
        place: (usize, bool),
    ) -> Result<()> {
        if !place.1 {
            return Ok(());
        }
        self.body.bind(place.0)?;
        self.transfer(from, to)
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
    fn edge(
        &mut self,
        from: BasicBlock<'ctx>,
        to: BasicBlock<'ctx>,
    ) -> Result<()> {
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
                            for (destination, source, class) in owed {
                                self.moved(class, destination, source)?;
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
                            self.spill(offset, width, bank, register)?;
                        }
                        self.discard(scratch);
                    }
                    (None, None) => {}
                }
            }
            for ((offset, width, bank), register) in stores {
                self.spill(offset, width, bank, register)?;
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
                    let (destination, source, class) = moves.remove(index);
                    self.moved(class, destination, source)?;
                }
                None => {
                    let (destination, source, class) = moves.remove(0);
                    let scratch = self.take()?;
                    self.moved(class, scratch, destination)?;
                    for pending in &mut moves {
                        if pending.1 == destination {
                            pending.1 = scratch;
                        }
                    }
                    self.moved(class, destination, source)?;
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
    fn crossing(
        &self,
        from: Option<BasicTypeEnum<'ctx>>,
        into: Option<BasicTypeEnum<'ctx>>,
    ) -> Result<Opcode> {
        let source = from.and_then(|ty| self.classed(ty));
        let answer = into.and_then(|ty| self.classed(ty));
        let (Some((_, source)), Some((width, answer))) = (source, answer)
        else {
            return Ok(Opcode::Xmov);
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
    /// file emits anyway. The registry does name a move of its own
    /// (`Vmov`), and nothing in this tree walks it, so spelling one here
    /// would be emitting a step no interpreter and no machine could perform.
    fn moved(
        &mut self,
        class: (u32, Bank),
        destination: u8,
        source: u8,
    ) -> Result<()> {
        let (width, bank) = class;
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
        let register = self.take()?;
        let key = key_value(instruction);
        let held = BasicTypeEnum::try_from(instruction.get_type()).ok();
        let class = held
            .and_then(|ty| self.classed(ty))
            .unwrap_or((crate::consts::SPREAD_SLOT_BITS, Bank::Integer));
        self.classes.insert(key, class);
        self.registers.assigned.insert(key, register);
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
            if self.pinned.contains_key(&key) || self.spilled.contains_key(&key)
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
        let named = crate::called_symbol(symbol.clone());
        if let Some((Callee::Record(record), held)) =
            self.environment.callees.get(&named).cloned()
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
                Bank::Integer => match width {
                    8 => Opcode::XLoad8U32O32,
                    16 => Opcode::XLoad16LeU32O32,
                    32 => Opcode::XLoad32LeO32,
                    _ => Opcode::XLoad64LeO32,
                },
            };
            let Ok(displacement) = i32::try_from(offset) else {
                bail!(OutOfMemory, "a frame slot sits past the end of a frame");
            };
            let register = self.take()?;
            temporary.push(register);
            self.body
                .load(opcode, register, stack_pointer()?, displacement)?;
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
                let named = crate::called_symbol(name.clone());
                if let Some((Callee::Record(record), symbol)) =
                    self.environment.callees.get(&named).cloned()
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
                        "no PolyASM width for {held:?} at {}:{}",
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
enum Immediate {
    Byte(Opcode, u8),
    Shift(Opcode, u8),
    Signed(Opcode, i8),
    Word(Opcode, u32),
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
        InstructionOpcode::Add => additive(
            if wide {
                Opcode::Xadd64U8
            } else {
                Opcode::Xadd32U8
            },
            if wide {
                Opcode::Xadd64U32
            } else {
                Opcode::Xadd32U32
            },
            if wide {
                Opcode::Xsub64U8
            } else {
                Opcode::Xsub32U8
            },
            if wide {
                Opcode::Xsub64U32
            } else {
                Opcode::Xsub32U32
            },
            constant,
            negated,
        ),
        InstructionOpcode::Sub => additive(
            if wide {
                Opcode::Xsub64U8
            } else {
                Opcode::Xsub32U8
            },
            if wide {
                Opcode::Xsub64U32
            } else {
                Opcode::Xsub32U32
            },
            if wide {
                Opcode::Xadd64U8
            } else {
                Opcode::Xadd32U8
            },
            if wide {
                Opcode::Xadd64U32
            } else {
                Opcode::Xadd32U32
            },
            constant,
            negated,
        ),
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
        InstructionOpcode::Shl => shift(
            if wide {
                Opcode::Xshl64U6
            } else {
                Opcode::Xshl32U6
            },
            wide,
            constant,
        ),
        InstructionOpcode::LShr => shift(
            if wide {
                Opcode::Xshr64UU6
            } else {
                Opcode::Xshr32UU6
            },
            wide,
            constant,
        ),
        InstructionOpcode::AShr => shift(
            if wide {
                Opcode::Xshr64SU6
            } else {
                Opcode::Xshr32SU6
            },
            wide,
            constant,
        ),
        _ => None,
    }
}

/// Answers an addition or subtraction's immediate, trying the opposite
/// direction when the magnitude does not fit this one.
fn additive(
    byte: Opcode,
    word: Opcode,
    opposite_byte: Opcode,
    opposite_word: Opcode,
    constant: i64,
    negated: Option<i64>,
) -> Option<Immediate> {
    if let Ok(value) = u8::try_from(constant) {
        return Some(Immediate::Byte(byte, value));
    }
    if let Ok(value) = u32::try_from(constant) {
        return Some(Immediate::Word(word, value));
    }
    let negated = negated?;
    if let Ok(value) = u8::try_from(negated) {
        return Some(Immediate::Byte(opposite_byte, value));
    }
    let value = u32::try_from(negated).ok()?;
    Some(Immediate::Word(opposite_word, value))
}

/// Answers a bitwise or multiplying immediate at whichever width holds it.
fn signed(byte: Opcode, word: Opcode, constant: i64) -> Option<Immediate> {
    if let Ok(value) = i8::try_from(constant) {
        return Some(Immediate::Signed(byte, value));
    }
    let value = i32::try_from(constant).ok()?;
    Some(Immediate::Word(word, value.cast_unsigned()))
}

/// Answers a shift's immediate when the amount is within the width.
fn shift(opcode: Opcode, wide: bool, constant: i64) -> Option<Immediate> {
    let limit = if wide { 64 } else { 32 };
    let value = u8::try_from(constant).ok()?;
    (value < limit).then_some(Immediate::Shift(opcode, value))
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
fn splatted_lane(vector: VectorValue<'_>) -> Option<u8> {
    if vector.is_undef() {
        return None;
    }
    if vector.is_null() {
        return Some(0);
    }
    if !vector.is_constant_data_vector() {
        return None;
    }
    let mut held: Option<u8> = None;
    for lane in 0..vector.get_type().get_size() {
        let BasicValueEnum::IntValue(element) =
            vector.get_element_as_constant(lane)
        else {
            return None;
        };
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
pub(crate) fn split(count: usize, window: usize) -> (usize, usize) {
    if count <= window || window == 0 {
        return (count, 0);
    }
    let carried = window - 1;
    (carried, count - carried)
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
/// The atomic opcodes are one contiguous run of every operation crossed with
/// every spelling, in that order, so the opcode is the run's first plus the
/// pair's place in it. The stride is the number of spellings the ISA names,
/// read from the enum rather than written down again here.
fn atomic_opcode(
    operation: ::polyasm_format::executable::AtomicOperation,
    spelling: ::polyasm_format::executable::AtomicSpelling,
) -> Result<Opcode> {
    use ::polyasm_format::executable::{AtomicSpelling, FIRST_ATOMIC_OPCODE};

    let stride = u16::from(AtomicSpelling::I64Big.to_byte()).saturating_add(1);
    let index = u16::from(operation.to_byte())
        .checked_mul(stride)
        .and_then(|held| held.checked_add(u16::from(spelling.to_byte())));
    let tag =
        index.and_then(|held| FIRST_ATOMIC_OPCODE.tag().checked_add(held));
    match tag.and_then(Opcode::from_tag) {
        Some(opcode) => Ok(opcode),
        None => bail!(Unsupported, "no PolyASM atomic names {operation:?}"),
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

/// Answers the two halves one wide integer constant is, when it has two.
///
/// The C API answers only the low word of a constant wider than sixty-four
/// bits, so the high one is recovered by asking whether the constant is the
/// one that widening the low word would produce. LLVM gives every equal
/// constant the same identity, so that question answers exactly, and a
/// constant that is neither widening is refused rather than truncated.
///
/// An undefined or poisoned value is every value at once, so any two halves
/// answer it and the two that cost nothing to name are the ones taken. It is
/// not a `ConstantInt`, so the check below would otherwise refuse it.
fn wide_constant(
    integer: ::inkwell::values::IntValue<'_>,
) -> Option<(i64, i64)> {
    use ::llvm_sys::core::{LLVMConstInt, LLVMConstIntGetZExtValue};

    if integer.is_null() {
        return Some((0, 0));
    }
    if integer.is_undef() || integer.is_poison() {
        return Some((0, 0));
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
        return Some((low.cast_signed(), 0));
    }
    // SAFETY: the type and value are this module's own.
    if unsafe { LLVMConstInt(ty, low, 1) } == held {
        let low = low.cast_signed();
        let high = if low < 0 { -1 } else { 0 };
        return Some((low, high));
    }
    printed_halves(integer)
}

/// Answers the two halves of a constant too wide for the C API to hand back.
///
/// `LLVMConstIntGetZExtValue` truncates to sixty-four bits and the C API
/// offers no second word, so the value is read from the one place LLVM does
/// state it in full: its own printed form. Rust has a native hundred and
/// twenty-eight bit integer to parse it into, so every arithmetic here is one
/// LLVM does.
fn printed_halves(
    integer: ::inkwell::values::IntValue<'_>,
) -> Option<(i64, i64)> {
    use ::inkwell::values::AnyValue;

    let printed = integer.print_to_string();
    halves_of(printed.to_str().ok()?)
}

/// Answers the two halves of one printed wide integer.
///
/// LLVM states a constant in full in its printed form and nowhere else the C
/// API reaches, so this is where the second word comes from. Rust has a native
/// hundred and twenty-eight bit integer to parse it into, so every arithmetic
/// here is one LLVM does.
///
/// The sign stays with the digits rather than being taken off and applied
/// afterwards: the most negative value has no magnitude that fits, so parsing
/// it apart and negating it overflows on exactly the one constant a hundred
/// and twenty-eight bit code most often names.
fn halves_of(text: &str) -> Option<(i64, i64)> {
    let digits = text.rsplit(' ').next()?;
    let held: i128 = digits.parse().ok()?;
    let bytes = held.cast_unsigned().to_le_bytes();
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
