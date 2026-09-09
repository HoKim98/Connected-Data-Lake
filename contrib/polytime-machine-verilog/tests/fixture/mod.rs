//! The image every Verilog fixture runs, built and read back as a real one.
//!
//! Two test files read this module and the round trip is why it is one file
//! and not two copies. A fixture built in memory and handed straight to a
//! machine proves that the fixture and the machine agree; a fixture written
//! out as a `.poly` container and read back proves that what the machines run
//! is what the format carries, and it is the codec and never this module that
//! decides the frames are well formed.

use wasm_direct_core::primitive::Primitive;

use polyasm_format::{
    container::{decode_sections, encode_sections},
    executable::{
        AbiParam, CallingConvention, DefinedFunction, Function, Image,
        InstructionRecord, InstructionStream, Linkage, Opcode, ScalarType,
        decode, encode,
    },
    syscall::Id,
};

/// How many bytes one memory port access carries.
pub const WORD: u64 = 8;

/// How many images this process has written out.
///
/// The whole reason it exists is that the process identifier alone is not one
/// name per file. Every test in one binary shares it, the harness runs them on
/// threads at once, and each of them writes the image, reads it and takes the
/// file away: one test reads what another overwrites and a third finds no file
/// at all. Counting up gives each write its own name, which is the same
/// defect and the same shape of fix the tools beside this module carry.
static WRITTEN: ::core::sync::atomic::AtomicU64 =
    ::core::sync::atomic::AtomicU64::new(0);

/// Where a copying record reads its source words.
pub const SOURCE: i32 = 0;

/// Where a copying record writes them.
///
/// Far enough above [`SOURCE`] that a page copied out of the filled head of
/// memory lands whole, so a record naming the wrong address meets the memory
/// comparison instead of overwriting what it reads.
pub const DESTINATION: i32 = 1 << 16;

/// How much linear memory the image these fixtures run is given.
pub const LINEAR_BYTES: usize = 1 << 20;

/// How many passes a record whose name ends in `-in-loop` makes.
pub const PASSES: u64 = 1000;

/// The byte a frame's operands begin at, counted from the frame's own start.
///
/// Two, which is the tag the frame opens with. A frame's advance is this plus
/// the operands it carries, and that sum is the distance a transfer's
/// displacement is measured in.
pub const OPERAND_OFFSET: u16 = 2;

/// One instruction of a record being built, before its transfers are placed.
///
/// A transfer is held apart from the rest because its operand bytes cannot be
/// written until every frame's advance is known: the wire spells a transfer
/// as a displacement from the frame that makes it, and that displacement is
/// the difference of two program counters neither of which exists while the
/// instruction is being named.
pub enum Built {
    /// An instruction whose operands stand as the bytes it carries.
    Plain(Opcode, Vec<u8>),
    /// A transfer, naming the instruction it reaches by position.
    Transfer(Opcode, [u8; 2], usize),
}

/// Answers one instruction clearing a register.
pub fn zero(into: u8) -> Built {
    Built::Plain(Opcode::Xzero, vec![into])
}

/// Answers one instruction placing a whole word in a register.
pub fn constant(into: u8, value: u64) -> Built {
    let mut operands = vec![into];
    operands.extend_from_slice(&value.to_le_bytes());
    Built::Plain(Opcode::Xconst64, operands)
}

/// Answers one instruction adding a folded constant to a register.
pub fn advance(into: u8, left: u8, added: u32) -> Built {
    let mut operands = vec![into, left];
    operands.extend_from_slice(&added.to_le_bytes());
    Built::Plain(Opcode::Xadd64U32, operands)
}

/// Answers one instruction reading a whole word out of linear memory.
pub fn load(into: u8, base: u8, offset: i32) -> Built {
    let mut operands = vec![into, base];
    operands.extend_from_slice(&offset.to_le_bytes());
    Built::Plain(Opcode::XLoad64LeO32, operands)
}

/// Answers one instruction writing a whole word into linear memory.
///
/// The operand order is the store's own and is not the load's: the address
/// comes first and the register written from comes last, which is the shape
/// [`polytime_machine_verilog::decode::fields`] reads for an address family
/// whose direction is a write.
pub fn store(from: u8, base: u8, offset: i32) -> Built {
    let mut operands = vec![base];
    operands.extend_from_slice(&offset.to_le_bytes());
    operands.push(from);
    Built::Plain(Opcode::XStore64LeO32, operands)
}

/// Answers one transfer taken while the first register is below the second.
pub fn below(left: u8, right: u8, target: usize) -> Built {
    Built::Transfer(Opcode::BrIfXult64, [left, right], target)
}

/// Answers the two instructions a record ends with.
pub fn answers(status: u64) -> Vec<Built> {
    vec![constant(0, status), Built::Plain(Opcode::Ret, Vec::new())]
}

/// Answers the frames one named record carries, canonically encoded.
///
/// Two passes and not one. The first reads each frame's advance and lays the
/// program counters out; the second writes the operands, which is the only
/// point at which a transfer's displacement can be formed.
pub fn framed(built: &[Built]) -> InstructionStream {
    let advances: Vec<u16> = built
        .iter()
        .map(|item| match item {
            Built::Plain(_, operands) => {
                u16::try_from_usize(operands.len())
                    .expect("a frame's operands fit its advance")
                    + OPERAND_OFFSET
            }
            Built::Transfer(..) => {
                u16::try_from_usize(size_of::<u8>() * 2 + size_of::<i32>())
                    .expect("a transfer's operands fit its advance")
                    + OPERAND_OFFSET
            }
        })
        .collect();
    let mut counters = Vec::new();
    let mut counter = 0_i64;
    for advance in &advances {
        counters.push(counter);
        counter += i64::from(*advance);
    }

    let mut records = Vec::new();
    for (position, item) in built.iter().enumerate() {
        let (opcode, operands) = match item {
            Built::Plain(opcode, operands) => (*opcode, operands.clone()),
            Built::Transfer(opcode, registers, target) => {
                let (Some(there), Some(here)) =
                    (counters.get(*target), counters.get(position))
                else {
                    panic!("a transfer names an instruction the record has not")
                };
                let displacement = i32::try_from(there - here)
                    .expect("a transfer fits its own displacement");
                let mut operands = registers.to_vec();
                operands.extend_from_slice(&displacement.to_le_bytes());
                (*opcode, operands)
            }
        };
        let advance = *advances
            .get(position)
            .expect("the first pass measures every frame");
        records.push(InstructionRecord {
            advance,
            opcode,
            operand_offset: OPERAND_OFFSET,
            operands,
        });
    }
    InstructionStream::try_encoded(&records)
        .expect("the record frames canonically")
}

/// The instructions one copying record carries.
///
/// The limits are hoisted above both loops, so one pass over one word is
/// exactly four instructions and the difference between one pass and a
/// thousand is exactly nine hundred and ninety-nine passes' worth.
pub fn copies(words: u64, repeats: u64) -> Vec<Built> {
    let mut built = vec![
        zero(2),
        constant(3, words * WORD),
        constant(5, repeats),
        zero(1),
        load(4, 1, SOURCE),
        store(4, 1, DESTINATION),
        advance(1, 1, u32::try_from(WORD).expect("a word fits a fold")),
        below(1, 3, 4),
        advance(2, 2, 1),
        below(2, 5, 3),
    ];
    built.extend(answers(1));
    built
}

/// The instructions one record that fills fresh storage carries.
pub fn fills(words: u64, repeats: u64) -> Vec<Built> {
    let mut built = vec![
        zero(2),
        constant(3, words * WORD),
        constant(5, repeats),
        zero(4),
        zero(1),
        store(4, 1, DESTINATION),
        advance(1, 1, u32::try_from(WORD).expect("a word fits a fold")),
        below(1, 3, 5),
        advance(2, 2, 1),
        below(2, 5, 4),
    ];
    built.extend(answers(1));
    built
}

/// The instructions one record that takes storage and writes none carries.
pub fn takes(repeats: u64) -> Vec<Built> {
    let mut built = vec![
        zero(2),
        constant(5, repeats),
        advance(2, 2, 1),
        below(2, 5, 2),
    ];
    built.extend(answers(1));
    built
}

/// The instructions one record that crosses to the host carries.
pub fn crosses() -> Vec<Built> {
    let mut built = vec![Built::Plain(
        Opcode::CallIndirectHost,
        vec![Id::TimeSleepRaw.to_byte()],
    )];
    built.extend(answers(1));
    built
}

/// One record of the image these fixtures run.
pub struct Named {
    /// How many memory port accesses running it makes.
    pub accesses: u64,
    /// The name the fixtures reach it by.
    pub name: &'static str,
    /// How many transfers running it takes.
    pub taken: u64,
}

/// The image these fixtures run, as it comes back off disk.
///
/// Every field here comes out of a file this module writes through
/// [`polyasm_format::executable::encode`] and reads back through
/// [`polyasm_format::executable::decode`]. Nothing passes from one in-memory
/// structure to another: what the machines receive is what the codec answers
/// for a real image, so a body these tests agree about is a body the format
/// can carry.
pub struct Program {
    bodies: Vec<::polytime_machine_verilog::machine::Body>,
    code: Vec<u8>,
    named: Vec<Named>,
}

impl Program {
    pub fn bodies(&self) -> &[::polytime_machine_verilog::machine::Body] {
        &self.bodies
    }

    pub fn code(&self) -> &[u8] {
        &self.code
    }

    pub fn linear_bytes(&self) -> usize {
        LINEAR_BYTES
    }

    pub fn named(&self) -> &[Named] {
        &self.named
    }

    pub fn record(&self, name: &str) -> Option<u32> {
        self.named
            .iter()
            .position(|named| named.name == name)
            .and_then(u32::try_from_usize)
    }
}

/// Answers what every record is, before any of it is encoded.
///
/// The two counts beside each recipe are what the body does and never what a
/// machine reports: a copying pass drives the port twice for each word,
/// a filling pass once, and the transfers a pass takes are the inner loop's
/// back edges plus the outer loop's.
///
/// The list is sorted by name because the format sorts it: a `.poly` carries
/// its function names in strictly increasing order and
/// [`polyasm_format::executable::encode`] refuses an image whose names arrive
/// any other way. Sorting here and never at the encoder is what keeps the
/// record ordinals these fixtures index bodies by and the ordinals the image
/// carries as one numbering.
pub fn recipes() -> Vec<(&'static str, Vec<Built>, u64, u64)> {
    let mut recipes = vec![
        ("constant-return", answers(1), 0, 0),
        ("time-sleep-raw-call", crosses(), 0, 0),
    ];
    for (name, words, repeats) in [
        ("copy-one-word", 1, 1),
        ("copy-one-word-in-loop", 1, PASSES),
        ("copy-one-cache-line", 8, 1),
        ("copy-one-cache-line-in-loop", 8, PASSES),
        ("copy-one-page", 512, 1),
        ("copy-one-page-in-loop", 512, PASSES),
    ] {
        recipes.push((
            name,
            copies(words, repeats),
            2 * words * repeats,
            repeats * (words - 1) + repeats - 1,
        ))
    }
    for (name, words, repeats) in [
        ("allocate-one-word-zeroed", 1, 1),
        ("allocate-one-word-zeroed-in-loop", 1, PASSES),
        ("allocate-one-page-zeroed", 512, 1),
        ("allocate-one-page-zeroed-in-loop", 512, PASSES),
    ] {
        recipes.push((
            name,
            fills(words, repeats),
            words * repeats,
            repeats * (words - 1) + repeats - 1,
        ))
    }
    for (name, repeats) in [
        ("allocate-one-page-uninitialized", 1),
        ("allocate-one-page-uninitialized-in-loop", PASSES),
    ] {
        recipes.push((name, takes(repeats), 0, repeats - 1))
    }
    recipes.sort_by_key(|(name, ..)| *name);
    recipes
}

/// Answers the image these fixtures run, through a file on disk.
///
/// The round trip is the point. A fixture built in memory and handed straight
/// to a machine proves that the fixture and the machine agree; a fixture
/// written out as a `.poly` container and read back proves that what the
/// machines run is what the format carries, and it is the codec rather than
/// this file that decides the frames are well formed.
pub fn program() -> Program {
    let recipes = recipes();
    let mut image = Image::empty(Some(0));
    for (name, built, _, _) in &recipes {
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: (*name).to_string(),
            params: Vec::new(),
            returns: vec![AbiParam::normal(ScalarType::I32)],
            relocations: Vec::new(),
            stream: framed(built),
        }))
    }
    let section = encode(&image).expect("the image encodes");
    let bytes = encode_sections(&[section]).expect("the container encodes");
    let path = std::env::temp_dir().join(format!(
        "polytime-verilog-{}-{}.poly",
        std::process::id(),
        WRITTEN.fetch_add(1, ::core::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&path, &bytes).expect("the image reaches a file");
    let read = std::fs::read(&path).expect("the image comes back off disk");
    std::fs::remove_file(&path).expect("the file is taken away again");
    let sections = decode_sections(&read).expect("the container decodes");
    let section = sections.first().expect("the container holds the image");
    let image = decode(section).expect("the image decodes");

    let mut bodies = Vec::new();
    let mut code = Vec::new();
    let mut named = Vec::new();
    for (function, (name, _, accesses, taken)) in
        image.functions().iter().zip(recipes)
    {
        let start = u32::try_from_usize(code.len())
            .expect("the image fits one address space");
        let length = u32::try_from_usize(function.code().len())
            .expect("a body fits one address space");
        code.extend_from_slice(function.code());
        bodies.push(::polytime_machine_verilog::machine::Body {
            offset: start,
            length: length,
            code_size: function.code_size(),
        });
        named.push(Named {
            accesses,
            name,
            taken,
        })
    }
    Program {
        bodies,
        code,
        named,
    }
}
