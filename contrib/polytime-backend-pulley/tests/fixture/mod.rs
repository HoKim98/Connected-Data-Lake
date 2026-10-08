//! The image every stepping run reaches, built and decoded as a real one.
//!
//! Every record below is assembled as PolyASM frames, encoded through
//! [`polyasm_format::executable::encode`], wrapped in a `.poly` container,
//! decoded back out of that container, and only then handed to a backend. The
//! codec decides the frames are well formed, so what the interpreter steps is
//! exactly what the format carries, and each program has one statement: the
//! one the format holds.
//!
//! Each count named beside a record is what the body does, and every assertion
//! reads that count off the run.
//!
//! Every crate that includes this module reads part of it, so the module allows
//! `dead_code` for the parts one crate leaves unread.

#![allow(dead_code)]

pub mod consts;

use ::wasm_direct_core::primitive::Primitive;

use ::polyasm_format::{
    Container, Header, decode_container, decode_sections, encode_container,
    executable::{
        AbiParam, CallingConvention, DefinedFunction, Function, Image,
        InstructionRecord, InstructionStream, Linkage, Opcode, ScalarType,
        decode, encode,
    },
    register::Register,
    syscall::Id,
};

use self::consts::{
    ANSWER, ANSWER_REGISTER, COUNTER_REGISTER, DESTINATION, DISPLACEMENT_BYTES,
    FRAME_BYTES, FRAME_SLOT, GENERIC_HOST_CALL, LINEAR_BYTES, NO_SOURCES,
    OPERAND_OFFSET, SCANNED, SOURCE, TOTAL_REGISTER, TURNS, WORD,
};

/// One instruction of a record being built, before its transfers are placed.
///
/// A transfer is held apart from the rest because its operand bytes wait for
/// every frame's advance and every record's placement to be known: the wire
/// spells a transfer as a displacement from the frame that makes it, and that
/// displacement is the difference of two program counters, both of which come
/// into being after the instruction is named. An entry is held apart again
/// because the counter it reaches belongs to another record entirely, so it is
/// named by the name that record is reached by.
pub enum Built {
    /// An instruction whose operands stand as the bytes it carries.
    Plain(Opcode, Vec<u8>),
    /// A transfer comparing two registers, naming its landing by position.
    Compared(Opcode, [Register; 2], usize),
    /// A transfer comparing a register against one byte.
    Against(Opcode, Register, u8, usize),
    /// An entry into another record, naming it by the name it is reached by.
    Enter(&'static str),
}

/// Answers the instruction every record ends with.
pub fn returns() -> Built {
    plain(Opcode::Ret, &[])
}

/// Answers one instruction clearing a register.
pub fn zero(into: Register) -> Built {
    plain(Opcode::Xzero, &[into])
}

/// Answers one instruction placing a whole word in a register.
pub fn constant(into: Register, value: u64) -> Built {
    let mut operands = vec![into.number()];
    operands.extend_from_slice(&value.to_le_bytes());
    Built::Plain(Opcode::Xconst64, operands)
}

/// Answers one instruction adding a folded constant to a register.
pub fn advance(into: Register, left: Register, added: u32) -> Built {
    let mut operands = vec![into.number(), left.number()];
    operands.extend_from_slice(&added.to_le_bytes());
    Built::Plain(Opcode::Xadd64U32, operands)
}

/// Answers one instruction reading a whole word out of linear memory.
pub fn load(into: Register, base: Register, offset: u32) -> Built {
    Built::Plain(
        Opcode::XLoad64LeO32,
        addressed(vec![into.number(), base.number()], offset),
    )
}

/// Answers one instruction reading one byte out of linear memory.
pub fn load_byte(into: Register, base: Register, offset: u32) -> Built {
    Built::Plain(
        Opcode::XLoad8U32O32,
        addressed(vec![into.number(), base.number()], offset),
    )
}

/// Answers one instruction writing a whole word into linear memory.
///
/// The operand order is the store's own and differs from the load's: the
/// address comes first and the register written from comes last, which is the
/// shape the primary access schema reads for a family whose direction is a
/// write.
pub fn store(from: Register, base: Register, offset: u32) -> Built {
    let mut operands = addressed(vec![base.number()], offset);
    operands.push(from.number());
    Built::Plain(Opcode::XStore64LeO32, operands)
}

/// Answers one instruction whose operands are the registers named, in order.
pub fn plain(opcode: Opcode, registers: &[Register]) -> Built {
    Built::Plain(
        opcode,
        registers.iter().map(|register| register.number()).collect(),
    )
}

/// Answers the operand bytes one displaced access carries after its registers.
fn addressed(mut operands: Vec<u8>, offset: u32) -> Vec<u8> {
    let displacement =
        i32::try_from(offset).expect("an address fits a displacement");
    operands.extend_from_slice(&displacement.to_le_bytes());
    operands
}

/// Answers one instruction opening a frame and reserving its slack.
pub fn opens_a_frame() -> Vec<Built> {
    vec![
        Built::Plain(Opcode::PushFrame, Vec::new()),
        Built::Plain(Opcode::StackAlloc32, FRAME_BYTES.to_le_bytes().to_vec()),
    ]
}

/// Answers the instructions releasing that slack and closing the frame.
pub fn closes_a_frame() -> Vec<Built> {
    vec![
        Built::Plain(Opcode::StackFree32, FRAME_BYTES.to_le_bytes().to_vec()),
        Built::Plain(Opcode::PopFrame, Vec::new()),
    ]
}

/// Answers one instruction reading the frame pointer into a register.
pub fn frame_pointer(into: Register) -> Built {
    plain(Opcode::XmovFp, &[into])
}

/// Answers one instruction crossing to the host.
pub fn crosses(id: Id) -> Built {
    Built::Plain(Opcode::CallIndirectHost, vec![id.to_byte()])
}

/// Answers one transfer taken while the first register is below the second.
pub fn below(left: Register, right: Register, target: usize) -> Built {
    Built::Compared(Opcode::BrIfXult64, [left, right], target)
}

/// Answers one transfer taken while a register holds the byte named.
pub fn holding(register: Register, byte: u8, target: usize) -> Built {
    Built::Against(Opcode::BrIfXeq64I8, register, byte, target)
}

/// Answers how far one built instruction advances the program counter.
fn advance_of(built: &Built) -> u16 {
    let operands = match built {
        Built::Plain(_, operands) => operands.len(),
        Built::Compared(..) | Built::Against(..) => {
            size_of::<u8>() * 2 + DISPLACEMENT_BYTES
        }
        Built::Enter(_) => DISPLACEMENT_BYTES,
    };
    u16::try_from_usize(operands).expect("a frame's operands fit its advance")
        + OPERAND_OFFSET
}

/// Answers where each instruction of one record stands inside it.
///
/// The counters are the record's own, so the last of them plus the last
/// advance is what the record's whole fetch costs and is what the linker lays
/// the next record out after.
fn counters(built: &[Built]) -> (Vec<u32>, u32) {
    let mut counters = Vec::new();
    let mut counter = 0_u32;
    for item in built {
        counters.push(counter);
        counter += u32::from(advance_of(item));
    }
    (counters, counter)
}

/// One record of the stepping image, as it is named and assembled.
pub struct Recipe {
    /// The name the runs reach it by.
    pub name: &'static str,
    /// Every instruction it carries, before any transfer is placed.
    pub built: Vec<Built>,
}

/// Answers the frames one record carries, canonically encoded.
///
/// Three passes. The first reads every record's advances and lays the record
/// out; the second lays the records out against one another, which is what an
/// entry's displacement is measured against; and the third writes the
/// operands, the first point at which both displacements are formed.
fn framed(
    built: &[Built],
    start: u32,
    starts: &[(&'static str, u32)],
) -> InstructionStream {
    let (counters, _size) = counters(built);
    let mut records = Vec::new();
    for (position, item) in built.iter().enumerate() {
        let here = *counters
            .get(position)
            .expect("the first pass measures every frame");
        let (opcode, operands) = match item {
            Built::Plain(opcode, operands) => (*opcode, operands.clone()),
            Built::Compared(opcode, registers, target) => {
                let mut operands: Vec<u8> = registers
                    .iter()
                    .map(|register| register.number())
                    .collect();
                operands.extend_from_slice(
                    &landing(&counters, *target, here).to_le_bytes(),
                );
                (*opcode, operands)
            }
            Built::Against(opcode, register, byte, target) => {
                let mut operands = vec![register.number(), *byte];
                operands.extend_from_slice(
                    &landing(&counters, *target, here).to_le_bytes(),
                );
                (*opcode, operands)
            }
            Built::Enter(name) => {
                let entered = starts
                    .iter()
                    .find(|(named, _)| named == name)
                    .map(|(_, at)| *at)
                    .expect("an entry names a record the image carries");
                let displacement = i64::from(entered) - i64::from(start + here);
                let displacement = i32::try_from(displacement)
                    .expect("an entry fits its own displacement");
                (Opcode::Call, displacement.to_le_bytes().to_vec())
            }
        };
        records.push(InstructionRecord {
            advance: advance_of(item),
            opcode,
            operand_offset: OPERAND_OFFSET,
            operands,
        });
    }
    InstructionStream::try_encoded(&records)
        .expect("the record frames canonically")
}

/// Answers the displacement one transfer inside a record carries.
fn landing(counters: &[u32], target: usize, here: u32) -> i32 {
    let there = *counters
        .get(target)
        .expect("a transfer names an instruction the record carries");
    i32::try_from(i64::from(there) - i64::from(here))
        .expect("a transfer fits its own displacement")
}

/// Answers what every record is, before any of it is encoded.
///
/// The list is sorted by name because the format sorts it: a `.poly` carries
/// its function names in strictly increasing order and
/// [`polyasm_format::executable::encode`] stops an image whose names arrive
/// any other way. Sorting here, ahead of the encoder, keeps the record
/// ordinals the runs index bodies by and the ordinals the image carries as one
/// numbering.
pub fn recipes() -> Vec<Recipe> {
    let offset = Register::R1;
    let word = Register::R4;
    let bound = Register::R3;
    let counter = COUNTER_REGISTER;
    let answer = ANSWER_REGISTER;
    let total = TOTAL_REGISTER;
    let memory_destination = Register::R8;
    let memory_source = Register::R9;
    let memory_count = Register::R10;
    let memory_fill = Register::R11;
    let memory_answer = Register::R12;
    let counted =
        u64::try_from(WORD).expect("a memory run count fits a register");

    let mut answers_through_two_calls = opens_a_frame();
    answers_through_two_calls.extend([
        Built::Enter("answers-through-one-call"),
        frame_pointer(offset),
        store(answer, offset, FRAME_SLOT),
    ]);
    answers_through_two_calls.extend(closes_a_frame());
    answers_through_two_calls.push(returns());

    let mut opens_and_closes_a_frame = opens_a_frame();
    opens_and_closes_a_frame.extend(closes_a_frame());
    opens_and_closes_a_frame.push(returns());

    let mut recipes = vec![
        Recipe {
            name: "answers-at-once",
            built: vec![constant(answer, ANSWER), returns()],
        },
        Recipe {
            name: "answers-through-one-call",
            built: vec![Built::Enter("answers-at-once"), returns()],
        },
        Recipe {
            name: "answers-through-two-calls",
            built: answers_through_two_calls,
        },
        Recipe {
            name: "copies-one-word",
            built: vec![
                zero(offset),
                load(word, offset, SOURCE),
                store(word, offset, DESTINATION),
                returns(),
            ],
        },
        Recipe {
            name: "copies-one-word-in-loop",
            built: vec![
                zero(offset),
                zero(counter),
                constant(bound, u64::from(TURNS)),
                load(word, offset, SOURCE),
                store(word, offset, DESTINATION),
                advance(counter, counter, 1),
                below(counter, bound, 3),
                returns(),
            ],
        },
        Recipe {
            name: "counts-set-bytes",
            built: vec![
                zero(offset),
                zero(total),
                constant(bound, u64::from(SCANNED)),
                load_byte(word, offset, SOURCE),
                holding(word, 0, 6),
                advance(total, total, 1),
                advance(offset, offset, 1),
                below(offset, bound, 3),
                returns(),
            ],
        },
        Recipe {
            name: "memory-compare",
            built: vec![
                constant(memory_destination, u64::from(DESTINATION)),
                constant(memory_source, u64::from(SOURCE)),
                constant(memory_count, counted),
                plain(
                    Opcode::MemoryCompare,
                    &[
                        memory_answer,
                        memory_destination,
                        memory_source,
                        memory_count,
                    ],
                ),
                returns(),
            ],
        },
        Recipe {
            name: "memory-copy",
            built: vec![
                constant(memory_destination, u64::from(DESTINATION)),
                constant(memory_source, u64::from(SOURCE)),
                constant(memory_count, counted),
                plain(
                    Opcode::MemoryCopy,
                    &[memory_destination, memory_source, memory_count],
                ),
                returns(),
            ],
        },
        Recipe {
            name: "memory-copy-eight",
            built: vec![
                constant(memory_destination, u64::from(DESTINATION)),
                constant(memory_source, u64::from(SOURCE)),
                plain(
                    Opcode::MemoryCopy8,
                    &[memory_destination, memory_source],
                ),
                returns(),
            ],
        },
        Recipe {
            name: "memory-copy-sixty-four",
            built: vec![
                constant(memory_destination, u64::from(DESTINATION)),
                constant(memory_source, u64::from(SOURCE)),
                plain(
                    Opcode::MemoryCopy64,
                    &[memory_destination, memory_source],
                ),
                returns(),
            ],
        },
        Recipe {
            name: "memory-move",
            built: vec![
                constant(
                    memory_destination,
                    u64::from(SOURCE).saturating_add(4),
                ),
                constant(memory_source, u64::from(SOURCE)),
                constant(memory_count, counted),
                plain(
                    Opcode::MemoryMove,
                    &[memory_destination, memory_source, memory_count],
                ),
                returns(),
            ],
        },
        Recipe {
            name: "memory-set",
            built: vec![
                constant(memory_destination, u64::from(DESTINATION)),
                constant(memory_fill, 0xab),
                constant(memory_count, counted),
                plain(
                    Opcode::MemorySet,
                    &[memory_destination, memory_fill, memory_count],
                ),
                returns(),
            ],
        },
        Recipe {
            name: "epipe-run-host",
            built: vec![
                plain(
                    Opcode::EpipeRunHost,
                    &[
                        Register::R12,
                        Register::R13,
                        Register::R14,
                        Register::R15,
                    ],
                ),
                returns(),
            ],
        },
        Recipe {
            name: "generic-host-call",
            built: vec![crosses(GENERIC_HOST_CALL), returns()],
        },
        Recipe {
            name: "opens-and-closes-a-frame",
            built: opens_and_closes_a_frame,
        },
        Recipe {
            name: "returns-at-once",
            built: vec![returns()],
        },
        Recipe {
            name: "runtime-work-abort",
            built: vec![
                plain(Opcode::RuntimeWorkAbort, &[Register::R17]),
                returns(),
            ],
        },
        Recipe {
            name: "runtime-work-read",
            built: vec![
                plain(Opcode::RuntimeWorkRead, &[Register::R16]),
                returns(),
            ],
        },
        Recipe {
            name: "runtime-work-wake",
            built: vec![
                plain(Opcode::RuntimeWorkWake, &[Register::R18]),
                returns(),
            ],
        },
        Recipe {
            name: "runtime-work-wake-current",
            built: vec![plain(Opcode::RuntimeWorkWakeCurrent, &[]), returns()],
        },
    ];
    recipes.sort_by_key(|recipe| recipe.name);
    recipes
}

/// The stepping image, as it comes back out of its container.
pub struct Program {
    bytes: Vec<u8>,
    names: Vec<String>,
}

impl Program {
    /// Answers the container bytes a backend is handed.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Answers the record one name is reached by, as the image numbers it.
    pub fn record(&self, name: &str) -> Option<u32> {
        self.names
            .iter()
            .position(|named| named == name)
            .and_then(u32::try_from_usize)
    }
}

/// Answers the stepping image, through its `.poly` container.
pub fn program() -> Program {
    from_recipes(recipes())
}

/// Answers the image `recipes` describe, through its `.poly` container.
///
/// The round trip is the point. The records travel as a `.poly` container and
/// come back through the codec, so what the backend steps is what the format
/// carries, and the codec decides the frames are well formed. The names come
/// back off the same bytes for the same reason: a record ordinal read from the
/// image the backend opens is the ordinal that backend sees.
pub fn from_recipes(recipes: Vec<Recipe>) -> Program {
    let mut starts = Vec::new();
    let mut placed = 0_u32;
    for recipe in &recipes {
        let (_counters, size) = counters(&recipe.built);
        starts.push((recipe.name, placed));
        placed += size;
    }

    let mut image = Image::empty(Some(0));
    for (recipe, (_name, start)) in recipes.iter().zip(&starts) {
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: recipe.name.to_owned(),
            params: Vec::new(),
            relocations: Vec::new(),
            returns: vec![AbiParam::normal(ScalarType::I32)],
            stream: framed(&recipe.built, *start, &starts),
        }))
    }
    let section = encode(&image).expect("the image encodes");
    let functions = u32::try_from_usize(image.functions().len())
        .expect("a container counts every record the image carries");
    let header = Header {
        entry: image.entry(),
        function_count: functions,
        memory_bytes: u64::try_from_usize(LINEAR_BYTES)
            .expect("the memory this image asks for fits a container"),
        source_count: NO_SOURCES,
    };
    let bytes = encode_container(Container {
        domain: &[],
        header,
        sections: &[section],
    })
    .expect("the container encodes");

    let view = decode_container(&bytes).expect("the envelope decodes");
    let sections =
        decode_sections(view.payload()).expect("the section table decodes");
    let section = sections.first().expect("the container holds the image");
    let image = decode(section).expect("the image decodes");
    let names = image
        .functions()
        .iter()
        .map(|function| String::from(function.name()))
        .collect();
    Program { bytes, names }
}
