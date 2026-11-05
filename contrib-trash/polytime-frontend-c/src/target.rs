//! PolyASM IR carried on into C code: the target direction of this
//! frontend's `source -> PolyASM IR -> target`.
//!
//! The IR is the image the source direction answers, linked and decoded by
//! `polytime-core`'s one reading of the container, so every landing, every
//! callee and every linked address is read where that reading resolved it.
//!
//! One record becomes one C function over one machine state: the integer and
//! floating register files and the guest's linear memory, which every record
//! of the image reads and writes, exactly as every record of the PolyASM
//! machine reads and writes its one register file and its one memory. A step
//! becomes one statement under a label
//! named after its index in the record, so a landing is a `goto`, a call is a
//! call of the function its record became, a computed call reaches
//! `polyasm_enter` with the counter it holds, and a host call reaches
//! `polyasm_host` with the operation it names. A stop reaches `polyasm_stop`
//! with the counter of the step that raised it. The host that compiles the
//! unit defines `polyasm_host` and `polyasm_stop`, and the unit defines
//! `polyasm_enter` over every record it holds.
//!
//! The guest's data image is a constant array of the unit, and
//! `polyasm_open` copies it into the memory a machine lends and places the
//! stack pointer at the top of the private stack window of the image's
//! width.
//!
//! Every row is read through the registry's own columns: the width a scalar
//! integer row reads its operands at is [`width`], the access a memory row
//! makes is [`Opcode::access`], a conversion is [`converted`] and the file a
//! slot names is [`Opcode::banks`]. A row this writer holds no C spelling for
//! stops the translation with the row named, because a target that guesses
//! is worse than one that stops.

use ::alloc::{format, string::String, vec::Vec};
use ::core::fmt::Write as _;

use ::polyasm_format::{
    access::{AddressFamily, Direction, Value},
    bank::Bank,
    convert::{Conversion, OutOfRange, converted},
    executable::{ByteOrder, Opcode, OperandLayout, STACK_POINTER},
    immediate::Immediate,
    saved,
    width::{Width, condition, extension, width},
};
use ::polytime_core::{
    ir::Image,
    portable::decode::{Instruction, Program},
};
use ::wasm_direct_core::{error::bail, result::Result};

use crate::consts::target::{FLOAT_FILE, INTEGER_FILE, PRELUDE, RECORD, STEP};

/// One image's translation into C.
pub(crate) struct Translating<'a> {
    /// The linked image the source direction answers.
    pub(crate) image: &'a Image,
}

/// One record being written: the decoded program it belongs to and the
/// program index its first step stands at.
struct Writing<'a> {
    /// The decoded program every landing and callee is read from.
    program: &'a Program,

    /// The program index of this record's first step.
    first: u32,
}

/// Writes one image as one C unit and answers the unit's bytes.
///
/// # Errors
///
/// Answers `Err` where a record holds a row this writer leaves unspelled, or
/// where a landing, a callee or a linked address reads nowhere.
pub(crate) fn translate(translating: &Translating<'_>) -> Result<Vec<u8>> {
    let &Translating { image } = translating;
    let program = image.program();
    let mut text = String::from(PRELUDE);
    let records: Vec<u32> = program.records().collect();
    for record in &records {
        let _ =
            writeln!(text, "void {RECORD}{record}(struct polyasm *machine);");
    }
    text.push('\n');
    self::opening(&mut text, image);
    self::entering(&mut text, program, &records)?;
    for record in &records {
        self::record(&mut text, program, *record)?;
    }
    Ok(text.into_bytes())
}

/// Writes the guest's data image and `polyasm_open`, which copies it into
/// the memory a machine lends and places the stack pointer.
fn opening(text: &mut String, image: &Image) {
    let data = image.data();
    let _ = writeln!(
        text,
        "const uint64_t polyasm_memory_bytes = UINT64_C({});\n",
        image.memory_bytes()
    );
    if !data.is_empty() {
        text.push_str("static const uint8_t polyasm_data[] = {");
        for (at, byte) in data.iter().enumerate() {
            if at % 16 == 0 {
                text.push_str("\n   ");
            }
            let _ = write!(text, " {byte},");
        }
        text.push_str("\n};\n\n");
    }
    text.push_str("void polyasm_open(struct polyasm *machine)\n{\n");
    if !data.is_empty() {
        text.push_str(
            "    memcpy(machine->memory, polyasm_data, sizeof polyasm_data);\n",
        );
    }
    if let Some(top) =
        ::polytime_core::geometry::stack_top_for(image.pointer_width())
    {
        let _ = writeln!(
            text,
            "    machine->{INTEGER_FILE}[{}] = UINT64_C({top});",
            STACK_POINTER.number()
        );
    }
    text.push_str("}\n\n");
}

/// Writes `polyasm_enter`, which enters the record whose first step stands
/// at the counter a computed call holds.
fn entering(
    text: &mut String,
    program: &Program,
    records: &[u32],
) -> Result<()> {
    text.push_str(
        "void polyasm_enter(struct polyasm *machine, uint64_t counter)\n{\n    \
         switch (counter) {\n",
    );
    for record in records {
        let Some(function) = program.function_by_record(*record) else {
            bail!(InvalidData, "record {record} holds no decoded body")
        };
        let _ = writeln!(
            text,
            "    case UINT64_C({}): {RECORD}{record}(machine); return;",
            function.start
        );
    }
    text.push_str(
        "    default: polyasm_stop(machine, (uint32_t)counter); return;\n    \
         }\n}\n\n",
    );
    Ok(())
}

/// Writes one record as one C function.
fn record(text: &mut String, program: &Program, record: u32) -> Result<()> {
    let Some(function) = program.function_by_record(record) else {
        bail!(InvalidData, "record {record} holds no decoded body")
    };
    let Some((first, body)) = program.body_of(record) else {
        bail!(InvalidData, "record {record} holds no decoded body")
    };
    let writing = Writing { program, first };
    let _ = writeln!(
        text,
        "/* {} */\nvoid {RECORD}{record}(struct polyasm *machine)\n{{\n    \
         uint64_t *const {INTEGER_FILE} = machine->{INTEGER_FILE};\n    \
         uint64_t *const {FLOAT_FILE} = machine->{FLOAT_FILE};\n    \
         uint8_t *const memory = machine->memory;\n    \
         (void){FLOAT_FILE};\n    (void)memory;",
        function.name.replace("*/", "* /")
    );
    for (index, instruction) in body.iter().enumerate() {
        let statement = self::statement(&writing, instruction)?;
        let _ = writeln!(text, "{STEP}{index}:\n    {statement}");
    }
    text.push_str("    return;\n}\n\n");
    Ok(())
}

/// Answers the C statement one step is.
#[allow(clippy::too_many_lines)]
fn statement(
    writing: &Writing<'_>,
    instruction: &Instruction,
) -> Result<String> {
    let opcode = instruction.opcode;
    let site = instruction.pc;
    let stop = format!("{{ polyasm_stop(machine, {site}u); return; }}");
    if let Some(access) = opcode.access()
        && access.atomic.is_none()
        && matches!(
            access.family,
            AddressFamily::Offset
                | AddressFamily::Zero
                | AddressFamily::Indexed
        )
        && matches!(access.value, Value::Integer { .. } | Value::Float)
    {
        let held = self::register(instruction, 1)?;
        let base = if access.address_bytes == 4 {
            format!("(uint64_t)(uint32_t){held}")
        } else {
            held.clone()
        };
        let displacement =
            self::constant(instruction.immediate.cast_unsigned());
        let address = if matches!(access.family, AddressFamily::Indexed) {
            let index = self::register(instruction, 2)?;
            let index = if access.address_bytes == 4 {
                format!("(uint64_t)(uint32_t){index}")
            } else {
                index
            };
            format!(
                "{base} + ({index} << {}) + {displacement}",
                instruction.aux
            )
        } else {
            format!("{base} + {displacement}")
        };
        let guard = if matches!(access.family, AddressFamily::Zero) {
            format!("if ({base} == 0u) {stop} ")
        } else {
            String::new()
        };
        let bytes = access.width.bytes();
        let value = self::register(instruction, 0)?;
        return Ok(match access.direction {
            Direction::Read => {
                let loaded =
                    format!("polyasm_load(memory, {address}, {bytes}u)");
                let loaded = self::ordered(access.order, bytes, &loaded)?;
                let loaded = match access.value {
                    Value::Integer { signed: true } => {
                        self::extended(u32::from(bytes) * 8, true, &loaded)?
                    }
                    _ => loaded,
                };
                format!("{guard}{value} = {loaded};")
            }
            Direction::Write => {
                let stored = self::ordered(access.order, bytes, &value)?;
                format!(
                    "{guard}polyasm_store(memory, {address}, {bytes}u, {stored});"
                )
            }
            Direction::ReadModifyWrite => self::unspelled(instruction)?,
        });
    }
    if let Some(arithmetic) = self::arithmetic(opcode) {
        return self::arithmetic_statement(instruction, arithmetic, &stop);
    }
    if let Some(compare) = self::branch(opcode) {
        let landing = self::landing(writing, instruction)?;
        let left = self::register(instruction, 0)?;
        let right = match opcode.operand_layout() {
            OperandLayout::TwoRegistersTarget => {
                self::register(instruction, 1)?
            }
            _ => self::constant(self::immediate(instruction)),
        };
        let at = self::row_width(opcode)?;
        let taken = self::compared(compare, at, &left, &right);
        return Ok(format!("if ({taken}) goto {STEP}{landing};"));
    }
    if let Some(conversion) = converted(opcode) {
        return self::conversion(instruction, conversion, &stop);
    }
    if let Some(float) = self::float(opcode) {
        return self::float_statement(instruction, float);
    }
    Ok(match opcode {
        Opcode::Nop | Opcode::PushFrame | Opcode::PopFrame => String::from(";"),
        Opcode::Ret => String::from("return;"),
        Opcode::Trap => stop,
        Opcode::Jump => {
            format!("goto {STEP}{};", self::landing(writing, instruction)?)
        }
        Opcode::BrIf | Opcode::BrIfNot => {
            let held = self::register(instruction, 0)?;
            let at = condition(opcode).unwrap_or(Width::Whole);
            let truth = format!("{} != 0u", self::narrowed(at, &held));
            let truth = if opcode == Opcode::BrIf {
                truth
            } else {
                format!("!({truth})")
            };
            format!(
                "if ({truth}) goto {STEP}{};",
                self::landing(writing, instruction)?
            )
        }
        Opcode::BrTable32 => {
            let held = self::register(instruction, 0)?;
            let Some((last, named)) = instruction.arms.split_last() else {
                bail!(InvalidData, "the table at {site} names no arm")
            };
            let mut table = format!("switch ((uint32_t){held}) {{");
            for (at, arm) in named.iter().enumerate() {
                let Some(arm) = arm else {
                    let _ = write!(table, " case {at}u: {stop}");
                    continue;
                };
                let _ = write!(table, " case {at}u: goto {STEP}{arm};");
            }
            match last {
                Some(arm) => {
                    let _ = write!(table, " default: goto {STEP}{arm}; }}");
                }
                None => {
                    let _ = write!(table, " default: {stop} }}");
                }
            }
            table
        }
        Opcode::Call
        | Opcode::Call1
        | Opcode::Call2
        | Opcode::Call3
        | Opcode::Call4 => {
            let named = match opcode.operand_layout() {
                OperandLayout::OneRegisterRecord => 1,
                OperandLayout::TwoRegistersRecord => 2,
                OperandLayout::ThreeRegistersRecord => 3,
                OperandLayout::FourRegistersRecord => 4,
                _ => 0,
            };
            let callee = self::callee(writing, instruction)?;
            let mut call = String::from("{");
            for slot in 0..named {
                let _ = write!(
                    call,
                    " uint64_t argument{slot} = {};",
                    self::register(instruction, slot)?
                );
            }
            for slot in 0..named {
                let _ =
                    write!(call, " {INTEGER_FILE}[{slot}] = argument{slot};");
            }
            let _ = write!(call, " {RECORD}{callee}(machine); }}");
            call
        }
        Opcode::CallIndirect => format!(
            "polyasm_enter(machine, {});",
            self::register(instruction, 0)?
        ),
        Opcode::CallIndirectHost => {
            format!("polyasm_host(machine, {}u);", instruction.aux)
        }
        Opcode::StackAlloc32 => format!(
            "{INTEGER_FILE}[{}] -= UINT64_C({});",
            STACK_POINTER.number(),
            instruction.aux
        ),
        Opcode::StackFree32 => format!(
            "{INTEGER_FILE}[{}] += UINT64_C({});",
            STACK_POINTER.number(),
            instruction.aux
        ),
        Opcode::PushFrameSave | Opcode::PopFrameRestore => {
            self::framed(instruction)?
        }
        Opcode::XmovFp => format!(
            "{} = {INTEGER_FILE}[{}];",
            self::register(instruction, 0)?,
            STACK_POINTER.number()
        ),
        Opcode::Xzero => format!("{} = 0u;", self::register(instruction, 0)?),
        Opcode::Xone => format!("{} = 1u;", self::register(instruction, 0)?),
        Opcode::Xconst8
        | Opcode::Xconst16
        | Opcode::Xconst32
        | Opcode::Xconst64 => {
            format!(
                "{} = {};",
                self::register(instruction, 0)?,
                self::constant(instruction.immediate.cast_unsigned())
            )
        }
        Opcode::FConst32 => format!(
            "{} = {};",
            self::register(instruction, 0)?,
            self::constant(u64::from(instruction.aux))
        ),
        Opcode::FConst64 => format!(
            "{} = {};",
            self::register(instruction, 0)?,
            self::constant(instruction.immediate.cast_unsigned())
        ),
        Opcode::Xmov
        | Opcode::Fmov
        | Opcode::BitcastIntFromFloat64
        | Opcode::BitcastFloatFromInt64 => {
            format!(
                "{} = {};",
                self::register(instruction, 0)?,
                self::register(instruction, 1)?
            )
        }
        Opcode::BitcastIntFromFloat32 | Opcode::BitcastFloatFromInt32 => {
            format!(
                "{} = (uint32_t){};",
                self::register(instruction, 0)?,
                self::register(instruction, 1)?
            )
        }
        Opcode::DataAddress | Opcode::FunctionAddress => {
            if !instruction.address_linked {
                bail!(
                    InvalidData,
                    "the address at {site} holds no linked placement"
                )
            }
            format!(
                "{} = UINT64_C({});",
                self::register(instruction, 0)?,
                instruction.address_target_index
            )
        }
        Opcode::Xpcadd => format!(
            "{} = UINT64_C({});",
            self::register(instruction, 0)?,
            instruction.address
        ),
        Opcode::Zext8
        | Opcode::Zext16
        | Opcode::Zext32
        | Opcode::Sext8
        | Opcode::Sext16
        | Opcode::Sext32 => {
            let Some(extending) = extension(opcode) else {
                return self::unspelled(instruction);
            };
            format!(
                "{} = {};",
                self::register(instruction, 0)?,
                self::extended(
                    extending.bits(),
                    extending.is_signed(),
                    &self::register(instruction, 1)?
                )?
            )
        }
        Opcode::XSelect32
        | Opcode::XSelect64
        | Opcode::FSelect32
        | Opcode::FSelect64 => {
            let at = condition(opcode).unwrap_or(Width::Whole);
            let held = self::register(instruction, 1)?;
            let answer =
                if matches!(opcode, Opcode::XSelect32 | Opcode::FSelect32) {
                    Width::Low
                } else {
                    Width::Whole
                };
            format!(
                "{} = {} != 0u ? {} : {};",
                self::register(instruction, 0)?,
                self::narrowed(at, &held),
                self::narrowed(answer, &self::register(instruction, 2)?),
                self::narrowed(answer, &self::register(instruction, 3)?)
            )
        }
        Opcode::Xmadd32 | Opcode::Xmadd64 => {
            let at = self::row_width(opcode)?;
            let (left, right, addend) = (
                self::narrowed(at, &self::register(instruction, 1)?),
                self::narrowed(at, &self::register(instruction, 2)?),
                self::narrowed(at, &self::register(instruction, 3)?),
            );
            format!(
                "{} = {};",
                self::register(instruction, 0)?,
                self::narrowed(at, &format!("({left} * {right} + {addend})"))
            )
        }
        Opcode::Xwidemul64S | Opcode::Xwidemul64U => {
            let (left, right) = (
                self::register(instruction, 2)?,
                self::register(instruction, 3)?,
            );
            let product = if opcode == Opcode::Xwidemul64S {
                format!(
                    "(unsigned __int128)((__int128)(int64_t){left} * \
                     (__int128)(int64_t){right})"
                )
            } else {
                format!("(unsigned __int128){left} * {right}")
            };
            format!(
                "{{ unsigned __int128 product = {product}; {} = (uint64_t)product; \
                 {} = (uint64_t)(product >> 64); }}",
                self::register(instruction, 0)?,
                self::register(instruction, 1)?
            )
        }
        Opcode::Xadd128 | Opcode::Xsub128 => {
            let operator = if opcode == Opcode::Xadd128 { '+' } else { '-' };
            format!(
                "{{ unsigned __int128 left = ((unsigned __int128){} << 64) | {}; \
                 unsigned __int128 right = ((unsigned __int128){} << 64) | {}; \
                 unsigned __int128 answer = left {operator} right; \
                 {} = (uint64_t)answer; {} = (uint64_t)(answer >> 64); }}",
                self::register(instruction, 3)?,
                self::register(instruction, 2)?,
                self::register(instruction, 5)?,
                self::register(instruction, 4)?,
                self::register(instruction, 0)?,
                self::register(instruction, 1)?
            )
        }
        Opcode::XaddBrIfXneq32I32 | Opcode::XaddBrIfXneq64I32 => {
            let at = self::row_width(opcode)?;
            let held = self::register(instruction, 0)?;
            let by =
                self::constant(i64::from(instruction.step).cast_unsigned());
            let bound = self::constant(self::immediate(instruction));
            format!(
                "{held} = {}; if ({} != {}) goto {STEP}{};",
                self::narrowed(at, &format!("({held} + {by})")),
                self::narrowed(at, &held),
                self::narrowed(at, &bound),
                self::landing(writing, instruction)?
            )
        }
        Opcode::Xacc32U32
        | Opcode::Xacc64U32
        | Opcode::Xand32U32
        | Opcode::Xand64U32 => {
            let at = self::row_width(opcode)?;
            let held = self::register(instruction, 0)?;
            let operator =
                if matches!(opcode, Opcode::Xacc32U32 | Opcode::Xacc64U32) {
                    '+'
                } else {
                    '&'
                };
            format!(
                "{held} = {};",
                self::narrowed(
                    at,
                    &format!(
                        "({held} {operator} {})",
                        self::constant(self::immediate(instruction))
                    )
                )
            )
        }
        Opcode::MemoryCopy | Opcode::MemoryMove => {
            let copier = if opcode == Opcode::MemoryCopy {
                "memcpy"
            } else {
                "memmove"
            };
            format!(
                "{copier}(memory + {}, memory + {}, (size_t){});",
                self::register(instruction, 0)?,
                self::register(instruction, 1)?,
                self::register(instruction, 2)?
            )
        }
        Opcode::MemorySet => format!(
            "memset(memory + {}, (int)(uint8_t){}, (size_t){});",
            self::register(instruction, 0)?,
            self::register(instruction, 1)?,
            self::register(instruction, 2)?
        ),
        Opcode::MemoryCompare => format!(
            "{{ int ordered = memcmp(memory + {}, memory + {}, (size_t){}); \
             {} = ordered < 0 ? UINT64_MAX : (uint64_t)(ordered > 0); }}",
            self::register(instruction, 1)?,
            self::register(instruction, 2)?,
            self::register(instruction, 3)?,
            self::register(instruction, 0)?
        ),
        Opcode::MemoryCopy8 | Opcode::MemoryCopy64 => {
            let bytes = if opcode == Opcode::MemoryCopy8 { 8 } else { 64 };
            format!(
                "memmove(memory + {}, memory + {}, {bytes}u);",
                self::register(instruction, 0)?,
                self::register(instruction, 1)?
            )
        }
        _ => self::unspelled(instruction)?,
    })
}

/// Stops the translation at a row this writer holds no C spelling for.
fn unspelled<T>(instruction: &Instruction) -> Result<T> {
    bail!(
        Unsupported,
        "{:?} at {} carries no C spelling here, so record {} stays PolyASM IR",
        instruction.opcode,
        instruction.pc,
        instruction.function
    )
}

/// Answers the C spelling of one register operand of `instruction`, in the
/// file its slot names.
fn register(instruction: &Instruction, slot: usize) -> Result<String> {
    let Some(named) = instruction.regs.get(slot).copied().flatten() else {
        bail!(
            InvalidData,
            "{:?} at {} names no register in slot {slot}",
            instruction.opcode,
            instruction.pc
        )
    };
    let file = match instruction.opcode.banks().0.get(slot).copied().flatten() {
        Some(Bank::Integer) => INTEGER_FILE,
        Some(Bank::Float) => FLOAT_FILE,
        Some(Bank::Vector) | None => return self::unspelled(instruction),
    };
    Ok(format!("{file}[{}]", named.number()))
}

/// Answers one constant as the C literal of its whole bits.
fn constant(bits: u64) -> String {
    format!("UINT64_C({bits:#x})")
}

/// Answers the low sixty-four bits of one wide number, two's complement.
fn low_bits(value: i128) -> u64 {
    let [a, b, c, d, e, f, g, h, ..] = value.to_le_bytes();
    u64::from_le_bytes([a, b, c, d, e, f, g, h])
}

/// Answers the immediate one row compares or combines with, filled to the
/// register's width the way the registry states for the row.
fn immediate(instruction: &Instruction) -> u64 {
    let signed =
        matches!(instruction.opcode.immediate(), Some(Immediate::Signed));
    match instruction.opcode.operand_layout() {
        OperandLayout::RegisterImmediate8Target => {
            let [byte, ..] = instruction.aux.to_le_bytes();
            if signed {
                i64::from(byte.cast_signed()).cast_unsigned()
            } else {
                u64::from(byte)
            }
        }
        OperandLayout::TwoRegistersU8 | OperandLayout::TwoRegistersI8 => {
            let [byte, ..] = instruction.immediate.to_le_bytes();
            if signed {
                i64::from(byte.cast_signed()).cast_unsigned()
            } else {
                u64::from(byte)
            }
        }
        _ => {
            if signed {
                i64::from(instruction.aux.cast_signed()).cast_unsigned()
            } else {
                u64::from(instruction.aux)
            }
        }
    }
}

/// Answers the width one scalar integer row reads its operands at.
fn row_width(opcode: Opcode) -> Result<Width> {
    let Some(at) = width(opcode) else {
        bail!(
            InvalidData,
            "{opcode:?} states no width to read its operands at"
        )
    };
    Ok(at)
}

/// Answers the bits of one value a row of `at` reads, as an unsigned C value.
fn narrowed(at: Width, value: &str) -> String {
    match at {
        Width::Sixteen => format!("(uint16_t){value}"),
        Width::Low => format!("(uint32_t){value}"),
        Width::Whole => format!("(uint64_t){value}"),
    }
}

/// Answers the bits of one value a row of `at` reads, as a signed C value.
fn signed(at: Width, value: &str) -> String {
    match at {
        Width::Sixteen => format!("(int16_t)(uint16_t){value}"),
        Width::Low => format!("(int32_t)(uint32_t){value}"),
        Width::Whole => format!("(int64_t){value}"),
    }
}

/// Answers the register one extension of the low `bits` of `value` leaves.
fn extended(bits: u32, signed: bool, value: &str) -> Result<String> {
    Ok(match (bits, signed) {
        (8, false) => format!("(uint64_t)(uint8_t){value}"),
        (16, false) => format!("(uint64_t)(uint16_t){value}"),
        (32, false) => format!("(uint64_t)(uint32_t){value}"),
        (64, _) => format!("(uint64_t){value}"),
        (8, true) => format!("(uint64_t)(int64_t)(int8_t)(uint8_t){value}"),
        (16, true) => format!("(uint64_t)(int64_t)(int16_t)(uint16_t){value}"),
        (32, true) => format!("(uint64_t)(int64_t)(int32_t)(uint32_t){value}"),
        _ => bail!(InvalidData, "an extension reads {bits} bits"),
    })
}

/// Answers a value of `bytes` read or written in `order`, in the host's own
/// little-endian order.
fn ordered(order: Option<ByteOrder>, bytes: u8, value: &str) -> Result<String> {
    Ok(match (order, bytes) {
        (None | Some(ByteOrder::Little), _) | (_, 1) => String::from(value),
        (Some(ByteOrder::Big), 2) => {
            format!("(uint64_t)__builtin_bswap16((uint16_t){value})")
        }
        (Some(ByteOrder::Big), 4) => {
            format!("(uint64_t)__builtin_bswap32((uint32_t){value})")
        }
        (Some(ByteOrder::Big), 8) => format!("__builtin_bswap64({value})"),
        (Some(ByteOrder::Big), _) => {
            bail!(InvalidData, "a big-endian access spans {bytes} bytes")
        }
    })
}

/// Answers the step one transfer of `instruction` lands on, record-local.
fn landing(writing: &Writing<'_>, instruction: &Instruction) -> Result<u32> {
    let Some(target) = instruction.target_index else {
        bail!(
            InvalidData,
            "the transfer at {} lands nowhere",
            instruction.pc
        )
    };
    let Some(local) = target.checked_sub(writing.first) else {
        bail!(
            InvalidData,
            "the transfer at {} lands outside its own record",
            instruction.pc
        )
    };
    Ok(local)
}

/// Answers the record one call of `instruction` enters.
fn callee(writing: &Writing<'_>, instruction: &Instruction) -> Result<u32> {
    let Some(entered) = instruction
        .target_index
        .and_then(|target| writing.program.at(target))
    else {
        bail!(
            InvalidData,
            "the call at {} enters no record",
            instruction.pc
        )
    };
    Ok(entered.function)
}

/// Answers the statement one frame save or restore is: the callee-saved bank
/// moved through the slots below the frame base, and the stack pointer moved
/// by the frame's extent.
fn framed(instruction: &Instruction) -> Result<String> {
    let pointer = format!("{INTEGER_FILE}[{}]", STACK_POINTER.number());
    let Ok(extent) = u32::try_from(instruction.immediate) else {
        bail!(
            InvalidData,
            "the frame at {} names an extent of {} bytes",
            instruction.pc,
            instruction.immediate
        )
    };
    let mut moves = String::from("{");
    let saving = instruction.opcode == Opcode::PushFrameSave;
    if !saving {
        let _ = write!(moves, " {pointer} += UINT64_C({extent});");
    }
    let mut ordinal = 0_u32;
    for bit in 0..u32::BITS {
        if instruction.aux & (1_u32 << bit) == 0 {
            continue;
        }
        let Some(register) = saved::named(bit) else {
            bail!(
                InvalidData,
                "the frame at {} preserves bit {bit}, which names no register",
                instruction.pc
            )
        };
        let Some(displacement) = saved::slot(ordinal) else {
            bail!(
                InvalidData,
                "the frame at {} preserves more registers than its slots reach",
                instruction.pc
            )
        };
        let at =
            format!("{pointer} - UINT64_C({})", displacement.unsigned_abs());
        let held = format!("{INTEGER_FILE}[{}]", register.number());
        if saving {
            let _ = write!(moves, " polyasm_store(memory, {at}, 8u, {held});");
        } else {
            let _ = write!(moves, " {held} = polyasm_load(memory, {at}, 8u);");
        }
        ordinal = ordinal.wrapping_add(1);
    }
    if saving {
        let _ = write!(moves, " {pointer} -= UINT64_C({extent});");
    }
    moves.push_str(" }");
    Ok(moves)
}

/// One scalar integer operation, read at the width the row carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Arithmetic {
    /// `left + right`.
    Add,
    /// `left - right`.
    Subtract,
    /// `left * right`.
    Multiply,
    /// `left & right`.
    And,
    /// `left | right`.
    Or,
    /// `left ^ right`.
    Xor,
    /// `left << right`.
    ShiftLeft,
    /// `left >> right`, filling with the sign.
    ShiftSigned,
    /// `left >> right`, filling with zero.
    ShiftUnsigned,
    /// `left` rotated left by `right`.
    RotateLeft,
    /// `left` rotated right by `right`.
    RotateRight,
    /// The lesser, read as signed.
    MinSigned,
    /// The lesser, read as unsigned.
    MinUnsigned,
    /// The greater, read as signed.
    MaxSigned,
    /// The greater, read as unsigned.
    MaxUnsigned,
    /// `left / right`, read as signed.
    DivideSigned,
    /// `left / right`, read as unsigned.
    DivideUnsigned,
    /// `left % right`, read as signed.
    RemainderSigned,
    /// `left % right`, read as unsigned.
    RemainderUnsigned,
    /// The high half of the whole product, read as signed.
    HighSigned,
    /// The high half of the whole product, read as unsigned.
    HighUnsigned,
    /// One comparison, answering one or zero.
    Compare(Compare),
    /// `-value`.
    Negate,
    /// `~value`.
    Not,
    /// The trailing zero bits.
    TrailingZeros,
    /// The leading zero bits.
    LeadingZeros,
    /// The one bits.
    Ones,
    /// The magnitude, read as signed.
    Absolute,
    /// The bytes in the other order.
    Swap,
}

/// One comparison of two operands.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Compare {
    /// The operands are equal.
    Equal,
    /// The operands differ.
    NotEqual,
    /// The left is below the right, read as signed.
    LessSigned,
    /// The left is at most the right, read as signed.
    LessOrEqualSigned,
    /// The left is above the right, read as signed.
    GreaterSigned,
    /// The left is at least the right, read as signed.
    GreaterOrEqualSigned,
    /// The left is below the right, read as unsigned.
    LessUnsigned,
    /// The left is at most the right, read as unsigned.
    LessOrEqualUnsigned,
    /// The left is above the right, read as unsigned.
    GreaterUnsigned,
    /// The left is at least the right, read as unsigned.
    GreaterOrEqualUnsigned,
}

/// Answers the comparison one branch row performs before it lands.
const fn branch(opcode: Opcode) -> Option<Compare> {
    Some(match opcode {
        Opcode::BrIfXeq32
        | Opcode::BrIfXeq64
        | Opcode::BrIfXeq32I8
        | Opcode::BrIfXeq32I32
        | Opcode::BrIfXeq64I8
        | Opcode::BrIfXeq64I32 => Compare::Equal,
        Opcode::BrIfXneq32
        | Opcode::BrIfXneq64
        | Opcode::BrIfXneq32I8
        | Opcode::BrIfXneq32I32
        | Opcode::BrIfXneq64I8
        | Opcode::BrIfXneq64I32 => Compare::NotEqual,
        Opcode::BrIfXslt32
        | Opcode::BrIfXslt64
        | Opcode::BrIfXslt32I8
        | Opcode::BrIfXslt32I32
        | Opcode::BrIfXslt64I8
        | Opcode::BrIfXslt64I32 => Compare::LessSigned,
        Opcode::BrIfXslteq32
        | Opcode::BrIfXslteq64
        | Opcode::BrIfXslteq32I8
        | Opcode::BrIfXslteq32I32
        | Opcode::BrIfXslteq64I8
        | Opcode::BrIfXslteq64I32 => Compare::LessOrEqualSigned,
        Opcode::BrIfXsgt32
        | Opcode::BrIfXsgt64
        | Opcode::BrIfXsgt32I8
        | Opcode::BrIfXsgt32I32
        | Opcode::BrIfXsgt64I8
        | Opcode::BrIfXsgt64I32 => Compare::GreaterSigned,
        Opcode::BrIfXsgteq32
        | Opcode::BrIfXsgteq64
        | Opcode::BrIfXsgteq32I8
        | Opcode::BrIfXsgteq32I32
        | Opcode::BrIfXsgteq64I8
        | Opcode::BrIfXsgteq64I32 => Compare::GreaterOrEqualSigned,
        Opcode::BrIfXult32
        | Opcode::BrIfXult64
        | Opcode::BrIfXult32U8
        | Opcode::BrIfXult32U32
        | Opcode::BrIfXult64U8
        | Opcode::BrIfXult64U32 => Compare::LessUnsigned,
        Opcode::BrIfXulteq32
        | Opcode::BrIfXulteq64
        | Opcode::BrIfXulteq32U8
        | Opcode::BrIfXulteq32U32
        | Opcode::BrIfXulteq64U8
        | Opcode::BrIfXulteq64U32 => Compare::LessOrEqualUnsigned,
        Opcode::BrIfXugt32
        | Opcode::BrIfXugt64
        | Opcode::BrIfXugt32U8
        | Opcode::BrIfXugt32U32
        | Opcode::BrIfXugt64U8
        | Opcode::BrIfXugt64U32 => Compare::GreaterUnsigned,
        Opcode::BrIfXugteq32
        | Opcode::BrIfXugteq64
        | Opcode::BrIfXugteq32U8
        | Opcode::BrIfXugteq32U32
        | Opcode::BrIfXugteq64U8
        | Opcode::BrIfXugteq64U32 => Compare::GreaterOrEqualUnsigned,
        _ => return None,
    })
}

/// Answers the scalar integer operation one row performs.
const fn arithmetic(opcode: Opcode) -> Option<Arithmetic> {
    Some(match opcode {
        Opcode::Xadd32
        | Opcode::Xadd32U8
        | Opcode::Xadd32U32
        | Opcode::Xadd64
        | Opcode::Xadd64U8
        | Opcode::Xadd64U32 => Arithmetic::Add,
        Opcode::Xsub32
        | Opcode::Xsub32U8
        | Opcode::Xsub32U32
        | Opcode::Xsub64
        | Opcode::Xsub64U8
        | Opcode::Xsub64U32 => Arithmetic::Subtract,
        Opcode::XMul32
        | Opcode::Xmul32S8
        | Opcode::Xmul32S32
        | Opcode::XMul64
        | Opcode::Xmul64S8
        | Opcode::Xmul64S32 => Arithmetic::Multiply,
        Opcode::XBand32
        | Opcode::Xband32S8
        | Opcode::Xband32S32
        | Opcode::XBand64
        | Opcode::Xband64S8
        | Opcode::Xband64S32 => Arithmetic::And,
        Opcode::XBor32
        | Opcode::Xbor32S8
        | Opcode::Xbor32S32
        | Opcode::XBor64
        | Opcode::Xbor64S8
        | Opcode::Xbor64S32 => Arithmetic::Or,
        Opcode::XBxor32
        | Opcode::Xbxor32S8
        | Opcode::Xbxor32S32
        | Opcode::XBxor64
        | Opcode::Xbxor64S8
        | Opcode::Xbxor64S32 => Arithmetic::Xor,
        Opcode::Xshl32
        | Opcode::Xshl32U6
        | Opcode::Xshl64
        | Opcode::Xshl64U6 => Arithmetic::ShiftLeft,
        Opcode::Xshr32S
        | Opcode::Xshr32SU6
        | Opcode::Xshr64S
        | Opcode::Xshr64SU6 => Arithmetic::ShiftSigned,
        Opcode::Xshr32U
        | Opcode::Xshr32UU6
        | Opcode::Xshr64U
        | Opcode::Xshr64UU6 => Arithmetic::ShiftUnsigned,
        Opcode::Xrotl32 | Opcode::Xrotl64 => Arithmetic::RotateLeft,
        Opcode::Xrotr32 | Opcode::Xrotr64 => Arithmetic::RotateRight,
        Opcode::Xmin32S | Opcode::Xmin64S => Arithmetic::MinSigned,
        Opcode::Xmin32U | Opcode::Xmin64U => Arithmetic::MinUnsigned,
        Opcode::Xmax32S | Opcode::Xmax64S => Arithmetic::MaxSigned,
        Opcode::Xmax32U | Opcode::Xmax64U => Arithmetic::MaxUnsigned,
        Opcode::XDiv32S | Opcode::XDiv64S => Arithmetic::DivideSigned,
        Opcode::XDiv32U | Opcode::XDiv64U => Arithmetic::DivideUnsigned,
        Opcode::XRem32S | Opcode::XRem64S => Arithmetic::RemainderSigned,
        Opcode::XRem32U | Opcode::XRem64U => Arithmetic::RemainderUnsigned,
        Opcode::XMulHi64S => Arithmetic::HighSigned,
        Opcode::XMulHi64U => Arithmetic::HighUnsigned,
        Opcode::Xeq32 | Opcode::Xeq64 => Arithmetic::Compare(Compare::Equal),
        Opcode::Xneq32 | Opcode::Xneq64 => {
            Arithmetic::Compare(Compare::NotEqual)
        }
        Opcode::Xslt32 | Opcode::Xslt64 => {
            Arithmetic::Compare(Compare::LessSigned)
        }
        Opcode::Xslteq32 | Opcode::Xslteq64 => {
            Arithmetic::Compare(Compare::LessOrEqualSigned)
        }
        Opcode::Xsgt32 | Opcode::Xsgt64 => {
            Arithmetic::Compare(Compare::GreaterSigned)
        }
        Opcode::Xsgteq32 | Opcode::Xsgteq64 => {
            Arithmetic::Compare(Compare::GreaterOrEqualSigned)
        }
        Opcode::Xult32 | Opcode::Xult64 => {
            Arithmetic::Compare(Compare::LessUnsigned)
        }
        Opcode::Xulteq32 | Opcode::Xulteq64 => {
            Arithmetic::Compare(Compare::LessOrEqualUnsigned)
        }
        Opcode::Xugt32 | Opcode::Xugt64 => {
            Arithmetic::Compare(Compare::GreaterUnsigned)
        }
        Opcode::Xugteq32 | Opcode::Xugteq64 => {
            Arithmetic::Compare(Compare::GreaterOrEqualUnsigned)
        }
        Opcode::Xneg32 | Opcode::Xneg64 => Arithmetic::Negate,
        Opcode::XBnot32 | Opcode::XBnot64 => Arithmetic::Not,
        Opcode::Xctz32 | Opcode::Xctz64 => Arithmetic::TrailingZeros,
        Opcode::Xclz32 | Opcode::Xclz64 => Arithmetic::LeadingZeros,
        Opcode::Xpopcnt32 | Opcode::Xpopcnt64 => Arithmetic::Ones,
        Opcode::XAbs32 | Opcode::XAbs64 => Arithmetic::Absolute,
        Opcode::Bswap16 | Opcode::Bswap32 | Opcode::Bswap64 => Arithmetic::Swap,
        _ => return None,
    })
}

/// Answers one comparison of two C values at `at`, as a C condition.
fn compared(compare: Compare, at: Width, left: &str, right: &str) -> String {
    let (operator, read_signed) = match compare {
        Compare::Equal => ("==", false),
        Compare::NotEqual => ("!=", false),
        Compare::LessSigned => ("<", true),
        Compare::LessOrEqualSigned => ("<=", true),
        Compare::GreaterSigned => (">", true),
        Compare::GreaterOrEqualSigned => (">=", true),
        Compare::LessUnsigned => ("<", false),
        Compare::LessOrEqualUnsigned => ("<=", false),
        Compare::GreaterUnsigned => (">", false),
        Compare::GreaterOrEqualUnsigned => (">=", false),
    };
    if read_signed {
        format!(
            "{} {operator} {}",
            self::signed(at, left),
            self::signed(at, right)
        )
    } else {
        format!(
            "{} {operator} {}",
            self::narrowed(at, left),
            self::narrowed(at, right)
        )
    }
}

/// Answers the statement one scalar integer row is.
fn arithmetic_statement(
    instruction: &Instruction,
    arithmetic: Arithmetic,
    stop: &str,
) -> Result<String> {
    let opcode = instruction.opcode;
    let at = self::row_width(opcode)?;
    let into = self::register(instruction, 0)?;
    let left = self::register(instruction, 1)?;
    let right = match opcode.operand_layout() {
        OperandLayout::PackedRegisters => self::register(instruction, 2)?,
        OperandLayout::PackedU6 => self::constant(u64::from(instruction.aux)),
        OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersI8
        | OperandLayout::TwoRegistersU32 => {
            self::constant(self::immediate(instruction))
        }
        _ => String::new(),
    };
    let bits = match at {
        Width::Sixteen => 16_u32,
        Width::Low => 32,
        Width::Whole => 64,
    };
    let count = format!("({right} & {}u)", bits - 1);
    let (unsigned_left, unsigned_right) =
        (self::narrowed(at, &left), self::narrowed(at, &right));
    let (signed_left, signed_right) =
        (self::signed(at, &left), self::signed(at, &right));
    let mut guard = String::new();
    let computed = match arithmetic {
        Arithmetic::Add => format!("{unsigned_left} + {unsigned_right}"),
        Arithmetic::Subtract => format!("{unsigned_left} - {unsigned_right}"),
        Arithmetic::Multiply => format!("{unsigned_left} * {unsigned_right}"),
        Arithmetic::And => format!("{unsigned_left} & {unsigned_right}"),
        Arithmetic::Or => format!("{unsigned_left} | {unsigned_right}"),
        Arithmetic::Xor => format!("{unsigned_left} ^ {unsigned_right}"),
        Arithmetic::ShiftLeft => format!("{unsigned_left} << {count}"),
        Arithmetic::ShiftSigned => format!("{signed_left} >> {count}"),
        Arithmetic::ShiftUnsigned => format!("{unsigned_left} >> {count}"),
        Arithmetic::RotateLeft => {
            format!("polyasm_rotl{bits}({left}, {right})")
        }
        Arithmetic::RotateRight => {
            format!("polyasm_rotr{bits}({left}, {right})")
        }
        Arithmetic::MinSigned => format!(
            "{signed_left} < {signed_right} ? {unsigned_left} : {unsigned_right}"
        ),
        Arithmetic::MinUnsigned => format!(
            "{unsigned_left} < {unsigned_right} ? {unsigned_left} : {unsigned_right}"
        ),
        Arithmetic::MaxSigned => format!(
            "{signed_left} > {signed_right} ? {unsigned_left} : {unsigned_right}"
        ),
        Arithmetic::MaxUnsigned => format!(
            "{unsigned_left} > {unsigned_right} ? {unsigned_left} : {unsigned_right}"
        ),
        Arithmetic::DivideSigned
        | Arithmetic::DivideUnsigned
        | Arithmetic::RemainderSigned
        | Arithmetic::RemainderUnsigned => {
            guard = format!("if ({unsigned_right} == 0u) {stop} ");
            match arithmetic {
                Arithmetic::DivideSigned => {
                    format!("polyasm_div{bits}s({left}, {right})")
                }
                Arithmetic::RemainderSigned => {
                    format!("polyasm_rem{bits}s({left}, {right})")
                }
                Arithmetic::DivideUnsigned => {
                    format!("{unsigned_left} / {unsigned_right}")
                }
                _ => format!("{unsigned_left} % {unsigned_right}"),
            }
        }
        Arithmetic::HighSigned => format!(
            "(uint64_t)(((__int128)(int64_t){left} * (__int128)(int64_t){right}) >> 64)"
        ),
        Arithmetic::HighUnsigned => {
            format!("(uint64_t)(((unsigned __int128){left} * {right}) >> 64)")
        }
        Arithmetic::Compare(compare) => format!(
            "(uint64_t)({})",
            self::compared(compare, at, &left, &right)
        ),
        Arithmetic::Negate => format!("0u - {unsigned_left}"),
        Arithmetic::Not => format!("~{unsigned_left}"),
        Arithmetic::TrailingZeros => format!("polyasm_ctz{bits}({left})"),
        Arithmetic::LeadingZeros => format!("polyasm_clz{bits}({left})"),
        Arithmetic::Ones => match at {
            Width::Whole => format!("(uint64_t)__builtin_popcountll({left})"),
            _ => format!("(uint64_t)__builtin_popcount({unsigned_left})"),
        },
        Arithmetic::Absolute => format!(
            "{signed_left} < 0 ? 0u - {unsigned_left} : {unsigned_left}"
        ),
        Arithmetic::Swap => format!("__builtin_bswap{bits}({unsigned_left})"),
    };
    Ok(format!(
        "{guard}{into} = {};",
        self::narrowed(at, &format!("({computed})"))
    ))
}

/// Answers the statement one conversion between the integer and floating
/// files is.
fn conversion(
    instruction: &Instruction,
    conversion: Conversion,
    stop: &str,
) -> Result<String> {
    let into = self::register(instruction, 0)?;
    let from = self::register(instruction, 1)?;
    Ok(match conversion {
        Conversion::ToFloat {
            source,
            signed,
            destination,
        } => {
            let read = if signed {
                self::signed(source, &from)
            } else {
                self::narrowed(source, &from)
            };
            match destination {
                Width::Whole => {
                    format!("{into} = polyasm_b64((double){read});")
                }
                _ => format!("{into} = polyasm_b32((float){read});"),
            }
        }
        Conversion::ToInteger {
            source,
            destination,
            signed,
            out_of_range,
        } => {
            let Some((low, high)) = conversion.range() else {
                return self::unspelled(instruction);
            };
            let value = match source {
                Width::Whole => format!("polyasm_f64({from})"),
                _ => format!("(double)polyasm_f32({from})"),
            };
            let kind = match (destination, signed) {
                (Width::Whole, true) => "int64_t",
                (Width::Whole, false) => "uint64_t",
                (_, true) => "int32_t",
                (_, false) => "uint32_t",
            };
            let placed = self::narrowed(destination, &format!("({kind})held"));
            let (least, most) = (
                self::narrowed(
                    destination,
                    &self::constant(self::low_bits(low)),
                ),
                self::narrowed(
                    destination,
                    &self::constant(self::low_bits(high)),
                ),
            );
            let (low, high) =
                (format!("{low}.0"), format!("{}.0", high.saturating_add(1)));
            match out_of_range {
                OutOfRange::Clamps => format!(
                    "{{ double held = trunc({value}); {into} = held != held ? 0u : \
                     held < {low} ? {least} : held >= {high} ? {most} : {placed}; }}"
                ),
                OutOfRange::Stops => format!(
                    "{{ double held = trunc({value}); if (!(held >= {low} && held < \
                     {high})) {stop} {into} = {placed}; }}"
                ),
            }
        }
    })
}

/// One floating operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Float {
    /// A binary operation spelled as a C operator.
    Operator(char),
    /// A binary operation spelled as a C function of doubles.
    Binary(&'static str),
    /// A unary operation spelled as a C function of doubles.
    Unary(&'static str),
    /// The sign bit flipped.
    Negate,
    /// The sign bit cleared.
    Absolute,
    /// One comparison, answering one or zero in the integer file.
    Compare(&'static str),
    /// A wider or narrower precision.
    Precision,
}

/// Answers the floating operation one row performs.
const fn float(opcode: Opcode) -> Option<Float> {
    Some(match opcode {
        Opcode::Fadd32 | Opcode::Fadd64 => Float::Operator('+'),
        Opcode::Fsub32 | Opcode::Fsub64 => Float::Operator('-'),
        Opcode::Fmul32 | Opcode::Fmul64 => Float::Operator('*'),
        Opcode::Fdiv32 | Opcode::Fdiv64 => Float::Operator('/'),
        Opcode::Fmaximum32 | Opcode::Fmaximum64 => {
            Float::Binary("polyasm_maximum")
        }
        Opcode::Fminimum32 | Opcode::Fminimum64 => {
            Float::Binary("polyasm_minimum")
        }
        Opcode::FCopySign32 | Opcode::FCopySign64 => Float::Binary("copysign"),
        Opcode::Fpow32 | Opcode::Fpow64 => Float::Binary("pow"),
        Opcode::Ftrunc32 | Opcode::Ftrunc64 => Float::Unary("trunc"),
        Opcode::Ffloor32 | Opcode::Ffloor64 => Float::Unary("floor"),
        Opcode::Fceil32 | Opcode::Fceil64 => Float::Unary("ceil"),
        Opcode::Fnearest32 | Opcode::Fnearest64 => Float::Unary("nearbyint"),
        Opcode::Fround32 | Opcode::Fround64 => Float::Unary("round"),
        Opcode::Fsqrt32 | Opcode::Fsqrt64 => Float::Unary("sqrt"),
        Opcode::Fexp32 | Opcode::Fexp64 => Float::Unary("exp"),
        Opcode::Flog32 | Opcode::Flog64 => Float::Unary("log"),
        Opcode::Fsin32 | Opcode::Fsin64 => Float::Unary("sin"),
        Opcode::Fcos32 | Opcode::Fcos64 => Float::Unary("cos"),
        Opcode::Ftanh32 | Opcode::Ftanh64 => Float::Unary("tanh"),
        Opcode::Ferf32 | Opcode::Ferf64 => Float::Unary("erf"),
        Opcode::Fneg32 | Opcode::Fneg64 => Float::Negate,
        Opcode::Fabs32 | Opcode::Fabs64 => Float::Absolute,
        Opcode::Feq32 | Opcode::Feq64 => Float::Compare("=="),
        Opcode::Fneq32 | Opcode::Fneq64 => Float::Compare("<>"),
        Opcode::Flt32 | Opcode::Flt64 => Float::Compare("<"),
        Opcode::Flteq32 | Opcode::Flteq64 => Float::Compare("<="),
        Opcode::F32FromF64 | Opcode::F64FromF32 => Float::Precision,
        _ => return None,
    })
}

/// Answers whether one floating row reads single precision.
const fn single(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Fadd32
            | Opcode::Fsub32
            | Opcode::Fmul32
            | Opcode::Fdiv32
            | Opcode::Fmaximum32
            | Opcode::Fminimum32
            | Opcode::FCopySign32
            | Opcode::Fpow32
            | Opcode::Ftrunc32
            | Opcode::Ffloor32
            | Opcode::Fceil32
            | Opcode::Fnearest32
            | Opcode::Fround32
            | Opcode::Fsqrt32
            | Opcode::Fexp32
            | Opcode::Flog32
            | Opcode::Fsin32
            | Opcode::Fcos32
            | Opcode::Ftanh32
            | Opcode::Ferf32
            | Opcode::Fneg32
            | Opcode::Fabs32
            | Opcode::Feq32
            | Opcode::Fneq32
            | Opcode::Flt32
            | Opcode::Flteq32
            | Opcode::F64FromF32
    )
}

/// Answers the statement one floating row is.
fn float_statement(instruction: &Instruction, float: Float) -> Result<String> {
    let opcode = instruction.opcode;
    let into = self::register(instruction, 0)?;
    let from = self::register(instruction, 1)?;
    let narrow = self::single(opcode);
    let read = |held: &str| {
        if narrow {
            format!("(double)polyasm_f32({held})")
        } else {
            format!("polyasm_f64({held})")
        }
    };
    let written = |value: &str| {
        if narrow {
            format!("polyasm_b32((float)({value}))")
        } else {
            format!("polyasm_b64({value})")
        }
    };
    Ok(match float {
        Float::Operator(operator) => {
            let right = self::register(instruction, 2)?;
            if narrow {
                format!(
                    "{into} = polyasm_b32(polyasm_f32({from}) {operator} \
                     polyasm_f32({right}));"
                )
            } else {
                format!(
                    "{into} = polyasm_b64(polyasm_f64({from}) {operator} \
                     polyasm_f64({right}));"
                )
            }
        }
        Float::Binary(function) => {
            let right = self::register(instruction, 2)?;
            format!(
                "{into} = {};",
                written(&format!(
                    "{function}({}, {})",
                    read(&from),
                    read(&right)
                ))
            )
        }
        Float::Unary(function) => {
            format!(
                "{into} = {};",
                written(&format!("{function}({})", read(&from)))
            )
        }
        Float::Negate => {
            let sign = if narrow {
                "UINT64_C(0x80000000)"
            } else {
                "UINT64_C(0x8000000000000000)"
            };
            format!(
                "{into} = {} ^ {sign};",
                self::narrowed(
                    if narrow { Width::Low } else { Width::Whole },
                    &from
                )
            )
        }
        Float::Absolute => {
            let magnitude = if narrow {
                "UINT64_C(0x7fffffff)"
            } else {
                "UINT64_C(0x7fffffffffffffff)"
            };
            format!("{into} = {from} & {magnitude};")
        }
        Float::Compare(operator) => {
            let right = self::register(instruction, 2)?;
            let (left, right) = (read(&from), read(&right));
            if operator == "<>" {
                format!(
                    "{into} = (uint64_t)({left} < {right} || {left} > {right});"
                )
            } else {
                format!("{into} = (uint64_t)({left} {operator} {right});")
            }
        }
        Float::Precision => {
            if opcode == Opcode::F32FromF64 {
                format!("{into} = polyasm_b32((float)polyasm_f64({from}));")
            } else {
                format!("{into} = polyasm_b64((double)polyasm_f32({from}));")
            }
        }
    })
}
