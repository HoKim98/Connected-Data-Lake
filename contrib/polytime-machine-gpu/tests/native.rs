//! Independent execution of the emitted PTX subset, plus NVIDIA assembly.
//!
//! This fixture models PTX instructions, never PolyASM instructions. It is
//! not a CUDA driver and does not claim physical device execution.

use polyasm_format::{
    bank::{FloatFile, IntegerFile},
    operands::{OpCode, carried},
    register::{Banked, Register},
    spill::Slot,
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_gpu::{GpuMachineOptions, NativeMachine, Selected};
use std::{collections::BTreeMap, fs, process::Command};

const BYTES: usize = 1 << 20;

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn options() -> GpuMachineOptions {
    GpuMachineOptions {
        divergent_branches: true,
        frame_bytes: 256,
        module_prefix: "native".into(),
        scope: "gpu".into(),
        target: "sm_70".into(),
        threads: 32,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum NativeRegister {
    Guest(Register),
    Float32(u8),
    Float64(u8),
    Address,
    Base,
    Bits,
    Return,
    Stack,
    Word,
}

fn register(text: &str) -> NativeRegister {
    match text {
        "%addr" => NativeRegister::Address,
        "%base" => NativeRegister::Base,
        "%bits" => NativeRegister::Bits,
        "%answer" | "answer" => NativeRegister::Return,
        "%sp" => NativeRegister::Stack,
        "%word" => NativeRegister::Word,
        name if name.starts_with("%fd") => {
            NativeRegister::Float64(name[3..].parse().unwrap())
        }
        name if name.starts_with("%f") => {
            NativeRegister::Float32(name[2..].parse().unwrap())
        }
        name => NativeRegister::Guest(
            Register::named(
                name.strip_prefix("%r")
                    .expect("PTX register prefix")
                    .parse()
                    .expect("register number"),
            )
            .expect("declared register"),
        ),
    }
}

#[derive(Clone, Copy)]
enum Value {
    Immediate(u64),
    Register(NativeRegister),
}

fn value(text: &str) -> Value {
    if text.starts_with('%') {
        return Value::Register(register(text));
    }
    let number = match text.strip_prefix("0x") {
        Some(hex) => {
            u64::from_str_radix(hex, 16).expect("hexadecimal immediate")
        }
        None if text.starts_with('-') => {
            text.parse::<i64>().expect("signed immediate") as u64
        }
        None => text.parse::<u64>().expect("unsigned immediate"),
    };
    Value::Immediate(number)
}

#[derive(Clone)]
enum Instruction {
    StateRead {
        into: NativeRegister,
        offset: usize,
    },
    StateWrite {
        from: Value,
        offset: usize,
    },
    Add {
        into: NativeRegister,
        lhs: Value,
        rhs: Value,
        mask: u64,
    },
    Branch {
        predicate: usize,
        target: u32,
    },
    Call {
        record: u32,
    },
    Copy {
        into: NativeRegister,
        from: Value,
        mask: u64,
    },
    Equal {
        predicate: usize,
        lhs: Value,
        rhs: Value,
    },
    Join {
        into: NativeRegister,
        low: Value,
        high: Value,
    },
    Label {
        target: u32,
    },
    Load {
        into: NativeRegister,
        address: Value,
        bytes: usize,
        signed: bool,
    },
    SignExtend32 {
        into: NativeRegister,
        from: Value,
    },
    Permute {
        into: NativeRegister,
        lhs: Value,
        rhs: Value,
        control: u16,
    },
    Read {
        into: NativeRegister,
        slot: usize,
    },
    Return,
    Split {
        low: NativeRegister,
        high: NativeRegister,
        from: Value,
    },
    Store {
        address: Value,
        from: Value,
        bytes: usize,
    },
    Sub {
        into: NativeRegister,
        lhs: Value,
        rhs: Value,
    },
    TrapUnless {
        slot: usize,
    },
    Valid {
        slot: usize,
        defined: bool,
    },
    Write {
        slot: usize,
        from: Value,
    },
}

fn parse(text: &str) -> Vec<Instruction> {
    let mut instructions = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty()
            || line.starts_with('.')
            || matches!(line, ")" | ")\n" | "{" | "}")
            || line.starts_with("{ .param")
        {
            continue;
        }
        let cleaned =
            line.replace([',', ';', '{', '}', '[', ']', '(', ')'], " ");
        let words: Vec<_> = cleaned.split_whitespace().collect();
        let instruction = match words.as_slice() {
            ["ld.param.u64", "%state", "registers"]
            | ["st.param.b64", "%registers", "%state"] => continue,
            ["ld.u64" | "ld.f32" | "ld.f64", into, address]
                if address.starts_with("%state+") =>
            {
                Instruction::StateRead {
                    into: register(into),
                    offset: address[7..].parse().unwrap(),
                }
            }
            ["st.u64" | "st.f32" | "st.f64", address, from]
                if address.starts_with("%state+") =>
            {
                Instruction::StateWrite {
                    from: value(from),
                    offset: address[7..].parse().unwrap(),
                }
            }
            ["cvt.u32.u64", into, from] => Instruction::Copy {
                into: register(into),
                from: value(from),
                mask: u64::from(u32::MAX),
            },
            ["cvt.u64.u32", into, from] => Instruction::Copy {
                into: register(into),
                from: value(from),
                mask: u64::from(u32::MAX),
            },
            ["mov.b32", into, from] => Instruction::Copy {
                into: register(into),
                from: value(from),
                mask: u64::from(u32::MAX),
            },
            ["mov.u64" | "mov.b64", into, from] => Instruction::Copy {
                into: register(into),
                from: value(from),
                mask: u64::MAX,
            },
            ["mov.b64", low, high, from] if line.contains("mov.b64 {") => {
                Instruction::Split {
                    low: register(low),
                    high: register(high),
                    from: value(from),
                }
            }
            ["mov.b64", into, low, high] => Instruction::Join {
                into: register(into),
                low: value(low),
                high: value(high),
            },
            ["prmt.b32", into, lhs, rhs, control] => Instruction::Permute {
                into: register(into),
                lhs: value(lhs),
                rhs: value(rhs),
                control: u16::from_str_radix(
                    control.trim_start_matches("0x"),
                    16,
                )
                .expect("selector"),
            },
            ["st.local.u64", address, from] => Instruction::Write {
                slot: address
                    .strip_prefix("private_values+")
                    .expect("private address")
                    .parse::<usize>()
                    .expect("offset")
                    / 8,
                from: value(from),
            },
            ["ld.local.u64", into, address] => Instruction::Read {
                into: register(into),
                slot: address
                    .strip_prefix("private_values+")
                    .expect("private address")
                    .parse::<usize>()
                    .expect("offset")
                    / 8,
            },
            ["setp.eq.u32", predicate, "0", "0"] => Instruction::Valid {
                slot: predicate
                    .strip_prefix("%private_valid")
                    .expect("private predicate")
                    .parse()
                    .expect("slot"),
                defined: true,
            },
            ["setp.ne.u32", predicate, "0", "0"] => Instruction::Valid {
                slot: predicate
                    .strip_prefix("%private_valid")
                    .expect("private predicate")
                    .parse()
                    .expect("slot"),
                defined: false,
            },
            [predicate, "trap"] => Instruction::TrapUnless {
                slot: predicate
                    .strip_prefix("@!%private_valid")
                    .expect("validity guard")
                    .parse()
                    .expect("slot"),
            },
            ["ld.param.u64", "%base", "memory"] => Instruction::Copy {
                into: NativeRegister::Base,
                from: Value::Immediate(0),
                mask: u64::MAX,
            },
            ["ld.param.b64", into, "%answer"] => Instruction::Copy {
                into: register(into),
                from: Value::Register(NativeRegister::Return),
                mask: u64::MAX,
            },
            ["st.param.b64", "%given", "%base"] => continue,
            ["st.param.b64", "answer", from] => Instruction::Copy {
                into: NativeRegister::Return,
                from: value(from),
                mask: u64::MAX,
            },
            ["cvta.local.u64", "%sp", "frame"] => Instruction::Copy {
                into: NativeRegister::Stack,
                from: Value::Immediate(0),
                mask: u64::MAX,
            },
            ["add.s64" | "add.u64", into, lhs, rhs] => Instruction::Add {
                into: register(into),
                lhs: value(lhs),
                rhs: value(rhs),
                mask: u64::MAX,
            },
            ["add.s32", into, lhs, rhs] => Instruction::Add {
                into: register(into),
                lhs: value(lhs),
                rhs: value(rhs),
                mask: u64::from(u32::MAX),
            },
            ["sub.s64" | "sub.u64", into, lhs, rhs] => Instruction::Sub {
                into: register(into),
                lhs: value(lhs),
                rhs: value(rhs),
            },
            ["setp.eq.u64", predicate, lhs, rhs] => Instruction::Equal {
                predicate: predicate
                    .strip_prefix("%p")
                    .expect("predicate")
                    .parse()
                    .expect("index"),
                lhs: value(lhs),
                rhs: value(rhs),
            },
            [predicate, "bra", target] => Instruction::Branch {
                predicate: predicate
                    .strip_prefix("@%p")
                    .expect("predicate")
                    .parse()
                    .expect("index"),
                target: target
                    .strip_prefix("$L")
                    .expect("label")
                    .parse()
                    .expect("index"),
            },
            ["call.uni", "%answer", record, "%given", "%registers"] => {
                Instruction::Call {
                    record: record
                        .strip_prefix("native_r")
                        .expect("record name")
                        .parse()
                        .expect("record"),
                }
            }
            [
                op @ ("ld.global.u8" | "ld.global.s8" | "ld.global.u16"
                | "ld.global.s16" | "ld.global.u32" | "ld.global.u64"),
                into,
                address,
            ] => Instruction::Load {
                into: register(into),
                address: value(address),
                bytes: op[11..].parse::<usize>().unwrap() / 8,
                signed: op.starts_with("ld.global.s"),
            },
            ["cvt.s64.s32", into, from] => Instruction::SignExtend32 {
                into: register(into),
                from: value(from),
            },
            [
                op @ ("st.global.u8" | "st.global.u16" | "st.global.u32"
                | "st.global.u64"),
                address,
                from,
            ] => Instruction::Store {
                address: value(address),
                from: value(from),
                bytes: op[11..].parse::<usize>().unwrap() / 8,
            },
            ["ret"] => Instruction::Return,
            [label] if label.starts_with("$L") => Instruction::Label {
                target: label
                    .trim_start_matches("$L")
                    .trim_end_matches(':')
                    .parse()
                    .expect("label"),
            },
            _ => panic!("unmodeled PTX instruction: {line}"),
        };
        instructions.push(instruction);
    }
    instructions
}

struct Invocation {
    state: BTreeMap<usize, u64>,
    registers: BTreeMap<NativeRegister, u64>,
    private: [u64; 128],
    predicates: [bool; 32],
    valid: [bool; 128],
}

struct Run<'a> {
    code: &'a [Instruction],
    module: &'a BTreeMap<u32, Vec<Instruction>>,
    memory: &'a mut [u8],
    depth: usize,
}

impl Invocation {
    fn new() -> Self {
        Self {
            state: BTreeMap::new(),
            registers: (0..32)
                .flat_map(|i| {
                    [
                        (NativeRegister::Guest(Register::named(i).unwrap()), 0),
                        (NativeRegister::Float32(i as u8), 0),
                        (NativeRegister::Float64(i as u8), 0),
                    ]
                })
                .collect(),
            private: [0xfeed_dead_beef_cafe; 128],
            predicates: [false; 32],
            valid: [false; 128],
        }
    }

    fn read(&self, value: Value) -> u64 {
        match value {
            Value::Immediate(bits) => bits,
            Value::Register(register) => *self
                .registers
                .get(&register)
                .expect("defined native register"),
        }
    }

    fn run(&mut self, run: Run<'_>) -> Result<u64, &'static str> {
        let Run {
            code,
            module,
            memory,
            depth,
        } = run;
        if depth > 64 {
            return Err("call depth");
        }
        let mut pc = 0;
        while let Some(instruction) = code.get(pc) {
            pc += 1;
            match *instruction {
                Instruction::StateRead { into, offset } => {
                    self.registers
                        .insert(into, *self.state.get(&offset).unwrap_or(&0));
                }
                Instruction::StateWrite { from, offset } => {
                    self.state.insert(offset, self.read(from));
                }
                Instruction::Copy { into, from, mask } => {
                    self.registers.insert(into, self.read(from) & mask);
                }
                Instruction::Permute {
                    into,
                    lhs,
                    rhs,
                    control,
                } => {
                    let bytes = ((self.read(rhs) << 32)
                        | u64::from(self.read(lhs) as u32))
                    .to_le_bytes();
                    let mut answer = [0; 4];
                    for (index, byte) in answer.iter_mut().enumerate() {
                        let selector = (control >> (index * 4)) & 15;
                        let source = bytes[usize::from(selector & 7)];
                        *byte = if selector & 8 == 0 {
                            source
                        } else if source & 128 == 0 {
                            0
                        } else {
                            255
                        };
                    }
                    self.registers
                        .insert(into, u64::from(u32::from_le_bytes(answer)));
                }
                Instruction::Split { low, high, from } => {
                    let source = self.read(from);
                    self.registers.insert(low, u64::from(source as u32));
                    self.registers.insert(high, source >> 32);
                }
                Instruction::Join { into, low, high } => {
                    self.registers.insert(
                        into,
                        (self.read(high) << 32)
                            | u64::from(self.read(low) as u32),
                    );
                }
                Instruction::Write { slot, from } => {
                    self.private[slot] = self.read(from)
                }
                Instruction::Read { into, slot } => {
                    self.registers.insert(into, self.private[slot]);
                }
                Instruction::Valid { slot, defined } => {
                    self.valid[slot] = defined
                }
                Instruction::TrapUnless { slot } if !self.valid[slot] => {
                    return Err("undefined private slot");
                }
                Instruction::TrapUnless { .. } => {}
                Instruction::Add {
                    into,
                    lhs,
                    rhs,
                    mask,
                } => {
                    self.registers.insert(
                        into,
                        self.read(lhs).wrapping_add(self.read(rhs)) & mask,
                    );
                }
                Instruction::Sub { into, lhs, rhs } => {
                    self.registers.insert(
                        into,
                        self.read(lhs).wrapping_sub(self.read(rhs)),
                    );
                }
                Instruction::Equal {
                    predicate,
                    lhs,
                    rhs,
                } => {
                    self.predicates[predicate] =
                        self.read(lhs) == self.read(rhs)
                }
                Instruction::Branch { predicate, target }
                    if self.predicates[predicate] =>
                {
                    pc = code.iter().position(|instruction| matches!(instruction, Instruction::Label { target: label } if *label == target)).expect("defined target");
                }
                Instruction::Branch { .. } | Instruction::Label { .. } => {}
                Instruction::Call { record } => {
                    let mut callee = Invocation::new();
                    callee.state.clone_from(&self.state);
                    let answer = callee.run(Run {
                        code: module.get(&record).expect("declared callee"),
                        module: module,
                        memory: memory,
                        depth: depth + 1,
                    })?;
                    self.state = callee.state;
                    self.registers.insert(NativeRegister::Return, answer);
                }
                Instruction::Load {
                    into,
                    address,
                    bytes,
                    signed,
                } => {
                    let first = usize::try_from(self.read(address))
                        .expect("guest address");
                    let mut held = [0_u8; 8];
                    held[..bytes]
                        .copy_from_slice(&memory[first..first + bytes]);
                    let bits = u64::from_le_bytes(held);
                    let result = if signed {
                        (((bits << (64 - 8 * bytes)) as i64)
                            >> (64 - 8 * bytes)) as u64
                    } else {
                        bits
                    };
                    self.registers.insert(into, result);
                }
                Instruction::SignExtend32 { into, from } => {
                    self.registers
                        .insert(into, self.read(from) as i32 as i64 as u64);
                }
                Instruction::Store {
                    address,
                    from,
                    bytes,
                } => {
                    let first = usize::try_from(self.read(address))
                        .expect("guest address");
                    memory[first..first + bytes].copy_from_slice(
                        &self.read(from).to_le_bytes()[..bytes],
                    );
                }
                Instruction::Return => {
                    return Ok(
                        self.read(Value::Register(NativeRegister::Return))
                    );
                }
            }
        }
        Ok(*self
            .registers
            .get(&NativeRegister::Guest(Register::R0))
            .unwrap_or(&0))
    }
}

fn fragment(opcode: OpCode<'_>) -> String {
    let mut object = vec![0; BYTES];
    let mut machine =
        NativeMachine::<32, 1>::new(&mut object, options()).expect("machine");
    machine.open(0).expect("open");
    let before = machine.emitted().len();
    machine.emit(&opcode).expect("emit");
    String::from_utf8(machine.emitted()[before..].to_vec()).expect("PTX")
}

#[test]
fn emitted_byte_permutations_exhaust_low16_poison_and_aliases() {
    for aliased in [false, true] {
        let source = Register::R31;
        let destination = if aliased { source } else { Register::R0 };
        for bits in [16, 32, 64] {
            let into = integer(destination);
            let from = integer(source);
            let opcode = match bits {
                16 => OpCode::Bswap16(carried::Bswap16 { into, from }),
                32 => OpCode::Bswap32(carried::Bswap32 { into, from }),
                _ => OpCode::Bswap64(carried::Bswap64 { into, from }),
            };
            let code = parse(&fragment(opcode));
            for upper in [
                0,
                0xffff_ffff_ffff_0000,
                0x0123_4567_89ab_0000,
                0xa5a5_5a5a_55aa_0000,
            ] {
                for low in 0..=u16::MAX {
                    let original = upper | u64::from(low);
                    let mut invocation = Invocation::new();
                    invocation
                        .registers
                        .insert(NativeRegister::Guest(destination), u64::MAX);
                    invocation
                        .registers
                        .insert(NativeRegister::Guest(source), original);
                    invocation
                        .run(Run {
                            code: &code,
                            module: &BTreeMap::new(),
                            memory: &mut [],
                            depth: 0,
                        })
                        .expect("native sequence");
                    let expected = match bits {
                        16 => u64::from((original as u16).swap_bytes()),
                        32 => u64::from((original as u32).swap_bytes()),
                        _ => original.swap_bytes(),
                    };
                    assert_eq!(
                        invocation.read(Value::Register(
                            NativeRegister::Guest(destination)
                        )),
                        expected
                    );
                    if !aliased {
                        assert_eq!(
                            invocation.read(Value::Register(
                                NativeRegister::Guest(source)
                            )),
                            original
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn every_register_pair_agrees_on_both_emission_roads() {
    for into in (0..32).filter_map(Register::named) {
        for from in (0..32).filter_map(Register::named) {
            let opcode = OpCode::Bswap16(carried::Bswap16 {
                into: integer(into),
                from: integer(from),
            });
            let expected = fragment(opcode);
            let mut object = vec![0; 16384];
            let machine = NativeMachine::<32, 1>::new(&mut object, options())
                .expect("machine");
            let mut selected = [Selected::default(); 1];
            machine
                .select(Selecting {
                    into: &mut selected,
                    opcode: &opcode,
                })
                .expect("select");
            let mut bytes = [0; 512];
            let written = machine
                .finish(Finishing {
                    emits: &selected,
                    into: &mut bytes,
                })
                .expect("finish");
            assert_eq!(expected.as_bytes(), &bytes[..written]);
        }
    }
}

#[test]
fn sparse_private_slots_keep_full_width_snapshots_and_frame_independence() {
    let mut object = vec![0; BYTES];
    let mut machine =
        NativeMachine::<32, 1>::new(&mut object, options()).expect("machine");
    machine.open(0).expect("open");
    for (index, original) in [
        (0, 0x0123_4567_89ab_cdef_u64),
        (u16::MAX, 0xfedc_ba98_7654_3210),
    ] {
        machine
            .emit(&OpCode::Xconst64(carried::Xconst64 {
                into: integer(Register::R31),
                immediate: original as i64,
            }))
            .expect("value");
        machine
            .emit(&OpCode::XSpill64(carried::XSpill64 {
                slot: Slot { index },
                value: integer(Register::R31),
            }))
            .expect("spill");
    }
    machine
        .emit(&OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R31),
            immediate: 0,
        }))
        .expect("clobber source");
    machine
        .emit(&OpCode::StackAlloc32(carried::StackAlloc32 { word: 256 }))
        .expect("reserve guest frame");
    machine
        .emit(&OpCode::StackFree32(carried::StackFree32 { word: 256 }))
        .expect("release guest frame");
    machine
        .emit(&OpCode::XRestore64(carried::XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: 0 },
        }))
        .expect("restore first");
    machine
        .emit(&OpCode::XRestore64(carried::XRestore64 {
            answer: integer(Register::R31),
            slot: Slot { index: u16::MAX },
        }))
        .expect("restore maximum identity");
    machine.emit(&OpCode::Ret(carried::Ret {})).expect("return");
    machine.close().expect("close");
    let text = std::str::from_utf8(machine.emitted()).expect("PTX");
    let first = machine.records()[0].first as usize;
    let code = parse(&text[first..]);
    let mut invocation = Invocation::new();
    let mut memory = [0x55; 256];
    assert_eq!(
        invocation.run(Run {
            code: &code,
            module: &BTreeMap::new(),
            memory: &mut memory,
            depth: 0
        }),
        Ok(0x0123_4567_89ab_cdef)
    );
    assert_eq!(
        invocation.read(Value::Register(NativeRegister::Guest(Register::R31))),
        0xfedc_ba98_7654_3210
    );
    assert_eq!(memory, [0x55; 256]);
}

#[test]
fn undefined_and_one_path_only_private_restores_trap() {
    let restore = parse(&fragment(OpCode::XRestore64(carried::XRestore64 {
        answer: integer(Register::R0),
        slot: Slot { index: u16::MAX },
    })));
    assert_eq!(
        Invocation::new().run(Run {
            code: &restore,
            module: &BTreeMap::new(),
            memory: &mut [],
            depth: 0
        }),
        Err("undefined private slot")
    );
    let spill = parse(&fragment(OpCode::XSpill64(carried::XSpill64 {
        value: integer(Register::R31),
        slot: Slot { index: u16::MAX },
    })));
    let mut defined = Invocation::new();
    defined
        .registers
        .insert(NativeRegister::Guest(Register::R31), u64::MAX);
    defined
        .run(Run {
            code: &spill,
            module: &BTreeMap::new(),
            memory: &mut [],
            depth: 0,
        })
        .expect("reaching spill");
    assert_eq!(
        defined.run(Run {
            code: &restore,
            module: &BTreeMap::new(),
            memory: &mut [],
            depth: 0
        }),
        Ok(u64::MAX)
    );
    assert_eq!(
        defined.run(Run {
            code: &restore,
            module: &BTreeMap::new(),
            memory: &mut [],
            depth: 0
        }),
        Ok(u64::MAX)
    );
    // A different invocation, including the untaken predecessor's one,
    // starts undefined even after an earlier invocation wrote that identity.
    assert_eq!(
        Invocation::new().run(Run {
            code: &restore,
            module: &BTreeMap::new(),
            memory: &mut [],
            depth: 0
        }),
        Err("undefined private slot")
    );
}

#[test]
fn all_u16_slot_identities_are_sparse_and_capacity_is_checked() {
    let mut object = vec![0; BYTES * 32];
    let mut machine =
        NativeMachine::<32, 513>::new(&mut object, options()).expect("machine");
    for batch in 0..512_u32 {
        machine.open(batch).expect("record");
        for offset in 0..128_u32 {
            let slot = Slot {
                index: (batch * 128 + offset) as u16,
            };
            machine
                .emit(&OpCode::XSpill64(carried::XSpill64 {
                    slot,
                    value: integer(Register::R31),
                }))
                .expect("all identities");
            machine
                .emit(&OpCode::XRestore64(carried::XRestore64 {
                    slot,
                    answer: integer(Register::R0),
                }))
                .expect("same identity");
        }
        let before = machine.emitted().len();
        let overflow = Slot {
            index: ((batch * 128 + 128) % 65536) as u16,
        };
        assert!(
            machine
                .emit(&OpCode::XSpill64(carried::XSpill64 {
                    slot: overflow,
                    value: integer(Register::R31)
                }))
                .is_err()
        );
        assert_eq!(machine.emitted().len(), before);
        machine.close().expect("close");
    }
}

#[test]
fn selected_private_state_uses_one_sparse_map_across_the_body() {
    let operations = [
        OpCode::XSpill64(carried::XSpill64 {
            slot: Slot { index: u16::MAX },
            value: integer(Register::R31),
        }),
        OpCode::XSpill64(carried::XSpill64 {
            slot: Slot { index: 0 },
            value: integer(Register::R1),
        }),
        OpCode::XRestore64(carried::XRestore64 {
            slot: Slot { index: u16::MAX },
            answer: integer(Register::R0),
        }),
    ];
    let mut object = vec![0; BYTES];
    let machine =
        NativeMachine::<32, 1>::new(&mut object, options()).expect("machine");
    let mut selected = [Selected::default(); 3];
    for (index, opcode) in operations.iter().enumerate() {
        machine
            .select(Selecting {
                into: &mut selected[index..],
                opcode,
            })
            .expect("select");
    }
    let mut bytes = [0; 1024];
    let written = machine
        .finish(Finishing {
            emits: &selected,
            into: &mut bytes,
        })
        .expect("finish");
    let mut invocation = Invocation::new();
    invocation
        .registers
        .insert(NativeRegister::Guest(Register::R31), 0xffff_0000_aaaa_5555);
    invocation
        .registers
        .insert(NativeRegister::Guest(Register::R1), 123);
    let code = parse(std::str::from_utf8(&bytes[..written]).expect("PTX"));
    assert_eq!(
        invocation.run(Run {
            code: &code,
            module: &BTreeMap::new(),
            memory: &mut [],
            depth: 0
        }),
        Ok(0xffff_0000_aaaa_5555)
    );
    assert_eq!(invocation.private[1], 123);
    selected[0].spill_slot = None;
    assert!(
        machine
            .finish(Finishing {
                emits: &selected,
                into: &mut bytes
            })
            .is_err()
    );
}

#[test]
fn recursive_calls_keep_private_values_per_invocation_and_assemble() {
    let mut object = vec![0; BYTES];
    let mut machine =
        NativeMachine::<32, 2>::new(&mut object, options()).expect("machine");
    let slot = Slot { index: u16::MAX };
    machine.open(0).expect("recursive record");
    for opcode in [
        OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R1),
            immediate: 0,
        }),
        OpCode::XLoad64LeO32(carried::XLoad64LeO32 {
            value: integer(Register::R3),
            base: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R2),
            immediate: 0xfedc_ba98_0000_0000_u64 as i64,
        }),
        OpCode::Xadd64(carried::Xadd64 {
            into: integer(Register::R0),
            lhs: integer(Register::R2),
            rhs: integer(Register::R3),
        }),
        OpCode::XSpill64(carried::XSpill64 {
            slot,
            value: integer(Register::R0),
        }),
        OpCode::BrIfXeq64I32(carried::BrIfXeq64I32 {
            lhs: integer(Register::R3),
            rhs: 0,
            target: 7,
        }),
        OpCode::Xsub64U8(carried::Xsub64U8 {
            into: integer(Register::R3),
            from: integer(Register::R3),
            immediate: 1,
        }),
        OpCode::XStore64LeO32(carried::XStore64LeO32 {
            value: integer(Register::R3),
            base: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::Call(carried::Call { record: 0 }),
    ] {
        machine.emit(&opcode).expect("recursive instruction");
    }
    machine.emit_label(Labeled { step: 7 }).expect("base case");
    machine
        .emit(&OpCode::XRestore64(carried::XRestore64 {
            slot,
            answer: integer(Register::R0),
        }))
        .expect("restore own value");
    machine.emit(&OpCode::Ret(carried::Ret {})).expect("return");
    machine.close().expect("close recursive record");
    machine.open(1).expect("caller");
    for opcode in [
        OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R0),
            immediate: 0x1234_5678_abcd_ef01,
        }),
        OpCode::XSpill64(carried::XSpill64 {
            slot,
            value: integer(Register::R0),
        }),
        OpCode::Call(carried::Call { record: 0 }),
        OpCode::XRestore64(carried::XRestore64 {
            slot,
            answer: integer(Register::R0),
        }),
        OpCode::Bswap16(carried::Bswap16 {
            into: integer(Register::R31),
            from: integer(Register::R0),
        }),
        OpCode::Bswap32(carried::Bswap32 {
            into: integer(Register::R31),
            from: integer(Register::R31),
        }),
        OpCode::Bswap64(carried::Bswap64 {
            into: integer(Register::R31),
            from: integer(Register::R31),
        }),
        OpCode::Ret(carried::Ret {}),
    ] {
        machine.emit(&opcode).expect("caller instruction");
    }
    machine.close().expect("close caller");
    fs::write(
        std::env::temp_dir().join("gpu-recursion-diagnostic.ptx"),
        machine.emitted(),
    )
    .expect("diagnostic PTX");
    let mut module = BTreeMap::new();
    for record in machine.records() {
        let first = record.first as usize;
        let last = first + record.bytes as usize;
        module.insert(
            record.record,
            parse(
                std::str::from_utf8(&machine.emitted()[first..last])
                    .expect("record PTX"),
            ),
        );
    }
    for count in 0..32_u64 {
        let mut memory = [0x5a; 32];
        memory[..8].copy_from_slice(&count.to_le_bytes());
        assert_eq!(
            Invocation::new().run(Run {
                code: &module[&0],
                module: &module,
                memory: &mut memory,
                depth: 0
            }),
            Ok(0xfedc_ba98_0000_0000 | count)
        );
        assert_eq!(&memory[..8], &[0; 8]);
        assert_eq!(&memory[8..], &[0x5a; 24]);
        memory[..8].copy_from_slice(&count.to_le_bytes());
        assert_eq!(
            Invocation::new().run(Run {
                code: &module[&1],
                module: &module,
                memory: &mut memory,
                depth: 0
            }),
            Ok(0x1234_5678_abcd_ef01)
        );
    }
    machine.emit_entry().expect("entry");
    let source = std::env::temp_dir().join("gpu-bswap16-private-recursion.ptx");
    let cubin =
        std::env::temp_dir().join("gpu-bswap16-private-recursion.cubin");
    fs::write(&source, machine.emitted()).expect("retained emitted PTX");
    let Some(ptxas) = Command::new("ptxas").arg("--version").output().ok()
    else {
        return;
    };
    assert!(ptxas.status.success());
    let assembled = Command::new("ptxas")
        .args(["--gpu-name=sm_70", "--verbose"])
        .arg(&source)
        .arg("-o")
        .arg(&cubin)
        .output()
        .expect("NVIDIA assembler");
    fs::write(
        std::env::temp_dir().join("gpu-bswap16-private-recursion.ptxas.log"),
        &assembled.stderr,
    )
    .expect("assembler evidence");
    assert!(
        assembled.status.success(),
        "{}",
        String::from_utf8_lossy(&assembled.stderr)
    );
    assert!(fs::metadata(cubin).expect("native cubin").len() > 0);
}

#[test]
fn a_callee_cannot_restore_its_callers_private_slot() {
    let mut object = vec![0; BYTES];
    let mut machine =
        NativeMachine::<32, 2>::new(&mut object, options()).expect("machine");
    let slot = Slot { index: u16::MAX };
    machine.open(0).expect("callee");
    machine
        .emit(&OpCode::XRestore64(carried::XRestore64 {
            slot,
            answer: integer(Register::R0),
        }))
        .expect("runtime checked restore");
    machine.emit(&OpCode::Ret(carried::Ret {})).expect("return");
    machine.close().expect("close");
    machine.open(1).expect("caller");
    for opcode in [
        OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R0),
            immediate: -1,
        }),
        OpCode::XSpill64(carried::XSpill64 {
            slot,
            value: integer(Register::R0),
        }),
        OpCode::Call(carried::Call { record: 0 }),
        OpCode::Ret(carried::Ret {}),
    ] {
        machine.emit(&opcode).expect("caller instruction");
    }
    machine.close().expect("close");
    let module: BTreeMap<_, _> = machine
        .records()
        .iter()
        .map(|record| {
            let first = record.first as usize;
            (
                record.record,
                parse(
                    std::str::from_utf8(
                        &machine.emitted()
                            [first..first + record.bytes as usize],
                    )
                    .expect("PTX"),
                ),
            )
        })
        .collect();
    assert_eq!(
        Invocation::new().run(Run {
            code: &module[&1],
            module: &module,
            memory: &mut [],
            depth: 0
        }),
        Err("undefined private slot")
    );
}

#[test]
fn destination_admission_and_output_capacity_fail_before_a_result_is_published()
{
    let mut object = vec![0; 16384];
    let mut machine =
        NativeMachine::<8, 1>::new(&mut object, options()).expect("machine");
    machine.open(0).expect("open");
    let before = machine.emitted().len();
    for opcode in [
        OpCode::Bswap16(carried::Bswap16 {
            into: integer(Register::R31),
            from: integer(Register::R0),
        }),
        OpCode::XSpill64(carried::XSpill64 {
            slot: Slot { index: 0 },
            value: integer(Register::R31),
        }),
        OpCode::XRestore64(carried::XRestore64 {
            slot: Slot { index: 0 },
            answer: integer(Register::R31),
        }),
    ] {
        assert!(machine.emit(&opcode).is_err());
        assert_eq!(machine.emitted().len(), before);
    }
    let opcode = OpCode::Bswap16(carried::Bswap16 {
        into: integer(Register::R0),
        from: integer(Register::R1),
    });
    let mut selected = [Selected::default(); 1];
    machine
        .select(Selecting {
            into: &mut selected,
            opcode: &opcode,
        })
        .expect("select");
    for capacity in 0..fragment(opcode).len() {
        let mut bytes = vec![0; capacity];
        assert!(
            machine
                .finish(Finishing {
                    emits: &selected,
                    into: &mut bytes
                })
                .is_err()
        );
    }
}

#[test]
fn unsigned_byte_immediates_reach_native_arithmetic_without_using_auxiliary() {
    for immediate in 0..=u8::MAX {
        let opcode = OpCode::Xsub64U8(carried::Xsub64U8 {
            into: integer(Register::R0),
            from: integer(Register::R31),
            immediate,
        });
        let direct = parse(&fragment(opcode));
        let mut object = vec![0; 16384];
        let machine = NativeMachine::<32, 1>::new(&mut object, options())
            .expect("machine");
        let mut selected = [Selected::default(); 1];
        machine
            .select(Selecting {
                into: &mut selected,
                opcode: &opcode,
            })
            .expect("select");
        selected[0].auxiliary = u32::MAX;
        let mut bytes = [0; 512];
        let written = machine
            .finish(Finishing {
                emits: &selected,
                into: &mut bytes,
            })
            .expect("finish");
        let selected =
            parse(std::str::from_utf8(&bytes[..written]).expect("PTX"));
        for code in [&direct, &selected] {
            for original in [0_u64, 1, u64::MAX] {
                let mut invocation = Invocation::new();
                invocation
                    .registers
                    .insert(NativeRegister::Guest(Register::R31), original);
                assert_eq!(
                    invocation.run(Run {
                        code: code,
                        module: &BTreeMap::new(),
                        memory: &mut [],
                        depth: 0
                    }),
                    Ok(original.wrapping_sub(u64::from(immediate)))
                );
            }
        }
    }
}

#[test]
fn a_taken_branch_cannot_manufacture_private_slot_validity() {
    let mut object = vec![0; BYTES];
    let mut machine =
        NativeMachine::<32, 1>::new(&mut object, options()).expect("machine");
    machine.open(0).expect("record");
    let slot = Slot { index: u16::MAX };
    for opcode in [
        OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R1),
            immediate: 0,
        }),
        OpCode::XLoad64LeO32(carried::XLoad64LeO32 {
            value: integer(Register::R3),
            base: integer(Register::R1),
            displacement: 0,
        }),
        OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R0),
            immediate: -1,
        }),
        OpCode::BrIfXeq64I32(carried::BrIfXeq64I32 {
            lhs: integer(Register::R3),
            rhs: 0,
            target: 1,
        }),
        OpCode::XSpill64(carried::XSpill64 {
            slot,
            value: integer(Register::R0),
        }),
    ] {
        machine.emit(&opcode).expect("instruction");
    }
    machine.emit_label(Labeled { step: 1 }).expect("join");
    machine
        .emit(&OpCode::XRestore64(carried::XRestore64 {
            slot,
            answer: integer(Register::R0),
        }))
        .expect("restore");
    machine.emit(&OpCode::Ret(carried::Ret {})).expect("return");
    machine.close().expect("close");
    let first = machine.records()[0].first as usize;
    let code =
        parse(std::str::from_utf8(&machine.emitted()[first..]).expect("PTX"));
    for (condition, expected) in
        [(0_u64, Err("undefined private slot")), (1, Ok(u64::MAX))]
    {
        let mut memory = condition.to_le_bytes();
        assert_eq!(
            Invocation::new().run(Run {
                code: &code,
                module: &BTreeMap::new(),
                memory: &mut memory,
                depth: 0
            }),
            expected
        );
    }
}

#[test]
fn o64_addresses_preserve_high_bits_signed_displacements_and_aliases() {
    let mut compared = 0;
    for base in [Register::R0, Register::R1, Register::R31] {
        for value in [Register::R0, Register::R1, Register::R31] {
            for displacement in [0, 8, -8, i32::MIN, i32::MAX] {
                for row in o64_rows(value, base, displacement) {
                    let direct = fragment(row);
                    let mut object = vec![0; BYTES];
                    let machine =
                        NativeMachine::<32, 1>::new(&mut object, options())
                            .unwrap();
                    let mut selection = [Selected::default(); 1];
                    machine
                        .select(Selecting {
                            into: &mut selection,
                            opcode: &row,
                        })
                        .unwrap();
                    let mut selected = [0; 1024];
                    let count = machine
                        .finish(Finishing {
                            emits: &selection,
                            into: &mut selected,
                        })
                        .unwrap();
                    assert_eq!(direct.as_bytes(), &selected[..count]);
                    let code = parse(&direct);
                    // Address formation precedes value conversion and memory
                    // access.
                    let address_code = &code[..2];
                    for offset in [
                        0,
                        1,
                        u32::MAX as u64,
                        1_u64 << 32,
                        (1_u64 << 32) + 8,
                        1_u64 << 63,
                        u64::MAX,
                    ] {
                        for memory_base in [0, 0x1234_5678_0000_0000, u64::MAX]
                        {
                            let mut invocation = Invocation::new();
                            invocation
                                .registers
                                .insert(NativeRegister::Base, memory_base);
                            invocation
                                .registers
                                .insert(NativeRegister::Guest(base), offset);
                            invocation
                                .run(Run {
                                    code: address_code,
                                    module: &BTreeMap::new(),
                                    memory: &mut [],
                                    depth: 0,
                                })
                                .unwrap();
                            let expected = memory_base.wrapping_add(
                                offset.wrapping_add_signed(i64::from(
                                    displacement,
                                )),
                            );
                            assert_eq!(
                                invocation.read(Value::Register(
                                    NativeRegister::Address
                                )),
                                expected,
                                "{row:?}, offset={offset:#x}, memory_base={memory_base:#x}"
                            );
                            assert_eq!(
                                invocation.read(Value::Register(
                                    NativeRegister::Guest(base)
                                )),
                                offset
                            );
                            compared += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(compared, 9450);
}

#[test]
fn o64_load_store_preserve_memory_and_value_aliases() {
    for displacement in [0, 8, -8, i32::MIN, i32::MAX] {
        for alias in [false, true] {
            let base = Register::R1;
            let value = if alias { base } else { Register::R0 };
            let offset = 16_u64.wrapping_add_signed(-i64::from(displacement));
            let stored = if alias { offset } else { 0xfeed_dead_0123_4567 };
            let mut invocation = Invocation::new();
            invocation.registers.insert(NativeRegister::Base, 0);
            invocation
                .registers
                .insert(NativeRegister::Guest(value), stored);
            invocation
                .registers
                .insert(NativeRegister::Guest(base), offset);
            let mut memory = [0xa5; 64];
            let store = parse(&fragment(OpCode::XStore64LeO64(
                carried::XStore64LeO64 {
                    value: integer(value),
                    base: integer(base),
                    displacement,
                },
            )));
            invocation
                .run(Run {
                    code: &store,
                    module: &BTreeMap::new(),
                    memory: &mut memory,
                    depth: 0,
                })
                .unwrap();
            assert_eq!(&memory[16..24], &stored.to_le_bytes());
            assert!(
                memory[..16]
                    .iter()
                    .chain(memory[24..].iter())
                    .all(|byte| *byte == 0xa5)
            );
            let load =
                parse(&fragment(OpCode::XLoad64LeO64(carried::XLoad64LeO64 {
                    value: integer(value),
                    base: integer(base),
                    displacement,
                })));
            invocation
                .run(Run {
                    code: &load,
                    module: &BTreeMap::new(),
                    memory: &mut memory,
                    depth: 0,
                })
                .unwrap();
            assert_eq!(
                invocation.read(Value::Register(NativeRegister::Guest(value))),
                stored
            );
        }
    }
}

#[test]
fn o64_admission_and_capacity_fail_without_publishing() {
    for row in o64_rows(Register::R0, Register::R1, i32::MIN) {
        let reference = fragment(row);
        let mut object = vec![0; BYTES];
        let mut machine =
            NativeMachine::<16, 1>::new(&mut object, options()).unwrap();
        machine.open(0).unwrap();
        let start = machine.emitted().len();
        let mut short = vec![0; start + reference.len() - 1];
        let mut machine =
            NativeMachine::<16, 1>::new(&mut short, options()).unwrap();
        machine.open(0).unwrap();
        let before = machine.emitted().to_vec();
        assert!(machine.emit(&row).is_err());
        assert_eq!(machine.emitted(), before);
        let mut selected = [Selected::default(); 1];
        machine
            .select(Selecting {
                into: &mut selected,
                opcode: &row,
            })
            .unwrap();
        let mut short = vec![0; reference.len() - 1];
        assert!(
            machine
                .finish(Finishing {
                    emits: &selected,
                    into: &mut short
                })
                .is_err()
        );
        let mut into = [0; 1024];
        for displacement in [
            i64::MIN,
            i64::from(i32::MIN) - 1,
            i64::from(i32::MAX) + 1,
            i64::MAX,
        ] {
            selected[0].immediate = displacement;
            assert!(
                machine
                    .finish(Finishing {
                        emits: &selected,
                        into: &mut into
                    })
                    .is_err()
            );
        }
        selected[0].immediate = 0;
        for slot in 0..2 {
            selected[0].registers[slot] = Register::R16;
            assert!(
                machine
                    .finish(Finishing {
                        emits: &selected,
                        into: &mut into
                    })
                    .is_err()
            );
            selected[0].registers[slot] = Register::R0;
        }
    }
}

#[test]
fn o64_launch_fixture_is_assembled_and_exports_its_oracle() {
    let mut object = vec![0; BYTES];
    let mut machine =
        NativeMachine::<32, 2>::new(&mut object, options()).unwrap();
    machine.open(17).unwrap();
    let rows = [
        OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R0),
            immediate: 0x1234_5678_7654_3210,
        }),
        OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R1),
            immediate: 24,
        }),
        OpCode::XStore64LeO64(carried::XStore64LeO64 {
            value: integer(Register::R0),
            base: integer(Register::R1),
            displacement: -8,
        }),
        OpCode::XLoad64LeO64(carried::XLoad64LeO64 {
            value: integer(Register::R0),
            base: integer(Register::R1),
            displacement: -8,
        }),
        OpCode::Ret(carried::Ret {}),
    ];
    for row in rows {
        machine.emit(&row).unwrap();
    }
    machine.close().unwrap();
    machine.emit_entry().unwrap();
    assert_eq!(machine.records()[0].record, 17);
    let text = std::str::from_utf8(machine.emitted()).unwrap();
    assert!(text.contains("call.uni (%answer), native_r17"));
    assert!(text.contains("setp.ne.u32 %q, %which, 0;"));
    let directory = std::env::var_os("GPU_EMIT_ARTIFACT_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    fs::create_dir_all(&directory).unwrap();
    let source = directory.join("gpu-o64-oracle.ptx");
    fs::write(&source, machine.emitted()).unwrap();
    fs::write(directory.join("gpu-o64-oracle.json"), r#"{
  "entrySymbol": "native_entry", "recordId": 17, "emittedOrdinal": 0,
  "kernelParametersInOrder": ["memory: device pointer", "record: u32 emitted ordinal", "answer: device pointer"],
  "memoryBytes": 64, "initialMemoryHexByte": "a5", "answerBytes": 8,
  "expectedAnswerHexLittleEndian": "1032547678563412",
  "changedMemory": {"offset": 16, "hexLittleEndian": "1032547678563412"},
  "allOtherMemoryBytesUnchanged": true,
  "sourceRows": ["Xconst64 R0=0x1234567876543210", "Xconst64 R1=24", "XStore64LeO64 value=R0 base=R1 displacement=-8", "XLoad64LeO64 value=R0 base=R1 displacement=-8", "Ret"],
  "physicalExecutions": 0,
  "limits": "This fixture uses self-initialized registers and an in-range O64 address. Entry input transport, checksum call arguments, physical high-bit addresses and device execution remain separate obligations."
}
"#).unwrap();
    if Command::new("ptxas").arg("--version").output().is_err() {
        return;
    }
    let assembled = Command::new("ptxas")
        .arg("--gpu-name=sm_70")
        .arg(&source)
        .arg("-o")
        .arg(directory.join("gpu-o64-oracle.cubin"))
        .output()
        .unwrap();
    fs::write(
        directory.join("gpu-o64-oracle.ptxas.log"),
        &assembled.stderr,
    )
    .unwrap();
    assert!(
        assembled.status.success(),
        "{}",
        String::from_utf8_lossy(&assembled.stderr)
    );
}

fn o64_rows(
    value: Register,
    base: Register,
    displacement: i32,
) -> [OpCode<'static>; 10] {
    [
        OpCode::XLoad8U32O64(carried::XLoad8U32O64 {
            value: integer(value),
            base: integer(base),
            displacement,
        }),
        OpCode::XLoad8S32O64(carried::XLoad8S32O64 {
            value: integer(value),
            base: integer(base),
            displacement,
        }),
        OpCode::XLoad16LeU32O64(carried::XLoad16LeU32O64 {
            value: integer(value),
            base: integer(base),
            displacement,
        }),
        OpCode::XLoad16LeS32O64(carried::XLoad16LeS32O64 {
            value: integer(value),
            base: integer(base),
            displacement,
        }),
        OpCode::XLoad32LeO64(carried::XLoad32LeO64 {
            value: integer(value),
            base: integer(base),
            displacement,
        }),
        OpCode::XLoad64LeO64(carried::XLoad64LeO64 {
            value: integer(value),
            base: integer(base),
            displacement,
        }),
        OpCode::XStore8O64(carried::XStore8O64 {
            value: integer(value),
            base: integer(base),
            displacement,
        }),
        OpCode::XStore16LeO64(carried::XStore16LeO64 {
            value: integer(value),
            base: integer(base),
            displacement,
        }),
        OpCode::XStore32LeO64(carried::XStore32LeO64 {
            value: integer(value),
            base: integer(base),
            displacement,
        }),
        OpCode::XStore64LeO64(carried::XStore64LeO64 {
            value: integer(value),
            base: integer(base),
            displacement,
        }),
    ]
}

#[test]
fn every_o64_width_preserves_loaded_values_and_untouched_memory() {
    let widths = [1_usize, 1, 2, 2, 4, 8, 1, 2, 4, 8];
    let mut compared = 0;
    for displacement in [0, 8, -8, i32::MIN, i32::MAX] {
        for alias in [false, true] {
            let base = Register::R1;
            let value = if alias { base } else { Register::R0 };
            let offset = 16_u64.wrapping_add_signed(-i64::from(displacement));
            for pattern in [
                0_u64,
                0x7f,
                0x80,
                0x7fff,
                0x8000,
                0x8000_0000,
                0xfeed_dead_0123_4567,
                u64::MAX,
            ] {
                for (index, row) in
                    o64_rows(value, base, displacement).into_iter().enumerate()
                {
                    let mut invocation = Invocation::new();
                    invocation.registers.insert(NativeRegister::Base, 0);
                    invocation
                        .registers
                        .insert(NativeRegister::Guest(value), pattern);
                    invocation
                        .registers
                        .insert(NativeRegister::Guest(base), offset);
                    let mut memory = [0xa5; 64];
                    memory[16..24].copy_from_slice(&pattern.to_le_bytes());
                    let before = memory;
                    invocation
                        .run(Run {
                            code: &parse(&fragment(row)),
                            module: &BTreeMap::new(),
                            memory: &mut memory,
                            depth: 0,
                        })
                        .unwrap();
                    let width = widths[index];
                    if index < 6 {
                        let expected = match index {
                            0 => pattern as u8 as u64,
                            1 => pattern as i8 as i64 as u64,
                            2 => pattern as u16 as u64,
                            3 => pattern as i16 as i64 as u64,
                            4 => pattern as u32 as u64,
                            5 => pattern,
                            _ => unreachable!(),
                        };
                        assert_eq!(
                            invocation.read(Value::Register(
                                NativeRegister::Guest(value)
                            )),
                            expected,
                            "{row:?} pattern={pattern:#x}"
                        );
                        assert_eq!(memory, before, "load changed memory");
                    } else {
                        let stored = if alias { offset } else { pattern };
                        let mut expected = before;
                        expected[16..16 + width]
                            .copy_from_slice(&stored.to_le_bytes()[..width]);
                        assert_eq!(
                            memory, expected,
                            "{row:?} pattern={pattern:#x}"
                        );
                    }
                    compared += 1;
                }
            }
        }
    }
    assert_eq!(compared, 800);
}

#[test]
fn nested_forward_calls_transport_entry_arguments_and_callee_clobbers() {
    let mut object = vec![0; BYTES];
    let mut machine =
        NativeMachine::<16, 3>::new(&mut object, options()).unwrap();
    polytime_core::environment::Environment::registers(&mut machine)[0] = 8;
    polytime_core::environment::Environment::registers(&mut machine)[1] = 64;
    machine.open(7).unwrap();
    machine
        .emit_Call3(&carried::Call3 {
            record: 42,
            argument0: integer(Register::R1),
            argument1: integer(Register::R0),
            argument2: integer(Register::R0),
        })
        .unwrap();
    machine
        .emit_XStore64LeO64(&carried::XStore64LeO64 {
            value: integer(Register::R5),
            base: integer(Register::R1),
            displacement: 0,
        })
        .unwrap();
    machine.emit_Ret(&carried::Ret {}).unwrap();
    machine.close().unwrap();
    machine.open(42).unwrap();
    machine.emit_Call(&carried::Call { record: 99 }).unwrap();
    machine.emit_Ret(&carried::Ret {}).unwrap();
    machine.close().unwrap();
    machine.open(99).unwrap();
    machine
        .emit_Xadd64(&carried::Xadd64 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(Register::R1),
        })
        .unwrap();
    machine
        .emit_Xconst64(&carried::Xconst64 {
            into: integer(Register::R5),
            immediate: 0x0123_4567_89ab_cdef,
        })
        .unwrap();
    machine
        .emit_BitcastFloatFromInt32(&carried::BitcastFloatFromInt32 {
            into: Banked {
                register: Register::R7,
                file: FloatFile,
            },
            from: integer(Register::R5),
        })
        .unwrap();
    machine
        .emit_BitcastFloatFromInt64(&carried::BitcastFloatFromInt64 {
            into: Banked {
                register: Register::R7,
                file: FloatFile,
            },
            from: integer(Register::R5),
        })
        .unwrap();
    machine.emit_Ret(&carried::Ret {}).unwrap();
    machine.close().unwrap();
    machine.emit_entry().unwrap();
    let module: BTreeMap<_, _> = machine
        .records()
        .iter()
        .map(|record| {
            (
                record.record,
                parse(
                    std::str::from_utf8(
                        &machine.emitted()[record.first as usize..]
                            [..record.bytes as usize],
                    )
                    .unwrap(),
                ),
            )
        })
        .collect();
    let mut invocation = Invocation::new();
    initialize_from_entry(
        &mut invocation,
        std::str::from_utf8(machine.emitted()).unwrap(),
    );
    invocation.state.insert(8, 0x7fc0_1234);
    invocation.state.insert(16, 0x7ff8_0000_1234_5678);
    let mut memory = vec![0xa5; 64];
    let answer = invocation
        .run(Run {
            code: &module[&7],
            module: &module,
            memory: &mut memory,
            depth: 0,
        })
        .unwrap();
    assert_eq!(answer, 72);
    assert_eq!(invocation.state[&24], 8);
    assert_eq!(invocation.state[&48], 8);
    assert_eq!(invocation.state[&(5 * 24)], 0x0123_4567_89ab_cdef);
    assert_eq!(invocation.state[&(7 * 24 + 8)], 0x89ab_cdef);
    assert_eq!(invocation.state[&(7 * 24 + 16)], 0x0123_4567_89ab_cdef);
    assert_eq!(invocation.state[&8], 0x7fc0_1234);
    assert_eq!(invocation.state[&16], 0x7ff8_0000_1234_5678);
    let mut expected = vec![0xa5; 64];
    expected[8..16].copy_from_slice(&0x0123_4567_89ab_cdef_u64.to_le_bytes());
    assert_eq!(memory, expected);
    let text = std::str::from_utf8(machine.emitted()).unwrap();
    assert!(text.contains("st.u64 [%state+0], 8;"));
    assert!(text.contains("st.u64 [%state+24], 64;"));
    let directory = std::env::temp_dir();
    let source = directory.join("gpu-nested-call-abi.ptx");
    let cubin = directory.join("gpu-nested-call-abi.cubin");
    fs::write(&source, machine.emitted()).unwrap();
    fs::write(directory.join("gpu-nested-call-abi-input.bin"), [0xa5; 64])
        .unwrap();
    fs::write(
        directory.join("gpu-nested-call-abi-expected.bin"),
        &expected,
    )
    .unwrap();
    fs::write(directory.join("gpu-nested-call-abi.json"), "{\"entry\":\"native_entry\",\"ordinal\":0,\"record\":7,\"initialR0\":8,\"initialR1\":64,\"expectedR0\":72,\"memoryBytes\":64,\"physicalExecution\":false}\n").unwrap();
    if Command::new("ptxas").arg("--version").output().is_ok() {
        let output = Command::new("ptxas")
            .arg("--gpu-name=sm_70")
            .arg(&source)
            .arg("-o")
            .arg(&cubin)
            .output()
            .unwrap();
        fs::write(
            directory.join("gpu-nested-call-abi.ptxas.log"),
            &output.stderr,
        )
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn every_typed_call_stages_parallel_aliases_and_full_width_values() {
    let rows = [
        OpCode::Call1(carried::Call1 {
            record: 9,
            argument0: integer(Register::R3),
        }),
        OpCode::Call2(carried::Call2 {
            record: 9,
            argument0: integer(Register::R1),
            argument1: integer(Register::R0),
        }),
        OpCode::Call3(carried::Call3 {
            record: 9,
            argument0: integer(Register::R2),
            argument1: integer(Register::R0),
            argument2: integer(Register::R1),
        }),
        OpCode::Call4(carried::Call4 {
            record: 9,
            argument0: integer(Register::R3),
            argument1: integer(Register::R2),
            argument2: integer(Register::R1),
            argument3: integer(Register::R0),
        }),
    ];
    let mappings: [&[usize]; 4] = [&[3], &[1, 0], &[2, 0, 1], &[3, 2, 1, 0]];
    let initial = [
        0x8000_0000_0000_0001,
        0xffff_ffff_0123_4567,
        0x1234_5678_89ab_cdef,
        u64::MAX,
    ];
    for (row, mapping) in rows.into_iter().zip(mappings) {
        let mut object = vec![0; BYTES];
        let mut machine =
            NativeMachine::<16, 2>::new(&mut object, options()).unwrap();
        machine.open(8).unwrap();
        machine.emit(&row).unwrap();
        machine.emit_Ret(&carried::Ret {}).unwrap();
        machine.close().unwrap();
        machine.open(9).unwrap();
        machine.emit_Ret(&carried::Ret {}).unwrap();
        machine.close().unwrap();
        machine.emit_entry().unwrap();
        let module: BTreeMap<_, _> = machine
            .records()
            .iter()
            .map(|record| {
                (
                    record.record,
                    parse(
                        std::str::from_utf8(
                            &machine.emitted()[record.first as usize..]
                                [..record.bytes as usize],
                        )
                        .unwrap(),
                    ),
                )
            })
            .collect();
        let mut invocation = Invocation::new();
        for (index, value) in initial.into_iter().enumerate() {
            invocation.state.insert(index * 24, value);
        }
        invocation
            .run(Run {
                code: &module[&8],
                module: &module,
                memory: &mut [],
                depth: 0,
            })
            .unwrap();
        for index in 0..4 {
            let expected =
                initial[mapping.get(index).copied().unwrap_or(index)];
            assert_eq!(
                invocation.state[&(index * 24)],
                expected,
                "argument {index}, mapping {mapping:?}"
            );
        }
    }
}

// This evaluates only the emitted entry state initializer. Launch dispatch and
// CUDA transport still require the registered physical executor.
fn initialize_from_entry(invocation: &mut Invocation, text: &str) {
    let entry = text.split(".visible .entry ").nth(1).unwrap();
    let stores = entry
        .lines()
        .filter(|line| line.trim().starts_with("st.u64 [%state+"))
        .collect::<Vec<_>>()
        .join(
            "
",
        );
    assert!(!stores.is_empty(), "entry has no register initialization");
    invocation
        .run(Run {
            code: &parse(&stores),
            module: &BTreeMap::new(),
            memory: &mut [],
            depth: 0,
        })
        .unwrap();
}

#[test]
fn entry_only_reads_staged_offset_and_length_without_a_call() {
    let mut object = vec![0; BYTES];
    let mut machine = polytime_machine_gpu::NativeMachine::<16, 1>::new(
        &mut object,
        options(),
    )
    .unwrap();
    polytime_core::environment::Environment::registers(&mut machine)[0] = 8;
    polytime_core::environment::Environment::registers(&mut machine)[1] = 64;
    machine.open(23).unwrap();
    machine
        .emit_XLoad64LeO64(&carried::XLoad64LeO64 {
            value: integer(Register::R2),
            base: integer(Register::R0),
            displacement: 0,
        })
        .unwrap();
    machine
        .emit_Xadd64(&carried::Xadd64 {
            into: integer(Register::R0),
            lhs: integer(Register::R2),
            rhs: integer(Register::R1),
        })
        .unwrap();
    machine.emit_Ret(&carried::Ret {}).unwrap();
    machine.close().unwrap();
    machine.emit_entry().unwrap();
    let text = std::str::from_utf8(machine.emitted()).unwrap();
    let record = machine.records()[0];
    let code = parse(
        std::str::from_utf8(
            &machine.emitted()[record.first as usize..]
                [..record.bytes as usize],
        )
        .unwrap(),
    );
    assert!(!code.iter().any(|i| matches!(i, Instruction::Call { .. })));
    let mut invocation = Invocation::new();
    initialize_from_entry(&mut invocation, text);
    let mut memory = [0xa5; 64];
    memory[8..16].copy_from_slice(&0x1234_5678_9abc_def0_u64.to_le_bytes());
    let expected = memory;
    let answer = invocation
        .run(Run {
            code: &code,
            module: &BTreeMap::new(),
            memory: &mut memory,
            depth: 0,
        })
        .unwrap();
    assert_eq!(answer, 0x1234_5678_9abc_df30);
    assert_eq!(memory, expected);
    let directory = std::env::temp_dir();
    let source = directory.join("gpu-entry-only-abi.ptx");
    fs::write(&source, text).unwrap();
    fs::write(directory.join("gpu-entry-only-abi-input.bin"), memory).unwrap();
    fs::write(directory.join("gpu-entry-only-abi-expected.bin"), expected)
        .unwrap();
    if Command::new("ptxas").arg("--version").output().is_ok() {
        let output = Command::new("ptxas")
            .arg("--gpu-name=sm_70")
            .arg(&source)
            .arg("-o")
            .arg(source.with_extension("cubin"))
            .output()
            .unwrap();
        fs::write(
            directory.join("gpu-entry-only-abi.ptxas.log"),
            &output.stderr,
        )
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
