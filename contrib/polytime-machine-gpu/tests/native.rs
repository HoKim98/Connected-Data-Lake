//! Independent execution of the emitted PTX subset, plus NVIDIA assembly.
//!
//! This fixture models PTX instructions, never PolyASM instructions. It is
//! not a CUDA driver and does not claim physical device execution.

use polyasm_format::{
    bank::IntegerFile,
    operands::{OpCode, carried},
    register::{Banked, Register},
    spill::Slot,
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_gpu::{GpuMachine, GpuMachineOptions, Selected};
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
            ["mov.u64", into, from] => Instruction::Copy {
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
            ["call.uni", "%answer", record, "%given"] => Instruction::Call {
                record: record
                    .strip_prefix("native_r")
                    .expect("record name")
                    .parse()
                    .expect("record"),
            },
            ["ld.global.u64", into, address] => Instruction::Load {
                into: register(into),
                address: value(address),
            },
            ["st.global.u64", address, from] => Instruction::Store {
                address: value(address),
                from: value(from),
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
            registers: BTreeMap::new(),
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
                    let answer = Invocation::new().run(Run {
                        code: module.get(&record).expect("declared callee"),
                        module: module,
                        memory: memory,
                        depth: depth + 1,
                    })?;
                    self.registers.insert(NativeRegister::Return, answer);
                }
                Instruction::Load { into, address } => {
                    let first = usize::try_from(self.read(address))
                        .expect("guest address");
                    self.registers.insert(
                        into,
                        u64::from_le_bytes(
                            memory[first..first + 8]
                                .try_into()
                                .expect("guest memory"),
                        ),
                    );
                }
                Instruction::Store { address, from } => {
                    let first = usize::try_from(self.read(address))
                        .expect("guest address");
                    memory[first..first + 8]
                        .copy_from_slice(&self.read(from).to_le_bytes());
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
        GpuMachine::<32, 1>::new(&mut object, options()).expect("machine");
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
            let machine = GpuMachine::<32, 1>::new(&mut object, options())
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
        GpuMachine::<32, 1>::new(&mut object, options()).expect("machine");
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
        GpuMachine::<32, 513>::new(&mut object, options()).expect("machine");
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
        GpuMachine::<32, 1>::new(&mut object, options()).expect("machine");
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
        GpuMachine::<32, 2>::new(&mut object, options()).expect("machine");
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
        GpuMachine::<32, 2>::new(&mut object, options()).expect("machine");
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
        GpuMachine::<8, 1>::new(&mut object, options()).expect("machine");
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
        let machine =
            GpuMachine::<32, 1>::new(&mut object, options()).expect("machine");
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
        GpuMachine::<32, 1>::new(&mut object, options()).expect("machine");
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
