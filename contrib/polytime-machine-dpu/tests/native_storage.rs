//! Full-width native results from assembled and linked AArch64 Linux images.

use polyasm_format::{
    bank::IntegerFile,
    operands::{OpCode, carried},
    register::{Banked, Register},
    spill::Slot,
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_dpu::{DpuMachine, DpuMachineOptions, Selected};
use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::PathBuf,
    process::{Command, Output},
};

#[derive(Clone, Copy, Debug)]
enum Road {
    Direct,
    Selected,
}

struct Body<'a> {
    record: u32,
    rows: &'a [OpCode<'a>],
    landings: &'a [u32],
}

struct Image<'a> {
    bodies: &'a [Body<'a>],
    road: Road,
    startup: &'a str,
}

struct Execution<'a> {
    name: &'a str,
    assembly: &'a str,
}

struct Constant {
    register: Register,
    value: u64,
}

impl Constant {
    fn opcode(self) -> OpCode<'static> {
        OpCode::Xconst64(carried::Xconst64 {
            into: integer(self.register),
            immediate: self.value.cast_signed(),
        })
    }
}

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn image(request: Image<'_>) -> String {
    let mut object = vec![0; 1 << 20];
    let mut machine = DpuMachine::<19, 512>::new(
        &mut object,
        DpuMachineOptions {
            frame_bytes: 4096,
            module_prefix: "native".into(),
            registered_window: true,
            vector_registers: None,
        },
    )
    .unwrap();
    let mut assembly = String::new();
    let mut copied = 0;
    for body in request.bodies {
        machine.open(body.record).unwrap();
        assembly.push_str(
            std::str::from_utf8(&machine.emitted()[copied..]).unwrap(),
        );
        copied = machine.emitted().len();
        match request.road {
            Road::Direct => {
                for (index, row) in body.rows.iter().enumerate() {
                    let step = u32::try_from(index).unwrap();
                    if body.landings.contains(&step) {
                        machine.emit_label(Labeled { step }).unwrap();
                    }
                    machine.emit(row).unwrap();
                }
                assembly.push_str(
                    std::str::from_utf8(&machine.emitted()[copied..]).unwrap(),
                );
            }
            Road::Selected => {
                let mut selected = Vec::new();
                for row in body.rows {
                    let mut slot = [Selected::default()];
                    let count = machine
                        .select(Selecting {
                            into: &mut slot,
                            opcode: row,
                        })
                        .unwrap();
                    assert_eq!(count, 1);
                    selected.push(slot[0]);
                }
                let mut body_bytes = vec![0; 1 << 20];
                let count = machine
                    .finish(Finishing {
                        emits: &selected,
                        into: &mut body_bytes,
                    })
                    .unwrap();
                assembly.push_str(
                    std::str::from_utf8(&body_bytes[..count]).unwrap(),
                );
            }
        }
        copied = machine.emitted().len();
        machine.close().unwrap();
        assembly.push_str(
            std::str::from_utf8(&machine.emitted()[copied..]).unwrap(),
        );
        copied = machine.emitted().len();
    }
    machine.emit_table().unwrap();
    assembly
        .push_str(std::str::from_utf8(&machine.emitted()[copied..]).unwrap());
    assembly.push_str(".data\n.balign 16\nwindow:\n.fill 4096, 1, 165\n.text\n.globl _start\n_start:\n    adrp x19, window\n    add x19, x19, :lo12:window\n");
    assembly.push_str(request.startup);
    assembly
}

fn execute(request: Execution<'_>) -> Output {
    let root = PathBuf::from(
        std::env::var_os("TMPDIR")
            .expect("native tests require an explicit build filesystem"),
    );
    let directory =
        root.join(format!("dpu-{}-{}", std::process::id(), request.name));
    fs::create_dir_all(&directory).unwrap();
    let source = directory.join("image.s");
    let object = directory.join("image.o");
    let binary = directory.join("image.elf");
    fs::write(&source, request.assembly).unwrap();
    let assembled = Command::new("aarch64-linux-gnu-as")
        .arg("-march=armv8.1-a+lse")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        assembled.status.success(),
        "{}: {}",
        request.name,
        String::from_utf8_lossy(&assembled.stderr)
    );
    let linked = Command::new("aarch64-linux-gnu-ld")
        .args(["-e", "_start"])
        .arg(&object)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "{}: {}",
        request.name,
        String::from_utf8_lossy(&linked.stderr)
    );
    Command::new("qemu-aarch64").arg(&binary).output().unwrap()
}

const ANSWER: &str = "    bl native_r0\n    str x0, [sp, #-16]!\n    mov x0, #1\n    mov x1, sp\n    mov x2, #8\n    mov x8, #64\n    svc #0\n    mov x0, #0\n    mov x8, #93\n    svc #0\n";
const RETURN: OpCode<'static> = OpCode::Ret(carried::Ret {});

#[test]
fn bswap16_exhausts_values_aliasing_and_upper_bit_poison_on_aarch64() {
    let distinct = [
        OpCode::Bswap16(carried::Bswap16 {
            into: integer(Register::R0),
            from: integer(Register::R1),
        }),
        RETURN,
    ];
    let alias = [
        OpCode::Bswap16(carried::Bswap16 {
            into: integer(Register::R0),
            from: integer(Register::R0),
        }),
        RETURN,
    ];
    let bodies = [
        Body {
            record: 0,
            rows: &distinct,
            landings: &[],
        },
        Body {
            record: 1,
            rows: &alias,
            landings: &[],
        },
    ];
    let mut startup = String::new();
    for (ordinal, poison) in [
        0_u64,
        0xffff_ffff_ffff_0000,
        0x8000_0000_0000_0000,
        0x1234_5678_fedc_0000,
    ]
    .into_iter()
    .enumerate()
    {
        startup.push_str(&format!("    mov x22, #0\n    ldr x23, ={poison}\n.Lpoison_{ordinal}:\n    and x24, x22, #255\n    lsl x24, x24, #8\n    lsr x20, x22, #8\n    orr x24, x24, x20\n    orr x1, x22, x23\n    bl native_r0\n    cmp x0, x24\n    b.ne .Lfailed\n    orr x20, x22, x23\n    cmp x1, x20\n    b.ne .Lfailed\n    orr x0, x22, x23\n    bl native_r1\n    cmp x0, x24\n    b.ne .Lfailed\n    add x22, x22, #1\n    cmp x22, #16, lsl #12\n    b.ne .Lpoison_{ordinal}\n"));
    }
    startup.push_str("    mov x0, #0\n    b .Lexit\n.Lfailed:\n    mov x0, #1\n.Lexit:\n    mov x8, #93\n    svc #0\n");
    for road in [Road::Direct, Road::Selected] {
        let assembly = image(Image {
            bodies: &bodies,
            road,
            startup: &startup,
        });
        let result = execute(Execution {
            name: &format!("bswap16-{road:?}"),
            assembly: &assembly,
        });
        assert!(result.status.success(), "{road:?}: {:?}", result.status);
    }
}

#[test]
fn every_private_cell_roundtrips_full_width_through_guest_frame_changes() {
    let mut rows = Vec::new();
    let mut expected = Vec::new();
    rows.push(
        Constant {
            register: Register::R1,
            value: 0,
        }
        .opcode(),
    );
    for index in 0_u16..128 {
        let value = 0xfedc_ba98_7654_0000 | u64::from(index);
        expected.extend_from_slice(&value.to_le_bytes());
        rows.push(
            Constant {
                register: Register::R2,
                value,
            }
            .opcode(),
        );
        rows.push(OpCode::XSpill64(carried::XSpill64 {
            slot: Slot { index },
            value: integer(Register::R2),
        }));
    }
    rows.push(OpCode::StackAlloc32(carried::StackAlloc32 { word: 256 }));
    rows.push(
        Constant {
            register: Register::R2,
            value: 0,
        }
        .opcode(),
    );
    rows.push(OpCode::StackFree32(carried::StackFree32 { word: 256 }));
    for index in 0_u16..128 {
        rows.push(OpCode::XRestore64(carried::XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index },
        }));
        rows.push(OpCode::XStore64LeO32(carried::XStore64LeO32 {
            value: integer(Register::R0),
            base: integer(Register::R1),
            displacement: i32::from(index) * 8,
        }));
    }
    rows.push(RETURN);
    let bodies = [Body {
        record: 0,
        rows: &rows,
        landings: &[],
    }];
    let startup = "    bl native_r0\n    mov x0, #1\n    mov x1, x19\n    mov x2, #1024\n    mov x8, #64\n    svc #0\n    mov x0, #0\n    mov x8, #93\n    svc #0\n";
    for road in [Road::Direct, Road::Selected] {
        let assembly = image(Image {
            bodies: &bodies,
            road,
            startup,
        });
        let result = execute(Execution {
            name: &format!("slots-{road:?}"),
            assembly: &assembly,
        });
        assert!(result.status.success());
        assert_eq!(result.stdout, expected);
    }
}

#[test]
fn a_caller_private_value_survives_direct_and_indirect_callees() {
    let expected = 0xfedc_ba98_7654_3210_u64;
    for indirect in [false, true] {
        let caller = [
            Constant {
                register: Register::R4,
                value: expected,
            }
            .opcode(),
            OpCode::XSpill64(carried::XSpill64 {
                slot: Slot { index: 127 },
                value: integer(Register::R4),
            }),
            Constant {
                register: Register::R5,
                value: 1,
            }
            .opcode(),
            if indirect {
                OpCode::CallIndirect(carried::CallIndirect {
                    target: integer(Register::R5),
                })
            } else {
                OpCode::Call(carried::Call { record: 1 })
            },
            OpCode::XRestore64(carried::XRestore64 {
                answer: integer(Register::R0),
                slot: Slot { index: 127 },
            }),
            RETURN,
        ];
        let callee = [
            Constant {
                register: Register::R4,
                value: 0x1111_2222_3333_4444,
            }
            .opcode(),
            OpCode::XSpill64(carried::XSpill64 {
                slot: Slot { index: 127 },
                value: integer(Register::R4),
            }),
            OpCode::Call(carried::Call { record: 2 }),
            OpCode::XRestore64(carried::XRestore64 {
                answer: integer(Register::R0),
                slot: Slot { index: 127 },
            }),
            RETURN,
        ];
        let leaf = [
            Constant {
                register: Register::R4,
                value: u64::MAX,
            }
            .opcode(),
            OpCode::XSpill64(carried::XSpill64 {
                slot: Slot { index: 127 },
                value: integer(Register::R4),
            }),
            RETURN,
        ];
        let bodies = [
            Body {
                record: 0,
                rows: &caller,
                landings: &[],
            },
            Body {
                record: 1,
                rows: &callee,
                landings: &[],
            },
            Body {
                record: 2,
                rows: &leaf,
                landings: &[],
            },
        ];
        for road in [Road::Direct, Road::Selected] {
            let assembly = image(Image {
                bodies: &bodies,
                road,
                startup: ANSWER,
            });
            let result = execute(Execution {
                name: &format!("nested-{indirect}-{road:?}"),
                assembly: &assembly,
            });
            assert!(result.status.success());
            assert_eq!(result.stdout, expected.to_le_bytes());
        }
    }
}

#[test]
fn all_named_argument_calls_snapshot_overlapping_register_sources() {
    let values = [
        0x1122_3344_5566_7788,
        0x8877_6655_4433_2211,
        0xdead_beef_8765_4321,
        0x1234_5678_9abc_def0,
    ];
    let calls = [
        OpCode::Call1(carried::Call1 {
            argument0: integer(Register::R1),
            record: 1,
        }),
        OpCode::Call2(carried::Call2 {
            argument0: integer(Register::R1),
            argument1: integer(Register::R0),
            record: 1,
        }),
        OpCode::Call3(carried::Call3 {
            argument0: integer(Register::R1),
            argument1: integer(Register::R0),
            argument2: integer(Register::R3),
            record: 1,
        }),
        OpCode::Call4(carried::Call4 {
            argument0: integer(Register::R1),
            argument1: integer(Register::R0),
            argument2: integer(Register::R3),
            argument3: integer(Register::R2),
            record: 1,
        }),
    ];
    for (index, call) in calls.into_iter().enumerate() {
        let mut caller = Vec::new();
        for (register, value) in
            [Register::R0, Register::R1, Register::R2, Register::R3]
                .into_iter()
                .zip(values)
        {
            caller.push(Constant { register, value }.opcode());
        }
        caller.push(call);
        caller.push(RETURN);
        let mut callee = vec![
            Constant {
                register: Register::R8,
                value: 0,
            }
            .opcode(),
        ];
        for (ordinal, register) in
            [Register::R0, Register::R1, Register::R2, Register::R3]
                .into_iter()
                .enumerate()
                .take(index + 1)
        {
            callee.push(OpCode::XStore64LeO32(carried::XStore64LeO32 {
                value: integer(register),
                base: integer(Register::R8),
                displacement: i32::try_from(ordinal).unwrap() * 8,
            }));
        }
        callee.push(RETURN);
        let bodies = [
            Body {
                record: 0,
                rows: &caller,
                landings: &[],
            },
            Body {
                record: 1,
                rows: &callee,
                landings: &[],
            },
        ];
        let startup = format!(
            "    bl native_r0\n    mov x0, #1\n    mov x1, x19\n    mov x2, #{}\n    mov x8, #64\n    svc #0\n    mov x0, #0\n    mov x8, #93\n    svc #0\n",
            (index + 1) * 8
        );
        let expected: Vec<_> = [values[1], values[0], values[3], values[2]]
            [..index + 1]
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        for road in [Road::Direct, Road::Selected] {
            let assembly = image(Image {
                bodies: &bodies,
                road,
                startup: &startup,
            });
            let result = execute(Execution {
                name: &format!("arguments-{index}-{road:?}"),
                assembly: &assembly,
            });
            assert!(result.status.success());
            assert_eq!(result.stdout, expected);
        }
    }
}

#[test]
fn recursive_calls_restore_the_value_owned_by_each_invocation() {
    let rows = [
        OpCode::XSpill64(carried::XSpill64 {
            slot: Slot { index: 0 },
            value: integer(Register::R0),
        }),
        OpCode::BrIfXeq64I8(carried::BrIfXeq64I8 {
            lhs: integer(Register::R0),
            rhs: 0,
            target: 7,
        }),
        OpCode::Xsub64U8(carried::Xsub64U8 {
            into: integer(Register::R0),
            from: integer(Register::R0),
            immediate: 1,
        }),
        OpCode::Call(carried::Call { record: 0 }),
        OpCode::XRestore64(carried::XRestore64 {
            answer: integer(Register::R1),
            slot: Slot { index: 0 },
        }),
        OpCode::XMul64(carried::XMul64 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(Register::R1),
        }),
        RETURN,
        Constant {
            register: Register::R0,
            value: 1,
        }
        .opcode(),
        RETURN,
    ];
    let bodies = [Body {
        record: 0,
        rows: &rows,
        landings: &[7],
    }];
    for road in [Road::Direct, Road::Selected] {
        let startup = format!("    mov x0, #20\n{ANSWER}");
        let assembly = image(Image {
            bodies: &bodies,
            road,
            startup: &startup,
        });
        let result = execute(Execution {
            name: &format!("recursive-{road:?}"),
            assembly: &assembly,
        });
        assert!(result.status.success());
        assert_eq!(result.stdout, 2_432_902_008_176_640_000_u64.to_le_bytes());
    }
}

#[test]
fn undefined_restores_trap_on_the_executed_path() {
    let cases = [
        vec![
            OpCode::XRestore64(carried::XRestore64 {
                answer: integer(Register::R0),
                slot: Slot { index: 0 },
            }),
            RETURN,
        ],
        vec![
            OpCode::Jump(carried::Jump { target: 2 }),
            OpCode::XSpill64(carried::XSpill64 {
                slot: Slot { index: 0 },
                value: integer(Register::R0),
            }),
            OpCode::XRestore64(carried::XRestore64 {
                answer: integer(Register::R0),
                slot: Slot { index: 0 },
            }),
            RETURN,
        ],
    ];
    for (index, rows) in cases.iter().enumerate() {
        let bodies = [Body {
            record: 0,
            rows,
            landings: &[2],
        }];
        for road in [Road::Direct, Road::Selected] {
            let assembly = image(Image {
                bodies: &bodies,
                road,
                startup: ANSWER,
            });
            let result = execute(Execution {
                name: &format!("undefined-{index}-{road:?}"),
                assembly: &assembly,
            });
            assert_eq!(
                result.status.signal(),
                Some(5),
                "the undefined slot executes BRK, not an unrelated process failure"
            );
            assert!(result.stdout.is_empty());
        }
    }
}

#[test]
fn calls_do_not_inherit_or_reuse_another_invocations_slot_validity() {
    let caller = [
        OpCode::XSpill64(carried::XSpill64 {
            slot: Slot { index: 0 },
            value: integer(Register::R0),
        }),
        OpCode::Call(carried::Call { record: 1 }),
        RETURN,
    ];
    let callee = [
        OpCode::XRestore64(carried::XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: 0 },
        }),
        RETURN,
    ];
    let repeated = [
        OpCode::BrIfXeq64I8(carried::BrIfXeq64I8 {
            lhs: integer(Register::R0),
            rhs: 0,
            target: 3,
        }),
        OpCode::XSpill64(carried::XSpill64 {
            slot: Slot { index: 0 },
            value: integer(Register::R0),
        }),
        RETURN,
        OpCode::XRestore64(carried::XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: 0 },
        }),
        RETURN,
    ];
    for road in [Road::Direct, Road::Selected] {
        let bodies = [
            Body {
                record: 0,
                rows: &caller,
                landings: &[],
            },
            Body {
                record: 1,
                rows: &callee,
                landings: &[],
            },
        ];
        let assembly = image(Image {
            bodies: &bodies,
            road,
            startup: ANSWER,
        });
        let result = execute(Execution {
            name: &format!("inherit-{road:?}"),
            assembly: &assembly,
        });
        assert_eq!(
            result.status.signal(),
            Some(5),
            "the undefined slot executes BRK, not an unrelated process failure"
        );
        let bodies = [Body {
            record: 0,
            rows: &repeated,
            landings: &[3],
        }];
        let startup = format!(
            "    mov x0, #1\n    bl native_r0\n    mov x0, #0\n{ANSWER}"
        );
        let assembly = image(Image {
            bodies: &bodies,
            road,
            startup: &startup,
        });
        let result = execute(Execution {
            name: &format!("reuse-{road:?}"),
            assembly: &assembly,
        });
        assert_eq!(
            result.status.signal(),
            Some(5),
            "the undefined slot executes BRK, not an unrelated process failure"
        );
    }
}

#[test]
fn relocated_data_offsets_are_zero_extended_and_read_the_registered_window() {
    for address in [128_u32, 0x8765_4321] {
        let mut rows = vec![OpCode::Xpcadd(carried::Xpcadd {
            into: integer(Register::R0),
            address,
        })];
        let expected = if address == 128 {
            rows.push(OpCode::XLoad64LeO32(carried::XLoad64LeO32 {
                value: integer(Register::R0),
                base: integer(Register::R0),
                displacement: 0,
            }));
            0xa5a5_a5a5_a5a5_a5a5
        } else {
            u64::from(address)
        };
        rows.push(RETURN);
        let bodies = [Body {
            record: 0,
            rows: &rows,
            landings: &[],
        }];
        for road in [Road::Direct, Road::Selected] {
            let assembly = image(Image {
                bodies: &bodies,
                road,
                startup: ANSWER,
            });
            let result = execute(Execution {
                name: &format!("data-{address}-{road:?}"),
                assembly: &assembly,
            });
            assert!(result.status.success());
            assert_eq!(result.stdout, expected.to_le_bytes());
        }
    }
}

#[test]
fn private_slot_capacity_and_register_admission_precede_emission() {
    let mut bytes = vec![0; 65536];
    let mut machine = DpuMachine::<19, 1>::new(
        &mut bytes,
        DpuMachineOptions {
            frame_bytes: 4096,
            module_prefix: "admission".into(),
            registered_window: true,
            vector_registers: None,
        },
    )
    .unwrap();
    machine.open(0).unwrap();
    for index in [128, 256, 0xffff] {
        for row in [
            OpCode::XSpill64(carried::XSpill64 {
                slot: Slot { index },
                value: integer(Register::R0),
            }),
            OpCode::XRestore64(carried::XRestore64 {
                answer: integer(Register::R0),
                slot: Slot { index },
            }),
        ] {
            let before = machine.emitted().len();
            assert!(machine.emit(&row).is_err());
            assert_eq!(machine.emitted().len(), before);
            let mut selected = [Selected::default()];
            machine
                .select(Selecting {
                    opcode: &row,
                    into: &mut selected,
                })
                .unwrap();
            let mut output = [0; 1024];
            assert!(
                machine
                    .finish(Finishing {
                        emits: &selected,
                        into: &mut output
                    })
                    .is_err()
            );
        }
    }
    for register in [Register::R19, Register::R31] {
        let row = OpCode::Bswap16(carried::Bswap16 {
            into: integer(register),
            from: integer(Register::R0),
        });
        let before = machine.emitted().len();
        assert!(machine.emit(&row).is_err());
        assert_eq!(machine.emitted().len(), before);
    }
}

#[test]
fn byte_swaps_preserve_all_bits_of_their_independent_width_contracts() {
    let cases = [
        (
            OpCode::Bswap32(carried::Bswap32 {
                into: integer(Register::R0),
                from: integer(Register::R1),
            }),
            0x0000_0000_1032_5476_u64,
        ),
        (
            OpCode::Bswap64(carried::Bswap64 {
                into: integer(Register::R0),
                from: integer(Register::R1),
            }),
            0x1032_5476_98ba_dcfe_u64,
        ),
    ];
    for (index, (row, expected)) in cases.into_iter().enumerate() {
        let rows = [
            Constant {
                register: Register::R1,
                value: 0xfedc_ba98_7654_3210,
            }
            .opcode(),
            row,
            RETURN,
        ];
        let bodies = [Body {
            record: 0,
            rows: &rows,
            landings: &[],
        }];
        for road in [Road::Direct, Road::Selected] {
            let assembly = image(Image {
                bodies: &bodies,
                road,
                startup: ANSWER,
            });
            let result = execute(Execution {
                name: &format!("bswap-width-{index}-{road:?}"),
                assembly: &assembly,
            });
            assert!(result.status.success());
            assert_eq!(result.stdout, expected.to_le_bytes());
        }
    }
}

#[test]
fn unsigned_immediates_survive_selected_storage_at_byte_boundaries() {
    for immediate in [0_u8, 1, 127, 128, 255] {
        let initial = 0xfedc_ba98_7654_3210_u64;
        let rows = [
            Constant {
                register: Register::R0,
                value: initial,
            }
            .opcode(),
            OpCode::Xsub64U8(carried::Xsub64U8 {
                into: integer(Register::R0),
                from: integer(Register::R0),
                immediate,
            }),
            RETURN,
        ];
        let bodies = [Body {
            record: 0,
            rows: &rows,
            landings: &[],
        }];
        for road in [Road::Direct, Road::Selected] {
            let assembly = image(Image {
                bodies: &bodies,
                road,
                startup: ANSWER,
            });
            let result = execute(Execution {
                name: &format!("unsigned-{immediate}-{road:?}"),
                assembly: &assembly,
            });
            assert!(result.status.success());
            assert_eq!(
                result.stdout,
                (initial - u64::from(immediate)).to_le_bytes()
            );
        }
    }
}

#[test]
fn each_bswap16_guest_register_pair_executes_its_own_native_registers() {
    let registers = [
        Register::R0,
        Register::R1,
        Register::R2,
        Register::R3,
        Register::R4,
        Register::R5,
        Register::R6,
        Register::R7,
        Register::R8,
        Register::R9,
        Register::R10,
        Register::R11,
        Register::R12,
        Register::R13,
        Register::R14,
        Register::R15,
        Register::R16,
        Register::R17,
        Register::R18,
    ];
    let mut rows = Vec::new();
    let mut startup = String::new();
    for into in registers {
        for from in registers {
            let record = rows.len();
            rows.push([
                OpCode::Bswap16(carried::Bswap16 {
                    into: integer(into),
                    from: integer(from),
                }),
                RETURN,
            ]);
            startup.push_str(&format!("    ldr x{}, =0xfedcba987654ab12\n    bl native_r{record}\n    mov x20, #0x12ab\n    cmp x{}, x20\n    b.ne .Lpair_failure\n", from.number(), into.number()));
            if into != from {
                startup.push_str(&format!("    ldr x20, =0xfedcba987654ab12\n    cmp x{}, x20\n    b.ne .Lpair_failure\n", from.number()));
            }
        }
    }
    startup.push_str("    mov x0, #0\n    b .Lpair_exit\n.Lpair_failure:\n    mov x0, #1\n.Lpair_exit:\n    mov x8, #93\n    svc #0\n");
    let bodies: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(record, body)| Body {
            record: u32::try_from(record).unwrap(),
            rows: body,
            landings: &[],
        })
        .collect();
    for road in [Road::Direct, Road::Selected] {
        let assembly = image(Image {
            bodies: &bodies,
            road,
            startup: &startup,
        });
        let result = execute(Execution {
            name: &format!("bswap-pairs-{road:?}"),
            assembly: &assembly,
        });
        assert!(result.status.success());
    }
}

#[test]
fn selected_private_slot_identity_ignores_unrelated_metadata() {
    let mut bytes = vec![0; 65536];
    let mut machine = DpuMachine::<19, 1>::new(
        &mut bytes,
        DpuMachineOptions {
            frame_bytes: 4096,
            module_prefix: "identity".into(),
            registered_window: true,
            vector_registers: None,
        },
    )
    .unwrap();
    machine.open(0).unwrap();
    for row in [
        OpCode::XSpill64(carried::XSpill64 {
            slot: Slot { index: 127 },
            value: integer(Register::R18),
        }),
        OpCode::XRestore64(carried::XRestore64 {
            answer: integer(Register::R18),
            slot: Slot { index: 127 },
        }),
    ] {
        let mut selected = [Selected::default()];
        machine
            .select(Selecting {
                opcode: &row,
                into: &mut selected,
            })
            .unwrap();
        assert_eq!(selected[0].private_slot, Some(Slot { index: 127 }));
        let before = machine.emitted().len();
        machine.emit(&row).unwrap();
        let expected = machine.emitted()[before..].to_vec();
        selected[0].auxiliary = u32::MAX;
        selected[0].immediate = i64::MIN;
        selected[0].registers[1..].fill(Register::R31);
        let mut output = [0; 1024];
        let count = machine
            .finish(Finishing {
                emits: &selected,
                into: &mut output,
            })
            .unwrap();
        assert_eq!(&output[..count], expected);
        selected[0].private_slot = None;
        assert!(
            machine
                .finish(Finishing {
                    emits: &selected,
                    into: &mut output
                })
                .is_err()
        );
    }
}

#[test]
fn indirect_calls_use_record_identity_and_trap_for_holes_or_outside_targets() {
    let expected = 0x9876_5432_fedc_ba10_u64;
    let caller = [
        OpCode::CallIndirect(carried::CallIndirect {
            target: integer(Register::R0),
        }),
        RETURN,
    ];
    let callee = [
        Constant {
            register: Register::R0,
            value: expected,
        }
        .opcode(),
        RETURN,
    ];
    let bodies = [
        Body {
            record: 0,
            rows: &caller,
            landings: &[],
        },
        Body {
            record: 42,
            rows: &callee,
            landings: &[],
        },
    ];
    for target in [42_u64, 1, 41, 43, u64::MAX] {
        for road in [Road::Direct, Road::Selected] {
            let startup = format!("    ldr x0, ={target}\n{ANSWER}");
            let assembly = image(Image {
                bodies: &bodies,
                road,
                startup: &startup,
            });
            let result = execute(Execution {
                name: &format!("indirect-target-{target}-{road:?}"),
                assembly: &assembly,
            });
            if target == 42 {
                assert!(result.status.success());
                assert_eq!(result.stdout, expected.to_le_bytes());
            } else {
                assert_eq!(result.status.signal(), Some(5));
                assert!(result.stdout.is_empty());
            }
        }
    }
}

#[test]
fn word_addresses_wrap_before_the_registered_window_and_preserve_wide_values() {
    let expected = 0xfedc_ba98_7654_3210_u64;
    for (index, (base, displacement)) in [
        (0x1234_5678_0000_0078_u64, 8),
        (0xfedc_ba98_0000_0088, -8),
        (0xffff_ffff_ffff_ff80, 256),
    ]
    .into_iter()
    .enumerate()
    {
        let rows = [
            Constant {
                register: Register::R1,
                value: base,
            }
            .opcode(),
            Constant {
                register: Register::R2,
                value: expected,
            }
            .opcode(),
            OpCode::XStore64LeO32(carried::XStore64LeO32 {
                value: integer(Register::R2),
                base: integer(Register::R1),
                displacement,
            }),
            OpCode::XLoad64LeO32(carried::XLoad64LeO32 {
                value: integer(Register::R1),
                base: integer(Register::R1),
                displacement,
            }),
            RETURN,
        ];
        let bodies = [Body {
            record: 0,
            rows: &rows,
            landings: &[],
        }];
        let startup = "    bl native_r0\n    str x1, [sp, #-16]!\n    mov x0, #1\n    mov x1, sp\n    mov x2, #8\n    mov x8, #64\n    svc #0\n    mov x0, #1\n    add x1, x19, #120\n    mov x2, #24\n    mov x8, #64\n    svc #0\n    mov x0, #0\n    mov x8, #93\n    svc #0\n";
        let mut output = expected.to_le_bytes().to_vec();
        output.extend_from_slice(&[0xa5; 8]);
        output.extend_from_slice(&expected.to_le_bytes());
        output.extend_from_slice(&[0xa5; 8]);
        for road in [Road::Direct, Road::Selected] {
            let assembly = image(Image {
                bodies: &bodies,
                road,
                startup,
            });
            let result = execute(Execution {
                name: &format!("word-address-{index}-{road:?}"),
                assembly: &assembly,
            });
            assert!(result.status.success());
            assert_eq!(result.stdout, output);
        }
    }
}

#[test]
fn o64_addresses_keep_high_bits_and_signed_displacements_on_both_roads() {
    let expected = 0xfedc_ba98_7654_3210_u64;
    let offset = 0x1_0000_0081_u64;
    for (index, displacement) in [0, 8, -8, 65535, -65536, i32::MIN, i32::MAX]
        .into_iter()
        .enumerate()
    {
        let base = offset.checked_add_signed(-i64::from(displacement)).unwrap();
        let rows = [
            Constant {
                register: Register::R1,
                value: base,
            }
            .opcode(),
            Constant {
                register: Register::R2,
                value: expected,
            }
            .opcode(),
            OpCode::XStore64LeO64(carried::XStore64LeO64 {
                value: integer(Register::R2),
                base: integer(Register::R1),
                displacement,
            }),
            OpCode::XLoad64LeO64(carried::XLoad64LeO64 {
                value: integer(Register::R1),
                base: integer(Register::R1),
                displacement,
            }),
            RETURN,
        ];
        let bodies = [Body {
            record: 0,
            rows: &rows,
            landings: &[],
        }];
        // Reserve virtual address space, touching only two pages. Both offsets
        // are mapped: truncating O64 therefore corrupts a detectable low cell.
        let startup = format!(
            "    mov x0, #0\n    ldr x1, =0x100001000\n    mov x2, #3\n    mov x3, #0x4022\n    mov x4, #-1\n    mov x5, #0\n    mov x8, #222\n    svc #0\n    tbnz x0, #63, .Lfailed\n    mov x19, x0\n    ldr x20, =0x0123456789abcdef\n    str x20, [x19, #129]\n    ldr x21, ={offset}\n    add x21, x19, x21\n    mov x20, #0\n    str x20, [x21, #-1]\n    str x20, [x21, #7]\n    bl native_r0\n    ldr x20, ={expected}\n    cmp x1, x20\n    b.ne .Lfailed\n    cmp x2, x20\n    b.ne .Lfailed\n    ldr x21, ={offset}\n    add x21, x19, x21\n    ldr x22, [x21]\n    cmp x22, x20\n    b.ne .Lfailed\n    ldrb w22, [x21, #-1]\n    cbnz w22, .Lfailed\n    ldrb w22, [x21, #8]\n    cbnz w22, .Lfailed\n    ldr x20, [x19, #129]\n    ldr x21, =0x0123456789abcdef\n    cmp x20, x21\n    b.ne .Lfailed\n    mov x0, #0\n    b .Lexit\n.Lfailed:\n    mov x0, #1\n.Lexit:\n    mov x8, #93\n    svc #0\n"
        );
        for road in [Road::Direct, Road::Selected] {
            let assembly = image(Image {
                bodies: &bodies,
                road,
                startup: &startup,
            });
            let result = execute(Execution {
                name: &format!("o64-high-{index}-{road:?}"),
                assembly: &assembly,
            });
            assert!(
                result.status.success(),
                "{road:?} displacement={displacement}: {:?}",
                result.status
            );
        }
    }
}

#[test]
fn o64_load_and_store_preserve_every_guest_register_pair_including_aliases() {
    let mut rows = Vec::new();
    let mut startup = String::new();
    for value_register in Register::EVERY.into_iter().take(19) {
        for base_register in Register::EVERY.into_iter().take(19) {
            let value = value_register.number();
            let base = base_register.number();
            rows.push([
                OpCode::XStore64LeO64(carried::XStore64LeO64 {
                    value: integer(value_register),
                    base: integer(base_register),
                    displacement: -8,
                }),
                OpCode::XLoad64LeO64(carried::XLoad64LeO64 {
                    value: integer(value_register),
                    base: integer(base_register),
                    displacement: -8,
                }),
                RETURN,
            ]);
            let record = u32::from(value) * 19 + u32::from(base);
            let expected = if value == base {
                136
            } else {
                0xfedc_ba98_7654_3210_u64
            };
            startup.push_str(&format!("    ldr x{value}, ={expected}\n    mov x{base}, #136\n    bl native_r{record}\n    ldr x20, ={expected}\n    cmp x{value}, x20\n    b.ne .Lfailed\n    ldr x21, [x19, #128]\n    cmp x21, x20\n    b.ne .Lfailed\n"));
            if value != base {
                startup.push_str(&format!(
                    "    cmp x{base}, #136\n    b.ne .Lfailed\n"
                ));
            }
        }
    }
    startup.push_str("    mov x0, #0\n    b .Lexit\n.Lfailed:\n    mov x0, #1\n.Lexit:\n    mov x8, #93\n    svc #0\n");
    let bodies: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(record, rows)| Body {
            record: u32::try_from(record).unwrap(),
            rows,
            landings: &[],
        })
        .collect();
    for road in [Road::Direct, Road::Selected] {
        let assembly = image(Image {
            bodies: &bodies,
            road,
            startup: &startup,
        });
        let result = execute(Execution {
            name: &format!("o64-registers-{road:?}"),
            assembly: &assembly,
        });
        assert!(result.status.success(), "{road:?}: {:?}", result.status);
    }
}

#[test]
fn o64_rejects_unheld_registers_and_malformed_selected_displacements() {
    for row in [
        OpCode::XLoad64LeO64(carried::XLoad64LeO64 {
            value: integer(Register::R19),
            base: integer(Register::R0),
            displacement: 0,
        }),
        OpCode::XStore64LeO64(carried::XStore64LeO64 {
            value: integer(Register::R0),
            base: integer(Register::R19),
            displacement: 0,
        }),
    ] {
        let mut bytes = [0; 16384];
        let mut machine =
            DpuMachine::<19, 1>::new(&mut bytes, DpuMachineOptions::default())
                .unwrap();
        machine.open(0).unwrap();
        let before = machine.emitted().len();
        assert!(machine.emit(&row).is_err());
        assert_eq!(machine.emitted().len(), before);
        let mut selected = [Selected::default()];
        machine
            .select(Selecting {
                opcode: &row,
                into: &mut selected,
            })
            .unwrap();
        let mut output = [0xa5; 4096];
        assert!(
            machine
                .finish(Finishing {
                    emits: &selected,
                    into: &mut output
                })
                .is_err()
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));
        selected[0].registers = [Register::R0; polyasm_format::SCHEMA_SLOTS];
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
                        into: &mut output
                    })
                    .is_err()
            );
            assert!(output.iter().all(|byte| *byte == 0xa5));
        }
    }
}

#[test]
fn o64_loads_replace_poison_for_every_guest_register_pair() {
    let expected = 0x8123_4567_89ab_cdef_u64;
    let mut rows = Vec::new();
    let mut startup = String::new();
    for value_register in Register::EVERY.into_iter().take(19) {
        for base_register in Register::EVERY.into_iter().take(19) {
            rows.push([
                OpCode::XLoad64LeO64(carried::XLoad64LeO64 {
                    value: integer(value_register),
                    base: integer(base_register),
                    displacement: -8,
                }),
                RETURN,
            ]);
            let value = value_register.number();
            let base = base_register.number();
            let record = u32::from(value) * 19 + u32::from(base);
            startup.push_str(&format!("    ldr x20, ={expected}\n    str x20, [x19, #128]\n    mov x{value}, #0\n    mov x{base}, #136\n    bl native_r{record}\n    ldr x20, ={expected}\n    cmp x{value}, x20\n    b.ne .Lfailed\n"));
            if value_register != base_register {
                startup.push_str(&format!(
                    "    cmp x{base}, #136\n    b.ne .Lfailed\n"
                ));
            }
        }
    }
    startup.push_str("    mov x0, #0\n    b .Lexit\n.Lfailed:\n    mov x0, #1\n.Lexit:\n    mov x8, #93\n    svc #0\n");
    let bodies: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(record, rows)| Body {
            record: u32::try_from(record).unwrap(),
            rows,
            landings: &[],
        })
        .collect();
    for road in [Road::Direct, Road::Selected] {
        let assembly = image(Image {
            bodies: &bodies,
            road,
            startup: &startup,
        });
        let result = execute(Execution {
            name: &format!("o64-load-registers-{road:?}"),
            assembly: &assembly,
        });
        assert!(result.status.success(), "{road:?}: {:?}", result.status);
    }
}
