//! Opcode address widths govern execution, memory windows and packet proofs.

mod fixture;
#[path = "address_width/indexed_provenance.rs"]
mod indexed_provenance;

use fixture::{Body, Guest, OPERAND_OFFSET};
use polyasm_format::{
    bank::{FloatFile, IntegerFile, VectorFile},
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_backend_interpret::{
    Calling, Environment, InterpretOptions, Ranged,
    VectorFile as LentVectorFile, Vectors,
};
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    machine::Emitter,
    packet::{
        Context, ContextAddress, Identity, Lookup, Storage, StorageAddress,
        StorageOffset,
    },
};
use std::num::NonZeroUsize;
use wasm_direct_core::error::ErrorKind;

const HIGH: u64 = 0x1234_5678_0000_0000;
const PACKET_CONTEXT: ContextAddress = ContextAddress {
    value: 0xfedc_ba98_7654_3210,
};
const DATA: [u8; 64] = [0x96; 64];

struct Window {
    base: u64,
    bytes: Vec<u8>,
    writable: bool,
}

struct Lent {
    windows: Vec<Window>,
    registers: [u64; Register::WIDTH],
    floats: [u64; Register::WIDTH],
    vectors: Vec<u8>,
    vector_width: NonZeroUsize,
    reads: Vec<Ranged>,
    writes: Vec<Ranged>,
    packet_address: Option<u64>,
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            windows: Vec::new(),
            registers: [0xa5a5_a5a5_a5a5_a5a5; Register::WIDTH],
            floats: [0x5a5a_5a5a_5a5a_5a5a; Register::WIDTH],
            vectors: vec![0xa5; 64 * Register::WIDTH],
            vector_width: NonZeroUsize::new(64).unwrap(),
            reads: Vec::new(),
            writes: Vec::new(),
            packet_address: None,
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: 512,
                stack_base: HIGH + 65536,
                stack_bytes: 0,
                max_access_bytes: 64,
                read_only_bytes: 0,
            },
            ..Default::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        panic!("each memory operation must ask for its actual lent window")
    }

    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        self.reads.push(ranged);
        self.windows.iter().find_map(|window| {
            let start =
                usize::try_from(ranged.at.checked_sub(window.base)?).ok()?;
            window.bytes.get(start..start.checked_add(ranged.len)?)
        })
    }

    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        self.writes.push(ranged);
        self.windows
            .iter_mut()
            .filter(|window| window.writable)
            .find_map(|window| {
                let start =
                    usize::try_from(ranged.at.checked_sub(window.base)?)
                        .ok()?;
                window.bytes.get_mut(start..start.checked_add(ranged.len)?)
            })
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

    fn vectors(&mut self) -> Option<Vectors<'_>> {
        Vectors::try_whole_registers(LentVectorFile {
            width: self.vector_width,
            file: &mut self.vectors,
        })
    }

    fn call(&mut self, _: Calling<'_>) -> Result<usize> {
        panic!("memory has no host call")
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        panic!("the interpreter owns execution")
    }

    fn packet(&mut self, lookup: Lookup) -> Option<Context<'_>> {
        (lookup.address == PACKET_CONTEXT).then_some(Context {
            identity: Identity { value: 73 },
            address: PACKET_CONTEXT,
            storage: Storage {
                address: StorageAddress {
                    value: self.packet_address?,
                },
                bytes: &DATA,
            },
            data_start: StorageOffset { bytes: 0 },
            network_start: StorageOffset { bytes: 0 },
            mac_start: None,
            fragments: &[],
        })
    }
}

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}
const fn float(register: Register) -> Banked<FloatFile> {
    Banked {
        register,
        file: FloatFile,
    }
}
const fn vector(register: Register) -> Banked<VectorFile> {
    Banked {
        register,
        file: VectorFile,
    }
}

struct Registers {
    value: Register,
    base: Register,
    displacement: i32,
}
struct Scalar {
    load: OpCode<'static>,
    store: OpCode<'static>,
    bytes: usize,
    address_bytes: usize,
    signed: bool,
    zero: bool,
}
fn scalars(registers: Registers) -> Vec<Scalar> {
    let Registers {
        value,
        base,
        displacement,
    } = registers;
    let value = integer(value);
    let base = integer(base);
    vec![
        Scalar {
            load: OpCode::XLoad8U32O32(operands::XLoad8U32O32 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore8O32(operands::XStore8O32 {
                value,
                base,
                displacement,
            }),
            bytes: 1,
            address_bytes: 4,
            signed: false,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad8S32O32(operands::XLoad8S32O32 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore8O32(operands::XStore8O32 {
                value,
                base,
                displacement,
            }),
            bytes: 1,
            address_bytes: 4,
            signed: true,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad16LeU32O32(operands::XLoad16LeU32O32 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore16LeO32(operands::XStore16LeO32 {
                value,
                base,
                displacement,
            }),
            bytes: 2,
            address_bytes: 4,
            signed: false,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad16LeS32O32(operands::XLoad16LeS32O32 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore16LeO32(operands::XStore16LeO32 {
                value,
                base,
                displacement,
            }),
            bytes: 2,
            address_bytes: 4,
            signed: true,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad32LeO32(operands::XLoad32LeO32 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore32LeO32(operands::XStore32LeO32 {
                value,
                base,
                displacement,
            }),
            bytes: 4,
            address_bytes: 4,
            signed: false,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad32LeS64O32(operands::XLoad32LeS64O32 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore32LeO32(operands::XStore32LeO32 {
                value,
                base,
                displacement,
            }),
            bytes: 4,
            address_bytes: 4,
            signed: true,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore64LeO32(operands::XStore64LeO32 {
                value,
                base,
                displacement,
            }),
            bytes: 8,
            address_bytes: 4,
            signed: false,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore8O64(operands::XStore8O64 {
                value,
                base,
                displacement,
            }),
            bytes: 1,
            address_bytes: 8,
            signed: false,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad8S32O64(operands::XLoad8S32O64 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore8O64(operands::XStore8O64 {
                value,
                base,
                displacement,
            }),
            bytes: 1,
            address_bytes: 8,
            signed: true,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad16LeU32O64(operands::XLoad16LeU32O64 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore16LeO64(operands::XStore16LeO64 {
                value,
                base,
                displacement,
            }),
            bytes: 2,
            address_bytes: 8,
            signed: false,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad16LeS32O64(operands::XLoad16LeS32O64 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore16LeO64(operands::XStore16LeO64 {
                value,
                base,
                displacement,
            }),
            bytes: 2,
            address_bytes: 8,
            signed: true,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad32LeO64(operands::XLoad32LeO64 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore32LeO64(operands::XStore32LeO64 {
                value,
                base,
                displacement,
            }),
            bytes: 4,
            address_bytes: 8,
            signed: false,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad32LeS64O64(operands::XLoad32LeS64O64 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore32LeO64(operands::XStore32LeO64 {
                value,
                base,
                displacement,
            }),
            bytes: 4,
            address_bytes: 8,
            signed: true,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value,
                base,
                displacement,
            }),
            bytes: 8,
            address_bytes: 8,
            signed: false,
            zero: false,
        },
        Scalar {
            load: OpCode::XLoad8U32Z(operands::XLoad8U32Z {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore8Z(operands::XStore8Z {
                value,
                base,
                displacement,
            }),
            bytes: 1,
            address_bytes: 4,
            signed: false,
            zero: true,
        },
        Scalar {
            load: OpCode::XLoad8S32Z(operands::XLoad8S32Z {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore8Z(operands::XStore8Z {
                value,
                base,
                displacement,
            }),
            bytes: 1,
            address_bytes: 4,
            signed: true,
            zero: true,
        },
        Scalar {
            load: OpCode::XLoad16LeU32Z(operands::XLoad16LeU32Z {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore16LeZ(operands::XStore16LeZ {
                value,
                base,
                displacement,
            }),
            bytes: 2,
            address_bytes: 4,
            signed: false,
            zero: true,
        },
        Scalar {
            load: OpCode::XLoad16LeS32Z(operands::XLoad16LeS32Z {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore16LeZ(operands::XStore16LeZ {
                value,
                base,
                displacement,
            }),
            bytes: 2,
            address_bytes: 4,
            signed: true,
            zero: true,
        },
        Scalar {
            load: OpCode::XLoad32LeZ(operands::XLoad32LeZ {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore32LeZ(operands::XStore32LeZ {
                value,
                base,
                displacement,
            }),
            bytes: 4,
            address_bytes: 4,
            signed: false,
            zero: true,
        },
        Scalar {
            load: OpCode::XLoad32LeS64Z(operands::XLoad32LeS64Z {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore32LeZ(operands::XStore32LeZ {
                value,
                base,
                displacement,
            }),
            bytes: 4,
            address_bytes: 4,
            signed: true,
            zero: true,
        },
        Scalar {
            load: OpCode::XLoad64LeZ(operands::XLoad64LeZ {
                value,
                base,
                displacement,
            }),
            store: OpCode::XStore64LeZ(operands::XStore64LeZ {
                value,
                base,
                displacement,
            }),
            bytes: 8,
            address_bytes: 4,
            signed: false,
            zero: true,
        },
    ]
}

struct Program<'a> {
    instructions: &'a [OpCode<'a>],
    observe: Option<Register>,
    shape: ShapeOptions,
}
fn program(program: Program<'_>) -> Bodies {
    let mut body = Body::new(OPERAND_OFFSET);
    for instruction in program.instructions {
        body.emit(instruction).unwrap();
    }
    if let Some(value) = program.observe {
        body.emit(&OpCode::Xmov(operands::Xmov {
            into: integer(Register::R0),
            from: integer(value),
        }))
        .unwrap();
    }
    body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    let mut guest = Guest::default();
    guest.record("address", body);
    guest.enter(0);
    shape_ir(
        &Bodies::open(&guest.build().unwrap()).unwrap(),
        &program.shape,
        &mut Metrics::default(),
    )
    .unwrap()
}
struct Execution<'a> {
    program: &'a Bodies,
    environment: &'a mut Lent,
}
fn execute(execution: Execution<'_>) -> Result<()> {
    polytime_backend_interpret::run(
        execution.program,
        0,
        execution.environment,
        &InterpretOptions::default(),
        &(),
    )?;
    Ok(())
}

#[test]
fn all_integer_widths_signedness_and_aliases_use_the_declared_base() {
    let mut executions = 0;
    for value in [Register::R0, Register::R5, Register::R31] {
        for base in [Register::R0, Register::R5, Register::R31] {
            for (base_bits, displacement, narrow_address, wide_address) in [
                (HIGH + 64, 3, 67, HIGH + 67),
                (HIGH + 64, -3, 61, HIGH + 61),
                (HIGH + 0x8000_0040, i32::MIN, 64, HIGH + 64),
                (
                    HIGH + u32::MAX as u64,
                    65,
                    0x1_0000_0040,
                    HIGH + 0x1_0000_0040,
                ),
            ] {
                for scalar in scalars(Registers {
                    value,
                    base,
                    displacement,
                }) {
                    for shape in
                        [ShapeOptions::inert(), ShapeOptions::default()]
                    {
                        let load = program(Program {
                            instructions: &[scalar.load.clone()],
                            observe: Some(value),
                            shape: shape.clone(),
                        });
                        let store = program(Program {
                            instructions: &[scalar.store.clone()],
                            observe: None,
                            shape,
                        });
                        let address = if scalar.address_bytes == 4 {
                            narrow_address
                        } else {
                            wide_address
                        };
                        for input in
                            [0_u64, 42, 0x8877_6655_4433_2211, u64::MAX]
                        {
                            let mut lent = Lent::default();
                            lent.registers[base.number() as usize] = base_bits;
                            lent.windows.push(Window {
                                base: address,
                                bytes: input.to_le_bytes().to_vec(),
                                writable: true,
                            });
                            let unrelated = if scalar.address_bytes == 4 {
                                wide_address
                            } else {
                                narrow_address
                            };
                            lent.windows.push(Window {
                                base: unrelated,
                                bytes: vec![0x37; 8],
                                writable: true,
                            });
                            execute(Execution {
                                program: &load,
                                environment: &mut lent,
                            })
                            .unwrap();
                            let mask = u64::MAX >> (64 - scalar.bytes * 8);
                            let narrow = input & mask;
                            let expected = if scalar.signed
                                && (narrow & (1 << (scalar.bytes * 8 - 1))) != 0
                            {
                                narrow | !mask
                            } else {
                                narrow
                            };
                            assert_eq!(
                                lent.registers[0], expected,
                                "{:?}",
                                scalar.load
                            );
                            assert_eq!(lent.reads.len(), 1);
                            assert_eq!(lent.reads[0].at, address);
                            assert!(lent.writes.is_empty());
                            assert_eq!(
                                lent.windows[0].bytes,
                                input.to_le_bytes()
                            );
                            assert_eq!(lent.windows[1].bytes, [0x37; 8]);
                            executions += 1;

                            lent.registers[value.number() as usize] = input;
                            lent.registers[base.number() as usize] = base_bits;
                            let written =
                                if value == base { base_bits } else { input };
                            lent.reads.clear();
                            execute(Execution {
                                program: &store,
                                environment: &mut lent,
                            })
                            .unwrap();
                            assert!(lent.reads.is_empty());
                            assert_eq!(lent.writes.len(), 1);
                            assert_eq!(lent.writes[0].at, address);
                            assert_eq!(
                                &lent.windows[0].bytes[..scalar.bytes],
                                &written.to_le_bytes()[..scalar.bytes]
                            );
                            assert_eq!(
                                &lent.windows[0].bytes[scalar.bytes..],
                                &input.to_le_bytes()[scalar.bytes..]
                            );
                            assert_eq!(lent.windows[1].bytes, [0x37; 8]);
                            executions += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(executions, 12096);
}

#[test]
fn negative_offsets_overflow_null_bases_and_lent_window_permissions_are_distinct()
 {
    let mut executions = 0;
    for (base_bits, displacement) in [
        (0_u64, -1),
        (u64::MAX, 1),
        (u64::MAX - 3, 0),
        (HIGH, 16),
        (0, 16),
    ] {
        for scalar in scalars(Registers {
            value: Register::R0,
            base: Register::R1,
            displacement,
        }) {
            let narrow = if scalar.address_bytes == 4 {
                base_bits & u32::MAX as u64
            } else {
                base_bits
            };
            let target = narrow.checked_add_signed(displacement as i64);
            let arithmetic_valid = target
                .and_then(|at| at.checked_add(scalar.bytes as u64))
                .is_some()
                && !(scalar.zero && narrow == 0);
            for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                for write in [false, true] {
                    let operation = if write {
                        scalar.store.clone()
                    } else {
                        scalar.load.clone()
                    };
                    let bodies = program(Program {
                        instructions: &[operation],
                        observe: if write { None } else { Some(Register::R0) },
                        shape: shape.clone(),
                    });
                    for writable in [false, true] {
                        let mut lent = Lent::default();
                        lent.registers[1] = base_bits;
                        let at = target.unwrap_or(0);
                        lent.windows.push(Window {
                            base: at,
                            bytes: vec![0x96; scalar.bytes],
                            writable,
                        });
                        let result = execute(Execution {
                            program: &bodies,
                            environment: &mut lent,
                        });
                        assert_eq!(
                            result.is_ok(),
                            arithmetic_valid && (!write || writable),
                            "{:?} base={base_bits:#x} displacement={displacement}",
                            scalar.load
                        );
                        if !arithmetic_valid {
                            assert!(lent.reads.is_empty());
                            assert!(lent.writes.is_empty());
                        } else if write && !writable {
                            assert_eq!(
                                *result.unwrap_err().kind(),
                                ErrorKind::PermissionDenied
                            );
                        }
                        if !write || !writable || !arithmetic_valid {
                            assert_eq!(
                                lent.windows[0].bytes,
                                vec![0x96; scalar.bytes]
                            );
                        }
                        executions += 1;
                    }
                    let mut lent = Lent::default();
                    lent.registers[1] = base_bits;
                    lent.windows.push(Window {
                        base: target.unwrap_or(0),
                        bytes: vec![0x96; scalar.bytes - 1],
                        writable: true,
                    });
                    assert!(
                        execute(Execution {
                            program: &bodies,
                            environment: &mut lent
                        })
                        .is_err()
                    );
                    executions += 1;
                }
            }
        }
    }
    assert_eq!(executions, 1260);
}

#[test]
fn floating_and_vector_accesses_use_narrow_addresses_and_the_lent_memory_window()
 {
    let mut executions = 0;
    for displacement in [-3, 3, i32::MIN] {
        let base = if displacement == i32::MIN {
            HIGH + 0x8000_0040
        } else {
            HIGH + 64
        };
        let at = if displacement == i32::MIN {
            64
        } else {
            (64_i64 + i64::from(displacement)) as u64
        };
        for (load, store, bytes) in [
            (
                OpCode::Fload32LeO32(operands::Fload32LeO32 {
                    value: float(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                OpCode::Fstore32LeO32(operands::Fstore32LeO32 {
                    value: float(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                4,
            ),
            (
                OpCode::Fload64LeO32(operands::Fload64LeO32 {
                    value: float(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                OpCode::Fstore64LeO32(operands::Fstore64LeO32 {
                    value: float(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                8,
            ),
            (
                OpCode::Fload32LeZ(operands::Fload32LeZ {
                    value: float(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                OpCode::Fstore32LeZ(operands::Fstore32LeZ {
                    value: float(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                4,
            ),
            (
                OpCode::Fload64LeZ(operands::Fload64LeZ {
                    value: float(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                OpCode::Fstore64LeZ(operands::Fstore64LeZ {
                    value: float(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                8,
            ),
        ] {
            for writable in [false, true] {
                let bodies = program(Program {
                    instructions: &[load, store],
                    observe: None,
                    shape: ShapeOptions::inert(),
                });
                let mut lent = Lent::default();
                lent.registers[1] = base;
                lent.windows.push(Window {
                    base: at,
                    bytes: vec![0x96; bytes],
                    writable,
                });
                let result = execute(Execution {
                    program: &bodies,
                    environment: &mut lent,
                });
                assert_eq!(result.is_ok(), writable);
                if !writable {
                    assert_eq!(
                        *result.unwrap_err().kind(),
                        ErrorKind::PermissionDenied
                    );
                }
                assert_eq!(
                    lent.floats[1],
                    u64::from_le_bytes([0x96; 8])
                        & (u64::MAX >> (64 - bytes * 8))
                );
                assert_eq!(lent.registers[1], base);
                assert!(
                    lent.reads
                        .iter()
                        .chain(lent.writes.iter())
                        .all(|range| range.at == at && range.len == bytes)
                );
                assert_eq!(lent.windows[0].bytes, vec![0x96; bytes]);
                executions += 1;
            }
        }
        for (load, store, bytes) in [
            (
                OpCode::VectorLoadX128(operands::VectorLoadX128 {
                    value: vector(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                OpCode::VectorStoreX128(operands::VectorStoreX128 {
                    value: vector(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                16,
            ),
            (
                OpCode::VectorLoadX256(operands::VectorLoadX256 {
                    value: vector(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                OpCode::VectorStoreX256(operands::VectorStoreX256 {
                    value: vector(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                32,
            ),
            (
                OpCode::VectorLoadX512(operands::VectorLoadX512 {
                    value: vector(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                OpCode::VectorStoreX512(operands::VectorStoreX512 {
                    value: vector(Register::R1),
                    base: integer(Register::R1),
                    displacement,
                }),
                64,
            ),
        ] {
            for writable in [false, true] {
                let bodies = program(Program {
                    instructions: &[load, store],
                    observe: None,
                    shape: ShapeOptions::inert(),
                });
                let mut lent = Lent {
                    vector_width: NonZeroUsize::new(bytes).unwrap(),
                    ..Default::default()
                };
                lent.registers[1] = base;
                let expected: Vec<_> = (0..bytes)
                    .map(|index| (index as u8).wrapping_mul(73))
                    .collect();
                lent.windows.push(Window {
                    base: at,
                    bytes: expected.clone(),
                    writable,
                });
                let result = execute(Execution {
                    program: &bodies,
                    environment: &mut lent,
                });
                assert_eq!(result.is_ok(), writable);
                if !writable {
                    assert_eq!(
                        *result.unwrap_err().kind(),
                        ErrorKind::PermissionDenied
                    );
                }
                assert_eq!(&lent.vectors[bytes..bytes * 2], &expected);
                assert_eq!(lent.registers[1], base);
                assert!(
                    lent.reads
                        .iter()
                        .chain(lent.writes.iter())
                        .all(|range| range.at == at && range.len == bytes)
                );
                assert_eq!(lent.windows[0].bytes, expected);
                executions += 1;
            }
        }
    }
    assert_eq!(executions, 42);
}

fn boundaries() -> Vec<OpCode<'static>> {
    vec![
        OpCode::PacketDataStart(operands::PacketDataStart {
            answer: integer(Register::R1),
            context: integer(Register::R6),
        }),
        OpCode::PacketDataEnd(operands::PacketDataEnd {
            answer: integer(Register::R2),
            context: integer(Register::R6),
        }),
    ]
}

#[test]
fn packet_proofs_survive_narrow_spill_addresses_but_never_pointer_truncation() {
    let mut executions = 0;
    for address in [64_u64, HIGH + 64] {
        for narrow_packet in [false, true] {
            for partial in [false, true] {
                for proof in [false, true] {
                    for shape in
                        [ShapeOptions::inert(), ShapeOptions::default()]
                    {
                        let mut instructions = boundaries();
                        if proof {
                            instructions.push(OpCode::PacketDataRange(
                                operands::PacketDataRange {
                                    answer: integer(Register::R3),
                                    start: integer(Register::R1),
                                    end: integer(Register::R2),
                                    length: 8,
                                },
                            ));
                        }
                        instructions.push(OpCode::XStore64LeO32(
                            operands::XStore64LeO32 {
                                value: integer(Register::R1),
                                base: integer(Register::R4),
                                displacement: -8,
                            },
                        ));
                        if partial {
                            // Numerically preserve the pointer while erasing
                            // the full-width proof.
                            instructions.push(OpCode::XStore8O32(
                                operands::XStore8O32 {
                                    value: integer(Register::R5),
                                    base: integer(Register::R7),
                                    displacement: 7,
                                },
                            ));
                        }
                        instructions.push(OpCode::XLoad64LeO32(
                            operands::XLoad64LeO32 {
                                value: integer(Register::R1),
                                base: integer(Register::R7),
                                displacement: 0,
                            },
                        ));
                        instructions.push(if narrow_packet {
                            OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                                value: integer(Register::R0),
                                base: integer(Register::R1),
                                displacement: 0,
                            })
                        } else {
                            OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                                value: integer(Register::R0),
                                base: integer(Register::R1),
                                displacement: 0,
                            })
                        });
                        let bodies = program(Program {
                            instructions: &instructions,
                            observe: Some(Register::R0),
                            shape,
                        });
                        let mut lent = Lent {
                            packet_address: Some(address),
                            ..Default::default()
                        };
                        lent.registers[4] = HIGH + 264;
                        lent.registers[5] = address >> 56;
                        lent.registers[6] = PACKET_CONTEXT.value;
                        lent.registers[7] = 256;
                        lent.windows.push(Window {
                            base: 256,
                            bytes: vec![0; 8],
                            writable: true,
                        });
                        let result = execute(Execution {
                            program: &bodies,
                            environment: &mut lent,
                        });
                        let valid = proof
                            && !partial
                            && (!narrow_packet || address <= u32::MAX as u64);
                        assert_eq!(
                            result.is_ok(),
                            valid,
                            "address={address:#x} narrow={narrow_packet} partial={partial} proof={proof}"
                        );
                        if valid {
                            assert_eq!(
                                lent.registers[0],
                                u64::from_le_bytes([0x96; 8])
                            );
                        }
                        assert_eq!(
                            lent.windows[0].bytes,
                            address.to_le_bytes()
                        );
                        executions += 1;
                    }
                }
            }
        }
    }
    assert_eq!(executions, 32);
}

#[test]
fn scalar_float_and_vector_packet_loads_check_the_same_original_window() {
    let mut executions = 0;
    for packet_address in [64_u64, HIGH + 64] {
        for length in [0, 3, 8, 16, 32, 64] {
            for (load, bytes, is_vector, is_float) in [
                (
                    OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                        value: integer(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                    }),
                    8,
                    false,
                    false,
                ),
                (
                    OpCode::Fload32LeO32(operands::Fload32LeO32 {
                        value: float(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                    }),
                    4,
                    false,
                    true,
                ),
                (
                    OpCode::Fload64LeO32(operands::Fload64LeO32 {
                        value: float(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                    }),
                    8,
                    false,
                    true,
                ),
                (
                    OpCode::VectorLoadX128(operands::VectorLoadX128 {
                        value: vector(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                    }),
                    16,
                    true,
                    false,
                ),
                (
                    OpCode::VectorLoadX256(operands::VectorLoadX256 {
                        value: vector(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                    }),
                    32,
                    true,
                    false,
                ),
                (
                    OpCode::VectorLoadX512(operands::VectorLoadX512 {
                        value: vector(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                    }),
                    64,
                    true,
                    false,
                ),
            ] {
                let mut instructions = boundaries();
                instructions.push(OpCode::PacketDataRange(
                    operands::PacketDataRange {
                        answer: integer(Register::R3),
                        start: integer(Register::R1),
                        end: integer(Register::R2),
                        length,
                    },
                ));
                instructions.push(load);
                let bodies = program(Program {
                    instructions: &instructions,
                    observe: None,
                    shape: ShapeOptions::inert(),
                });
                let mut lent = Lent {
                    packet_address: Some(packet_address),
                    vector_width: NonZeroUsize::new(if is_vector {
                        bytes
                    } else {
                        64
                    })
                    .unwrap(),
                    ..Default::default()
                };
                lent.registers[6] = PACKET_CONTEXT.value;
                // Neither same-numbered guest memory nor the high twin may
                // replace packet proof.
                lent.windows.push(Window {
                    base: 64,
                    bytes: vec![0x37; 64],
                    writable: true,
                });
                lent.windows.push(Window {
                    base: HIGH + 64,
                    bytes: vec![0x73; 64],
                    writable: true,
                });
                let result = execute(Execution {
                    program: &bodies,
                    environment: &mut lent,
                });
                let valid = packet_address == 64 && length as usize >= bytes;
                assert_eq!(result.is_ok(), valid);
                if valid {
                    if is_vector {
                        assert_eq!(&lent.vectors[..bytes], &DATA[..bytes]);
                    } else if is_float {
                        assert_eq!(
                            lent.floats[0],
                            u64::from_le_bytes([0x96; 8])
                                & (u64::MAX >> (64 - bytes * 8))
                        );
                    } else {
                        assert_eq!(
                            lent.registers[0],
                            u64::from_le_bytes([0x96; 8])
                        );
                    }
                }
                assert!(lent.reads.is_empty());
                assert!(lent.writes.is_empty());
                executions += 1;
            }
        }
    }
    assert_eq!(executions, 72);
}

#[test]
fn atomic_addresses_use_the_declared_width_displacement_and_byte_order() {
    let mut executions = 0;
    for (base, displacement) in [
        (HIGH + 64, -3),
        (HIGH + 64, 3),
        (HIGH + 0x8000_0040, i32::MIN),
        (HIGH + u64::from(u32::MAX), 65),
        (0, -1),
        (u64::MAX, 1),
        (u64::MAX - 2, 0),
    ] {
        for (operation, big) in [
            (
                OpCode::AtomicLoadI32Little(operands::AtomicLoadI32Little {
                    into: integer(Register::R0),
                    base: integer(Register::R1),
                    displacement,
                }),
                false,
            ),
            (
                OpCode::AtomicLoadI32Big(operands::AtomicLoadI32Big {
                    into: integer(Register::R0),
                    base: integer(Register::R1),
                    displacement,
                }),
                true,
            ),
        ] {
            let bodies = program(Program {
                instructions: &[operation],
                observe: Some(Register::R0),
                shape: ShapeOptions::inert(),
            });
            // The registry declares four-byte atomic addresses. Widen the
            // narrowed base for the signed displacement, as O32 does.
            let target = (base & u64::from(u32::MAX))
                .checked_add_signed(i64::from(displacement));
            let valid =
                target.and_then(|target| target.checked_add(4)).is_some();
            let mut lent = Lent::default();
            lent.registers[1] = base;
            lent.windows.push(Window {
                base: target.unwrap_or(0),
                bytes: vec![0x12, 0x34, 0x56, 0x78],
                writable: false,
            });
            if let Some(wide) = base.checked_add_signed(i64::from(displacement))
            {
                if Some(wide) != target {
                    lent.windows.push(Window {
                        base: wide,
                        bytes: vec![0x37; 4],
                        writable: false,
                    });
                }
            }
            let result = execute(Execution {
                program: &bodies,
                environment: &mut lent,
            });
            assert_eq!(result.is_ok(), valid);
            if valid {
                assert_eq!(
                    lent.registers[0],
                    if big { 0x1234_5678 } else { 0x7856_3412 }
                );
                assert_eq!(lent.reads.len(), 1);
                assert_eq!(lent.reads[0].at, target.unwrap());
            } else {
                assert!(lent.reads.is_empty());
            }
            assert!(lent.writes.is_empty());
            executions += 1;
        }
    }
    assert_eq!(executions, 14);
}

#[test]
fn packet_atomic_reads_require_the_prefix_and_no_store_can_borrow_a_memory_twin()
 {
    let mut executions = 0;
    for packet_address in [64_u64, HIGH + 64] {
        for length in [0, 3, 4, 64] {
            for (operation, load) in [
                (
                    OpCode::AtomicLoadI32Little(
                        operands::AtomicLoadI32Little {
                            into: integer(Register::R0),
                            base: integer(Register::R1),
                            displacement: 0,
                        },
                    ),
                    true,
                ),
                (
                    OpCode::AtomicLoadI32Big(operands::AtomicLoadI32Big {
                        into: integer(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                    }),
                    true,
                ),
                (
                    OpCode::AtomicStoreI32Little(
                        operands::AtomicStoreI32Little {
                            base: integer(Register::R1),
                            displacement: 0,
                            operand: integer(Register::R0),
                        },
                    ),
                    false,
                ),
                (
                    OpCode::AtomicAddI32Little(operands::AtomicAddI32Little {
                        into: integer(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                        operand: integer(Register::R0),
                    }),
                    false,
                ),
                (
                    OpCode::XStore64LeO32(operands::XStore64LeO32 {
                        value: integer(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                    }),
                    false,
                ),
                (
                    OpCode::XStore64LeO64(operands::XStore64LeO64 {
                        value: integer(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                    }),
                    false,
                ),
                (
                    OpCode::Fstore64LeO32(operands::Fstore64LeO32 {
                        value: float(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                    }),
                    false,
                ),
                (
                    OpCode::VectorStoreX512(operands::VectorStoreX512 {
                        value: vector(Register::R0),
                        base: integer(Register::R1),
                        displacement: 0,
                    }),
                    false,
                ),
            ] {
                let mut instructions = boundaries();
                instructions.push(OpCode::PacketDataRange(
                    operands::PacketDataRange {
                        answer: integer(Register::R3),
                        start: integer(Register::R1),
                        end: integer(Register::R2),
                        length,
                    },
                ));
                instructions.push(operation);
                let bodies = program(Program {
                    instructions: &instructions,
                    observe: None,
                    shape: ShapeOptions::inert(),
                });
                let mut lent = Lent {
                    packet_address: Some(packet_address),
                    ..Default::default()
                };
                lent.registers[6] = PACKET_CONTEXT.value;
                lent.windows.push(Window {
                    base: 64,
                    bytes: vec![0x37; 64],
                    writable: true,
                });
                lent.windows.push(Window {
                    base: HIGH + 64,
                    bytes: vec![0x73; 64],
                    writable: true,
                });
                let result = execute(Execution {
                    program: &bodies,
                    environment: &mut lent,
                });
                let readable = load && length >= 4 && packet_address == 64;
                assert_eq!(result.is_ok(), readable);
                if readable {
                    assert_eq!(lent.registers[0], 0x9696_9696);
                } else if !load {
                    assert_eq!(
                        *result.unwrap_err().kind(),
                        ErrorKind::PermissionDenied
                    );
                } else {
                    assert_eq!(
                        *result.unwrap_err().kind(),
                        ErrorKind::InvalidInput
                    );
                }
                assert!(lent.reads.is_empty());
                assert!(lent.writes.is_empty());
                assert_eq!(lent.windows[0].bytes, vec![0x37; 64]);
                assert_eq!(lent.windows[1].bytes, vec![0x73; 64]);
                executions += 1;
            }
        }
    }
    assert_eq!(executions, 64);
}

#[test]
fn indexed_accesses_scale_both_widths_and_preserve_written_values() {
    for wide in [false, true] {
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let value = integer(Register::R0);
            let base = integer(Register::R1);
            let index = integer(Register::R2);
            let scale = 2;
            let displacement = -4;
            let instructions = if wide {
                vec![
                    OpCode::XStore32LeX64(operands::XStore32LeX64 {
                        value,
                        base,
                        index,
                        scale,
                        displacement,
                    }),
                    OpCode::XLoad32LeX64(operands::XLoad32LeX64 {
                        value,
                        base,
                        index,
                        scale,
                        displacement,
                    }),
                ]
            } else {
                vec![
                    OpCode::XStore32LeX32(operands::XStore32LeX32 {
                        value,
                        base,
                        index,
                        scale,
                        displacement,
                    }),
                    OpCode::XLoad32LeX32(operands::XLoad32LeX32 {
                        value,
                        base,
                        index,
                        scale,
                        displacement,
                    }),
                ]
            };
            let program = program(Program {
                instructions: &instructions,
                observe: None,
                shape,
            });
            let mut lent = Lent::default();
            lent.registers[0] = 0x1234_5678_91ab_cdef;
            lent.registers[1] = HIGH + 64;
            lent.registers[2] = if wide { 3 } else { HIGH + 3 };
            let address = if wide { HIGH + 72 } else { 72 };
            lent.windows.push(Window {
                base: address,
                bytes: vec![0; 4],
                writable: true,
            });
            execute(Execution {
                program: &program,
                environment: &mut lent,
            })
            .unwrap();
            assert_eq!(lent.registers[0], 0x91ab_cdef);
            assert_eq!(lent.windows[0].bytes, 0x91ab_cdef_u32.to_le_bytes());
            assert_eq!(
                lent.reads.iter().map(|read| read.at).collect::<Vec<_>>(),
                [address]
            );
            assert_eq!(
                lent.writes.iter().map(|write| write.at).collect::<Vec<_>>(),
                [address]
            );
        }
    }
}

#[test]
fn indexed_packet_loads_still_require_a_range_proof() {
    for proven in [false, true] {
        let mut instructions = boundaries();
        if proven {
            instructions.push(OpCode::PacketDataRange(
                operands::PacketDataRange {
                    answer: integer(Register::R3),
                    start: integer(Register::R1),
                    end: integer(Register::R2),
                    length: 8,
                },
            ));
        }
        instructions.push(OpCode::XLoad32LeX64(operands::XLoad32LeX64 {
            value: integer(Register::R0),
            base: integer(Register::R1),
            index: integer(Register::R4),
            scale: 2,
            displacement: 0,
        }));
        let program = program(Program {
            instructions: &instructions,
            observe: None,
            shape: ShapeOptions::inert(),
        });
        let mut lent = Lent {
            packet_address: Some(HIGH + 64),
            ..Default::default()
        };
        lent.registers[4] = 1;
        lent.registers[6] = PACKET_CONTEXT.value;
        let result = execute(Execution {
            program: &program,
            environment: &mut lent,
        });
        assert_eq!(result.is_ok(), proven);
        if proven {
            assert_eq!(lent.registers[0], 0x9696_9696);
        }
        assert!(lent.reads.is_empty());
        assert!(lent.writes.is_empty());
    }
}
