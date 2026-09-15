//! The typed and selected roads held together over the whole registry.

mod reference;

use polyasm_format::{
    SCHEMA_SLOTS,
    bank::File,
    executable::Opcode,
    operands::{OpCode, carried},
    register::{Banked, Register},
};
use polytime_core::{
    Result,
    machine::{Emitter, Finishing, Selecting},
};
use polytime_machine_gpu::{GpuMachineOptions, NativeMachine, Selected};

const OBJECT_BYTES: usize = 1 << 20;
const RECORDS: usize = 4;
const REGISTERS: usize = 16;

const SLOTS: [Register; SCHEMA_SLOTS] = [
    Register::R1,
    Register::R2,
    Register::R3,
    Register::R4,
    Register::R5,
    Register::R6,
];

const ARMS: [Option<u32>; 1] = [Some(1)];

#[derive(Copy, Clone)]
struct Operands {
    registers: [Register; SCHEMA_SLOTS],
    immediate: i64,
    word: u32,
    mask: u128,
    target: u32,
    site: u32,
    arms: &'static [Option<u32>],
}

impl Operands {
    #[inline]
    fn register<F: File>(&self, slot: usize) -> Banked<F> {
        Banked {
            register: self.registers.get(slot).copied().unwrap_or(Register::R0),
            file: F::FILE,
        }
    }
}

macro_rules! fixture {
    ($held:ident, (spill_slot), $kind:ty) => {
        ::polyasm_format::spill::Slot { index: u16::MAX }
    };
    ($held:ident, (register $slot:literal), $kind:ty) => {
        $held.register($slot)
    };
    ($held:ident, (signed), $kind:ty) => {
        <$kind>::try_from($held.immediate).unwrap_or_default()
    };
    ($held:ident, (unsigned), $kind:ty) => {
        <$kind>::try_from($held.word).unwrap_or_default()
    };
    ($held:ident, (wide), $kind:ty) => {
        $held.mask
    };
    ($held:ident, (step), $kind:ty) => {
        <$kind>::try_from($held.immediate).unwrap_or_default()
    };
    ($held:ident, (extent), $kind:ty) => {
        ::core::num::NonZeroU32::new($held.word)
    };
    ($held:ident, (target), $kind:ty) => {
        $held.target
    };
    ($held:ident, (record), $kind:ty) => {
        $held.target
    };
    ($held:ident, (address), $kind:ty) => {
        $held.word
    };
    ($held:ident, (target_index), $kind:ty) => {
        $held.word
    };
    ($held:ident, (target_offset), $kind:ty) => {
        $held.word
    };
    ($held:ident, (pc), $kind:ty) => {
        $held.site
    };
    ($held:ident, (arms), $kind:ty) => {
        $held.arms
    };
}

macro_rules! constructed {
    ([$held:ident] $name:ident
        [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {{
        OpCode::$name(carried::$name {
            $($parameter: fixture!($held, $source, $kind),)*
        })
    }};
}

macro_rules! walked_rows {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => [$($banks:tt)*] => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        fn instruction(opcode: Opcode, held: Operands) -> OpCode<'static> {
            match opcode {
                $(
                    Opcode::$name => {
                        ::polyasm_format::operand_signature! {
                            [constructed] [held] [] $name $layout
                            $(($named))?
                            $([$family $($declared)*])?
                        }
                    }
                )+
            }
        }
    };
}

polyasm_format::opcode_registry!(walked_rows);

fn options() -> GpuMachineOptions {
    GpuMachineOptions {
        divergent_branches: true,
        frame_bytes: 4096,
        module_prefix: "roads".into(),
        scope: "gpu".into(),
        target: "sm_70".into(),
        threads: 256,
    }
}

fn selected(opcode: &OpCode<'_>) -> Result<Vec<u8>> {
    selected_with_options(opcode, options())
}

fn selected_with_options(
    opcode: &OpCode<'_>,
    policy: GpuMachineOptions,
) -> Result<Vec<u8>> {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine =
        NativeMachine::<REGISTERS, RECORDS>::new(&mut object, policy)?;
    let mut emits = [Selected::default(); 1];
    let count = Emitter::select(
        &machine,
        Selecting {
            into: &mut emits,
            opcode,
        },
    )?;
    let mut body = vec![0_u8; OBJECT_BYTES];
    let written = Emitter::finish(
        &machine,
        Finishing {
            emits: &emits[..count],
            into: &mut body,
        },
    )?;
    body.truncate(written);
    Ok(body)
}

fn directed(opcode: &OpCode<'_>) -> Result<Vec<u8>> {
    directed_with_options(opcode, options())
}

fn directed_with_options(
    opcode: &OpCode<'_>,
    policy: GpuMachineOptions,
) -> Result<Vec<u8>> {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        NativeMachine::<REGISTERS, RECORDS>::new(&mut object, policy)?;
    Emitter::open(&mut machine, 0)?;
    let before = machine.emitted().len();
    Emitter::emit(&mut machine, opcode)?;
    Ok(machine.emitted()[before..].to_vec())
}

#[test]
fn every_registry_row_agrees_between_direct_and_selected_emission() {
    let held = Operands {
        registers: SLOTS,
        immediate: -1,
        word: u32::MAX,
        mask: u128::from_le_bytes([
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        ]),
        target: 1,
        site: 1,
        arms: &ARMS,
    };
    let mut compared = 0_usize;
    let mut differences = Vec::new();
    for opcode in (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag) {
        let row = instruction(opcode, held);
        match (directed(&row), selected(&row)) {
            (Ok(direct), Ok(selected)) if direct != selected => differences
                .push(format!(
                    "{opcode:?} has different direct and selected spellings: \
                     direct {direct:?}, selected {selected:?}"
                )),
            (Err(direct), Err(selected))
                if direct.kind() != selected.kind() =>
            {
                differences.push(format!(
                    "{opcode:?} is refused differently on its two roads: \
                     direct {direct:?}, selected {selected:?}"
                ));
            }
            (Ok(_), Ok(_)) | (Err(_), Err(_)) => {}
            (direct, selected) => differences.push(format!(
                "{opcode:?} parts its two roads: direct {direct:?}, selected \
                 {selected:?}"
            )),
        }
        compared += 1;
    }
    assert!(compared > 500, "the registry walk compared too few rows");
    assert!(
        differences.is_empty(),
        "the two roads differ:\n{}",
        differences.join("\n")
    );
}

// During the opcode-by-opcode migration, the unchanged legacy lowering is
// a differential reference. The selected road now uses the named emit body.
#[test]
fn migrated_scalar_preserves_legacy_bytes_at_operand_boundaries() {
    let opcodes = MIGRATED_SCALAR;
    let assignments = [
        [
            Register::R0,
            Register::R1,
            Register::R2,
            Register::R3,
            Register::R4,
            Register::R5,
        ],
        [
            Register::R1,
            Register::R1,
            Register::R2,
            Register::R3,
            Register::R4,
            Register::R5,
        ],
        [
            Register::R2,
            Register::R1,
            Register::R2,
            Register::R3,
            Register::R4,
            Register::R5,
        ],
        [Register::R15; SCHEMA_SLOTS],
    ];
    for opcode in opcodes {
        for registers in assignments {
            for (immediate, word) in [
                (-128, 0),
                (-1, u32::MAX),
                (0, 0),
                (1, 1),
                (127, 127),
                (128, 128),
                (255, 255),
                (0, 0x8000_0000),
                (0, 0x7fff_ffff),
            ] {
                let row = instruction(
                    opcode,
                    Operands {
                        registers,
                        immediate,
                        word,
                        mask: 0,
                        target: 1,
                        site: 1,
                        arms: &ARMS,
                    },
                );
                let mut storage = [0_u8; 8192];
                let machine = NativeMachine::<REGISTERS, RECORDS>::new(
                    &mut storage,
                    options(),
                )
                .unwrap();
                let mut selection = [Selected::default(); 1];
                machine
                    .select(Selecting {
                        into: &mut selection,
                        opcode: &row,
                    })
                    .unwrap();
                let selected_row = selection[0];
                let mut reference = [0_u8; 1024];
                let mut sink = reference::sink::Sink::new(&mut reference);
                reference::select::lower(
                    &mut sink,
                    &options(),
                    REGISTERS as u32,
                    &selected_row,
                )
                .unwrap();
                let count = sink.written();
                let direct = directed(&row).unwrap();
                let selected = selected(&row).unwrap();
                assert_eq!(
                    direct,
                    reference[..count],
                    "{opcode:?}: registers={registers:?}, immediate={immediate}, word={word}"
                );
                assert_eq!(selected, direct, "{opcode:?}: selected road");
            }
        }
    }
}

#[test]
fn migrated_scalar_rejects_unavailable_registers_without_publishing_output() {
    let opcodes = MIGRATED_SCALAR;
    for opcode in opcodes {
        for slot in 0..SCHEMA_SLOTS {
            if opcode.banks().slots()[slot].is_none() {
                continue;
            }
            let mut registers = SLOTS;
            registers[slot] = Register::R16;
            let row = instruction(
                opcode,
                Operands {
                    registers,
                    immediate: 1,
                    word: 1,
                    mask: 0,
                    target: 1,
                    site: 1,
                    arms: &ARMS,
                },
            );
            let mut object = vec![0_u8; OBJECT_BYTES];
            let mut machine = NativeMachine::<REGISTERS, RECORDS>::new(
                &mut object,
                options(),
            )
            .unwrap();
            machine.open(0).unwrap();
            let before = machine.emitted().to_vec();
            assert!(machine.emit(&row).is_err(), "{opcode:?} slot {slot}");
            assert_eq!(
                machine.emitted(),
                before,
                "{opcode:?} published failed instruction"
            );
            assert!(selected(&row).is_err(), "{opcode:?} selected slot {slot}");
        }
    }
}

// Ret now publishes all guest call clobbers; native.rs checks the new ABI.
const MIGRATED_SCALAR: [Opcode; 204] = [
    Opcode::Fmov,
    Opcode::BitcastIntFromFloat32,
    Opcode::BitcastIntFromFloat64,
    Opcode::BitcastFloatFromInt32,
    Opcode::BitcastFloatFromInt64,
    Opcode::FConst32,
    Opcode::FConst64,
    Opcode::Feq32,
    Opcode::Fneq32,
    Opcode::Flt32,
    Opcode::Flteq32,
    Opcode::Feq64,
    Opcode::Fneq64,
    Opcode::Flt64,
    Opcode::Flteq64,
    Opcode::FSelect32,
    Opcode::FSelect64,
    Opcode::F32FromF64,
    Opcode::F64FromF32,
    Opcode::F32FromX32S,
    Opcode::F32FromX32U,
    Opcode::F32FromX64S,
    Opcode::F32FromX64U,
    Opcode::F64FromX32S,
    Opcode::F64FromX32U,
    Opcode::F64FromX64S,
    Opcode::F64FromX64U,
    Opcode::X32FromF32SSat,
    Opcode::X32FromF32USat,
    Opcode::X32FromF64SSat,
    Opcode::X32FromF64USat,
    Opcode::X64FromF32SSat,
    Opcode::X64FromF32USat,
    Opcode::X64FromF64SSat,
    Opcode::X64FromF64USat,
    Opcode::FCopySign32,
    Opcode::FCopySign64,
    Opcode::Fadd32,
    Opcode::Fsub32,
    Opcode::Fmul32,
    Opcode::Fdiv32,
    Opcode::Fmaximum32,
    Opcode::Fminimum32,
    Opcode::Ftrunc32,
    Opcode::Ffloor32,
    Opcode::Fceil32,
    Opcode::Fnearest32,
    Opcode::Fsqrt32,
    Opcode::Fneg32,
    Opcode::Fabs32,
    Opcode::Fadd64,
    Opcode::Fsub64,
    Opcode::Fmul64,
    Opcode::Fdiv64,
    Opcode::Fmaximum64,
    Opcode::Fminimum64,
    Opcode::Ftrunc64,
    Opcode::Ffloor64,
    Opcode::Fceil64,
    Opcode::Fnearest64,
    Opcode::Fsqrt64,
    Opcode::Fneg64,
    Opcode::Fabs64,
    Opcode::Xadd32,
    Opcode::Xadd32U8,
    Opcode::Xadd32U32,
    Opcode::Xadd64,
    Opcode::Xadd64U8,
    Opcode::Xadd64U32,
    Opcode::Xsub32,
    Opcode::Xsub32U8,
    Opcode::Xsub32U32,
    Opcode::Xsub64,
    Opcode::Xsub64U8,
    Opcode::Xsub64U32,
    Opcode::XMul32,
    Opcode::Xmul32S8,
    Opcode::Xmul32S32,
    Opcode::XMul64,
    Opcode::Xmul64S8,
    Opcode::Xmul64S32,
    Opcode::XBand32,
    Opcode::Xband32S8,
    Opcode::Xband32S32,
    Opcode::XBand64,
    Opcode::Xband64S8,
    Opcode::Xband64S32,
    Opcode::XBor32,
    Opcode::Xbor32S8,
    Opcode::Xbor32S32,
    Opcode::XBor64,
    Opcode::Xbor64S8,
    Opcode::Xbor64S32,
    Opcode::XBxor32,
    Opcode::Xbxor32S8,
    Opcode::Xbxor32S32,
    Opcode::XBxor64,
    Opcode::Xbxor64S8,
    Opcode::Xbxor64S32,
    Opcode::XDiv32S,
    Opcode::XDiv32U,
    Opcode::XDiv64S,
    Opcode::XDiv64U,
    Opcode::XRem32S,
    Opcode::XRem32U,
    Opcode::XRem64S,
    Opcode::XRem64U,
    Opcode::Xshl32,
    Opcode::Xshl64,
    Opcode::Xshr32S,
    Opcode::Xshr32U,
    Opcode::Xshr64S,
    Opcode::Xshr64U,
    Opcode::Xeq32,
    Opcode::Xeq64,
    Opcode::Xneq32,
    Opcode::Xneq64,
    Opcode::Xslt32,
    Opcode::Xslt64,
    Opcode::Xslteq32,
    Opcode::Xslteq64,
    Opcode::Xult32,
    Opcode::Xult64,
    Opcode::Xulteq32,
    Opcode::Xulteq64,
    Opcode::Xneg32,
    Opcode::Xneg64,
    Opcode::XBnot32,
    Opcode::XBnot64,
    Opcode::Xpopcnt32,
    Opcode::Xpopcnt64,
    Opcode::Xclz32,
    Opcode::Xclz64,
    Opcode::Zext8,
    Opcode::Sext8,
    Opcode::Zext16,
    Opcode::Sext16,
    Opcode::Zext32,
    Opcode::Sext32,
    Opcode::Xzero,
    Opcode::Xone,
    Opcode::Xconst8,
    Opcode::Xconst16,
    Opcode::Xconst32,
    Opcode::Xconst64,
    Opcode::Xmov,
    Opcode::XmovFp,
    Opcode::Trap,
    Opcode::Nop,
    Opcode::BrIf,
    Opcode::BrIfNot,
    Opcode::BrIfXeq32,
    Opcode::BrIfXneq32,
    Opcode::BrIfXslt32,
    Opcode::BrIfXslteq32,
    Opcode::BrIfXult32,
    Opcode::BrIfXulteq32,
    Opcode::BrIfXeq64,
    Opcode::BrIfXneq64,
    Opcode::BrIfXslt64,
    Opcode::BrIfXslteq64,
    Opcode::BrIfXult64,
    Opcode::BrIfXulteq64,
    Opcode::BrIfXeq32I8,
    Opcode::BrIfXeq32I32,
    Opcode::BrIfXneq32I8,
    Opcode::BrIfXneq32I32,
    Opcode::BrIfXslt32I8,
    Opcode::BrIfXslt32I32,
    Opcode::BrIfXsgt32I8,
    Opcode::BrIfXsgt32I32,
    Opcode::BrIfXslteq32I8,
    Opcode::BrIfXslteq32I32,
    Opcode::BrIfXsgteq32I8,
    Opcode::BrIfXsgteq32I32,
    Opcode::BrIfXult32U8,
    Opcode::BrIfXult32U32,
    Opcode::BrIfXugt32U8,
    Opcode::BrIfXugt32U32,
    Opcode::BrIfXulteq32U8,
    Opcode::BrIfXulteq32U32,
    Opcode::BrIfXugteq32U8,
    Opcode::BrIfXugteq32U32,
    Opcode::BrIfXeq64I8,
    Opcode::BrIfXeq64I32,
    Opcode::BrIfXneq64I8,
    Opcode::BrIfXneq64I32,
    Opcode::BrIfXslt64I8,
    Opcode::BrIfXslt64I32,
    Opcode::BrIfXsgt64I8,
    Opcode::BrIfXsgt64I32,
    Opcode::BrIfXslteq64I8,
    Opcode::BrIfXslteq64I32,
    Opcode::BrIfXsgteq64I8,
    Opcode::BrIfXsgteq64I32,
    Opcode::BrIfXult64U8,
    Opcode::BrIfXult64U32,
    Opcode::BrIfXugt64U8,
    Opcode::BrIfXugt64U32,
    Opcode::BrIfXulteq64U8,
    Opcode::BrIfXulteq64U32,
    Opcode::BrIfXugteq64U8,
    Opcode::BrIfXugteq64U32,
    Opcode::Jump,
];

#[test]
fn migrated_scalar_preserves_uniform_branch_policy_and_capacity_failures() {
    for opcode in MIGRATED_SCALAR {
        let row = instruction(
            opcode,
            Operands {
                registers: SLOTS,
                immediate: -128,
                word: u32::MAX,
                mask: 0,
                target: 1,
                site: 1,
                arms: &ARMS,
            },
        );
        let mut policy = options();
        policy.divergent_branches = false;
        let mut object = vec![0_u8; OBJECT_BYTES];
        let mut machine = NativeMachine::<REGISTERS, RECORDS>::new(
            &mut object,
            policy.clone(),
        )
        .unwrap();
        let mut selection = [Selected::default(); 1];
        machine
            .select(Selecting {
                into: &mut selection,
                opcode: &row,
            })
            .unwrap();
        let mut reference = [0_u8; 1024];
        let mut sink = reference::sink::Sink::new(&mut reference);
        reference::select::lower(
            &mut sink,
            &policy,
            REGISTERS as u32,
            &selection[0],
        )
        .unwrap();
        let reference_len = sink.written();
        let mut selected_bytes = [0_u8; 1024];
        let selected_len = machine
            .finish(Finishing {
                emits: &selection,
                into: &mut selected_bytes,
            })
            .unwrap();
        assert_eq!(
            selected_bytes[..selected_len],
            reference[..reference_len],
            "{opcode:?} uniform selection"
        );
        machine.open(0).unwrap();
        let start = machine.emitted().len();
        machine.emit(&row).unwrap();
        assert_eq!(
            machine.emitted()[start..],
            reference[..reference_len],
            "{opcode:?} uniform direct"
        );
        if reference_len == 0 {
            continue;
        }
        let mut short = vec![0_u8; start + reference_len - 1];
        let mut machine =
            NativeMachine::<REGISTERS, RECORDS>::new(&mut short, policy)
                .unwrap();
        machine.open(0).unwrap();
        let before = machine.emitted().to_vec();
        assert!(
            machine.emit(&row).is_err(),
            "{opcode:?} accepts too little space"
        );
        assert_eq!(
            machine.emitted(),
            before,
            "{opcode:?} publishes a partial instruction"
        );
        assert!(
            machine
                .finish(Finishing {
                    emits: &selection,
                    into: &mut selected_bytes[..reference_len - 1]
                })
                .is_err(),
            "{opcode:?} selected accepts too little space"
        );
    }
}

// Ten O64 rows gained native support after the migration; their independent
// width/oracle tests live in native.rs. The frozen reference still refuses
// them.
const MIGRATED_MEMORY: [Opcode; 201] = [
    Opcode::XLoad8U32O32,
    Opcode::XLoad8S32O32,
    Opcode::XLoad16LeU32O32,
    Opcode::XLoad16LeS32O32,
    Opcode::XLoad32LeO32,
    Opcode::XLoad64LeO32,
    Opcode::XStore8O32,
    Opcode::XStore16LeO32,
    Opcode::XStore32LeO32,
    Opcode::XStore64LeO32,
    Opcode::XLoad8U32Z,
    Opcode::XLoad8S32Z,
    Opcode::XLoad16LeU32Z,
    Opcode::XLoad16LeS32Z,
    Opcode::XLoad32LeZ,
    Opcode::XLoad64LeZ,
    Opcode::XStore8Z,
    Opcode::XStore16LeZ,
    Opcode::XStore32LeZ,
    Opcode::XStore64LeZ,
    Opcode::XLoad8U32G32,
    Opcode::XLoad8S32G32,
    Opcode::XLoad16LeU32G32,
    Opcode::XLoad16LeS32G32,
    Opcode::XLoad32LeG32,
    Opcode::XLoad64LeG32,
    Opcode::XStore8G32,
    Opcode::XStore16LeG32,
    Opcode::XStore32LeG32,
    Opcode::XStore64LeG32,
    Opcode::XLoad8U32G32Bne,
    Opcode::XLoad8S32G32Bne,
    Opcode::XLoad16LeU32G32Bne,
    Opcode::XLoad16LeS32G32Bne,
    Opcode::XLoad32LeG32Bne,
    Opcode::XLoad64LeG32Bne,
    Opcode::XStore8G32Bne,
    Opcode::XStore16LeG32Bne,
    Opcode::XStore32LeG32Bne,
    Opcode::XStore64LeG32Bne,
    Opcode::XLoad16BeU32O32,
    Opcode::XLoad16BeS32O32,
    Opcode::XLoad32BeO32,
    Opcode::XLoad64BeO32,
    Opcode::XStore16BeO32,
    Opcode::XStore32BeO32,
    Opcode::XStore64BeO32,
    Opcode::Fload32BeO32,
    Opcode::Fload64BeO32,
    Opcode::Fstore32BeO32,
    Opcode::Fstore64BeO32,
    Opcode::Fload32LeO32,
    Opcode::Fload64LeO32,
    Opcode::Fstore32LeO32,
    Opcode::Fstore64LeO32,
    Opcode::Fload32LeZ,
    Opcode::Fload64LeZ,
    Opcode::Fstore32LeZ,
    Opcode::Fstore64LeZ,
    Opcode::Fload32LeG32,
    Opcode::Fload64LeG32,
    Opcode::Fstore32LeG32,
    Opcode::Fstore64LeG32,
    Opcode::AtomicLoadI8,
    Opcode::AtomicLoadI16Little,
    Opcode::AtomicLoadI16Big,
    Opcode::AtomicLoadI32Little,
    Opcode::AtomicLoadI32Big,
    Opcode::AtomicLoadI64Little,
    Opcode::AtomicLoadI64Big,
    Opcode::AtomicStoreI8,
    Opcode::AtomicStoreI16Little,
    Opcode::AtomicStoreI16Big,
    Opcode::AtomicStoreI32Little,
    Opcode::AtomicStoreI32Big,
    Opcode::AtomicStoreI64Little,
    Opcode::AtomicStoreI64Big,
    Opcode::AtomicCompareAndSwapI8,
    Opcode::AtomicCompareAndSwapI16Little,
    Opcode::AtomicCompareAndSwapI16Big,
    Opcode::AtomicCompareAndSwapI32Little,
    Opcode::AtomicCompareAndSwapI32Big,
    Opcode::AtomicCompareAndSwapI64Little,
    Opcode::AtomicCompareAndSwapI64Big,
    Opcode::AtomicAddI8,
    Opcode::AtomicAddI16Little,
    Opcode::AtomicAddI16Big,
    Opcode::AtomicAddI32Little,
    Opcode::AtomicAddI32Big,
    Opcode::AtomicAddI64Little,
    Opcode::AtomicAddI64Big,
    Opcode::AtomicSubI8,
    Opcode::AtomicSubI16Little,
    Opcode::AtomicSubI16Big,
    Opcode::AtomicSubI32Little,
    Opcode::AtomicSubI32Big,
    Opcode::AtomicSubI64Little,
    Opcode::AtomicSubI64Big,
    Opcode::AtomicAndI8,
    Opcode::AtomicAndI16Little,
    Opcode::AtomicAndI16Big,
    Opcode::AtomicAndI32Little,
    Opcode::AtomicAndI32Big,
    Opcode::AtomicAndI64Little,
    Opcode::AtomicAndI64Big,
    Opcode::AtomicNandI8,
    Opcode::AtomicNandI16Little,
    Opcode::AtomicNandI16Big,
    Opcode::AtomicNandI32Little,
    Opcode::AtomicNandI32Big,
    Opcode::AtomicNandI64Little,
    Opcode::AtomicNandI64Big,
    Opcode::AtomicOrI8,
    Opcode::AtomicOrI16Little,
    Opcode::AtomicOrI16Big,
    Opcode::AtomicOrI32Little,
    Opcode::AtomicOrI32Big,
    Opcode::AtomicOrI64Little,
    Opcode::AtomicOrI64Big,
    Opcode::AtomicXorI8,
    Opcode::AtomicXorI16Little,
    Opcode::AtomicXorI16Big,
    Opcode::AtomicXorI32Little,
    Opcode::AtomicXorI32Big,
    Opcode::AtomicXorI64Little,
    Opcode::AtomicXorI64Big,
    Opcode::AtomicExchangeI8,
    Opcode::AtomicExchangeI16Little,
    Opcode::AtomicExchangeI16Big,
    Opcode::AtomicExchangeI32Little,
    Opcode::AtomicExchangeI32Big,
    Opcode::AtomicExchangeI64Little,
    Opcode::AtomicExchangeI64Big,
    Opcode::AtomicSignedMinI8,
    Opcode::AtomicSignedMinI16Little,
    Opcode::AtomicSignedMinI16Big,
    Opcode::AtomicSignedMinI32Little,
    Opcode::AtomicSignedMinI32Big,
    Opcode::AtomicSignedMinI64Little,
    Opcode::AtomicSignedMinI64Big,
    Opcode::AtomicSignedMaxI8,
    Opcode::AtomicSignedMaxI16Little,
    Opcode::AtomicSignedMaxI16Big,
    Opcode::AtomicSignedMaxI32Little,
    Opcode::AtomicSignedMaxI32Big,
    Opcode::AtomicSignedMaxI64Little,
    Opcode::AtomicSignedMaxI64Big,
    Opcode::AtomicUnsignedMinI8,
    Opcode::AtomicUnsignedMinI16Little,
    Opcode::AtomicUnsignedMinI16Big,
    Opcode::AtomicUnsignedMinI32Little,
    Opcode::AtomicUnsignedMinI32Big,
    Opcode::AtomicUnsignedMinI64Little,
    Opcode::AtomicUnsignedMinI64Big,
    Opcode::AtomicUnsignedMaxI8,
    Opcode::AtomicUnsignedMaxI16Little,
    Opcode::AtomicUnsignedMaxI16Big,
    Opcode::AtomicUnsignedMaxI32Little,
    Opcode::AtomicUnsignedMaxI32Big,
    Opcode::AtomicUnsignedMaxI64Little,
    Opcode::AtomicUnsignedMaxI64Big,
    Opcode::XLoad8U32G64,
    Opcode::XLoad8S32G64,
    Opcode::XLoad16LeU32G64,
    Opcode::XLoad16LeS32G64,
    Opcode::XLoad32LeG64,
    Opcode::XLoad64LeG64,
    Opcode::XStore8G64,
    Opcode::XStore16LeG64,
    Opcode::XStore32LeG64,
    Opcode::XStore64LeG64,
    Opcode::XLoad32LeS64O32,
    Opcode::XLoad32LeS64Z,
    Opcode::XLoad32LeS64G32,
    Opcode::XLoad32LeS64G32Bne,
    Opcode::XLoad32LeS64O64,
    Opcode::XLoad32LeS64G64,
    Opcode::XLoad32BeS64O32,
    Opcode::XLoad8U32X32,
    Opcode::XLoad8S32X32,
    Opcode::XLoad16LeU32X32,
    Opcode::XLoad16LeS32X32,
    Opcode::XLoad32LeX32,
    Opcode::XLoad64LeX32,
    Opcode::XLoad32LeS64X32,
    Opcode::XStore8X32,
    Opcode::XStore16LeX32,
    Opcode::XStore32LeX32,
    Opcode::XStore64LeX32,
    Opcode::XLoad8U32X64,
    Opcode::XLoad8S32X64,
    Opcode::XLoad16LeU32X64,
    Opcode::XLoad16LeS32X64,
    Opcode::XLoad32LeX64,
    Opcode::XLoad64LeX64,
    Opcode::XLoad32LeS64X64,
    Opcode::XStore8X64,
    Opcode::XStore16LeX64,
    Opcode::XStore32LeX64,
    Opcode::XStore64LeX64,
    Opcode::AtomicFence,
];

fn legacy_memory(
    row: &OpCode<'_>,
    policy: GpuMachineOptions,
) -> Result<Vec<u8>> {
    let mut object = vec![0; OBJECT_BYTES];
    let machine =
        NativeMachine::<REGISTERS, RECORDS>::new(&mut object, policy.clone())?;
    let mut selection = [Selected::default(); 1];
    machine.select(Selecting {
        into: &mut selection,
        opcode: row,
    })?;
    let mut reference = vec![0; 4096];
    let mut sink = reference::sink::Sink::new(&mut reference);
    reference::select::lower(
        &mut sink,
        &policy,
        REGISTERS as u32,
        &selection[0],
    )?;
    let count = sink.written();
    reference.truncate(count);
    Ok(reference)
}

#[test]
fn migrated_memory_keeps_legacy_bytes_and_refusals_across_address_and_scope_boundaries()
 {
    for opcode in MIGRATED_MEMORY {
        // These rows now add unaligned-access handling absent from the
        // legacy emitter. Their text intentionally differs; register and
        // buffer validation remains covered by the separate suite below.
        if matches!(
            opcode,
            Opcode::XLoad64LeO32
                | Opcode::XStore64LeO32
                | Opcode::XLoad64LeZ
                | Opcode::XStore64LeZ
                | Opcode::XLoad64LeX32
                | Opcode::XStore64LeX32
        ) {
            continue;
        }
        for registers in [
            SLOTS,
            [Register::R0; SCHEMA_SLOTS],
            [Register::R15; SCHEMA_SLOTS],
            [
                Register::R2,
                Register::R1,
                Register::R2,
                Register::R3,
                Register::R4,
                Register::R5,
            ],
        ] {
            for immediate in
                [i64::from(i32::MIN), -1, 0, 1, i64::from(i32::MAX)]
            {
                for word in [0, 1, 3, 31, 32, 255, u32::MAX] {
                    for scope in ["cta", "gpu", "sys"] {
                        let row = instruction(
                            opcode,
                            Operands {
                                registers,
                                immediate,
                                word,
                                mask: 0,
                                target: 1,
                                site: 1,
                                arms: &ARMS,
                            },
                        );
                        let mut policy = options();
                        policy.scope = scope.into();
                        let reference = legacy_memory(&row, policy.clone());
                        let direct =
                            directed_with_options(&row, policy.clone());
                        let selected = selected_with_options(&row, policy);
                        let label = format!(
                            "{opcode:?} registers={registers:?} displacement={immediate} word={word} scope={scope}"
                        );
                        match (reference, direct, selected) {
                            (Ok(reference), Ok(direct), Ok(selected)) => {
                                assert_eq!(direct, reference, "direct {label}");
                                assert_eq!(
                                    selected, reference,
                                    "selected {label}"
                                );
                            }
                            (Err(reference), Err(direct), Err(selected)) => {
                                assert_eq!(
                                    direct.kind(),
                                    reference.kind(),
                                    "direct {label}"
                                );
                                assert_eq!(
                                    selected.kind(),
                                    reference.kind(),
                                    "selected {label}"
                                );
                            }
                            results => {
                                panic!("{label}: roads disagree {results:?}")
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn migrated_memory_refuses_unavailable_registers_and_short_buffers_without_publishing()
 {
    for opcode in MIGRATED_MEMORY {
        let held = Operands {
            registers: SLOTS,
            immediate: -1,
            word: 3,
            mask: 0,
            target: 1,
            site: 1,
            arms: &ARMS,
        };
        let row = instruction(opcode, held);
        let Ok(reference) = legacy_memory(&row, options()) else {
            continue;
        };
        for (slot, bank) in opcode.banks().slots().iter().enumerate() {
            if bank.is_none() {
                continue;
            }
            let mut invalid = held;
            invalid.registers[slot] = Register::R16;
            let row = instruction(opcode, invalid);
            let mut object = vec![0; OBJECT_BYTES];
            let mut machine = NativeMachine::<REGISTERS, RECORDS>::new(
                &mut object,
                options(),
            )
            .unwrap();
            machine.open(0).unwrap();
            let before = machine.emitted().to_vec();
            assert!(machine.emit(&row).is_err(), "{opcode:?} slot={slot}");
            assert_eq!(
                machine.emitted(),
                before,
                "{opcode:?} publishes invalid register"
            );
            assert!(selected(&row).is_err(), "{opcode:?} selected slot={slot}");
        }
        let mut object = vec![0; OBJECT_BYTES];
        let mut machine =
            NativeMachine::<REGISTERS, RECORDS>::new(&mut object, options())
                .unwrap();
        machine.open(0).unwrap();
        let start = machine.emitted().len();
        let mut short = vec![0; start + reference.len() - 1];
        let mut short_machine =
            NativeMachine::<REGISTERS, RECORDS>::new(&mut short, options())
                .unwrap();
        short_machine.open(0).unwrap();
        let before = short_machine.emitted().to_vec();
        assert!(
            short_machine.emit(&row).is_err(),
            "{opcode:?} accepts short buffer"
        );
        assert_eq!(
            short_machine.emitted(),
            before,
            "{opcode:?} publishes partial body"
        );
        let mut selection = [Selected::default(); 1];
        machine
            .select(Selecting {
                into: &mut selection,
                opcode: &row,
            })
            .unwrap();
        let mut short = vec![0; reference.len() - 1];
        assert!(
            machine
                .finish(Finishing {
                    emits: &selection,
                    into: &mut short
                })
                .is_err(),
            "{opcode:?} selected accepts short buffer"
        );
    }
}

#[test]
fn named_memory_selection_rejects_unrepresentable_displacements_and_scales() {
    for opcode in [
        Opcode::XLoad64LeO32,
        Opcode::XStore8Z,
        Opcode::AtomicLoadI32Little,
        Opcode::AtomicCompareAndSwapI64Little,
        Opcode::Fload32LeO32,
        Opcode::XLoad64LeX32,
    ] {
        let row = instruction(
            opcode,
            Operands {
                registers: SLOTS,
                immediate: 0,
                word: 0,
                mask: 0,
                target: 1,
                site: 1,
                arms: &ARMS,
            },
        );
        let mut object = vec![0; OBJECT_BYTES];
        let machine =
            NativeMachine::<REGISTERS, RECORDS>::new(&mut object, options())
                .unwrap();
        let mut selection = [Selected::default(); 1];
        machine
            .select(Selecting {
                into: &mut selection,
                opcode: &row,
            })
            .unwrap();
        for immediate in [
            i64::MIN,
            i64::from(i32::MIN) - 1,
            i64::from(i32::MAX) + 1,
            i64::MAX,
        ] {
            selection[0].immediate = immediate;
            let mut into = [0; 4096];
            assert!(
                machine
                    .finish(Finishing {
                        emits: &selection,
                        into: &mut into
                    })
                    .is_err(),
                "{opcode:?} narrows displacement {immediate}"
            );
        }
        if opcode == Opcode::XLoad64LeX32 {
            selection[0].immediate = 0;
            for scale in [32, 255, 256, u32::MAX] {
                selection[0].auxiliary = scale;
                let mut into = [0; 4096];
                assert!(
                    machine
                        .finish(Finishing {
                            emits: &selection,
                            into: &mut into
                        })
                        .is_err(),
                    "indexed selection accepts scale {scale}"
                );
            }
        }
    }
}

const MIGRATED_REFUSALS: [Opcode; 99] = [
    Opcode::X32FromF32S,
    Opcode::X32FromF32U,
    Opcode::X32FromF64S,
    Opcode::X32FromF64U,
    Opcode::X64FromF32S,
    Opcode::X64FromF32U,
    Opcode::X64FromF64S,
    Opcode::X64FromF64U,
    Opcode::VInsertF32,
    Opcode::VInsertF64,
    Opcode::CallIndirect,
    Opcode::BrTable32,
    Opcode::Xctz32,
    Opcode::Xctz64,
    Opcode::Xlowbits32U6,
    Opcode::Xlowbits64U6,
    Opcode::XaddBrIfXneq32I32,
    Opcode::XaddBrIfXneq64I32,
    Opcode::Xacc32U32,
    Opcode::Xacc64U32,
    Opcode::Xand32U32,
    Opcode::Xand64U32,
    Opcode::Xrotl32,
    Opcode::Xrotl64,
    Opcode::Xrotr32,
    Opcode::Xrotr64,
    Opcode::Xsgt32,
    Opcode::Xsgteq32,
    Opcode::Xugt32,
    Opcode::Xugteq32,
    Opcode::Xsgt64,
    Opcode::Xsgteq64,
    Opcode::Xugt64,
    Opcode::Xugteq64,
    Opcode::BrIfXsgt32,
    Opcode::BrIfXsgteq32,
    Opcode::BrIfXugt32,
    Opcode::BrIfXugteq32,
    Opcode::BrIfXsgt64,
    Opcode::BrIfXsgteq64,
    Opcode::BrIfXugt64,
    Opcode::BrIfXugteq64,
    Opcode::XAbs32,
    Opcode::XAbs64,
    Opcode::Xmin32U,
    Opcode::Xmin32S,
    Opcode::Xmax32U,
    Opcode::Xmax32S,
    Opcode::Xmin64U,
    Opcode::Xmin64S,
    Opcode::Xmax64U,
    Opcode::Xmax64S,
    Opcode::XmovLr,
    Opcode::Xadd32UoverflowTrap,
    Opcode::Xadd64UoverflowTrap,
    Opcode::Xbmask32,
    Opcode::Xbmask64,
    Opcode::VLoad128O32,
    Opcode::Vstore128LeO32,
    Opcode::Vstore128LeZ,
    Opcode::VLoad128G32,
    Opcode::Vstore128LeG32,
    Opcode::VLoad16x4LeSZ,
    Opcode::VLoad16x4LeUZ,
    Opcode::VLoad32x2LeSZ,
    Opcode::VLoad32x2LeUZ,
    Opcode::VInsertX8,
    Opcode::VInsertX16,
    Opcode::VInsertX32,
    Opcode::VInsertX64,
    Opcode::Xadd128,
    Opcode::Xsub128,
    Opcode::Xwidemul64S,
    Opcode::Xwidemul64U,
    Opcode::VectorLoadX128,
    Opcode::VectorStoreX128,
    Opcode::VectorBitmask8X128,
    Opcode::VectorShiftLeft8X128,
    Opcode::VectorShiftRightUnsigned8X128,
    Opcode::VectorShiftRightSigned8X128,
    Opcode::VectorLoadX256,
    Opcode::VectorStoreX256,
    Opcode::VectorBitmask8X256,
    Opcode::VectorShiftLeft8X256,
    Opcode::VectorShiftRightUnsigned8X256,
    Opcode::VectorShiftRightSigned8X256,
    Opcode::VectorLoadX512,
    Opcode::VectorStoreX512,
    Opcode::VectorBitmask8X512,
    Opcode::VectorShiftLeft8X512,
    Opcode::VectorShiftRightUnsigned8X512,
    Opcode::VectorShiftRightSigned8X512,
    Opcode::MemoryMove,
    Opcode::MemorySet,
    Opcode::MemoryCompare,
    Opcode::MemoryCopy8,
    Opcode::MemoryCopy64,
    Opcode::DataAddress,
    Opcode::FunctionAddress,
];

#[test]
fn remaining_static_refusals_preserve_legacy_unsupported_results() {
    for opcode in MIGRATED_REFUSALS {
        for registers in [
            SLOTS,
            [Register::R0; SCHEMA_SLOTS],
            [Register::R15; SCHEMA_SLOTS],
        ] {
            for (immediate, word) in
                [(0, 0), (-1, u32::MAX), (1, 1), (i64::from(i32::MIN), 32)]
            {
                let row = instruction(
                    opcode,
                    Operands {
                        registers,
                        immediate,
                        word,
                        mask: u128::MAX,
                        target: 1,
                        site: 1,
                        arms: &ARMS,
                    },
                );
                let legacy = legacy_memory(&row, options())
                    .expect_err("reference supports migrated refusal");
                let direct = directed(&row)
                    .expect_err("direct supports migrated refusal");
                let selected = selected(&row)
                    .expect_err("selected supports migrated refusal");
                assert_eq!(
                    direct.kind(),
                    legacy.kind(),
                    "{opcode:?} direct refusal"
                );
                assert_eq!(
                    selected.kind(),
                    legacy.kind(),
                    "{opcode:?} selected refusal"
                );
            }
        }
    }
}
