//! The typed and selected roads held together over the whole registry.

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
use polytime_machine_gpu::{GpuMachine, GpuMachineOptions, Selected};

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
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine =
        GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())?;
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
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())?;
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
