//! Current 128-bit packed rows emitted by the DPU's NEON bank.

use ::polyasm_format::{
    bank::VectorFile,
    operands::{OpCode, carried},
    register::{Banked, Register},
};
use ::polytime_core::machine::{Emitter, Finishing, Selecting};
use ::polytime_machine_dpu::{DpuMachine, DpuMachineOptions, Selected};

const OBJECT_BYTES: usize = 1 << 16;
const REGISTERS: usize = 16;
const RECORDS: usize = 1;

#[inline]
const fn vector(register: Register) -> Banked<VectorFile> {
    Banked {
        register,
        file: VectorFile,
    }
}

fn options(vector_registers: Option<u8>) -> DpuMachineOptions {
    DpuMachineOptions {
        frame_bytes: 4096,
        module_prefix: "packed".into(),
        registered_window: true,
        vector_registers,
    }
}

#[test]
fn typed_x128_rows_use_the_partitioned_neon_bank() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options(Some(8)))
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::VectorAndX128(
            carried::VectorAndX128 {
                into: vector(Register::R0),
                lhs: vector(Register::R1),
                rhs: vector(Register::R2),
            },
        ),
    )
    .expect("the bitwise row is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::VectorCompareSlt8X128(
            carried::VectorCompareSlt8X128 {
                into: vector(Register::R3),
                lhs: vector(Register::R4),
                rhs: vector(Register::R5),
            },
        ),
    )
    .expect("the comparison row is emitted");
    Emitter::close(&mut machine).expect("the record closes");

    let text = String::from_utf8(machine.emitted().to_vec())
        .expect("DPU output is text");
    assert!(text.contains("and v24.16b, v25.16b, v26.16b"));
    assert!(text.contains("cmgt v27.16b, v29.16b, v28.16b"));
}

#[test]
fn selection_and_direct_emission_choose_the_same_current_row() {
    let opcode = OpCode::VectorOrX128(carried::VectorOrX128 {
        into: vector(Register::R0),
        lhs: vector(Register::R1),
        rhs: vector(Register::R2),
    });
    let mut direct_object = vec![0_u8; OBJECT_BYTES];
    let mut direct = DpuMachine::<REGISTERS, RECORDS>::new(
        &mut direct_object,
        options(Some(8)),
    )
    .expect("the direct machine takes the buffer");
    Emitter::open(&mut direct, 0).expect("the direct record opens");
    Emitter::emit(&mut direct, &opcode).expect("the direct row is emitted");
    Emitter::close(&mut direct).expect("the direct record closes");

    let mut selected_object = vec![0_u8; OBJECT_BYTES];
    let selected_machine = DpuMachine::<REGISTERS, RECORDS>::new(
        &mut selected_object,
        options(Some(8)),
    )
    .expect("the selection machine takes the buffer");
    let mut selected = [Selected::default(); 1];
    let count = Emitter::select(
        &selected_machine,
        Selecting {
            into: &mut selected,
            opcode: &opcode,
        },
    )
    .expect("the row is selected");
    let mut bytes = vec![0_u8; OBJECT_BYTES];
    let written = Emitter::finish(
        &selected_machine,
        Finishing {
            emits: &selected[..count],
            into: &mut bytes,
        },
    )
    .expect("the selection is emitted");
    let selected_text =
        std::str::from_utf8(&bytes[..written]).expect("the selection is text");
    assert_eq!(selected_text, "    orr v24.16b, v25.16b, v26.16b\n");
    assert!(
        String::from_utf8(direct.emitted().to_vec())
            .expect("the direct output is text")
            .contains(selected_text)
    );
}

#[test]
fn absent_or_too_wide_packed_banks_are_statically_refused() {
    let row = carried::VectorAndX128 {
        into: vector(Register::R0),
        lhs: vector(Register::R1),
        rhs: vector(Register::R2),
    };
    let mut absent_object = vec![0_u8; OBJECT_BYTES];
    let mut absent = DpuMachine::<REGISTERS, RECORDS>::new(
        &mut absent_object,
        options(None),
    )
    .expect("the scalar machine takes the buffer");
    assert!(
        Emitter::emit(
            &mut absent,
            &::polyasm_format::operands::OpCode::VectorAndX128(row)
        )
        .is_err()
    );

    let mut narrow_object = vec![0_u8; OBJECT_BYTES];
    let mut narrow = DpuMachine::<REGISTERS, RECORDS>::new(
        &mut narrow_object,
        options(Some(8)),
    )
    .expect("the packed machine takes the buffer");
    let wide = carried::VectorAndX256 {
        into: vector(Register::R0),
        lhs: vector(Register::R1),
        rhs: vector(Register::R2),
    };
    assert!(
        Emitter::emit(
            &mut narrow,
            &::polyasm_format::operands::OpCode::VectorAndX256(wide)
        )
        .is_err()
    );
}
