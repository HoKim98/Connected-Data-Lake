//! Byte reversal declares its width independently of container and host width.

use polyasm_format::{
    bank::Bank,
    executable::Opcode,
    fault::fault,
    frame::{frame, frames_cell},
    place::moves,
    width::{Width, extension, seated, seating_row, width, zero_filled},
    written::{Field, Written, written},
};

#[test]
fn byte_reversal_has_one_integer_answer_and_no_memory_or_frame_effect() {
    for opcode in [Opcode::Bswap16, Opcode::Bswap32, Opcode::Bswap64] {
        assert_eq!(written(opcode), Written::One(Field::Into));
        assert_eq!(opcode.access(), None);
        assert_eq!(opcode.run(), None);
        assert_eq!(frame(opcode), None);
        assert_eq!(frames_cell(opcode), None);
        assert_eq!(fault(opcode), None);
        assert_eq!(extension(opcode), None);
        assert!(!moves(opcode));
        let banks: Vec<_> =
            opcode.banks().slots().iter().flatten().copied().collect();
        assert_eq!(banks, [Bank::Integer, Bank::Integer]);
    }
    assert_eq!(width(Opcode::Bswap16), Some(Width::Sixteen));
    assert_eq!(width(Opcode::Bswap32), Some(Width::Low));
    assert_eq!(width(Opcode::Bswap64), Some(Width::Whole));
    assert_eq!(seating_row(Opcode::Bswap16), Some(Opcode::Zext16));
    assert!(zero_filled(Opcode::Bswap16));
    assert_eq!(seated(Opcode::Bswap16), seated(Opcode::Zext16));
    assert!(!zero_filled(Opcode::Bswap64));
}

#[test]
fn every_sixteen_bit_input_has_exact_source_and_result_bounds() {
    let carried = width(Opcode::Bswap16).unwrap();
    let seated = seated(Opcode::Bswap16).unwrap();
    assert_eq!(carried.bits(), 16);
    assert!(carried.is_narrowed());
    assert_eq!(seated.bits(), 16);
    assert!(!seated.is_signed());

    for input in 0..=u16::MAX {
        let expected = u64::from(input.swap_bytes());
        for upper in [
            0,
            0x0000_0000_0001_0000,
            0x8000_0000_0000_0000,
            0xffff_ffff_ffff_0000,
        ] {
            let source = upper | u64::from(input);
            let [first, second, ..] = source.to_le_bytes();
            let reversed = u64::from(u16::from_le_bytes([second, first]));
            assert_eq!(carried.narrowed(source), u64::from(input));
            assert_eq!(carried.answered(upper | reversed), expected);
            assert_eq!(seated.extended(upper | reversed), expected);
        }
    }
}
