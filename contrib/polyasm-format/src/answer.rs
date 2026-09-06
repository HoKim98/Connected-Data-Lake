//! How many registers one record's answer occupies.
//!
//! `Ret` names no register. [`crate::executable::Opcode::Ret`] carries the
//! `None` operand schema and an empty bank list, so a machine reading
//! the step alone learns that the body ends and nothing else. The `Call1`
//! through `Call4` rows beside it name their operands, one register each, so
//! the silence at `Ret` is not the registry's way of saying "no register
//! matters here" — it is the one end of a call the registry never wrote down.
//!
//! # What the silence cost
//!
//! A machine reaching a return has to decide which of the guest's registers
//! still have to reach the file the caller reads. Knowing nothing, it writes
//! back everything it holds. `polytime-machine-host` surrenders and spills
//! every held register at a return, and its own header says every host
//! register a guest register is held in is caller-saved, so those stores buy
//! nothing that the caller's own convention did not already promise — except
//! for the registers the answer actually lives in, which are the ones nothing
//! could name. A `drop_glue` that answers nothing at all pays for three
//! scratch slots on the way out.
//!
//! The count exists in the image already. Every
//! [`crate::executable::Function`] carries its declared
//! [`crate::executable::Function::returns`], the encoder writes them and the
//! decoder reads them back; what no part of this format did was say how many
//! *registers* those declarations occupy, so the number stopped at the image
//! boundary and never reached a machine.
//!
//! # Why this and not a `Ret1`
//!
//! A `Ret1` naming the answer register would be a second statement of what
//! `returns` already says, and the two would be free to disagree: an image
//! whose function declares one return and whose body ends in a bare `Ret`
//! would be well formed under both readings and mean two things. The
//! declaration is the one place the answer is written, and this says what it
//! is worth in registers.
//!
//! # What is absent and what is zero
//!
//! [`answered`] answers `Some(0)` for a record that returns nothing, which is
//! a count and not an absence: a machine reading it knows no register carries
//! an answer out of that body. It answers `None` where a declaration names
//! something this format states no register count for, which is an absence: a
//! machine reading it knows nothing and has to keep every register it holds,
//! which is exactly what every machine does today.

use crate::{
    executable::{AbiParam, Purpose, ScalarType},
    width::Width,
};

/// How many bytes one scalar of the public ABI occupies.
///
/// A delegation, because the answer is declared on the scalar itself. This
/// was the first statement of these widths anywhere in this tree and it held
/// them as its own table of ten arms; [`ScalarType::bits`] then arrived one
/// module over and stated the same ten, and from then on the format carried
/// the table twice with nothing holding the two together. A scalar added at
/// a new width had two places to be written down, and the half that was
/// forgotten answered a number nobody chose.
///
/// It stands here so a consumer reaches for this beside [`declared`] and
/// [`answered`] the way it reaches for [`crate::immediate::immediate`].
#[inline]
pub const fn scalar_bytes(scalar: ScalarType) -> u32 {
    scalar.bytes()
}

/// How many bytes one whole register of either scalar bank holds.
///
/// Read off [`Width::Whole`], which is the format's own statement that a
/// whole row is the whole register, rather than written here as a number. A
/// register file that changed width would change that one and this with it.
#[inline]
pub const fn register_bytes() -> u32 {
    Width::Whole.bits() / u8::BITS
}

/// How many registers one declared value occupies, absent where this format
/// states no count for it.
///
/// Only [`Purpose::Normal`] answers. The other three purposes are the ones a
/// *parameter* carries — a struct passed or returned through memory the
/// caller named, and the machine context a convention hands along — and a
/// return list naming one of them is a declaration this format has never said
/// how to read. Answering a number for it would be inventing a convention;
/// answering absent says what is true, which is that a machine reading it
/// learns nothing and must keep everything.
#[inline]
pub fn declared(param: AbiParam) -> Option<u32> {
    let Purpose::Normal = param.purpose else {
        return None;
    };
    self::occupied(scalar_bytes(param.ty))
}

/// How many whole registers a value of `bytes` bytes occupies, absent where
/// the count does not fit the numbering.
///
/// The rounding is the one every convention in this tree already uses and
/// none of them wrote down: a value narrower than a register still occupies
/// the whole of one, and a value wider occupies as many as it spans.
///
/// Written apart from [`declared`] because a declaration is not the only
/// thing that asks. A frontend holding its own type shapes rather than an
/// [`AbiParam`] — a C lowering that knows a `short` from a `struct` and has
/// never built an ABI list — answers the same question about the same
/// register file, and two roundings that could disagree would be two
/// statements of one width.
#[inline]
pub fn occupied(bytes: u32) -> Option<u32> {
    let word = self::register_bytes();
    let taken = bytes.checked_add(word.checked_sub(1)?)?;
    taken.checked_div(word)
}

/// How many registers one record's whole declared answer occupies, absent
/// where any part of it is a declaration this format states no count for.
///
/// A record that returns nothing answers `Some(0)`, and that is the case this
/// exists for: a body whose answer occupies no register has to write nothing
/// back on its way out, and the only reason every machine writes everything
/// back is that until now nothing could tell it apart from a body whose
/// answer occupies two.
pub fn answered(returns: &[AbiParam]) -> Option<u32> {
    let mut total = 0_u32;
    for param in returns {
        total = total.checked_add(self::declared(*param)?)?;
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::{vec, vec::Vec};

    use super::{answered, declared, register_bytes, scalar_bytes};
    use alloc::string::String;

    use crate::executable::{
        AbiParam, CallingConvention, DefinedFunction, Extension, Function,
        Image, InstructionRecord, InstructionStream, Linkage, Opcode, Purpose,
        ScalarType, decode, encode,
    };

    /// Every scalar of the public ABI states a width, and the two halves
    /// state the same ones.
    ///
    /// The integer half and the floating half are read by one call, so a
    /// scalar added to one and forgotten in the other has no width at all and
    /// fails to compile rather than answering a number somebody guessed.
    #[test]
    fn every_scalar_states_a_width_and_the_two_halves_agree() {
        let integers = [
            ScalarType::I8,
            ScalarType::I16,
            ScalarType::I32,
            ScalarType::I64,
            ScalarType::I128,
        ];
        let floats = [
            ScalarType::F16,
            ScalarType::F32,
            ScalarType::F64,
            ScalarType::F128,
        ];
        assert_eq!(scalar_bytes(ScalarType::I8), 1);
        assert_eq!(scalar_bytes(ScalarType::I128), 16);
        for scalar in integers.into_iter().chain(floats) {
            assert_eq!(
                scalar_bytes(scalar) * u8::BITS,
                scalar.bits(),
                "{scalar:?} is two widths and not one"
            );
        }
        for scalar in integers {
            assert!(scalar_bytes(scalar) > 0, "{scalar:?} states no width");
        }
        for scalar in floats {
            assert!(scalar_bytes(scalar) > 0, "{scalar:?} states no width");
            let matched = integers
                .into_iter()
                .any(|held| scalar_bytes(held) == scalar_bytes(scalar));
            assert!(matched, "{scalar:?} is a width no integer scalar carries");
        }
    }

    /// A register is eight bytes, and that comes from the width table.
    #[test]
    fn a_register_is_the_whole_width_the_format_states() {
        assert_eq!(register_bytes(), 8);
    }

    /// A value at or under one register takes one, and a wider one takes as
    /// many as it needs.
    #[test]
    fn a_declared_value_takes_as_many_registers_as_it_fills() {
        for scalar in [
            ScalarType::I8,
            ScalarType::I16,
            ScalarType::I32,
            ScalarType::I64,
            ScalarType::F16,
            ScalarType::F32,
            ScalarType::F64,
        ] {
            assert_eq!(
                declared(AbiParam::normal(scalar)),
                Some(1),
                "{scalar:?} fills one register or less"
            );
        }
        assert_eq!(declared(AbiParam::normal(ScalarType::I128)), Some(2));
        assert_eq!(declared(AbiParam::normal(ScalarType::F128)), Some(2));
    }

    /// A purpose this format states no answer for is absent and never zero.
    ///
    /// The difference is the whole of what a machine reads: absent means
    /// "nothing is known, keep every register", and zero means "no register
    /// carries an answer, keep none". A `None` read as a zero would drop the
    /// answer of every record whose return declaration this format cannot
    /// count.
    #[test]
    fn a_purpose_with_no_stated_count_is_absent_and_not_zero() {
        for purpose in [
            Purpose::StructArgument,
            Purpose::StructReturn,
            Purpose::VmContext,
        ] {
            let param = AbiParam {
                extension: Extension::None,
                purpose,
                struct_size: None,
                ty: ScalarType::I64,
            };
            assert_eq!(
                declared(param),
                None,
                "{purpose:?} answers a count this format never stated"
            );
        }
        assert_eq!(answered(&[]), Some(0));
    }

    /// A whole answer is the sum of the values declared, and one part with no
    /// count carries the whole of it to absent.
    #[test]
    fn a_whole_answer_is_the_sum_and_one_unknown_part_carries_it() {
        let normal = AbiParam::normal(ScalarType::I64);
        let wide = AbiParam::normal(ScalarType::I128);
        let unstated = AbiParam {
            extension: Extension::None,
            purpose: Purpose::VmContext,
            struct_size: None,
            ty: ScalarType::I64,
        };
        assert_eq!(answered(&[normal]), Some(1));
        assert_eq!(answered(&[normal, normal]), Some(2));
        assert_eq!(answered(&[normal, wide]), Some(3));
        assert_eq!(answered(&[normal, unstated]), None);
        assert_eq!(answered(&[unstated]), None);
    }

    /// The count is read out of an image the codec wrote and read back.
    ///
    /// This module's header rests the whole declaration on one claim about
    /// somebody else's code: the count *exists in the image already*, because
    /// the encoder writes every declared return and the decoder reads them
    /// back. The four tests above cannot hold that claim at all. Each builds
    /// its parameters in memory and hands them straight to [`answered`], so an
    /// encoder that dropped the return list, a decoder that read the parameter
    /// count into it, or a codec that reordered the two lists would leave
    /// every one of them green and every machine reading a record with a
    /// number the image never carried.
    ///
    /// So the declarations are written into an image here, encoded, decoded,
    /// and counted out of what the decoder answered. The five functions are
    /// the five readings this format states: nothing, one register, two
    /// registers spelled as two words, two registers spelled as one wide
    /// scalar, and a purpose that states no count. Their names ascend because
    /// the image's own verification requires it, and the count is held per
    /// function rather than summed, so a codec that carried one function's
    /// returns into the next fails here instead of agreeing on a total.
    #[test]
    fn a_declared_count_is_read_out_of_an_image_the_codec_carried() {
        let unstated = AbiParam {
            extension: Extension::None,
            purpose: Purpose::VmContext,
            struct_size: None,
            ty: ScalarType::I64,
        };
        let declarations: [(&str, Vec<AbiParam>, Option<u32>); 5] = [
            ("a_nothing", Vec::new(), Some(0)),
            (
                "b_one_word",
                vec![AbiParam::normal(ScalarType::I64)],
                Some(1),
            ),
            (
                "c_two_words",
                vec![
                    AbiParam::normal(ScalarType::I32),
                    AbiParam::normal(ScalarType::F64),
                ],
                Some(2),
            ),
            (
                "d_one_wide",
                vec![AbiParam::normal(ScalarType::I128)],
                Some(2),
            ),
            ("e_unstated", vec![unstated], None),
        ];
        let mut image = Image::empty(Some(0));
        for (name, returns, _) in &declarations {
            let stream = InstructionStream::try_encoded(&[InstructionRecord {
                advance: 1,
                opcode: Opcode::Ret,
                operand_offset: 1,
                operands: Vec::new(),
            }])
            .expect("one instruction is a stream");
            image.push_function(Function::defined(DefinedFunction {
                alignment: 1,
                call_conv: CallingConvention::Fast,
                linkage: Linkage::Export,
                name: String::from(*name),
                params: Vec::new(),
                relocations: Vec::new(),
                returns: returns.clone(),
                stream,
            }));
        }
        let section =
            encode(&image).expect("the image is one this codec writes");
        let decoded = decode(&section)
            .expect("the bytes this codec wrote are ones it reads");

        assert_eq!(
            decoded.functions().len(),
            declarations.len(),
            "the image came back with a different number of functions than \
             it went in with"
        );
        for (function, (name, returns, count)) in
            decoded.functions().iter().zip(declarations.iter())
        {
            assert_eq!(function.name(), *name);
            assert_eq!(
                function.returns(),
                returns.as_slice(),
                "{name} came back declaring something else"
            );
            assert_eq!(
                answered(function.returns()),
                *count,
                "{name} answers a count the image did not carry"
            );
        }
    }
}
