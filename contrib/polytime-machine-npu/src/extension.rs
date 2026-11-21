//! The engines of the extension functions the card accelerates: the math set
//! and the dot product, `axpy` and the sum of the matrix set on the vector
//! unit, and the product of two matrices on the DPE. A run answers what each
//! engine computes, the function of its set over the values its record takes
//! and copies of the regions of linear memory they name. A region past the end
//! of linear memory, and a product whose extents reach past its matrices, trap
//! before the function runs.

use ::alloc::{vec, vec::Vec};
use ::core::mem::size_of;

use ::polyasm_plugin_math as math;
use ::polyasm_plugin_matrix::{self as matrix, Shape};
use ::polytime_core::{
    Result,
    ir::{Extension, Register, Type},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{ShortPrimitive, U64Primitive},
};
use ::zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::arch::Arch;

/// One extension function the card accelerates, by its set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Function {
    /// A function of the math set.
    Math(math::Name),
    /// A function of the matrix set.
    Matrix(matrix::Name),
}

impl Function {
    /// Answers the function `extension` names, where the card accelerates its
    /// set.
    pub(crate) fn of(extension: &Extension) -> Option<Self> {
        let Extension { namespace, name } = extension;
        match namespace.as_str() {
            math::consts::NAMESPACE => name.parse().ok().map(Self::Math),
            matrix::consts::NAMESPACE => name.parse().ok().map(Self::Matrix),
            _ => None,
        }
    }

    /// Answers the EXEC unit mask of the engine of the function on `arch`:
    /// the DPE for the product of two matrices, and the vector unit for every
    /// other function.
    pub(crate) const fn mask(self, arch: Arch) -> u16 {
        match self {
            Self::Matrix(
                matrix::Name::GemmI32
                | matrix::Name::GemmI64
                | matrix::Name::GemmF32
                | matrix::Name::GemmF64,
            ) => arch.matrix_mask(),
            Self::Matrix(
                matrix::Name::DotI32
                | matrix::Name::AxpyI32
                | matrix::Name::SumI32
                | matrix::Name::DotI64
                | matrix::Name::AxpyI64
                | matrix::Name::SumI64
                | matrix::Name::DotF32
                | matrix::Name::AxpyF32
                | matrix::Name::SumF32
                | matrix::Name::DotF64
                | matrix::Name::AxpyF64
                | matrix::Name::SumF64,
            )
            | Self::Math(_) => arch.vector_mask(),
        }
    }

    /// Runs the function over linear memory and the type and the bits of
    /// each parameter of its record, and answers the bits of the value it
    /// returns.
    pub(crate) fn run(
        self,
        linear: &mut [u8],
        words: &[(Type, u64)],
    ) -> Result<Option<u64>> {
        let mut call = Call {
            linear,
            words,
            answer: None,
        };
        match self {
            Self::Math(name) => match name {
                math::Name::ExpF32 => call.unary(math::__exp_f32),
                math::Name::SoftmaxF32 => call.softmax(math::__softmax_f32),
                math::Name::ExpF64 => call.unary(math::__exp_f64),
                math::Name::SoftmaxF64 => call.softmax(math::__softmax_f64),
                math::Name::SinF32 => call.unary(math::__sin_f32),
                math::Name::CosF32 => call.unary(math::__cos_f32),
                math::Name::SinF64 => call.unary(math::__sin_f64),
                math::Name::CosF64 => call.unary(math::__cos_f64),
                math::Name::PowF32 => call.binary(math::__pow_f32),
                math::Name::PowF64 => call.binary(math::__pow_f64),
                math::Name::PowersF32 => call.powers(math::__powers_f32),
                math::Name::PowersF64 => call.powers(math::__powers_f64),
                math::Name::PowSpecialF32 => {
                    call.binary(math::__pow_special_f32)
                }
                math::Name::PowSpecialF64 => {
                    call.binary(math::__pow_special_f64)
                }
                math::Name::SinSpecialF32 => {
                    call.unary(math::__sin_special_f32)
                }
                math::Name::SinSpecialF64 => {
                    call.unary(math::__sin_special_f64)
                }
                math::Name::CosSpecialF32 => {
                    call.unary(math::__cos_special_f32)
                }
                math::Name::CosSpecialF64 => {
                    call.unary(math::__cos_special_f64)
                }
                math::Name::FmaF32 => call.ternary(math::__fma_f32),
                math::Name::FmaF64 => call.ternary(math::__fma_f64),
                math::Name::LdexpF32 => call.binary(math::__ldexp_f32),
                math::Name::LdexpF64 => call.binary(math::__ldexp_f64),
            },
            Self::Matrix(name) => match name {
                matrix::Name::DotI32 => call.dot(matrix::__dot_i32),
                matrix::Name::AxpyI32 => call.axpy(matrix::__axpy_i32),
                matrix::Name::GemmI32 => call.gemm(matrix::__gemm_i32),
                matrix::Name::SumI32 => call.sum(matrix::__sum_i32),
                matrix::Name::DotI64 => call.dot(matrix::__dot_i64),
                matrix::Name::AxpyI64 => call.axpy(matrix::__axpy_i64),
                matrix::Name::GemmI64 => call.gemm(matrix::__gemm_i64),
                matrix::Name::SumI64 => call.sum(matrix::__sum_i64),
                matrix::Name::DotF32 => call.dot(matrix::__dot_f32),
                matrix::Name::AxpyF32 => call.axpy(matrix::__axpy_f32),
                matrix::Name::GemmF32 => call.gemm(matrix::__gemm_f32),
                matrix::Name::SumF32 => call.sum(matrix::__sum_f32),
                matrix::Name::DotF64 => call.dot(matrix::__dot_f64),
                matrix::Name::AxpyF64 => call.axpy(matrix::__axpy_f64),
                matrix::Name::GemmF64 => call.gemm(matrix::__gemm_f64),
                matrix::Name::SumF64 => call.sum(matrix::__sum_f64),
            },
        }?;
        Ok(call.answer)
    }
}

/// The engine of one extension record: the function it runs and the
/// registers of its parameters, the plan of its rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Engine {
    pub(crate) function: Function,
    pub(crate) parameters: Vec<Register>,
}

/// One element an extension function reads or writes in linear memory,
/// little-endian.
trait Element: FromBytes + IntoBytes + Immutable + Copy {}

impl<T: FromBytes + IntoBytes + Immutable + Copy> Element for T {}

/// One call of an extension function over linear memory. A value the
/// function takes or answers by value holds its parameter or its answer, an
/// array lies at the address its parameter holds, a slice spans the address
/// and the count of elements of two parameters, and an array the function
/// answers lands at the address of parameter 0.
struct Call<'a> {
    /// Linear memory.
    linear: &'a mut [u8],
    /// The type and the bits of each parameter.
    words: &'a [(Type, u64)],
    /// The bits of the value the call answers.
    answer: Option<u64>,
}

impl Call<'_> {
    /// Answers `f` of the value of parameter 0.
    fn unary<T: Element>(
        &mut self,
        f: extern "polyasm" fn(T) -> T,
    ) -> Result<()> {
        let answer = f(self.value(0)?);
        self.answer(answer);
        Ok(())
    }

    /// Answers `f` of the values of parameters 0 and 1.
    fn binary<T: Element, U: Element>(
        &mut self,
        f: extern "polyasm" fn(T, U) -> T,
    ) -> Result<()> {
        let answer = f(self.value(0)?, self.value(1)?);
        self.answer(answer);
        Ok(())
    }

    /// Answers `f` of the values of parameters 0, 1 and 2.
    fn ternary<T: Element>(
        &mut self,
        f: extern "polyasm" fn(T, T, T) -> T,
    ) -> Result<()> {
        let answer = f(self.value(0)?, self.value(1)?, self.value(2)?);
        self.answer(answer);
        Ok(())
    }

    /// Writes into the slice of parameter 0 `f` of the slice of parameter 2.
    fn softmax<T: Element>(
        &mut self,
        f: extern "polyasm" fn(&mut [T], &[T]),
    ) -> Result<()> {
        let (mut to, from) = (self.slice(0)?, self.slice(2)?);
        f(&mut to, &from);
        self.write(0, &to)
    }

    /// Writes into the slice of parameter 0 `f` of the slices of parameters
    /// 2 and 4.
    fn powers<T: Element>(
        &mut self,
        f: extern "polyasm" fn(&mut [T], &[T], &[T]),
    ) -> Result<()> {
        let (mut to, a, b) = (self.slice(0)?, self.slice(2)?, self.slice(4)?);
        f(&mut to, &a, &b);
        self.write(0, &to)
    }

    /// Answers `f` of the slices of parameters 0 and 2.
    fn dot<T: Element>(
        &mut self,
        f: extern "polyasm" fn(&[T], &[T]) -> T,
    ) -> Result<()> {
        let answer = f(&self.slice(0)?, &self.slice(2)?);
        self.answer(answer);
        Ok(())
    }

    /// Writes into the slice of parameter 3 `f` of the value of parameter 0,
    /// the slice of parameter 1 and the slice of parameter 3.
    fn axpy<T: Element>(
        &mut self,
        f: extern "polyasm" fn(T, &[T], &mut [T]),
    ) -> Result<()> {
        let (alpha, x, mut y) =
            (self.value(0)?, self.slice(1)?, self.slice(3)?);
        f(alpha, &x, &mut y);
        self.write(3, &y)
    }

    /// Writes into the slice of parameter 5 `f` of the shape at parameter 0
    /// and the slices of parameters 1 and 3, or traps where the cells, the
    /// rows or the columns the shape names reach past their slices.
    fn gemm<T: Element>(
        &mut self,
        f: extern "polyasm" fn(Shape, &[T], &[T], &mut [T]),
    ) -> Result<()> {
        let (shape, a, b) = (self.shape(0)?, self.slice(1)?, self.slice(3)?);
        let mut c = self.slice(5)?;
        let Shape {
            rows,
            columns,
            depth,
            strides: [across, down, to],
        } = shape;
        let cells = rows > 0 && columns > 0;
        let sums = cells && depth > 0;
        let reaches = [
            (cells, rows, to, columns, c.len()),
            (sums, rows, across, depth, a.len()),
            (sums, depth, down, columns, b.len()),
        ];
        let inside = reaches.iter().all(|&(used, lines, stride, width, n)| {
            let last = (lines.wrapping_sub(1).checked_mul(stride))
                .and_then(|first| first.checked_add(width.wrapping_sub(1)));
            !used || last.is_some_and(|last| last < n)
        });
        if !inside {
            bail!(Interrupted, "the product reaches past its matrices")
        }
        f(shape, &a, &b, &mut c);
        self.write(5, &c)
    }

    /// Answers `f` of the slice of parameter 0.
    fn sum<T: Element>(
        &mut self,
        f: extern "polyasm" fn(&[T]) -> T,
    ) -> Result<()> {
        let answer = f(&self.slice(0)?);
        self.answer(answer);
        Ok(())
    }

    /// Answers the bits of parameter `k`.
    fn word(&self, k: usize) -> Result<u64> {
        let Some(&(_, bits)) = self.words.get(k) else {
            bail!(InvalidData, "parameter {k} lies past the record")
        };
        Ok(bits)
    }

    /// Answers the value the low bytes of parameter `k` hold.
    fn value<T: Element>(&self, k: usize) -> Result<T> {
        let bits = self.word(k)?.to_le_bytes();
        let value = T::read_from_prefix(&bits).map(|(value, _)| value);
        value.map_err(|_| error!(InvalidData, "parameter {k} spans 8 bytes"))
    }

    /// Answers a copy of the `count` elements at `at`.
    fn read<T: Element>(&self, at: u64, count: u64) -> Result<Vec<T>> {
        let start = self::span(self.linear, at, count, size_of::<T>())?;
        let mut values = vec![T::new_zeroed(); count.to_usize()];
        let bytes = values.as_mut_bytes();
        bytes.copy_from_slice(&self.linear[start..start + bytes.len()]);
        Ok(values)
    }

    /// Answers a copy of the slice of the address and the count of
    /// parameters `k` and `k + 1`.
    fn slice<T: Element>(&self, k: usize) -> Result<Vec<T>> {
        self.read(self.word(k)?, self.word(k + 1)?)
    }

    /// Answers a copy of the array at the address of parameter `k`.
    fn array<T: Element>(&self, k: usize) -> Result<T> {
        Ok(self.read(self.word(k)?, 1)?[0])
    }

    /// Answers the shape at the address of parameter `k`, each extent and
    /// each stride one word of the type of the parameter.
    fn shape(&self, k: usize) -> Result<Shape> {
        let words = match self.words.get(k) {
            Some(&(Type::I64, _)) => self.array::<[u64; 6]>(k)?,
            _ => self.array::<[u32; 6]>(k)?.map(u64::from),
        };
        let [rows, columns, depth, across, down, to] =
            words.map(|word| word.to_usize());
        Ok(Shape {
            rows,
            columns,
            depth,
            strides: [across, down, to],
        })
    }

    /// Writes `values` over the slice of the address and the count of
    /// parameters `k` and `k + 1`.
    fn write<T: Element>(&mut self, k: usize, values: &[T]) -> Result<()> {
        let (at, count) = (self.word(k)?, values.len().to_u64());
        let start = self::span(self.linear, at, count, size_of::<T>())?;
        let bytes = values.as_bytes();
        self.linear[start..start + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    /// Answers `value` in the low bytes of one word.
    fn answer<T: Element>(&mut self, value: T) {
        let mut word = 0_u64;
        let bytes = value.as_bytes();
        word.as_mut_bytes()[..bytes.len()].copy_from_slice(bytes);
        self.answer = Some(word);
    }
}

/// Answers the offset of the region of `count` elements of `n` bytes at
/// `at`, or the trap of a region past the end of linear memory.
fn span(linear: &[u8], at: u64, count: u64, n: usize) -> Result<usize> {
    if count == 0 {
        return Ok(0);
    }
    let end = count
        .checked_mul(n.to_u64())
        .and_then(|bytes| at.checked_add(bytes));
    if end.is_none_or(|end| end > linear.len().to_u64()) {
        bail!(Interrupted, "the region at {at} passes the end of memory")
    }
    Ok(at.to_usize())
}
