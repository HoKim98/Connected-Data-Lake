//! The engines of the extension functions the card accelerates: the math set
//! and the dot product, `axpy` and the sum of the matrix set on the vector
//! unit, the product of two matrices on the DPE, the copies and the fill of
//! the memory set on the transfer engines, the runs of the vector set on the
//! vector unit, and the functions of the lane, the operator, the tensor, the
//! transfer and the dense sets on the rows of the vector unit, the DPE and
//! the transfer engines. A
//! run answers what each engine computes, the function of its set over the
//! values its record takes and copies of the regions of linear memory they
//! name. A region past the end of linear memory and a product whose extents
//! reach past its matrices trap before the function runs.

use ::alloc::{vec, vec::Vec};
use ::core::{array, mem::size_of, ops::Range};

use ::polyasm_plugin_dense::{
    self as dense, Copies, Fills, Folds, Layers, Maps, Operand, Products, Puts,
    Selects, Takes, Zips,
    consts::{
        Binary, Code, Pairing, RANK, Rounding, Status, Summation, Unary, Width,
    },
};
use ::polyasm_plugin_lane::{
    self as lane, Bf16, Clamped, Compact, Dequantize, Encoding, F8e4m3, F8e5m2,
    F16, Gated, Mxfp4, Normalize, Pool, Quantize, Rotate, Rows, Scale, Scan,
    Select, Top, Transpose, Window, Words,
    consts::{Activation, Order, Pooling, Running},
};
use ::polyasm_plugin_math as math;
use ::polyasm_plugin_matrix::{self as matrix, Shape};
use ::polyasm_plugin_memory as memory;
use ::polyasm_plugin_operator::{self as operator, Ternary};
use ::polyasm_plugin_tensor::{
    self as tensor, Attention, Blocks, Convolution, Gemm,
};
use ::polyasm_plugin_transfer::{self as transfer, Transfer, consts::AXES};
use ::polyasm_plugin_vector::{self as vector, Elements, Fold, Pairs};
use ::polytime_core::{
    Result,
    ir::{Extension, Register, Type},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{ShortPrimitive, U64Primitive},
};
use ::zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::{
    consts::{DESCRIPTOR_WORDS, WINDOW_FIELDS},
    schedule::{Run, Vector},
};

/// One extension function the card accelerates, by its set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Function {
    /// A function of the function set, a run the Exp unit or the FPU
    /// composes.
    Fpu(math::Name),
    /// A function of the math set.
    Math(math::Name),
    /// A function of the matrix set.
    Matrix(matrix::Name),
    /// A function of the memory set the transfer engines move.
    Memory(memory::Name),
    /// A ternary operator of the operator set the Map Ternary row of the
    /// vector unit spells.
    Operator(operator::Name),
    /// A run of the vector set over binary32 slices.
    Vector(vector::Name),
    /// A function of the lane set the vector unit or the transfer engines
    /// spell.
    Lane(lane::Name),
    /// A function of the transfer set the transfer engines spell.
    Transfer(transfer::Name),
    /// A function of the tensor set the DPE spells.
    Tensor(tensor::Name),
    /// A function of the dense set the rows of the vector unit, the DPE and
    /// the transfer engines spell.
    Dense(dense::Name),
}

impl Function {
    /// Answers the function `extension` names, where an engine of the card
    /// writes what the function writes.
    pub(crate) fn of(extension: &Extension) -> Option<Self> {
        let Extension { namespace, name } = extension;
        let function = match namespace.as_str() {
            math::consts::NAMESPACE => match name.parse().ok()? {
                name @ (math::Name::LnF32WithinMicro
                | math::Name::TanhF32WithinMicro
                | math::Name::SigmoidF32WithinMicro
                | math::Name::ErfF32WithinMicro
                | math::Name::ExpF32RunWithinMicro
                | math::Name::LnF32RunWithinMicro
                | math::Name::TanhF32RunWithinMicro
                | math::Name::SigmoidF32RunWithinMicro
                | math::Name::ErfF32RunWithinMicro
                | math::Name::SinF32RunWithinMicro
                | math::Name::CosF32RunWithinMicro
                | math::Name::Exp2F32RunWithinMicro
                | math::Name::Log2F32RunWithinMicro
                | math::Name::RsqrtF32RunWithinMicro
                | math::Name::SiluF32RunWithinMicro
                | math::Name::GeluF32RunWithinMilli) => Some(Self::Fpu(name)),
                name => Some(Self::Math(name)),
            },
            matrix::consts::NAMESPACE => name.parse().ok().map(Self::Matrix),
            memory::consts::NAMESPACE => match name.parse().ok()? {
                name @ (memory::Name::Copy
                | memory::Name::CopyWithin
                | memory::Name::Fill) => Some(Self::Memory(name)),
                _ => None,
            },
            operator::consts::NAMESPACE => {
                name.parse().ok().map(Self::Operator)
            }
            // the binary64 slices and the 128-bit lane instructions keep
            // their bodies: one 16-byte vector costs less on the host than
            // one card call
            vector::consts::NAMESPACE => name
                .parse()
                .ok()
                .filter(|&name| Self::run_of(name).is_some())
                .map(Self::Vector),
            lane::consts::NAMESPACE => name.parse().ok().map(Self::Lane),
            transfer::consts::NAMESPACE => {
                name.parse().ok().map(Self::Transfer)
            }
            tensor::consts::NAMESPACE => name.parse().ok().map(Self::Tensor),
            dense::consts::NAMESPACE => name.parse().ok().map(Self::Dense),
            _ => None,
        };
        function.filter(|function| function.engine())
    }

    /// Answers whether the card holds the engine composition of the function:
    /// the copies and the fill on the transfer engines, the FP32 product of
    /// two matrices on the DPE, and the FP32 and 32-bit integer sum, dot
    /// product and `axpy` and the FP32 functions of the math set and the
    /// binary32 runs of the vector set on the vector unit; the 64-bit
    /// elements and the integer product keep their fallback bodies; the runs
    /// of the function set on the Exp unit and the FPU, its functions of one
    /// value on their fallback bodies; the functions of the lane, the
    /// tensor, the transfer and the dense sets [`Self::spelled`] names,
    /// every other one on its fallback body.
    fn engine(self) -> bool {
        match self {
            Self::Fpu(name) => Self::place(name).is_some(),
            Self::Memory(_)
            | Self::Tensor(tensor::Name::GemmF32WithinMilli) => true,
            Self::Vector(_) => true,
            Self::Math(_) | Self::Matrix(_) => Vector::of(self, &[]).is_some(),
            Self::Lane(_)
            | Self::Operator(_)
            | Self::Transfer(_)
            | Self::Tensor(_)
            | Self::Dense(_) => self.spelled(),
        }
    }

    /// Answers the place of the run `name` of the function set among the
    /// runs the Exp unit and the FPU compose, in the order exp, log, tanh,
    /// sigmoid, erf, sin, cos, exp2, log2, rsqrt, silu, gelu; nothing for a
    /// function of one value.
    pub(crate) const fn place(name: math::Name) -> Option<u64> {
        match name {
            math::Name::ExpF32RunWithinMicro => Some(0),
            math::Name::LnF32RunWithinMicro => Some(1),
            math::Name::TanhF32RunWithinMicro => Some(2),
            math::Name::SigmoidF32RunWithinMicro => Some(3),
            math::Name::ErfF32RunWithinMicro => Some(4),
            math::Name::SinF32RunWithinMicro => Some(5),
            math::Name::CosF32RunWithinMicro => Some(6),
            math::Name::Exp2F32RunWithinMicro => Some(7),
            math::Name::Log2F32RunWithinMicro => Some(8),
            math::Name::RsqrtF32RunWithinMicro => Some(9),
            math::Name::SiluF32RunWithinMicro => Some(10),
            math::Name::GeluF32RunWithinMilli => Some(11),
            math::Name::LnF32WithinMicro
            | math::Name::TanhF32WithinMicro
            | math::Name::SigmoidF32WithinMicro
            | math::Name::ErfF32WithinMicro => None,
            _ => None,
        }
    }

    /// Answers the run of the binary32 function `name` of the vector set,
    /// the place of its operation among the Unary operations (Abs, Neg,
    /// Sqrt, Ceil, Floor, Trunc, Nearest) or the Binary operations (Add, Sub,
    /// Mul, Div, Min, Max, Copysign); nothing for every other function.
    pub(crate) const fn run_of(name: vector::Name) -> Option<Run> {
        Some(match name {
            vector::Name::MapF32Abs => Run::Map(0),
            vector::Name::MapF32Neg => Run::Map(1),
            vector::Name::MapF32Sqrt => Run::Map(2),
            vector::Name::MapF32Ceil => Run::Map(3),
            vector::Name::MapF32Floor => Run::Map(4),
            vector::Name::MapF32Trunc => Run::Map(5),
            vector::Name::MapF32Nearest => Run::Map(6),
            vector::Name::ZipF32Add => Run::Zip(0),
            vector::Name::ZipF32Sub => Run::Zip(1),
            vector::Name::ZipF32Mul => Run::Zip(2),
            vector::Name::ZipF32Div => Run::Zip(3),
            vector::Name::ZipF32Min => Run::Zip(4),
            vector::Name::ZipF32Max => Run::Zip(5),
            vector::Name::ZipF32Copysign => Run::Zip(6),
            vector::Name::ReduceF32AddWithinMilli => Run::Reduce(0),
            vector::Name::ReduceF32SubWithinMilli => Run::Reduce(1),
            vector::Name::ReduceF32MulWithinMilli => Run::Reduce(2),
            vector::Name::ReduceF32DivWithinMilli => Run::Reduce(3),
            vector::Name::ReduceF32Min => Run::Reduce(4),
            vector::Name::ReduceF32Max => Run::Reduce(5),
            vector::Name::ReduceF32Copysign => Run::Reduce(6),
            _ => return None,
        })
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
            Self::Fpu(name) => match name {
                math::Name::LnF32WithinMicro => call.unary(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::ln),
                math::Name::TanhF32WithinMicro => call.unary(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::tanh),
                math::Name::SigmoidF32WithinMicro => call.unary(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::sigmoid),
                math::Name::ErfF32WithinMicro => call.unary(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::erf),
                math::Name::ExpF32RunWithinMicro => call.cast(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::exp_run),
                math::Name::LnF32RunWithinMicro => call.cast(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::ln_run),
                math::Name::TanhF32RunWithinMicro => call.cast(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::tanh_run),
                math::Name::SigmoidF32RunWithinMicro => call.cast(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::sigmoid_run),
                math::Name::ErfF32RunWithinMicro => call.cast(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::erf_run),
                math::Name::SinF32RunWithinMicro => call.cast(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::sin_run),
                math::Name::CosF32RunWithinMicro => call.cast(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::cos_run),
                math::Name::Exp2F32RunWithinMicro => call.cast(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::exp2_run),
                math::Name::Log2F32RunWithinMicro => call.cast(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::log2_run),
                math::Name::RsqrtF32RunWithinMicro => call.cast(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::rsqrt_run),
                math::Name::SiluF32RunWithinMicro => call.cast(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::silu_run),
                math::Name::GeluF32RunWithinMilli => call.cast(<f32 as math::Elementary<{ math::Tolerance::Milli }>>::gelu_run),
                _ => bail!(Unsupported, "math.{name:?} lies off this machine"),
            },
            Self::Math(name) => match name {
                math::Name::ExpF32WithinMicro => {
                    call.unary(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::exp)
                }
                math::Name::SoftmaxF32WithinMicro => {
                    call.softmax(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::softmax)
                }
                math::Name::SinF32WithinMicro => {
                    call.unary(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::sin)
                }
                math::Name::CosF32WithinMicro => {
                    call.unary(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::cos)
                }
                math::Name::PowF32WithinMicro => {
                    call.binary(<f32 as math::Elementary<{ math::Tolerance::Micro }>>::pow)
                }
                _ => bail!(Unsupported, "math.{name:?} lies off this machine"),
            },
            Self::Matrix(name) => match name {
                matrix::Name::DotI32 => call.dot(<i32 as matrix::Dot<{ math::Tolerance::Exact }>>::dot),
                matrix::Name::AxpyI32 => call.axpy(<i32 as matrix::Axpy>::axpy),
                matrix::Name::SumI32 => call.sum(<i32 as matrix::Sum<{ math::Tolerance::Exact }>>::sum),
                matrix::Name::DotF32WithinMilli => call.dot(<f32 as matrix::Dot<{ math::Tolerance::Milli }>>::dot),
                matrix::Name::AxpyF32 => call.axpy(<f32 as matrix::Axpy>::axpy),
                matrix::Name::SumF32WithinMilli => call.sum(<f32 as matrix::Sum<{ math::Tolerance::Milli }>>::sum),
                _ => {
                    bail!(Unsupported, "matrix.{name:?} lies off this machine")
                }
            },
            Self::Memory(name) => match name {
                memory::Name::Copy | memory::Name::CopyWithin => call.copy(),
                memory::Name::Fill => call.fill(),
                _ => {
                    bail!(Unsupported, "memory.{name:?} lies off this machine")
                }
            },
            Self::Vector(name) => match name {
                vector::Name::MapF32Abs => call.map(
                    <f32 as Elements<{ vector::Name::MapF32Abs }>>::elements,
                ),
                vector::Name::MapF32Neg => call.map(
                    <f32 as Elements<{ vector::Name::MapF32Neg }>>::elements,
                ),
                vector::Name::MapF32Sqrt => call.map(
                    <f32 as Elements<{ vector::Name::MapF32Sqrt }>>::elements,
                ),
                vector::Name::MapF32Ceil => call.map(
                    <f32 as Elements<{ vector::Name::MapF32Ceil }>>::elements,
                ),
                vector::Name::MapF32Floor => call.map(
                    <f32 as Elements<{ vector::Name::MapF32Floor }>>::elements,
                ),
                vector::Name::MapF32Trunc => call.map(
                    <f32 as Elements<{ vector::Name::MapF32Trunc }>>::elements,
                ),
                vector::Name::MapF32Nearest => call.map(
                    <f32 as Elements<{ vector::Name::MapF32Nearest }>>::elements,
                ),
                vector::Name::ZipF32Add => {
                    call.zip(<f32 as Pairs<{ vector::Name::ZipF32Add }>>::pairs)
                }
                vector::Name::ZipF32Sub => {
                    call.zip(<f32 as Pairs<{ vector::Name::ZipF32Sub }>>::pairs)
                }
                vector::Name::ZipF32Mul => {
                    call.zip(<f32 as Pairs<{ vector::Name::ZipF32Mul }>>::pairs)
                }
                vector::Name::ZipF32Div => {
                    call.zip(<f32 as Pairs<{ vector::Name::ZipF32Div }>>::pairs)
                }
                vector::Name::ZipF32Min => {
                    call.zip(<f32 as Pairs<{ vector::Name::ZipF32Min }>>::pairs)
                }
                vector::Name::ZipF32Max => {
                    call.zip(<f32 as Pairs<{ vector::Name::ZipF32Max }>>::pairs)
                }
                vector::Name::ZipF32Copysign => call.zip(
                    <f32 as Pairs<{ vector::Name::ZipF32Copysign }>>::pairs,
                ),
                vector::Name::ReduceF32AddWithinMilli => call.reduce(
                    <f32 as Fold<{ vector::Name::ReduceF32AddWithinMilli }>>::fold,
                ),
                vector::Name::ReduceF32SubWithinMilli => call.reduce(
                    <f32 as Fold<{ vector::Name::ReduceF32SubWithinMilli }>>::fold,
                ),
                vector::Name::ReduceF32MulWithinMilli => call.reduce(
                    <f32 as Fold<{ vector::Name::ReduceF32MulWithinMilli }>>::fold,
                ),
                vector::Name::ReduceF32DivWithinMilli => call.reduce(
                    <f32 as Fold<{ vector::Name::ReduceF32DivWithinMilli }>>::fold,
                ),
                vector::Name::ReduceF32Min => call.reduce(
                    <f32 as Fold<{ vector::Name::ReduceF32Min }>>::fold,
                ),
                vector::Name::ReduceF32Max => call.reduce(
                    <f32 as Fold<{ vector::Name::ReduceF32Max }>>::fold,
                ),
                vector::Name::ReduceF32Copysign => call.reduce(
                    <f32 as Fold<{ vector::Name::ReduceF32Copysign }>>::fold,
                ),
                _ => {
                    bail!(Unsupported, "vector.{name:?} lies off this machine")
                }
            },
            Self::Operator(name) => match name {
                operator::Name::FmaF32 => call.fused(<f32 as Ternary>::fma),
                operator::Name::AddcmulF32 => {
                    call.weighted(<f32 as Ternary>::addcmul)
                }
                operator::Name::AddcdivF32 => {
                    call.weighted(<f32 as Ternary>::addcdiv)
                }
                operator::Name::ClampF32 => {
                    call.fused(<f32 as Ternary>::clamp)
                }
                _ => {
                    bail!(Unsupported, "operator.{name:?} lies off this machine")
                }
            },
            Self::Lane(name) => match name {
                lane::Name::WidenBf16Run => call.cast(<Bf16 as Encoding>::widen_run),
                lane::Name::NarrowBf16Run => call.cast(<Bf16 as Encoding>::narrow_run),
                lane::Name::WidenF16Run => call.cast(<F16 as Encoding>::widen_run),
                lane::Name::NarrowF16Run => call.cast(<F16 as Encoding>::narrow_run),
                lane::Name::TransposeU16 => {
                    call.transpose(<u16 as Transpose>::transpose)
                }
                lane::Name::TransposeU32 => {
                    call.transpose(<u32 as Transpose>::transpose)
                }
                lane::Name::WidenF8e4m3Run => call.cast(<F8e4m3 as Encoding>::widen_run),
                lane::Name::NarrowF8e4m3SatRun => {
                    call.cast(<F8e4m3 as Encoding>::narrow_sat_run)
                }
                lane::Name::WidenF8e5m2Run => call.cast(<F8e5m2 as Encoding>::widen_run),
                lane::Name::NarrowF8e5m2Run => {
                    call.cast(<F8e5m2 as Encoding>::narrow_run)
                }
                lane::Name::WidenI8Run => call.cast(<i8 as Encoding>::widen_run),
                lane::Name::WidenI16Run => {
                    call.cast(<i16 as Encoding>::widen_run)
                }
                lane::Name::AndU32 => call.pairs(<u32 as Words>::and),
                lane::Name::OrU32 => call.pairs(<u32 as Words>::or),
                lane::Name::XorU32 => call.pairs(<u32 as Words>::xor),
                lane::Name::AddI32 => call.pairs(<i32 as Words>::add),
                lane::Name::MulI32 => call.pairs(<i32 as Words>::mul),
                lane::Name::ShlU32 => call.shift(<u32 as Words>::shl),
                lane::Name::ShrU32 => call.shift(<u32 as Words>::shr),
                lane::Name::ScaleF32 => call.scale(<f32 as Scale>::scale),
                lane::Name::RowsSumF32WithinMilli => call.rows(<f32 as Rows<{ math::Tolerance::Milli }>>::rows_sum),
                lane::Name::RowsMeanF32WithinMilli => call.rows(<f32 as Rows<{ math::Tolerance::Milli }>>::rows_mean),
                lane::Name::RowsMaxF32Exact => call.rows(<f32 as Rows<{ math::Tolerance::Exact }>>::rows_max),
                lane::Name::RowsSoftmaxF32WithinMicro => call.scan(<f32 as Normalize<{ math::Tolerance::Micro }>>::softmax),
                lane::Name::RowsSoftmaxF32WithinMilli => call.scan(<f32 as Normalize<{ math::Tolerance::Milli }>>::softmax),
                lane::Name::SelectF32 => call.select(<f32 as Select>::select),
                lane::Name::RotateF32 => call.rotate(<f32 as Rotate>::rotate),
                lane::Name::GatedSiluF32WithinMilli => call.pairs(
                    <f32 as Gated<{ Activation::Silu }, { math::Tolerance::Milli }>>::gated,
                ),
                lane::Name::GatedGeluF32WithinMilli => call.pairs(
                    <f32 as Gated<{ Activation::Gelu }, { math::Tolerance::Milli }>>::gated,
                ),
                lane::Name::GatedSigmoidF32WithinMilli => call.pairs(
                    <f32 as Gated<{ Activation::Sigmoid }, { math::Tolerance::Milli }>>::gated,
                ),
                lane::Name::GatedReluF32WithinMilli => call.pairs(
                    <f32 as Gated<{ Activation::Relu }, { math::Tolerance::Milli }>>::gated,
                ),
                lane::Name::GatedClampedSiluF32WithinMilli => {
                    call.clamped(<f32 as Clamped<{ math::Tolerance::Milli }>>::clamped)
                }
                lane::Name::RmsNormF32WithinMilli => {
                    call.norm(<f32 as Normalize<{ math::Tolerance::Milli }>>::rms_norm)
                }
                lane::Name::RmsNormOffsetF32WithinMilli => {
                    call.norm(<f32 as Normalize<{ math::Tolerance::Milli }>>::rms_norm_offset)
                }
                lane::Name::LayerNormF32WithinMilli => {
                    call.layer(<f32 as Normalize<{ math::Tolerance::Milli }>>::layer_norm)
                }
                lane::Name::ResidualRmsNormF32WithinMilli => {
                    call.residual(<f32 as Normalize<{ math::Tolerance::Milli }>>::residual_rms_norm)
                }
                lane::Name::QuantizeI8F32 => {
                    call.quantize(<f32 as Quantize>::quantize)
                }
                lane::Name::ScanSumF32WithinMilli => {
                    call.scan(<f32 as Scan<{ Running::Sum }, { math::Tolerance::Milli }>>::scan)
                }
                lane::Name::ScanProductF32WithinMilli => {
                    call.scan(<f32 as Scan<{ Running::Product }, { math::Tolerance::Milli }>>::scan)
                }
                lane::Name::ScanLargestF32WithinMilli => {
                    call.scan(<f32 as Scan<{ Running::Largest }, { math::Tolerance::Milli }>>::scan)
                }
                lane::Name::ScanSmallestF32WithinMilli => {
                    call.scan(<f32 as Scan<{ Running::Smallest }, { math::Tolerance::Milli }>>::scan)
                }
                lane::Name::ScanSumReverseF32WithinMilli => {
                    call.scan(<f32 as Scan<{ Running::Sum }, { math::Tolerance::Milli }>>::scan_reverse)
                }
                lane::Name::ScanProductReverseF32WithinMilli => call.scan(
                    <f32 as Scan<{ Running::Product }, { math::Tolerance::Milli }>>::scan_reverse,
                ),
                lane::Name::ScanLargestReverseF32WithinMilli => call.scan(
                    <f32 as Scan<{ Running::Largest }, { math::Tolerance::Milli }>>::scan_reverse,
                ),
                lane::Name::ScanSmallestReverseF32WithinMilli => call.scan(
                    <f32 as Scan<{ Running::Smallest }, { math::Tolerance::Milli }>>::scan_reverse,
                ),
                lane::Name::TopLargestF32 => {
                    call.top(<f32 as Top<{ Order::Largest }>>::top)
                }
                lane::Name::TopSmallestF32 => {
                    call.top(<f32 as Top<{ Order::Smallest }>>::top)
                }
                lane::Name::CompactF32 => {
                    call.compact(<f32 as Compact>::compact)
                }
                lane::Name::CompactPositionsF32 => {
                    call.positions(<f32 as Compact>::positions)
                }
                lane::Name::PoolLargestF32 => {
                    call.pool(<f32 as Pool<{ Pooling::Largest }>>::pool)
                }
                lane::Name::PoolMeanF32 => {
                    call.pool(<f32 as Pool<{ Pooling::Mean }>>::pool)
                }
                lane::Name::PoolMeanPaddedF32 => {
                    call.pool(<f32 as Pool<{ Pooling::MeanPadded }>>::pool)
                }
                lane::Name::DequantizeMxfp4Bf16 => {
                    call.cast_pair(<Bf16 as Dequantize>::dequantize)
                }
                _ => bail!(Unsupported, "lane.{name:?} lies off this machine"),
            },
            Self::Tensor(name) => match name {
                tensor::Name::GemmF32WithinMilli => call.gemm(<f32 as Gemm<{ math::Tolerance::Milli }>>::gemm),
                tensor::Name::GemmBf16WithinMilli => call.product(<Bf16 as Gemm<{ math::Tolerance::Milli }>>::gemm),
                tensor::Name::GemmNarrowBf16WithinMilli => {
                    call.product(<Bf16 as Gemm<{ math::Tolerance::Milli }>>::gemm_narrow)
                }
                tensor::Name::GemmGroupedBf16WithinMilli => {
                    call.grouped(<Bf16 as Gemm<{ math::Tolerance::Milli }>>::gemm_grouped)
                }
                tensor::Name::GemmMxfp4Bf16WithinMilli => {
                    call.mxfp4(<Mxfp4 as Gemm<{ math::Tolerance::Milli }>>::gemm)
                }
                tensor::Name::AttendBf16WithinMilli => call.attend(<Bf16 as tensor::Attend<{ math::Tolerance::Milli }>>::attend),
                tensor::Name::ConvolveBf16WithinMilli => {
                    call.convolve(<Bf16 as tensor::Convolve<{ math::Tolerance::Milli }>>::convolve)
                }
                tensor::Name::ConvolveBiasBf16WithinMilli => {
                    call.convolve_bias(<Bf16 as tensor::Convolve<{ math::Tolerance::Milli }>>::convolve_bias)
                }
                _ => {
                    bail!(Unsupported, "tensor.{name:?} lies off this machine")
                }
            },
            Self::Transfer(name) => match name {
                transfer::Name::CopyStrided => call.strided(),
                transfer::Name::GatherRows => {
                    call.take(<u8 as Transfer>::gather_rows, false)
                }
                transfer::Name::ScatterRows => {
                    call.take(<u8 as Transfer>::scatter_rows, true)
                }
            },
            Self::Dense(name) => match name {
                dense::Name::Zip(Binary::Add, Width::Single) => call.dense_zip(
                    <Operand as Zips<{ Binary::Add }, { Width::Single }>>::zip,
                ),
                dense::Name::Zip(Binary::Sub, Width::Single) => call.dense_zip(
                    <Operand as Zips<{ Binary::Sub }, { Width::Single }>>::zip,
                ),
                dense::Name::Zip(Binary::Mul, Width::Single) => call.dense_zip(
                    <Operand as Zips<{ Binary::Mul }, { Width::Single }>>::zip,
                ),
                dense::Name::Zip(Binary::Max, Width::Single) => call.dense_zip(
                    <Operand as Zips<{ Binary::Max }, { Width::Single }>>::zip,
                ),
                dense::Name::Zip(Binary::Min, Width::Single) => call.dense_zip(
                    <Operand as Zips<{ Binary::Min }, { Width::Single }>>::zip,
                ),
                dense::Name::Map(Unary::Identity, Width::Single) => call
                    .dense_map(
                        <Operand as Maps<{ Unary::Identity }, { Width::Single }>>::map,
                    ),
                dense::Name::Map(Unary::Neg, Width::Single) => call.dense_map(
                    <Operand as Maps<{ Unary::Neg }, { Width::Single }>>::map,
                ),
                dense::Name::Map(Unary::Abs, Width::Single) => call.dense_map(
                    <Operand as Maps<{ Unary::Abs }, { Width::Single }>>::map,
                ),
                dense::Name::Map(Unary::Square, Width::Single) => call
                    .dense_map(
                        <Operand as Maps<{ Unary::Square }, { Width::Single }>>::map,
                    ),
                dense::Name::Map(Unary::Reciprocal, Width::Single) => call
                    .dense_map(
                        <Operand as Maps<{ Unary::Reciprocal }, { Width::Single }>>::map,
                    ),
                dense::Name::Map(Unary::Relu, Width::Single) => call.dense_map(
                    <Operand as Maps<{ Unary::Relu }, { Width::Single }>>::map,
                ),
                dense::Name::Map(Unary::HardSigmoid, Width::Single) => call
                    .dense_map(
                        <Operand as Maps<{ Unary::HardSigmoid }, { Width::Single }>>::map,
                    ),
                dense::Name::Map(Unary::Clamp, Width::Single) => call.dense_map(
                    <Operand as Maps<{ Unary::Clamp }, { Width::Single }>>::map,
                ),
                dense::Name::Map(Unary::Affine, Width::Single) => call
                    .dense_map(
                        <Operand as Maps<{ Unary::Affine }, { Width::Single }>>::map,
                    ),
                dense::Name::Fold(dense::consts::Fold::Max, Width::Single) => {
                    call.dense_fold(
                        <Operand as Folds<
                            { dense::consts::Fold::Max },
                            { Width::Single },
                        >>::fold,
                    )
                }
                dense::Name::Copy(Rounding::Kept) => call
                    .dense_copy(<Operand as Copies<{ Rounding::Kept }>>::copy),
                dense::Name::Fill => {
                    call.dense_fill(<Operand as Fills>::fill)
                }
                dense::Name::Select => {
                    call.dense_select(<Operand as Selects>::select)
                }
                dense::Name::Take => call.dense_take(<Operand as Takes>::take),
                dense::Name::Put => call.dense_put(<Operand as Puts>::put),
                dense::Name::Gemm(Width::Single) => call
                    .dense_gemm(<Operand as Products<{ Summation::Single }>>::gemm),
                dense::Name::Layer(dense::consts::Layer::Attention) => {
                    call.dense_attention(<Operand as Layers>::attention)
                }
                dense::Name::Layer(dense::consts::Layer::AttentionBiased) => {
                    call.dense_attention(<Operand as Layers>::attention_biased)
                }
                dense::Name::Layer(dense::consts::Layer::CacheUpdate) => {
                    call.dense_cache(<Operand as Layers>::cache_update)
                }
                dense::Name::Layer(dense::consts::Layer::Embedding) => {
                    call.dense_embedding(<Operand as Layers>::embedding)
                }
                dense::Name::Layer(dense::consts::Layer::GatedClamped) => {
                    call.dense_clamped(<Operand as Layers>::gated_clamped)
                }
                dense::Name::Layer(dense::consts::Layer::GatedSilu) => {
                    call.dense_gated(<Operand as Layers>::gated_silu)
                }
                dense::Name::Layer(dense::consts::Layer::RmsNorm) => {
                    call.dense_norm(<Operand as Layers>::rms_norm)
                }
                dense::Name::Layer(dense::consts::Layer::RmsNormWide) => {
                    call.dense_norm(<Operand as Layers>::rms_norm_wide)
                }
                dense::Name::Layer(dense::consts::Layer::RmsNormalized) => {
                    call.dense_normalized(<Operand as Layers>::rms_normalized)
                }
                dense::Name::Layer(dense::consts::Layer::RotaryCosSin) => {
                    call.dense_rotary(<Operand as Layers>::rotary_cos_sin)
                }
                dense::Name::Layer(dense::consts::Layer::RotaryEmbedding(
                    Pairing::Halves,
                )) => call.dense_turned(
                    <Operand as Layers>::rotary_embedding::<{ Pairing::Halves }>,
                ),
                dense::Name::Layer(dense::consts::Layer::RotaryEmbedding(
                    Pairing::Interleaved,
                )) => call.dense_turned(
                    <Operand as Layers>::rotary_embedding::<
                        { Pairing::Interleaved },
                    >,
                ),
                dense::Name::Layer(dense::consts::Layer::ExpertLinear) => {
                    call.dense_expert(<Operand as Layers>::expert_linear)
                }
                _ => bail!(Unsupported, "dense.{name:?} lies off this machine"),
            },
        }?;
        Ok(call.answer)
    }

    /// Answers whether the card spells the function of the lane, the tensor
    /// or the transfer set: the integer widenings of the lane forms on the
    /// fetch conversions of the vector unit (the float widenings and
    /// narrowings keep their bodies: the fetch conversion and the commit
    /// cast answer apart from them in some bit, the narrowings over zero,
    /// subnormal, infinite and NaN inputs), the bitwise and
    /// the integer functions of two runs on its Logic and FXP units, the
    /// shifts on its Lshift and Rshift units, the scale on its Mul0 unit, the
    /// sums, the means and the maxima of rows on its reduce unit, the select,
    /// the gated, the RMS, Layer and residual normalizations, the quantization,
    /// the scans, the selection of the K largest or smallest, the compaction
    /// and the poolings on the rows of the vector unit, the MXFP4
    /// dequantization on the vector units of the fused PEs, the transposes and
    /// the strided copy on one strided copy of the transfer engines, the
    /// gather and the scatter of rows on the take of the transfer engines,
    /// and the products, the attention and the convolutions on the DPE; of
    /// the operator set, the binary32 fused product and sum, the scaled
    /// product and quotient and the clamp of dense runs on the Map Ternary
    /// row of the vector unit; of the dense set, the rows whose card answer
    /// equals the fallback answer bit for bit: the binary32 sums, differences,
    /// products and bounds of two operands and the identity, the negation, the
    /// magnitude, the square, the reciprocal, the rectifier, the hard sigmoid,
    /// the clamp and the affine map of one on the Map rows, the largest of a
    /// row on the reduce unit, the copy, the fill, the select, the take and the
    /// put on the Convert, Fill, Select, Gather and Scatter rows, the
    /// binary32 product of two BF16 matrices on the DPE, and the projection
    /// of one expert over its MXFP4 weights on the MXFP4 Gemm row with its
    /// bias row; and within the tolerance their instructions name, the
    /// attention of a decoder on the Attend row and the gated activation of
    /// its MLP on the Gated row.
    const fn spelled(self) -> bool {
        matches!(
            self,
            Self::Lane(
                lane::Name::WidenI8Run
                    | lane::Name::WidenI16Run
                    | lane::Name::AndU32
                    | lane::Name::OrU32
                    | lane::Name::XorU32
                    | lane::Name::AddI32
                    | lane::Name::MulI32
                    | lane::Name::ShlU32
                    | lane::Name::ShrU32
                    | lane::Name::ScaleF32
                    | lane::Name::RowsSumF32WithinMilli
                    | lane::Name::RowsMeanF32WithinMilli
                    | lane::Name::RowsMaxF32Exact
                    | lane::Name::RowsSoftmaxF32WithinMicro
                    | lane::Name::RowsSoftmaxF32WithinMilli
                    | lane::Name::TransposeU16
                    | lane::Name::TransposeU32
                    | lane::Name::SelectF32
                    | lane::Name::RotateF32
                    | lane::Name::GatedSiluF32WithinMilli
                    | lane::Name::GatedGeluF32WithinMilli
                    | lane::Name::GatedSigmoidF32WithinMilli
                    | lane::Name::GatedReluF32WithinMilli
                    | lane::Name::GatedClampedSiluF32WithinMilli
                    | lane::Name::RmsNormF32WithinMilli
                    | lane::Name::RmsNormOffsetF32WithinMilli
                    | lane::Name::LayerNormF32WithinMilli
                    | lane::Name::ResidualRmsNormF32WithinMilli
                    | lane::Name::QuantizeI8F32
                    | lane::Name::ScanSumF32WithinMilli
                    | lane::Name::ScanProductF32WithinMilli
                    | lane::Name::ScanLargestF32WithinMilli
                    | lane::Name::ScanSmallestF32WithinMilli
                    | lane::Name::ScanSumReverseF32WithinMilli
                    | lane::Name::ScanProductReverseF32WithinMilli
                    | lane::Name::ScanLargestReverseF32WithinMilli
                    | lane::Name::ScanSmallestReverseF32WithinMilli
                    | lane::Name::TopLargestF32
                    | lane::Name::TopSmallestF32
                    | lane::Name::CompactF32
                    | lane::Name::CompactPositionsF32
                    | lane::Name::PoolLargestF32
                    | lane::Name::PoolMeanF32
                    | lane::Name::PoolMeanPaddedF32
                    | lane::Name::DequantizeMxfp4Bf16
            ) | Self::Operator(
                operator::Name::FmaF32
                    | operator::Name::AddcmulF32
                    | operator::Name::AddcdivF32
                    | operator::Name::ClampF32
            ) | Self::Transfer(
                transfer::Name::CopyStrided
                    | transfer::Name::GatherRows
                    | transfer::Name::ScatterRows
            ) | Self::Tensor(
                tensor::Name::GemmBf16WithinMilli
                    | tensor::Name::GemmNarrowBf16WithinMilli
                    | tensor::Name::GemmGroupedBf16WithinMilli
                    | tensor::Name::GemmMxfp4Bf16WithinMilli
                    | tensor::Name::AttendBf16WithinMilli
                    | tensor::Name::ConvolveBf16WithinMilli
                    | tensor::Name::ConvolveBiasBf16WithinMilli
            ) | Self::Dense(
                dense::Name::Zip(
                    Binary::Add
                        | Binary::Sub
                        | Binary::Mul
                        | Binary::Max
                        | Binary::Min,
                    Width::Single,
                ) | dense::Name::Map(
                    Unary::Identity
                        | Unary::Neg
                        | Unary::Abs
                        | Unary::Square
                        | Unary::Reciprocal
                        | Unary::Relu
                        | Unary::HardSigmoid
                        | Unary::Clamp
                        | Unary::Affine,
                    Width::Single,
                ) | dense::Name::Fold(dense::consts::Fold::Max, Width::Single)
                    | dense::Name::Copy(Rounding::Kept)
                    | dense::Name::Fill
                    | dense::Name::Select
                    | dense::Name::Take
                    | dense::Name::Put
                    | dense::Name::Gemm(Width::Single)
                    | dense::Name::Layer(
                        dense::consts::Layer::Attention
                            | dense::consts::Layer::AttentionBiased
                            | dense::consts::Layer::CacheUpdate
                            | dense::consts::Layer::Embedding
                            | dense::consts::Layer::ExpertLinear
                            | dense::consts::Layer::GatedClamped
                            | dense::consts::Layer::GatedSilu
                            | dense::consts::Layer::RmsNorm
                            | dense::consts::Layer::RmsNormWide
                            | dense::consts::Layer::RmsNormalized
                            | dense::consts::Layer::RotaryCosSin
                            | dense::consts::Layer::RotaryEmbedding(_)
                    )
            )
        )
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

/// A select of the lane set: the condition, the two sources and the output.
type Selection<T> = fn(&[T], &[T], &[T], &mut [T]);

/// A ternary operator of the operator set: the count, the strides, the
/// three inputs and the output.
type Fused<T> = fn(usize, [usize; 4], &[T], &[T], &[T], &mut [T]);

/// A ternary operator of the operator set with its value: the value, the
/// count, the strides, the three inputs and the output.
type Weighted<T> = fn(T, usize, [usize; 4], &[T], &[T], &[T], &mut [T]);

/// A grouped product of the tensor set: the shape, the route of each row,
/// the rows, the group matrices and the output.
type Grouped = fn(Shape, &[usize], &[u16], &[u16], &mut [f32]);

/// A rotation of the lane set: the columns, the rotary width and the table
/// stride, the rows, the cosine and the sine tables, and the output.
type Rotation<T> = fn(usize, usize, usize, &[T], &[T], &[T], &mut [T]);

/// A bounded gated activation of the lane set: the scale and the bound of
/// the gate, the gate, the up operand and the output.
type Bounded<T> = fn(T, T, &[T], &[T], &mut [T]);

/// A Layer normalization of the lane set: epsilon, the columns, the rows,
/// the gain, the shift and the output.
type Layered<T> = fn(T, usize, &[T], &[T], &[T], &mut [T]);

/// A residual normalization of the lane set: epsilon, the columns, the sum
/// written back, the residual, the gain and the output.
type Residual<T> = fn(T, usize, &mut [T], &[T], &[T], &mut [T]);

/// A product of the tensor set over MXFP4 weights.
type Quantized = fn(Shape, &[u16], Blocks<'_>, &mut [f32]);

/// An attention of the tensor set.
type Attend = fn(Attention, f32, &[u16], &[u16], &[u16], &mut [u16]);

/// A convolution of the tensor set.
type Convolve = fn(Convolution, &[u16], &[u16], &mut [f32]);

/// A convolution with its bias of the tensor set.
type ConvolveBias = fn(Convolution, &[u16], &[u16], &[f32], &mut [f32]);

/// A zip of the dense set: the output, the two inputs (the second absent or
/// present), the constant of an absent second input and the scale of the
/// second.
type DenseZip = fn(Operand, Operand, Option<Operand>, f64, f64) -> Status;

/// A map of the dense set: the output, the input and the two scalars.
type DenseMap = fn(Operand, Operand, f64, f64) -> Status;

/// A product of the dense set: the output, the two matrices, the bias row
/// and the scale of the product.
type DenseProduct =
    fn(Operand, Operand, Operand, Option<Operand>, f64) -> Status;

/// A select of the dense set: the output, the condition and the two
/// sources.
type DenseSelect = fn(Operand, Operand, Operand, Operand) -> Status;

/// A take of the dense set: the output, the table, the axis and the index.
type DenseTake = fn(Operand, Operand, usize, Operand) -> Status;

/// The signature of the dense embedding layer.
type DenseEmbedding = fn(Operand, Operand, Operand) -> Status;

/// A put of the dense set: the table, the axis, the index and the source.
type DensePut = fn(Operand, usize, Operand, Operand) -> Status;

/// The projection of one expert of the dense set: the output, the input,
/// the MXFP4 blocks, their block exponents and the bias row.
type DenseExpert = fn(Operand, Operand, Operand, Operand, Operand) -> Status;

/// The attention of a decoder of the dense set: the output, the query, the
/// key, the value and the mask operands and the scale.
type DenseAttention =
    fn(Operand, Operand, Operand, Operand, Operand, f64) -> Status;

/// The cache update of the dense set: the keys, the values, the axis, the
/// positions and the new keys and values.
type DenseCache =
    fn(Operand, Operand, usize, Operand, Operand, Operand) -> Status;

/// A gated activation of the dense set: the output, the gate and the up
/// operands.
type DenseGated = fn(Operand, Operand, Operand) -> Status;

/// The clamped gated activation of the dense set: the output, the gate and
/// the up operands, the alpha and the limit.
type DenseClamped = fn(Operand, Operand, Operand, f64, f64) -> Status;

/// An RMS normalization of the dense set: the output, the input and the
/// weight operands and the epsilon.
type DenseNorm = fn(Operand, Operand, Operand, f64) -> Status;

/// An RMS normalization of the dense set without a weight: the output and
/// the input operands and the epsilon.
type DenseNormalized = fn(Operand, Operand, f64) -> Status;
/// The rotary embedding of the dense set over its tables: the output, the
/// input, the cosine and the sine operands.
type DenseRotary = fn(Operand, Operand, Operand, Operand) -> Status;

/// The rotary embedding of the dense set over the rows of its table at the
/// positions of a step: the query and the key outputs, the positions, the
/// query, the key and the table operands, the head size and the rotary
/// width.
type DenseTurned = fn(
    Operand,
    Operand,
    Operand,
    Operand,
    Operand,
    Operand,
    usize,
    usize,
) -> Status;

impl Call<'_> {
    /// Answers `f` of the value of parameter 0.
    fn unary<T: Element>(&mut self, f: fn(T) -> T) -> Result<()> {
        let answer = f(self.value(0)?);
        self.answer(answer);
        Ok(())
    }

    /// Answers `f` of the values of parameters 0 and 1.
    fn binary<T: Element>(&mut self, f: fn(T, T) -> T) -> Result<()> {
        let answer = f(self.value(0)?, self.value(1)?);
        self.answer(answer);
        Ok(())
    }

    /// Writes into the slice of parameter 2 `f` of the slice of parameter 0,
    /// the two of elements of two types.
    fn cast<A: Element, B: Element>(
        &mut self,
        f: fn(&[A], &mut [B]),
    ) -> Result<()> {
        let from = self.slice::<A>(0)?;
        let mut to = self.slice::<B>(2)?;
        f(&from, &mut to);
        self.write(2, &to)
    }

    /// Writes into the slice of parameter 4 `f` of the slices of parameters
    /// 0 and 2, the two of one type and the third of another.
    fn cast_pair<A: Element, B: Element>(
        &mut self,
        f: fn(&[A], &[A], &mut [B]),
    ) -> Result<()> {
        let a = self.slice::<A>(0)?;
        let b = self.slice::<A>(2)?;
        let mut to = self.slice::<B>(4)?;
        f(&a, &b, &mut to);
        self.write(4, &to)
    }

    /// Writes into the slice of parameter 5 `f` of the row width of
    /// parameter 0, the indices of the slice of parameter 1 and the slice of
    /// parameter 3: the table the indices name the source of a gather and
    /// the destination of a scatter, each index inside its rows. The table
    /// stays in place in linear memory, so the call reads or writes the rows
    /// its indices name alone, and the data rows move through a copy.
    fn take(
        &mut self,
        f: fn(usize, &[usize], &[u8], &mut [u8]),
        scatter: bool,
    ) -> Result<()> {
        let width = self.word(0)?.to_usize();
        let indices = self.indices(1)?;
        let (held, moved) = match scatter {
            true => (5, 3),
            false => (3, 5),
        };
        let table = self.bytes(held)?;
        let mut data = self.slice::<u8>(moved)?;
        let rows = table.len().checked_div(width).unwrap_or(0);
        let fits =
            (indices.len().checked_mul(width)).is_some_and(|n| n <= data.len());
        if !fits || indices.iter().any(|&index| index >= rows) {
            bail!(Interrupted, "the take reaches past its rows")
        }
        match scatter {
            true => {
                f(width, &indices, &data, &mut self.linear[table]);
                Ok(())
            }
            false => {
                f(width, &indices, &self.linear[table], &mut data);
                self.write(5, &data)
            }
        }
    }

    /// Writes into the slice of parameter 4 `f` of the slices of parameters
    /// 0 and 2.
    fn pairs<T: Element>(&mut self, f: fn(&[T], &[T], &mut [T])) -> Result<()> {
        let a = self.slice::<T>(0)?;
        let b = self.slice::<T>(2)?;
        let mut y = self.slice::<T>(4)?;
        f(&a, &b, &mut y);
        self.write(4, &y)
    }

    /// Writes into the slice of parameter 3 `f` of the slice of parameter 0
    /// and the count of parameter 2.
    fn shift<T: Element>(&mut self, f: fn(&[T], u32, &mut [T])) -> Result<()> {
        let a = self.slice::<T>(0)?;
        let count = self.value::<u32>(2)?;
        let mut y = self.slice::<T>(3)?;
        f(&a, count, &mut y);
        self.write(3, &y)
    }

    /// Writes into the slice of parameter 3 `f` of the value of parameter 0
    /// and the slice of parameter 1.
    fn scale<T: Element>(&mut self, f: fn(T, &[T], &mut [T])) -> Result<()> {
        let alpha = self.value::<T>(0)?;
        let a = self.slice::<T>(1)?;
        let mut y = self.slice::<T>(3)?;
        f(alpha, &a, &mut y);
        self.write(3, &y)
    }

    /// Writes into the slice of parameter 3 `f` of the columns of parameter
    /// 0 and the rows of the slice of parameter 1, one a row of the slice of
    /// parameter 3.
    fn rows<T: Element>(&mut self, f: fn(usize, &[T], &mut [T])) -> Result<()> {
        let columns = self.word(0)?.to_usize();
        let a = self.slice::<T>(1)?;
        let mut y = self.slice::<T>(3)?;
        let cells = y.len().checked_mul(columns);
        if cells.is_none_or(|cells| cells > a.len()) {
            bail!(Interrupted, "the rows reach past their block")
        }
        f(columns, &a, &mut y);
        self.write(3, &y)
    }

    /// Writes into the slice of parameter 3 `f` of the columns of parameter
    /// 0 and the slice of parameter 1, element by element.
    fn scan<T: Element>(&mut self, f: fn(usize, &[T], &mut [T])) -> Result<()> {
        let columns = self.word(0)?.to_usize();
        let x = self.slice::<T>(1)?;
        let mut y = self.slice::<T>(3)?;
        if columns == 0 {
            bail!(Interrupted, "the scan names rows of no column")
        }
        f(columns, &x, &mut y);
        self.write(3, &y)
    }

    /// Writes into the slice of parameter 4 `f` of the rows of parameter 0,
    /// the columns of parameter 1 and the slice of parameter 2.
    fn transpose<T: Element>(
        &mut self,
        f: fn(usize, usize, &[T], &mut [T]),
    ) -> Result<()> {
        let rows = self.word(0)?.to_usize();
        let columns = self.word(1)?.to_usize();
        let a = self.slice::<T>(2)?;
        let mut y = self.slice::<T>(4)?;
        let cells = rows.checked_mul(columns);
        if cells.is_none_or(|cells| cells > a.len() || cells > y.len()) {
            bail!(Interrupted, "the transpose reaches past its blocks")
        }
        f(rows, columns, &a, &mut y);
        self.write(4, &y)
    }

    /// Writes into the slice of parameter 6 `f` of the slices of parameters
    /// 0, 2 and 4.
    fn select<T: Element>(&mut self, f: Selection<T>) -> Result<()> {
        let c = self.slice::<T>(0)?;
        let a = self.slice::<T>(2)?;
        let b = self.slice::<T>(4)?;
        let mut y = self.slice::<T>(6)?;
        f(&c, &a, &b, &mut y);
        self.write(6, &y)
    }

    /// Answers the four strides of parameters `k` to `k + 3`: an array the
    /// call passes by value, one parameter an element.
    fn strides(&self, k: usize) -> Result<[usize; 4]> {
        Ok([
            self.word(k)?.to_usize(),
            self.word(k + 1)?.to_usize(),
            self.word(k + 2)?.to_usize(),
            self.word(k + 3)?.to_usize(),
        ])
    }

    /// Writes into the slice of parameter 11 `f` of the count of parameter
    /// 0, the strides of parameters 1 to 4 and the slices of parameters 5,
    /// 7 and 9.
    fn fused<T: Element>(&mut self, f: Fused<T>) -> Result<()> {
        let count = self.word(0)?.to_usize();
        let strides = self.strides(1)?;
        let a = self.slice::<T>(5)?;
        let b = self.slice::<T>(7)?;
        let c = self.slice::<T>(9)?;
        let mut y = self.slice::<T>(11)?;
        f(count, strides, &a, &b, &c, &mut y);
        self.write(11, &y)
    }

    /// Writes into the slice of parameter 12 `f` of the value and the count
    /// of parameters 0 and 1, the strides of parameters 2 to 5 and the
    /// slices of parameters 6, 8 and 10.
    fn weighted<T: Element>(&mut self, f: Weighted<T>) -> Result<()> {
        let value = self.value::<T>(0)?;
        let count = self.word(1)?.to_usize();
        let strides = self.strides(2)?;
        let a = self.slice::<T>(6)?;
        let b = self.slice::<T>(8)?;
        let c = self.slice::<T>(10)?;
        let mut y = self.slice::<T>(12)?;
        f(value, count, strides, &a, &b, &c, &mut y);
        self.write(12, &y)
    }

    /// Writes into the slice of parameter 9 `f` of the columns, the rotary
    /// width and the table stride of parameters 0, 1 and 2 and the slices
    /// of parameters 3, 5 and 7.
    fn rotate<T: Element>(&mut self, f: Rotation<T>) -> Result<()> {
        let columns = self.word(0)?.to_usize();
        let rotary = self.word(1)?.to_usize();
        let stride = self.word(2)?.to_usize();
        let x = self.slice::<T>(3)?;
        let cos = self.slice::<T>(5)?;
        let sin = self.slice::<T>(7)?;
        let mut y = self.slice::<T>(9)?;
        if columns == 0 || rotary > columns {
            bail!(Interrupted, "the rotation names rows past their width")
        }
        f(columns, rotary, stride, &x, &cos, &sin, &mut y);
        self.write(9, &y)
    }

    /// Writes into the slice of parameter 6 `f` of the values of parameters
    /// 0 and 1 and the slices of parameters 2 and 4.
    fn clamped<T: Element>(&mut self, f: Bounded<T>) -> Result<()> {
        let alpha = self.value::<T>(0)?;
        let limit = self.value::<T>(1)?;
        let g = self.slice::<T>(2)?;
        let u = self.slice::<T>(4)?;
        let mut y = self.slice::<T>(6)?;
        f(alpha, limit, &g, &u, &mut y);
        self.write(6, &y)
    }

    /// Writes into the slice of parameter 6 `f` of the value of parameter 0,
    /// the columns of parameter 1 and the slices of parameters 2 and 4.
    fn norm<T: Element>(
        &mut self,
        f: fn(T, usize, &[T], &[T], &mut [T]),
    ) -> Result<()> {
        let epsilon = self.value::<T>(0)?;
        let columns = self.columns(1)?;
        let x = self.slice::<T>(2)?;
        let gain = self.slice::<T>(4)?;
        let mut y = self.slice::<T>(6)?;
        f(epsilon, columns, &x, &gain, &mut y);
        self.write(6, &y)
    }

    /// Writes into the slice of parameter 8 `f` of the value of parameter 0,
    /// the columns of parameter 1 and the slices of parameters 2, 4 and 6.
    fn layer<T: Element>(&mut self, f: Layered<T>) -> Result<()> {
        let epsilon = self.value::<T>(0)?;
        let columns = self.columns(1)?;
        let x = self.slice::<T>(2)?;
        let gain = self.slice::<T>(4)?;
        let shift = self.slice::<T>(6)?;
        let mut y = self.slice::<T>(8)?;
        f(epsilon, columns, &x, &gain, &shift, &mut y);
        self.write(8, &y)
    }

    /// Writes into the slices of parameters 2 and 8 `f` of the value of
    /// parameter 0, the columns of parameter 1 and the slices of parameters
    /// 2, 4 and 6.
    fn residual<T: Element>(&mut self, f: Residual<T>) -> Result<()> {
        let epsilon = self.value::<T>(0)?;
        let columns = self.columns(1)?;
        let mut x = self.slice::<T>(2)?;
        let residual = self.slice::<T>(4)?;
        let gain = self.slice::<T>(6)?;
        let mut y = self.slice::<T>(8)?;
        f(epsilon, columns, &mut x, &residual, &gain, &mut y);
        self.write(2, &x)?;
        self.write(8, &y)
    }

    /// Writes into the slice of parameter 6 `f` of the columns and the
    /// scale stride of parameters 0 and 1 and the slices of parameters 2 and
    /// 4.
    fn quantize<T: Element, C: Element>(
        &mut self,
        f: fn(usize, usize, &[T], &[T], &mut [C]),
    ) -> Result<()> {
        let columns = self.columns(0)?;
        let stride = self.word(1)?.to_usize();
        let x = self.slice::<T>(2)?;
        let scales = self.slice::<T>(4)?;
        let mut codes = self.slice::<C>(6)?;
        let rows = codes.len().min(x.len()).div_ceil(columns);
        let last = rows.saturating_sub(1).checked_mul(stride);
        if rows > 0 && last.is_none_or(|last| last >= scales.len()) {
            bail!(Interrupted, "the quantization reaches past its scales")
        }
        f(columns, stride, &x, &scales, &mut codes);
        self.write(6, &codes)
    }

    /// Writes into the slices of parameters 4 and 6 `f` of the count and the
    /// columns of parameters 0 and 1 and the slice of parameter 2.
    fn top<T: Element>(
        &mut self,
        f: fn(usize, usize, &[T], &mut [T], &mut [u32]),
    ) -> Result<()> {
        let k = self.word(0)?.to_usize();
        let columns = self.columns(1)?;
        let x = self.slice::<T>(2)?;
        let mut values = self.slice::<T>(4)?;
        let mut positions = self.slice::<u32>(6)?;
        if k > columns {
            bail!(Interrupted, "the selection takes past its rows")
        }
        f(k, columns, &x, &mut values, &mut positions);
        self.write(4, &values)?;
        self.write(6, &positions)
    }

    /// Writes into the slice of parameter 4 `f` of the slices of parameters
    /// 0 and 2 and answers its count.
    fn compact<T: Element>(
        &mut self,
        f: fn(&[T], &[T], &mut [T]) -> usize,
    ) -> Result<()> {
        let mask = self.slice::<T>(0)?;
        let x = self.slice::<T>(2)?;
        let mut y = self.slice::<T>(4)?;
        let count = f(&mask, &x, &mut y);
        self.answer(count.to_u64());
        self.write(4, &y)
    }

    /// Writes into the slice of parameter 2 `f` of the slice of parameter 0
    /// and answers its count.
    fn positions<T: Element>(
        &mut self,
        f: fn(&[T], &mut [u32]) -> usize,
    ) -> Result<()> {
        let mask = self.slice::<T>(0)?;
        let mut y = self.slice::<u32>(2)?;
        let count = f(&mask, &mut y);
        self.answer(count.to_u64());
        self.write(2, &y)
    }

    /// Writes into the slice of parameter 4 `f` of the channels of parameter
    /// 0, the window at the address of parameter 1 and the slice of
    /// parameter 2.
    fn pool<T: Element>(
        &mut self,
        f: fn(usize, Window, &[T], &mut [T]),
    ) -> Result<()> {
        let channels = self.word(0)?.to_usize();
        let window = self.window(1)?;
        let x = self.slice::<T>(2)?;
        let mut y = self.slice::<T>(4)?;
        f(channels, window, &x, &mut y);
        self.write(4, &y)
    }

    /// Writes into the slice of parameter 0 `f` of the slice of parameter 2.
    fn softmax<T: Element>(&mut self, f: fn(&mut [T], &[T])) -> Result<()> {
        let mut to = self.slice::<T>(0)?;
        let from = self.slice::<T>(2)?;
        f(&mut to, &from);
        self.write(0, &to)
    }

    /// Writes into the slice of parameter 0 `f` of the slice of parameter 2.
    fn map<T: Element>(&mut self, f: fn(&mut [T], &[T])) -> Result<()> {
        let mut to = self.slice::<T>(0)?;
        let from = self.slice::<T>(2)?;
        f(&mut to, &from);
        self.write(0, &to)
    }

    /// Writes into the slice of parameter 0 `f` of the slices of parameters
    /// 2 and 4.
    fn zip<T: Element>(&mut self, f: fn(&mut [T], &[T], &[T])) -> Result<()> {
        let mut to = self.slice::<T>(0)?;
        let a = self.slice::<T>(2)?;
        let b = self.slice::<T>(4)?;
        f(&mut to, &a, &b);
        self.write(0, &to)
    }

    /// Answers `f` of the value of parameter 0 and the slice of parameter 1.
    fn reduce<T: Element>(&mut self, f: fn(T, &[T]) -> T) -> Result<()> {
        let answer = f(self.value(0)?, &self.slice(1)?);
        self.answer(answer);
        Ok(())
    }

    /// Answers `f` of the slices of parameters 0 and 2.
    fn dot<T: Element>(&mut self, f: fn(&[T], &[T]) -> T) -> Result<()> {
        let answer = f(&self.slice(0)?, &self.slice(2)?);
        self.answer(answer);
        Ok(())
    }

    /// Writes into the slice of parameter 3 `f` of the value of parameter 0,
    /// the slice of parameter 1 and the slice of parameter 3.
    fn axpy<T: Element>(&mut self, f: fn(T, &[T], &mut [T])) -> Result<()> {
        let alpha = self.value(0)?;
        let x = self.slice(1)?;
        let mut y = self.slice(3)?;
        f(alpha, &x, &mut y);
        self.write(3, &y)
    }

    /// Writes into the slice of parameter 5 `f` of the shape at parameter 0
    /// and the slices of parameters 1 and 3, or traps where the cells, the
    /// rows or the columns the shape names reach past their slices.
    fn gemm<T: Element>(
        &mut self,
        f: fn(Shape, &[T], &[T], &mut [T]),
    ) -> Result<()> {
        let shape = self.shape(0)?;
        let a = self.slice(1)?;
        let b = self.slice(3)?;
        let mut c = self.slice(5)?;
        self::inside(shape, a.len(), b.len(), c.len())?;
        f(shape, &a, &b, &mut c);
        self.write(5, &c)
    }

    /// Writes into the slice of parameter 5 `f` of the shape at the address
    /// of parameter 0 and the slices of parameters 1 and 3, the matrices of
    /// elements of one type and the product of elements of another, as
    /// [`Self::gemm`] reaches them.
    fn product<A: Element, C: Element>(
        &mut self,
        f: fn(Shape, &[A], &[A], &mut [C]),
    ) -> Result<()> {
        let shape = self.shape(0)?;
        let a = self.slice(1)?;
        let b = self.slice(3)?;
        let mut c = self.slice(5)?;
        self::inside(shape, a.len(), b.len(), c.len())?;
        f(shape, &a, &b, &mut c);
        self.write(5, &c)
    }

    /// Writes into the slice of parameter 7 `f` of the shape at the address
    /// of parameter 0, the routes of the slice of parameter 1 and the
    /// slices of parameters 3 and 5.
    fn grouped(&mut self, f: Grouped) -> Result<()> {
        let shape = self.shape(0)?;
        let routes = self.indices(1)?;
        let a = self.slice::<u16>(3)?;
        let b = self.slice::<u16>(5)?;
        let mut c = self.slice::<f32>(7)?;
        f(shape, &routes, &a, &b, &mut c);
        self.write(7, &c)
    }

    /// Writes into the slice of parameter 8 `f` of the shape at the address
    /// of parameter 0, the block pitch of parameter 1 and the slices of
    /// parameters 2, 4 and 6.
    fn mxfp4(&mut self, f: Quantized) -> Result<()> {
        let shape = self.shape(0)?;
        let pitch = self.word(1)?.to_usize();
        let a = self.slice::<u16>(2)?;
        let b = self.slice::<u8>(4)?;
        let exponents = self.slice::<u8>(6)?;
        let mut c = self.slice::<f32>(8)?;
        let blocks = Blocks {
            codes: &b,
            exponents: &exponents,
            pitch,
        };
        f(shape, &a, blocks, &mut c);
        self.write(8, &c)
    }

    /// Writes into the slice of parameter 8 `f` of the extents at the
    /// address of parameter 0, the scale of parameter 1 and the slices of
    /// parameters 2, 4 and 6.
    fn attend(&mut self, f: Attend) -> Result<()> {
        let attention = self.attention(0)?;
        let scale = self.value::<f32>(1)?;
        let q = self.slice::<u16>(2)?;
        let k = self.slice::<u16>(4)?;
        let v = self.slice::<u16>(6)?;
        let mut out = self.slice::<u16>(8)?;
        f(attention, scale, &q, &k, &v, &mut out);
        self.write(8, &out)
    }

    /// Writes into the slice of parameter 5 `f` of the extents at the
    /// address of parameter 0 and the slices of parameters 1 and 3.
    fn convolve(&mut self, f: Convolve) -> Result<()> {
        let convolution = self.convolution(0)?;
        let x = self.slice::<u16>(1)?;
        let w = self.slice::<u16>(3)?;
        let mut y = self.slice::<f32>(5)?;
        f(convolution, &x, &w, &mut y);
        self.write(5, &y)
    }

    /// Writes into the slice of parameter 7 `f` of the extents at the
    /// address of parameter 0 and the slices of parameters 1, 3 and 5.
    fn convolve_bias(&mut self, f: ConvolveBias) -> Result<()> {
        let convolution = self.convolution(0)?;
        let x = self.slice::<u16>(1)?;
        let w = self.slice::<u16>(3)?;
        let bias = self.slice::<f32>(5)?;
        let mut y = self.slice::<f32>(7)?;
        f(convolution, &x, &w, &bias, &mut y);
        self.write(7, &y)
    }

    /// Answers the status `f` answers over the dense output of parameter 0,
    /// the dense inputs of parameters 1 and 2 (the second absent or present)
    /// and the values of parameters 3 and 4.
    fn dense_zip(&mut self, f: DenseZip) -> Result<()> {
        let y = self.operand(0)?;
        let a = self.operand(1)?;
        let b = self.optional(2)?;
        let status = f(y, a, b, self.value(3)?, self.value(4)?);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0,
    /// the dense input of parameter 1 and the values of parameters 2 and 3.
    fn dense_map(&mut self, f: DenseMap) -> Result<()> {
        let y = self.operand(0)?;
        let x = self.operand(1)?;
        let status = f(y, x, self.value(2)?, self.value(3)?);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0,
    /// the dense input of parameter 1 and the axes bitmask of parameter 2.
    fn dense_fold(
        &mut self,
        f: fn(Operand, Operand, u64) -> Status,
    ) -> Result<()> {
        let y = self.operand(0)?;
        let x = self.operand(1)?;
        let status = f(y, x, self.word(2)?);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0
    /// and the dense input of parameter 1.
    fn dense_copy(&mut self, f: fn(Operand, Operand) -> Status) -> Result<()> {
        let y = self.operand(0)?;
        let x = self.operand(1)?;
        let status = f(y, x);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0
    /// and the values of parameters 1 and 2.
    fn dense_fill(&mut self, f: fn(Operand, f64, f64) -> Status) -> Result<()> {
        let y = self.operand(0)?;
        let status = f(y, self.value(1)?, self.value(2)?);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense operands of parameters
    /// 0 to 3.
    fn dense_select(&mut self, f: DenseSelect) -> Result<()> {
        let y = self.operand(0)?;
        let condition = self.operand(1)?;
        let a = self.operand(2)?;
        let b = self.operand(3)?;
        let status = f(y, condition, a, b);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0,
    /// the dense table of parameter 1, the axis of parameter 2 and the dense
    /// index of parameter 3.
    fn dense_take(&mut self, f: DenseTake) -> Result<()> {
        let y = self.operand(0)?;
        let table = self.operand(1)?;
        let index = self.operand(3)?;
        let status = f(y, table, self.word(2)?.to_usize(), index);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0,
    /// the dense table of parameter 1 and the dense ids of parameter 2.
    fn dense_embedding(&mut self, f: DenseEmbedding) -> Result<()> {
        let y = self.operand(0)?;
        let table = self.operand(1)?;
        let ids = self.operand(2)?;
        let status = f(y, table, ids);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense table of parameter 0,
    /// the axis of parameter 1 and the dense index and source of parameters
    /// 2 and 3.
    fn dense_put(&mut self, f: DensePut) -> Result<()> {
        let table = self.operand(0)?;
        let index = self.operand(2)?;
        let source = self.operand(3)?;
        let status = f(table, self.word(1)?.to_usize(), index, source);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0,
    /// the dense matrices of parameters 1 and 2, the bias row of parameter
    /// 3 (absent or present) and the value of parameter 4.
    fn dense_gemm(&mut self, f: DenseProduct) -> Result<()> {
        let y = self.operand(0)?;
        let a = self.operand(1)?;
        let b = self.operand(2)?;
        let bias = self.optional(3)?;
        let status = f(y, a, b, bias, self.value(4)?);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0,
    /// the dense query, key, value and mask of parameters 1 to 4 and the
    /// scale of parameter 5.
    fn dense_attention(&mut self, f: DenseAttention) -> Result<()> {
        let y = self.operand(0)?;
        let query = self.operand(1)?;
        let key = self.operand(2)?;
        let value = self.operand(3)?;
        let mask = self.operand(4)?;
        let status = f(y, query, key, value, mask, self.value(5)?);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense keys and values of
    /// parameters 0 and 1, the axis of parameter 2 and the dense positions,
    /// keys and values of parameters 3 to 5.
    fn dense_cache(&mut self, f: DenseCache) -> Result<()> {
        let keys = self.operand(0)?;
        let values = self.operand(1)?;
        let positions = self.operand(3)?;
        let key = self.operand(4)?;
        let value = self.operand(5)?;
        let status = f(keys, values, self.value(2)?, positions, key, value);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0
    /// and the dense gate and up operands of parameters 1 and 2.
    fn dense_gated(&mut self, f: DenseGated) -> Result<()> {
        let y = self.operand(0)?;
        let gate = self.operand(1)?;
        let up = self.operand(2)?;
        let status = f(y, gate, up);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0,
    /// the dense gate and up operands of parameters 1 and 2 and the alpha
    /// and the limit of parameters 3 and 4.
    fn dense_clamped(&mut self, f: DenseClamped) -> Result<()> {
        let y = self.operand(0)?;
        let gate = self.operand(1)?;
        let up = self.operand(2)?;
        let status = f(y, gate, up, self.value(3)?, self.value(4)?);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0,
    /// the dense input and weight of parameters 1 and 2 and the epsilon of
    /// parameter 3.
    fn dense_norm(&mut self, f: DenseNorm) -> Result<()> {
        let y = self.operand(0)?;
        let x = self.operand(1)?;
        let weight = self.operand(2)?;
        let status = f(y, x, weight, self.value(3)?);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0,
    /// the dense input of parameter 1 and the epsilon of parameter 2.
    fn dense_normalized(&mut self, f: DenseNormalized) -> Result<()> {
        let y = self.operand(0)?;
        let x = self.operand(1)?;
        let status = f(y, x, self.value(2)?);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense outputs of parameters 0
    /// and 1, the dense positions, query, key and table of parameters 2 to
    /// 5, and the head size and the rotary width of parameters 6 and 7.
    fn dense_turned(&mut self, f: DenseTurned) -> Result<()> {
        let y = self.operand(0)?;
        let key_y = self.operand(1)?;
        let positions = self.operand(2)?;
        let query = self.operand(3)?;
        let key = self.operand(4)?;
        let table = self.operand(5)?;
        let (head, rotary) =
            (self.word(6)?.to_usize(), self.word(7)?.to_usize());
        let status = f(y, key_y, positions, query, key, table, head, rotary);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0
    /// and the dense input, cosine and sine of parameters 1 to 3.
    fn dense_rotary(&mut self, f: DenseRotary) -> Result<()> {
        let y = self.operand(0)?;
        let x = self.operand(1)?;
        let cos = self.operand(2)?;
        let sin = self.operand(3)?;
        let status = f(y, x, cos, sin);
        self.status(status);
        Ok(())
    }

    /// Answers the status `f` answers over the dense output of parameter 0
    /// and the dense input, blocks, block exponents and bias row of
    /// parameters 1 to 4.
    fn dense_expert(&mut self, f: DenseExpert) -> Result<()> {
        let y = self.operand(0)?;
        let x = self.operand(1)?;
        let blocks = self.operand(2)?;
        let scales = self.operand(3)?;
        let bias = self.operand(4)?;
        let status = f(y, x, blocks, scales, bias);
        self.status(status);
        Ok(())
    }

    /// Answers the dense operand at the address of parameter `k`, which the
    /// call names.
    fn operand(&mut self, k: usize) -> Result<Operand> {
        match self.optional(k)? {
            Some(operand) => Ok(operand),
            None => bail!(InvalidData, "parameter {k} names no operand"),
        }
    }

    /// Answers the dense operand at the address of parameter `k`, its
    /// fields in their declared order (the address, the encoding byte, the
    /// rank, the extents and the strides, each word of the type of the
    /// parameter) and its address moved onto the bytes of linear memory;
    /// nothing where its encoding byte holds the niche of an absent operand.
    /// An operand past the rank its set holds or whose elements reach past
    /// linear memory traps before the function runs.
    fn optional(&mut self, k: usize) -> Result<Option<Operand>> {
        let at = self.word(k)?;
        let wide = matches!(self.words.get(k), Some(&(Type::I64, _)));
        let Some(field) = at.checked_add(8) else {
            bail!(Interrupted, "parameter {k} reaches past 64 bits")
        };
        let Some(encoding) = self::encoding(self.read::<u8>(field, 1)?[0])
        else {
            return Ok(None);
        };
        let address = self.read::<u64>(at, 1)?[0];
        let count = (1 + 2 * RANK).to_u64();
        let fields: Vec<u64> = match wide {
            true => self.read::<u64>(field + 8, count)?,
            false => {
                let narrow = self.read::<u32>(field + 4, count)?;
                narrow.into_iter().map(u64::from).collect()
            }
        };
        let rank = fields[0].to_usize();
        if rank > RANK {
            bail!(InvalidData, "parameter {k} names {rank} axes")
        }
        let extents: [usize; RANK] =
            array::from_fn(|axis| fields[1 + axis].to_usize());
        let strides: [isize; RANK] = array::from_fn(|axis| {
            let bits = fields[1 + RANK + axis];
            match wide {
                true => bits.cast_signed() as isize,
                false => (bits as u32).cast_signed() as isize,
            }
        });
        let reach = self::footprint(encoding, &extents[..rank], &strides);
        if let Some((low, high)) = reach {
            let start = i128::from(address).saturating_add(low);
            let end = i128::from(address).saturating_add(high);
            if start < 0 || end > self.linear.len() as i128 {
                bail!(Interrupted, "parameter {k} reaches past linear memory")
            }
        }
        let base = self.linear.as_mut_ptr().expose_provenance().to_u64();
        Ok(Some(Operand {
            address: base + address,
            encoding,
            rank,
            extents,
            strides,
        }))
    }

    /// Answers the word of the status `status`.
    fn status(&mut self, status: Status) {
        let word: u8 = match status {
            Status::Done => 0,
            Status::Malformed => 1,
            Status::Unanswered => 2,
            Status::Shape => 3,
            Status::Index => 4,
        };
        self.answer(word);
    }

    /// Copies every fragment of the descriptor at the address of parameter
    /// 0, each word of the type of the parameter, from the address of
    /// parameter 2 on to the address of parameter 1 on, as the strided copy
    /// of the transfer set does over regions apart.
    fn strided(&mut self) -> Result<()> {
        let words = self.words::<DESCRIPTOR_WORDS>(0)?;
        let to = self.word(1)?;
        let from = self.word(2)?;
        let fragment = words[0];
        let [extents, sources, targets] =
            [1, 1 + AXES, 1 + 2 * AXES].map(|at| &words[at..at + AXES]);
        let steps = extents.iter().try_fold(1_u64, |n, &e| n.checked_mul(e));
        let Some(steps) = steps else {
            bail!(Interrupted, "the strided copy counts past 64 bits")
        };
        if steps == 0 || fragment == 0 {
            return Ok(());
        }
        let Some(read) = self::reach(fragment, extents, sources) else {
            bail!(Interrupted, "the strided copy reaches past 64 bits")
        };
        let Some(write) = self::reach(fragment, extents, targets) else {
            bail!(Interrupted, "the strided copy reaches past 64 bits")
        };
        self::span(self.linear, from, read, 1)?;
        self::span(self.linear, to, write, 1)?;
        for step in 0..steps {
            let mut rest = step;
            let mut source = from;
            let mut target = to;
            for axis in 0..AXES {
                let index = rest % extents[axis];
                rest /= extents[axis];
                source += index * sources[axis];
                target += index * targets[axis];
            }
            let source = source.to_usize();
            let target = target.to_usize();
            let fragment = fragment.to_usize();
            self.linear.copy_within(source..source + fragment, target);
        }
        Ok(())
    }

    /// Copies the bytes of the count of parameter 2 from the address of
    /// parameter 1 to the address of parameter 0, the regions free to
    /// overlap.
    fn copy(&mut self) -> Result<()> {
        let to = self.word(0)?;
        let from = self.word(1)?;
        let count = self.word(2)?;
        let start = self::span(self.linear, from, count, 1)?;
        let at = self::span(self.linear, to, count, 1)?;
        let count = count.to_usize();
        self.linear.copy_within(start..start + count, at);
        Ok(())
    }

    /// Writes the byte of parameter 1 over the bytes of the count of
    /// parameter 2 at the address of parameter 0.
    fn fill(&mut self) -> Result<()> {
        let to = self.word(0)?;
        let byte = self.value::<u8>(1)?;
        let count = self.word(2)?;
        let at = self::span(self.linear, to, count, 1)?;
        self.linear[at..at + count.to_usize()].fill(byte);
        Ok(())
    }

    /// Answers `f` of the slice of parameter 0.
    fn sum<T: Element>(&mut self, f: fn(&[T]) -> T) -> Result<()> {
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

    /// Answers the columns of parameter `k`, a count past zero.
    fn columns(&self, k: usize) -> Result<usize> {
        let columns = self.word(k)?.to_usize();
        if columns == 0 {
            bail!(Interrupted, "the call names rows of no column")
        }
        Ok(columns)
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

    /// Answers the span of linear memory of the bytes of the address and the
    /// count of parameters `k` and `k + 1`.
    fn bytes(&self, k: usize) -> Result<Range<usize>> {
        let (at, count) = (self.word(k)?, self.word(k + 1)?);
        let start = self::span(self.linear, at, count, 1)?;
        Ok(start..start + count.to_usize())
    }

    /// Answers the indices of the slice of the address and the count of
    /// parameters `k` and `k + 1`, each a word of the type of parameter `k`.
    fn indices(&self, k: usize) -> Result<Vec<usize>> {
        Ok(match self.words.get(k) {
            Some(&(Type::I64, _)) => {
                let wide = self.slice::<u64>(k)?;
                wide.into_iter()
                    .map(<u64 as ShortPrimitive>::to_usize)
                    .collect()
            }
            _ => {
                let narrow = self.slice::<u32>(k)?;
                narrow
                    .into_iter()
                    .map(u64::from)
                    .map(<u64 as ShortPrimitive>::to_usize)
                    .collect()
            }
        })
    }

    /// Answers the `N` words at the address of parameter `k`, each word of
    /// the type of the parameter.
    fn words<const N: usize>(&self, k: usize) -> Result<[u64; N]> {
        Ok(match self.words.get(k) {
            Some(&(Type::I64, _)) => {
                self.read::<[u64; N]>(self.word(k)?, 1)?[0]
            }
            _ => self.read::<[u32; N]>(self.word(k)?, 1)?[0].map(u64::from),
        })
    }

    /// Answers the shape at the address of parameter `k`, each extent and
    /// each stride one word of the type of the parameter.
    fn shape(&self, k: usize) -> Result<Shape> {
        let [rows, columns, depth, across, down, to] =
            self.words::<6>(k)?.map(<u64 as ShortPrimitive>::to_usize);
        Ok(Shape {
            rows,
            columns,
            depth,
            strides: [across, down, to],
        })
    }

    /// Answers the window at the address of parameter `k`, each field one
    /// word of the type of the parameter in the order of its declaration.
    fn window(&self, k: usize) -> Result<Window> {
        let words = self
            .words::<WINDOW_FIELDS>(k)?
            .map(<u64 as ShortPrimitive>::to_usize);
        Ok(self::window_of(&words))
    }

    /// Answers the extents of an attention at the address of parameter `k`.
    fn attention(&self, k: usize) -> Result<Attention> {
        let [queries, keys, query_heads, key_heads, head, cached, window] =
            self.words::<7>(k)?.map(<u64 as ShortPrimitive>::to_usize);
        Ok(Attention {
            queries,
            keys,
            query_heads,
            key_heads,
            head,
            cached,
            window,
        })
    }

    /// Answers the extents of a convolution at the address of parameter `k`,
    /// its fields in the order the compiler lays them: the window first.
    fn convolution(&self, k: usize) -> Result<Convolution> {
        let words = self
            .words::<{ 4 + WINDOW_FIELDS }>(k)?
            .map(<u64 as ShortPrimitive>::to_usize);
        Ok(Convolution {
            images: words[WINDOW_FIELDS],
            inputs: words[WINDOW_FIELDS + 1],
            outputs: words[WINDOW_FIELDS + 2],
            groups: words[WINDOW_FIELDS + 3],
            window: self::window_of(&words[..WINDOW_FIELDS]),
        })
    }

    /// Writes `values` over the slice of the address and the count of
    /// parameters `k` and `k + 1`.
    fn write<T: Element>(&mut self, k: usize, values: &[T]) -> Result<()> {
        let at = self.word(k)?;
        let count = values.len().to_u64();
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

/// Answers the window of the words `words`, three a field in the order of
/// its declaration.
fn window_of(words: &[usize]) -> Window {
    Window {
        input: self::axes(words, 0),
        output: self::axes(words, 1),
        kernel: self::axes(words, 2),
        stride: self::axes(words, 3),
        padding: self::axes(words, 4),
        dilation: self::axes(words, 5),
    }
}

/// Answers the encoding of the dense set at the place `byte` among its
/// encodings, in their declared order; nothing past them, where the niche
/// of an absent operand lies.
const fn encoding(byte: u8) -> Option<Code> {
    Some(match byte {
        0 => Code::F32,
        1 => Code::F64,
        2 => Code::Bf16,
        3 => Code::F16,
        4 => Code::F8e4m3,
        5 => Code::F8e5m2,
        6 => Code::I8,
        7 => Code::U8,
        8 => Code::I16,
        9 => Code::I32,
        10 => Code::I64,
        11 => Code::Bool8,
        12 => Code::E2m1,
        13 => Code::E8m0,
        14 => Code::I4,
        15 => Code::U4,
        16 => Code::Q4_0,
        17 => Code::Q8_0,
        _ => return None,
    })
}

/// Answers the bytes a dense operand of `extents` and `strides` (counted in
/// elements) of `encoding` reaches apart from its address: from its first
/// byte to past its last; nothing for an operand of no element, and the
/// widest span, which traps, for a reach past 128 bits.
fn footprint(
    encoding: Code,
    extents: &[usize],
    strides: &[isize; RANK],
) -> Option<(i128, i128)> {
    let (numerator, denominator): (i128, i128) = match encoding {
        Code::F64 | Code::I64 => (8, 1),
        Code::F32 | Code::I32 => (4, 1),
        Code::Bf16 | Code::F16 | Code::I16 => (2, 1),
        Code::F8e4m3
        | Code::F8e5m2
        | Code::I8
        | Code::U8
        | Code::Bool8
        | Code::E8m0 => (1, 1),
        Code::E2m1 | Code::I4 | Code::U4 => (1, 2),
        Code::Q4_0 => (18, 32),
        Code::Q8_0 => (34, 32),
    };
    if extents.contains(&0) {
        return None;
    }
    let span = || {
        let (mut low, mut high) = (0_i128, 0_i128);
        for (&extent, &stride) in extents.iter().zip(strides) {
            let steps = i128::try_from(extent).ok()?.checked_sub(1)?;
            let span = steps.checked_mul(i128::try_from(stride).ok()?)?;
            match span < 0 {
                true => low = low.checked_add(span)?,
                false => high = high.checked_add(span)?,
            }
        }
        let low = low.checked_mul(numerator)?.div_euclid(denominator);
        let high = high.checked_add(1)?.checked_mul(numerator)?;
        let high = high.checked_add(denominator - 1)?.div_euclid(denominator);
        Some((low, high))
    };
    Some(span().unwrap_or((i128::MIN, i128::MAX)))
}

/// Answers the three axes of the field `field` of the words `words` of a
/// window.
fn axes(words: &[usize], field: usize) -> [usize; 3] {
    let at = 3 * field;
    [words[at], words[at + 1], words[at + 2]]
}

/// Traps where the cells, the rows or the columns `shape` names reach past
/// the `a`, `b` and `c` elements of their slices.
fn inside(shape: Shape, a: usize, b: usize, c: usize) -> Result<()> {
    let Shape {
        rows,
        columns,
        depth,
        strides: [across, down, to],
    } = shape;
    let cells = rows > 0 && columns > 0;
    let sums = cells && depth > 0;
    let fits = [
        !cells || self::last(rows, to, columns).is_some_and(|last| last < c),
        !sums || self::last(rows, across, depth).is_some_and(|last| last < a),
        !sums || self::last(depth, down, columns).is_some_and(|last| last < b),
    ];
    if fits.contains(&false) {
        bail!(Interrupted, "the product reaches past its matrices")
    }
    Ok(())
}

/// Answers the last element `lines` lines of `width` elements `stride`
/// apart reach.
fn last(lines: usize, stride: usize, width: usize) -> Option<usize> {
    let first = lines.wrapping_sub(1).checked_mul(stride)?;
    first.checked_add(width.wrapping_sub(1))
}

/// Answers the bytes past the first one a strided copy of `fragment` bytes
/// over `extents` at `strides` reaches.
fn reach(fragment: u64, extents: &[u64], strides: &[u64]) -> Option<u64> {
    let mut sum = fragment;
    for (&extent, &stride) in extents.iter().zip(strides) {
        sum = sum.checked_add(extent.checked_sub(1)?.checked_mul(stride)?)?;
    }
    Some(sum)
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
