//! The unary element-wise function `OP` at the width `WIDTH`.

use crate::{
    Operand,
    consts::{Status, Unary, Width},
    intrinsics,
};

/// The unary element-wise function `OP` at the width `WIDTH`.
pub trait Maps<const OP: Unary, const WIDTH: Width>: Sized {
    /// Writes `op(x)` with its two scalar attributes into `self`.
    fn map(self, x: Self, first: f64, second: f64) -> Status;
}

/// Writes the impl of [`Maps`] for [`Operand`], each op and width naming
/// one function of this set at compile time.
macro_rules! impl_maps {
    ($($map:ident $Map:ident),+ $(,)?) => {
        #[cfg(not(bootstrap))]
        impl<const OP: Unary, const WIDTH: Width> Maps<OP, WIDTH> for Operand {
            #[inline(always)]
            fn map(self, x: Operand, first: f64, second: f64) -> Status {
                match (OP, WIDTH) {
                    $(
                        (Unary::$Map, Width::Single) => {
                            intrinsics::${concat(__, $map, _single)}(self, x, first, second)
                        }
                        (Unary::$Map, Width::Double) => {
                            intrinsics::${concat(__, $map, _double)}(self, x, first, second)
                        }
                    )+
                }
            }
        }
    };
}

impl_maps!(map_identity Identity, map_neg Neg, map_abs Abs, map_exp Exp, map_exp2 Exp2, map_expm1 Expm1, map_log Log, map_log2 Log2, map_log1p Log1p, map_sqrt Sqrt, map_rsqrt Rsqrt, map_reciprocal Reciprocal, map_sigmoid Sigmoid, map_silu Silu, map_tanh Tanh, map_erf Erf, map_gelu_erf GeluErf, map_gelu_tanh GeluTanh, map_relu Relu, map_leaky_relu LeakyRelu, map_elu Elu, map_softplus Softplus, map_hard_sigmoid HardSigmoid, map_hard_swish HardSwish, map_mish Mish, map_sin Sin, map_cos Cos, map_floor Floor, map_ceil Ceil, map_round Round, map_round_even RoundEven, map_trunc Trunc, map_pow_scalar PowScalar, map_clamp Clamp, map_affine Affine, map_not Not, map_sign Sign, map_square Square);
