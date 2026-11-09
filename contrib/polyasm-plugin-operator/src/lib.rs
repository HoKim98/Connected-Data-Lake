//! The operator extension instruction set of PolyASM: the operator rows of the
//! math of `wasm-direct-core`, each one function over one descriptor.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`], generic over the [`Portable`] answer of its row, and
//! that answer, a body in the core instructions, is its fallback: a machine
//! spells each row it accelerates with an engine of its own and every other one
//! through that body. A machine that accelerates this set spells an engine for
//! every [`Name`].

#![feature(macro_metavar_expr_concat)]
#![no_std]

pub mod consts;

use ::core::str::FromStr;

/// The portable answer of one operator row: the body a machine runs over the
/// descriptor of the row in the place of an engine of its own.
pub trait Portable {
    /// Answers the descriptor at `descriptor` with the portable body, as the
    /// status word of the row: zero where the operator completed.
    ///
    /// # Safety
    ///
    /// `descriptor` points at one whole descriptor, and every operand record
    /// in it names memory the caller owns for the direction its role names.
    unsafe fn portable(descriptor: *const u64) -> u64;
}

/// Declares the operator rows: the variants of [`Name`] and the
/// `extern "polyasm" fn` of each, whose body is the [`Portable`] answer it
/// takes. A generic function stays open to the inliner of the compiler, so
/// each row keeps `#[inline(never)]` and stays one call.
macro_rules! operator {
    ($($(#[$meta:meta])* $variant:ident = $name:ident;)+) => {
        /// One function of this set.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Name {
            $($variant,)+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(stringify!($name) => Ok(Self::$variant),)+
                    _ => Err(()),
                }
            }
        }

        $(
            $(#[$meta])*
            ///
            /// # Safety
            ///
            /// As in [`Portable::portable`].
            #[::core::polyasm::extension(operator, $name)]
            #[inline(never)]
            pub unsafe extern "polyasm" fn ${concat(__, $name)}<P: Portable>(
                descriptor: *const u64,
            ) -> u64 {
                // SAFETY: forwarded from the caller.
                unsafe { P::portable(descriptor) }
            }
        )+
    };
}

operator! {
    /// `Y = α·(A·B) + β·Y + bias` over batched matrices.
    Gemm = gemm;
    /// Rows routed to weight groups, combined under their route weights.
    GemmGrouped = gemm_grouped;
    /// Grouped convolution over one to three spatial axes.
    Convolve = convolve;
    /// Max or average pooling over one to three spatial axes.
    Pool = pool;
    /// One unary operation over every element.
    MapUnary = map_unary;
    /// One binary operation over every pair, broadcasting by strides.
    MapBinary = map_binary;
    /// `Y = C ? A : B` over every element.
    Select = select;
    /// `Y = act(clamp(G)) · (clamp(U) + offset)`.
    Gated = gated;
    /// RMS, layer or group normalisation over the innermost axis.
    Normalize = normalize;
    /// Softmax over the innermost axis, with mask, sink and soft-cap.
    Softmax = softmax;
    /// One fold over the axes a bitmask names.
    Reduce = reduce;
    /// The `k` largest or smallest values of the innermost axis.
    TopK = top_k;
    /// A running fold or a linear recurrence along one axis.
    Scan = scan;
    /// Rotary pairs from cosine and sine tables.
    Rotate = rotate;
    /// Table elements selected by an index operand.
    Gather = gather;
    /// Source elements written into a table at an index operand.
    Scatter = scatter;
    /// Every element carried into another encoding or layout.
    Convert = convert;
    /// A constant or an arithmetic sequence.
    Fill = fill;
    /// Scaled dot-product attention over a key and value cache.
    Attend = attend;
    /// One ternary operation over every triple, broadcasting by strides.
    MapTernary = map_ternary;
    /// Elements narrowed into a quantised encoding under block scales and
    /// zero points, read or computed per block.
    Quantize = quantize;
    /// The elements a mask selects, packed in row-major order, and their
    /// count.
    Compact = compact;
}
