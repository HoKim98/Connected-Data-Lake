//! PolyASM's operator instructions, as generic traits the math module
//! specialises.
//!
//! Every operator row (`Gemm` through `Compact`) is one marker type here, and
//! a [`Descriptor`] carries its row in its type. [`Execute`] answers a
//! descriptor: its default body is the portable reference meaning of the row
//! (generic over every row and every descriptor shape, and what every target
//! other than PolyASM runs), and on `target_abi = "polyasm"` a specialised
//! impl issues the row's instruction from `polyasm_plugin_operator`. The
//! instruction carries this same portable body as its fallback, so a machine
//! with no implementation of the row enters exactly the body every other
//! target runs, and the interpreter and the host entries answer with it too:
//! one meaning on every lane.
//!
//! A guest reaches the rows through the layers above this one ([`super::op`]
//! for framework operators, the typed tensor and weight APIs); polytime
//! answers each row on each device with that device's own engines.

use core::marker::PhantomData;

use super::kernel::{OPERAND_WORDS, OPERANDS, Operand, execute, row};

/// One operator row: its registry tag.
pub trait Row {
    /// The row's wire tag.
    const TAG: u16;
}

/// One operator row a PolyASM instruction answers.
pub trait Instruction: Row {
    /// Issues the row's instruction over the descriptor at `descriptor`, and
    /// answers its status word.
    ///
    /// # Safety
    ///
    /// `descriptor` points at one whole descriptor of this row, and every
    /// operand record names memory the caller owns for its role.
    unsafe fn issue(descriptor: *const u64) -> u64;
}

/// One descriptor of the row `R`: the head word, `N` operand records and `A`
/// attribute words, laid out exactly as the row reads them.
#[repr(C)]
#[derive(Debug)]
pub struct Descriptor<R: Row, const N: usize, const A: usize> {
    /// The row tag, the operand count and the attribute count.
    pub head: u64,
    /// Every operand record, by slot.
    pub operands: [Operand; N],
    /// The row's attribute words.
    pub attributes: [u64; A],
    row: PhantomData<R>,
}

impl<R: Row, const N: usize, const A: usize> Clone for Descriptor<R, N, A> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R: Row, const N: usize, const A: usize> Copy for Descriptor<R, N, A> {}

impl<R: Row, const N: usize, const A: usize> Descriptor<R, N, A> {
    /// A descriptor of the row `R` over `operands` and `attributes`.
    #[must_use]
    pub const fn new(operands: [Operand; N], attributes: [u64; A]) -> Self {
        Self {
            head: R::TAG as u64 | (N as u64) << 16 | (A as u64) << 24,
            operands,
            attributes,
            row: PhantomData,
        }
    }

    /// The descriptor's words in order.
    #[must_use]
    pub fn words(&self) -> &[u64] {
        // SAFETY: the descriptor is `repr(C)` and holds `u64` and `i64`
        // fields and a zero-sized marker alone, so it is `1 + 16 N + A`
        // eight-byte words with no padding, aligned for `u64`.
        unsafe {
            ::core::slice::from_raw_parts(
                ::core::ptr::from_ref(self).cast::<u64>(),
                1 + N * OPERAND_WORDS + A,
            )
        }
    }

    /// The guest address of the descriptor.
    #[must_use]
    pub fn address(&self) -> u64 {
        ::core::ptr::from_ref(self) as usize as u64
    }
}

/// Answers one descriptor: the operator its row names over the operands it
/// describes, as the row's status word.
pub trait Execute {
    /// Runs the operator and answers its status word, zero where it
    /// completed.
    fn execute(&self) -> u64;
}

impl<R: Row, const N: usize, const A: usize> Execute for Descriptor<R, N, A> {
    /// The portable body: the reference meaning of the row.
    default fn execute(&self) -> u64 {
        // SAFETY: the descriptor names operands the caller formed from its
        // own storage.
        unsafe { portable(self.words().as_ptr()) }
    }
}

#[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
impl<R: Instruction, const N: usize, const A: usize> Execute
    for Descriptor<R, N, A>
{
    /// The row's PolyASM instruction.
    fn execute(&self) -> u64 {
        // SAFETY: as in the portable body; the instruction reads the same
        // descriptor.
        unsafe { R::issue(self.words().as_ptr()) }
    }
}

/// Answers the descriptor at `descriptor` with the portable body of the row
/// its head names: every operand base is the guest address its record
/// states.
///
/// # Safety
///
/// `descriptor` points at one whole descriptor, and every operand record
/// names memory the caller owns for the direction its role names.
pub unsafe fn portable(descriptor: *const u64) -> u64 {
    // SAFETY: the head word is the descriptor's first word.
    let head = unsafe { descriptor.read() };
    let operands = ((head >> 16) & 0xff) as usize;
    let count = 1 + operands * OPERAND_WORDS + ((head >> 24) & 0xff) as usize;
    // SAFETY: the head states how many words the descriptor spans.
    let words = unsafe { ::core::slice::from_raw_parts(descriptor, count) };
    let mut bases = [::core::ptr::null_mut::<u8>(); OPERANDS];
    for (slot, base) in bases.iter_mut().enumerate().take(operands) {
        *base = words[1 + slot * OPERAND_WORDS] as usize as *mut u8;
    }
    // SAFETY: every operand address is a guest address the guest itself
    // formed, and the guest owns what it names.
    unsafe { execute(words, &bases) }
}

/// Declares one marker type per operator row, and on PolyASM the row's
/// instruction with the portable body as its fallback.
macro_rules! rows {
    ($($(#[$doc:meta])* $marker:ident => $tag:ident, $intrinsic:ident;)+) => {$(
        $(#[$doc])*
        #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
        pub struct $marker;

        impl Row for $marker {
            const TAG: u16 = row::$tag;
        }

        #[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
        impl ::polyasm_plugin_operator::Portable for $marker {
            unsafe fn portable(descriptor: *const u64) -> u64 {
                // SAFETY: forwarded from the instruction's caller.
                unsafe { portable(descriptor) }
            }
        }

        #[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
        impl Instruction for $marker {
            unsafe fn issue(descriptor: *const u64) -> u64 {
                // SAFETY: forwarded from the caller.
                unsafe { ::polyasm_plugin_operator::$intrinsic::<$marker>(descriptor) }
            }
        }
    )+};
}

rows! {
    /// `Y = α·(A·B) + β·Y + bias` over batched matrices.
    Gemm => GEMM, __gemm;
    /// Rows routed to weight groups, combined under their route weights.
    GemmGrouped => GEMM_GROUPED, __gemm_grouped;
    /// Grouped convolution over one to three spatial axes.
    Convolve => CONVOLVE, __convolve;
    /// Max or average pooling over one to three spatial axes.
    Pool => POOL, __pool;
    /// One unary operation over every element.
    MapUnary => MAP_UNARY, __map_unary;
    /// One binary operation over every pair, broadcasting by strides.
    MapBinary => MAP_BINARY, __map_binary;
    /// `Y = C ? A : B` over every element.
    Select => SELECT, __select;
    /// `Y = act(clamp(G)) · (clamp(U) + offset)`.
    Gated => GATED, __gated;
    /// RMS, layer or group normalisation over the innermost axis.
    Normalize => NORMALIZE, __normalize;
    /// Softmax over the innermost axis, with mask, sink and soft-cap.
    Softmax => SOFTMAX, __softmax;
    /// One fold over the axes a bitmask names.
    Reduce => REDUCE, __reduce;
    /// The `k` largest or smallest values of the innermost axis.
    TopK => TOP_K, __top_k;
    /// A running fold or a linear recurrence along one axis.
    Scan => SCAN, __scan;
    /// Rotary pairs from cosine and sine tables.
    Rotate => ROTATE, __rotate;
    /// Table elements selected by an index operand.
    Gather => GATHER, __gather;
    /// Source elements written into a table at an index operand.
    Scatter => SCATTER, __scatter;
    /// Every element carried into another encoding or layout.
    Convert => CONVERT, __convert;
    /// A constant or an arithmetic sequence.
    Fill => FILL, __fill;
    /// Scaled dot-product attention over a key and value cache.
    Attend => ATTEND, __attend;
    /// One ternary operation over every triple, broadcasting by strides.
    MapTernary => MAP_TERNARY, __map_ternary;
    /// Elements narrowed into a quantised encoding under block scales and
    /// zero points, read or computed per block.
    Quantize => QUANTIZE, __quantize;
    /// The elements a mask selects, packed in row-major order, and their
    /// count.
    Compact => COMPACT, __compact;
}
