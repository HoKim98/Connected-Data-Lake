//! The rounds of ChaCha over 32-bit words.

use crate::intrinsics;

/// The rounds of ChaCha over 32-bit words.
pub trait ChaCha: Sized {
    /// Answers the quarter round of four words.
    fn quarter_round(words: [Self; 4]) -> [Self; 4];

    /// Answers the column and diagonal rounds of the sixteen words of a
    /// state.
    fn double_round(state: [Self; 16]) -> [Self; 16];
}

#[cfg(not(bootstrap))]
impl ChaCha for u32 {
    #[inline(always)]
    fn quarter_round(words: [u32; 4]) -> [u32; 4] {
        intrinsics::__chacha_quarter_round(words)
    }

    #[inline(always)]
    fn double_round(state: [u32; 16]) -> [u32; 16] {
        intrinsics::__chacha_double_round(state)
    }
}
