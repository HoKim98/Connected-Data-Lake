//! The rounds of AES over one block.

use crate::{Block, intrinsics};

/// The rounds of AES over one block.
pub trait Aes: Sized {
    /// Answers one encryption round of `state` under the round key `key`.
    fn encrypt_round(state: Self, key: Self) -> Self;

    /// Answers the last encryption round of `state` under `key`.
    fn encrypt_last(state: Self, key: Self) -> Self;

    /// Answers one decryption round of `state` under the round key `key`.
    fn decrypt_round(state: Self, key: Self) -> Self;

    /// Answers the last decryption round of `state` under `key`.
    fn decrypt_last(state: Self, key: Self) -> Self;

    /// Answers the inverse column mix of the round key `key`.
    fn inverse_mix_columns(key: Self) -> Self;

    /// Answers the key schedule assist of `key` for the round constant
    /// `round`.
    fn key_assist(key: Self, round: u8) -> Self;
}

#[cfg(not(bootstrap))]
impl Aes for Block {
    #[inline(always)]
    fn encrypt_round(state: Block, key: Block) -> Block {
        intrinsics::__aes_encrypt_round(state, key)
    }

    #[inline(always)]
    fn encrypt_last(state: Block, key: Block) -> Block {
        intrinsics::__aes_encrypt_last(state, key)
    }

    #[inline(always)]
    fn decrypt_round(state: Block, key: Block) -> Block {
        intrinsics::__aes_decrypt_round(state, key)
    }

    #[inline(always)]
    fn decrypt_last(state: Block, key: Block) -> Block {
        intrinsics::__aes_decrypt_last(state, key)
    }

    #[inline(always)]
    fn inverse_mix_columns(key: Block) -> Block {
        intrinsics::__aes_inverse_mix_columns(key)
    }

    #[inline(always)]
    fn key_assist(key: Block, round: u8) -> Block {
        intrinsics::__aes_key_assist(key, round)
    }
}
