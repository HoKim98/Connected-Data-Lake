//! The cipher extension instruction set of PolyASM: the rounds of the AES block
//! cipher of FIPS 197 and of the ChaCha stream cipher of RFC 8439, and the
//! CRC-32 of ISO-HDLC.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions, is its fallback:
//! a machine spells each function it accelerates with an engine of its own and
//! every other one through that body. A [`Block`] holds the sixteen bytes of
//! one AES state, column after column, as FIPS 197 orders them. A machine that
//! accelerates this set spells an engine for every [`Name`].

#![feature(macro_metavar_expr_concat)]
#![no_std]

pub mod consts;

use ::core::{array, str::FromStr};

use self::consts::{
    CRC32, CRC32_SLICES, INVERSE_MIX_COLUMNS, INVERSE_SUBSTITUTION,
    MIX_COLUMNS, QUARTER_ROUNDS, SUBSTITUTION,
};

/// The sixteen bytes of one AES state or round key.
pub type Block = [u8; 16];

/// Declares the functions of this set: the variants of [`Name`] and the
/// `extern "polyasm" fn` of each.
macro_rules! cipher {
    ($(
        $(#[$meta:meta])*
        $variant:ident = fn $name:ident($($argument:ident: $ty:ty),*)
            -> $result:ty $body:block
    )+) => {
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
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(cipher, $name)]
            pub extern "polyasm" fn ${concat(__, $name)}(
                $($argument: $ty),*
            ) -> $result $body
        )+
    };
}

cipher! {
    /// One round of AES encryption, as `AESENC`: `ShiftRows`, `SubBytes` and
    /// `MixColumns` of `state`, then `AddRoundKey` of `key`.
    AesEncryptRound = fn aes_encrypt_round(state: Block, key: Block) -> Block {
        let state = self::substitute(self::shift(state, 1), &SUBSTITUTION);
        self::add(self::mix(state, MIX_COLUMNS), key)
    }

    /// The last round of AES encryption, as `AESENCLAST`: `ShiftRows` and
    /// `SubBytes` of `state`, then `AddRoundKey` of `key`.
    AesEncryptLast = fn aes_encrypt_last(state: Block, key: Block) -> Block {
        let state = self::substitute(self::shift(state, 1), &SUBSTITUTION);
        self::add(state, key)
    }

    /// One round of the equivalent inverse cipher of AES, as `AESDEC`:
    /// `InvShiftRows`, `InvSubBytes` and `InvMixColumns` of `state`, then
    /// `AddRoundKey` of `key`.
    AesDecryptRound = fn aes_decrypt_round(state: Block, key: Block) -> Block {
        let table = &INVERSE_SUBSTITUTION;
        let state = self::substitute(self::shift(state, 3), table);
        self::add(self::mix(state, INVERSE_MIX_COLUMNS), key)
    }

    /// The last round of the equivalent inverse cipher of AES, as
    /// `AESDECLAST`: `InvShiftRows` and `InvSubBytes` of `state`, then
    /// `AddRoundKey` of `key`.
    AesDecryptLast = fn aes_decrypt_last(state: Block, key: Block) -> Block {
        let table = &INVERSE_SUBSTITUTION;
        self::add(self::substitute(self::shift(state, 3), table), key)
    }

    /// `InvMixColumns` of `key`, as `AESIMC`, which turns a round key of
    /// encryption into the round key of the equivalent inverse cipher.
    AesInverseMixColumns = fn aes_inverse_mix_columns(key: Block) -> Block {
        self::mix(key, INVERSE_MIX_COLUMNS)
    }

    /// The words the key expansion of AES takes from `key`, as
    /// `AESKEYGENASSIST`: `SubWord` of its second and of its fourth word, each
    /// followed by its `RotWord` with `round` added to its first byte.
    AesKeyAssist = fn aes_key_assist(key: Block, round: u8) -> Block {
        array::from_fn(|k| {
            let (word, at, rotated) = (4 + k / 8 * 8, k % 4, k % 8 >= 4);
            let byte = key[word + (at + usize::from(rotated)) % 4];
            let constant = if rotated && at == 0 { round } else { 0 };
            SUBSTITUTION[usize::from(byte)] ^ constant
        })
    }

    /// The quarter round of ChaCha over the four words `words`.
    ChachaQuarterRound = fn chacha_quarter_round(words: [u32; 4]) -> [u32; 4] {
        self::quarter(words)
    }

    /// One double round of ChaCha over `state`: the quarter rounds of its four
    /// columns, then those of its four diagonals.
    ChachaDoubleRound = fn chacha_double_round(state: [u32; 16]) -> [u32; 16] {
        let mut state = state;
        for words in QUARTER_ROUNDS {
            let quarter = self::quarter(words.map(|k| state[k]));
            for (k, word) in words.into_iter().zip(quarter) {
                state[k] = word;
            }
        }
        state
    }

    /// The state of CRC-32/ISO-HDLC after `bytes` from the state `crc`: one
    /// step of [`CRC32_SLICES`] for each sixteen bytes, the twelve words of
    /// the last twelve bytes of a block taken one block ahead, so the state
    /// passes through the four words of its first four bytes alone, then one
    /// step of the first eight tables of [`CRC32_SLICES`] for eight bytes
    /// past them, then one step of [`CRC32`] for each byte past those in
    /// its order, the inversions
    /// of the first and of the last state left to the caller.
    Crc32 = fn crc32(crc: u32, bytes: &[u8]) -> u32 {
        let word = |k: usize, at: usize| CRC32_SLICES[k][at];
        let ahead = |block: &[u8; 16]| {
            let high: [_; 12] = array::from_fn(|k| usize::from(block[15 - k]));
            (0..12).fold(0, |sum, k| sum ^ word(k, high[k]))
        };
        let step = |crc: u32, block: &[u8; 16], high: u32| {
            let [a, b, c, d, ..] = *block;
            let first = crc ^ u32::from_le_bytes([a, b, c, d]);
            let [w, x, y, z] = first.to_le_bytes();
            let low = [z, y, x, w].map(usize::from);
            (0..4).fold(high, |sum, k| sum ^ word(12 + k, low[k]))
        };
        let (blocks, rest) = bytes.as_chunks::<16>();
        let crc = match blocks.split_first() {
            Some((first, blocks)) => {
                let start = (crc, first, ahead(first));
                let (crc, last, high) =
                    blocks.iter().fold(start, |(crc, block, high), next| {
                        (step(crc, block, high), next, ahead(next))
                    });
                step(crc, last, high)
            }
            None => crc,
        };
        let (eights, rest) = rest.as_chunks::<8>();
        let crc = eights.iter().fold(crc, |crc, eight| {
            let [a, b, c, d, e, f, g, h] = *eight;
            let [w, x, y, z] = (crc ^ u32::from_le_bytes([a, b, c, d])).to_le_bytes();
            let bytes = [w, x, y, z, e, f, g, h].map(usize::from);
            (0..8).fold(0, |sum, k| sum ^ word(7 - k, bytes[k]))
        });
        rest.iter().fold(crc, |crc, &byte| {
            let [low, ..] = crc.to_le_bytes();
            CRC32[usize::from(low ^ byte)] ^ (crc >> 8)
        })
    }
}

/// Answers `AddRoundKey` of `key` to `state`.
fn add(state: Block, key: Block) -> Block {
    array::from_fn(|k| state[k] ^ key[k])
}

/// Answers each byte of `state` through the substitution `table`.
fn substitute(state: Block, table: &[u8; 256]) -> Block {
    state.map(|byte| table[usize::from(byte)])
}

/// Answers `state` with the row `r` of each column `c` taken from the column
/// `c + r · step`, the columns counted modulo four.
fn shift(state: Block, step: usize) -> Block {
    array::from_fn(|k| state[(k + 4 * step * (k % 4)) % 16])
}

/// Answers `state` with each column multiplied by the circulant matrix whose
/// first row is `row`.
fn mix(state: Block, row: [u8; 4]) -> Block {
    array::from_fn(|k| {
        let (column, r) = (k - k % 4, k % 4);
        (0..4).fold(0, |sum, j| {
            sum ^ self::multiply(row[(j + 4 - r) % 4], state[column + j])
        })
    })
}

/// Answers `a · b` in GF(2^8) under the polynomial `x^8 + x^4 + x^3 + x + 1`
/// of AES.
fn multiply(a: u8, b: u8) -> u8 {
    let step = |(product, a): (u8, u8), k: u32| {
        let bit = ((b >> k) & 1).wrapping_neg();
        (product ^ (a & bit), (a << 1) ^ ((a >> 7) * 0x1b))
    };
    (0..8).fold((0, a), step).0
}

/// Answers the quarter round of ChaCha over the words `a`, `b`, `c` and `d`.
fn quarter([mut a, mut b, mut c, mut d]: [u32; 4]) -> [u32; 4] {
    a = a.wrapping_add(b);
    d = (d ^ a).rotate_left(16);
    c = c.wrapping_add(d);
    b = (b ^ c).rotate_left(12);
    a = a.wrapping_add(b);
    d = (d ^ a).rotate_left(8);
    c = c.wrapping_add(d);
    b = (b ^ c).rotate_left(7);
    [a, b, c, d]
}
