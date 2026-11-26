use ::core::array;

use ::polyasm_plugin_cipher::{Aes, ChaCha, Crc32};
use ::polyasm_plugin_cipher::{Block, Name, consts::NAMESPACE};

/// The round constants of the key expansion of AES-128, FIPS 197.
const ROUNDS: [u8; 10] = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54];

/// Answers the block the hexadecimal digits `hex` spell.
fn block(hex: &str) -> Block {
    u128::from_str_radix(hex, 16).unwrap().to_be_bytes()
}

/// Answers `a` with each byte of `b` added.
fn add(a: Block, b: Block) -> Block {
    array::from_fn(|k| a[k] ^ b[k])
}

/// Answers the eleven round keys of AES-128 from `key`.
fn expand(key: Block) -> [Block; 11] {
    let mut keys = [key; 11];
    for (k, round) in ROUNDS.into_iter().enumerate() {
        let assist = <Block as Aes>::key_assist(keys[k], round);
        let mut word: [u8; 4] = assist[12..].try_into().unwrap();
        for at in (0..16).step_by(4) {
            let previous = &keys[k][at..at + 4];
            word = array::from_fn(|j| word[j] ^ previous[j]);
            keys[k + 1][at..at + 4].copy_from_slice(&word);
        }
    }
    keys
}

/// Answers `plain` under AES-128 with the round keys `keys`, and checks the
/// equivalent inverse cipher turns the answer back into `plain`.
fn encrypt(plain: Block, keys: &[Block; 11]) -> Block {
    let mut state = add(plain, keys[0]);
    for &key in &keys[1..10] {
        state = <Block as Aes>::encrypt_round(state, key);
    }
    let cipher = <Block as Aes>::encrypt_last(state, keys[10]);
    let mut state = add(cipher, keys[10]);
    for &key in keys[1..10].iter().rev() {
        state = <Block as Aes>::decrypt_round(
            state,
            <Block as Aes>::inverse_mix_columns(key),
        );
    }
    assert_eq!(<Block as Aes>::decrypt_last(state, keys[0]), plain);
    cipher
}

#[test]
fn test_cipher_aes() {
    let keys = expand(block("2b7e151628aed2a6abf7158809cf4f3c"));
    assert_eq!(keys[10], block("d014f9a8c9ee2589e13f0cc8b6630ca6"));
    let plain = block("3243f6a8885a308d313198a2e0370734");
    let cipher = block("3925841d02dc09fbdc118597196a0b32");
    assert_eq!(encrypt(plain, &keys), cipher);
    let keys = expand(block("000102030405060708090a0b0c0d0e0f"));
    let plain = block("00112233445566778899aabbccddeeff");
    let cipher = block("69c4e0d86a7b0430d8cdb78070b4c55a");
    assert_eq!(encrypt(plain, &keys), cipher);
}

#[test]
fn test_cipher_chacha() {
    let words = [0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567];
    let quarter = [0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb];
    assert_eq!(<u32 as ChaCha>::quarter_round(words), quarter);
    let start = [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, 0x03020100, 0x07060504,
        0x0b0a0908, 0x0f0e0d0c, 0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c,
        0x00000001, 0x09000000, 0x4a000000, 0x00000000,
    ];
    let state =
        (0..10).fold(start, |state, _| <u32 as ChaCha>::double_round(state));
    let block: [u32; 16] = array::from_fn(|k| state[k].wrapping_add(start[k]));
    let answer = [
        0xe4e7f110, 0x15593bd1, 0x1fdd0f50, 0xc47120a3, 0xc7f4d1c7, 0x0368c033,
        0x9aaa2204, 0x4e6cd4c3, 0x466482d2, 0x09aa9f07, 0x05d7c214, 0xa2028bd9,
        0xd19c12b5, 0xb94e16de, 0xe883d0cb, 0x4e3c50a2,
    ];
    assert_eq!(block, answer);
}

#[test]
fn test_cipher_crc32() {
    // The check value of CRC-32/ISO-HDLC, and a state carried across a split.
    assert_eq!(!<u32 as Crc32>::crc32(u32::MAX, b"123456789"), 0xcbf4_3926);
    assert_eq!(
        <u32 as Crc32>::crc32(
            <u32 as Crc32>::crc32(u32::MAX, b"1234"),
            b"56789"
        ),
        !0xcbf4_3926
    );
    assert_eq!(<u32 as Crc32>::crc32(7, b""), 7);
}

#[test]
fn test_cipher_name() {
    let names = [
        ("aes_encrypt_round", Name::AesEncryptRound),
        ("aes_encrypt_last", Name::AesEncryptLast),
        ("aes_decrypt_round", Name::AesDecryptRound),
        ("aes_decrypt_last", Name::AesDecryptLast),
        ("aes_inverse_mix_columns", Name::AesInverseMixColumns),
        ("aes_key_assist", Name::AesKeyAssist),
        ("chacha_quarter_round", Name::ChachaQuarterRound),
        ("chacha_double_round", Name::ChachaDoubleRound),
        ("crc32", Name::Crc32),
    ];
    for (name, function) in names {
        let every = match function {
            Name::AesEncryptRound
            | Name::AesEncryptLast
            | Name::AesDecryptRound
            | Name::AesDecryptLast
            | Name::AesInverseMixColumns
            | Name::AesKeyAssist => "aes",
            Name::ChachaQuarterRound | Name::ChachaDoubleRound => "chacha",
            Name::Crc32 => "crc",
        };
        assert!(name.starts_with(every));
        assert_eq!(name.parse(), Ok(function));
    }
    assert_eq!("aes_round".parse::<Name>(), Err(()));
    assert_eq!(NAMESPACE, "cipher");
}
