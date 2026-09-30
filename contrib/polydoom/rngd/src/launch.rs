//! The resident launcher program and its launch words.
//!
//! `LAUNCHER` is `asm/launch.S` assembled with
//! `aarch64-linux-gnu-gcc -c` and `objcopy -O binary -j .text`; the source
//! documents the word layout. Both backends run these exact bytes: the real
//! PE through the own bootstrap's resident task table, the emulated PE at
//! SCM address 0 with the launch words at `0x2a0018`.

/// Launcher instruction words.
pub const LAUNCHER: [u32; 109] = [
    0xaa0003f3, 0x910003f4, 0xd51b441f, 0xf9400e62, 0xb40002e2, 0xf9401263,
    0xf9401664, 0xd2a80007, 0xb4000264, 0xf9400045, 0xeb0300bf, 0x54000180,
    0xf900005f, 0xd5033f9f, 0xd50b7e22, 0xd5033f9f, 0xd508871f, 0xd5033f9f,
    0xf9000043, 0xd5033f9f, 0xd50b7e22, 0xd5033f9f, 0xd5033fdf, 0x91002042,
    0x8b070063, 0xd1000484, 0x17ffffee, 0xf9402e66, 0x36000086, 0xd508751f,
    0xd5033f9f, 0xd5033fdf, 0x36080166, 0xf9401a62, 0xf9401e63, 0x8b030043,
    0x927ae442, 0xeb03005f, 0x54000082, 0xd5087622, 0x91010042, 0x17fffffc,
    0xd5033f9f, 0xf9402262, 0xf9402663, 0x94000036, 0xf9402e66, 0x37180486,
    0xf9403a60, 0xf9400a62, 0xb5000040, 0xcb020280, 0xaa0003e3, 0x8b020004,
    0xeb04007f, 0x54000062, 0xf800847f, 0x17fffffd, 0xf940326a, 0x9102026b,
    0xaa0003ec, 0xb40000aa, 0xf840856d, 0xf800858d, 0xd100054a, 0x17fffffc,
    0xf9403663, 0xb5000043, 0xaa0003e3, 0x927cec63, 0x9100007f, 0xf9400261,
    0xf9400670, 0xa9bf03f3, 0xd63f0200, 0xa8c157f3, 0xf9402a6a, 0xb40000ca,
    0xf94002ab, 0xf94006ac, 0xf9000140, 0xf900054b, 0xf900094c, 0x9100029f,
    0xd5033f9f, 0xf9402e66, 0x36100086, 0xf9401a62, 0xf9401e63, 0x9400000a,
    0xf9402262, 0xf9402663, 0x94000007, 0x9100029f, 0xd2800000, 0xd2960009,
    0xf2a001e9, 0xf967e12a, 0xd61f0140, 0xb4000103, 0x8b030043, 0x927ae442,
    0xeb03005f, 0x54000082, 0xd50b7e22, 0x91010042, 0x17fffffc, 0xd5033f9f,
    0xd65f03c0,
];

/// Offset between an HBM physical address and its write-back alias.
pub const ALIAS_OFFSET: u64 = 0x10_0000_0000;
/// Second L1 table of the own bootstrap (VA 512 GiB .. 1 TiB, 1 GiB blocks).
pub const BOOTSTRAP_L1_HIGH: u64 = 0x21_2000;
/// Block descriptor attributes: AF, AttrIndx 1 (MAIR 0xff44: Normal WB), valid.
pub const ALIAS_ATTRIBUTES: u64 = 0x405;

pub const FLAG_IC_IALLU: u64 = 1;
pub const FLAG_DISCARD_RANGE: u64 = 2;
pub const FLAG_CLEAN_RANGE: u64 = 4;
pub const FLAG_SKIP_BODY: u64 = 8;

/// Launch word slots (u64 index).
pub const W_LINEAR: usize = 0;
pub const W_BODY: usize = 1;
pub const W_REGISTER_BYTES: usize = 2;
pub const W_ALIAS_ENTRY: usize = 3;
pub const W_ALIAS_DESCRIPTOR: usize = 4;
pub const W_ALIAS_COUNT: usize = 5;
pub const W_RANGE: usize = 6;
pub const W_RANGE_BYTES: usize = 7;
pub const W_SYNC: usize = 8;
pub const W_SYNC_BYTES: usize = 9;
pub const W_CALL_BLOCK: usize = 10;
pub const W_FLAGS: usize = 11;
pub const W_ARGC: usize = 12;
pub const W_STACK_TOP: usize = 13;
pub const W_REGISTER_FILE: usize = 14;
pub const W_ARGS: usize = 16;

/// Launcher bytes, little-endian.
pub fn launcher_bytes() -> Vec<u8> {
    LAUNCHER.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// Write-back alias VA of an HBM physical address.
pub const fn alias(address: u64) -> u64 {
    address + ALIAS_OFFSET
}

/// (first L1 entry address, first descriptor, GiB count) of the aliases
/// covering the physical range `[start, end)`.
pub fn alias_entries(start: u64, end: u64) -> (u64, u64, u64) {
    let first = start >> 30;
    let last = (end - 1) >> 30;
    let entry = BOOTSTRAP_L1_HIGH + 8 * ((alias(first << 30) >> 30) - 512);
    (entry, (first << 30) | ALIAS_ATTRIBUTES, last - first + 1)
}
