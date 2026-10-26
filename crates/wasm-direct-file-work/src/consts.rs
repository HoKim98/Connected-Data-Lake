// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(crate) const COPY: usize = 0;
pub(crate) const GZIP: usize = 1;
pub(crate) const DECODE_START: usize = 2;
pub(crate) const DECODE: usize = 3;
pub(crate) const DECODE_END: usize = 4;
pub(crate) const CONTEXT_BYTES: usize = 1 << 23;
pub(crate) const CONTEXT_PART_BYTES: usize = CONTEXT_BYTES / 2;
pub(crate) const ZIP_START: usize = 5;
pub(crate) const ZIP_STEP: usize = 6;
pub(crate) const BZIP_START: usize = 7;
pub(crate) const BZIP: usize = 8;
pub(crate) const BZIP_END: usize = 9;
pub(crate) const XZ_START: usize = 10;
pub(crate) const XZ: usize = 11;
pub(crate) const XZ_END: usize = 12;
pub(crate) const BZIP_HEADER: &[u8] = b"BZh";
pub(crate) const BZIP_LEVEL_FIRST: usize = b'1' as usize;
pub(crate) const BZIP_LEVEL_LAST: usize = b'9' as usize;
pub(crate) const BZIP_BLOCK_UNIT: usize = 100_000;
pub(crate) const BZIP_BLOCK: usize = BZIP_BLOCK_UNIT * 9;
pub(crate) const BZIP_BYTES: usize = 256;
pub(crate) const BZIP_EXTRA_SYMBOLS: usize = 2;
pub(crate) const BZIP_SYMBOLS: usize = BZIP_BYTES + BZIP_EXTRA_SYMBOLS;
pub(crate) const BZIP_CODE_BITS: usize = 20;
pub(crate) const BZIP_GROUPS_MIN: usize = 2;
pub(crate) const BZIP_GROUPS: usize = 6;
pub(crate) const BZIP_GROUP_SIZE: usize = 50;
pub(crate) const BZIP_SELECTORS: usize = 2 + BZIP_BLOCK / BZIP_GROUP_SIZE;
pub(crate) const BZIP_ORIGIN_BITS: usize = 24;
pub(crate) const BZIP_MAP_BITS: usize = 16;
pub(crate) const BZIP_GROUP_BITS: usize = 3;
pub(crate) const BZIP_SELECTOR_BITS: usize = 15;
pub(crate) const BZIP_LENGTH_BITS: usize = 5;
pub(crate) const BZIP_RUN: usize = 4;
pub(crate) const BZIP_MARKER_BYTES: usize = 6;
pub(crate) const BZIP_MARKER: u64 = 0x3141_5926_5359;
pub(crate) const BZIP_END_MARKER: u64 = 0x1772_4538_5090;
pub(crate) const BZIP_CRC_SHIFT: usize = 24;
pub(crate) const BZIP_CRC_POLYNOMIAL: u32 = 0x04c1_1db7;
pub(crate) const BZIP_CRC: [u32; BZIP_BYTES] = {
    let mut table = [0; BZIP_BYTES];
    let mut index = 0;
    while index < BZIP_BYTES {
        let mut value = (index as u32) << BZIP_CRC_SHIFT;
        let mut bit = 0;
        while bit < BYTE_BITS {
            value = (value << 1)
                ^ if value >> (u32::BITS - 1) != 0 {
                    BZIP_CRC_POLYNOMIAL
                } else {
                    0
                };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
};
pub(crate) const ZIP_RESPONSE: usize = 16;
pub(crate) const ZIP_READ: u32 = 0;
pub(crate) const ZIP_WRITE: u32 = 1;
pub(crate) const ZIP_DONE: u32 = 2;
pub(crate) const ZIP_CHUNK: usize = 1 << 16;
pub(crate) const ZIP_END_BYTES: usize = 22;
pub(crate) const ZIP_TAIL: usize = u16::MAX as usize + ZIP_END_BYTES;
pub(crate) const ZIP_NAME: usize = u16::MAX as usize * 3 + 128;
pub(crate) const ZIP_CENTRAL_BYTES: usize = 46;
pub(crate) const ZIP_LOCAL_BYTES: usize = 30;
pub(crate) const ZIP_LOCATOR_BYTES: usize = 20;
pub(crate) const ZIP_LARGE_END_BYTES: usize = 56;
pub(crate) const ZIP_END_SIGNATURE: u32 = 0x0605_4b50;
pub(crate) const ZIP_CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
pub(crate) const ZIP_LOCAL_SIGNATURE: u32 = 0x0403_4b50;
pub(crate) const ZIP_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
pub(crate) const ZIP_LARGE_END_SIGNATURE: u32 = 0x0606_4b50;
pub(crate) const ZIP_LARGE_EXTRA: u16 = 1;
pub(crate) const ZIP_UNICODE_EXTRA: u16 = 0x7075;
pub(crate) const ZIP_TIME_EXTRA: u16 = 0x5455;
pub(crate) const ZIP_UTF8: u16 = 1 << 11;
pub(crate) const ZIP_ENCRYPTED: u16 = 1;
pub(crate) const ZIP_DEFLATE: u16 = 8;
pub(crate) const ZIP_DEFLATE64: u16 = 9;
pub(crate) const ZIP_BZIP: u16 = 12;
pub(crate) const ZIP_LZMA: u16 = 14;
pub(crate) const ZIP_ZSTD_LEGACY: u16 = 20;
pub(crate) const ZIP_ZSTD: u16 = 93;
pub(crate) const ZIP_XZ: u16 = 95;
pub(crate) const ZIP_LZMA_EOS: u16 = 1 << 1;
pub(crate) const ZIP_LZMA_HEADER_BYTES: usize = 9;
pub(crate) const ZIP_LZMA_PROPERTY_SIZE: usize = 2;
pub(crate) const ZIP_LZMA_PROPERTIES: usize = 4;
pub(crate) const ZIP_LZMA_PROPERTY_BYTES: u16 = 5;
pub(crate) const ZIP_LZMA_DICTIONARY: usize = 5;
pub(crate) const ZSTD_MAGIC: u32 = 0xfd2f_b528;
pub(crate) const ZSTD_SKIP_MAGIC: u32 = 0x184d_2a50;
pub(crate) const ZSTD_SKIP_MASK: u32 = 0xffff_fff0;
pub(crate) const ZSTD_MAGIC_BYTES: usize = 4;
pub(crate) const ZSTD_PREFIX_BYTES: usize = 5;
pub(crate) const ZSTD_SKIP_HEADER: usize = 8;
pub(crate) const ZSTD_SINGLE_SEGMENT: u8 = 1 << 5;
pub(crate) const ZSTD_CHECKSUM: u8 = 1 << 2;
pub(crate) const ZSTD_SIZE_SHIFT: usize = 6;
pub(crate) const ZSTD_FIELD_MASK: u8 = 3;
pub(crate) const ZSTD_DICTIONARY_BYTES: [usize; 4] = [0, 1, 2, 4];
pub(crate) const ZSTD_CONTENT_BYTES: [usize; 4] = [0, 2, 4, 8];
pub(crate) const ZSTD_BLOCK_HEADER: usize = 3;
pub(crate) const ZSTD_BLOCK_SHIFT: usize = 3;
pub(crate) const ZSTD_BLOCK_RLE: usize = 1;
pub(crate) const ZSTD_BLOCK_RESERVED: usize = 3;
pub(crate) const ZSTD_BLOCK_MAX: usize = 1 << 17;
pub(crate) const ZSTD_CHECKSUM_BYTES: usize = 4;
pub(crate) const ZSTD_BUFFER_BYTES: usize =
    ZSTD_BLOCK_MAX + ZSTD_BLOCK_HEADER + ZSTD_CHECKSUM_BYTES;
pub(crate) const ZIP_DIRECTORY: u32 = 16;
pub(crate) const ZIP_SENTINEL: u64 = u32::MAX as u64;
pub(crate) const ZIP_END_DISK: usize = 4;
pub(crate) const ZIP_END_CENTRAL_DISK: usize = 6;
pub(crate) const ZIP_END_DISK_ENTRIES: usize = 8;
pub(crate) const ZIP_END_ENTRIES: usize = 10;
pub(crate) const ZIP_END_CENTRAL_SIZE: usize = 12;
pub(crate) const ZIP_END_CENTRAL_OFFSET: usize = 16;
pub(crate) const ZIP_LOCATOR_DISK: usize = 4;
pub(crate) const ZIP_LOCATOR_OFFSET: usize = 8;
pub(crate) const ZIP_LOCATOR_DISKS: usize = 16;
pub(crate) const ZIP_LARGE_END_DISK: usize = 16;
pub(crate) const ZIP_LARGE_END_CENTRAL_DISK: usize = 20;
pub(crate) const ZIP_LARGE_END_DISK_ENTRIES: usize = 24;
pub(crate) const ZIP_LARGE_END_ENTRIES: usize = 32;
pub(crate) const ZIP_LARGE_END_CENTRAL_SIZE: usize = 40;
pub(crate) const ZIP_LARGE_END_CENTRAL_OFFSET: usize = 48;
pub(crate) const ZIP_CENTRAL_FLAGS: usize = 8;
pub(crate) const ZIP_CENTRAL_METHOD: usize = 10;
pub(crate) const ZIP_CENTRAL_TIME: usize = 12;
pub(crate) const ZIP_CENTRAL_DATE: usize = 14;
pub(crate) const ZIP_CENTRAL_CRC: usize = 16;
pub(crate) const ZIP_CENTRAL_COMPRESSED: usize = 20;
pub(crate) const ZIP_CENTRAL_SIZE: usize = 24;
pub(crate) const ZIP_CENTRAL_NAME: usize = 28;
pub(crate) const ZIP_CENTRAL_EXTRA: usize = 30;
pub(crate) const ZIP_CENTRAL_COMMENT: usize = 32;
pub(crate) const ZIP_CENTRAL_DISK: usize = 34;
pub(crate) const ZIP_CENTRAL_ATTRIBUTES: usize = 38;
pub(crate) const ZIP_CENTRAL_LOCAL: usize = 42;
pub(crate) const ZIP_LOCAL_FLAGS: usize = 6;
pub(crate) const ZIP_LOCAL_METHOD: usize = 8;
pub(crate) const ZIP_LOCAL_NAME: usize = 26;
pub(crate) const ZIP_LOCAL_EXTRA: usize = 28;
pub(crate) const ZIP_END_COMMENT: usize = 20;
pub(crate) const ZIP_EXTRA_HEADER: usize = 2 * size_of::<u16>();
pub(crate) const ZIP_EXTRA_PREFIX: usize = 1 + size_of::<u32>();
pub(crate) const ZIP_NAME_BYTES: usize = u16::MAX as usize;
pub(crate) const ASCII_LIMIT: u8 = 128;
pub(crate) const UTF8_BYTES: usize = 4;
pub(crate) const TAR_BLOCK: usize = 512;
pub(crate) const TAR_END: usize = TAR_BLOCK * 2;
pub(crate) const TAR_HEADER_NAME: &[u8] = b"entry";
pub(crate) const TAR_PAX_NAME: &[u8] = b"PaxHeader";
pub(crate) const TAR_MODE: core::ops::Range<usize> = 100..108;
pub(crate) const TAR_UID: core::ops::Range<usize> = 108..116;
pub(crate) const TAR_GID: core::ops::Range<usize> = 116..124;
pub(crate) const TAR_SIZE: core::ops::Range<usize> = 124..136;
pub(crate) const TAR_TIME: core::ops::Range<usize> = 136..148;
pub(crate) const TAR_CHECKSUM: core::ops::Range<usize> = 148..156;
pub(crate) const TAR_KIND: usize = 156;
pub(crate) const TAR_MAGIC: core::ops::Range<usize> = 257..265;
pub(crate) const TAR_MAGIC_BYTES: &[u8] = b"ustar\x0000";
pub(crate) const TAR_FILE_MODE: u64 = 0o644;
pub(crate) const TAR_DIRECTORY_MODE: u64 = 0o755;
pub(crate) const DECIMAL_BYTES: usize = 20;
pub(crate) const MONTH_DAYS: [u64; 12] =
    [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
pub(crate) const DECODE_HEADER: usize = size_of::<u32>();
pub(crate) const FLAG_HEADER_CRC: u8 = 2;
pub(crate) const FLAG_EXTRA: u8 = 4;
pub(crate) const FLAG_NAME: u8 = 8;
pub(crate) const FLAG_COMMENT: u8 = 16;
pub(crate) const FLAG_RESERVED: u8 = 224;
pub(crate) const CODE_BITS: usize = 15;
pub(crate) const LITERAL_SYMBOLS: usize = 288;
pub(crate) const DISTANCE_SYMBOLS: usize = 32;
pub(crate) const DYNAMIC_LITERAL_BASE: usize = 257;
pub(crate) const DYNAMIC_DISTANCE_BASE: usize = 1;
pub(crate) const DYNAMIC_CODE_BASE: usize = 4;
pub(crate) const DYNAMIC_HEADER_BITS: usize = 14;
pub(crate) const CODE_LENGTH_BITS: usize = 3;
pub(crate) const CODE_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
pub(crate) const REPEAT_BASE: [usize; 3] = [3, 3, 11];
pub(crate) const REPEAT_BITS: [usize; 3] = [2, 3, 7];
pub(crate) const STORED_BITS: usize = 16;
pub(crate) const END_SYMBOL: usize = 256;
pub(crate) const FIXED_LITERAL_END: usize = 256;
pub(crate) const FIXED_LENGTH_END: usize = 280;
pub(crate) const GZIP_HEADER: [u8; 10] = [31, 139, 8, 0, 0, 0, 0, 0, 0, 255];
pub(crate) const GZIP_TRAILER: usize = 8;
pub(crate) const CRC_POLYNOMIAL: u32 = 0xedb8_8320;
pub(crate) const BYTE_BITS: usize = 8;
pub(crate) const HASH_ENTRIES: usize = 4096;
pub(crate) const HASH_MULTIPLIER: usize = 251;
pub(crate) const WINDOW: usize = 32768;
pub(crate) const WINDOW64: usize = 65536;
pub(crate) const LENGTH64_BITS: usize = 16;
pub(crate) const DISTANCE64_BASE: [usize; 2] = [32769, 49153];
pub(crate) const DISTANCE64_BITS: usize = 14;
pub(crate) const MATCH_MIN: usize = 3;
pub(crate) const MATCH_MAX: usize = 258;
pub(crate) const END_CODE: usize = 0;
pub(crate) const END_BITS: usize = 7;
pub(crate) const LENGTH_SHORT_CODES: usize = 23;
pub(crate) const LENGTH_CODES: [usize; 29] = [
    64, 32, 96, 16, 80, 48, 112, 8, 72, 40, 104, 24, 88, 56, 120, 4, 68, 36,
    100, 20, 84, 52, 116, 3, 131, 67, 195, 35, 163,
];
pub(crate) const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
    67, 83, 99, 115, 131, 163, 195, 227, 258,
];
pub(crate) const LENGTH_BITS: [usize; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5,
    5, 5, 5, 0,
];
pub(crate) const DISTANCE_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513,
    769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
pub(crate) const DISTANCE_BITS: [usize; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10,
    11, 11, 12, 12, 13, 13,
];
pub(crate) const FIXED_SHORT_END: usize = 144;
pub(crate) const LITERAL_CODES: [usize; 256] = [
    12, 140, 76, 204, 44, 172, 108, 236, 28, 156, 92, 220, 60, 188, 124, 252,
    2, 130, 66, 194, 34, 162, 98, 226, 18, 146, 82, 210, 50, 178, 114, 242, 10,
    138, 74, 202, 42, 170, 106, 234, 26, 154, 90, 218, 58, 186, 122, 250, 6,
    134, 70, 198, 38, 166, 102, 230, 22, 150, 86, 214, 54, 182, 118, 246, 14,
    142, 78, 206, 46, 174, 110, 238, 30, 158, 94, 222, 62, 190, 126, 254, 1,
    129, 65, 193, 33, 161, 97, 225, 17, 145, 81, 209, 49, 177, 113, 241, 9,
    137, 73, 201, 41, 169, 105, 233, 25, 153, 89, 217, 57, 185, 121, 249, 5,
    133, 69, 197, 37, 165, 101, 229, 21, 149, 85, 213, 53, 181, 117, 245, 13,
    141, 77, 205, 45, 173, 109, 237, 29, 157, 93, 221, 61, 189, 125, 253, 19,
    275, 147, 403, 83, 339, 211, 467, 51, 307, 179, 435, 115, 371, 243, 499,
    11, 267, 139, 395, 75, 331, 203, 459, 43, 299, 171, 427, 107, 363, 235,
    491, 27, 283, 155, 411, 91, 347, 219, 475, 59, 315, 187, 443, 123, 379,
    251, 507, 7, 263, 135, 391, 71, 327, 199, 455, 39, 295, 167, 423, 103, 359,
    231, 487, 23, 279, 151, 407, 87, 343, 215, 471, 55, 311, 183, 439, 119,
    375, 247, 503, 15, 271, 143, 399, 79, 335, 207, 463, 47, 303, 175, 431,
    111, 367, 239, 495, 31, 287, 159, 415, 95, 351, 223, 479, 63, 319, 191,
    447, 127, 383, 255, 511,
];
pub(crate) const DISTANCE_CODES: [usize; 30] = [
    0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6, 22, 14, 30, 1, 17, 9, 25, 5,
    21, 13, 29, 3, 19, 11, 27, 7, 23,
];
pub(crate) const FIXED_DISTANCE_BITS: usize = 5;
pub(crate) const FINAL_FIXED_BLOCK: usize = 3;
pub(crate) const BLOCK_BITS: usize = 3;

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
pub(crate) const ZIP_CP437: [u32; 128] = [
    0xc7, 0xfc, 0xe9, 0xe2, 0xe4, 0xe0, 0xe5, 0xe7, 0xea, 0xeb, 0xe8, 0xef,
    0xee, 0xec, 0xc4, 0xc5, 0xc9, 0xe6, 0xc6, 0xf4, 0xf6, 0xf2, 0xfb, 0xf9,
    0xff, 0xd6, 0xdc, 0xa2, 0xa3, 0xa5, 0x20a7, 0x192, 0xe1, 0xed, 0xf3, 0xfa,
    0xf1, 0xd1, 0xaa, 0xba, 0xbf, 0x2310, 0xac, 0xbd, 0xbc, 0xa1, 0xab, 0xbb,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556, 0x2555,
    0x2563, 0x2551, 0x2557, 0x255d, 0x255c, 0x255b, 0x2510, 0x2514, 0x2534,
    0x252c, 0x251c, 0x2500, 0x253c, 0x255e, 0x255f, 0x255a, 0x2554, 0x2569,
    0x2566, 0x2560, 0x2550, 0x256c, 0x2567, 0x2568, 0x2564, 0x2565, 0x2559,
    0x2558, 0x2552, 0x2553, 0x256b, 0x256a, 0x2518, 0x250c, 0x2588, 0x2584,
    0x258c, 0x2590, 0x2580, 0x3b1, 0xdf, 0x393, 0x3c0, 0x3a3, 0x3c3, 0xb5,
    0x3c4, 0x3a6, 0x398, 0x3a9, 0x3b4, 0x221e, 0x3c6, 0x3b5, 0x2229, 0x2261,
    0xb1, 0x2265, 0x2264, 0x2320, 0x2321, 0xf7, 0x2248, 0xb0, 0x2219, 0xb7,
    0x221a, 0x207f, 0xb2, 0x25a0, 0xa0,
];

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
// bzip2 format randomization sequence; Julian Seward, libbzip2.
pub(crate) const BZIP_RANDOM: [u16; 512] = [
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863,
    491, 741, 242, 949, 214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472,
    419, 436, 278, 496, 867, 210, 399, 680, 480, 51, 878, 465, 811, 169, 869,
    675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807, 591, 733, 623,
    150, 238, 59, 379, 684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727,
    476, 693, 425, 174, 647, 73, 122, 335, 530, 442, 853, 695, 249, 445, 515,
    909, 545, 703, 919, 874, 474, 882, 500, 594, 612, 641, 801, 220, 162, 819,
    984, 589, 513, 495, 799, 161, 604, 958, 533, 221, 400, 386, 867, 600, 782,
    382, 596, 414, 171, 516, 375, 682, 485, 911, 276, 98, 553, 163, 354, 666,
    933, 424, 341, 533, 870, 227, 730, 475, 186, 263, 647, 537, 686, 600, 224,
    469, 68, 770, 919, 190, 373, 294, 822, 808, 206, 184, 943, 795, 384, 383,
    461, 404, 758, 839, 887, 715, 67, 618, 276, 204, 918, 873, 777, 604, 560,
    951, 160, 578, 722, 79, 804, 96, 409, 713, 940, 652, 934, 970, 447, 318,
    353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99, 820, 908,
    609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623, 680,
    81, 927, 626, 789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250,
    170, 774, 972, 275, 999, 639, 495, 78, 352, 126, 857, 956, 358, 619, 580,
    124, 737, 594, 701, 612, 669, 112, 134, 694, 363, 992, 809, 743, 168, 974,
    944, 375, 748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511,
    655, 814, 334, 249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228,
    433, 837, 553, 268, 926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493,
    403, 415, 394, 687, 700, 946, 670, 656, 610, 738, 392, 760, 799, 887, 653,
    978, 321, 576, 617, 626, 502, 894, 679, 243, 440, 680, 879, 194, 572, 640,
    724, 926, 56, 204, 700, 707, 151, 457, 449, 797, 195, 791, 558, 945, 679,
    297, 59, 87, 824, 713, 663, 412, 693, 342, 606, 134, 108, 571, 364, 631,
    212, 174, 643, 304, 329, 343, 97, 430, 751, 497, 314, 983, 374, 822, 928,
    140, 206, 73, 263, 980, 736, 876, 478, 430, 305, 170, 514, 364, 692, 829,
    82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827, 150, 790, 288, 923,
    804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524,
    462, 293, 465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758, 745, 193,
    768, 550, 608, 933, 378, 286, 215, 979, 792, 961, 61, 688, 793, 644, 986,
    403, 106, 366, 905, 644, 372, 567, 466, 434, 645, 210, 389, 550, 919, 135,
    780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713, 857,
    265, 203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364,
    936, 638,
];
