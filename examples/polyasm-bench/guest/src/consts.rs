//! Every constant and every read-only table this crate defines.

use core::time::Duration;

use crate::kernels;

/// The namespace every measured work is published under.
pub const NAMESPACE: &str = "yield";

/// The byte every copy work reads.
pub const FILL: u8 = 42;

/// The 8-byte block the smallest copy works read.
pub const COPY_8: [u8; 8] = [FILL; 8];

/// The 64-byte block, one cache line, the middle copy works read.
pub const COPY_64: [u8; 64] = [FILL; 64];

/// The 4-KiB block, one page, the largest copy works read.
pub const COPY_4_KIB: [u8; 4_096] = [FILL; 4_096];

/// How many times a `-1000-x` work repeats its single step.
pub const REPEAT: usize = 1_000;

/// How long the host-yield work sleeps on the host clock.
pub const HOST_SLEEP: Duration = Duration::from_nanos(1);

/// The pattern both regex works compile.
pub const PATTERN: &str = "polytime";

/// The line the regex haystack repeats.
pub const HAYSTACK_LINE: &[u8] =
    b"polytime places every record; polyasm names the work it runs.\n";

/// The bytes the regex haystack spans.
pub const HAYSTACK_BYTES: usize = 16_384;

/// The text the second regex work searches for every match.
pub static HAYSTACK: [u8; HAYSTACK_BYTES] = kernels::repeat(HAYSTACK_LINE);

/// The file the ePipe copy reads, relative to the benchmarker's working
/// directory.
pub const SOURCE: &str = "polyasm-bench.src";

/// The file the ePipe copy writes, relative to the benchmarker's working
/// directory.
pub const SINK: &str = "polyasm-bench.sink";

/// The ePipe command the second ePipe work evaluates: [`SOURCE`] copied into
/// [`SINK`] in 256-KiB chunks.
pub const COPY_PIPELINE: &str = "filesrc path=polyasm-bench.src \
                                 chunk-size=256KiB ! filesink \
                                 path=polyasm-bench.sink";

/// The bytes the CRC-32 input spans.
pub const CRC_BYTES: usize = 65_536;

/// The prefix the short CRC-32 work reads.
pub const CRC_SHORT: usize = 256;

/// The bytes the CRC-32 works read.
pub static CRC_INPUT: [u8; CRC_BYTES] = kernels::crc_input();

/// The reflected CRC-32/ISO-HDLC polynomial.
pub const CRC_POLYNOMIAL: u32 = 0xedb8_8320;

/// The lookup table the CRC-32 kernel reads, one entry per byte value.
pub static CRC_TABLE: [u32; 256] = kernels::crc_table();

/// The elements every dot product and gather spans.
pub const ELEMENTS: usize = 4_096;

/// The period of the dot product's left operand.
pub const DOT_LEFT_PERIOD: f64 = 17.0;

/// The period of the dot product's right operand.
pub const DOT_RIGHT_PERIOD: f64 = 13.0;

/// The left operand of the dot product: `i mod 17`.
pub static DOT_LEFT: [f64; ELEMENTS] = kernels::periodic(DOT_LEFT_PERIOD);

/// The right operand of the dot product: `i mod 13`.
pub static DOT_RIGHT: [f64; ELEMENTS] = kernels::periodic(DOT_RIGHT_PERIOD);

/// The elements the gather spans, as the index type counts them.
pub const GATHER_ELEMENTS: u32 = 4_096;

/// The multiplier of the gather values.
pub const GATHER_MULTIPLIER: u32 = 0x9e37_79b9;

/// The offset of the gather values.
pub const GATHER_OFFSET: u32 = 0x7f4a_7c15;

/// The odd stride that permutes the gather indices.
pub const GATHER_STRIDE: u32 = 2_053;

/// The start of the gather index walk.
pub const GATHER_START: u32 = 17;

/// The values the gather reads.
pub static GATHER_VALUES: [u32; ELEMENTS] = kernels::gather_values();

/// The permutation the gather reads its values in.
pub static GATHER_INDICES: [u32; ELEMENTS] = kernels::gather_indices();
