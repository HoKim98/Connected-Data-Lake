//! Every constant this crate defines.

/// The reflected Castagnoli polynomial of CRC32C.
pub const CRC32C_POLY: u32 = 0x82F6_3B78;
/// The CRC32C accumulator seed.
pub const CRC32C_SEED: u64 = 0xffff_ffff;
/// The alignment a `/dev/dax` device takes for mmap addresses.
pub const CXL_ALIGN: usize = 2 * 1024 * 1024;
/// The default floor on data slots after the control state.
pub const DEFAULT_POOL_MIN_CHUNKS: u64 = 8;
/// The default descriptor-ring entries.
pub const DEFAULT_RING_CAPACITY: u64 = 1024;
/// The default wall-clock bound, in milliseconds, for peer and capacity waits.
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
/// Round trips the default demo's `ping` sends.
pub const DEMO_COUNT: u64 = 1000;
/// Payload bytes of one round trip of the default demo.
pub const DEMO_PAYLOAD: u64 = 256;
/// Shared window of the default demo.
pub const DEMO_SIZE: &str = "8M";
/// FNV-1a (64-bit) offset basis.
pub const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a (64-bit) prime.
pub const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
/// The guest export the `init`, `ping` and `echo` roles enter.
pub const GUEST_EXPORT: &str = "share-window";
/// The native guest library the default demo builds, inside the release
/// directory of the Cargo target directory.
pub const GUEST_LIBRARY: &str = "libwasm_direct_example_cxl_guest.so";
/// The guest manifest the default demo builds, relative to the repository
/// root.
pub const GUEST_MANIFEST: &str = "examples/cxl/guest/Cargo.toml";
/// The shared header revision; it tells incompatible header layouts apart
/// before any shifted geometry field is consumed.
pub const LAYOUT_VERSION: u64 = 6;
/// `b"CXLPOOL4"`, published last (Release) once the dynamic layout and pool
/// are formatted.
pub const MAGIC: u64 = u64::from_le_bytes(*b"CXLPOOL4");
/// Role `echo` of the guest's `share_window` export.
pub const ROLE_ECHO: u64 = 2;
/// Role `init` of the guest's `share_window` export.
pub const ROLE_INIT: u64 = 0;
/// Role `ping` of the guest's `share_window` export.
pub const ROLE_PING: u64 = 1;
/// Terminal state of a producer that stopped before its end of stream.
pub const TERMINAL_ABORTED: u64 = 2;
/// Terminal state of a stream in flight.
pub const TERMINAL_RUNNING: u64 = 0;
/// Terminal state of a stream the producer completed.
pub const TERMINAL_SUCCESS: u64 = 1;
