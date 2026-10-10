//! Pieces the CXL experiment binaries share: the stream arms, the payload
//! folds, the result output, the exit path and the campaign machinery.

pub mod campaign;
pub mod consts;

use std::{
    fmt,
    fs::File,
    io::{self, Read, Write},
    os::fd::RawFd,
    path::Path,
    process::{self, ExitCode},
    str::FromStr,
};

use clap::ValueEnum;

use self::consts::{
    CRC32C_MASK, CRC32C_POLYNOMIAL, FNV32_OFFSET, FNV32_PRIME, FNV64_OFFSET,
    FNV64_PRIME, READ_BYTES,
};

/// Stream arm of the ePipe campaigns.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Arm {
    /// The guest WebAssembly ePipe pair over the shared region.
    Guest,
    /// The host-native pair over the shared region.
    Host,
    /// The shared staging window.
    Window,
    /// The pipe copy transport.
    Pipe,
    /// The loopback TCP copy transport.
    Tcp,
}

impl Arm {
    /// Answers the name the command line and the records spell.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Guest => "guest",
            Self::Host => "host",
            Self::Window => "window",
            Self::Pipe => "pipe",
            Self::Tcp => "tcp",
        }
    }
}

impl fmt::Display for Arm {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(self.as_str())
    }
}

impl FromStr for Arm {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "guest" => Ok(Self::Guest),
            "host" => Ok(Self::Host),
            "window" => Ok(Self::Window),
            "pipe" => Ok(Self::Pipe),
            "tcp" => Ok(Self::Tcp),
            _ => Err(format!(
                "unknown arm {value:?}; expected guest, host, window, pipe or tcp"
            )),
        }
    }
}

/// Payload fold every stream arm pays per byte.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum Fold {
    /// Byte-serial 64-bit FNV-1a.
    Fnv,
    /// CRC32C (Castagnoli), through SSE4.2 on a CPU that runs it.
    #[value(name = "crc32c")]
    Crc32c,
}

impl Fold {
    /// Answers the name the command line and the records spell.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fnv => "fnv",
            Self::Crc32c => "crc32c",
        }
    }

    /// Folds `bytes` into `state`.
    pub fn fold(self, state: u64, bytes: &[u8]) -> u64 {
        match self {
            Self::Fnv => fnv1a(state, bytes),
            Self::Crc32c => u64::from(crc32c(low_word(state), bytes)),
        }
    }

    /// Answers the fold of the empty stream.
    pub fn init(self) -> u64 {
        match self {
            Self::Fnv => FNV64_OFFSET,
            Self::Crc32c => u64::from(CRC32C_MASK),
        }
    }

    /// Folds everything `reader` yields.
    pub fn read(self, mut reader: impl Read) -> io::Result<u64> {
        let mut state = self.init();
        let mut buffer = vec![0; READ_BYTES];
        loop {
            match reader.read(&mut buffer)? {
                0 => return Ok(state),
                count => state = self.fold(state, &buffer[..count]),
            }
        }
    }
}

impl fmt::Display for Fold {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(self.as_str())
    }
}

impl FromStr for Fold {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "fnv" => Ok(Self::Fnv),
            "crc32c" => Ok(Self::Crc32c),
            _ => Err(format!("unknown fold {value:?}; expected fnv or crc32c")),
        }
    }
}

/// Answers the canonical decimal `text` spells: digits alone, with a single
/// zero as the one spelling that opens with `0`.
pub fn canonical_u64(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    (digits && (text == "0" || !text.starts_with('0')))
        .then(|| text.parse().ok())
        .flatten()
}

/// Answers CRC32C (Castagnoli) of `bytes` continued from `crc`.
pub fn crc32c(crc: u32, bytes: &[u8]) -> u32 {
    cfg_select! {
        target_arch = "x86_64" => {
            if ::std::arch::is_x86_feature_detected!("sse4.2") {
                // SAFETY: the CPU runs SSE4.2.
                unsafe { crc32c_sse42(crc, bytes) }
            } else {
                crc32c_bitwise(crc, bytes)
            }
        }
        _ => crc32c_bitwise(crc, bytes),
    }
}

/// Answers CRC32C of `bytes` one reflected bit at a time.
fn crc32c_bitwise(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (CRC32C_POLYNOMIAL & (crc & 1).wrapping_neg());
        }
    }
    crc
}

/// Answers CRC32C of `bytes` through the SSE4.2 `crc32` instruction.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
fn crc32c_sse42(crc: u32, bytes: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};

    let (words, rest) = bytes.as_chunks::<8>();
    let mut wide = u64::from(crc);
    for word in words {
        wide = _mm_crc32_u64(wide, u64::from_le_bytes(*word));
    }
    let mut crc = low_word(wide);
    for &byte in rest {
        crc = _mm_crc32_u8(crc, byte);
    }
    crc
}

/// Logs `message` through tracing and ends the process with status 2.
pub fn die(message: impl fmt::Display) -> ! {
    ::wasm_direct_core::tracing::error!("{message}");
    process::exit(2)
}

/// Runs `body` and answers its exit code, with a failed run logged through
/// tracing.
pub fn execute(body: impl FnOnce() -> io::Result<()>) -> ExitCode {
    match body() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            ::wasm_direct_core::tracing::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// Answers 64-bit FNV-1a of `bytes` continued from `state`.
pub fn fnv1a(state: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(state, |state, &byte| {
        (state ^ u64::from(byte)).wrapping_mul(FNV64_PRIME)
    })
}

/// Answers 32-bit FNV-1a of `bytes`.
pub fn fnv1a32(bytes: &[u8]) -> u32 {
    bytes.iter().fold(FNV32_OFFSET, |state, &byte| {
        (state ^ u32::from(byte)).wrapping_mul(FNV32_PRIME)
    })
}

/// Answers the inherited listening descriptor `text` names: a canonical
/// decimal above standard error.
pub fn inherited_fd(text: &str) -> Result<RawFd, String> {
    canonical_u64(text)
        .and_then(|fd| RawFd::try_from(fd).ok())
        .filter(|fd| *fd > ::libc::STDERR_FILENO)
        .ok_or_else(|| "takes a canonical inherited FD greater than 2".into())
}

/// Answers the low 32 bits of `value`.
pub fn low_word(value: u64) -> u32 {
    let [a, b, c, d, ..] = value.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

/// Appends the line `line` to the file `path` names, creating the file, or
/// logs it when `path` is absent.
pub fn emit(path: Option<&Path>, line: fmt::Arguments<'_>) -> io::Result<()> {
    match path {
        Some(path) => {
            let mut file =
                File::options().append(true).create(true).open(path)?;
            writeln!(file, "{line}")
        }
        None => {
            ::wasm_direct_core::tracing::info!("{line}");
            Ok(())
        }
    }
}

/// Fills `bytes` with the pattern of message `sequence` and answers its
/// 32-bit FNV-1a fold, folded while the pattern lands.
pub fn pattern(sequence: u64, bytes: &mut [u8]) -> u32 {
    let mut state = FNV32_OFFSET;
    for (byte, value) in bytes.iter_mut().zip(sequence..) {
        let [low, ..] = value.to_le_bytes();
        *byte = low;
        state = (state ^ u32::from(low)).wrapping_mul(FNV32_PRIME);
    }
    state
}

/// Answers the run tag `text` names: a canonical nonzero decimal.
pub fn run_tag(text: &str) -> Result<u64, String> {
    canonical_u64(text)
        .filter(|tag| *tag != 0)
        .ok_or_else(|| "takes a canonical nonzero u64".into())
}
