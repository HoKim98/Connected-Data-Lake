//! Streaming ERROR filter.

#![cfg_attr(not(feature = "std"), no_std)]
#![feature(type_alias_impl_trait)]

extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};

use wasm_direct_core::primitive::U64Primitive;

use self::consts::MAX_LINE_BYTES;

mod cnv1;
mod consts;

/// Result of a filter step, failing with a message.
type AppResult<T> = Result<T, String>;

/// Keeps the bytes of a record until its line feed arrives.
struct LineFilter {
    /// Bytes of the record in progress.
    pending: Vec<u8>,
}

impl LineFilter {
    /// Starts with an empty pending record.
    fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    /// Adds `bytes` and emits every completed record containing `ERROR`.
    fn push(
        &mut self,
        bytes: &[u8],
        mut emit: impl FnMut(&[u8]) -> AppResult<()>,
    ) -> AppResult<()> {
        self.pending.extend_from_slice(bytes);
        if self.pending.len() > MAX_LINE_BYTES && !self.pending.contains(&b'\n')
        {
            return Err(format!("line exceeds {MAX_LINE_BYTES} bytes"));
        }
        let mut consumed = 0usize;
        for (index, byte) in self.pending.iter().enumerate() {
            if *byte == b'\n' {
                let line = &self.pending[consumed..=index];
                if line.len() > MAX_LINE_BYTES {
                    return Err(format!(
                        "completed line exceeds {MAX_LINE_BYTES} bytes"
                    ));
                }
                if contains_literal(line, b"ERROR") {
                    emit(line)?;
                }
                consumed = index + 1;
            }
        }
        if consumed > 0 {
            self.pending.drain(..consumed);
        }
        if self.pending.len() > MAX_LINE_BYTES {
            return Err(format!("line exceeds {MAX_LINE_BYTES} bytes"));
        }
        Ok(())
    }

    /// Emits the last record, closed by the end of the input, when it
    /// contains `ERROR`.
    fn finish(
        mut self,
        mut emit: impl FnMut(&[u8]) -> AppResult<()>,
    ) -> AppResult<()> {
        if !self.pending.is_empty() && contains_literal(&self.pending, b"ERROR")
        {
            emit(&self.pending)?;
        }
        self.pending.clear();
        Ok(())
    }
}

/// Answers whether `haystack` contains `needle`.
fn contains_literal(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Copies every record of `input` containing `ERROR` to `output`, reading
/// `chunk` bytes at a time, and answers the bytes it copied.
pub fn filter(
    input: &[u8],
    output: &mut Vec<u8>,
    chunk: usize,
) -> AppResult<u64> {
    if !(1..=1048576).contains(&chunk) {
        return Err("chunk size must be 1..1048576".into());
    }
    let mut filter = LineFilter::new();
    let mut copied = 0u64;
    let mut emit = |line: &[u8]| {
        copied += line.len().to_u64();
        output.extend_from_slice(line);
        Ok(())
    };
    for piece in input.chunks(chunk) {
        filter.push(piece, &mut emit)?;
    }
    filter.finish(&mut emit)?;
    Ok(copied)
}

/// Reads the allowed CNV1 blocks into guest memory and returns selected lines.
/// Source metadata is [lba, blocks, logical bytes, nsid, first ID, chunk].
#[wasm_direct_core::export(namespace = "converged-case", name = "filter")]
pub async fn filter_socket(
    namespace_fd: i32,
    result_fd: i32,
    source: u32,
) -> wasm_direct_core::result::Result<u32> {
    use wasm_direct_core::error::{ErrorKind, bail};

    // SAFETY: The runner allocates this metadata in the guest and retains the
    // instance and both descriptors through all socket completions.
    let [lba, blocks, input_bytes, nsid, first_id, chunk] =
        unsafe { *(source as *const [u64; 6]) };
    let convert =
        |value| u32::try_from(value).map_err(|_| ErrorKind::InvalidInput);
    let (blocks, input_bytes, nsid, first_id, chunk) = (
        convert(blocks)?,
        convert(input_bytes)?,
        convert(nsid)?,
        convert(first_id)?,
        convert(chunk)?,
    );
    let length = blocks.checked_mul(4096).ok_or(ErrorKind::InvalidInput)?;
    let requests = blocks.div_ceil(16);
    if !(1..=1048576).contains(&chunk)
        || input_bytes > length
        || input_bytes.div_ceil(4096) != blocks
        || nsid == 0
        || first_id == 0
        || lba.checked_add(u64::from(blocks)).is_none()
        || first_id.checked_add(requests).is_none()
    {
        bail!(InvalidInput, "log source range exceeds supported bounds");
    }
    let mut input = vec![0; length as usize];
    let last_id =
        cnv1::read(namespace_fd, nsid, lba, first_id, &mut input).await?;
    let mut ready = [0; 20];
    ready[..4].copy_from_slice(b"CINP");
    ready[4..8].copy_from_slice(&input_bytes.to_le_bytes());
    ready[8..16].copy_from_slice(&u64::from(length).to_le_bytes());
    ready[16..20].copy_from_slice(&last_id.to_le_bytes());
    cnv1::send(result_fd, &ready).await?;
    let mut output = Vec::new();
    let copied =
        filter(&input[..input_bytes as usize], &mut output, chunk as usize)
            .map_err(|_| ErrorKind::InvalidData)?;
    cnv1::send(result_fd, &output).await?;
    u32::try_from(copied).map_err(|_| ErrorKind::InvalidData.into())
}
