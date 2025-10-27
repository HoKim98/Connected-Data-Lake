use std::io;

use wasm_direct_plugin_sdk::{fs::filter::FileFilterState, utils::dma_len};

const HEADER_SIZE_MIN: u64 = 84; // 0;chunk-signature=<hash+base64:64>\r\n

const TRAILING: &[u8; 2] = b"\r\n";
const TRAILING_SIZE: u64 = dma_len(TRAILING.len());

#[derive(Debug, Default)]
pub struct TransferEncodingFilter {
    has_trailing: bool,
}

impl ::wasm_direct_plugin_sdk::fs::filter::FileFilter for TransferEncodingFilter {
    fn forward<'a, 'b>(&'a mut self, mut buf: &'b [u8]) -> io::Result<FileFilterState>
    where
        'b: 'a,
    {
        let skipped;

        // Validate the trailing code
        let len = dma_len(buf.len());
        if self.has_trailing {
            if len < TRAILING_SIZE {
                let min = const { TRAILING_SIZE + HEADER_SIZE_MIN + TRAILING_SIZE } - len;
                return Ok(FileFilterState::more(min));
            } else if !buf.starts_with(TRAILING) {
                let kind = io::ErrorKind::InvalidData;
                let error = "Invalid transfer-encoding chunk trailing";
                return Err(io::Error::new(kind, error));
            } else {
                buf = &buf[TRAILING.len()..];
                skipped = TRAILING.len();
            }
        } else {
            skipped = 0;
        }

        // Download the chunk
        if buf.is_empty() {
            const MIN: u64 = HEADER_SIZE_MIN + TRAILING_SIZE;
            return Ok(FileFilterState::more(MIN));
        }

        // Parse the chunk
        match ::httparse::parse_chunk_size(buf) {
            Ok(::httparse::Status::Complete((_, 0))) => {
                self.has_trailing = true;
                const REMAINING: u64 = 0;
                Ok(FileFilterState::done(REMAINING))
            }
            Ok(::httparse::Status::Complete((offset, len))) => {
                self.has_trailing = true;
                let start = dma_len(skipped.saturating_add(offset));
                let end = start.saturating_add(len);
                Ok(FileFilterState::range(start, end))
            }
            Ok(::httparse::Status::Partial) => {
                let min = (dma_len(skipped) + const { HEADER_SIZE_MIN + TRAILING_SIZE })
                    .saturating_sub(len)
                    .max(const { TRAILING_SIZE + 1 });
                Ok(FileFilterState::more(min))
            }
            Err(::httparse::InvalidChunkSize) => {
                let kind = io::ErrorKind::InvalidData;
                let error = "Invalid chunk size";
                Err(io::Error::new(kind, error))
            }
        }
    }
}
