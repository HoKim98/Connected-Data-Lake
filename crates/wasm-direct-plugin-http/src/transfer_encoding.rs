use std::io;

use wasm_direct_async_runtime::future::DynSendFuture;
use wasm_direct_plugin_sdk::{
    fs::file::{DynFile, DynFileState, FileState},
    utils::dma_len,
};

const HEADER_SIZE: u64 = 1 << 16; // 65536

#[derive(Debug, Default)]
pub struct FileFilter {}

impl ::wasm_direct_plugin_sdk::fs::filter::FileFilter for FileFilter {
    fn splice<'a, 'b, 'c>(
        &'a mut self,
        src: &'b mut DynFileState,
        dst: &'c mut DynFile,
        count: u64,
    ) -> DynSendFuture<'a, io::Result<u64>>
    where
        'b: 'a,
        'c: 'a,
    {
        Box::pin(async move {
            let mut total = 0;
            let mut total_headers = 0;
            'main: while let Some(remaining) = count.checked_sub(total + total_headers) {
                // Do nothing if sent all
                if remaining == 0 {
                    break 'main;
                }

                // Parse the chunk size
                // TODO: Bypass src buffer
                let chunk_size = 'prefix: loop {
                    let mut cursor = src.borrow_buf();
                    let buf = cursor.as_ref();
                    match ::httparse::parse_chunk_size(buf) {
                        Ok(::httparse::Status::Complete((_, 0))) => {
                            // Consume the remaining buffer
                            let count = remaining.saturating_sub(dma_len(buf.len()));
                            let nonblock = false;
                            src.read(count, nonblock).await?;
                            src.skip(remaining);
                            debug_assert_eq!(src.remaining().unwrap_or(0), 0);
                            break 'main; // Done
                        }
                        Ok(::httparse::Status::Complete((offset, len))) => {
                            let offset = dma_len(offset);
                            total_headers += offset;
                            cursor.skip(offset);
                            break 'prefix len.min(remaining.saturating_sub(offset));
                        }
                        Ok(::httparse::Status::Partial) => {
                            // Fill in the buffer
                            let count = remaining.min(HEADER_SIZE);
                            let nonblock = false;
                            let recv = src.read(count, nonblock).await?;
                            if recv == 0 {
                                let kind = io::ErrorKind::UnexpectedEof;
                                let error = "Invalid chunk";
                                return Err(io::Error::new(kind, error));
                            }
                        }
                        Err(::httparse::InvalidChunkSize) => {
                            let kind = io::ErrorKind::InvalidData;
                            let error = "Invalid chunk size";
                            return Err(io::Error::new(kind, error));
                        }
                    }
                };

                // Send the buffered data
                // TODO: Bypass src buffer
                let chunk_size = {
                    let sent = {
                        let buf = src.take_buf(chunk_size);
                        dst.write(buf.as_ref()).await?
                    };
                    total += sent;

                    // Skip if sent all
                    if sent == 0 {
                        break 'main;
                    }
                    chunk_size.checked_sub(sent)
                };

                // Send the remaining chunk
                // NOTE: The src buffer is clean
                if let Some(chunk_size) = chunk_size {
                    let sent = match dst.filter() {
                        // TODO: To be implemented
                        Some(_) => todo!(),
                        None => src.splice(dst.state(), chunk_size).await?,
                    };
                    if sent == 0 {
                        break 'main;
                    }
                    total += sent;
                }

                // Parse the chunk trailing
                let remaining = count - total - total_headers;
                'suffix: loop {
                    // Fill in the buffer
                    let mut cursor = src.borrow_buf();
                    let buf = cursor.as_ref();
                    if buf.len() < 2 {
                        let count = remaining.min(HEADER_SIZE);
                        let nonblock = false;
                        let recv = src.read(count, nonblock).await?;
                        match recv {
                            0 => {
                                let kind = io::ErrorKind::UnexpectedEof;
                                let error = "Missing chunk trailing";
                                return Err(io::Error::new(kind, error));
                            }
                            1.. => continue 'suffix,
                        }
                    }

                    // Validate the trailing code
                    const PATTERN: &[u8; 2] = b"\r\n";
                    if !buf.starts_with(PATTERN) {
                        let kind = io::ErrorKind::InvalidData;
                        let error = "Invalid chunk trailing";
                        return Err(io::Error::new(kind, error));
                    }

                    // Pass the trailing code
                    let count = dma_len(PATTERN.len());
                    cursor.skip(count);
                    total_headers += count;
                    break 'suffix;
                }
            }
            Ok(total)
        })
    }
}
