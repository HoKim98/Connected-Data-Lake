pub(super) mod http;

use std::{fmt, io, pin::Pin};

use crate::core::filesystem::{DynFile, file::DynFileState};

pub(super) type DynFileFilter = Box<dyn FileFilter>;

pub(super) trait FileFilter
where
    Self: fmt::Debug + Send,
{
    /// Fill the buffer up to the specified length.
    ///
    fn read<'a, 'b>(
        &'a mut self,
        file: &'b mut DynFileState,
        count: u64,
        nonblock: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
    {
        Box::pin(async move { file.read(count, nonblock).await })
    }

    /// Copy a file to the destination of a specified length.
    /// Flush the buffer ahead if exists.
    ///
    fn splice<'a, 'b, 'c>(
        &'a mut self,
        src: &'b mut DynFileState,
        dst: &'c mut DynFile,
        count: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
        'c: 'a,
    {
        Box::pin(async move {
            let mut total = 0;
            while let Some(remaining) = count.checked_sub(total) {
                // Do nothing if sent all
                if remaining == 0 {
                    break;
                }

                // TODO: Add support for chunk pooling (ring buffer), draining and recycling
                // Read
                let nonblock = true;
                let recv = self.read(src, remaining, nonblock).await?;
                if recv == 0 {
                    break;
                }

                // Write
                let chunk = src.take_buf(recv);
                let sent = dst.write(chunk.as_ref()).await?;
                if sent == 0 {
                    break;
                }
                total += sent;
            }
            Ok(total)
        })
    }

    /// Write the given data directly.
    ///
    fn write<'a, 'b, 'c>(
        &'a mut self,
        file: &'b mut DynFileState,
        src: &'c [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
        'c: 'a,
    {
        Box::pin(async move { file.write(src).await })
    }
}
