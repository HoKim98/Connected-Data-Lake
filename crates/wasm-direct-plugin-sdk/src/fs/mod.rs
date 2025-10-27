pub mod filter;

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{fmt, mem, ops::RangeInclusive, pin::Pin};
use std::{borrow::Cow, io};
use utils::{dma_len, host_len};

pub use wasm_direct_async_runtime::fs::{DirEntry, FileMetadata, FileOptions};
use wasm_direct_async_runtime::{buf::BufDyn, fd, fs, ops};
pub use wasm_direct_bindgen_abi_wasmtime::bindings::core::filesystem::{
    EntryOptions, FileEntry, Metadata, RemoveOptions,
};

use crate::fs::filter::FileFilter;

pub type BoxedFile<B> = Box<dyn File<B, External = ()>>;

pub fn convert_metadata(key: String, metadata: &fs::FileMetadata) -> Metadata {
    Metadata {
        etag: None,
        key,
        last_modified: metadata.mtime.timestamp_nanos_opt(),
        mode: metadata.mode,
        size: metadata.size,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum FileKind<T = ()> {
    /// A memory space
    Buffer,
    /// An external file
    External {
        /// The external file's inner state
        data: T,
    },
    /// A native file
    File {
        /// The file key, either a path or an unique key
        key: String,
    },
    /// A UNIX pipe
    Pipe,
    /// A network socket
    Socket,
}

#[derive(Debug)]
pub struct FileMode {
    read: bool,
    write: bool,
}

impl FileMode {
    #[inline]
    pub const fn bidirect() -> Self {
        Self {
            read: true,
            write: true,
        }
    }

    #[inline]
    pub const fn read_only() -> Self {
        Self {
            read: true,
            write: false,
        }
    }

    #[inline]
    pub const fn write_only() -> Self {
        Self {
            read: false,
            write: true,
        }
    }

    #[inline]
    pub const fn readable(&self) -> bool {
        self.read
    }

    #[inline]
    pub const fn writable(&self) -> bool {
        self.write
    }
}
/// An owned buffer.
///
#[must_use = "use `skip` instead"]
pub struct OwnedBuf<'a, B>
where
    B: BufDyn,
{
    buf: &'a mut B,
    start: usize,
    end: usize,
}

impl<B> AsRef<[u8]> for OwnedBuf<'_, B>
where
    B: BufDyn,
{
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.buf.as_slice()[self.start..self.end]
    }
}

impl<B> Drop for OwnedBuf<'_, B>
where
    B: BufDyn,
{
    #[inline]
    fn drop(&mut self) {
        if self.buf.len() == self.end {
            self.buf.clear()
        }
    }
}

pub trait FileState: fmt::Debug + Send + Sync {
    type External;

    /// Increase the file cursor offset.
    ///
    #[inline]
    fn add_offset(&mut self, count: u64) {
        let new_offset = self.offset().saturating_add(count);

        // Also increase the file size
        let new_offset = if self.mode().writable() {
            self.set_len_unchecked(new_offset);
            new_offset
        } else {
            new_offset.min(self.len_opt().unwrap_or(u64::MAX))
        };
        self.set_offset_unchecked(new_offset)
    }

    /// Return `true` if the file does NOT use kernel page buffers.
    #[inline]
    fn direct(&self) -> bool {
        false
    }

    /// Return the inner [fd::AnyFd] if exists.
    ///
    #[inline]
    fn fd(&self) -> Option<fd::AnyFd> {
        None
    }

    /// Return the file's total size if exists.
    ///
    #[inline]
    fn len_opt(&self) -> Option<u64> {
        self.metadata().map(|metadata| metadata.size)
    }

    /// Return the file's [FileKind].
    ///
    fn kind(&self) -> &FileKind<Self::External>;

    /// Return the file's [Metadata] if exists.
    ///
    #[inline]
    fn metadata(&self) -> Option<Cow<'_, Metadata>> {
        None
    }

    /// Retuen the file's [FileMode].
    fn mode(&self) -> &FileMode;

    /// Return the current file cursor position.
    ///
    fn offset(&self) -> u64;

    /// Specify the file size.
    ///
    /// # Safety
    /// It **cannot** trancate the size.
    ///
    fn set_len_unchecked(&mut self, len: u64);

    /// Change the cursor position **ignoring** the current cursor.
    ///
    /// # Safety
    /// It **does NOT** validate the value.
    ///
    fn set_offset_unchecked(&mut self, pos: u64);

    /// Increase the cursor pointer with the given count, **ignoring the current cursor**.
    ///
    /// # Safety
    /// It **does NOT** validate the value.
    ///
    #[inline]
    fn skip_unchecked(&mut self, count: u64) {
        let new_offset = self.offset().saturating_add(count);
        self.set_offset_unchecked(new_offset)
    }
}

pub trait BufFile<B>: FileState
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    /// Return the filled buffer.
    ///
    #[inline]
    fn buf<'a>(&'a self) -> &'a [u8]
    where
        B: 'a,
    {
        let pos = host_len(self.buf_pos());
        &self.buf_raw().as_slice()[pos..]
    }

    /// Return the raw mutable filled buffer **ignoring** the cursor.
    ///
    fn buf_mut_raw(&mut self) -> &mut B;

    /// Return the buffer's size.
    ///
    #[inline]
    fn buf_len(&self) -> u64 {
        dma_len(self.buf_raw().len())
    }

    /// Return the raw buffer's cursor position.
    ///
    fn buf_pos(&self) -> u64;

    /// Return the raw filled buffer **ignoring** the cursor.
    ///
    fn buf_raw(&self) -> &B;

    /// Return the buffer's remaining size.
    ///
    #[inline]
    fn buf_remaining(&self) -> u64 {
        self.buf_len().saturating_sub(self.buf_pos())
    }

    /// Return `true` if the file is empty.
    ///
    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return the file's total size.
    ///
    fn len(&self) -> u64 {
        self.len_opt()
            .unwrap_or_else(|| self.offset().saturating_add(self.buf_len()))
    }

    /// Return the current file's cursor position.
    ///
    #[inline]
    fn pos(&self) -> u64 {
        self.offset().saturating_add(self.buf_pos())
    }

    /// Return the remaining size.
    ///
    #[inline]
    fn remaining(&self) -> Option<u64> {
        match self.kind() {
            FileKind::Buffer => Some(self.buf_remaining()),
            FileKind::External { .. }
            | FileKind::File { .. }
            | FileKind::Pipe
            | FileKind::Socket => self.len_opt().map(|len| len - self.pos()),
        }
    }

    /// Change the buffer cursor position **ignoring** the current cursor.
    ///
    /// # Safety
    /// It **does NOT** validate the value.
    ///
    fn set_buf_pos_unchecked(&mut self, pos: u64);

    /// Increase the cursor pointer with the given count.
    ///
    fn skip(&mut self, count: u64) {
        // Calculate the remaining buffer size
        let len = self.buf_len();
        let pos = self.buf_pos();

        // Seek
        let new_pos = pos.saturating_add(count).min(len);

        // Flush the buffer
        if new_pos == len {
            self.buf_mut_raw().clear();
            self.set_buf_pos_unchecked(0);
            self.skip_unchecked(len)
        } else {
            self.set_buf_pos_unchecked(new_pos)
        }
    }

    /// Consume the remaining buffer.
    ///
    fn take_buf<'a>(&'a mut self, count: u64) -> OwnedBuf<'a, B>
    where
        B: 'a,
    {
        // Calculate the remaining buffer size
        let len = self.buf_len();
        let pos = self.buf_pos();

        // Seek
        let new_pos = pos.saturating_add(count).min(len);

        // Increase the offset if whole buffer is used
        if new_pos == len {
            self.set_buf_pos_unchecked(0);
            self.add_offset(pos);
            // NOTE: Do not clear the buffer, `OwnedBuf::drop` will do it
        } else {
            self.set_buf_pos_unchecked(new_pos);
        }

        // Take the remaining buffer
        OwnedBuf {
            buf: self.buf_mut_raw(),
            start: host_len(pos),
            end: host_len(new_pos),
        }
    }

    /// Write the given data into the buffer.
    ///
    fn write_buffer(&mut self, src: &[u8]) -> u64 {
        let buf = self.buf_mut_raw();
        buf.extend_from_slice(src);
        dma_len(src.len())
    }
}

pub trait File<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
    Self: BufFile<B>,
{
    /// Create a new [File] with given bytes.
    ///
    fn from_bytes(bytes: B, mode: FileMode) -> Self
    where
        Self: Sized,
    {
        let _ = (bytes, mode);
        unimplemented!("bytes is not support for this filesystem")
    }

    /// Create a new [File] with given native [fs::File].
    ///
    fn from_file<T>(data: fs::File<T>, key: String, direct: bool, mode: FileMode) -> Self
    where
        Self: Sized,
        T: fd::IntoAnyFd,
    {
        let _ = (data, key, direct, mode);
        unimplemented!("file fd is not support for this filesystem")
    }

    /// Create a new [File] with given persistent [fd::AnyFd].
    ///
    fn from_pipe_persistent(fd: fd::AnyFd, mode: FileMode) -> Self
    where
        Self: Sized,
    {
        let _ = (fd, mode);
        unimplemented!("persistent fd is not support for this filesystem")
    }

    /// Create a new [File] with given socket [fd::AnyFd].
    ///
    fn from_pipe_socket(fd: fd::AnyFd, mode: FileMode) -> Self
    where
        Self: Sized,
    {
        let _ = (fd, mode);
        unimplemented!("socket fd is not support for this filesystem")
    }

    /// Flush the remaining buffer.
    ///
    fn flush<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            // Do nothing if the file is not writable
            if !self.mode().writable() {
                return Ok(());
            }

            // Do nothing if the buffer is empty
            let src = self.buf();
            if src.is_empty() {
                return Ok(());
            }
            let len = dma_len(src.len());

            // Delegate the function
            if matches!(self.kind(), FileKind::External { .. }) {
                return self.flush_external().await;
            }

            // Do nothing if the fd is not opened.
            let fd = match self.fd() {
                Some(fd) => fd,
                None => return Ok(()),
            };

            if self.direct() {
                // Validate the buffer alignment
                debug_assert!(fs::is_page_size(self.buf_pos()));

                // Fill in the tail buffer chunk with dummy data
                {
                    let mid = fs::page_size(len);
                    let diff = len - mid;
                    if diff > 0 {
                        let remaining = host_len(fs::PAGE_SIZE - diff);
                        self.buf_mut_raw().reserve_assumed(remaining);
                    }
                }

                // Get chunks
                let src = self.buf();
                let src_len = dma_len(src.len());
                debug_assert!(fs::is_page_size(src_len));

                // Consume the remaining chunks (should be atomic)
                let sent = self.write_direct(src).await?;
                if sent != src_len {
                    let kind = io::ErrorKind::InvalidData;
                    let error =
                        format!("Cannot flush the file: expected {src_len} but sent {sent}");
                    return Err(From::from(io::Error::new(kind, error)));
                }

                // Drop the dummy data of the last chunk
                {
                    // Get file size
                    let new_len = self.offset() + len;

                    // Truncate the size
                    match self.kind() {
                        FileKind::Buffer | FileKind::External { .. } => unreachable!(),
                        FileKind::File { .. } => ops::ftruncate(fd, new_len).await?,
                        FileKind::Pipe | FileKind::Socket => unreachable!(),
                    }
                }

                // Update the cursor
                self.buf_mut_raw().clear();
                self.set_buf_pos_unchecked(0);
                self.add_offset(sent);
                Ok(())
            } else {
                // Consume the remaining buffer
                let sent = self.write_direct(src).await?;

                // Update the cursor
                if sent == len {
                    self.buf_mut_raw().clear();
                    self.set_buf_pos_unchecked(0);
                } else {
                    self.set_buf_pos_unchecked(self.buf_pos().saturating_add(sent));
                }
                self.add_offset(sent);
                Ok(())
            }
        })
    }

    /// Flush the remaining buffer into the external file.
    ///
    fn flush_external<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            // Do nothing if the buffer is empty
            let src = self.buf();
            if src.is_empty() {
                return Ok(());
            }
            let len = dma_len(src.len());

            // Consume the remaining buffer
            let sent = self.write_direct(src).await?;

            // Update the cursor
            if sent == len {
                self.buf_mut_raw().clear();
                self.set_buf_pos_unchecked(0);
            } else {
                self.set_buf_pos_unchecked(self.buf_pos().saturating_add(sent));
            }
            self.add_offset(sent);
            Ok(())
        })
    }

    /// Fill the buffer up from the tail buffer with the specified length.
    ///
    fn read<'a>(
        &'a mut self,
        count: u64,
        nonblock: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>> {
        Box::pin(async move {
            // Do nothing if the file is not writable
            if !self.mode().readable() {
                let kind = io::ErrorKind::InvalidInput;
                let error = "Write-only file";
                return Err(From::from(io::Error::new(kind, error)));
            }

            // Do nothing if the length is zero
            if count == 0 {
                return Ok(0);
            }

            // Delegate the function
            let kind = self.kind();
            if matches!(kind, FileKind::External { .. }) {
                return self.read_external(count, nonblock).await;
            }

            // Do nothing if the fd is not opened.
            let src = match self.fd() {
                Some(fd) => fd,
                None => return Ok(0),
            };

            // Clamp the length
            let mut len = count.min(self.remaining().unwrap_or(u64::MAX));
            if len == 0 {
                return Ok(0);
            }

            // Assert: Direct I/O
            if self.direct() {
                len = fs::page_size_upper(len);
            }

            match kind {
                FileKind::Buffer | FileKind::External { .. } => unreachable!(),
                FileKind::File { .. } => {
                    let src_offset = i64::try_from(self.offset().saturating_add(self.buf_len()))
                        .ok()
                        .unwrap_or(-1);
                    let dst = self.buf_mut_raw();
                    ops::read(src, src_offset, dst, len)
                        .await
                        .map_err(Into::into)
                }
                FileKind::Pipe => {
                    let src_offset = -1;
                    let dst = self.buf_mut_raw();
                    ops::read(src, src_offset, dst, len)
                        .await
                        .map_err(Into::into)
                }
                FileKind::Socket => {
                    let dst = self.buf_mut_raw();
                    ops::socket_recv(src, dst, len, nonblock)
                        .await
                        .map_err(Into::into)
                }
            }
        })
    }

    /// Fill the buffer up from the tail buffer with the specified length from the external file.
    ///
    fn read_external<'a>(
        &'a mut self,
        count: u64,
        nonblock: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>> {
        let _ = (count, nonblock);
        unimplemented!("External file does not support built-in read")
    }

    /// Reserve the file space.
    ///
    fn reserve<'a>(
        &'a mut self,
        additional: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>> {
        Box::pin(async move {
            // Do nothing if the file is not writable
            if !self.mode().writable() {
                let kind = io::ErrorKind::InvalidInput;
                let error = "Read-only file";
                return Err(From::from(io::Error::new(kind, error)));
            }

            // Allocate a space
            let len = self.len();
            let additional = match self.kind() {
                // Reserve the buffer size
                FileKind::Buffer => {
                    self.buf_mut_raw().reserve_assumed(host_len(additional));
                    additional
                }
                // Delegate the function
                FileKind::External { .. } => self.reserve_external(additional).await?,
                // TODO: Add support for "fallocate"
                FileKind::File { .. } => todo!(),
                // Ignore
                FileKind::Pipe | FileKind::Socket => additional,
            };
            let new_len = len.saturating_add(additional);

            // Update the length
            self.set_len_unchecked(new_len);
            Ok(additional)
        })
    }

    /// Reserve the file space of the external file.
    ///
    fn reserve_external<'a>(
        &'a mut self,
        additional: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>> {
        let _ = additional;
        unimplemented!("External file does not support built-in reserve")
    }

    /// Copy a file to the destination of a specified length.
    /// Flush the buffer ahead if exists.
    ///
    fn splice<'a, 'b>(
        &'a mut self,
        dst: &'b mut BoxedFile<B>,
        count: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
    {
        Box::pin(async move {
            // Do nothing if the length is zero
            if count == 0 {
                return Ok(0);
            }

            // Do buffered I/O if if **any of** the following conditions are met:
            // - One of the fd is direct
            // - I/O from/to an external file
            // TODO: Bypass src buffer
            if self.direct()
                || dst.direct()
                || matches!(self.kind(), FileKind::External { .. })
                || matches!(dst.kind(), FileKind::External { .. })
            {
                let mut total = 0;
                while let Some(remaining) = count.checked_sub(total) {
                    // Do nothing if sent all
                    if remaining == 0 {
                        break;
                    }

                    // TODO: Add support for chunk pooling (ring buffer), draining and recycling
                    // Read
                    let nonblock = true;
                    let recv = self.read(remaining, nonblock).await?;
                    if recv == 0 {
                        break;
                    }

                    // Write
                    let chunk = self.take_buf(recv);
                    let sent = dst.write(chunk.as_ref()).await?;
                    if sent == 0 {
                        break;
                    }
                    total += sent;
                }
                return Ok(total);
            }

            // Send the buffer (cache)
            let buf_sent = {
                let src = self.take_buf(count);

                // Fill in the buffer if dirty
                match dst.buf_len() {
                    // The dst buffer is clean, write the data directly
                    0 => dst.write(src.as_ref()).await?,
                    // The dst buffer is dirty, fill in the buffer and flush
                    1.. => {
                        let sent = dst.write_buffer(src.as_ref());
                        dst.flush().await?;
                        sent
                    }
                }
            };

            // Calculate the remaining length
            let len = match count.checked_sub(buf_sent) {
                Some(remaining) => {
                    // Drain the src buffer
                    self.set_offset_unchecked(self.offset().saturating_add(self.buf_len()));
                    self.set_buf_pos_unchecked(0);
                    self.buf_mut_raw().clear();

                    // Clamp the length
                    match self.kind() {
                        FileKind::Buffer => return Ok(buf_sent), // No more data
                        FileKind::External { .. } => unreachable!(),
                        FileKind::File { .. } | FileKind::Pipe | FileKind::Socket => {
                            match self.len_opt() {
                                Some(len) => remaining.min(len - self.offset()),
                                None => remaining,
                            }
                        }
                    }
                }
                None => return Ok(buf_sent),
            };
            if len == 0 {
                return Ok(buf_sent);
            }

            // SAFETY: The src fd should be open.
            let src = self.fd().unwrap();

            let src_offset = match self.kind() {
                FileKind::Buffer | FileKind::External { .. } => unreachable!(),
                FileKind::File { .. } => i64::try_from(self.offset()).ok().unwrap_or(-1),
                FileKind::Pipe | FileKind::Socket => -1,
            };
            let dst_offset = match dst.kind() {
                FileKind::Buffer | FileKind::External { .. } => unreachable!(),
                FileKind::File { .. } => i64::try_from(dst.pos()).ok().unwrap_or(-1),
                FileKind::Pipe | FileKind::Socket => -1,
            };

            // Copy from src to dst
            let splice_sent = match dst.fd() {
                // Write to the buffer
                None => {
                    let dst = dst.buf_mut_raw();
                    match self.kind() {
                        FileKind::Buffer | FileKind::External { .. } => unreachable!(),
                        FileKind::File { .. } | FileKind::Pipe => {
                            ops::read(src, src_offset, dst, len).await?
                        }
                        FileKind::Socket => {
                            let nonblock = false;
                            ops::socket_recv(src, dst, len, nonblock).await?
                        }
                    }
                }
                // Zero-Copy (if supported)
                Some(dst) => ops::copy(src, src_offset, dst, dst_offset, len).await?,
            };

            // Update the cursor
            let sent = buf_sent + splice_sent;
            self.add_offset(sent);
            dst.add_offset(sent);
            Ok(sent)
        })
    }

    /// Sync the file.
    ///
    fn sync<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            // Do nothing if the file is not writable
            if !self.mode().writable() {
                return Ok(());
            }

            // Delegate the function
            let kind = self.kind();
            if matches!(kind, FileKind::External { .. }) {
                return self.sync_external().await;
            }

            // Do nothing if the fd is not opened.
            let fd = match self.fd() {
                Some(fd) => fd,
                None => return Ok(()),
            };

            match kind {
                FileKind::Buffer | FileKind::External { .. } => unreachable!(),
                FileKind::File { .. } => ops::fsync(fd).await.map_err(Into::into),
                FileKind::Pipe | FileKind::Socket => Ok(()),
            }
        })
    }

    /// Sync the file space of the external file.
    ///
    fn sync_external<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        unimplemented!("External file does not support built-in sync")
    }

    /// Write the given data.
    /// Flush the buffer ahead if exists.
    ///
    fn write<'a, 'b>(
        &'a mut self,
        src: &'b [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
    {
        Box::pin(async move {
            // NOTE: Skip validating the file mode, the `flush` method will do this

            if self.direct() {
                // Fill in the buffer
                let filled = self.write_buffer(src);

                // Flush the remaining chunks
                self.flush().await?;
                Ok(filled)
            } else {
                // Flush the remaining buffer
                self.flush().await?;

                // Do nothing if the data is empty
                if src.is_empty() {
                    return Ok(0);
                }

                // Assert: The buffer should be clean
                debug_assert!(self.buf_raw().is_empty());

                // Delegate the function
                let kind = self.kind();
                if matches!(kind, FileKind::External { .. }) {
                    let sent = self.write_external(src).await?;

                    // Update the cursor
                    self.add_offset(sent);
                    return Ok(sent);
                }

                // Fill the buffer if the fd is not opened.
                if self.fd().is_none() {
                    Ok(self.write_buffer(src))
                } else {
                    let sent = self.write_direct(src).await?;

                    // Update the cursor
                    self.add_offset(sent);
                    Ok(sent)
                }
            }
        })
    }

    /// Write the given data to the external file.
    ///
    fn write_external<'a, 'b>(
        &'a self,
        src: &'b [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
    {
        let _ = src;
        unimplemented!("External file does not support built-in write")
    }

    /// Write the given data directly.
    ///
    fn write_direct<'a, 'b>(
        &'a self,
        src: &'b [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
    {
        Box::pin(async move {
            // Do nothing if the file is not writable
            if !self.mode().writable() {
                let kind = io::ErrorKind::InvalidInput;
                let error = "Read-only file";
                return Err(From::from(io::Error::new(kind, error)));
            }

            // Do nothing if the src is empty
            let len = dma_len(src.len());
            if len == 0 {
                return Ok(0);
            }

            // Validate the inputs
            let offset = self.offset();
            if cfg!(debug_assertions) && self.direct() {
                debug_assert_eq!(self.buf_pos(), 0);
                debug_assert!(fs::is_page_size(offset));
                debug_assert_eq!(
                    self.buf_raw().as_slice().as_ptr(),
                    src.as_ptr(),
                    "Cannot use other buffers in direct I/O"
                );
            }

            // Delegate the function
            let kind = self.kind();
            if matches!(kind, FileKind::External { .. }) {
                return self.write_external(src).await;
            }

            // Do nothing if the fd is not opened.
            let dst = match self.fd() {
                Some(fd) => fd,
                None => return Ok(0),
            };

            match kind {
                FileKind::Buffer | FileKind::External { .. } => unreachable!(),
                FileKind::File { .. } | FileKind::Pipe => {
                    let dst_offset = i64::try_from(offset).ok().unwrap_or(-1);
                    ops::write(src, dst, dst_offset, len)
                        .await
                        .map_err(Into::into)
                }
                FileKind::Socket => {
                    let zero_copy = false;
                    ops::socket_send(src, dst, len, zero_copy)
                        .await
                        .map_err(Into::into)
                }
            }
        })
    }
}

struct FileFilterForward {
    consumed: u64,
    more: u64,
}

#[derive(Debug)]
struct DynFileFilter<B> {
    buf: B,
    done: bool,
    filter: Box<dyn FileFilter + Send + Sync>,
    passthrough: u64,
    pending: u64,
    pos: u64,
}

impl<B> DynFileFilter<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    fn new(filter: Box<dyn FileFilter + Send + Sync>) -> Self
    where
        B: Default,
    {
        Self {
            buf: Default::default(),
            done: false,
            filter,
            pending: 0,
            pos: 0,
            passthrough: 0,
        }
    }

    #[inline]
    fn buf(&self) -> &[u8] {
        &self.buf.as_slice()[host_len(self.pos)..]
    }

    #[inline]
    fn buf_mut_raw(&mut self) -> &mut B {
        &mut self.buf
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.pos = 0;
    }

    #[inline]
    fn extend_from_slice(&mut self, other: &[u8]) {
        self.buf.extend_from_slice(other)
    }

    #[inline]
    fn forward(&mut self, buf: &[u8]) -> io::Result<FileFilterForward> {
        let self::filter::FileFilterState { consumed, phase } = self.filter.forward(buf)?;
        let len = dma_len(buf.len());
        let consumed = consumed.min(len);
        let (more, pending, passthrough);
        match phase {
            // No more data
            self::filter::FileFilterPhase::Done { remaining } => {
                self.done = true;
                more = 0;
                passthrough = 0;
                pending = remaining;
            }
            // Fill in the buffer
            self::filter::FileFilterPhase::More { min } => {
                more = min;
                passthrough = 0;
                pending = min;
            }
            // Yield a next chunk
            self::filter::FileFilterPhase::Range { start, end } => {
                if len >= end {
                    self.extend_from_slice(&buf[host_len(start)..host_len(end)]);
                    more = 0;
                    passthrough = 0;
                    pending = 0;
                } else {
                    self.extend_from_slice(&buf[host_len(start)..]);
                    more = end - len;
                    passthrough = more;
                    pending = passthrough;
                }
            }
        }
        self.passthrough = passthrough;
        self.pending = pending;
        Ok(FileFilterForward { consumed, more })
    }

    #[inline]
    fn len(&self) -> u64 {
        dma_len(self.buf.len())
    }

    #[inline]
    fn passthrough(&self) -> u64 {
        self.passthrough
    }

    #[inline]
    fn pending(&self) -> u64 {
        self.pending
    }

    #[inline]
    fn pos(&self) -> u64 {
        self.pos
    }

    #[inline]
    fn set_pos_unchecked(&mut self, pos: u64) {
        self.pos = pos
    }

    #[inline]
    fn remaining(&self) -> u64 {
        self.len().saturating_sub(self.pos)
    }

    #[inline]
    fn step(&mut self, count: u64) {
        self.pos = self.pos.saturating_add(count);
        // Flush the buffer
        let len = self.len();
        if self.pos >= len {
            self.pos = self.pos.saturating_sub(len);
            self.buf.clear();
        }
    }
}

impl<B> FileState for BoxedFile<B>
where
    B: fmt::Debug + Send + Sync,
{
    type External = ();

    #[inline]
    fn add_offset(&mut self, count: u64) {
        (&mut **self).add_offset(count)
    }

    #[inline]
    fn direct(&self) -> bool {
        (&**self).direct()
    }

    #[inline]
    fn fd(&self) -> Option<fd::AnyFd> {
        (&**self).fd()
    }

    #[inline]
    fn kind(&self) -> &FileKind<Self::External> {
        (&**self).kind()
    }

    #[inline]
    fn len_opt(&self) -> Option<u64> {
        (&**self).len_opt()
    }

    #[inline]
    fn metadata(&self) -> Option<Cow<'_, Metadata>> {
        (&**self).metadata()
    }

    #[inline]
    fn mode(&self) -> &FileMode {
        (&**self).mode()
    }

    #[inline]
    fn offset(&self) -> u64 {
        (&**self).offset()
    }

    #[inline]
    fn set_len_unchecked(&mut self, len: u64) {
        (&mut **self).set_len_unchecked(len)
    }

    #[inline]
    fn set_offset_unchecked(&mut self, pos: u64) {
        (&mut **self).set_offset_unchecked(pos)
    }

    #[inline]
    fn skip_unchecked(&mut self, count: u64) {
        (&mut **self).skip_unchecked(count)
    }
}

impl<B> BufFile<B> for BoxedFile<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    #[inline]
    fn buf<'a>(&'a self) -> &'a [u8]
    where
        B: 'a,
    {
        (&**self).buf()
    }

    #[inline]
    fn buf_len(&self) -> u64 {
        (&**self).buf_len()
    }

    fn buf_mut_raw(&mut self) -> &mut B {
        (&mut **self).buf_mut_raw()
    }

    #[inline]
    fn buf_pos(&self) -> u64 {
        (&**self).buf_pos()
    }

    #[inline]
    fn buf_raw(&self) -> &B {
        (&**self).buf_raw()
    }

    #[inline]
    fn buf_remaining(&self) -> u64 {
        (&**self).buf_remaining()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        (&**self).is_empty()
    }

    #[inline]
    fn len(&self) -> u64 {
        (&**self).len()
    }

    #[inline]
    fn pos(&self) -> u64 {
        (&**self).pos()
    }

    #[inline]
    fn remaining(&self) -> Option<u64> {
        (&**self).remaining()
    }

    #[inline]
    fn set_buf_pos_unchecked(&mut self, pos: u64) {
        (&mut **self).set_buf_pos_unchecked(pos)
    }

    fn skip(&mut self, count: u64) {
        (&mut **self).skip(count)
    }

    fn take_buf<'a>(&'a mut self, count: u64) -> OwnedBuf<'a, B>
    where
        B: 'a,
    {
        (&mut **self).take_buf(count)
    }

    fn write_buffer(&mut self, src: &[u8]) -> u64 {
        (&mut **self).write_buffer(src)
    }
}

impl<B> File<B> for BoxedFile<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    fn flush<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        (&mut **self).flush()
    }

    fn flush_external<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        (&mut **self).flush_external()
    }

    fn read<'a>(
        &'a mut self,
        count: u64,
        nonblock: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>> {
        (&mut **self).read(count, nonblock)
    }

    fn read_external<'a>(
        &'a mut self,
        count: u64,
        nonblock: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>> {
        (&mut **self).read_external(count, nonblock)
    }

    fn reserve<'a>(
        &'a mut self,
        additional: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>> {
        (&mut **self).reserve(additional)
    }

    fn reserve_external<'a>(
        &'a mut self,
        additional: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>> {
        (&mut **self).reserve_external(additional)
    }

    fn splice<'a, 'b>(
        &'a mut self,
        dst: &'b mut BoxedFile<B>,
        count: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
    {
        (&mut **self).splice(dst, count)
    }

    fn sync<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        (&mut **self).sync()
    }

    fn sync_external<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        (&mut **self).sync_external()
    }

    fn write<'a, 'b>(
        &'a mut self,
        src: &'b [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
    {
        (&mut **self).write(src)
    }

    fn write_external<'a, 'b>(
        &'a self,
        src: &'b [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
    {
        (&**self).write_external(src)
    }

    fn write_direct<'a, 'b>(
        &'a self,
        src: &'b [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send + 'a>>
    where
        'b: 'a,
    {
        (&**self).write_direct(src)
    }
}

#[derive(Debug)]
pub struct DynFile<B, F = BoxedFile<B>>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
    F: BufFile<B>,
{
    file: F,
    filters: Vec<DynFileFilter<B>>,
}

impl<B, F> DynFile<B, F>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
    F: File<B>,
{
    pub fn new(file: F) -> Self {
        Self {
            file,
            filters: Default::default(),
        }
    }

    /// Create a new [File] with given bytes.
    ///
    #[inline]
    pub fn from_bytes(bytes: B, mode: FileMode) -> Self {
        Self::new(F::from_bytes(bytes, mode))
    }

    /// Create a new [File] with given external data.
    ///
    pub fn from_external(file: F) -> Self {
        Self::new(file)
    }

    /// Create a new [File] with given native [fs::File].
    ///
    pub fn from_file<T>(data: fs::File<T>, key: String, direct: bool, mode: FileMode) -> Self
    where
        T: fd::IntoAnyFd,
    {
        Self::new(F::from_file(data, key, direct, mode))
    }

    /// Create a new [File] with given persistent [fd::AnyFd].
    ///
    pub fn from_pipe_persistent(fd: fd::AnyFd, mode: FileMode) -> Self {
        Self::new(F::from_pipe_persistent(fd, mode))
    }

    /// Create a new [File] with given socket [fd::AnyFd].
    ///
    pub fn from_pipe_socket(fd: fd::AnyFd, mode: FileMode) -> Self {
        Self::new(F::from_pipe_socket(fd, mode))
    }

    /// Register a new [FileFilter].
    ///
    #[inline]
    pub fn add_filter(&mut self, filter: impl FileFilter + Sync + 'static) {
        self.add_filter_dyn(Box::new(filter))
    }

    /// Register a new boxed [FileFilter].
    ///
    #[inline]
    pub fn add_filter_dyn(&mut self, filter: Box<dyn FileFilter + Send + Sync>) {
        self.filters.push(DynFileFilter::new(filter))
    }

    /// Erase the file trait.
    ///
    #[inline]
    pub fn boxed(self) -> DynFile<B>
    where
        F: FileState<External = ()> + 'static,
    {
        let Self { file, filters } = self;
        DynFile {
            file: Box::new(file),
            filters,
        }
    }

    /// Return the filled tail buffer.
    ///
    #[inline]
    fn buf_tail(&self) -> &[u8] {
        self.filters
            .last()
            .map(|filter| filter.buf())
            .unwrap_or_else(|| self.file.buf())
    }

    /// Return the tail buffer's remaining size.
    ///
    #[inline]
    fn buf_tail_remaining(&self) -> u64 {
        self.filters
            .last()
            .map(|filter| filter.remaining())
            .unwrap_or_else(|| self.file.buf_remaining())
    }

    /// Return the inner [fd::AnyFd] if exists.
    ///
    #[inline]
    fn fd(&self) -> Option<fd::AnyFd> {
        self.file.fd()
    }

    /// Flush the remaining buffer.
    /// If there is one or more filters, not all buffer may be flushed.
    /// The remaining buffer ​​must be handled by manual.
    ///
    pub async fn flush(&mut self) -> io::Result<()> {
        // Passthrough the filters if empty
        if self.filters.is_empty() {
            return self.file.flush().await;
        }

        // Do nothing if the file is not writable
        if !self.file.mode().writable() {
            return Ok(());
        }

        let num_filters = self.filters.len();

        // Chain the filters without reading
        for filter_index in 0..num_filters {
            'filter: loop {
                // Get the buffer from the previous filter
                let (buf, filter) = match filter_index.checked_sub(1) {
                    Some(prev) => {
                        let indices = [prev, filter_index];
                        // SAFETY: Valid indices
                        let [src, sink] =
                            unsafe { self.filters.get_disjoint_unchecked_mut(indices) };
                        (src.buf(), sink)
                    }
                    None => (self.file.buf(), &mut self.filters[filter_index]),
                };

                // Skip if done or pending
                if filter.done || filter.pending() > 0 {
                    break 'filter;
                }

                // Convert the buffered data
                let FileFilterForward { consumed, more } = filter.forward(buf)?;

                // Consume the source buffer
                match filter_index.checked_sub(1) {
                    Some(prev) => {
                        let filter = &mut self.filters[prev];
                        filter.step(consumed)
                    }
                    None => self.file.skip(consumed),
                }

                // Skip if the buffer is insufficient
                if more > 0 {
                    break 'filter;
                }
            }
        }

        // Flush the tail buffer
        let src = self.buf_tail();
        self.file.write_direct(src).await?;
        Ok(())
    }

    /// Consume the current buffer and clear the state,
    /// **ignoring the buffer cursor**.
    ///
    #[inline]
    fn into_buf(mut self) -> B {
        // Reset the pointer
        self.file.set_buf_pos_unchecked(0);
        self.file.skip_unchecked(self.file.buf_len());

        // Flush the buffer
        let mut buf = Default::default();
        mem::swap(self.file.buf_mut_raw(), &mut buf);
        buf
    }

    /// Return `true` if the file is empty.
    ///
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return the current file's total size.
    ///
    #[inline]
    pub fn len(&self) -> u64 {
        self.file.len()
    }

    /// Return the file's [Metadata] if exists.
    ///
    #[inline]
    pub fn metadata(&self) -> Option<Cow<'_, Metadata>> {
        self.file.metadata()
    }

    /// Fill and return the buffer up to the specified size.
    ///
    pub async fn peek(&mut self, count: u64) -> io::Result<&[u8]> {
        // Fill the buffer
        let filled = self.buf_tail_remaining();
        let len = match count.checked_sub(filled) {
            Some(0) | None => count,
            Some(delta) => {
                let nonblock = true;
                let recv = self.read(delta, nonblock).await?;
                filled.saturating_add(recv)
            }
        };

        // Return the filled buffer
        let buf = self.buf_tail();
        Ok(&buf[..host_len(len)])
    }

    /// Fill and return the buffer up to the end (EOF).
    ///
    pub async fn peek_to_end(&mut self) -> io::Result<&[u8]> {
        let count = self.file.remaining().unwrap_or(u64::MAX);
        self.peek(count).await
    }

    /// Return the current file's head cursor position.
    ///
    #[inline]
    fn pos_head(&self) -> u64 {
        self.file.pos()
    }

    /// Fill the buffer up from the tail buffer with the specified length.
    ///
    async fn read(&mut self, count: u64, nonblock: bool) -> io::Result<u64> {
        // Passthrough the filters if empty
        let filter = match self.filters.last_mut() {
            Some(filter) => filter,
            None => return self.file.read(count, nonblock).await,
        };
        let filled = filter.remaining();
        let quota = filled.saturating_add(if nonblock { 1 } else { count });

        let num_filters = self.filters.len();

        // Start buffering
        let mut next_read = 0;
        'main: loop {
            // Stop if the tail buffer is filled
            let filter = self.filters.last_mut().unwrap();
            if filter.done || filter.remaining() >= quota {
                let total = filter.remaining().saturating_sub(filled).min(count);
                break 'main Ok(total);
            }

            // Fill in the head buffer
            if next_read > 0 {
                let nonblock = false;
                let read = self.file.read(next_read, nonblock).await?;
                if read < next_read {
                    let total = filter.remaining().saturating_sub(filled).min(count);
                    break 'main Ok(total);
                }
                next_read = 0;
            }

            // Chain the filters
            for filter_index in 0..num_filters {
                'filter: loop {
                    // Get the buffer from the previous filter
                    let (mut buf, filter) = match filter_index.checked_sub(1) {
                        Some(prev) => {
                            let indices = [prev, filter_index];
                            // SAFETY: Valid indices
                            let [src, sink] =
                                unsafe { self.filters.get_disjoint_unchecked_mut(indices) };
                            (src.buf(), sink)
                        }
                        None => (self.file.buf(), &mut self.filters[filter_index]),
                    };

                    // Skip if done
                    if filter.done {
                        break 'filter;
                    }

                    let mut consumed_total: u64 = 0;
                    let pending = filter.pending();
                    if pending > 0 {
                        // Cancel chaining if the buffer is still insufficient
                        let len = dma_len(buf.len());
                        if pending > len {
                            next_read = pending - len;
                            continue 'main;
                        }

                        // Propagate the validated values
                        let passthrough = filter.passthrough();
                        if passthrough > 0 {
                            debug_assert!(pending >= passthrough);
                            let mid = host_len(passthrough);
                            let (prefix, suffix) = buf.split_at(mid);
                            filter.extend_from_slice(prefix);
                            buf = suffix;
                            consumed_total = consumed_total.saturating_add(passthrough);
                        }
                    }

                    // Convert the buffered data
                    let FileFilterForward { consumed, more } = filter.forward(buf)?;
                    consumed_total = consumed_total.saturating_add(consumed);
                    next_read = more;

                    // Consume the source buffer
                    match filter_index.checked_sub(1) {
                        Some(prev) => {
                            let filter = &mut self.filters[prev];
                            filter.step(consumed_total)
                        }
                        None => self.file.skip(consumed_total),
                    }

                    // Cancel chaining if the buffer is insufficient
                    if next_read > 0 {
                        continue 'main;
                    }

                    // Break if nonblocking mode
                    if filter_index + 1 == num_filters && nonblock {
                        continue 'main;
                    }
                }
            }
        }
    }

    /// Return the remaining size.
    ///
    #[inline]
    pub fn remaining_head(&self) -> Option<u64> {
        self.file.remaining()
    }

    /// Reserve the file space.
    ///
    #[inline]
    pub fn reserve(&mut self, additional: u64) -> impl Future<Output = io::Result<u64>> + Send {
        self.file.reserve(additional)
    }

    /// Change the head buffer cursor into the given position.
    ///
    pub async fn seek_head(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        // Validate the position
        let last_pos = self.pos_head();
        let len = self.len();
        debug_assert!(last_pos <= len);

        // Seek the data
        let new_pos = match pos {
            io::SeekFrom::Current(delta) => last_pos.saturating_add_signed(delta),
            io::SeekFrom::End(delta) => len.saturating_add_signed(delta),
            io::SeekFrom::Start(pos) => pos,
        };

        // Clamp the new position
        let diff = self.set_offset(new_pos).abs_diff(last_pos);
        Ok(diff)
    }

    /// Specify the file size.
    /// It **cannot** trancate the size.
    ///
    #[inline]
    pub fn set_len_unchecked(&mut self, len: usize) {
        let len = dma_len(len).max(self.len());
        self.file.set_len_unchecked(len)
    }

    /// Change the cursor position **ignoring** the current cursor.
    fn set_offset(&mut self, pos: u64) -> u64 {
        // Handle buffer underflow && overflow
        let buf_range = {
            let start = self.file.offset();
            let end = start + self.file.buf_len();
            RangeInclusive::new(start, end)
        };

        // [start..end]
        if buf_range.contains(&pos) {
            // Update the buffer cursor
            let new_pos = pos - *buf_range.start();
            self.file.set_buf_pos_unchecked(new_pos);
            pos
        } else {
            // Invalidate the buffers
            self.file.buf_mut_raw().clear();
            self.file.set_buf_pos_unchecked(0);
            for filter in &mut self.filters {
                filter.clear();
            }

            // Update the file cursor
            self.file.set_offset_unchecked(pos);
            self.file.offset()
        }
    }

    /// Copy a file to the destination of a specified length.
    /// Flush the buffer ahead if exists.
    ///
    /// # Buffered I/O
    ///
    /// Buffered I/O is performed if **any of** the following conditions are met:
    ///
    /// - I/O to an external file
    /// - Use filters
    ///
    pub async fn splice(&mut self, dst: &mut DynFile<B>, count: u64) -> io::Result<u64> {
        // Passthrough the filters if empty
        if self.filters.is_empty() && dst.filters.is_empty() {
            return self.file.splice(&mut dst.file, count).await;
        }

        let mut total = 0;
        while let Some(remaining) = count.checked_sub(total) {
            // Do nothing if sent all
            if remaining == 0 {
                break;
            }

            // TODO: Add support for chunk pooling (ring buffer), draining and recycling
            // Read
            let nonblock = true;
            let recv = self.read(remaining, nonblock).await?;
            if recv == 0 {
                break;
            }

            // Write
            let chunk = self.take_buf_tail(recv);
            let sent = dst.write(chunk.as_ref()).await?;
            if sent == 0 {
                break;
            }
            total += sent;
        }
        Ok(total)
    }

    /// Sync the file.
    ///
    pub async fn sync(&mut self) -> io::Result<()> {
        // Passthrough the filters if empty
        if self.filters.is_empty() {
            return self.file.sync().await;
        }

        // Do nothing if the file is not writable
        if !self.file.mode().writable() {
            return Ok(());
        }

        // TODO: To be implemented (write-mode)!
        todo!()
    }

    /// Consume the remaining tail buffer.
    ///
    fn take_buf_tail<'a>(&'a mut self, count: u64) -> OwnedBuf<'a, B>
    where
        B: 'a,
    {
        // Delegate the function
        let filter = match self.filters.last_mut() {
            Some(filter) => filter,
            None => return self.file.take_buf(count),
        };

        // Calculate the remaining buffer size
        // NOTE: filter's `pos` can be bigger than `len`
        let len = filter.len();
        let pos = filter.pos();

        // Seek
        let new_pos = pos.saturating_add(count);
        let new_pos_clamped = new_pos.min(len);

        // Increase the offset if whole buffer is used
        if new_pos_clamped == len {
            filter.set_pos_unchecked(new_pos.saturating_sub(len));
            // NOTE: Do not clear the buffer, `OwnedBuf::drop` will do it
        } else {
            filter.set_pos_unchecked(new_pos);
        }

        // Take the remaining buffer
        OwnedBuf {
            buf: filter.buf_mut_raw(),
            start: host_len(pos),
            end: host_len(new_pos_clamped),
        }
    }

    /// Write the given data.
    /// Flush the head buffer ahead if exists.
    ///
    pub async fn write(&mut self, src: &[u8]) -> io::Result<u64> {
        // Passthrough the filters if empty
        if self.filters.is_empty() {
            return self.file.write(src).await;
        }

        // TODO: To be implemented (write-mode)!
        todo!()
    }

    /// Write the given data into the buffer.
    /// The filters are not executed until `flush` is called.
    ///
    #[inline]
    pub fn write_buffer(&mut self, src: &[u8]) -> u64 {
        self.file.write_buffer(src)
    }

    /// Write the given data into the buffer within a closure.
    /// If the closure is dropped, the buffer would be flushed.
    ///
    #[inline]
    pub fn write_buffer_with<Fn>(&mut self, f: Fn)
    where
        Fn: FnOnce(&mut B),
    {
        let writer = self.file.buf_mut_raw();
        f(writer)
    }
}

pub trait FileIO<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
    Self: Send,
{
    /// Convert it into a [DynFile] with given `mode`.
    /// This method is cheap if there is no actual converting.
    ///
    fn into_dyn<F>(self, mode: FileMode) -> impl Future<Output = DynFile<B, F>> + Send
    where
        F: File<B>,
        Self: Sized;

    /// Convert the given [DynFile].
    /// This method is cheap if there is no actual converting.
    ///
    fn downcast<F>(file: DynFile<B, F>) -> impl Future<Output = Self> + Send
    where
        F: File<B>,
        Self: Sized;
}

impl FileIO<Vec<u8>> for Vec<u8> {
    #[inline]
    async fn into_dyn<F>(self, mode: FileMode) -> DynFile<Vec<u8>, F>
    where
        F: File<Vec<u8>>,
    {
        DynFile::from_bytes(self, mode)
    }

    #[inline]
    async fn downcast<F>(file: DynFile<Vec<u8>, F>) -> Self
    where
        F: File<Vec<u8>>,
    {
        file.into_buf()
    }
}

impl FileIO<::bytes::BytesMut> for ::bytes::BytesMut {
    #[inline]
    async fn into_dyn<F>(self, mode: FileMode) -> DynFile<::bytes::BytesMut, F>
    where
        F: File<::bytes::BytesMut>,
    {
        DynFile::from_bytes(self, mode)
    }

    #[inline]
    async fn downcast<F>(file: DynFile<::bytes::BytesMut, F>) -> Self
    where
        F: File<::bytes::BytesMut>,
    {
        file.into_buf()
    }
}

#[derive(Copy, Clone, Debug)]
pub struct PersistentFd(pub fd::AnyFd);

impl<B> FileIO<B> for PersistentFd
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    async fn into_dyn<F>(self, mode: FileMode) -> DynFile<B, F>
    where
        F: File<B>,
    {
        DynFile::from_pipe_persistent(self.0, mode)
    }

    async fn downcast<F>(file: DynFile<B, F>) -> Self
    where
        F: File<B>,
    {
        let fd = file.fd().unwrap_or(fd::AnyFd::null());
        Self(fd)
    }
}

#[derive(Copy, Clone, Debug)]
pub struct SocketFd(pub fd::AnyFd);

impl<B> FileIO<B> for SocketFd
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    async fn into_dyn<F>(self, mode: FileMode) -> DynFile<B, F>
    where
        F: File<B>,
    {
        DynFile::from_pipe_socket(self.0, mode)
    }

    async fn downcast<F>(file: DynFile<B, F>) -> Self
    where
        F: File<B>,
    {
        let fd = file.fd().unwrap_or(fd::AnyFd::null());
        Self(fd)
    }
}

pub trait Filesystem<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
    Self: fmt::Debug + Send + Sync,
{
    type File: File<B>;

    fn create(
        &self,
        key: String,
        mkdir: bool,
    ) -> impl Future<Output = io::Result<DynFile<B, Self::File>>> + Send;

    fn entry(
        &self,
        key: String,
        options: EntryOptions,
    ) -> impl Future<Output = io::Result<FileEntry>> + Send;

    fn exists(&self, key: String) -> impl Future<Output = io::Result<()>> + Send;

    fn get(&self, key: String) -> impl Future<Output = io::Result<DynFile<B, Self::File>>> + Send;

    fn metadata(&self, key: String) -> impl Future<Output = io::Result<Metadata>> + Send;

    fn mkdir(&self, key: String, recursive: bool) -> impl Future<Output = io::Result<()>> + Send;

    fn remove(
        &self,
        key: String,
        options: RemoveOptions,
    ) -> impl Future<Output = io::Result<()>> + Send;

    fn rename(&self, src: String, dst: String) -> impl Future<Output = io::Result<()>> + Send;
}
