use alloc::{format, string::String, vec::Vec};
use core::{mem, ops::Range};
use std::io;

use utils::{dma_len, host_len};
use wasm_direct_async_runtime::{
    buf::{Buf, BufDyn},
    fd, fs, ops,
};
use wasm_direct_bindgen_abi_wasmtime::bindings::core::filesystem::Metadata;

use super::filter::DynFileFilter;

// type BytesMut = wasm_direct_async_runtime::buf::PagedBytesMut;
type BytesMut = ::bytes::BytesMut;

#[derive(Debug, PartialEq, Eq)]
enum BuiltinFileKind {
    Buffer,
    File { key: String },
    Pipe,
    Socket,
}

#[derive(Debug)]
pub struct BuiltinFileMode {
    read: bool,
    write: bool,
}

impl BuiltinFileMode {
    pub const fn bidirect() -> Self {
        Self {
            read: true,
            write: true,
        }
    }

    pub const fn read_only() -> Self {
        Self {
            read: true,
            write: false,
        }
    }

    pub const fn write_only() -> Self {
        Self {
            read: false,
            write: true,
        }
    }
}

pub trait FileState {
    /// Return the raw filled buffer.
    ///
    fn buf_raw(&self) -> &[u8];

    /// Fill the buffer up from the last buffer with the specified length.
    ///
    fn read(&mut self, count: u64, nonblock: bool) -> impl Future<Output = io::Result<u64>> + Send;

    /// Increase the cursor pointer with the given count.
    ///
    fn skip(&mut self, count: u64);
}

#[derive(Debug)]
pub struct BuiltinFileState {
    buf: BytesMut,
    buf_pos: u64,
    direct: bool,
    fd: Option<fd::AnyFd>,
    kind: BuiltinFileKind,
    metadata: Option<fs::FileMetadata>,
    mode: BuiltinFileMode,
    offset: u64,
    permanent: bool,
}

impl Drop for BuiltinFileState {
    fn drop(&mut self) {
        if !self.permanent
            && let Some(fd) = self.fd.take()
        {
            // Cleanup
            self.kind = BuiltinFileKind::Buffer;
            ops::spawn_local(async move {
                if let Err(error) = ops::close(fd).await {
                    #[cfg(feature = "tracing")]
                    ::tracing::warn!("Failed to close a file: {error}");
                    let _ = error;
                }
            })
        }
    }
}

impl FileState for BuiltinFileState {
    #[inline]
    fn buf_raw(&self) -> &[u8] {
        &self.buf
    }

    async fn read(&mut self, count: u64, nonblock: bool) -> io::Result<u64> {
        // Validate the file
        if !self.mode.read {
            let kind = io::ErrorKind::InvalidInput;
            let error = "Write-only file";
            return Err(io::Error::new(kind, error));
        }

        // Do nothing if the length is zero
        if count == 0 {
            return Ok(0);
        }

        // Do nothing if the fd is not opened.
        let src = match self.fd {
            Some(fd) => fd,
            None => return Ok(0),
        };

        // Clamp the length
        let mut len = count.min(self.remaining().unwrap_or(u64::MAX));

        // Assert: Direct I/O
        if self.direct {
            len = fs::page_size_upper(len);
        }

        match self.kind {
            BuiltinFileKind::Buffer => unreachable!(),
            BuiltinFileKind::File { .. } => {
                let src_offset = i64::try_from(self.buf_end()).ok().unwrap_or(-1);
                let dst = &mut self.buf;
                ops::read_bytes(src, src_offset, dst, len).await
            }
            BuiltinFileKind::Pipe => {
                let src_offset = -1;
                let dst = &mut self.buf;
                ops::read_bytes(src, src_offset, dst, len).await
            }
            BuiltinFileKind::Socket => {
                let dst = &mut self.buf;
                ops::socket_recv_bytes(src, dst, len, nonblock).await
            }
        }
    }

    #[inline]
    fn skip(&mut self, count: u64) {
        let len = self.buf_size();
        self.buf_pos = self.buf_pos.saturating_add(count).min(len);

        // Flush the buffer
        if self.buf_pos == len {
            self.buf.clear();
            self.buf_pos = 0;
            self.offset = self.offset.saturating_add(len);
        }
    }
}

impl BuiltinFileState {
    #[inline]
    fn add_offset(&mut self, count: u64) {
        self.offset = self.offset.saturating_add(count);
        if self.mode.write {
            self.set_len_unchunked(self.offset)
        }
    }

    /// Return the filled buffer.
    ///
    #[inline]
    fn buf(&self) -> &[u8] {
        &self.buf[host_len(self.buf_pos)..]
    }

    #[inline]
    fn buf_end(&self) -> u64 {
        self.offset + self.buf_size()
    }

    /// Return the raw mutable filled buffer.
    ///
    #[inline]
    fn buf_mut_raw(&mut self) -> &mut BytesMut {
        &mut self.buf
    }

    /// Return the buffer's remaining size.
    ///
    #[inline]
    fn buf_remaining(&self) -> u64 {
        self.buf_size() - self.buf_pos
    }

    /// Return the buffer's size.
    ///
    #[inline]
    fn buf_size(&self) -> u64 {
        dma_len(Buf::len(&self.buf))
    }

    /// Consume the current buffer and clear the state.
    /// Ignore the buffer position.
    ///
    fn drain(&mut self) -> BytesMut {
        // Reset the pointer
        self.buf_pos = 0;
        self.offset += self.buf_size();

        // Flush the buffer
        let mut buf = BytesMut::default();
        mem::swap(&mut self.buf, &mut buf);
        buf
    }

    /// Flush the remaining buffer.
    ///
    async fn flush(&mut self) -> io::Result<()> {
        // Do nothing if the file is not writable
        if !self.mode.write {
            return Ok(());
        }

        // Do nothing if the fd is not opened.
        let fd = match self.fd {
            Some(fd) => fd,
            None => return Ok(()),
        };

        // Do nothing if the buffer is empty
        if Buf::is_empty(&self.buf) {
            return Ok(());
        }

        if self.direct {
            // Validate the buffer
            debug_assert!(fs::is_page_size(self.buf_pos));

            // Fill in the buffer with dummy data (zero; zeroed)
            let len = self.buf_size();
            {
                let mid = fs::page_size(len);
                let diff = len - mid;
                if diff > 0 {
                    let remaining = host_len(fs::PAGE_SIZE - diff);
                    ::bytes::BufMut::put_bytes(&mut self.buf, 0, remaining);
                }
            }

            // Get chunks
            let src = self.buf();
            let src_len = dma_len(src.len());
            debug_assert!(fs::is_page_size(src_len));

            // Consume the remaining chunks
            let sent = self.write_direct(src).await?;
            if sent != src_len {
                let kind = io::ErrorKind::InvalidData;
                let error = format!("Cannot flush the file: expected {src_len} but sent {sent}");
                return Err(io::Error::new(kind, error));
            }

            {
                // Get file size
                let len = self.offset + len;

                // Truncate the size
                match &self.kind {
                    BuiltinFileKind::Buffer => unreachable!(),
                    BuiltinFileKind::File { .. } => ops::ftruncate(fd, len).await?,
                    BuiltinFileKind::Pipe | BuiltinFileKind::Socket => unreachable!(),
                }
            }

            // Update the cursor
            BufDyn::clear(&mut self.buf);
            self.buf_pos = 0;
            self.add_offset(sent);
            Ok(())
        } else {
            // Get buffer
            let src = self.buf();
            let len = dma_len(src.len());

            // Consume the remaining buffer
            let sent = self.write_direct(src).await?;
            self.add_offset(sent);
            if sent == len {
                BufDyn::clear(&mut self.buf);
                self.buf_pos = 0;
            } else {
                self.buf_pos += sent;
            }
            Ok(())
        }
    }

    /// Return the file's total size.
    ///
    #[inline]
    fn len(&self) -> u64 {
        self.len_opt()
            .unwrap_or_else(|| self.offset + self.buf_size())
    }

    /// Return the file's total size if exists.
    ///
    #[inline]
    fn len_opt(&self) -> Option<u64> {
        self.metadata.as_ref().map(|metadata| metadata.size)
    }

    /// Return the file's [Metadata] if exists.
    ///
    fn metadata(&self) -> Option<Metadata> {
        match &self.kind {
            BuiltinFileKind::File { key } => {
                let metadata = self.metadata.as_ref()?;
                Some(super::convert_metadata(key.clone(), metadata))
            }
            BuiltinFileKind::Buffer | BuiltinFileKind::Pipe | BuiltinFileKind::Socket => None,
        }
    }

    /// Return the current file cursor position.
    ///
    #[inline]
    fn pos(&self) -> u64 {
        self.offset + self.buf_pos
    }

    /// Return the remaining size.
    ///
    fn remaining(&self) -> Option<u64> {
        match &self.kind {
            BuiltinFileKind::Buffer => Some(self.buf_size() - self.buf_pos),
            BuiltinFileKind::File { .. } | BuiltinFileKind::Pipe | BuiltinFileKind::Socket => {
                let len = self.metadata.as_ref()?.size;
                Some(len - self.pos())
            }
        }
    }

    /// Reserve the file space.
    /// Return the allocated size.
    ///
    async fn reserve(&mut self, additional: u64) -> io::Result<u64> {
        // Allocate a space
        let last_len = self.len();
        let additional = match &self.kind {
            BuiltinFileKind::Buffer => {
                // Reserve a buffer space
                let new_len = host_len(last_len.saturating_add(additional));
                BufDyn::resize(&mut self.buf, new_len, 0);
                additional
            }
            // TODO: Add support for "fallocate"
            BuiltinFileKind::File { .. } => todo!(),
            BuiltinFileKind::Pipe | BuiltinFileKind::Socket => additional,
        };
        let new_len = last_len.saturating_add(additional);

        // Update the length
        self.set_len_unchunked(new_len);
        Ok(additional)
    }

    /// Specify the file size.
    /// It **cannot** trancate the size.
    ///
    #[inline]
    fn set_len_unchunked(&mut self, len: u64) {
        self.metadata.get_or_insert(fs::FileMetadata::PIPE).size = len
    }

    /// Change the cursor position **ignoring** the current cursor.
    ///
    fn set_pos(&mut self, pos: u64) -> u64 {
        // Handle underflow && overflow
        let min = self.offset;
        let max = self.buf_end();
        if pos < min || pos > max {
            // Invalidate the buffer
            BufDyn::clear(&mut self.buf);
            self.buf_pos = 0;
            self.offset = pos.min(self.pos());
            self.offset
        } else {
            self.buf_pos = pos - min;
            pos
        }
    }

    /// Copy a file to the destination of a specified length.
    /// Flush the buffer ahead if exists.
    ///
    async fn splice(&mut self, dst: &mut Self, count: u64) -> io::Result<u64> {
        // Do nothing if the length is zero
        if count == 0 {
            return Ok(0);
        }

        // Do buffered I/O if one of the fd is direct
        // TODO: Bypass src buffer
        if self.direct || dst.direct {
            // Read bytes
            let nonblock = false;
            let recv = self.read(count, nonblock).await?;
            let buf = self.take_buf(recv);

            // Write bytes
            return dst.write(buf.as_ref()).await;
        }

        // Send the buffer (cache)
        let buf_sent = {
            let src = self.take_buf(count);

            // Fill in the buffer if dirty
            match dst.buf_size() {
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
                self.offset += self.buf_size();
                self.buf_pos = 0;
                BufDyn::clear(&mut self.buf);

                // Clamp the length
                match &self.kind {
                    BuiltinFileKind::Buffer => return Ok(buf_sent), // No more data
                    BuiltinFileKind::File { .. }
                    | BuiltinFileKind::Pipe
                    | BuiltinFileKind::Socket => match self.len_opt() {
                        Some(len) => remaining.min(len - self.offset),
                        None => remaining,
                    },
                }
            }
            None => return Ok(buf_sent),
        };
        if len == 0 {
            return Ok(buf_sent);
        }

        // SAFETY: The src fd should be open.
        let src = self.fd.unwrap();

        let src_offset = match &self.kind {
            BuiltinFileKind::Buffer => unreachable!(),
            BuiltinFileKind::File { .. } => i64::try_from(self.offset).ok().unwrap_or(-1),
            BuiltinFileKind::Pipe | BuiltinFileKind::Socket => -1,
        };
        let dst_offset = match &dst.kind {
            BuiltinFileKind::Buffer => unreachable!(),
            BuiltinFileKind::File { .. } => i64::try_from(dst.pos()).ok().unwrap_or(-1),
            BuiltinFileKind::Pipe | BuiltinFileKind::Socket => -1,
        };

        // Copy from src to dst
        let splice_sent = match dst.fd {
            // Write to the buffer
            None => {
                let dst = &mut dst.buf;
                match &self.kind {
                    BuiltinFileKind::Buffer => unreachable!(),
                    BuiltinFileKind::File { .. } | BuiltinFileKind::Pipe => {
                        ops::read_bytes(src, src_offset, dst, len).await?
                    }
                    BuiltinFileKind::Socket => {
                        let nonblock = false;
                        ops::socket_recv_bytes(src, dst, len, nonblock).await?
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
    }

    #[inline]
    async fn sync(&mut self) -> io::Result<()> {
        // Validate the file
        if !self.mode.write {
            return Ok(());
        }

        // Do nothing if the fd is not opened.
        let fd = match self.fd {
            Some(fd) => fd,
            None => return Ok(()),
        };

        match self.kind {
            BuiltinFileKind::Buffer => unreachable!(),
            BuiltinFileKind::File { .. } => ops::fsync(fd).await,
            BuiltinFileKind::Pipe | BuiltinFileKind::Socket => Ok(()),
        }
    }

    /// Consume the remaining buffer.
    ///
    fn take_buf(&mut self, count: u64) -> OwnedBuf<'_, Self> {
        // Caculate the remaining buffer size
        let pos = self.buf_pos;
        let remaining = self.buf_size() - pos;

        // Seek
        let len = pos + count.min(remaining);
        self.buf_pos = len;

        // Take the remaining buffer
        OwnedBuf {
            range: host_len(pos)..host_len(len),
            state: self,
        }
    }

    async fn write(&mut self, src: &[u8]) -> io::Result<u64> {
        // Validate the file
        if !self.mode.write {
            let kind = io::ErrorKind::InvalidInput;
            let error = "Read-only file";
            return Err(io::Error::new(kind, error));
        }

        if self.direct {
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
            debug_assert!(Buf::is_empty(&self.buf));

            // Fill the buffer if the fd is not opened.
            if self.fd.is_none() {
                Ok(self.write_buffer(src))
            } else {
                let sent = self.write_direct(src).await?;

                // Update the cursor
                self.add_offset(sent);
                Ok(sent)
            }
        }
    }

    /// Write the given data into the buffer.
    ///
    #[inline]
    fn write_buffer(&mut self, src: &[u8]) -> u64 {
        let count = dma_len(src.len());
        ::bytes::BufMut::put_slice(&mut self.buf, src);
        count
    }

    async fn write_direct(&self, src: &[u8]) -> io::Result<u64> {
        // Do nothing if the fd is not opened.
        let dst = match self.fd {
            Some(fd) => fd,
            None => return Ok(0),
        };

        // Do nothing if the src is empty
        let len = dma_len(src.len());
        if len == 0 {
            return Ok(0);
        }

        // Validate the inputs
        if cfg!(debug_assertions) && self.direct {
            debug_assert_eq!(self.buf_pos, 0);
            debug_assert!(fs::is_page_size(self.offset));
            debug_assert_eq!(
                self.buf.as_slice().as_ptr(),
                src.as_ptr(),
                "Cannot use other buffers in direct I/O"
            );
        }

        match self.kind {
            BuiltinFileKind::Buffer => unreachable!(),
            BuiltinFileKind::File { .. } | BuiltinFileKind::Pipe => {
                let dst_offset = i64::try_from(self.pos()).ok().unwrap_or(-1);
                ops::write(src, dst, dst_offset, len).await
            }
            BuiltinFileKind::Socket => {
                let zero_copy = false;
                ops::socket_send(src, dst, len, zero_copy).await
            }
        }
    }
}

/// A file state **without** filters.
///
#[derive(Debug)]
pub enum DynFileState {
    Builtin(BuiltinFileState),
}

impl FileState for DynFileState {
    #[inline]
    fn buf_raw(&self) -> &[u8] {
        match self {
            Self::Builtin(state) => state.buf_raw(),
        }
    }

    #[inline]
    async fn read(&mut self, count: u64, nonblock: bool) -> io::Result<u64> {
        match self {
            Self::Builtin(state) => state.read(count, nonblock).await,
        }
    }

    #[inline]
    fn skip(&mut self, count: u64) {
        match self {
            Self::Builtin(state) => state.skip(count),
        }
    }
}

impl DynFileState {
    /// Return the buffer.
    ///
    #[inline]
    pub const fn borrow_buf(&mut self) -> BorrowedBuf<'_> {
        BorrowedBuf { state: self }
    }

    /// Return the filled buffer.
    ///
    #[inline]
    fn buf(&self) -> &[u8] {
        match self {
            Self::Builtin(state) => state.buf(),
        }
    }

    /// Return the raw mutable filled buffer.
    ///
    #[inline]
    fn buf_mut_raw(&mut self) -> &mut BytesMut {
        match self {
            Self::Builtin(state) => state.buf_mut_raw(),
        }
    }

    /// Return the buffer's remaining size.
    ///
    #[inline]
    fn buf_remaining(&self) -> u64 {
        match self {
            Self::Builtin(state) => state.buf_remaining(),
        }
    }

    /// Consume the current buffer and clear the state.
    /// Ignore the buffer position.
    ///
    #[inline]
    fn drain(&mut self) -> BytesMut {
        match self {
            Self::Builtin(state) => state.drain(),
        }
    }

    /// Flush the remaining buffer.
    ///
    #[inline]
    async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Builtin(state) => state.flush().await,
        }
    }

    /// Return the inner [fd::AnyFd] if exists.
    ///
    #[inline]
    fn into_fd(self) -> Option<fd::AnyFd> {
        match self {
            Self::Builtin(state) => state.fd,
        }
    }

    /// Return the file's total size.
    ///
    #[inline]
    fn len(&self) -> u64 {
        match self {
            Self::Builtin(state) => state.len(),
        }
    }

    /// Return the file's [Metadata] if exists.
    ///
    #[inline]
    fn metadata(&self) -> Option<Metadata> {
        match self {
            Self::Builtin(state) => state.metadata(),
        }
    }

    /// Return the current file cursor position.
    ///
    #[inline]
    fn pos(&self) -> u64 {
        match self {
            Self::Builtin(state) => state.pos(),
        }
    }

    /// Return the remaining size.
    ///
    #[inline]
    pub fn remaining(&self) -> Option<u64> {
        match self {
            Self::Builtin(state) => state.remaining(),
        }
    }

    /// Reserve the file space.
    /// Return the allocated size.
    ///
    #[inline]
    async fn reserve(&mut self, additional: u64) -> io::Result<u64> {
        match self {
            Self::Builtin(state) => state.reserve(additional).await,
        }
    }

    /// Specify the file size.
    /// It **cannot** trancate the size.
    ///
    #[inline]
    fn set_len_unchunked(&mut self, len: u64) {
        match self {
            Self::Builtin(state) => state.set_len_unchunked(len),
        }
    }

    /// Change the cursor position **ignoring** the current cursor.
    ///
    #[inline]
    fn set_pos(&mut self, pos: u64) -> u64 {
        match self {
            Self::Builtin(state) => state.set_pos(pos),
        }
    }

    /// Copy a file to the destination of a specified length.
    /// Flush the buffer ahead if exists.
    ///
    pub async fn splice(&mut self, dst: &mut Self, count: u64) -> io::Result<u64> {
        match (self, dst) {
            (Self::Builtin(src), Self::Builtin(dst)) => src.splice(dst, count).await,
        }
    }

    /// Sync the file.
    ///
    #[inline]
    async fn sync(&mut self) -> io::Result<()> {
        match self {
            Self::Builtin(state) => state.sync().await,
        }
    }

    /// Consume the remaining buffer.
    ///
    #[inline]
    pub fn take_buf(&mut self, count: u64) -> OwnedBuf<'_> {
        match self {
            Self::Builtin(state) => {
                // Caculate the remaining buffer size
                let pos = state.buf_pos;
                let remaining = state.buf_size() - pos;

                // Seek
                let len = pos + count.min(remaining);
                state.buf_pos = len;

                // Take the remaining buffer
                OwnedBuf {
                    range: host_len(pos)..host_len(len),
                    state: self,
                }
            }
        }
    }

    /// Write the given data directly.
    /// Flush the buffer ahead if exists.
    ///
    #[inline]
    pub(super) async fn write(&mut self, src: &[u8]) -> io::Result<u64> {
        match self {
            Self::Builtin(state) => state.write(src).await,
        }
    }

    /// Write the given data into the buffer.
    ///
    #[inline]
    fn write_buffer(&mut self, src: &[u8]) -> u64 {
        match self {
            Self::Builtin(state) => state.write_buffer(src),
        }
    }
}

#[derive(Debug)]
pub struct DynFile {
    filter: Option<DynFileFilter>,
    state: DynFileState,
}

impl DynFile {
    pub fn from_bytes(bytes: BytesMut, mode: BuiltinFileMode) -> Self {
        Self {
            filter: None,
            state: DynFileState::Builtin(BuiltinFileState {
                buf: bytes,
                direct: false,
                fd: None,
                kind: BuiltinFileKind::Buffer,
                metadata: None,
                mode,
                offset: 0,
                permanent: false,
                buf_pos: 0,
            }),
        }
    }

    #[inline]
    pub fn from_file<T>(data: fs::File<T>, key: String, direct: bool, mode: BuiltinFileMode) -> Self
    where
        T: fd::IntoAnyFd,
    {
        let permanent = !data.fd.is_owned();
        let data = data.forget();

        Self {
            filter: None,
            state: DynFileState::Builtin(BuiltinFileState {
                buf: BytesMut::default(),
                buf_pos: 0,
                direct,
                fd: Some(data.fd),
                kind: BuiltinFileKind::File { key },
                metadata: Some(data.metadata),
                mode,
                offset: 0,
                permanent,
            }),
        }
    }

    pub fn from_pipe_persistent(fd: fd::AnyFd, mode: BuiltinFileMode) -> Self {
        Self {
            filter: None,
            state: DynFileState::Builtin(BuiltinFileState {
                buf: BytesMut::default(),
                buf_pos: 0,
                direct: false,
                fd: Some(fd),
                kind: BuiltinFileKind::Pipe,
                metadata: None,
                mode,
                offset: 0,
                permanent: true,
            }),
        }
    }

    fn from_pipe_socket(fd: fd::AnyFd, mode: BuiltinFileMode) -> Self {
        Self {
            filter: None,
            state: DynFileState::Builtin(BuiltinFileState {
                buf: BytesMut::default(),
                buf_pos: 0,
                direct: false,
                fd: Some(fd),
                kind: BuiltinFileKind::Socket,
                metadata: None,
                mode,
                offset: 0,
                permanent: true, // Do not close the fd
            }),
        }
    }

    /// Return the buffer's remaining size.
    ///
    #[inline]
    fn buf_remaining(&self) -> u64 {
        self.state.buf_remaining()
    }

    /// Flush the current [DynFileFilter].
    ///
    #[inline]
    pub fn filter(&mut self) -> Option<&mut DynFileFilter> {
        self.filter.as_mut()
    }

    /// Flush the remaining buffer.
    ///
    #[inline]
    pub async fn flush(&mut self) -> io::Result<()> {
        self.state.flush().await
    }

    /// Return the file's total size.
    ///
    #[inline]
    fn len(&self) -> u64 {
        self.state.len()
    }

    /// Return the file's [Metadata] if exists.
    ///
    #[inline]
    pub fn metadata(&self) -> Option<Metadata> {
        self.state.metadata()
    }

    /// Fill and return the buffer up to the specified size.
    ///
    pub async fn peek(&mut self, count: u64) -> io::Result<&[u8]> {
        // Fill the buffer
        let filled = self.buf_remaining();
        let len = match count.checked_sub(filled) {
            Some(0) | None => count,
            Some(delta) => {
                let nonblock = true;
                let recv = self.read(delta, nonblock).await?;
                filled.saturating_add(recv)
            }
        };

        // Return the filled buffer
        let buf = self.state.buf();
        Ok(&buf[..host_len(len)])
    }

    /// Fill and return the buffer up to the end (EOF).
    ///
    pub async fn peek_to_end(&mut self) -> io::Result<&[u8]> {
        let count = self.remaining().unwrap_or(u64::MAX);
        self.peek(count).await
    }

    /// Return the current file cursor position.
    ///
    #[inline]
    fn pos(&self) -> u64 {
        self.state.pos()
    }

    /// Fill the buffer up from the last buffer with the specified length.
    ///
    async fn read(&mut self, count: u64, nonblock: bool) -> io::Result<u64> {
        match self.filter.as_mut() {
            Some(filter) => filter.read(&mut self.state, count, nonblock).await,
            None => self.state.read(count, nonblock).await,
        }
    }

    /// Return the remaining size.
    ///
    #[inline]
    pub fn remaining(&self) -> Option<u64> {
        self.state.remaining()
    }

    /// Reserve the file space.
    /// Return the allocated size.
    ///
    #[inline]
    pub async fn reserve(&mut self, additional: u64) -> io::Result<u64> {
        self.state.reserve(additional).await
    }

    /// Change the buffer cursor into the given position.
    ///
    pub async fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        // Validate the position
        let last_pos = self.pos();
        let len = self.len();
        debug_assert!(last_pos <= len);

        // Seek the data
        let new_pos = match pos {
            io::SeekFrom::Current(delta) => last_pos.saturating_add_signed(delta),
            io::SeekFrom::End(delta) => len.saturating_add_signed(delta),
            io::SeekFrom::Start(pos) => pos,
        };

        // Clamp the new position
        let diff = self.state.set_pos(new_pos).abs_diff(last_pos);
        Ok(diff)
    }

    /// Change the I/O filter.
    ///
    #[inline]
    pub fn set_filter(&mut self, filter: DynFileFilter) {
        self.filter = Some(filter)
    }

    /// Specify the file size.
    /// It **cannot** trancate the size.
    ///
    #[inline]
    pub fn set_len(&mut self, len: usize) {
        let len = dma_len(len).max(self.len());
        self.state.set_len_unchunked(len)
    }

    /// Copy a file to the destination of a specified length.
    /// Flush the buffer ahead if exists.
    ///
    pub async fn splice(&mut self, dst: &mut Self, count: u64) -> io::Result<u64> {
        // Clamp the length
        let count = count.min(self.remaining().unwrap_or(u64::MAX));

        match self.filter.as_mut() {
            Some(filter) => filter.splice(&mut self.state, dst, count).await,
            None => self.state.splice(&mut dst.state, count).await,
        }
    }

    /// Flush the current [DynFileState].
    ///
    #[inline]
    pub fn state(&mut self) -> &mut DynFileState {
        &mut self.state
    }

    /// Sync the file.
    ///
    #[inline]
    pub async fn sync(&mut self) -> io::Result<()> {
        self.state.sync().await
    }

    /// Write the given data directly.
    /// Flush the buffer ahead if exists.
    ///
    pub async fn write(&mut self, src: &[u8]) -> io::Result<u64> {
        match self.filter.as_mut() {
            Some(filter) => filter.write(&mut self.state, src).await,
            None => self.state.write(src).await,
        }
    }

    /// Write the given data into the buffer.
    ///
    #[inline]
    pub fn write_buffer(&mut self, src: &[u8]) -> u64 {
        self.state.write_buffer(src)
    }

    /// Create a [FileWriter] within a closure.
    /// If the writer has been dropped, the buffer would be flushed.
    ///
    #[inline]
    pub fn write_buffer_with<F>(&mut self, f: F)
    where
        F: FnOnce(&mut BytesMut),
    {
        let writer = self.state.buf_mut_raw();
        f(writer)
    }
}

/// A borrowed buffer.
///
pub struct BorrowedBuf<'a> {
    state: &'a mut DynFileState,
}

impl AsRef<[u8]> for BorrowedBuf<'_> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.state.buf()
    }
}

impl BorrowedBuf<'_> {
    #[inline]
    pub fn skip(&mut self, count: u64) {
        self.state.skip(count)
    }
}

/// An owned buffer.
///
#[must_use = "use `skip` instead"]
pub struct OwnedBuf<'a, T = DynFileState>
where
    T: FileState,
{
    range: Range<usize>,
    state: &'a mut T,
}

impl<T> AsRef<[u8]> for OwnedBuf<'_, T>
where
    T: FileState,
{
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.state.buf_raw()[self.range.clone()]
    }
}

impl<T> Drop for OwnedBuf<'_, T>
where
    T: FileState,
{
    #[inline]
    fn drop(&mut self) {
        let count = dma_len(self.range.end - self.range.start);
        self.state.skip(count)
    }
}

pub trait FileIO
where
    Self: Send,
{
    /// Convert it into a `DynFile` with given `mode`.
    /// This method is cheap if there is no actual converting.
    ///
    fn into_dyn(self, mode: BuiltinFileMode) -> impl Future<Output = DynFile> + Send
    where
        Self: Sized;

    /// Convert the given `DynFile`.
    /// This method is cheap if there is no actual converting.
    ///
    fn downcast(file: DynFile) -> impl Future<Output = Self> + Send
    where
        Self: Sized;
}

impl FileIO for Vec<u8> {
    #[inline]
    async fn into_dyn(self, mode: BuiltinFileMode) -> DynFile {
        DynFile::from_bytes(::bytes::BytesMut::from(::bytes::Bytes::from(self)), mode)
    }

    #[inline]
    async fn downcast(mut file: DynFile) -> Self {
        file.state.drain().into()
    }
}

impl FileIO for BytesMut {
    #[inline]
    async fn into_dyn(self, mode: BuiltinFileMode) -> DynFile {
        DynFile::from_bytes(self, mode)
    }

    #[inline]
    async fn downcast(mut file: DynFile) -> Self {
        file.state.drain()
    }
}

#[derive(Copy, Clone, Debug)]
pub struct PersistentFd(pub fd::AnyFd);

impl FileIO for PersistentFd {
    async fn into_dyn(self, mode: BuiltinFileMode) -> DynFile {
        DynFile::from_pipe_persistent(self.0, mode)
    }

    async fn downcast(file: DynFile) -> Self {
        let fd = file.state.into_fd().unwrap_or(fd::AnyFd::null());
        Self(fd)
    }
}

#[derive(Copy, Clone, Debug)]
pub struct SocketFd(pub fd::AnyFd);

impl FileIO for SocketFd {
    async fn into_dyn(self, mode: BuiltinFileMode) -> DynFile {
        DynFile::from_pipe_socket(self.0, mode)
    }

    async fn downcast(file: DynFile) -> Self {
        let fd = file.state.into_fd().unwrap_or(fd::AnyFd::null());
        Self(fd)
    }
}
