use crate::{buf::Buf, primitive::BigPrimitive, work_queue::WorkQueueEntry};

use super::buf::EPipeBuf;

/// An `ePipe` handler ID.
pub type EPipeSize = u64;

/// A FFI-compatible `ePipe` handler entry.
#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct EPipeEntry {
    /// Handler identifier
    handler_id: EPipeSize,

    /// Generic Index
    index: EPipeSize,

    /// Buffer index
    buf_index: EPipeSize,

    /// Buffer size
    buf_size: EPipeSize,
}

impl EPipeEntry {
    /// Creates a new [`EPipeEntry`] without linking to a buffer.
    #[inline]
    pub const fn without_buf(handler_id: EPipeSize) -> Self {
        Self {
            handler_id,
            index: 0,
            buf_index: 0,
            buf_size: 0,
        }
    }

    /// Creates a new [`EPipeEntry`] with a given buffer.
    #[inline]
    pub fn with_buf(
        handler_id: EPipeSize,
        index: EPipeSize,
        buf: EPipeBuf,
    ) -> Self {
        Self {
            handler_id,
            index,
            buf_size: EPipeSize::from_usize(buf.len()),
            buf_index: buf.leak(),
        }
    }

    /// Returns a guest-side buffer index.
    #[inline]
    pub const fn buf_index(&self) -> EPipeSize {
        self.buf_index
    }

    /// Returns a guest-side buffer size.
    #[inline]
    pub const fn buf_size(&self) -> EPipeSize {
        self.buf_size
    }

    /// Returns an handler identifier.
    #[inline]
    pub const fn handler_id(&self) -> EPipeSize {
        self.handler_id
    }

    /// Returns a generic index.
    #[inline]
    pub const fn index(&self) -> Option<EPipeSize> {
        match self.buf_size() {
            0 => None,
            _ => Some(self.index),
        }
    }
}

const impl WorkQueueEntry<EPipeSize> for EPipeEntry {
    #[inline]
    fn work_id(&self) -> EPipeSize {
        self.handler_id
    }
}
