use std::fmt;

use bytes::BytesMut;

use crate::ops;

#[repr(transparent)]
pub(super) struct Context<'a>(super::read::Context<'a, BytesMut>);

impl<'a> fmt::Debug for Context<'a> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<'a> ::core::ops::Deref for Context<'a> {
    type Target = super::read::Context<'a, BytesMut>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'a> ::core::ops::DerefMut for Context<'a> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<'a> Context<'a> {
    #[inline]
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::ReadBytes<'a>) -> Option<Self> {
        let ops::opcode::ReadBytes {
            src,
            src_offset,
            dst,
            len,
            ret,
        } = op;

        let op = super::read::Op {
            src,
            src_offset,
            dst,
            len,
            ret,
        };

        super::read::Context::from_raw(queue, op).map(Self)
    }
}
