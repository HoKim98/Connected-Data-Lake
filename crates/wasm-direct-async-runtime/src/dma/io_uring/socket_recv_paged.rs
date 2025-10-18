use std::fmt;

use crate::{buf::PagedBytesMut, ops};

#[repr(transparent)]
pub(super) struct Context<'a>(super::socket_recv::Context<'a, PagedBytesMut>);

impl<'a> fmt::Debug for Context<'a> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<'a> ::core::ops::Deref for Context<'a> {
    type Target = super::socket_recv::Context<'a, PagedBytesMut>;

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
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::SocketRecvPaged<'a>,
    ) -> Option<Self> {
        let ops::opcode::SocketRecvPaged {
            src,
            dst,
            len,
            nonblock,
            ret,
        } = op;

        let op = super::socket_recv::Op {
            src,
            dst,
            len,
            nonblock,
            ret,
        };

        super::socket_recv::Context::from_raw(queue, op).map(Self)
    }
}
