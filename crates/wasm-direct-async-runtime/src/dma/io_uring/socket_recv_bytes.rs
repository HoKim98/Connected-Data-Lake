use std::fmt;

use bytes::BytesMut;

use crate::ops;

#[repr(transparent)]
pub(super) struct Context<'a>(super::socket_recv::Context<'a, BytesMut>);

impl<'a> fmt::Debug for Context<'a> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<'a> ::core::ops::Deref for Context<'a> {
    type Target = super::socket_recv::Context<'a, BytesMut>;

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
        op: ops::opcode::SocketRecvBytes<'a>,
    ) -> Option<Self> {
        let ops::opcode::SocketRecvBytes {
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
