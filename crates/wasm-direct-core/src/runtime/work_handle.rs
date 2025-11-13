use core::{
    pin::Pin,
    task::{Context, Poll},
};

/// A work handle trait.
pub trait WorkHandle: Future<Output = ()> {
    #[inline]
    fn block(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.poll(cx)
    }

    /// Terminates the work. Returns [`Poll::Ready`] if the work is ready to be
    /// dropped.
    #[inline]
    fn terminate(&mut self) -> Poll<()> {
        Poll::Ready(())
    }
}
