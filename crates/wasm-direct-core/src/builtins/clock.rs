use jiff::Timestamp;

use crate::{primitive::U64Primitive, result::Result, time::Duration};

#[::wasm_direct_bindgen::attribute_interface_internal]
pub trait Clock {
    /// Fills the destination with random bytes supplied by the runtime.
    #[inline]
    async fn fill_random(&self, dst: &mut [u8]) -> Result<()> {
        if dst.is_empty() {
            return Ok(());
        }
        let dst_ptr = dst.as_mut_ptr();
        let dst_len = dst.len().to_u64();
        unsafe { self.fill_random_raw(dst_ptr, dst_len).await }
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn fill_random_raw(
        &self,
        dst_ptr: *mut u8,
        dst_len: u64,
    ) -> Result<()>;

    #[inline]
    async fn wall_clock_now(&self) -> Result<Timestamp> {
        // Call
        let duration = unsafe { self.wall_clock_now_raw().await? };

        // Convert
        let timestamp = Timestamp::try_from(duration)?;
        Ok(timestamp)
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn wall_clock_now_raw(&self) -> Result<Duration>;
}

#[cfg(feature = "getrandom")]
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    _dest: *mut u8,
    _len: usize,
) -> ::core::result::Result<(), ::getrandom::Error> {
    // TODO: To be implemented!
    todo!()
}

#[cfg(test)]
mod tests {
    use core::{
        cell::Cell,
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    use super::*;

    struct EmptyClock(Cell<bool>);

    impl Clock for EmptyClock {
        async unsafe fn fill_random_raw(
            &self,
            _dst_ptr: *mut u8,
            _dst_len: u64,
        ) -> Result<()> {
            self.0.set(true);
            Ok(())
        }

        async unsafe fn wall_clock_now_raw(&self) -> Result<Duration> {
            unreachable!()
        }
    }

    #[test]
    fn empty_random_fill_skips_the_raw_interface() {
        let clock = EmptyClock(Cell::new(false));
        let mut dst = [];
        let mut future = pin!(Clock::fill_random(&clock, &mut dst));
        let mut cx = Context::from_waker(Waker::noop());

        assert!(matches!(future.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        assert!(!clock.0.get());
    }
}
