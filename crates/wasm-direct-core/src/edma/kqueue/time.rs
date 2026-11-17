use core::{
    mem::MaybeUninit,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use crate::{consts, error::Error, result::Result};

impl crate::builtins::time::Time for super::LocalKqueue {
    #[inline]
    async fn sleep_raw(&self, secs: u64, nanos: u32) -> Result<()> {
        let deadline = self::now()?.saturating_add(Duration::new(secs, nanos));
        Sleep {
            deadline,
            timer: None,
        }
        .await
    }
}

/// A sleep until `deadline` on the monotonic clock, waiting on one timer of
/// the queue at a time.
struct Sleep {
    deadline: Duration,
    timer: Option<usize>,
}

impl Future for Sleep {
    type Output = Result<()>;

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Self::Output> {
        // Forget the timer of the turn before
        if let Some(timer) = self.timer.take() {
            super::forget(timer);
        }

        let now = match self::now() {
            Ok(now) => now,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let left = self.deadline.saturating_sub(now);
        if left.is_zero() {
            return Poll::Ready(Ok(()));
        }

        // Wait on a timer of the queue
        let nanos = isize::try_from(left.as_nanos()).unwrap_or(isize::MAX);
        match super::sleep(nanos, cx.waker()) {
            Some(timer) => {
                self.timer = Some(timer);
                Poll::Pending
            }
            None => Poll::Ready(Err(Error::last_os_error())),
        }
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        // Forget the timer of a sleep that ends before its deadline
        if let Some(timer) = self.timer.take() {
            super::forget(timer);
        }
    }
}

/// Reads the monotonic clock.
#[inline]
fn now() -> Result<Duration> {
    let mut timespec = MaybeUninit::uninit();
    // SAFETY: Valid parameters
    if unsafe {
        ::libc::clock_gettime(consts::CLOCK_MONOTONIC, timespec.as_mut_ptr())
    } == -1
    {
        return Err(Error::last_os_error());
    }

    // SAFETY: The output is ready.
    let ::libc::timespec { tv_sec, tv_nsec } =
        unsafe { timespec.assume_init() };
    Ok(Duration::new(
        u64::try_from(tv_sec).unwrap_or_default(),
        u32::try_from(tv_nsec).unwrap_or_default(),
    ))
}
