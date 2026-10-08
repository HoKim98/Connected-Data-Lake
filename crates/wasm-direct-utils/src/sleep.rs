use core::{hint::spin_loop, time::Duration};
use std::time::Instant;

use crate::consts::DEFAULT_ITERATIONS;

/// A precise timer that spins on the clock.
pub struct SpinSleep {
    elapsed: Duration,
    instant: Instant,
    overhead: Duration,
}

impl Default for SpinSleep {
    #[inline]
    fn default() -> Self {
        Self::with_iterations(DEFAULT_ITERATIONS)
    }
}

impl SpinSleep {
    /// Creates a [`SpinSleep`] that measures the overhead of one clock reading
    /// over `iterations` readings.
    ///
    /// # Panics
    ///
    /// Panics if the `iterations` is zero.
    #[cold]
    pub fn with_iterations(iterations: u32) -> Self {
        debug_assert!(iterations > 0, "a timer runs one or more iterations");

        // Warm-up `elapsed`
        let mut instant = Instant::now();
        #[expect(
            unused_assignments,
            reason = "the first reading warms the clock and is overwritten \
                      before any measurement is kept"
        )]
        let mut elapsed = instant.elapsed();
        let mut num_iter = 0;

        // Estimate `elapsed`
        instant = Instant::now();
        loop {
            elapsed = instant.elapsed();
            num_iter += 1;
            if num_iter >= iterations {
                break;
            }
            spin_loop()
        }
        Self {
            elapsed: Duration::ZERO,
            instant,
            overhead: elapsed / iterations,
        }
    }

    /// Returns the estimated overhead per iteration.
    #[inline]
    pub fn overhead(&self) -> Duration {
        self.overhead
    }

    /// Spins for `duration`, minus the measured overhead, reading the clock
    /// at least once.
    #[cold]
    pub fn sleep(&mut self, duration: Duration) {
        let duration = duration.saturating_sub(self.overhead);

        // Estimate `elapsed`
        self.instant = Instant::now();
        loop {
            self.elapsed = self.instant.elapsed();
            if self.elapsed >= duration {
                break;
            }
            spin_loop()
        }
    }
}
