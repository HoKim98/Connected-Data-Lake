use core::{
    fmt,
    hint::{black_box, spin_loop},
    ops,
    pin::pin,
    task::{Context, Waker},
    time::Duration,
};
use std::time::Instant;

use crate::consts::{
    DEFAULT_ITERATIONS,
    bench::{CLOCK_UNITS, DURATION_UNITS, MIN_CYCLE},
};

/// Writes `value` in the first of `units` whose least decimal exponent it
/// reaches, scaled into that unit; a reading under [`MIN_CYCLE`] comes from a
/// void routine such as `|| {}` and prints as `0`.
fn write_scaled(
    f: &mut fmt::Formatter<'_>,
    value: f64,
    units: &[(f64, f64, &str)],
) -> fmt::Result {
    if value < MIN_CYCLE {
        return f.write_str("0");
    }
    let log10 = value.log10();
    for &(exponent, scale, unit) in units {
        if log10 >= exponent {
            return write!(f, "{:.02}{unit}", value * scale);
        }
    }
    write!(f, "{value:.02}")
}

/// A precise benchmark's estimated CPU clocks.
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Copy, Clone)]
#[must_use]
pub struct BenchmarkClocks(BenchmarkDuration);

impl fmt::Debug for BenchmarkClocks {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for BenchmarkClocks {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_scaled(f, 1.0 / self.0.elapsed_sec, &CLOCK_UNITS)
    }
}

/// A precise benchmark's estimated duration.
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Copy, Clone)]
#[must_use]
pub struct BenchmarkDuration {
    elapsed_sec: f64,
}

const impl ops::Add for BenchmarkDuration {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self::Output {
        Self {
            elapsed_sec: self.elapsed_sec + rhs.elapsed_sec,
        }
    }
}

const impl ops::Div for BenchmarkDuration {
    type Output = BenchmarkCycles;

    #[inline]
    fn div(self, rhs: Self) -> Self::Output {
        BenchmarkCycles(self.elapsed_sec / rhs.elapsed_sec)
    }
}

const impl ops::Div<BenchmarkCycles> for BenchmarkDuration {
    type Output = BenchmarkClocks;

    #[inline]
    fn div(self, rhs: BenchmarkCycles) -> Self::Output {
        BenchmarkClocks(Self {
            elapsed_sec: self.elapsed_sec / rhs.0,
        })
    }
}

impl BenchmarkDuration {
    /// Returns the estimated duration as `f64`.
    #[inline]
    pub const fn as_f64(&self) -> f64 {
        self.elapsed_sec
    }
}

impl fmt::Debug for BenchmarkDuration {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for BenchmarkDuration {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_scaled(f, self.elapsed_sec, &DURATION_UNITS)
    }
}

/// A precise benchmark's estimated CPU cycles.
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Copy, Clone)]
#[must_use]
pub struct BenchmarkCycles(f64);

impl BenchmarkCycles {
    /// Returns the estimated CPU cycles as `f64`.
    #[inline]
    pub const fn as_f64(&self) -> f64 {
        self.0
    }
}

impl fmt::Debug for BenchmarkCycles {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for BenchmarkCycles {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.0}", self.as_f64().round())
    }
}

/// A precise benchmark statistics.
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Copy, Clone)]
#[must_use = "a benchmark reports its statistics; a warmup discards them \
              with `let _`"]
pub struct BenchmarkStat {
    elapsed: Duration,
    overhead_call_sec: f64,
    overhead_instant_sec: f64,
    iterations: u32,
    iterations_batch: u32,
    unit_cycle: BenchmarkDuration,
}

impl BenchmarkStat {
    /// Returns the elapsed CPU clocks.
    #[inline]
    pub const fn clocks(&self) -> BenchmarkClocks {
        BenchmarkClocks(self.unit_cycle)
    }

    /// Returns the elapsed CPU cycles.
    #[inline]
    pub const fn cycles(&self) -> BenchmarkCycles {
        self.elapsed() / self.unit_cycle
    }

    /// Returns the elapsed time.
    pub const fn elapsed(&self) -> BenchmarkDuration {
        let &Self {
            elapsed,
            overhead_call_sec,
            overhead_instant_sec,
            iterations,
            iterations_batch,
            unit_cycle: _,
        } = self;

        // Every benchmark runs one or more iterations
        debug_assert!(iterations > 0);
        debug_assert!(iterations_batch > 0);

        let iterations_float = f64::from(iterations);
        let iterations_batch_float = f64::from(iterations_batch);
        let total_iterations = iterations_float * iterations_batch_float;

        let overhead_call_unit = overhead_call_sec;
        let overhead_instant_unit = overhead_instant_sec / iterations_float;
        let overhead_unit = overhead_call_unit + overhead_instant_unit;

        let elapsed_unit = elapsed.as_secs_f64() / total_iterations;
        let elapsed_pure = (elapsed_unit - overhead_unit).max(0.0);
        BenchmarkDuration {
            elapsed_sec: elapsed_pure,
        }
    }
}

impl fmt::Debug for BenchmarkStat {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BenchmarkStat")
            .field("clocks", &self.clocks())
            .field("cycles", &self.cycles())
            .field("elapsed", &self.elapsed())
            .finish()
    }
}

impl fmt::Display for BenchmarkStat {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.elapsed().fmt(f)
    }
}

/// A precise benchmarker.
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct Benchmarker {
    overhead_call_sec: f64,
    overhead_instant_sec: f64,
    unit_cycle: BenchmarkDuration,
}

impl Default for Benchmarker {
    #[inline]
    fn default() -> Self {
        Self::with_iterations(DEFAULT_ITERATIONS)
    }
}

impl Benchmarker {
    /// Creates a [`Benchmarker`] that measures the overhead a benchmark of
    /// `iterations` calls carries, ahead of any benchmark.
    ///
    /// # Panics
    ///
    /// Panics if the `iterations` is zero.
    #[cold]
    pub fn with_iterations(iterations: u32) -> Self {
        debug_assert!(
            iterations > 0,
            "a benchmark runs one or more iterations"
        );
        let iterations_float = f64::from(iterations);

        // Warm-up `elapsed`
        let mut instant = Instant::now();
        let mut elapsed = instant.elapsed();
        let mut num_iter = 0;

        // Estimate `elapsed`
        instant = Instant::now();
        while num_iter < iterations {
            elapsed = instant.elapsed();
            num_iter = num_iter.saturating_add(1);
            spin_loop()
        }
        let overhead_instant_sec = elapsed.as_secs_f64() / iterations_float;

        // Estimate `function call (void; 0 clock)`
        instant = Instant::now();
        num_iter = 0;
        {
            let f = move || {};
            while num_iter < iterations {
                #[expect(
                    clippy::unit_arg,
                    reason = "the unit the call answers is what is handed to \
                              `black_box`, which is what keeps the call"
                )]
                black_box(f());
                num_iter = num_iter.saturating_add(1);
            }
        }
        let overhead_call_sec =
            instant.elapsed().as_secs_f64() / iterations_float;

        // Define `add` intrinsic
        let mut x: i32 = 0;
        let mut routine = || x = x.wrapping_add(black_box(1));

        // Estimate `function call (add; 1 clock)`
        instant = Instant::now();
        num_iter = 0;
        {
            let mut f = move || routine();
            while num_iter < iterations {
                #[expect(
                    clippy::unit_arg,
                    reason = "the unit the call answers is what is handed to \
                              `black_box`, which is what keeps the call"
                )]
                black_box(f());
                num_iter = num_iter.saturating_add(1);
            }
        }
        let unit_cycle = BenchmarkDuration {
            elapsed_sec: instant.elapsed().as_secs_f64() / iterations_float,
        };

        Self {
            overhead_call_sec,
            overhead_instant_sec,
            unit_cycle,
        }
    }

    /// Collects statistics by calling `routine` in batches of `iterations`
    /// calls until `timeout` passes, measuring the time each iteration takes.
    ///
    /// The routine runs at least one batch, so a `timeout` of
    /// [`Duration::ZERO`] runs exactly one batch of `iterations` calls.
    ///
    /// # Panics
    ///
    /// Panics if the `iterations` is zero.
    #[cold]
    pub fn benchmark<F>(
        &self,
        timeout: Duration,
        iterations: u32,
        mut routine: F,
    ) -> BenchmarkStat
    where
        F: FnMut(),
    {
        debug_assert!(
            iterations > 0,
            "a benchmark runs one or more iterations"
        );

        // Warm-up `elapsed`
        let mut instant = Instant::now();
        #[expect(
            unused_assignments,
            reason = "the first reading warms the clock and is overwritten \
                      before any measurement is kept"
        )]
        let mut elapsed = instant.elapsed();
        let mut num_iter;
        let mut num_iter_batch: u32 = 0;

        // Estimate `function call`
        instant = Instant::now();
        loop {
            num_iter = 0;
            while num_iter < iterations {
                #[expect(
                    clippy::unit_arg,
                    reason = "the unit the call answers is what is handed to \
                              `black_box`, which is what keeps the call"
                )]
                black_box(routine());
                num_iter = num_iter.saturating_add(1);
            }

            num_iter_batch = num_iter_batch.saturating_add(1);
            elapsed = instant.elapsed();
            if elapsed >= timeout {
                break;
            }
            spin_loop()
        }
        BenchmarkStat {
            elapsed,
            overhead_call_sec: self.overhead_call_sec,
            overhead_instant_sec: self.overhead_instant_sec,
            iterations,
            iterations_batch: num_iter_batch,
            unit_cycle: self.unit_cycle,
        }
    }

    /// Collects statistics as [`Self::benchmark`] does, busy-polling each
    /// future `routine` answers to completion inside the measured call.
    #[inline]
    pub async fn benchmark_async<F>(
        &self,
        timeout: Duration,
        iterations: u32,
        mut routine: F,
    ) -> BenchmarkStat
    where
        F: AsyncFnMut(),
    {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Busy-poll
        let routine = move || {
            let future = routine();
            let mut pinned = pin!(future);
            while pinned.as_mut().poll(&mut cx).is_pending() {}
        };

        self.benchmark(timeout, iterations, routine)
    }

    /// Returns the estimated function call overhead per iteration.
    #[inline]
    pub fn overhead_call(&self) -> Duration {
        Duration::from_secs_f64(self.overhead_call_sec)
    }

    /// Returns the estimated instant overhead per iteration.
    #[inline]
    pub fn overhead_instant(&self) -> Duration {
        Duration::from_secs_f64(self.overhead_instant_sec)
    }

    /// Preheats the CPU for `duration` so its clock speed settles, then
    /// measures the overhead again.
    pub fn warmup(&mut self, duration: Duration) {
        // Define `add` intrinsic
        let mut x: i32 = 0;
        let routine = || x = x.wrapping_add(black_box(1));

        // Warmup
        let timeout = duration;
        let iterations = DEFAULT_ITERATIONS;
        let _ = self.benchmark(timeout, iterations, routine);

        // Update
        *self = Self::with_iterations(iterations)
    }
}
