extern crate std;

use core::{
    fmt,
    hint::{black_box, spin_loop},
    ops,
    time::Duration,
};
use std::{
    pin::pin,
    task::{Context, Waker},
    time::Instant,
};

pub(super) const DEFAULT_ITERATIONS: u32 = 1_000_000;

const MAX_CLOCKS: f64 = 20.0e9; // 20 GHz
const MIN_CYCLE: f64 = 1.0 / MAX_CLOCKS;

/// A precise benchmark's estimated CPU clocks.
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Copy, Clone)]
#[must_use]
pub struct BenchmarkClocks(BenchmarkDuration);

impl fmt::Debug for BenchmarkClocks {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for BenchmarkClocks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cycles_sec = 1.0 / self.0.elapsed_sec;
        if cycles_sec < MIN_CYCLE {
            // The function should be void
            // i.e. `f = || {};`
            return write!(f, "0");
        }
        let log10 = cycles_sec.log10();

        let value;
        let unit;
        if log10 >= 9.0 {
            value = cycles_sec / 1e09;
            unit = "GHz";
        } else if log10 >= 6.0 {
            value = cycles_sec / 1e06;
            unit = "MHz";
        } else if log10 >= 3.0 {
            value = cycles_sec / 1e03;
            unit = "KHz";
        } else {
            value = cycles_sec / 1e00;
            unit = "Hz";
        }
        write!(f, "{value:.02}{unit}")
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
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for BenchmarkDuration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { elapsed_sec } = *self;
        if elapsed_sec < MIN_CYCLE {
            // The function should be void
            // i.e. `f = || {};`
            return write!(f, "0");
        }
        let log10 = elapsed_sec.log10();

        let value;
        let unit;
        if log10 < -9.0 {
            value = elapsed_sec * 1e12;
            unit = "ps";
        } else if log10 < -6.0 {
            value = elapsed_sec * 1e09;
            unit = "ns";
        } else if log10 < -3.0 {
            value = elapsed_sec * 1e06;
            unit = "us";
        } else if log10 < -0.0 {
            value = elapsed_sec * 1e03;
            unit = "ms";
        } else {
            value = elapsed_sec;
            unit = "s";
        }
        write!(f, "{value:.02}{unit}")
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
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for BenchmarkCycles {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:.0}", self.as_f64().round())
    }
}

/// A precise benchmark statistics.
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Copy, Clone)]
#[must_use = "Benchmark results should be used unless it is a warmup"]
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

        // The `iterations` should be positive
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
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
    /// Creates a new [Benchmarker] with given `iterations`.
    /// Preliminarily measure the overhead incurred during the benchmark phase
    /// for a given number of `iterations`.
    ///
    /// # Panics
    ///
    /// Panics if the `iterations` is zero.
    #[cold]
    pub fn with_iterations(iterations: u32) -> Self {
        debug_assert!(iterations > 0, "Cannot iterate with zero");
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

    /// Collect statistics by repeatedly calling a given `routine` for a
    /// `timeout` period. The time required for each `iteration` is
    /// measured.
    ///
    /// Even if `timeout` is set to [Duration::ZERO], the operation will occur
    /// at least once. If you only want to call the routine for the number
    /// of iterations, set it to [Duration::ZERO].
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
        debug_assert!(iterations > 0, "Cannot benchmark with zero iterations");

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

        // busy-poll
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

    /// Preheat the CPU to ensure stable clock speeds.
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
