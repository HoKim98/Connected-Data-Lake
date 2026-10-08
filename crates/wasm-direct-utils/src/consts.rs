//! Every constant this crate defines.

/// The iterations a [`Benchmarker`](crate::bench::Benchmarker) and a
/// [`SpinSleep`](crate::sleep::SpinSleep) measure their overhead over.
pub(crate) const DEFAULT_ITERATIONS: u32 = 1_000_000;

pub(crate) mod bench {
    /// The units a clock rate prints in, the fastest first: the least decimal
    /// exponent of a rate each one takes, the scale into it, and its name.
    pub(crate) const CLOCK_UNITS: [(f64, f64, &str); 4] = [
        (9.0, 1e-9, "GHz"),
        (6.0, 1e-6, "MHz"),
        (3.0, 1e-3, "KHz"),
        (f64::NEG_INFINITY, 1.0, "Hz"),
    ];

    /// The units a duration prints in, the longest first: the least decimal
    /// exponent of a duration each one takes, the scale into it, and its name.
    pub(crate) const DURATION_UNITS: [(f64, f64, &str); 5] = [
        (0.0, 1.0, "s"),
        (-3.0, 1e3, "ms"),
        (-6.0, 1e6, "us"),
        (-9.0, 1e9, "ns"),
        (f64::NEG_INFINITY, 1e12, "ps"),
    ];

    /// The fastest clock a benchmark resolves, 20 GHz.
    pub(crate) const MAX_CLOCKS: f64 = 20.0e9;

    /// The shortest cycle a benchmark resolves; a shorter reading prints as
    /// zero.
    pub(crate) const MIN_CYCLE: f64 = 1.0 / MAX_CLOCKS;
}
