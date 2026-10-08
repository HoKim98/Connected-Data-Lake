//! Minimal, integer-only timing authority for individual experiment trials.
//!
//! The timer deliberately performs no sampling, formatting, allocation, or
//! serialization between its start and stop observations. Callers decide the
//! trial boundary and persist the returned record only after stopping it.

mod consts;

use std::{io, mem::MaybeUninit};

use crate::consts::NANOS_PER_SECOND;
pub use crate::consts::{CLOCK_ID, TRIAL_SCHEMA};

/// A completed integer-nanosecond trial observation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TrialTiming {
    /// Raw-clock observation immediately before the declared trial boundary.
    pub start_ns: u64,
    /// Raw-clock observation immediately after the declared trial boundary.
    pub stop_ns: u64,
    /// Checked difference between [`Self::stop_ns`] and [`Self::start_ns`].
    pub elapsed_ns: u64,
}

/// An active per-trial timer.
///
/// `TrialTimer` is intentionally neither `Clone` nor `Copy`, and [`Self::stop`]
/// consumes it. Safe Rust therefore permits exactly one completed observation
/// for each successful call to [`Self::start`].
#[derive(Debug)]
#[must_use = "a started trial timer must be stopped to produce a timing record"]
pub struct TrialTimer {
    start_ns: u64,
}

impl TrialTimer {
    /// Observes the raw monotonic clock at the declared start boundary.
    pub fn start() -> io::Result<Self> {
        read_clock_ns().map(|start_ns| Self { start_ns })
    }

    /// Consumes the timer and observes the raw monotonic clock at the declared
    /// stop boundary.
    pub fn stop(self) -> io::Result<TrialTiming> {
        let stop_ns = read_clock_ns()?;
        let elapsed_ns = stop_ns.checked_sub(self.start_ns).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{CLOCK_ID} moved backwards: start={} ns, stop={stop_ns} \
                     ns",
                    self.start_ns
                ),
            )
        })?;

        Ok(TrialTiming {
            start_ns: self.start_ns,
            stop_ns,
            elapsed_ns,
        })
    }
}

/// Returns the kernel-reported resolution of [`CLOCK_ID`] in nanoseconds.
pub fn clock_resolution_ns() -> io::Result<u64> {
    let resolution = read_clock_resolution()?;
    let resolution_ns = timespec_to_ns(resolution)?;

    if resolution_ns == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{CLOCK_ID} reported a zero resolution"),
        ));
    }

    Ok(resolution_ns)
}

cfg_select! {
    any(target_os = "android", target_os = "linux") => {
        /// Observes [`CLOCK_ID`] in nanoseconds.
        fn read_clock_ns() -> io::Result<u64> {
            let mut observation = MaybeUninit::<::libc::timespec>::uninit();

            // SAFETY: `clock_gettime` initializes the pointed-to `timespec`
            // when it returns zero. The value is assumed initialized only on
            // that success path.
            let result = unsafe {
                ::libc::clock_gettime(
                    ::libc::CLOCK_MONOTONIC_RAW,
                    observation.as_mut_ptr(),
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: the successful call above initialized the entire
            // `timespec`.
            timespec_to_ns(unsafe { observation.assume_init() })
        }

        /// Reads the kernel-reported resolution of [`CLOCK_ID`].
        fn read_clock_resolution() -> io::Result<::libc::timespec> {
            let mut resolution = MaybeUninit::<::libc::timespec>::uninit();

            // SAFETY: `clock_getres` initializes the pointed-to `timespec`
            // when it returns zero. The value is assumed initialized only on
            // that success path.
            let result = unsafe {
                ::libc::clock_getres(
                    ::libc::CLOCK_MONOTONIC_RAW,
                    resolution.as_mut_ptr(),
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: the successful call above initialized the entire
            // `timespec`.
            Ok(unsafe { resolution.assume_init() })
        }
    },
    _ => {
        /// Answers that [`CLOCK_ID`] stays unavailable on this target.
        fn read_clock_ns() -> io::Result<u64> {
            Err(unsupported_clock_error())
        }

        /// Answers that [`CLOCK_ID`] stays unavailable on this target.
        fn read_clock_resolution() -> io::Result<::libc::timespec> {
            Err(unsupported_clock_error())
        }

        /// Builds the error a target without [`CLOCK_ID`] answers.
        fn unsupported_clock_error() -> io::Error {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{CLOCK_ID} is unavailable on this target"),
            )
        }
    },
}

/// Converts a `timespec` into whole nanoseconds.
fn timespec_to_ns(value: ::libc::timespec) -> io::Result<u64> {
    let seconds = u64::try_from(value.tv_sec).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{CLOCK_ID} reported negative seconds: {}", value.tv_sec),
        )
    })?;
    let nanoseconds = u64::try_from(value.tv_nsec).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{CLOCK_ID} reported negative subsecond nanoseconds: {}",
                value.tv_nsec
            ),
        )
    })?;

    if nanoseconds >= NANOS_PER_SECOND {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{CLOCK_ID} reported invalid subsecond nanoseconds: \
                 {nanoseconds}"
            ),
        ));
    }

    seconds
        .checked_mul(NANOS_PER_SECOND)
        .and_then(|whole_seconds| whole_seconds.checked_add(nanoseconds))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{CLOCK_ID} observation overflows u64 nanoseconds: {} s + \
                     {nanoseconds} ns",
                    value.tv_sec
                ),
            )
        })
}
