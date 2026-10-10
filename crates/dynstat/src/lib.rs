//! Minimal, integer-only timing authority for individual experiment trials.
//!
//! The timer performs exactly two clock reads, one at each boundary, and
//! samples, formats, allocates and serializes only outside them. Callers
//! decide the trial boundary and persist the returned record after stopping
//! it.

mod consts;

use std::{fmt, io, mem::MaybeUninit};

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
/// `TrialTimer` stays unique and [`Self::stop`] consumes it, so safe Rust
/// yields exactly one completed observation for each successful call to
/// [`Self::start`].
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
        let elapsed_ns =
            stop_ns.checked_sub(self.start_ns).ok_or_else(|| {
                invalid_clock_data(format_args!(
                    "moved backwards: start={} ns, stop={stop_ns} ns",
                    self.start_ns,
                ))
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
        return Err(invalid_clock_data(format_args!(
            "reported a zero resolution"
        )));
    }

    Ok(resolution_ns)
}

cfg_select! {
    any(target_os = "android", target_os = "linux") => {
        /// Reads [`CLOCK_ID`] through `read`: `clock_gettime` observes the
        /// clock and `clock_getres` answers its resolution.
        #[inline(always)]
        fn read_clock(
            read: unsafe extern "C" fn(
                ::libc::clockid_t,
                *mut ::libc::timespec,
            ) -> ::libc::c_int,
        ) -> io::Result<::libc::timespec> {
            let mut value = MaybeUninit::<::libc::timespec>::uninit();

            // SAFETY: `read` initializes the pointed-to `timespec` when it
            // returns zero. The value is assumed initialized only on that
            // success path.
            let result = unsafe {
                read(::libc::CLOCK_MONOTONIC_RAW, value.as_mut_ptr())
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: the successful call above initialized the entire
            // `timespec`.
            Ok(unsafe { value.assume_init() })
        }

        /// Observes [`CLOCK_ID`] in nanoseconds.
        fn read_clock_ns() -> io::Result<u64> {
            read_clock(::libc::clock_gettime).and_then(timespec_to_ns)
        }

        /// Reads the kernel-reported resolution of [`CLOCK_ID`].
        fn read_clock_resolution() -> io::Result<::libc::timespec> {
            read_clock(::libc::clock_getres)
        }
    }
    _ => {
        /// Answers that [`CLOCK_ID`] stays unavailable on this target.
        fn read_clock_ns() -> io::Result<u64> {
            Err(unsupported_clock_error())
        }

        /// Answers that [`CLOCK_ID`] stays unavailable on this target.
        fn read_clock_resolution() -> io::Result<::libc::timespec> {
            Err(unsupported_clock_error())
        }

        /// Builds the error the clock reads answer on this target.
        fn unsupported_clock_error() -> io::Error {
            clock_error(
                io::ErrorKind::Unsupported,
                format_args!("is unavailable on this target"),
            )
        }
    }
}

/// Converts a `timespec` into whole nanoseconds.
fn timespec_to_ns(value: ::libc::timespec) -> io::Result<u64> {
    let seconds = u64::try_from(value.tv_sec).map_err(|_| {
        invalid_clock_data(format_args!(
            "reported negative seconds: {}",
            value.tv_sec,
        ))
    })?;
    let nanoseconds = u64::try_from(value.tv_nsec).map_err(|_| {
        invalid_clock_data(format_args!(
            "reported negative subsecond nanoseconds: {}",
            value.tv_nsec,
        ))
    })?;

    if nanoseconds >= NANOS_PER_SECOND {
        return Err(invalid_clock_data(format_args!(
            "reported a whole second as subsecond nanoseconds: {nanoseconds}"
        )));
    }

    seconds
        .checked_mul(NANOS_PER_SECOND)
        .and_then(|whole_seconds| whole_seconds.checked_add(nanoseconds))
        .ok_or_else(|| {
            invalid_clock_data(format_args!(
                "observation overflows u64 nanoseconds: {} s + \
                 {nanoseconds} ns",
                value.tv_sec,
            ))
        })
}

/// Builds an error of `kind` whose message names [`CLOCK_ID`] before
/// `message`.
fn clock_error(kind: io::ErrorKind, message: fmt::Arguments<'_>) -> io::Error {
    io::Error::new(kind, format!("{CLOCK_ID} {message}"))
}

/// Builds the error an out-of-range observation of [`CLOCK_ID`] answers.
fn invalid_clock_data(message: fmt::Arguments<'_>) -> io::Error {
    clock_error(io::ErrorKind::InvalidData, message)
}
