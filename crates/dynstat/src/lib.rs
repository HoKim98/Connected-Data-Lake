//! Minimal, integer-only timing authority for individual experiment trials.
//!
//! The timer deliberately performs no sampling, formatting, allocation, or
//! serialization between its start and stop observations. Callers decide the
//! trial boundary and persist the returned record only after stopping it.

use std::{io, mem::MaybeUninit};

/// Versioned schema carried alongside every per-trial timing record.
pub const TRIAL_SCHEMA: &str = "dynstat-trial-v1";

/// Kernel clock used for every per-trial timing record.
pub const CLOCK_ID: &str = "CLOCK_MONOTONIC_RAW";

const NANOS_PER_SECOND: u64 = 1_000_000_000;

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
///
/// ```compile_fail
/// # fn main() -> std::io::Result<()> {
/// let timer = dynstat::TrialTimer::start()?;
/// let _first = timer.stop()?;
/// let _second = timer.stop()?; // the first stop consumes `timer`.
/// # Ok(())
/// # }
/// ```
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
                    "{CLOCK_ID} moved backwards: start={} ns, stop={stop_ns} ns",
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

/// Returns this crate's own source as the linked binary carries it.
///
/// Reading the file from disk answers what the tree holds at the moment of
/// the read, which is a separate fact from the text the timing authority
/// inside the running binary carries. A campaign that pins a trial to a timer
/// has to know both, because a rebuild that changes this file leaves a binary
/// whose measurements belong to the text it compiles. Answering the
/// compiled-in copy lets the two be compared and a run whose timer and whose
/// source disagree be refused.
#[inline]
pub const fn embedded_source_bytes() -> &'static [u8] {
    include_bytes!("lib.rs")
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

#[cfg(any(target_os = "android", target_os = "linux"))]
fn read_clock_ns() -> io::Result<u64> {
    let mut observation = MaybeUninit::<::libc::timespec>::uninit();

    // SAFETY: `clock_gettime` initializes the pointed-to `timespec` when it
    // returns zero. The value is assumed initialized only on that success path.
    let result = unsafe {
        ::libc::clock_gettime(
            ::libc::CLOCK_MONOTONIC_RAW,
            observation.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: the successful call above initialized the entire `timespec`.
    timespec_to_ns(unsafe { observation.assume_init() })
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn read_clock_ns() -> io::Result<u64> {
    Err(unsupported_clock_error())
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn read_clock_resolution() -> io::Result<::libc::timespec> {
    let mut resolution = MaybeUninit::<::libc::timespec>::uninit();

    // SAFETY: `clock_getres` initializes the pointed-to `timespec` when it
    // returns zero. The value is assumed initialized only on that success path.
    let result = unsafe {
        ::libc::clock_getres(
            ::libc::CLOCK_MONOTONIC_RAW,
            resolution.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: the successful call above initialized the entire `timespec`.
    Ok(unsafe { resolution.assume_init() })
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn read_clock_resolution() -> io::Result<::libc::timespec> {
    Err(unsupported_clock_error())
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn unsupported_clock_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{CLOCK_ID} is unavailable on this target"),
    )
}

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
                "{CLOCK_ID} reported invalid subsecond nanoseconds: {nanoseconds}"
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
                    "{CLOCK_ID} observation overflows u64 nanoseconds: {} s + {nanoseconds} ns",
                    value.tv_sec
                ),
            )
        })
}

#[cfg(test)]
mod tests {
    use std::{thread, time::Duration};

    use super::*;

    #[test]
    fn public_contract_is_versioned_and_explicit() {
        assert_eq!(TRIAL_SCHEMA, "dynstat-trial-v1");
        assert_eq!(CLOCK_ID, "CLOCK_MONOTONIC_RAW");
    }

    #[test]
    fn kernel_reports_a_nonzero_clock_resolution() {
        let resolution_ns =
            clock_resolution_ns().expect("raw-clock resolution");
        assert!(resolution_ns > 0);
    }

    #[test]
    fn completed_trial_is_an_exact_integer_difference() {
        let timer = TrialTimer::start().expect("trial start");
        thread::sleep(Duration::from_millis(2));
        let timing = timer.stop().expect("trial stop");

        assert!(timing.stop_ns >= timing.start_ns);
        assert_eq!(
            timing.elapsed_ns,
            timing.stop_ns.checked_sub(timing.start_ns).unwrap()
        );
        assert!(timing.elapsed_ns > 0);
    }

    #[test]
    fn timespec_conversion_accepts_the_largest_subsecond_value() {
        let value = ::libc::timespec {
            tv_sec: 7,
            tv_nsec: 999_999_999,
        };

        assert_eq!(timespec_to_ns(value).unwrap(), 7_999_999_999);
    }

    #[test]
    fn timespec_conversion_rejects_negative_components() {
        let negative_seconds = ::libc::timespec {
            tv_sec: -1,
            tv_nsec: 0,
        };
        let negative_nanoseconds = ::libc::timespec {
            tv_sec: 0,
            tv_nsec: -1,
        };

        assert_eq!(
            timespec_to_ns(negative_seconds).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            timespec_to_ns(negative_nanoseconds).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn timespec_conversion_rejects_out_of_range_nanoseconds() {
        let value = ::libc::timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000_000,
        };

        assert_eq!(
            timespec_to_ns(value).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn timespec_conversion_rejects_u64_nanosecond_overflow() {
        let value = ::libc::timespec {
            tv_sec: ::libc::time_t::MAX,
            tv_nsec: 999_999_999,
        };

        assert_eq!(
            timespec_to_ns(value).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// A campaign compares this crate's compiled-in copy against the file it
    /// reads from the repository, so the two have to name one file. A path
    /// that names anything else still compiles and answers bytes that never
    /// match, which a campaign reads as a mutated tree; the run it then
    /// refuses is a sound one.
    #[test]
    fn embedded_source_is_the_file_the_repository_holds() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs");
        let disk =
            std::fs::read(path).expect("this crate's own source is readable");

        assert_eq!(super::embedded_source_bytes(), disk.as_slice());
    }
}
