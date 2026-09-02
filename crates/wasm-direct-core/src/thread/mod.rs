#[cfg(all(
    feature = "builtins-pipe",
    feature = "runtime",
    feature = "std",
    not(target_os = "none"),
    not(target_os = "unknown"),
))]
pub mod pool;

#[cfg(feature = "std")]
extern crate std;

use core::fmt;

/// A generic thread trait.
pub trait Thread: fmt::Display {
    /// Gets a handle to the thread that invokes it.
    fn current() -> Self
    where
        Self: Sized;
}

/// A handle to an unknown thread.
pub struct UnknownThread {
    _private: (),
}

impl fmt::Display for UnknownThread {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = "<unnamed>";
        let pid = "???";
        write!(f, "thread '{name}' ({pid})")
    }
}

impl Thread for UnknownThread {
    #[inline]
    fn current() -> Self {
        Self { _private: () }
    }
}

/// A handle to a standard thread.
#[cfg(feature = "std")]
pub struct StdThread(std::thread::Thread);

#[cfg(feature = "std")]
impl fmt::Display for StdThread {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.0.name().unwrap_or("<unknown>");
        let pid = std::process::id();
        write!(f, "thread '{name}' ({pid})")
    }
}

#[cfg(feature = "std")]
impl Thread for StdThread {
    #[inline]
    fn current() -> Self {
        Self(std::thread::current())
    }
}

/// Gets a handle to the thread that invokes it.
#[inline]
pub fn current() -> impl Thread {
    cfg_select! {
        feature = "std" => crate::thread::StdThread::current(),
        _ => crate::thread::UnknownThread::current(),
    }
}
