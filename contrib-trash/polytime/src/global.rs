//! The statics this crate owns.
//!
//! [`crate::Runtime`] holds its four boundaries by value and hands each one
//! on by generic parameter, so a combination is reached through the value the
//! caller built. The one process-wide value is the observer factory of the
//! stepping lane: a process that watches its stepped guests names one factory
//! once, and every stepped instance it opens afterwards reports to an
//! observer that factory makes.

/// The observer factory a process names once.
#[cfg(all(feature = "runtime-interpreter", feature = "std"))]
static OBSERVE: ::std::sync::OnceLock<::polytime_core::warm::ObserverFactory> =
    ::std::sync::OnceLock::new();

/// Has every stepped instance this process opens report to an observer
/// `make` answers for its image, and answers whether this call installed it:
/// a process observes through one factory, the first one named.
#[cfg(all(feature = "runtime-interpreter", feature = "std"))]
pub fn observe(make: ::polytime_core::warm::ObserverFactory) -> bool {
    OBSERVE.set(make).is_ok()
}

/// Answers the observer one stepped instance of `image` reports to, where
/// the process named a factory.
#[cfg(all(feature = "runtime-interpreter", feature = "std"))]
pub(crate) fn observer(
    image: &::polytime_core::ir::Image,
) -> Option<::alloc::boxed::Box<dyn ::polytime_core::observe::Observer + Send>>
{
    OBSERVE.get().map(|make| make(image))
}
