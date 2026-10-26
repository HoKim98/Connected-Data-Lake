#[cfg(not(windows))]
mod portable;
#[cfg(not(windows))]
pub(super) use portable::Stop;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(super) use windows::Stop;
