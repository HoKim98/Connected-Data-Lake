//! GStreamer elements over the wasm-direct runtimes.

#![feature(decl_macro)]

mod asrfilter;
mod consts;
mod parser;

use gst::glib;

/// Registers every element this plugin provides.
#[inline]
fn plugin_init(plugin: &::gst::Plugin) -> Result<(), glib::BoolError> {
    self::asrfilter::register(plugin)
}

// The static plugin metadata GStreamer reads from the shared object on load:
// name, description, entry point, version, license, source package, binary
// package and origin.
::gst::plugin_define!(
    wasmdirect,
    env!("CARGO_PKG_DESCRIPTION"),
    plugin_init,
    env!("CARGO_PKG_VERSION"),
    env!("CARGO_PKG_LICENSE"),
    env!("CARGO_PKG_NAME"),
    env!("CARGO_PKG_NAME"),
    env!("CARGO_PKG_REPOSITORY")
);
