//! The `asrfilter` element: raw audio in, one JSON transcript line out.

mod imp;

use std::sync::LazyLock;

use gst::{
    DebugCategory, DebugColorFlags, Element, Object, Rank,
    glib::{self, types::StaticType},
};

use crate::consts::asrfilter::metadata;

glib::wrapper! {
    /// The public Rust wrapper type of this element.
    struct Plugin(ObjectSubclass<self::imp::Plugin>)
    @extends
        Object,
        Element,
        ::gst_base::BaseTransform
    ;
}

/// This plugin's common debug information.
static CAT: LazyLock<DebugCategory> = LazyLock::new(|| {
    DebugCategory::new(
        self::metadata::NAME,
        DebugColorFlags::empty(),
        Some(self::metadata::DESCRIPTION),
    )
});

/// Registers the element under its factory name, the name
/// `gst::ElementFactory::make` takes.
pub(super) fn register(plugin: &::gst::Plugin) -> Result<(), glib::BoolError> {
    Element::register(
        Some(plugin),
        self::metadata::NAME,
        Rank::NONE,
        Plugin::static_type(),
    )
}
