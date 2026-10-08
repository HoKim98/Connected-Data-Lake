mod imp;

use std::sync::LazyLock;

use gst::{
    DebugCategory, DebugColorFlags, Element, Object, Rank,
    glib::{self, types::StaticType},
};

use crate::consts::asrfilter::metadata;

// The public Rust wrapper type of this element.
glib::wrapper! {
    struct Plugin(ObjectSubclass<self::imp::Plugin>)
    @extends
        Object,
        Element,
        ::gst_base::BaseTransform
    ;
}

// This plugin's common debug information.
static CAT: LazyLock<DebugCategory> = LazyLock::new(|| {
    DebugCategory::new(
        self::metadata::NAME,
        DebugColorFlags::empty(),
        Some(self::metadata::DESCRIPTION),
    )
});

/// Registers the type for our element, and then registers in GStreamer under
/// the name for being able to instantiate it via e.g.
/// gst::ElementFactory::make().
pub(super) fn register(plugin: &::gst::Plugin) -> Result<(), glib::BoolError> {
    Element::register(
        Some(plugin),
        self::metadata::NAME,
        Rank::NONE,
        Plugin::static_type(),
    )
}
