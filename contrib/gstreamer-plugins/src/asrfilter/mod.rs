mod imp;

use std::sync::LazyLock;

use gst::{
    DebugCategory, DebugColorFlags, Element, Object, Rank,
    glib::{self, types::StaticType},
};

mod metadata {
    use wasm_direct_transcriber_rt::asr::AutomaticSpeechRecognitionOptions;

    pub const CLASS: &str = "Audio/Text/Filter";
    pub const CLASS_NAME: &str = "GstAsrFilter";
    pub const LONG_NAME: &str = "Transcriber";

    pub const AUTHORS: &str = env!("CARGO_PKG_AUTHORS");
    pub const DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");
    pub const NAME: &str = "asrfilter";

    // Fixed values
    pub(super) const CHANNEL: u32 = 1;
    pub(super) const SAMPLE_RATE: u64 =
        AutomaticSpeechRecognitionOptions::default_sample_rate();
}

// The public Rust wrapper type for our element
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
