//! Every constant this crate defines.

/// The `asrfilter` element.
pub(crate) mod asrfilter {
    /// The element's metadata.
    pub(crate) mod metadata {
        use wasm_direct_transcriber_rt::asr::AutomaticSpeechRecognitionOptions;

        /// The element's authors.
        pub(crate) const AUTHORS: &str = env!("CARGO_PKG_AUTHORS");
        /// The channels a sink pad takes.
        pub(crate) const CHANNEL: u32 = 1;
        /// The element's classification.
        pub(crate) const CLASS: &str = "Audio/Text/Filter";
        /// The element's GObject type name.
        pub(crate) const CLASS_NAME: &str = "GstAsrFilter";
        /// The element's description.
        pub(crate) const DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");
        /// The element's human-readable name.
        pub(crate) const LONG_NAME: &str = "Transcriber";
        /// The element's factory name.
        pub(crate) const NAME: &str = "asrfilter";
        /// The sample rate a sink pad takes.
        pub(crate) const SAMPLE_RATE: u64 =
            AutomaticSpeechRecognitionOptions::default_sample_rate();
    }
}
