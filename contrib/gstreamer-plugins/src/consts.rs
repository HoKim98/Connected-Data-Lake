//! Every constant this crate defines.

pub(crate) mod asrfilter {
    /// The element's metadata.
    pub(crate) mod metadata {
        use wasm_direct_transcriber_rt::asr::AutomaticSpeechRecognitionOptions;

        pub(crate) const AUTHORS: &str = env!("CARGO_PKG_AUTHORS");
        /// The channels a sink pad takes.
        pub(crate) const CHANNEL: u32 = 1;
        pub(crate) const CLASS: &str = "Audio/Text/Filter";
        pub(crate) const CLASS_NAME: &str = "GstAsrFilter";
        pub(crate) const DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");
        pub(crate) const LONG_NAME: &str = "Transcriber";
        pub(crate) const NAME: &str = "asrfilter";
        /// The sample rate a sink pad takes.
        pub(crate) const SAMPLE_RATE: u64 =
            AutomaticSpeechRecognitionOptions::default_sample_rate();
    }
}
