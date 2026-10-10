//! Speech recognition over a ring of audio chunks.

use std::{io, str::FromStr};

use whisper_rs::{
    DtwParameters, FullParams, SamplingStrategy, WhisperContext,
    WhisperContextParameters, WhisperState, WhisperTokenId,
};

use crate::{
    consts::asr::{
        DEFAULT_BUF_SIZE, DEFAULT_CHUNK_SIZE, DEFAULT_MIN_SEGMENT_MS,
        DEFAULT_SAMPLE_RATE, DEFAULT_WHISPER_MODEL_PATH, PREFIX_CPU,
        PREFIX_GPU,
    },
    segment::{Segment, parse_whisper_segment},
};

/// An [`io::ErrorKind::InvalidInput`] error with `error` as its words.
fn invalid_input(error: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.into())
}

/// The segments one step of the recognizer closes.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize))]
pub struct AutomaticSpeechRecognitionOutput {
    /// The closed segments, in order.
    pub segments: Vec<Segment>,
    /// The millisecond the heard window starts at.
    pub t0: i64,
    /// The millisecond the heard window ends at.
    pub t1: i64,
}

/// The device whisper runs on: `cpu`, or `gpu:<index>`.
#[derive(Copy, Clone, Debug)]
pub enum AutomaticSpeechRecognitionDevice {
    /// The CPU.
    Cpu,
    /// The GPU at this index.
    Gpu(i32),
}

impl FromStr for AutomaticSpeechRecognitionDevice {
    type Err = io::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim().to_lowercase();
        if s == PREFIX_CPU {
            Ok(Self::Cpu)
        } else if let Some(s) = s.strip_prefix(PREFIX_GPU) {
            s.parse().map(Self::Gpu).map_err(|error| {
                invalid_input(format!("a GPU takes an integer index: {error}"))
            })
        } else {
            Err(invalid_input("a device reads `cpu` or `gpu:<index>`"))
        }
    }
}

impl AutomaticSpeechRecognitionDevice {
    /// The GPU index whisper takes, `-1` for the CPU.
    const fn gpu(&self) -> i32 {
        match self {
            Self::Gpu(id) => *id,
            Self::Cpu => -1,
        }
    }
}

/// The tuning of one recognizer.
#[derive(Clone, Debug)]
pub struct AutomaticSpeechRecognitionOptions {
    buf_size: u64,
    chunk_size: u64,
    device: AutomaticSpeechRecognitionDevice,
    language: Option<String>,
    min_segment_ms: i64,
    translate: bool,
}

impl Default for AutomaticSpeechRecognitionOptions {
    fn default() -> Self {
        Self {
            buf_size: Self::default_buf_size(),
            chunk_size: Self::default_chunk_size(),
            device: Self::default_device(),
            language: None,
            min_segment_ms: Self::default_min_segment_ms(),
            translate: Self::default_translate(),
        }
    }
}

impl AutomaticSpeechRecognitionOptions {
    /// The ring length in chunks by default.
    #[inline]
    pub const fn default_buf_size() -> u64 {
        DEFAULT_BUF_SIZE
    }

    /// The samples one chunk holds by default.
    #[inline]
    pub const fn default_chunk_size() -> u64 {
        DEFAULT_CHUNK_SIZE
    }

    /// The device by default: the CPU.
    #[inline]
    pub const fn default_device() -> AutomaticSpeechRecognitionDevice {
        AutomaticSpeechRecognitionDevice::Cpu
    }

    /// The milliseconds a trailing segment waits for by default.
    #[inline]
    pub const fn default_min_segment_ms() -> i64 {
        DEFAULT_MIN_SEGMENT_MS
    }

    /// The sample rate whisper takes.
    #[inline]
    pub const fn default_sample_rate() -> u64 {
        DEFAULT_SAMPLE_RATE
    }

    /// Whether whisper translates into English by default: whisper keeps the
    /// source language.
    #[inline]
    pub const fn default_translate() -> bool {
        false
    }

    /// The samples one chunk holds.
    #[inline]
    pub const fn chunk_size(&self) -> u64 {
        self.chunk_size
    }
}

/// The options and the model of a recognizer to build.
#[derive(Debug)]
pub struct AutomaticSpeechRecognitionBuilder {
    options: AutomaticSpeechRecognitionOptions,
    whisper_model_path: String,
}

impl AutomaticSpeechRecognitionBuilder {
    /// The model file by default.
    #[inline]
    pub const fn default_whisper_model_path() -> &'static str {
        DEFAULT_WHISPER_MODEL_PATH
    }

    /// Sets the ring length in chunks.
    #[inline]
    pub fn buf_size(mut self, buf_size: u64) -> Self {
        self.options.buf_size = buf_size;
        self
    }

    /// Sets the samples one chunk holds.
    #[inline]
    pub fn chunk_size(mut self, chunk_size: u64) -> Self {
        self.options.chunk_size = chunk_size;
        self
    }

    /// Sets the device.
    #[inline]
    pub fn device(mut self, device: AutomaticSpeechRecognitionDevice) -> Self {
        self.options.device = device;
        self
    }

    /// Sets the two-letter language, or detection when absent.
    #[inline]
    pub fn language(mut self, language: Option<String>) -> Self {
        self.options.language = language;
        self
    }

    /// Sets the milliseconds a trailing segment waits for.
    #[inline]
    pub fn min_segment_ms(mut self, min_segment_ms: i64) -> Self {
        self.options.min_segment_ms = min_segment_ms;
        self
    }

    /// Sets whether whisper translates into English.
    #[inline]
    pub fn translate(mut self, translate: bool) -> Self {
        self.options.translate = translate;
        self
    }

    /// Sets the model file.
    #[inline]
    pub fn whisper_model_path(mut self, path: String) -> Self {
        self.whisper_model_path = path;
        self
    }

    /// Checks the options, loads the model and builds the recognizer.
    pub fn build(self) -> io::Result<AutomaticSpeechRecognition> {
        let Self {
            options,
            whisper_model_path,
        } = self;

        let AutomaticSpeechRecognitionOptions {
            buf_size,
            chunk_size,
            device,
            ref language,
            min_segment_ms,
            translate: _,
        } = options;

        // Check the options
        if buf_size < 2 {
            return Err(invalid_input("a ring takes two chunks or more"));
        }
        if chunk_size == 0 {
            return Err(invalid_input("a chunk takes one sample or more"));
        }
        if let Some(language) = language
            && !(language.is_ascii() && language.len() == 2)
        {
            return Err(invalid_input(format!(
                "a language takes two ASCII letters: {language:?}"
            )));
        }
        if min_segment_ms < 0 {
            return Err(invalid_input(
                "a trailing segment waits zero milliseconds or more",
            ));
        }

        // Hand the logs of whisper and ggml to the hooks of `whisper-rs`,
        // which drop them in a build that names zero log backends
        ::whisper_rs::install_logging_hooks();

        // Compile the whisper context parameters
        let parameters = WhisperContextParameters {
            dtw_parameters: DtwParameters::default(),
            flash_attn: false,
            gpu_device: device.gpu(),
            use_gpu: matches!(device, AutomaticSpeechRecognitionDevice::Gpu(_)),
        };

        // Load a whisper context
        let ctx =
            WhisperContext::new_with_params(&whisper_model_path, parameters)
                .map_err(|error| {
                    let kind = io::ErrorKind::InvalidFilename;
                    let error =
                        format!("loading the ASR model answers {error}");
                    io::Error::new(kind, error)
                })?;

        // Read the `<BEG>` token every segment skips
        let token_beg = ctx.token_beg();

        // Create a state instance
        let state = ctx.create_state().map_err(|error| {
            let error = format!("creating the ASR state answers {error}");
            io::Error::other(error)
        })?;

        let buf_size = usize::try_from(buf_size).map_err(io::Error::other)?;
        let chunk_size =
            usize::try_from(chunk_size).map_err(io::Error::other)?;
        let ring_size = buf_size.checked_mul(chunk_size).ok_or_else(|| {
            invalid_input(
                "a ring takes `buf_size * chunk_size` samples in memory",
            )
        })?;

        Ok(AutomaticSpeechRecognition {
            chunk_size,
            heard: Vec::with_capacity(ring_size.saturating_mul(2)),
            offset: 0,
            options,
            ring_size,
            start: 0,
            state,
            token_beg,
        })
    }
}

/// A whisper recognizer over a ring of audio chunks.
#[derive(Debug)]
pub struct AutomaticSpeechRecognition {
    /// The samples one chunk holds.
    chunk_size: usize,
    /// The samples heard, the ring starting at `start`.
    heard: Vec<f32>,
    /// The samples the ring has left behind since the first step.
    offset: usize,
    options: AutomaticSpeechRecognitionOptions,
    /// The samples the ring spans once full: `buf_size` chunks.
    ring_size: usize,
    /// The index of the ring's first sample in `heard`.
    start: usize,
    state: WhisperState,
    /// The `<BEG>` token every segment skips.
    token_beg: WhisperTokenId,
}

impl AutomaticSpeechRecognition {
    /// Starts a recognizer with the default options and model.
    pub fn builder() -> AutomaticSpeechRecognitionBuilder {
        AutomaticSpeechRecognitionBuilder {
            options: Default::default(),
            whisper_model_path: String::from(
                AutomaticSpeechRecognitionBuilder::default_whisper_model_path(),
            ),
        }
    }

    /// The options the recognizer runs with.
    #[inline]
    pub const fn options(&self) -> &AutomaticSpeechRecognitionOptions {
        &self.options
    }

    /// Hands the recognizer one chunk of samples at most, and answers the
    /// segments it closes once the last chunk of the ring fills.
    pub fn forward(
        &mut self,
        samples: &[f32],
    ) -> io::Result<Option<AutomaticSpeechRecognitionOutput>> {
        let Self {
            chunk_size,
            heard,
            offset,
            options:
                AutomaticSpeechRecognitionOptions {
                    buf_size: _,
                    chunk_size: _,
                    device: _,
                    language,
                    min_segment_ms,
                    translate,
                },
            ring_size,
            start,
            state,
            token_beg,
        } = self;
        let chunk_size = *chunk_size;

        // Check the samples
        let sample_size = samples.len();
        if sample_size > chunk_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("a step takes one chunk at most: {sample_size}"),
            ));
        }

        // Append to the ring; whisper runs once its last chunk fills
        let filled = (heard.len() - *start) % chunk_size;
        heard.extend_from_slice(samples);
        if filled + sample_size < chunk_size {
            return Ok(None);
        }

        // Turn the ring past its oldest chunk once it spans `buf_size`
        // chunks, and move it to the front of `heard` once the samples it
        // leaves behind span a whole ring
        if heard.len() - *start >= *ring_size {
            *start += chunk_size;
            *offset += chunk_size;
            if *start >= *ring_size {
                heard.drain(..*start);
                *start = 0;
            }
        }
        let samples = &heard[*start..];

        // Collect the metadata
        let sample_ms = usize::try_from(DEFAULT_SAMPLE_RATE / 1000)
            .map_err(io::Error::other)?;
        let t0 =
            i64::try_from(*offset / sample_ms).map_err(io::Error::other)?;
        let t1 = i64::try_from((*offset + samples.len()) / sample_ms)
            .map_err(io::Error::other)?;

        let params = {
            let mut params =
                FullParams::new(SamplingStrategy::Greedy { best_of: 0 });

            // Disable anything that prints to stdout.
            params.set_debug_mode(false);
            params.set_print_special(false);
            params.set_print_progress(false);
            params.set_print_realtime(false);
            params.set_print_timestamps(false);

            // Enable token level timestamps
            params.set_token_timestamps(true);

            // Language support
            params.set_detect_language(language.is_none());
            params.set_language(language.as_deref());
            params.set_translate(*translate);

            // Real-time streaming
            params.set_no_context(true);
            params.set_no_timestamps(false);
            params.set_single_segment(false);
            params.set_suppress_blank(true);

            // Speaker turn detection
            params.set_tdrz_enable(false);

            params
        };

        // Detect a voice
        state.full(params, samples).map_err(|error| {
            let error = format!("running the ASR model answers {error}");
            io::Error::other(error)
        })?;

        // Split each segment by words
        let mut segments = Vec::with_capacity(
            usize::try_from(state.full_n_segments()).unwrap_or_default(),
        );
        segments.extend(state.as_iter().filter_map(|segment| {
            parse_whisper_segment(*token_beg, segment, t0)
        }));

        // Drop the uncertain segments
        while segments
            .last()
            .and_then(|segment| segment.words.first())
            .is_some_and(|word| word.t0 + *min_segment_ms > t1)
        {
            segments.pop();
        }

        // Answer once a segment closes
        if segments.is_empty() {
            return Ok(None);
        }
        Ok(Some(AutomaticSpeechRecognitionOutput { segments, t0, t1 }))
    }
}
