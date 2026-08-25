use std::{collections::VecDeque, fmt, io, str::FromStr};

use whisper_rs::{
    DtwParameters, FullParams, SamplingStrategy, WhisperContext,
    WhisperContextParameters, WhisperState,
};

use crate::segment::{Segment, SpecialTokenIds};

#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct AutomaticSpeechRecognitionOutput {
    pub segments: Vec<Segment>,
    pub t0: i64,
    pub t1: i64,
}

impl fmt::Display for AutomaticSpeechRecognitionOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.segments.iter().try_for_each(|segment| segment.fmt(f))
    }
}

#[derive(Copy, Clone, Debug, Default)]
pub enum AutomaticSpeechRecognitionDevice {
    #[default]
    Cpu,
    Gpu(i32),
}

impl FromStr for AutomaticSpeechRecognitionDevice {
    type Err = io::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const PREFIX_CPU: &str = "cpu";
        const PREFIX_GPU: &str = "gpu:";

        let s = s.trim().to_lowercase();
        if s == PREFIX_CPU {
            Ok(Self::Cpu)
        } else if let Some(s) = s.strip_prefix(PREFIX_GPU) {
            match s.parse() {
                Ok(id) => Ok(Self::Gpu(id)),
                Err(error) => {
                    let kind = io::ErrorKind::InvalidInput;
                    let error = format!("Invalid GPU device id: {error}");
                    Err(io::Error::new(kind, error))
                }
            }
        } else {
            let kind = io::ErrorKind::InvalidInput;
            let error = "Invalid device";
            Err(io::Error::new(kind, error))
        }
    }
}

impl AutomaticSpeechRecognitionDevice {
    const fn gpu(&self) -> i32 {
        match self {
            AutomaticSpeechRecognitionDevice::Gpu(id) => *id,
            _ => -1,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AutomaticSpeechRecognitionOptions {
    buf_size: u64,
    chunk_size: u64,
    device: AutomaticSpeechRecognitionDevice,
    language: Option<String>,
    min_segment_ms: i64,
    sample_rate: u64,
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
            sample_rate: Self::default_sample_rate(),
            translate: Self::default_translate(),
        }
    }
}

impl AutomaticSpeechRecognitionOptions {
    #[inline]
    pub const fn default_buf_size() -> u64 {
        14 * 4
    }

    #[inline]
    pub const fn default_chunk_size() -> u64 {
        4096
    }

    #[inline]
    pub const fn default_device() -> AutomaticSpeechRecognitionDevice {
        AutomaticSpeechRecognitionDevice::Cpu
    }

    #[inline]
    pub const fn default_min_segment_ms() -> i64 {
        500
    }

    #[inline]
    pub const fn default_sample_rate() -> u64 {
        16_000
    }

    #[inline]
    pub const fn default_translate() -> bool {
        false
    }

    #[inline]
    pub const fn chunk_size(&self) -> u64 {
        self.chunk_size
    }
}

#[derive(Debug)]
pub struct AutomaticSpeechRecognitionBuilder {
    options: AutomaticSpeechRecognitionOptions,
    whisper_model_path: String,
}

impl AutomaticSpeechRecognitionBuilder {
    #[inline]
    pub fn buf_size(mut self, buf_size: u64) -> Self {
        self.options.buf_size = buf_size;
        self
    }

    #[inline]
    pub fn chunk_size(mut self, chunk_size: u64) -> Self {
        self.options.chunk_size = chunk_size;
        self
    }

    #[inline]
    pub fn device(mut self, device: AutomaticSpeechRecognitionDevice) -> Self {
        self.options.device = device;
        self
    }

    #[inline]
    pub fn gpu(self, id: i32) -> Self {
        let device = AutomaticSpeechRecognitionDevice::Gpu(id);
        self.device(device)
    }

    #[inline]
    pub fn language(mut self, language: Option<String>) -> Self {
        self.options.language = language;
        self
    }

    #[inline]
    pub fn min_segment_ms(mut self, min_segment_ms: i64) -> Self {
        self.options.min_segment_ms = min_segment_ms;
        self
    }

    #[inline]
    pub fn translate(mut self, translate: bool) -> Self {
        self.options.translate = translate;
        self
    }

    #[inline]
    pub fn whisper_model_path(mut self, path: String) -> Self {
        self.whisper_model_path = path;
        self
    }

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
            sample_rate,
            translate: _,
        } = options;

        // Validate the options
        if buf_size == 0 {
            let kind = io::ErrorKind::InvalidInput;
            let error = "Buffer size cannot be zero";
            return Err(io::Error::new(kind, error));
        }
        if buf_size == 1 {
            let kind = io::ErrorKind::InvalidInput;
            let error = "Buffer size cannot be one";
            return Err(io::Error::new(kind, error));
        }
        if chunk_size == 0 {
            let kind = io::ErrorKind::InvalidInput;
            let error = "Chunk size cannot be zero";
            return Err(io::Error::new(kind, error));
        }
        if let Some(language) = language
            && !(language.is_ascii() && language.len() == 2)
        {
            let kind = io::ErrorKind::InvalidData;
            let error = format!("Invalid language: {language:?}");
            return Err(io::Error::new(kind, error));
        }
        if min_segment_ms < 0 {
            let kind = io::ErrorKind::InvalidInput;
            let error = "Minimum segment duration cannot be negative";
            return Err(io::Error::new(kind, error));
        }
        if sample_rate
            != AutomaticSpeechRecognitionOptions::default_sample_rate()
        {
            let kind = io::ErrorKind::InvalidInput;
            let error = "Invalid sample rate";
            return Err(io::Error::new(kind, error));
        }

        // Mute off the logs
        // NOTE: There is no safe API yet
        // unsafe {
        //     unsafe extern "C" fn cb_log_disable(level: GGMLLogLevel)

        //      ::whisper_rs_sys::whisper_log_set() };
        ::whisper_rs::install_logging_hooks();

        // Compile the whisper context parameters
        let parameters = WhisperContextParameters {
            // dtw_parameters: DtwParameters {
            //     mode: whisper_rs::DtwMode::ModelPreset {
            //         model_preset: DtwModelPreset::LargeV3,
            //     },
            //     ..Default::default()
            // },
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
                    let error = format!("failed to load an ASR model: {error}");
                    io::Error::new(kind, error)
                })?;

        // Parse the special tokens
        let special_token_ids = SpecialTokenIds {
            beg: ctx.token_beg(),
        };

        // Create a state instance
        let state = ctx.create_state().map_err(|error| {
            let error = format!("failed to create an ASR state: {error}");
            io::Error::other(error)
        })?;

        #[cfg(target_pointer_width = "64")]
        let buf_size = buf_size as usize;
        #[cfg(target_pointer_width = "64")]
        let chunk_size = chunk_size as usize;

        Ok(AutomaticSpeechRecognition {
            buf_ring: VecDeque::from_iter(vec![
                Vec::with_capacity(chunk_size);
                buf_size
            ]),
            buf_samples: Vec::with_capacity(buf_size * chunk_size),
            offset: 0,
            options,
            special_token_ids,
            state,
        })
    }
}

#[derive(Debug)]
pub struct AutomaticSpeechRecognition {
    buf_ring: VecDeque<Vec<f32>>,
    buf_samples: Vec<f32>,
    offset: usize,
    options: AutomaticSpeechRecognitionOptions,
    special_token_ids: SpecialTokenIds,
    state: WhisperState,
}

impl AutomaticSpeechRecognition {
    pub fn builder() -> AutomaticSpeechRecognitionBuilder {
        AutomaticSpeechRecognitionBuilder {
            options: Default::default(),
            whisper_model_path: String::from("ggml-large-v3.bin"),
        }
    }

    #[inline]
    pub const fn options(&self) -> &AutomaticSpeechRecognitionOptions {
        &self.options
    }

    pub fn forward(
        &mut self,
        samples: &[f32],
    ) -> io::Result<Option<AutomaticSpeechRecognitionOutput>> {
        let Self {
            buf_ring,
            buf_samples,
            offset,
            options:
                AutomaticSpeechRecognitionOptions {
                    buf_size: _,
                    chunk_size,
                    device: _,
                    language,
                    min_segment_ms,
                    sample_rate,
                    translate,
                },
            special_token_ids,
            state,
        } = self;

        #[cfg(target_pointer_width = "64")]
        let chunk_size = *chunk_size as usize;

        #[cfg(target_pointer_width = "64")]
        let sample_rate = *sample_rate as usize;

        // Validate the samples
        let sample_size = samples.len();
        if sample_size > chunk_size {
            let kind = io::ErrorKind::InvalidData;
            let error = format!("Invalid sample size: {sample_size:?}");
            return Err(io::Error::new(kind, error));
        }

        // // Test VAD
        // {
        //     let num_samples = samples.len();
        //     let num_vad_samples = match num_samples {
        //         ..40 => {
        //             offset += samples.len();
        //             continue;
        //         }
        //         40..80 => 40,
        //         80..120 => 80,
        //         120.. => 120,
        //     };

        //     let params = WhisperVadParams::new();

        //     let vad_samples = &samples[num_samples -
        // num_vad_samples..num_samples];     let segments = vad
        //         .segments_from_samples(params, samples)
        //         .expect("failed to detach speech");

        //     if segments.num_segments() == 0 {
        //         offset += samples.len();
        //         continue;
        //     }
        // }

        // Enqueue in the ring buffer
        {
            let buf = buf_ring.back_mut().unwrap();
            match samples.split_at_checked(chunk_size - buf.len()) {
                Some((left, right)) => {
                    buf.extend_from_slice(left);

                    let mut buf = buf_ring.pop_front().unwrap();
                    *offset += buf.len();
                    buf.clear();
                    buf.extend_from_slice(right);
                    buf_ring.push_back(buf);
                }
                None => {
                    buf.extend_from_slice(samples);
                    return Ok(None);
                }
            }
        }

        // Fill in the buffer
        let samples = {
            buf_samples.clear();
            for buf in &self.buf_ring {
                buf_samples.extend_from_slice(&buf[..])
            }
            &buf_samples[..]
        };

        // Collect the metadata
        let sample_ms = sample_rate / 1000;
        let t0 = (*offset / sample_ms) as i64;
        let t1 = ((*offset + samples.len()) / sample_ms) as i64;

        let params = {
            let mut params =
                FullParams::new(SamplingStrategy::Greedy { best_of: 0 });
            // let mut params = FullParams::new(SamplingStrategy::BeamSearch {
            //     beam_size: 5,
            //     patience: -1.0,
            // });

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
            // params.set_suppress_nst(true);

            // Speaker turn detection
            params.set_tdrz_enable(false);

            // VAD (Voice Activity Detection)
            // FIXME: Currently in progress
            // SEE: https://github.com/ggml-org/whisper.cpp/pull/3423
            // params.set_vad_model_path(Some("../../ggml-silero-v5.1.2.bin"));
            // params.set_vad_params({
            //     let mut params = WhisperVadParams::new();
            //     params.set_min_speech_duration(4000);
            //     params
            // });
            // params.enable_vad(true); // NOTE: Should be enabled after all

            params
        };

        // Detect a voice
        state.full(params, samples).map_err(|error| {
            let error = format!("failed to run an ASR model: {error}");
            io::Error::other(error)
        })?;

        // Split each segment by words
        let mut segments = Vec::with_capacity(state.full_n_segments() as _);
        for segment in state.as_iter() {
            if let Some(segment) = crate::segment::parse_whisper_segment(
                special_token_ids,
                segment,
                t0,
            ) {
                segments.push(segment)
            }
        }

        // Drop the uncertain segments
        while let Some(segment) = segments.last() {
            if let Some(word) = segment.words.first()
                && word.t0 + *min_segment_ms > t1
            {
                segments.pop();
                continue;
            }
            break;
        }

        // Skip if no segments are detected yet
        if segments.is_empty() {
            return Ok(None);
        }

        Ok(Some(AutomaticSpeechRecognitionOutput { segments, t0, t1 }))
    }
}
