//! The element's GObject implementation.

use std::{
    io, slice,
    sync::{LazyLock, Mutex},
};

use gst::{
    Buffer, BufferMap, BufferRef, Caps, CapsIntersectMode, ErrorMessage,
    FlowError, FlowSuccess, LibraryError, PadDirection, PadPresence,
    PadTemplate, debug, error_msg,
    glib::{
        self,
        subclass::{object::ObjectImpl, types::ObjectSubclass},
        value::ToValue,
    },
    info,
    subclass::{
        ElementMetadata,
        prelude::{ElementImpl, GstObjectImpl, ObjectSubclassExt},
    },
};
use gst_audio::{AudioCapsBuilder, AudioLayout};
use gst_base::subclass::{
    BaseTransformMode,
    prelude::{BaseTransformImpl, BaseTransformImplExt},
};
use wasm_direct_gstreamer_derive::Parser;
use wasm_direct_transcriber_rt::asr::{
    AutomaticSpeechRecognition, AutomaticSpeechRecognitionBuilder,
    AutomaticSpeechRecognitionOptions,
};

use crate::parser::{Parser, Store};

/// The element's properties.
#[derive(Clone, Debug, Parser)]
struct Args {
    #[arg(default_value_t = AutomaticSpeechRecognitionOptions::default_buf_size())]
    buf_size: u64,

    #[arg(default_value_t = AutomaticSpeechRecognitionOptions::default_chunk_size())]
    chunk_size: u64,

    #[arg(default_value = "cpu")]
    device: String,

    #[arg(default_value = "")]
    language: String,

    #[arg(default_value_t = AutomaticSpeechRecognitionOptions::default_min_segment_ms())]
    min_segment_ms: i64,

    #[arg(default_value_t = AutomaticSpeechRecognitionOptions::default_translate())]
    translate: bool,

    #[arg(default_value_t = AutomaticSpeechRecognitionBuilder::default_whisper_model_path())]
    whisper_model_path: String,
}

/// The element: its properties and the recognizer `start` builds.
#[derive(Default)]
pub(super) struct Plugin {
    store: <Args as Parser>::Store,
    svc: Mutex<Option<AutomaticSpeechRecognition>>,
}

/// Registers the element type with the GObject type system.
#[glib::object_subclass]
impl ObjectSubclass for Plugin {
    type ParentType = ::gst_base::BaseTransform;
    type Type = super::Plugin;

    const NAME: &'static str = super::metadata::CLASS_NAME;
}

/// The element's properties as GObject properties.
impl ObjectImpl for Plugin {
    #[inline]
    fn properties() -> &'static [glib::ParamSpec] {
        Args::properties()
    }

    #[inline]
    fn set_property(
        &self,
        id: usize,
        value: &glib::Value,
        pspec: &glib::ParamSpec,
    ) {
        self.store.set_property(&super::CAT, self, id, value, pspec)
    }

    #[inline]
    fn property(&self, id: usize, pspec: &glib::ParamSpec) -> glib::Value {
        self.store.property(id, pspec)
    }
}

impl GstObjectImpl for Plugin {}

impl ElementImpl for Plugin {
    fn metadata() -> Option<&'static ElementMetadata> {
        static ONCE: LazyLock<ElementMetadata> = LazyLock::new(|| {
            ElementMetadata::new(
                super::metadata::LONG_NAME,
                super::metadata::CLASS,
                super::metadata::DESCRIPTION,
                super::metadata::AUTHORS,
            )
        });
        Some(&*ONCE)
    }

    fn pad_templates() -> &'static [PadTemplate] {
        #[inline]
        fn sink() -> PadTemplate {
            let formats = [::gst_audio::AUDIO_FORMAT_F32];
            let caps = AudioCapsBuilder::new()
                .channels(
                    i32::try_from(super::metadata::CHANNEL)
                        .expect("the channel count fits a GStreamer field"),
                )
                .format_list(formats)
                .layout_list([
                    AudioLayout::Interleaved,
                    AudioLayout::NonInterleaved,
                ])
                .rate(
                    i32::try_from(super::metadata::SAMPLE_RATE)
                        .expect("the sample rate fits a GStreamer field"),
                )
                .build();

            PadTemplate::new(
                "sink",
                PadDirection::Sink,
                PadPresence::Always,
                &caps,
            )
            .unwrap()
        }

        #[inline]
        fn src() -> PadTemplate {
            let caps =
                Caps::builder("text/x-raw").field("format", "json").build();

            PadTemplate::new(
                "src",
                PadDirection::Src,
                PadPresence::Always,
                &caps,
            )
            .unwrap()
        }

        static ONCE: LazyLock<Vec<PadTemplate>> =
            LazyLock::new(|| vec![sink(), src()]);
        &ONCE
    }
}

impl BaseTransformImpl for Plugin {
    const MODE: BaseTransformMode = BaseTransformMode::NeverInPlace;
    const PASSTHROUGH_ON_SAME_CAPS: bool = false;
    const TRANSFORM_IP_ON_PASSTHROUGH: bool = false;

    fn start(&self) -> Result<(), ErrorMessage> {
        debug!(&*super::CAT, imp = self, "start: invoked");

        // Freeze the properties
        let guard = self.store.lock().unwrap();
        let Args {
            buf_size,
            chunk_size,
            device,
            language,
            min_segment_ms,
            translate,
            whisper_model_path,
        } = (*guard).clone();

        // Read the device
        let device = device.parse().map_err(|_| {
            let kind = LibraryError::Init;
            error_msg!(kind, ("invalid device: {device:?}"))
        })?;
        let language = (!language.is_empty()).then_some(language);

        // Load and instantiate a context and model
        let svc = AutomaticSpeechRecognition::builder()
            .buf_size(buf_size)
            .chunk_size(chunk_size)
            .device(device)
            .language(language)
            .min_segment_ms(min_segment_ms)
            .translate(translate)
            .whisper_model_path(whisper_model_path)
            .build()
            .map_err(|error| {
                let kind = LibraryError::Init;
                error_msg!(
                    kind,
                    ("failed to instantiate an ASR model: {error}")
                )
            })?;
        debug!(&*super::CAT, imp = self, "start: instantiated");

        *self.svc.lock().unwrap() = Some(svc);
        debug!(&*super::CAT, imp = self, "start: completed");
        drop(guard);
        Ok(())
    }

    fn stop(&self) -> Result<(), ErrorMessage> {
        debug!(&*super::CAT, imp = self, "stop: invoked");

        *self.svc.lock().unwrap() = None;
        debug!(&*super::CAT, imp = self, "stop: completed");
        Ok(())
    }

    fn transform_caps(
        &self,
        direction: PadDirection,
        _caps: &Caps,
        maybe_filter: Option<&Caps>,
    ) -> Option<Caps> {
        // Inverse the direction
        let direction = match direction {
            PadDirection::Unknown => PadDirection::Unknown,
            PadDirection::Src => PadDirection::Sink,
            PadDirection::Sink => PadDirection::Src,
        };

        // Find the default directed caps
        let template = Self::pad_templates()
            .iter()
            .find(|&t| t.direction() == direction)?;
        let mut caps = template.caps().clone();

        // Transform the default caps
        if let Some(filter) = maybe_filter {
            let mode = CapsIntersectMode::First;
            caps = filter.intersect_with_mode(&caps, mode);
        }
        Some(caps)
    }

    fn transform_size(
        &self,
        direction: PadDirection,
        caps: &Caps,
        size: usize,
        othercaps: &Caps,
    ) -> Option<usize> {
        let size =
            self.parent_transform_size(direction, caps, size, othercaps)?;
        let min = {
            let mut state = self.svc.lock().ok()?;
            let state = state.as_mut()?;
            usize::try_from(state.options().chunk_size()).ok()?
        };
        Some(size.max(min))
    }

    fn unit_size(&self, _caps: &Caps) -> Option<usize> {
        Some(1)
    }

    fn transform(
        &self,
        inbuf: &Buffer,
        outbuf: &mut BufferRef,
    ) -> Result<FlowSuccess, FlowError> {
        debug!(&*super::CAT, imp = self, "transform: invoked");

        /// Reads a mapped buffer as a slice of samples.
        fn convert_buffer_reader<'a, M, T>(
            reader: BufferMap<'a, M>,
        ) -> &'a [T] {
            unsafe {
                let data = reader.as_ptr().cast();
                let len = reader.size() / size_of::<T>();
                slice::from_raw_parts(data, len)
            }
        }

        // Take the next buffer
        let reader = inbuf.map_readable().map_err(|_| FlowError::Error)?;
        debug!(
            super::CAT,
            imp = self,
            "transform: samples={}",
            reader.size(),
        );

        // Convert the buffer into samples
        let samples = convert_buffer_reader(reader);

        // Execute the service
        let output = {
            let mut state = self.svc.lock().unwrap();
            let state = state
                .as_mut()
                .expect("`start` builds the recognizer before `transform`");
            state.forward(samples).map_err(|_| FlowError::Error)?
        };
        debug!(&*super::CAT, imp = self, "transform: executed");

        // Skip if the output is empty
        let output = match output {
            Some(output) => output,
            None => {
                outbuf.set_size(0);
                return Ok(FlowSuccess::Ok);
            }
        };

        /// Writes into an output buffer and sizes it to what it took.
        struct BufferWriter<'a> {
            buf: &'a mut BufferRef,
            filled: usize,
            pos: usize,
        }

        impl<'a> BufferWriter<'a> {
            #[inline]
            fn new(buf: &'a mut BufferRef) -> Self {
                Self {
                    buf,
                    filled: 0,
                    pos: 0,
                }
            }
        }

        impl io::Write for BufferWriter<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let len = buf.len();
                let copied = match self.buf.copy_from_slice(self.pos, buf) {
                    Ok(()) => len,
                    Err(copied) => copied,
                };
                self.filled += copied;
                self.pos += len;
                Ok(copied)
            }

            #[inline]
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl Drop for BufferWriter<'_> {
            #[inline]
            fn drop(&mut self) {
                let Self { buf, filled, pos } = self;
                let filled = *filled;
                let pos = *pos;

                if let Some(remaining) = pos.checked_sub(filled)
                    && remaining > 0
                {
                    panic!(
                        "Buffer overflow: expected {pos} bytes but filled {filled} bytes (>{remaining} bytes)"
                    );
                }
                buf.set_size(self.pos)
            }
        }

        // Encode to JSON
        {
            let mut writer = BufferWriter::new(outbuf);
            ::serde_json::to_writer(&mut writer, &output)
                .map_err(|_| FlowError::Error)?;
            // A newline closes each record, and `write_all` answers a short
            // write as an error.
            ::std::io::Write::write_all(&mut writer, b"\n")
                .map_err(|_| FlowError::Error)?;
        }
        debug!(&*super::CAT, imp = self, "transform: sent");

        Ok(FlowSuccess::Ok)
    }
}
