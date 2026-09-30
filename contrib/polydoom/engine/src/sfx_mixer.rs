//! Software mixer for sound effects.
//!
//! Replaces the `SDL_mixer` / Allegro backends of the C original. It turns Doom's
//! DMX sound lumps (unsigned 8-bit mono, any rate) into interleaved stereo
//! `i16` at the output device's rate. It has no I/O of its own: the platform
//! says how many frames it wants (`DoomPlatform::audio_frames_wanted`) and the
//! engine calls [`Mixer::mix`] for exactly that many.
//!
//! The arithmetic follows `i_sdlsound.c`: nearest-neighbour rate conversion
//! (no filtering, hence the crunchy vanilla sound), 8-bit samples widened as
//! `b << 8 | b`, per-channel panning as `left = (254 - sep) * vol / 127` and
//! `right = sep * vol / 127` (each clamped to 0..=255, 255 meaning unity) and
//! saturating addition when channels overlap.

use crate::le::{le_u16, le_u32};
use alloc::rc::Rc;
use core::ops::Range;

/// Same as `NUM_CHANNELS` in `i_sdlsound.c`; Doom itself uses `snd_channels`
/// (default 8) of them.
pub const NUM_CHANNELS: usize = 16;

/// Bytes of header before the samples in a DMX sound lump.
const HEADER_LEN: usize = 8;
/// DMX drops this many bytes from both ends of the sample data.
const DMX_TRIM: usize = 16;
/// Lumps whose header length is this or less are rejected, as DMX does. The
/// length counts the trimmed bytes too, so 17 samples is the minimum that passes.
const MIN_LENGTH: usize = 48;

/// A parsed sound effect: the samples are `data[samples]`, kept in place in
/// the (shared, cached) lump so starting a sound copies nothing.
#[derive(Clone)]
pub struct Sample {
    data: Rc<[u8]>,
    samples: Range<usize>,
    rate: u32,
}

impl Sample {
    /// Parses a DMX sound lump. `data` may be longer than the lump itself
    /// (the lump cache pads its buffers), so `lump_len` gives the real length.
    /// Returns `None` for anything `CacheSFX` in the C code rejects.
    pub fn from_lump(data: Rc<[u8]>, lump_len: usize) -> Option<Self> {
        let lump_len = lump_len.min(data.len());
        if lump_len < HEADER_LEN || data[0] != 0x03 || data[1] != 0x00 {
            return None;
        }
        let rate = u32::from(le_u16(&data, 2));
        let length = le_u32(&data, 4) as usize;
        if length > lump_len - HEADER_LEN || length <= MIN_LENGTH || rate == 0 {
            return None;
        }
        let start = HEADER_LEN + DMX_TRIM;
        let end = HEADER_LEN + length - DMX_TRIM;
        Some(Self {
            data,
            samples: start..end,
            rate,
        })
    }
}

/// One playing sound.
struct Voice {
    sample: Sample,
    /// Index of the next source sample.
    index: usize,
    /// 16-bit fraction of the source position.
    frac: u32,
    /// Source samples per output frame, in 16.16 fixed point.
    step: u32,
    left: i32,
    right: i32,
}

pub struct Mixer {
    sample_rate: u32,
    voices: [Option<Voice>; NUM_CHANNELS],
}

/// `(left, right)` gains, 0..=255 each, for a Doom volume (0..=127) and
/// separation (0..=254, 128 = centred).
fn pan_gains(vol: i32, sep: i32) -> (i32, i32) {
    let left = ((254 - sep) * vol) / 127;
    let right = (sep * vol) / 127;
    (left.clamp(0, 255), right.clamp(0, 255))
}

impl Mixer {
    pub fn new(sample_rate: u32) -> Self {
        assert!(sample_rate > 0, "audio sample rate must be positive");
        Self {
            sample_rate,
            voices: core::array::from_fn(|_| None),
        }
    }

    /// Starts `sample` on `channel`, replacing whatever it was playing.
    /// Returns `false` if `channel` is out of range.
    pub fn start(&mut self, channel: i32, sample: Sample, vol: i32, sep: i32) -> bool {
        let Some(slot) = usize::try_from(channel)
            .ok()
            .and_then(|c| self.voices.get_mut(c))
        else {
            return false;
        };
        let (left, right) = pan_gains(vol, sep);
        let step = ((u64::from(sample.rate) << 16) / u64::from(self.sample_rate)) as u32;
        *slot = Some(Voice {
            sample,
            index: 0,
            frac: 0,
            step,
            left,
            right,
        });
        true
    }

    pub fn set_params(&mut self, channel: i32, vol: i32, sep: i32) {
        if let Some(Some(voice)) = usize::try_from(channel)
            .ok()
            .and_then(|c| self.voices.get_mut(c))
        {
            (voice.left, voice.right) = pan_gains(vol, sep);
        }
    }

    pub fn stop(&mut self, channel: i32) {
        if let Some(slot) = usize::try_from(channel)
            .ok()
            .and_then(|c| self.voices.get_mut(c))
        {
            *slot = None;
        }
    }

    pub fn is_playing(&self, channel: i32) -> bool {
        usize::try_from(channel)
            .ok()
            .and_then(|c| self.voices.get(c))
            .is_some_and(Option::is_some)
    }

    pub fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    /// Adds the next `acc.len() / 2` frames of every playing voice to `acc`
    /// (interleaved stereo, unclipped). Voices that run out of samples are
    /// dropped, which is what makes [`is_playing`](Self::is_playing) turn false.
    ///
    /// The voices add `sample * gain` (gain 0..=255, unity 255) into a scratch
    /// buffer and the division by 255 happens once per output sample, not once
    /// per voice and sample: on the ESP32 the divide was the mixer's main cost.
    pub fn mix_add(&mut self, acc: &mut [i32]) {
        const CHUNK_FRAMES: usize = 256;
        for out in acc.chunks_mut(CHUNK_FRAMES * 2) {
            let mut scaled = [0i32; CHUNK_FRAMES * 2];
            let scaled = &mut scaled[..out.len() / 2 * 2];
            for slot in &mut self.voices {
                let Some(voice) = slot else { continue };
                if voice.render_into(scaled) {
                    *slot = None;
                }
            }
            for (sum, scaled) in out.iter_mut().zip(scaled.iter()) {
                *sum += scaled / 255;
            }
        }
    }
}

impl Voice {
    /// Adds this voice, scaled by its gains but not yet divided by 255, to `acc`
    /// (interleaved stereo). Returns `true` once the sample has been played to
    /// its end.
    #[allow(clippy::chunks_exact_to_as_chunks)] // as_chunks needs a newer toolchain than the ESP one
    fn render_into(&mut self, acc: &mut [i32]) -> bool {
        let pcm = &self.sample.data[self.sample.samples.clone()];
        for frame in acc.chunks_exact_mut(2) {
            let Some(&byte) = pcm.get(self.index) else {
                return true;
            };
            // Widen 8 -> 16 bits the way the C code does: `b | b << 8`, then
            // recentre from unsigned.
            let s = i32::from(byte) * 257 - 32768;
            frame[0] += s * self.left;
            frame[1] += s * self.right;
            let pos = self.frac + self.step;
            self.index += (pos >> 16) as usize;
            self.frac = pos & 0xffff;
        }
        self.index >= pcm.len()
    }
}
