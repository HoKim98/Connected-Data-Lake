//! Desktop/modec/src/audio.rs: PCM segmentation and call-scoped playback.
//! Queues and completion ownership follow process::Manager; device bytes,
//! timers and output use the existing eDMA operations.

use alloc::{collections::VecDeque, string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

mod queue;
#[cfg(any(
    all(
        not(any(target_arch = "powerpc", target_arch = "powerpc64")),
        target_os = "linux"
    ),
    target_os = "macos"
))]
mod serial;
#[cfg(windows)]
mod serial_windows;
mod session;
mod worker;

#[cfg(any(
    all(
        not(any(target_arch = "powerpc", target_arch = "powerpc64")),
        target_os = "linux"
    ),
    target_os = "macos",
    windows
))]
pub type Serial = cfg_select! {
    windows => self::serial_windows::Serial,
    _ => self::serial::Serial,
};

pub use self::{
    queue::{Receiver, SendError, Sender, TryRecvError, channel},
    session::{Call, CallSender, Calls, calls, during_call},
    worker::{Playback, Port, Utterance, run, wav_8k_mono},
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SegmentSettings {
    pub frame_ms: usize,
    pub pre_roll_ms: usize,
    pub minimum_voice_ms: usize,
    pub end_silence_ms: usize,
    pub maximum_segment_ms: usize,
    pub threshold_dbfs: f64,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub port: String,
    pub baud: u32,
    pub read_timeout_ms: u64,
    pub playback_packet_ms: usize,
    pub playback_timeout_ms: u64,
    pub maximum_queue: usize,
    pub gate_capture_during_playback: bool,
    pub initialization: Vec<String>,
    pub segmenter: SegmentSettings,
}
impl Binding {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (self.port.starts_with("/dev/") || windows_port(&self.port))
                && self.baud > 0,
            "Native PCM serial binding required"
        );
        ensure!(
            self.read_timeout_ms > 0 && self.read_timeout_ms <= 100,
            "PCM read must not block playback pacing"
        );
        ensure!(
            self.playback_packet_ms == 100,
            "EC25 USB PCM requires 1600 bytes every 100ms"
        );
        ensure!(
            self.playback_timeout_ms > self.playback_packet_ms as u64
                && self.playback_timeout_ms <= 120000,
            "PCM playback requires a bounded write deadline"
        );
        ensure!(
            self.maximum_queue > 0 && self.maximum_queue <= 32,
            "PCM input queue must be bounded"
        );
        ensure!(
            !self.initialization.is_empty()
                && self
                    .initialization
                    .iter()
                    .all(|line| line.starts_with("AT+")
                        && !line.contains(['\r', '\n'])),
            "Explicit single-line PCM initialization commands required"
        );
        Segmenter::new(self.segmenter.clone()).map(|_| ())
    }
}

// Saved PCM settings are also validated by a platform-independent Guest.
// Only a COM device name is accepted, never an arbitrary Win32 device path.
pub(crate) fn windows_port(path: &str) -> bool {
    let name = path.strip_prefix(r"\\.\").unwrap_or(path);
    name.get(..3)
        .is_some_and(|head| head.eq_ignore_ascii_case("COM"))
        && name.get(3..).is_some_and(|number| {
            !number.starts_with('0')
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && number.parse::<u32>().is_ok_and(|number| number > 0)
        })
}

/// The base-10 logarithm: libm on PolyASM, the compiler intrinsic elsewhere.
fn log10(value: f64) -> f64 {
    cfg_select! {
        target_abi = "polyasm" => libm::log10(value),
        _ => core::intrinsics::log10(value),
    }
}

// EC25 USB voice is fixed at mono, signed 16-bit, little endian, 8kHz.
const SAMPLES_PER_MS: usize = 8;
pub struct Segmenter {
    settings: SegmentSettings,
    pending: VecDeque<u8>,
    pre_roll: VecDeque<i16>,
    current: Vec<i16>,
    voiced: usize,
    silence: usize,
}
impl Segmenter {
    pub fn new(settings: SegmentSettings) -> Result<Self> {
        ensure!(
            settings.frame_ms > 0 && settings.frame_ms <= 100,
            "Invalid PCM analysis frame"
        );
        ensure!(
            settings.minimum_voice_ms >= settings.frame_ms
                && settings.end_silence_ms >= settings.frame_ms,
            "Invalid PCM utterance boundaries"
        );
        ensure!(
            settings.maximum_segment_ms <= 120000
                && settings.minimum_voice_ms <= settings.maximum_segment_ms
                && settings.end_silence_ms <= settings.maximum_segment_ms
                && settings.maximum_segment_ms
                    >= settings.minimum_voice_ms + settings.end_silence_ms,
            "Invalid PCM utterance size bound"
        );
        ensure!(
            settings.pre_roll_ms <= settings.maximum_segment_ms
                && settings.pre_roll_ms
                    + settings.minimum_voice_ms
                    + settings.end_silence_ms
                    <= settings.maximum_segment_ms
                && settings.threshold_dbfs.is_finite()
                && (-90.0..0.0).contains(&settings.threshold_dbfs),
            "Invalid PCM pre-roll or voice threshold"
        );
        ensure!(
            [
                settings.pre_roll_ms,
                settings.minimum_voice_ms,
                settings.end_silence_ms,
                settings.maximum_segment_ms
            ]
            .iter()
            .all(|value| value.is_multiple_of(settings.frame_ms)),
            "PCM boundaries must align with analysis frames"
        );
        Ok(Self {
            settings,
            pending: VecDeque::new(),
            pre_roll: VecDeque::new(),
            current: Vec::new(),
            voiced: 0,
            silence: 0,
        })
    }

    pub fn reset(&mut self) {
        self.pending.clear();
        self.pre_roll.clear();
        self.current.clear();
        self.voiced = 0;
        self.silence = 0;
    }

    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<i16>> {
        self.pending.extend(bytes);
        let mut output = Vec::new();
        let frame_samples = self.settings.frame_ms * SAMPLES_PER_MS;
        while self.pending.len() >= frame_samples * 2 {
            let frame: Vec<i16> = (0..frame_samples)
                .map(|_| {
                    i16::from_le_bytes([
                        self.pending.pop_front().unwrap(),
                        self.pending.pop_front().unwrap(),
                    ])
                })
                .collect();
            let power = frame
                .iter()
                .map(|sample| {
                    // Every signed 16-bit square fits i32 and converts exactly.
                    let value = i32::from(*sample);
                    f64::from(value * value)
                })
                .sum::<f64>()
                / frame.len() as f64;
            let voice = power > 0.0
                && 10.0 * log10(power / (32768.0 * 32768.0))
                    >= self.settings.threshold_dbfs;
            if self.current.is_empty() && !voice {
                self.pre_roll.extend(frame);
                while self.pre_roll.len()
                    > self.settings.pre_roll_ms * SAMPLES_PER_MS
                {
                    self.pre_roll.pop_front();
                }
                continue;
            }
            if self.current.is_empty() {
                self.current.extend(self.pre_roll.drain(..));
            }
            self.current.extend(frame);
            if voice {
                self.voiced += frame_samples;
                self.silence = 0;
            } else {
                self.silence += frame_samples;
            }
            if self.silence >= self.settings.end_silence_ms * SAMPLES_PER_MS
                || self.current.len()
                    >= self.settings.maximum_segment_ms * SAMPLES_PER_MS
            {
                if self.voiced
                    >= self.settings.minimum_voice_ms * SAMPLES_PER_MS
                {
                    output.push(core::mem::take(&mut self.current));
                } else {
                    self.current.clear();
                }
                self.voiced = 0;
                self.silence = 0;
            }
        }
        output
    }
}

pub fn pcm_from_wav(wav: &[u8]) -> Result<&[u8]> {
    ensure!(
        wav.len() >= 12 && &wav[..4] == b"RIFF" && &wav[8..12] == b"WAVE",
        "PCM playback requires a WAV container"
    );
    let declared = (u32::from_le_bytes(wav[4..8].try_into()?) as usize)
        .checked_add(8)
        .context("WAV size overflow")?;
    ensure!(declared == wav.len(), "Truncated or trailing WAV payload");
    let mut position = 12;
    let mut format = false;
    let mut data = None;
    while position + 8 <= wav.len() {
        let size =
            u32::from_le_bytes(wav[position + 4..position + 8].try_into()?)
                as usize;
        let start = position + 8;
        let end = start.checked_add(size).context("WAV size overflow")?;
        ensure!(end <= wav.len(), "Truncated WAV chunk");
        match &wav[position..position + 4] {
            b"fmt " => {
                ensure!(size >= 16, "WAV format chunk is incomplete");
                let fmt = &wav[start..end];
                ensure!(
                    u16::from_le_bytes(fmt[0..2].try_into()?) == 1
                        && u16::from_le_bytes(fmt[2..4].try_into()?) == 1
                        && u32::from_le_bytes(fmt[4..8].try_into()?) == 8000
                        && u16::from_le_bytes(fmt[14..16].try_into()?) == 16,
                    "PCM playback requires 8kHz 16-bit mono linear samples"
                );
                ensure!(
                    u32::from_le_bytes(fmt[8..12].try_into()?) == 16000
                        && u16::from_le_bytes(fmt[12..14].try_into()?) == 2,
                    "Inconsistent PCM WAV alignment"
                );
                format = true;
            }
            b"data" => {
                ensure!(
                    data.is_none() && size > 0 && size.is_multiple_of(2),
                    "Invalid PCM data chunk"
                );
                data = Some(&wav[start..end]);
            }
            _ => {}
        }
        position = end + (size & 1);
    }
    ensure!(format, "WAV PCM format is absent");
    data.context("WAV PCM data is absent")
}

pub fn update_flow(response: &str, ready: &AtomicBool) {
    for line in response.lines().map(str::trim) {
        let state = match line {
            "+QPCMV: 0" => Some(false),
            "+QPCMV: 1" => Some(true),
            _ => None,
        };
        if let Some(state) = state {
            ready.store(state, Ordering::SeqCst);
        }
    }
}
