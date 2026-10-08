//! Music the way DOS Doom played it on an `AdLib` / Sound Blaster: the MUS
//! score drives an OPL2 FM chip, programmed from the WAD's `GENMIDI` instrument
//! patches. The chip itself is the `oplon` crate; this module is the driver in
//! front of it (what `i_oplmusic.c` is in Chocolate Doom): it keeps MIDI-style
//! channel state, hands notes to the chip's nine voices, and turns notes and
//! volumes into register writes.

use crate::consts::opl_music::{
    ATTENUATION, KEY_ON, MAX_POSITION, MUSIC_GAIN, NUM_CHANNELS, NUM_VOICES,
    OPERATOR_OFFSETS, PITCH_TABLE, REG_ATTACK, REG_FEEDBACK, REG_FREQ_LOW,
    REG_KEY_ON, REG_LEVEL, REG_SUSTAIN, REG_TREMOLO, REG_WAVEFORM,
    STEPS_PER_OCTAVE,
};
use crate::genmidi::{self, GenMidi, Instrument};
use crate::index::ToIndex;
use crate::mus::{
    Event, PERCUSSION_CHANNEL, Sequencer, Song, TICKS_PER_SECOND,
};
use oplon::Opl2;

/// F-number and block (octave) for a pitch given in 1/64 semitones from MIDI
/// note 0.
fn f_number_and_block(position: i32) -> (u16, u8) {
    let position = position.clamp(0, MAX_POSITION).idx();
    let at_block_0 = PITCH_TABLE[position % STEPS_PER_OCTAVE]
        << (position / STEPS_PER_OCTAVE);
    let block = (0..7_i32)
        .find(|&block| (at_block_0 >> (40 + block)) <= 1023)
        .unwrap_or(7);
    let f_number = (at_block_0 >> (40 + block)).min(1023) as u16;
    (f_number, block.cast_unsigned() as u8)
}

fn attenuation(volume: u8) -> u32 {
    u32::from(ATTENUATION[usize::from(volume.min(127))])
}

#[derive(Clone, Copy)]
struct Channel {
    program: u8,
    volume: u8,
    /// Volume of the last note on this channel, for notes that give none.
    note_volume: u8,
    /// Pitch bend in 1/64 semitones, -128..=127.
    bend: i32,
}

impl Channel {
    const RESET: Self = Self {
        program: 0,
        volume: 100,
        note_volume: 127,
        bend: 0,
    };
}

/// A note held by one of the chip's voices.
#[derive(Clone, Copy)]
struct Playing {
    channel: u8,
    key: u8,
    instrument: Instrument,
    /// 0 for the first voice of an instrument, 1 for the second.
    part: u8,
    note_volume: u8,
    /// Pitch without bend, in 1/64 semitones.
    position: i32,
    /// Sequence number, to tell the older of two notes.
    started: u32,
}

#[derive(Clone, Copy)]
struct Voice {
    playing: Option<Playing>,
    /// When the voice was last released; the one released longest ago is
    /// reused first, so a note's release tail is cut as late as possible.
    released: u32,
    f_number: u16,
    block: u8,
}

pub struct OplDriver {
    opl: Opl2,
    bank: GenMidi,
    output_rate: u32,
    channels: [Channel; NUM_CHANNELS],
    voices: [Voice; NUM_VOICES],
    /// Counts note starts and releases.
    clock: u32,
    /// 0..=127
    music_volume: u8,
}

impl OplDriver {
    pub fn new(bank: GenMidi, output_rate: u32) -> Self {
        let mut driver = Self {
            opl: Opl2::new(output_rate),
            bank,
            output_rate,
            channels: [Channel::RESET; NUM_CHANNELS],
            voices: [Voice {
                playing: None,
                released: 0,
                f_number: 0,
                block: 0,
            }; NUM_VOICES],
            clock: 0,
            music_volume: 127,
        };
        driver.reset();
        driver
    }

    /// Silences everything and restores the power-on channel state.
    pub fn reset(&mut self) {
        self.opl = Opl2::new(self.output_rate);
        // Enable the waveform-select register.
        self.opl.write_reg(0x01, 0x20);
        self.channels = [Channel::RESET; NUM_CHANNELS];
        for voice in &mut self.voices {
            voice.playing = None;
        }
    }

    pub fn set_music_volume(&mut self, volume: i32) {
        self.music_volume = volume.clamp(0, 127).cast_unsigned() as u8;
        for v in 0..NUM_VOICES {
            if self.voices[v].playing.is_some() {
                self.write_volume(v);
            }
        }
    }

    /// True while any voice still makes sound, including release tails.
    pub fn is_sounding(&self) -> bool {
        self.opl.any_active()
    }

    /// One stereo frame of chip output.
    pub fn render_frame(&mut self) -> (i32, i32) {
        self.opl.render_frame()
    }

    pub fn event(&mut self, event: Event) {
        match event {
            Event::NoteOff { channel, note } => self.note_off(channel, note),
            Event::NoteOn {
                channel,
                note,
                volume,
            } => {
                let ch = &mut self.channels[usize::from(channel)];
                if let Some(volume) = volume {
                    ch.note_volume = volume;
                }
                let volume = ch.note_volume;
                self.note_on(channel, note, volume);
            }
            Event::PitchBend { channel, value } => {
                self.channels[usize::from(channel)].bend =
                    i32::from(value) - 128;
                for v in 0..NUM_VOICES {
                    if self.voices[v]
                        .playing
                        .is_some_and(|p| p.channel == channel)
                    {
                        self.write_frequency(v, true);
                    }
                }
            }
            Event::System {
                channel,
                controller,
            } => match controller {
                // All sounds off, all notes off.
                10 | 11 => self.release_channel(channel),
                // Reset all controllers.
                14 => {
                    self.channels[usize::from(channel)] = Channel {
                        program: self.channels[usize::from(channel)].program,
                        ..Channel::RESET
                    };
                }
                _ => {}
            },
            Event::Controller {
                channel,
                controller,
                value,
            } => match controller {
                0 => self.channels[usize::from(channel)].program = value,
                3 => {
                    self.channels[usize::from(channel)].volume = value;
                    for v in 0..NUM_VOICES {
                        if self.voices[v]
                            .playing
                            .is_some_and(|p| p.channel == channel)
                        {
                            self.write_volume(v);
                        }
                    }
                }
                _ => {}
            },
            Event::EndOfMeasure | Event::ScoreEnd => {}
        }
    }

    fn note_on(&mut self, channel: u8, key: u8, volume: u8) {
        let instrument = if channel == PERCUSSION_CHANNEL {
            match self.bank.percussion(key) {
                Some(instrument) => *instrument,
                None => return,
            }
        } else {
            *self
                .bank
                .melodic(self.channels[usize::from(channel)].program)
        };
        let first = self.start_voice(channel, key, instrument, 0, volume, None);
        if instrument.flags & genmidi::FLAG_TWO_VOICE != 0 {
            self.start_voice(channel, key, instrument, 1, volume, first);
        }
    }

    fn start_voice(
        &mut self,
        channel: u8,
        key: u8,
        instrument: Instrument,
        part: u8,
        note_volume: u8,
        keep: Option<usize>,
    ) -> Option<usize> {
        let v = self.allocate_voice(keep)?;
        let patch = instrument.voices[usize::from(part)];
        let mut note = if instrument.flags & genmidi::FLAG_FIXED != 0 {
            i32::from(instrument.fixed_note)
        } else if channel == PERCUSSION_CHANNEL {
            60
        } else {
            i32::from(key)
        };
        note += i32::from(patch.base_note_offset);
        while note < 0 {
            note += 12;
        }
        while note > 95 {
            note -= 12;
        }
        let mut position = note * 64;
        if part == 1 {
            // The second voice is detuned in 1/32 semitones around 128.
            position += (i32::from(instrument.fine_tuning) / 2 - 64) * 2;
        }
        self.clock += 1;
        self.voices[v].playing = Some(Playing {
            channel,
            key,
            instrument,
            part,
            note_volume,
            position,
            started: self.clock,
        });
        // A voice that was still ringing must be silent before it is
        // reprogrammed.
        self.write_key(v, false);
        self.write_instrument(v);
        self.write_volume(v);
        self.write_frequency(v, true);
        Some(v)
    }

    /// A free voice (the one released longest ago), else the voice to steal:
    /// second voices go first, then the highest channel number.
    fn allocate_voice(&mut self, keep: Option<usize>) -> Option<usize> {
        let free = (0..NUM_VOICES)
            .filter(|&v| self.voices[v].playing.is_none())
            .min_by_key(|&v| self.voices[v].released);
        if free.is_some() {
            return free;
        }
        let mut victim: Option<(usize, Playing)> = None;
        for v in (0..NUM_VOICES).filter(|&v| Some(v) != keep) {
            let Some(p) = self.voices[v].playing else {
                continue;
            };
            let better = match victim {
                None => true,
                Some((_, best)) => {
                    (p.part, p.channel, core::cmp::Reverse(p.started))
                        > (
                            best.part,
                            best.channel,
                            core::cmp::Reverse(best.started),
                        )
                }
            };
            if better {
                victim = Some((v, p));
            }
        }
        let (v, _) = victim?;
        self.release_voice(v);
        Some(v)
    }

    fn note_off(&mut self, channel: u8, key: u8) {
        for v in 0..NUM_VOICES {
            if self.voices[v]
                .playing
                .is_some_and(|p| p.channel == channel && p.key == key)
            {
                self.release_voice(v);
            }
        }
    }

    fn release_channel(&mut self, channel: u8) {
        for v in 0..NUM_VOICES {
            if self.voices[v].playing.is_some_and(|p| p.channel == channel) {
                self.release_voice(v);
            }
        }
    }

    fn release_voice(&mut self, v: usize) {
        self.write_key(v, false);
        self.clock += 1;
        self.voices[v].playing = None;
        self.voices[v].released = self.clock;
    }

    fn operator_offsets(v: usize) -> (u8, u8) {
        let modulator = OPERATOR_OFFSETS[v];
        (modulator, modulator + 3)
    }

    /// Programs the voice's operators with its instrument patch. The carrier's
    /// level is left to [`write_volume`](Self::write_volume).
    fn write_instrument(&mut self, v: usize) {
        let Some(p) = self.voices[v].playing else {
            return;
        };
        let patch = p.instrument.voices[usize::from(p.part)];
        let (m, c) = Self::operator_offsets(v);
        let opl = &mut self.opl;
        for (offset, op) in [(m, patch.modulator), (c, patch.carrier)] {
            opl.write_reg(REG_TREMOLO + offset, op.tremolo);
            opl.write_reg(REG_ATTACK + offset, op.attack);
            opl.write_reg(REG_SUSTAIN + offset, op.sustain);
            opl.write_reg(REG_WAVEFORM + offset, op.waveform);
        }
        opl.write_reg(
            REG_LEVEL + m,
            (patch.modulator.scale & 0xc0) | (patch.modulator.level & 0x3f),
        );
        opl.write_reg(REG_FEEDBACK + v as u8, patch.feedback);
    }

    /// Sets the levels from the note velocity, the channel volume and the music
    /// volume. Only the carrier is attenuated, except in additive mode, where
    /// the modulator is a second output and follows it.
    fn write_volume(&mut self, v: usize) {
        let Some(p) = self.voices[v].playing else {
            return;
        };
        let patch = p.instrument.voices[usize::from(p.part)];
        let (m, c) = Self::operator_offsets(v);
        let attenuation = attenuation(p.note_volume)
            + attenuation(self.channels[usize::from(p.channel)].volume)
            + attenuation(self.music_volume);
        let level = |op: genmidi::Operator| {
            (op.scale & 0xc0)
                | (u32::from(op.level & 0x3f) + attenuation).min(63) as u8
        };
        self.opl.write_reg(REG_LEVEL + c, level(patch.carrier));
        if patch.feedback & 1 != 0 {
            self.opl.write_reg(REG_LEVEL + m, level(patch.modulator));
        }
    }

    /// Writes the voice's pitch, with the key held if `key_on`.
    fn write_frequency(&mut self, v: usize, key_on: bool) {
        let Some(p) = self.voices[v].playing else {
            return;
        };
        let position = p.position + self.channels[usize::from(p.channel)].bend;
        let (f_number, block) = f_number_and_block(position);
        self.voices[v].f_number = f_number;
        self.voices[v].block = block;
        self.opl.write_reg(REG_FREQ_LOW + v as u8, f_number as u8);
        self.write_key(v, key_on);
    }

    fn write_key(&mut self, v: usize, on: bool) {
        let voice = self.voices[v];
        let high = (voice.block << 2) | (voice.f_number >> 8) as u8;
        self.opl.write_reg(
            REG_KEY_ON + v as u8,
            if on { KEY_ON | high } else { high },
        );
    }
}

/// Plays a registered song through an [`OplDriver`], on the output's clock.
pub struct MusicPlayer {
    driver: OplDriver,
    song: Option<Song>,
    sequencer: Sequencer,
    output_rate: u32,
    /// Fraction of a MUS tick elapsed, in output frames.
    tick_phase: u32,
    playing: bool,
    paused: bool,
    looping: bool,
}

impl MusicPlayer {
    pub fn new(bank: GenMidi, output_rate: u32) -> Self {
        Self {
            driver: OplDriver::new(bank, output_rate),
            song: None,
            sequencer: Sequencer::new(),
            output_rate,
            tick_phase: 0,
            playing: false,
            paused: false,
            looping: false,
        }
    }

    /// Loads a MUS lump. Returns `false` if it is not one.
    pub fn register(&mut self, lump: &[u8]) -> bool {
        self.stop();
        self.song = Song::parse(lump);
        self.song.is_some()
    }

    pub fn unregister(&mut self) {
        self.stop();
        self.song = None;
    }

    pub fn play(&mut self, looping: bool) {
        if self.song.is_none() {
            return;
        }
        self.driver.reset();
        self.sequencer = Sequencer::new();
        self.tick_phase = 0;
        self.playing = true;
        self.paused = false;
        self.looping = looping;
    }

    pub fn stop(&mut self) {
        self.playing = false;
        self.paused = false;
        self.driver.reset();
    }

    pub fn pause(&mut self) {
        self.paused = true;
    }

    pub fn resume(&mut self) {
        self.paused = false;
    }

    pub fn set_volume(&mut self, volume: i32) {
        self.driver.set_music_volume(volume);
    }

    /// Adds the next `acc.len() / 2` frames of music to `acc` (interleaved
    /// stereo, 32-bit so it can be summed with the effects before clipping).
    pub fn render_add(&mut self, acc: &mut [i32]) {
        if self.paused || !(self.playing || self.driver.is_sounding()) {
            return;
        }
        for frame in acc.as_chunks_mut::<2>().0 {
            if self.playing {
                self.tick_phase += TICKS_PER_SECOND;
                if self.tick_phase >= self.output_rate {
                    self.tick_phase -= self.output_rate;
                    self.tick();
                }
            }
            let (left, right) = self.driver.render_frame();
            frame[0] += left * MUSIC_GAIN;
            frame[1] += right * MUSIC_GAIN;
        }
    }

    fn tick(&mut self) {
        let Some(song) = self.song.as_ref() else {
            self.playing = false;
            return;
        };
        let driver = &mut self.driver;
        self.sequencer.tick(song, &mut |event| driver.event(event));
        if self.sequencer.ended() {
            if self.looping {
                // Let the last notes ring out into the repeat, as the score
                // end usually follows the last note off anyway.
                self.sequencer = Sequencer::new();
                self.tick_phase = 0;
            } else {
                self.playing = false;
            }
        }
    }
}
