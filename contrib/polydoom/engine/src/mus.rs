//! Reader and sequencer for Doom's MUS music format.
//!
//! A MUS lump is a header followed by a stream of events. Each event byte holds
//! a "last event of this group" flag, a channel (0..=15, where 15 is the drum
//! channel) and an event type; when the flag is set a variable-length delay in
//! ticks follows. One tick is 1/140 s. `mus2mid.c` translates this into a MIDI
//! file for `SDL_mixer`; the OPL driver here works from the events directly.

use crate::le::le_u16;
use alloc::vec::Vec;

/// MUS ticks per second.
pub const TICKS_PER_SECOND: u32 = 140;

const HEADER_ID: [u8; 4] = *b"MUS\x1a";
const HEADER_LEN: usize = 16;

/// The channel MUS uses for percussion.
pub const PERCUSSION_CHANNEL: u8 = 15;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Event {
    NoteOff {
        channel: u8,
        note: u8,
    },
    /// `volume` is `None` when the event keeps the channel's last note volume.
    NoteOn {
        channel: u8,
        note: u8,
        volume: Option<u8>,
    },
    /// 0..=255, 128 is centred; the full range is two semitones either way.
    PitchBend {
        channel: u8,
        value: u8,
    },
    /// Controllers 10..=14: all sounds off, all notes off, mono, poly, reset
    /// all controllers.
    System {
        channel: u8,
        controller: u8,
    },
    /// Controller 0 is a program change; 3 is the channel volume.
    Controller {
        channel: u8,
        controller: u8,
        value: u8,
    },
    EndOfMeasure,
    ScoreEnd,
}

/// A parsed MUS lump: just the event stream.
pub struct Song {
    score: Vec<u8>,
}

impl Song {
    /// Returns `None` if `lump` is not a MUS file.
    pub fn parse(lump: &[u8]) -> Option<Self> {
        if lump.len() < HEADER_LEN || lump[..4] != HEADER_ID {
            return None;
        }
        let score_len = usize::from(le_u16(lump, 4));
        let score_start = usize::from(le_u16(lump, 6));
        if score_start < HEADER_LEN || score_start > lump.len() {
            return None;
        }
        // Some lumps understate or overstate the length: play what is there.
        let end = (score_start + score_len).min(lump.len());
        Some(Self {
            score: lump[score_start..end].to_vec(),
        })
    }
}

/// Position in a [`Song`]'s event stream.
#[derive(Clone, Default)]
pub struct Sequencer {
    pos: usize,
    /// Ticks until the next group of events.
    wait: u32,
    ended: bool,
}

impl Sequencer {
    pub fn new() -> Self {
        Self::default()
    }

    /// True once the score end has been reached.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// Advances one tick, calling `emit` for every event that falls on it.
    pub fn tick(&mut self, song: &Song, emit: &mut impl FnMut(Event)) {
        self.wait = self.wait.saturating_sub(1);
        while self.wait == 0 && !self.ended {
            let Some((event, last)) = self.read_event(song) else {
                // Ran off the end without a score-end event.
                self.ended = true;
                emit(Event::ScoreEnd);
                return;
            };
            emit(event);
            if event == Event::ScoreEnd {
                self.ended = true;
                return;
            }
            if last {
                self.wait = self.read_delay(song);
            }
        }
    }

    fn byte(&mut self, song: &Song) -> Option<u8> {
        let b = *song.score.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_event(&mut self, song: &Song) -> Option<(Event, bool)> {
        let descriptor = self.byte(song)?;
        let last = descriptor & 0x80 != 0;
        let channel = descriptor & 0x0f;
        let event = match (descriptor >> 4) & 7 {
            0 => Event::NoteOff {
                channel,
                note: self.byte(song)? & 0x7f,
            },
            1 => {
                let first = self.byte(song)?;
                let volume = if first & 0x80 != 0 {
                    Some(self.byte(song)? & 0x7f)
                } else {
                    None
                };
                Event::NoteOn {
                    channel,
                    note: first & 0x7f,
                    volume,
                }
            }
            2 => Event::PitchBend {
                channel,
                value: self.byte(song)?,
            },
            3 => Event::System {
                channel,
                controller: self.byte(song)? & 0x7f,
            },
            4 => Event::Controller {
                channel,
                controller: self.byte(song)? & 0x7f,
                value: self.byte(song)? & 0x7f,
            },
            5 => Event::EndOfMeasure,
            6 => Event::ScoreEnd,
            // Type 7 is unused; skip its data byte as mus2mid does.
            _ => {
                self.byte(song)?;
                Event::EndOfMeasure
            }
        };
        Some((event, last))
    }

    /// A delay is a big-endian number of 7-bit groups, high bit = more follow.
    fn read_delay(&mut self, song: &Song) -> u32 {
        let mut delay = 0u32;
        while let Some(b) = self.byte(song) {
            delay = (delay << 7) | u32::from(b & 0x7f);
            if b & 0x80 == 0 {
                return delay;
            }
        }
        // Truncated: the next read_event ends the song.
        0
    }
}
