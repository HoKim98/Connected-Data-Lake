//! What one compilation did, carried in the image it wrote.
//!
//! A generator that answers only a length has nowhere to say what it removed,
//! so the counts travel in the emitted image's own header. Reading them back
//! is reading the object, not asking the compiler to remember.

pub use crate::consts::{BYTES, FIELDS};

/// What one compilation did.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Metrics {
    /// How many records were compiled.
    pub records: u32,
    /// How many steps the program arrived with.
    pub steps_in: u32,
    /// How many steps the image was written with.
    pub steps_out: u32,
    /// How many bodies had their frame dropped.
    pub frames_elided: u32,
    /// How many frame instructions were dropped.
    pub frame_steps_removed: u32,
    /// How many transfers were retargeted past a transfer.
    pub jumps_threaded: u32,
    /// How many jumps became the step that already followed them.
    pub jumps_removed: u32,
    /// How many calls were retargeted past a trampoline.
    pub calls_threaded: u32,
    /// How many calls entered a body that only returned.
    pub calls_removed: u32,
    /// How many loads were answered by a value already in a register.
    pub loads_forwarded: u32,
    /// How many stores were overwritten before anything read them.
    pub stores_removed: u32,
    /// How many loops were rewritten to test at their bottom.
    pub loops_rotated: u32,
    /// How many moves named their own destination.
    pub moves_removed: u32,
    /// How many steps nothing in their body could reach.
    pub unreachable_removed: u32,
}

impl Metrics {
    /// Answers how many steps this compilation removed.
    #[inline]
    pub const fn removed(&self) -> u32 {
        self.steps_in.saturating_sub(self.steps_out)
    }

    /// Writes the counts into an image header field, in declaration order.
    pub fn write(&self, out: &mut [u8; BYTES]) {
        let fields = [
            self.records,
            self.steps_in,
            self.steps_out,
            self.frames_elided,
            self.frame_steps_removed,
            self.jumps_threaded,
            self.jumps_removed,
            self.calls_threaded,
            self.calls_removed,
            self.loads_forwarded,
            self.stores_removed,
            self.loops_rotated,
            self.moves_removed,
            self.unreachable_removed,
        ];
        for (slot, field) in out.as_chunks_mut::<4>().0.iter_mut().zip(fields)
        {
            *slot = field.to_le_bytes();
        }
    }

    /// Reads the counts back out of an image header field.
    pub fn read(bytes: &[u8; BYTES]) -> Self {
        let mut fields = [0_u32; FIELDS];
        for (field, slot) in fields.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *field = u32::from_le_bytes(*slot);
        }
        Self {
            records: fields[0],
            steps_in: fields[1],
            steps_out: fields[2],
            frames_elided: fields[3],
            frame_steps_removed: fields[4],
            jumps_threaded: fields[5],
            jumps_removed: fields[6],
            calls_threaded: fields[7],
            calls_removed: fields[8],
            loads_forwarded: fields[9],
            stores_removed: fields[10],
            loops_rotated: fields[11],
            moves_removed: fields[12],
            unreachable_removed: fields[13],
        }
    }
}
