//! What one compilation did, carried in the image it wrote.
//!
//! A generator that answers only a length has nowhere to say what it removed,
//! so the counts travel in the emitted image's own header. Reading them back
//! is reading the object, not asking the compiler to remember.

pub use crate::consts::{BYTES, FIELDS};

/// What one compilation did.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Metrics {
    /// How many records are compiled.
    pub records: u32,
    /// How many steps the program arrived with.
    pub steps_in: u32,
    /// How many steps the image is written with.
    pub steps_out: u32,
    /// How many bodies had their frame dropped.
    pub frames_elided: u32,
    /// How many frame instructions are dropped.
    pub frame_steps_removed: u32,
    /// How many transfers are retargeted past a transfer.
    pub jumps_threaded: u32,
    /// How many jumps become the step after them.
    pub jumps_removed: u32,
    /// How many calls are retargeted past a trampoline.
    pub calls_threaded: u32,
    /// How many calls entered a body that only returned.
    pub calls_removed: u32,
    /// How many loads are answered by a value in a register.
    pub loads_forwarded: u32,
    /// How many stores are overwritten before anything read them.
    pub stores_removed: u32,
    /// How many loops are rewritten to test at their bottom.
    pub loops_rotated: u32,
    /// How many of those loops are guarded by a branch against an immediate.
    ///
    /// The half of [`Self::loops_rotated`] that a hand-written inverse table
    /// could not reach. That table named fourteen branch rows and the
    /// registry declares fifty-four, and the forty it left out are the ones
    /// comparing a register against a constant — so this is exactly what
    /// asking the registry for the relation bought, counted where the
    /// relation is asked rather than where its rows appear.
    pub loops_rotated_against_an_immediate: u32,
    /// How many moves named their own destination.
    pub moves_removed: u32,
    /// How many steps nothing in their body could reach.
    pub unreachable_removed: u32,
    /// How many turns stopped carrying their counter through a second
    /// register.
    ///
    /// A turn that computes into one register and copies into another pays
    /// the copy on every turn, and the register file is memory: the copy is a
    /// store and the next turn's read of it is a load that has to wait for
    /// that store. So the count is not one instruction a turn, it is one
    /// store-to-load wait a turn, and the wait is what the turn's length is
    /// made of.
    pub carried_copies_coalesced: u32,
    /// How many branches took over the jump that stood behind them.
    ///
    /// A branch that leaps over an unconditional jump to the very step that
    /// jump is followed by says the same thing as the opposite branch to the
    /// jump's destination, in one step instead of two and with one transfer
    /// taken instead of two.
    pub branches_folded: u32,
    /// How many values stopped being computed into a register only to be
    /// copied out of it.
    ///
    /// Counted apart from [`Self::carried_copies_coalesced`] and never added
    /// to it. That one closes a turn and refuses every body that calls; this
    /// one reads two adjacent steps and reaches the bodies that call, which
    /// is where an allocating scenario spends its time. Two counts that moved
    /// together would say nothing about which of the two reached a body.
    pub defined_copies_coalesced: u32,
    /// How many steps wrote a register nothing went on to read.
    ///
    /// Not a count of instructions saved but of *steps* removed, and a step
    /// removed is every instruction the emission would have spelled for it.
    /// The register file is memory, so the smallest of them is a store to an
    /// address no load ever names.
    pub dead_definitions_removed: u32,
    /// How many comparisons stopped answering into a register a branch then
    /// tested.
    ///
    /// The register file is memory, so a comparison whose only reader is the
    /// branch behind it costs a condition set, a widening, a store, a load
    /// and a test before the transfer it exists for — and the store-to-load
    /// wait in the middle of that is the length of the pair. Fused, the two
    /// rows are a compare and a jump.
    ///
    /// Counted apart from [`Self::branches_folded`] and never added to it.
    /// That one takes a *second transfer* out of a pair of transfers; this
    /// one takes a register out of a comparison and its branch, and the two
    /// reach different shapes.
    pub comparisons_branched: u32,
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
            self.loops_rotated_against_an_immediate,
            self.moves_removed,
            self.unreachable_removed,
            self.carried_copies_coalesced,
            self.branches_folded,
            self.defined_copies_coalesced,
            self.dead_definitions_removed,
            self.comparisons_branched,
        ];
        for (slot, field) in out.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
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
            loops_rotated_against_an_immediate: fields[12],
            moves_removed: fields[13],
            unreachable_removed: fields[14],
            carried_copies_coalesced: fields[15],
            branches_folded: fields[16],
            defined_copies_coalesced: fields[17],
            dead_definitions_removed: fields[18],
            comparisons_branched: fields[19],
        }
    }
}
