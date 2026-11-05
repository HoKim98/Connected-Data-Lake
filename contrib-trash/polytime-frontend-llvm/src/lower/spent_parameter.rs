//! Registers whose readings are all made: a pinned parameter, and as the
//! last door before an exhausted file, a value read for the last time.
//!
//! The prologue moves a parameter of a calling body into a register of its
//! own and pins it there, and [`Lowering::expire`] keeps a pinned register
//! for the whole body. A body with many parameters and a wide argument window
//! then holds every parameter's register long after its last reading, and a
//! crowded block inside a loop finds the file spent while the registers it
//! needs belong to parameters every later step leaves unread. A frame writing
//! of such a parameter inside the loop stands where the turn would make it
//! once per turn, so eviction passes it over, and the body stops with an
//! exhausted file.
//!
//! A parameter owed zero further readings needs zero bytes anywhere, so its
//! register goes to the step that asks for one directly, with zero frame
//! writings. [`Lowering::owed`] is the one answer to whether a reading is still
//! owed: it keeps what a turn of a loop reads again, what an edge move still
//! reads and what a comparison still consumes.

use super::*;

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    /// Answers the register of one pinned parameter owed zero further
    /// readings, taken out of the maps and counted a writing, or an absent
    /// register where every pinned parameter is still owed one.
    ///
    /// The lowest register goes first, so a body lowers one way on every run.
    pub(super) fn spent_parameter(&mut self) -> Option<Register> {
        let mut chosen: Option<(usize, Register)> = None;
        for index in 0..self.function.count_params() {
            let Some(parameter) = self.function.get_nth_param(index) else {
                continue;
            };
            let key = key_basic(parameter);
            let Some(register) = self.pinned.get(&key).copied() else {
                continue;
            };
            if self.owed(key)
                || self.edged.contains(&key)
                || self.spilled.contains_key(&key)
                || self.windowed(register)
                || self.guarded.contains(&register)
                || self.acquired.contains(&register)
            {
                continue;
            }
            if chosen.is_none_or(|(_, held)| register.number() < held.number())
            {
                chosen = Some((key, register));
            }
        }
        let (key, register) = chosen?;
        self.pinned.remove(&key);
        self.registers.assigned.remove(&key);
        self.registers.lend(register);
        self.registers.hand(register);
        Some(register)
    }

    /// Answers the register of one value whose last reading already stood,
    /// taken out of the maps and counted a writing, or an absent register
    /// where every held value is still read later.
    ///
    /// The last door before an exhausted file stops the body. A value the
    /// survey last read below the selection, which every turn of a loop
    /// leaves behind and every edge, comparison and deferred reading has
    /// already read, holds a
    /// register every later step leaves unread, whatever count of readings
    /// stays open beside it. A seat the plan handed out stays where it is, for
    /// the reason [`Lowering::release_spent`] gives.
    ///
    /// The lowest register goes first, so a body lowers one way on every run.
    pub(super) fn spent_value(&mut self) -> Option<Register> {
        let mut chosen: Option<(usize, Register)> = None;
        for (key, register) in &self.registers.assigned {
            let key = *key;
            let register = *register;
            if self.pinned.contains_key(&key)
                || self.spilled.contains_key(&key)
                || self.edged.contains(&key)
                || self.replayed.contains(&key)
                || self.held_through.contains(&key)
                || self.deferred.contains(&key)
                || self.deferring.contains(&key)
                || self.compared_uses.get(&key).copied().unwrap_or_default()
                    != 0
                || self.windowed(register)
                || self.guarded.contains(&register)
                || self.acquired.contains(&register)
            {
                continue;
            }
            if !self
                .last_use
                .get(&key)
                .is_some_and(|reach| *reach < self.staged)
            {
                continue;
            }
            if chosen.is_none_or(|(_, held)| register.number() < held.number())
            {
                chosen = Some((key, register));
            }
        }
        let (key, register) = chosen?;
        self.registers.assigned.remove(&key);
        self.registers.lend(register);
        self.registers.hand(register);
        Some(register)
    }
}
