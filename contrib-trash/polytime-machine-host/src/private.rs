//! Native invocation storage, outside guest memory and every guest frame.
//!
//! Each dense cell contains one full native word and one initialization word.
//! The record entrance initializes only the latter. A restore of an undefined
//! cell executes the architecture's invalid-instruction trap, so a previous
//! invocation's word stays out of reach. Calls, including recursive and
//! indirect calls, create fresh native stack extents and restore the caller's
//! private base. Guest frame operations leave this base and these cells
//! alone.
//!
//! The layout is fixed-capacity and allocates no compiler heap storage. Native
//! stack demand is at most 2048 private bytes per invocation, separate from the
//! wrapper's ABI saves and the called body's stack. Recursion uses the native
//! process stack and its operating-system guard pages.

use polyasm_format::spill::Slot;
use polytime_core::Result;
use wasm_direct_core::error::{bail, error};

/// One native invocation admits 128 densely assigned identities. The wire
/// identity retains all sixteen bits; its magnitude consumes zero space.
#[derive(Debug)]
pub(crate) struct Layout {
    slots: [Option<Slot>; 128],
    occupied: u8,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            slots: [None; 128],
            occupied: 0,
        }
    }
}

impl Layout {
    /// Answers the byte offset of the cell `slot` names, assigning the next
    /// free cell to a slot met for the first time.
    pub(crate) fn offset(&mut self, slot: Slot) -> Result<i32> {
        if let Some(offset) =
            self.slots.iter().zip((0_i32..).step_by(16)).find_map(
                |(identity, offset)| {
                    (*identity == Some(slot)).then_some(offset)
                },
            )
        {
            return Ok(offset);
        }
        let offset = i32::from(self.bytes());
        let Some(cell) = self.slots.get_mut(usize::from(self.occupied)) else {
            bail!(InvalidData, "a native invocation exceeds 128 private slots")
        };
        *cell = Some(slot);
        self.occupied += 1;
        Ok(offset)
    }

    /// Answers how many bytes the assigned cells occupy.
    pub(crate) fn bytes(&self) -> u16 {
        u16::from(self.occupied) * 16
    }
}

/// Moves an already written invocation entrance ahead of its body. Internal
/// body displacements stay unchanged; unresolved external fields move with
/// the instructions that own them.
pub(crate) struct Wrapping<'a> {
    pub(crate) bytes: &'a mut [u8],
    pub(crate) body: usize,
    pub(crate) wrapper: usize,
    pub(crate) end: usize,
    pub(crate) pending: &'a mut [Option<crate::native::Pending>],
}

impl Wrapping<'_> {
    pub(crate) fn finish(self) -> Result<()> {
        let width = self.end.checked_sub(self.wrapper).ok_or_else(|| {
            error!(InvalidData, "private entrance precedes itself")
        })?;
        self.bytes[self.body..self.end].rotate_right(width);
        for pending in self.pending.iter_mut().flatten() {
            if (self.body..self.wrapper).contains(&pending.transfer.patch) {
                pending.transfer.patch += width;
                pending.transfer.after += width;
            }
        }
        Ok(())
    }
}
