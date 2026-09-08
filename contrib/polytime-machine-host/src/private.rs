//! Native invocation storage, outside guest memory and every guest frame.
//!
//! Each dense cell contains one full native word and one initialization word.
//! The record entrance initializes only the latter. A restore of an undefined
//! cell executes the architecture's invalid-instruction trap; it cannot read a
//! previous invocation's word. Calls, including recursive and indirect calls,
//! create fresh native stack extents and restore the caller's private base.
//! Guest frame operations never move this base or address these cells.
//!
//! The layout is fixed-capacity and allocates no compiler heap storage. Native
//! stack demand is at most 2048 private bytes per invocation, separate from the
//! wrapper's ABI saves and the called body's stack. Recursion uses the native
//! process stack and its operating-system guard pages.

use polyasm_format::spill::Slot;
use polytime_core::Result;
use wasm_direct_core::error::{bail, error};

/// One native invocation admits 128 densely assigned identities. The wire
/// identity retains all sixteen bits; its magnitude does not consume space.
#[derive(Debug)]
pub(crate) struct Layout {
    slots: [Option<Slot>; 128],
    occupied: usize,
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
    pub(crate) fn offset(&mut self, slot: Slot) -> Result<i32> {
        if let Some(index) = self
            .slots
            .iter()
            .position(|identity| *identity == Some(slot))
        {
            return Ok((index * 16) as i32);
        }
        if self.occupied == self.slots.len() {
            bail!(InvalidData, "a native invocation exceeds 128 private slots")
        }
        let offset = (self.occupied * 16) as i32;
        self.slots[self.occupied] = Some(slot);
        self.occupied += 1;
        Ok(offset)
    }

    pub(crate) fn bytes(&self) -> usize {
        self.occupied * 16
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

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests;
