//! A rectangle of bits addressed by row and column.
//!
//! Liveness here is one bit per (block, cell) pair, and both dimensions are
//! known before the analysis starts, so a flat allocation answers every query
//! without a second indirection. Every accessor answers `Option` or a default
//! rather than indexing, so a row or column outside the rectangle is a miss
//! rather than a stop.

/// A rectangle of bits, `rows` tall and `columns` wide.
pub(crate) struct Grid {
    columns: usize,
    bits: Vec<bool>,
}

impl Grid {
    /// A rectangle with every bit clear.
    pub(crate) fn new(rows: usize, columns: usize) -> Self {
        Self {
            columns,
            bits: vec![false; rows.saturating_mul(columns)],
        }
    }

    /// The flat position of one bit, when the rectangle holds it.
    fn position(&self, row: usize, column: usize) -> Option<usize> {
        if column >= self.columns {
            return None;
        }
        row.checked_mul(self.columns)?.checked_add(column)
    }

    /// Whether one bit is set. A position outside the rectangle is clear.
    pub(crate) fn get(&self, row: usize, column: usize) -> bool {
        match self.position(row, column) {
            Some(position) => {
                self.bits.get(position).copied().unwrap_or_default()
            }
            None => false,
        }
    }

    /// Sets one bit, and answers whether that changed it.
    pub(crate) fn set(
        &mut self,
        row: usize,
        column: usize,
        value: bool,
    ) -> bool {
        let Some(position) = self.position(row, column) else {
            return false;
        };
        let Some(bit) = self.bits.get_mut(position) else {
            return false;
        };
        let changed = *bit != value;
        *bit = value;
        changed
    }

    /// How many bits of one row are set.
    pub(crate) fn count(&self, row: usize) -> usize {
        (0..self.columns)
            .filter(|column| self.get(row, *column))
            .count()
    }
}
