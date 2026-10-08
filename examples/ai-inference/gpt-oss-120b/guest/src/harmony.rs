//! Token transitions for the served Harmony assistant grammar.

use wasm_direct_core::math::{
    kernel::code,
    op::{self, View},
};

#[derive(Copy, Clone)]
enum Phase {
    ChannelMarker,
    Channel,
    CommentarySuffix,
    CommentaryTail,
    RecipientEquals,
    RecipientName,
    FunctionStart,
    FunctionName,
    Format,
    Message,
    Body,
    Start,
    Assistant,
}

/// The position of the next assistant token in the Harmony grammar.
pub struct Harmony {
    phase: Phase,
}

impl Harmony {
    /// The grammar position before the first assistant token.
    pub fn new() -> Self {
        Self {
            phase: Phase::ChannelMarker,
        }
    }

    /// The tokens the grammar allows next: every id below the first bound
    /// (the ordinary text tokens) and the listed special tokens.
    fn set(&self) -> (usize, &'static [i64]) {
        match self.phase {
            Phase::ChannelMarker => (0, &[200_005]),
            Phase::Channel => (0, &[35_644, 17_196, 12_606]),
            Phase::CommentarySuffix => (0, &[815]),
            Phase::CommentaryTail => (0, &[316, 200_008]),
            Phase::RecipientEquals => (0, &[28]),
            Phase::RecipientName => (0, &[44_580]),
            Phase::FunctionStart => (200_000, &[]),
            Phase::FunctionName => (200_000, &[200_003, 200_008]),
            Phase::Format => (0, &[4108]),
            Phase::Message => (0, &[200_008]),
            Phase::Body => (200_000, &[200_007, 200_002, 200_012]),
            Phase::Start => (0, &[200_006]),
            Phase::Assistant => (0, &[173_781]),
        }
    }

    /// Writes true into the BOOL8 row `allowed` for each token the grammar
    /// allows next and false elsewhere (the grammar's token bitmask): the
    /// text range and the rest as two `Fill` rows, the listed special
    /// tokens as one `Scatter` row.
    pub fn allowed(&self, allowed: View) -> Option<()> {
        let width = allowed.extents[0];
        let (bound, listed) = self.set();
        let below = bound.min(width);
        if below > 0 {
            op::full(allowed.slice(0, 0, below, 1), 1.0).ok()?;
        }
        if below < width {
            op::full(allowed.slice(0, below, width, 1), 0.0).ok()?;
        }
        let mut held = [0_i64; 3];
        let mut count = 0;
        for &token in listed {
            if usize::try_from(token).is_ok_and(|token| token < width) {
                held[count] = token;
                count += 1;
            }
        }
        if count > 0 {
            let ones = [true; 3];
            op::index_copy(
                allowed,
                0,
                View::of(&held[..count], code::I64),
                View::of(&ones[..count], code::BOOL8),
            )
            .ok()?;
        }
        Some(())
    }

    /// Moves past the selected token.
    pub fn advance(&mut self, token: usize) {
        self.phase = match self.phase {
            Phase::ChannelMarker => Phase::Channel,
            Phase::Channel if token == 12_606 => Phase::CommentarySuffix,
            Phase::Channel => Phase::Message,
            Phase::CommentarySuffix => Phase::CommentaryTail,
            Phase::CommentaryTail if token == 316 => Phase::RecipientEquals,
            Phase::CommentaryTail => Phase::Body,
            Phase::RecipientEquals => Phase::RecipientName,
            Phase::RecipientName => Phase::FunctionStart,
            Phase::FunctionStart => Phase::FunctionName,
            Phase::FunctionName if token == 200_003 => Phase::Format,
            Phase::FunctionName if token == 200_008 => Phase::Body,
            Phase::FunctionName => Phase::FunctionName,
            Phase::Format => Phase::Message,
            Phase::Message => Phase::Body,
            Phase::Body if matches!(token, 200_007 | 200_002 | 200_012) => {
                Phase::Start
            }
            Phase::Body => Phase::Body,
            Phase::Start => Phase::Assistant,
            Phase::Assistant => Phase::ChannelMarker,
        };
    }
}
