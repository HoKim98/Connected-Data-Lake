//! Token transitions for the served Harmony assistant grammar.

#[derive(Clone, Copy)]
enum Phase {
    ChannelMarker, Channel, CommentarySuffix, CommentaryTail,
    RecipientEquals, RecipientName, FunctionStart, FunctionName,
    Format, Message, Body, Start, Assistant,
}

/// The position of the next assistant token in the Harmony grammar.
pub struct Harmony { phase: Phase }

impl Harmony {
    /// The grammar position before the first assistant token.
    pub fn new() -> Self { Self { phase: Phase::ChannelMarker } }

    fn allows(&self, token: usize) -> bool {
        match self.phase {
            Phase::ChannelMarker => token == 200_005,
            Phase::Channel => matches!(token, 35_644 | 17_196 | 12_606),
            Phase::CommentarySuffix => token == 815,
            Phase::CommentaryTail => matches!(token, 316 | 200_008),
            Phase::RecipientEquals => token == 28,
            Phase::RecipientName => token == 44_580,
            Phase::FunctionStart => token < 200_000,
            Phase::FunctionName => token < 200_000 || matches!(token, 200_003 | 200_008),
            Phase::Format => token == 4108,
            Phase::Message => token == 200_008,
            Phase::Body => token < 200_000 || matches!(token, 200_007 | 200_002 | 200_012),
            Phase::Start => token == 200_006,
            Phase::Assistant => token == 173_781,
        }
    }

    /// Writes 1 for each token the grammar allows next and 0 elsewhere.
    pub fn allowed(&self, row: &mut [u8]) {
        for (token, value) in row.iter_mut().enumerate() {
            *value = u8::from(self.allows(token));
        }
    }

    /// Replaces each logit the grammar refuses with BF16 negative infinity.
    pub fn mask(&self, logits: &mut [u16]) {
        for (token, value) in logits.iter_mut().enumerate() {
            if !self.allows(token) { *value = 0xff80; }
        }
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
            Phase::Body if matches!(token, 200_007 | 200_002 | 200_012) => Phase::Start,
            Phase::Body => Phase::Body,
            Phase::Start => Phase::Assistant,
            Phase::Assistant => Phase::ChannelMarker,
        };
    }
}
