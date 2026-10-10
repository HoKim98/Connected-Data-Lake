//! The Harmony template, the `<|start|>`/`<|channel|>` format: the prompt the
//! published chat template renders, the assistant grammar as a token bitmask,
//! and the channel reader that separates the final answer from the analysis.

use alloc::{string::String, vec::Vec};
use core::fmt::Write;

use wasm_direct_core::math::{
    kernel::code,
    op::{self, View},
};

use super::{Grammar, Reader, Template, Visible};
use crate::{
    consts::template::*,
    error::Rejection,
    request::{Chat, Role},
    tokenizer::{Tokenizer, Utf8},
};

/// The Harmony template.
#[derive(Copy, Clone, Debug, Default)]
pub struct Harmony;

impl Harmony {
    /// Appends one message: its header, its channel when it names one, and
    /// its body.
    fn message(
        prompt: &mut String,
        role: &str,
        channel: Option<&str>,
        content: impl Iterator<Item = char>,
    ) {
        prompt.push_str(HARMONY_START);
        prompt.push_str(role);
        if let Some(channel) = channel {
            prompt.push_str(HARMONY_CHANNEL);
            prompt.push_str(channel);
        }
        prompt.push_str(HARMONY_MESSAGE);
        prompt.extend(content);
        prompt.push_str(HARMONY_END);
    }
}

/// The Gregorian civil date of `days` since the Unix epoch (Hinnant's era
/// decomposition).
fn civil(days: u64) -> (u64, u64, u64) {
    let shifted = days + EPOCH_DAYS;
    let era = shifted / ERA_DAYS;
    let day_of_era = shifted % ERA_DAYS;
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524
        - day_of_era / 146_096)
        / 365;
    let day_of_year =
        day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * ERA_YEARS + u64::from(month <= 2);
    (year, month, day)
}

impl Template for Harmony {
    type Grammar = HarmonyGrammar;
    type Reader = HarmonyReader;

    const REASONING: bool = true;

    fn prompt<const MESSAGES: usize>(
        &self,
        request: &Chat<'_, MESSAGES>,
        created: u64,
    ) -> Result<String, Rejection> {
        let (year, month, day) = civil(created / DAY_SECONDS);
        let reasoning = request
            .reasoning_effort
            .and_then(|value| {
                HARMONY_REASONINGS
                    .into_iter()
                    .find(|&effort| value.is(effort))
            })
            .unwrap_or(HARMONY_REASONING);
        let mut system = String::from(HARMONY_SYSTEM);
        write!(&mut system, "{year:04}-{month:02}-{day:02}")
            .map_err(|_| Rejection::DecodeFailed)?;
        system.push_str(HARMONY_SYSTEM_REASONING);
        system.push_str(reasoning);
        system.push_str(HARMONY_SYSTEM_CHANNELS);
        let mut prompt = String::new();
        Self::message(&mut prompt, Role::System.name(), None, system.chars());
        Self::message(
            &mut prompt,
            Role::Developer.name(),
            None,
            core::iter::empty(),
        );
        let mut has_user = false;
        let mut messages = request.messages.iter().flatten().peekable();
        while let Some(message) = messages.next() {
            has_user |= message.role == Role::User;
            let channel =
                (message.role == Role::Assistant).then_some(HARMONY_FINAL);
            Self::message(
                &mut prompt,
                message.role.name(),
                channel,
                message.content.chars(),
            );
            // The final assistant message a request continues stays open.
            if request.continue_final_message
                && message.role == Role::Assistant
                && messages.peek().is_none()
            {
                prompt.truncate(prompt.len() - HARMONY_END.len());
            }
        }
        if !has_user {
            return Err(Rejection::EmptyConversation);
        }
        if request.add_generation_prompt {
            prompt.push_str(HARMONY_START);
            prompt.push_str(Role::Assistant.name());
        }
        Ok(prompt)
    }

    fn grammar(
        &self,
        tokenizer: &Tokenizer,
    ) -> Result<Option<HarmonyGrammar>, Rejection> {
        HarmonyGrammar::new(tokenizer)
            .map(Some)
            .ok_or(Rejection::CheckpointRejected)
    }

    fn reader(&self, tokenizer: &Tokenizer) -> Option<HarmonyReader> {
        Some(HarmonyReader {
            start: tokenizer.added(HARMONY_START)?,
            end: tokenizer.added(HARMONY_END)?,
            channel: tokenizer.added(HARMONY_CHANNEL)?,
            message: tokenizer.added(HARMONY_MESSAGE)?,
            stage: Stage::Direct,
            has_channel: false,
            name: Vec::new(),
            content: Utf8::default(),
            reasoning: Utf8::default(),
        })
    }
}

/// A literal the grammar spells, one or more tokens.
#[derive(Copy, Clone, Debug)]
enum Word {
    Analysis,
    Final,
    Commentary,
    To,
    Equals,
    Functions,
    Format,
    Assistant,
}

/// The position of the next assistant token in the Harmony grammar.
#[derive(Copy, Clone, Debug)]
enum Phase {
    ChannelMarker,
    Channel,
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
    /// Inside a word of several tokens: the word, the position of its next
    /// token, and the phase after it.
    Spelling(Word, usize, &'static Phase),
}

/// The assistant grammar of Harmony over one tokenizer's tokens.
#[derive(Clone, Debug)]
pub struct HarmonyGrammar {
    /// Every token below this one is text.
    text: usize,
    channel: usize,
    message: usize,
    constrain: usize,
    end: usize,
    finish: usize,
    call: usize,
    start: usize,
    /// The tokens of every [`Word`], in declaration order.
    words: [Vec<usize>; 8],
    phase: Phase,
}

impl HarmonyGrammar {
    /// The grammar position before the first assistant token, every token
    /// resolved through `tokenizer`.
    pub fn new(tokenizer: &Tokenizer) -> Option<Self> {
        let channel = tokenizer.added(HARMONY_CHANNEL)?;
        let message = tokenizer.added(HARMONY_MESSAGE)?;
        let constrain = tokenizer.added(HARMONY_CONSTRAIN)?;
        let end = tokenizer.added(HARMONY_END)?;
        let finish = tokenizer.added(HARMONY_RETURN)?;
        let call = tokenizer.added(HARMONY_CALL)?;
        let start = tokenizer.added(HARMONY_START)?;
        let word = |text: &str| {
            tokenizer.encode(text).filter(|tokens| !tokens.is_empty())
        };
        Some(Self {
            text: [channel, message, constrain, end, finish, call, start]
                .into_iter()
                .min()?,
            channel,
            message,
            constrain,
            end,
            finish,
            call,
            start,
            words: [
                word(HARMONY_ANALYSIS)?,
                word(HARMONY_FINAL)?,
                word(HARMONY_COMMENTARY)?,
                word(HARMONY_TO)?,
                word(HARMONY_EQUALS)?,
                word(HARMONY_FUNCTIONS)?,
                word(HARMONY_FORMAT)?,
                word(HARMONY_ASSISTANT)?,
            ],
            phase: Phase::ChannelMarker,
        })
    }

    /// The tokens of `word`.
    fn word(&self, word: Word) -> &[usize] {
        let index = match word {
            Word::Analysis => 0,
            Word::Final => 1,
            Word::Commentary => 2,
            Word::To => 3,
            Word::Equals => 4,
            Word::Functions => 5,
            Word::Format => 6,
            Word::Assistant => 7,
        };
        &self.words[index]
    }

    /// The first token of `word`.
    fn first(&self, word: Word) -> usize {
        self.word(word)[0]
    }

    /// Whether the phase admits every text token, and the listed tokens it
    /// admits beside them.
    fn set(&self) -> (bool, [Option<usize>; 3]) {
        match self.phase {
            Phase::ChannelMarker => (false, [Some(self.channel), None, None]),
            Phase::Channel => (
                false,
                [
                    Some(self.first(Word::Analysis)),
                    Some(self.first(Word::Final)),
                    Some(self.first(Word::Commentary)),
                ],
            ),
            Phase::CommentaryTail => (
                false,
                [Some(self.first(Word::To)), Some(self.message), None],
            ),
            Phase::RecipientEquals => {
                (false, [Some(self.first(Word::Equals)), None, None])
            }
            Phase::RecipientName => {
                (false, [Some(self.first(Word::Functions)), None, None])
            }
            Phase::FunctionStart => (true, [None, None, None]),
            Phase::FunctionName => {
                (true, [Some(self.constrain), Some(self.message), None])
            }
            Phase::Format => {
                (false, [Some(self.first(Word::Format)), None, None])
            }
            Phase::Message => (false, [Some(self.message), None, None]),
            Phase::Body => {
                (true, [Some(self.end), Some(self.finish), Some(self.call)])
            }
            Phase::Start => (false, [Some(self.start), None, None]),
            Phase::Assistant => {
                (false, [Some(self.first(Word::Assistant)), None, None])
            }
            Phase::Spelling(word, at, _) => {
                (false, [self.word(word).get(at).copied(), None, None])
            }
        }
    }

    /// The phase after the first token of `word`: the rest of the word when
    /// it spans several tokens, `then` once it ends.
    fn spell(&self, word: Word, then: &'static Phase) -> Phase {
        if self.word(word).len() > 1 {
            Phase::Spelling(word, 1, then)
        } else {
            *then
        }
    }
}

impl Grammar for HarmonyGrammar {
    /// The text range and the rest as two `Fill` rows, the listed tokens as
    /// one `Scatter` row.
    fn allowed(&self, allowed: View) -> Option<()> {
        let width = allowed.extents[0];
        let (text, listed) = self.set();
        let below = if text { self.text.min(width) } else { 0 };
        if below > 0 {
            op::full(allowed.slice(0, 0, below, 1), 1.0).ok()?;
        }
        if below < width {
            op::full(allowed.slice(0, below, width, 1), 0.0).ok()?;
        }
        let mut held = [0_i64; 3];
        let mut count = 0;
        for token in listed.into_iter().flatten() {
            if token < width {
                held[count] = i64::try_from(token).ok()?;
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

    fn advance(&mut self, token: usize) {
        let is = |word: Word| self.first(word) == token;
        self.phase = match self.phase {
            Phase::ChannelMarker => Phase::Channel,
            Phase::Channel if is(Word::Commentary) => {
                self.spell(Word::Commentary, &Phase::CommentaryTail)
            }
            Phase::Channel if is(Word::Analysis) => {
                self.spell(Word::Analysis, &Phase::Message)
            }
            Phase::Channel => self.spell(Word::Final, &Phase::Message),
            Phase::CommentaryTail if is(Word::To) => {
                self.spell(Word::To, &Phase::RecipientEquals)
            }
            Phase::CommentaryTail => Phase::Body,
            Phase::RecipientEquals => {
                self.spell(Word::Equals, &Phase::RecipientName)
            }
            Phase::RecipientName => {
                self.spell(Word::Functions, &Phase::FunctionStart)
            }
            Phase::FunctionStart => Phase::FunctionName,
            Phase::FunctionName if token == self.constrain => Phase::Format,
            Phase::FunctionName if token == self.message => Phase::Body,
            Phase::FunctionName => Phase::FunctionName,
            Phase::Format => self.spell(Word::Format, &Phase::Message),
            Phase::Message => Phase::Body,
            Phase::Body
                if token == self.end
                    || token == self.finish
                    || token == self.call =>
            {
                Phase::Start
            }
            Phase::Body => Phase::Body,
            Phase::Start => Phase::Assistant,
            Phase::Assistant => {
                self.spell(Word::Assistant, &Phase::ChannelMarker)
            }
            Phase::Spelling(word, at, then) => {
                if at + 1 < self.word(word).len() {
                    Phase::Spelling(word, at + 1, then)
                } else {
                    *then
                }
            }
        };
    }
}

/// Where the reader stands in the generated messages.
#[derive(Copy, Clone, Debug)]
enum Stage {
    /// Before any header: text is answer text.
    Direct,
    /// Inside a header.
    Header,
    /// Inside the body of a channel the answer leaves out.
    Hidden,
    /// Inside the body of the final channel.
    Content,
    /// Inside the body of the analysis channel.
    Reasoning,
}

/// Separates the final channel and the analysis channel of generated
/// Harmony messages.
pub struct HarmonyReader {
    start: usize,
    end: usize,
    channel: usize,
    message: usize,
    stage: Stage,
    has_channel: bool,
    name: Vec<u8>,
    content: Utf8,
    reasoning: Utf8,
}

impl Reader for HarmonyReader {
    fn push(&mut self, tokenizer: &Tokenizer, token: usize) -> Option<Visible> {
        let mut visible = Visible::default();
        if token == self.start || token == self.end || token == self.channel {
            self.stage = Stage::Header;
            self.has_channel = token == self.channel;
            self.name.clear();
        } else if token == self.message {
            self.stage =
                if !self.has_channel || self.name == HARMONY_FINAL.as_bytes() {
                    Stage::Content
                } else if self.name == HARMONY_ANALYSIS.as_bytes() {
                    Stage::Reasoning
                } else {
                    Stage::Hidden
                };
            self.has_channel = false;
            self.name.clear();
        } else if !tokenizer.is_added(token) {
            let piece = tokenizer.piece(token)?;
            match self.stage {
                Stage::Header if self.has_channel => {
                    self.name.extend_from_slice(piece);
                }
                Stage::Direct | Stage::Content => {
                    visible.content = self.content.push(piece)?;
                }
                Stage::Reasoning => {
                    visible.reasoning = self.reasoning.push(piece)?;
                }
                Stage::Header | Stage::Hidden => {}
            }
        }
        Some(visible)
    }

    fn finish(&mut self) -> Visible {
        Visible {
            content: self.content.finish(),
            reasoning: self.reasoning.finish(),
        }
    }
}
