//! Chat templates: the prompt a request renders to, the grammar generation
//! follows and the reader that turns generated tokens back into visible
//! text.
//!
//! A template renders the published chat template's text, its control tokens
//! spelled out; the tokenizer turns those spellings into their added tokens.
//! [`Harmony`] serves the `<|start|>`/`<|channel|>` format, [`ChatMl`] the
//! `<|im_start|>` format.

pub mod chat;
pub mod harmony;
pub mod llama;

use alloc::string::String;
use core::convert::Infallible;

use wasm_direct_core::math::dense::Operand;

use crate::{error::Rejection, request::Chat, tokenizer::Tokenizer};

pub use self::{
    chat::{ChatMl, ChatMlReader},
    harmony::{Harmony, HarmonyGrammar, HarmonyReader},
    llama::Llama3,
};

/// One chat template.
pub trait Template: Sync + 'static {
    /// Whether the completion carries a reasoning channel beside its
    /// content.
    const REASONING: bool;

    /// The grammar one generation follows.
    type Grammar: Grammar + Clone + Send + Sync + 'static;

    /// The reader of one generation's tokens.
    type Reader: Reader;

    /// The generation prompt of `request`, at `created` seconds since the
    /// Unix epoch.
    fn prompt<const MESSAGES: usize>(
        &self,
        request: &Chat<'_, MESSAGES>,
        created: u64,
    ) -> Result<String, Rejection>;

    /// The grammar position before the first generated token, its tokens
    /// resolved through `tokenizer`; `None` leaves the vocabulary open.
    fn grammar(
        &self,
        tokenizer: &Tokenizer,
    ) -> Result<Option<Self::Grammar>, Rejection>;

    /// The reader of one generation, its tokens resolved through
    /// `tokenizer`.
    fn reader(&self, tokenizer: &Tokenizer) -> Option<Self::Reader>;
}

/// The token set a template admits at each generated position.
pub trait Grammar {
    /// Writes true into the BOOL8 row `allowed` for each token the grammar
    /// admits next and false elsewhere.
    fn allowed(&self, allowed: Operand) -> Option<()>;

    /// Moves past the selected token.
    fn advance(&mut self, token: usize);
}

impl Grammar for Infallible {
    fn allowed(&self, _: Operand) -> Option<()> {
        match *self {}
    }

    fn advance(&mut self, _: usize) {
        match *self {}
    }
}

/// The visible text one generated token adds.
#[derive(Default)]
pub struct Visible {
    /// The answer text.
    pub content: String,
    /// The reasoning text.
    pub reasoning: String,
}

/// Turns generated tokens into visible text, token by token.
pub trait Reader {
    /// The visible text `token` adds.
    fn push(&mut self, tokenizer: &Tokenizer, token: usize) -> Option<Visible>;

    /// The visible text of the bytes still held after the last token.
    fn finish(&mut self) -> Visible;
}
