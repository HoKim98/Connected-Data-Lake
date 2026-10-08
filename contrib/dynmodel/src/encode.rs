//! Incremental Qwen byte-level BPE over text and explicit token fragments.

use crate::{
    bpe,
    chat::Part,
    pretoken::{Class, Pieces},
};
use core::ops::Range;
use wasm_direct_core::math::consts::{ONE, ZERO};

/// Caller-owned buffers. Text capacity covers the largest consecutive run of
/// text fragments; merge capacity covers its largest pre-tokenized piece.
pub struct Workspace<'a> {
    pub text: &'a mut [u8],
    pub merges: &'a mut [Option<Range<usize>>],
    pub tokens: &'a mut [Option<usize>],
}

/// The classifier, merge ranking and vocabulary lookup an encoder applies.
pub struct Policy<C, R, V> {
    pub classify: C,
    pub rank: R,
    pub vocabulary: V,
}

/// Adjacent text fragments join before segmentation, so the BPE merges stay
/// the same across a template's callback boundaries. Explicit tokens flush that
/// text and bypass vocabulary lookup. Failure clears output and remains sticky.
pub struct Encoder<'a, C, R, V> {
    workspace: Workspace<'a>,
    policy: Policy<C, R, V>,
    count: Option<usize>,
    pending: usize,
}

impl<'a, C, R, V> Encoder<'a, C, R, V>
where
    C: Fn(char) -> Class,
    R: FnMut(&[u8], &[u8]) -> Option<usize>,
    V: FnMut(&[u8]) -> Option<usize>,
{
    /// Starts an encoder over cleared token slots.
    pub fn new(workspace: Workspace<'a>, policy: Policy<C, R, V>) -> Self {
        workspace.tokens.fill(None);
        Self {
            workspace,
            policy,
            count: Some(ZERO),
            pending: ZERO,
        }
    }

    fn flush(&mut self) -> Option<()> {
        let mut count = self.count?;
        let text =
            core::str::from_utf8(&self.workspace.text[..self.pending]).ok()?;
        for piece in Pieces::new(text, &self.policy.classify) {
            let bytes = piece.as_bytes();
            let spans = bpe::merge(
                bytes,
                self.workspace.merges,
                &mut self.policy.rank,
            )?;
            for span in spans {
                let id = (self.policy.vocabulary)(&bytes[span.clone()?])?;
                *self.workspace.tokens.get_mut(count)? = Some(id);
                count += ONE;
            }
        }
        self.count = Some(count);
        self.pending = ZERO;
        Some(())
    }

    /// Appends one fragment; a failure clears the output and keeps the encoder
    /// failed.
    pub fn push(&mut self, part: Part<'_>) -> Option<()> {
        let result = (|| {
            self.count?;
            match part {
                Part::Text(text) => {
                    let end = self.pending.checked_add(text.len())?;
                    self.workspace
                        .text
                        .get_mut(self.pending..end)?
                        .copy_from_slice(text.as_bytes());
                    self.pending = end;
                }
                Part::Token(id) => {
                    self.flush()?;
                    let count = self.count?;
                    *self.workspace.tokens.get_mut(count)? = Some(id);
                    self.count = Some(count + ONE);
                }
            }
            Some(())
        })();
        if result.is_none() {
            self.workspace.tokens.fill(None);
            self.count = None;
            self.pending = ZERO;
        }
        result
    }

    /// Flushes remaining text and returns only initialized token slots.
    /// Unused output slots remain `None`, including every slot after failure.
    pub fn finish(mut self) -> Option<&'a mut [Option<usize>]> {
        if self.flush().is_none() {
            self.workspace.tokens.fill(None);
            return None;
        }
        let count = self.count?;
        self.workspace.tokens.get_mut(..count)
    }
}
