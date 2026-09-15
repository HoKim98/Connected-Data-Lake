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

pub struct Policy<C, R, V> {
    pub classify: C,
    pub rank: R,
    pub vocabulary: V,
}

/// Adjacent text fragments are joined before segmentation, so a template's
/// callback boundaries do not change BPE merges. Explicit tokens flush that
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

#[cfg(test)]
mod tests {
    use super::*;

    fn classify(value: char) -> Class {
        if value.is_ascii_alphabetic() {
            Class::Letter
        } else if value.is_ascii_digit() {
            Class::Number
        } else if value.is_ascii_whitespace() {
            Class::Whitespace
        } else {
            Class::Other
        }
    }

    #[test]
    fn fragment_boundaries_preserve_merges_and_explicit_tokens_do_not_merge() {
        let mut text = [0; 8];
        let mut merges = [const { None }; 8];
        let mut tokens = [None; 8];
        let mut encoder = Encoder::new(
            Workspace {
                text: &mut text,
                merges: &mut merges,
                tokens: &mut tokens,
            },
            Policy {
                classify,
                rank: |left: &[u8], right: &[u8]| {
                    (left == b"a" && right == b"b").then_some(0)
                },
                vocabulary: |piece: &[u8]| match piece {
                    b"ab" => Some(1),
                    b"a" => Some(2),
                    b"b" => Some(3),
                    _ => None,
                },
            },
        );
        encoder.push(Part::Text("a")).unwrap();
        encoder.push(Part::Text("b")).unwrap();
        encoder.push(Part::Token(9)).unwrap();
        encoder.push(Part::Text("a")).unwrap();
        encoder.push(Part::Token(9)).unwrap();
        encoder.push(Part::Text("b")).unwrap();
        assert_eq!(
            encoder.finish().unwrap(),
            &[Some(1), Some(9), Some(2), Some(9), Some(3)]
        );
        assert!(tokens[5..].iter().all(Option::is_none));
    }

    #[test]
    fn failure_clears_prior_output_and_prevents_recovery() {
        let mut text = [0; 1];
        let mut merges = [None];
        let mut tokens = [None; 3];
        let mut encoder = Encoder::new(
            Workspace {
                text: &mut text,
                merges: &mut merges,
                tokens: &mut tokens,
            },
            Policy {
                classify,
                rank: |_: &[u8], _: &[u8]| None,
                vocabulary: |_: &[u8]| Some(1),
            },
        );
        encoder.push(Part::Token(9)).unwrap();
        assert!(encoder.push(Part::Text("ab")).is_none());
        assert!(encoder.push(Part::Token(9)).is_none());
        assert!(encoder.finish().is_none());
        assert_eq!(tokens, [None; 3]);
    }

    #[test]
    fn final_flush_failure_clears_output() {
        let mut text = [0; 8];
        let mut merges = [const { None }; 8];
        let mut tokens = [None; 1];
        let mut encoder = Encoder::new(
            Workspace {
                text: &mut text,
                merges: &mut merges,
                tokens: &mut tokens,
            },
            Policy {
                classify,
                rank: |_: &[u8], _: &[u8]| None,
                vocabulary: |_: &[u8]| Some(1),
            },
        );
        encoder.push(Part::Token(9)).unwrap();
        encoder.push(Part::Text("x")).unwrap();
        assert!(encoder.finish().is_none());
        assert_eq!(tokens, [None]);
    }
}
