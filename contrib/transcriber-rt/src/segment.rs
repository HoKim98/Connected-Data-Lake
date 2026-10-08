//! Whisper segments as words.

use std::fmt;

use whisper_rs::{WhisperSegment, WhisperTokenId};

use crate::consts::segment::{TIMESTAMP_UNIT_MS, WORD_TOLERANCE_MS};

/// The whisper tokens a segment skips.
#[derive(Copy, Clone, Debug)]
pub(crate) struct SpecialTokenIds {
    /// The `<BEG>` token.
    pub(crate) beg: WhisperTokenId,
}

/// One word and the milliseconds it spans.
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct Word<T = String> {
    /// The millisecond the word starts at.
    pub t0: i64,
    /// The millisecond the word ends at.
    pub t1: i64,
    /// The word.
    pub text: T,
}

impl AsRef<str> for Word {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Word {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.text.fmt(f)
    }
}

impl PartialEq for Word {
    fn eq(&self, other: &Self) -> bool {
        self.t0.abs_diff(other.t0) < WORD_TOLERANCE_MS
            && self.t1.abs_diff(other.t1) < WORD_TOLERANCE_MS
            && self.text == other.text
    }
}

impl Eq for Word {}

impl Word<Vec<u8>> {
    /// Turns the gathered bytes into text.
    fn commit(self) -> Option<Word> {
        let Self { t0, t1, text } = self;
        let text = String::from_utf8(text).ok()?;
        Some(Word { t0, t1, text })
    }
}

/// One whisper segment as words.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct Segment {
    /// The words, in order.
    pub words: Vec<Word>,
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.words.iter().try_for_each(|word| word.fmt(f))
    }
}

/// The words of a segment while its tokens arrive.
#[derive(Debug, Default)]
struct StagedSegment {
    committed: Vec<Word>,
    current: Option<Word<Vec<u8>>>,
}

impl StagedSegment {
    /// Joins one token to the word it continues, or starts a word.
    fn push(&mut self, word: Word<&[u8]>) -> Option<()> {
        let Word { t0, t1, text } = word;

        let trim = |word: Word<&[u8]>| Word {
            t0: word.t0,
            t1: word.t1,
            text: word.text.trim_ascii_start().into(),
        };

        // A token spans a positive time
        if t0 >= t1 {
            return None;
        }

        match self.current.take() {
            Some(mut last) if text.starts_with(b" ") => {
                // ([last])([ ][word]) -> ([last][ ])([word])
                last.text.push(b' ');
                self.committed.push(last.commit()?);
                self.current = Some(trim(word));
            }
            Some(last) if ends_word(text) => {
                // ([last][ ])([word])
                self.committed.push(last.commit()?);
                self.current = Some(trim(word));
            }
            Some(mut last) => {
                // ([last][word])
                last.t1 = t1;
                last.text.extend_from_slice(text);
                self.current = Some(last);
            }
            None => {
                // ([text])
                self.current = Some(trim(word));
            }
        }
        Some(())
    }

    /// Closes the last word and answers the segment.
    fn finish(self) -> Option<Segment> {
        let Self {
            committed: mut words,
            current,
        } = self;

        if let Some(mut word) = current {
            // ([word] )
            if !ends_word(&word.text) {
                word.text.push(b' ');
            }
            words.push(word.commit()?);
        }

        (!words.is_empty()).then_some(Segment { words })
    }
}

/// Answers whether `text` closes a word: a trailing space, period or comma.
fn ends_word(text: &[u8]) -> bool {
    matches!(text.last(), Some(b' ' | b'.' | b','))
}

/// Reads one whisper segment as words, offset by `offset_ms`.
pub(crate) fn parse_whisper_segment(
    special_token_ids: &SpecialTokenIds,
    segment: WhisperSegment<'_>,
    offset_ms: i64,
) -> Option<Segment> {
    let SpecialTokenIds { beg } = *special_token_ids;

    // Collect words
    let mut staged = StagedSegment::default();
    for index in 0..segment.n_tokens() - 1 {
        let token = segment.get_token(index).unwrap();
        let token_data = token.token_data();

        // Skip if <BEG>
        let token_id = token.token_id();
        if token_id == beg {
            continue;
        }

        staged.push(Word {
            t0: offset_ms + TIMESTAMP_UNIT_MS * token_data.t0,
            t1: offset_ms + TIMESTAMP_UNIT_MS * token_data.t1,
            text: token.to_bytes().unwrap(),
        })?
    }
    staged.finish()
}
