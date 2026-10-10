//! Whisper segments as words.

use whisper_rs::{WhisperSegment, WhisperTokenId};

use crate::consts::segment::TIMESTAMP_UNIT_MS;

/// One word and the milliseconds it spans.
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize))]
pub struct Word<T = String> {
    /// The millisecond the word starts at.
    pub t0: i64,
    /// The millisecond the word ends at.
    pub t1: i64,
    /// The word.
    pub text: T,
}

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
#[cfg_attr(feature = "serde", derive(::serde::Serialize))]
pub struct Segment {
    /// The words, in order.
    pub words: Vec<Word>,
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

/// Reads one whisper segment as words, offset by `offset_ms`, skipping the
/// `<BEG>` token `beg`. The segment reads `None` once it holds zero words, a
/// token spanning zero milliseconds, a token whisper holds back or a word
/// outside UTF-8.
pub(crate) fn parse_whisper_segment(
    beg: WhisperTokenId,
    segment: WhisperSegment<'_>,
    offset_ms: i64,
) -> Option<Segment> {
    // Collect words
    let mut staged = StagedSegment::default();
    for index in 0..segment.n_tokens() - 1 {
        let token = segment.get_token(index)?;
        let token_data = token.token_data();

        // Skip if <BEG>
        let token_id = token.token_id();
        if token_id == beg {
            continue;
        }

        staged.push(Word {
            t0: offset_ms + TIMESTAMP_UNIT_MS * token_data.t0,
            t1: offset_ms + TIMESTAMP_UNIT_MS * token_data.t1,
            text: token.to_bytes().ok()?,
        })?
    }
    staged.finish()
}
