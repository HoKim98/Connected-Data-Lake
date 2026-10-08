use std::fmt;

use whisper_rs::{WhisperSegment, WhisperTokenId};

#[derive(Clone, Copy, Debug)]
pub(crate) struct SpecialTokenIds {
    pub(crate) beg: WhisperTokenId,
}

#[derive(Clone, Copy, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Deserialize, ::serde::Serialize))]
pub struct Word<T = String> {
    pub t0: i64,
    pub t1: i64,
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
        let threshold_time_ms = 1_000; // 1 second
        self.t0.abs_diff(other.t0) < threshold_time_ms
            && self.t1.abs_diff(other.t1) < threshold_time_ms
            && self.text == other.text
    }
}

impl Eq for Word {}

impl Word<Vec<u8>> {
    fn commit(self) -> Option<Word> {
        let Self { t0, t1, text } = self;
        let text = String::from_utf8(text).ok()?;
        Some(Word { t0, t1, text })
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Deserialize, ::serde::Serialize))]
pub struct Segment {
    pub words: Vec<Word>,
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.words.iter().try_for_each(|word| word.fmt(f))
    }
}

#[derive(Debug, Default)]
struct StagedSegment {
    committed: Vec<Word>,
    current: Option<Word<Vec<u8>>>,
}

impl StagedSegment {
    fn push(&mut self, word: Word<&[u8]>) -> Option<()> {
        let Word { t0, t1, text } = word;

        let trim = |word: Word<&[u8]>| Word {
            t0: word.t0,
            t1: word.t1,
            text: word.text.trim_ascii_start().into(),
        };

        // Validate the token
        if t0 >= t1 {
            return None;
        }

        if let Some(mut last) = self.current.take() {
            if text.starts_with(b" ") {
                // ([last])([ ][word]) -> ([last][ ])([word])
                last.text.push(b' ');
                self.committed.push(last.commit()?);
                self.current = Some(trim(word));
                Some(())
            } else if text.ends_with(b" ")
                || text.ends_with(b".")
                || text.ends_with(b",")
            {
                // ([last][ ])([word])
                self.committed.push(last.commit()?);
                self.current = Some(trim(word));
                Some(())
            } else {
                // ([last][word])
                last.t1 = t1;
                last.text.extend_from_slice(text);
                self.current = Some(last);
                Some(())
            }
        } else {
            // ([text])
            self.current = Some(trim(word));
            Some(())
        }
    }

    fn finish(self) -> Option<Segment> {
        let Self {
            committed: mut words,
            current,
        } = self;

        if let Some(mut word) = current {
            // ([word] )
            let text = &mut word.text;
            if !(text.ends_with(b" ")
                || text.ends_with(b".")
                || text.ends_with(b","))
            {
                text.push(b' ');
            }
            words.push(word.commit()?);
        }

        if words.is_empty() {
            None
        } else {
            Some(Segment { words })
        }
    }
}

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
            t0: offset_ms + 10 * token_data.t0,
            t1: offset_ms + 10 * token_data.t1,
            text: token.to_bytes().unwrap(),
        })?
    }
    staged.finish()
}
