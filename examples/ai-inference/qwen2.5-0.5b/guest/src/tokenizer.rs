//! Compact byte BPE bound to the published Qwen tokenizer JSON digest.

use crate::consts::tokenizer::{
    COMPACT_BYTES, COMPACT_FILE, INITIAL, JSON_SHA, MERGES, ORDINARY, PIECES,
    POOL, RANKS, SPECIALS, SPLIT,
};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use regex::Regex;
use wasm_direct_core::{
    fs::{File, FileOptions},
    path::Path,
};

#[derive(Debug)]
pub enum TokenizerError {
    CompactOpen,
    CompactSize,
    CompactRead,
    CompactClose,
    CompactFormat,
}

impl TokenizerError {
    pub const fn message(&self) -> &'static str {
        match self {
            Self::CompactOpen => "QWEN compact BPE open failed",
            Self::CompactSize => "QWEN compact BPE size differed",
            Self::CompactRead => "QWEN compact BPE read failed",
            Self::CompactClose => "QWEN compact BPE close failed",
            Self::CompactFormat => "QWEN compact BPE framing differed",
        }
    }
}

pub struct OfficialTokenizer {
    bytes: Vec<u8>,
    split: Regex,
}

fn number(bytes: &[u8], offset: usize) -> Option<usize> {
    let value = u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    );
    usize::try_from(value).ok()
}

impl OfficialTokenizer {
    pub const fn token_count() -> usize {
        ORDINARY + SPECIALS.len()
    }

    pub const fn is_stop(token: usize) -> bool {
        token == 151_645
    }

    pub async fn load(directory: &Path) -> Result<Self, TokenizerError> {
        let compact_path = directory.to_path_buf().join(COMPACT_FILE);
        let compact_file =
            File::open(&compact_path, FileOptions::default().read_only())
                .await
                .map_err(|_| TokenizerError::CompactOpen)?;
        let compact_result = async {
            if compact_file.metadata.size != COMPACT_BYTES {
                return Err(TokenizerError::CompactSize);
            }
            let bytes = compact_file
                .read()
                .await
                .map_err(|_| TokenizerError::CompactRead)?;
            if u64::try_from(bytes.len()) != Ok(COMPACT_BYTES) {
                return Err(TokenizerError::CompactRead);
            }
            Self::from_compact(bytes)
        }
        .await;
        compact_file
            .close()
            .await
            .map_err(|_| TokenizerError::CompactClose)?;
        compact_result
    }

    fn from_compact(bytes: Vec<u8>) -> Result<Self, TokenizerError> {
        if bytes.get(..8) != Some(b"QBPE0001".as_slice())
            || bytes.get(8..40) != Some(JSON_SHA.as_slice())
            || number(&bytes, 40) != Some(ORDINARY)
            || number(&bytes, 44) != Some(MERGES)
            || number(&bytes, 48).and_then(|size| POOL.checked_add(size))
                != Some(bytes.len())
        {
            return Err(TokenizerError::CompactFormat);
        }
        let split =
            Regex::new(SPLIT).map_err(|_| TokenizerError::CompactFormat)?;
        Ok(Self { bytes, split })
    }

    fn initial(&self, byte: u8) -> Option<usize> {
        let token = number(&self.bytes, INITIAL + usize::from(byte) * 4)?;
        (token < ORDINARY).then_some(token)
    }

    fn merge(&self, left: usize, right: usize) -> Option<(usize, usize)> {
        let mut low = 0;
        let mut high = MERGES;
        while low < high {
            let mid = low + (high - low) / 2;
            let offset = RANKS + mid * 16;
            let candidate = (
                number(&self.bytes, offset)?,
                number(&self.bytes, offset + 4)?,
            );
            match candidate.cmp(&(left, right)) {
                core::cmp::Ordering::Less => low = mid + 1,
                core::cmp::Ordering::Greater => high = mid,
                core::cmp::Ordering::Equal => {
                    return Some((
                        number(&self.bytes, offset + 8)?,
                        number(&self.bytes, offset + 12)?,
                    ));
                }
            }
        }
        None
    }

    pub fn encode(&self, text: &str) -> Option<Vec<usize>> {
        let mut tokens = Vec::new();
        let mut at = 0;
        while at < text.len() {
            if let Some((index, special)) = SPECIALS
                .iter()
                .enumerate()
                .find(|(_, special)| text[at..].starts_with(**special))
            {
                tokens.push(ORDINARY + index);
                at += special.len();
                continue;
            }
            let next = SPECIALS
                .iter()
                .filter_map(|special| {
                    text[at..].find(special).map(|offset| at + offset)
                })
                .min()
                .unwrap_or(text.len());
            self.encode_plain(&text[at..next], &mut tokens)?;
            at = next;
        }
        Some(tokens)
    }

    fn encode_plain(&self, text: &str, tokens: &mut Vec<usize>) -> Option<()> {
        let mut at = 0;
        while at < text.len() {
            let matched = self.split.find_at(text, at)?;
            if matched.start() != at || matched.end() == at {
                return None;
            }
            let mut end = matched.end();
            let piece = &text[at..end];
            if piece.chars().count() > 1
                && piece.chars().all(char::is_whitespace)
                && !piece.contains(['\r', '\n'])
                && text[end..]
                    .chars()
                    .next()
                    .is_some_and(|next| !next.is_whitespace())
            {
                let (last, _) = piece.char_indices().last()?;
                end = at + last;
            }
            self.encode_piece(&text[at..end], tokens)?;
            at = end;
        }
        Some(())
    }

    fn encode_piece(&self, piece: &str, tokens: &mut Vec<usize>) -> Option<()> {
        let mut symbols = Vec::with_capacity(piece.len());
        for byte in piece.bytes() {
            symbols.push(self.initial(byte)?);
        }
        while symbols.len() > 1 {
            let mut best: Option<(usize, usize, usize)> = None;
            for index in 0..symbols.len() - 1 {
                if let Some((result, rank)) =
                    self.merge(symbols[index], symbols[index + 1])
                    && best.is_none_or(|(_, _, held_rank)| rank < held_rank)
                {
                    best = Some((index, result, rank));
                }
            }
            let Some((index, result, _)) = best else {
                break;
            };
            symbols[index] = result;
            symbols.remove(index + 1);
        }
        tokens.extend(symbols);
        Some(())
    }

    pub fn piece_bytes(&self, token: usize) -> Option<Vec<u8>> {
        if token < ORDINARY {
            let descriptor = PIECES + token * 8;
            let start = number(&self.bytes, descriptor)?;
            let len = number(&self.bytes, descriptor + 4)?;
            return Some(
                self.bytes
                    .get(
                        POOL.checked_add(start)?
                            ..POOL.checked_add(start)?.checked_add(len)?,
                    )?
                    .to_vec(),
            );
        }
        SPECIALS
            .get(token.checked_sub(ORDINARY)?)
            .map(|special| special.as_bytes().to_vec())
    }

    pub fn deltas(&self, tokens: &[usize]) -> Option<Vec<String>> {
        let mut deltas = Vec::with_capacity(tokens.len());
        let mut held = Vec::new();
        for &token in tokens {
            held.extend_from_slice(&self.piece_bytes(token)?);
            let taken = match core::str::from_utf8(&held) {
                Ok(text) => text.len(),
                Err(error) => error.valid_up_to(),
            };
            let text = core::str::from_utf8(held.get(..taken)?).ok()?;
            deltas.push(text.to_string());
            held.drain(..taken);
        }
        if !held.is_empty() {
            deltas.last_mut()?.push_str(&String::from_utf8_lossy(&held));
        }
        Some(deltas)
    }
}
