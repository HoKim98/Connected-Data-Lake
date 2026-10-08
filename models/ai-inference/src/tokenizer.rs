//! Byte-level BPE over a checkpoint's published `tokenizer.json`.
//!
//! The document is the authority for every ordinary and added token, the
//! ordered merges and the Unicode split expression; every model crate reads
//! its own tokenizer through this one reader. Added tokens match in the text
//! first, longest spelling first; the text between them splits by the
//! published expression, maps onto the byte-level alphabet and merges by rank
//! (`tokenizers`' `BPE` over its `merge_map`).
//!
//! The expression engine runs finite automata, so the one lookahead branch
//! the published expressions carry, `\s+(?!\S)`, leaves the expression and
//! the encoder applies its whitespace boundary after the match. A bounded
//! digit branch (`\p{N}{1,3}`, `\p{N}`) runs as an explicit ASCII scan,
//! which keeps the digit boundary stable in PolyASM's Unicode execution.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use dynmodel::token::ByteLevel;
use regex::Regex;
use serde::Deserialize;
use wasm_direct_core::{
    error::Error,
    fs::{File, FileOptions},
    path::Path,
};

use crate::consts::tokenizer::*;

/// Why a `tokenizer.json` stopped the reader.
#[derive(Debug)]
pub enum TokenizerError {
    /// The file failed to open, read or close.
    Io(Error),
    /// The file outruns the read bound.
    Capacity,
    /// The document carries another layout.
    Format,
}

impl From<Error> for TokenizerError {
    fn from(value: Error) -> Self {
        Self::Io(value)
    }
}

/// The published vocabulary, merges and split expression.
pub struct Tokenizer {
    /// Every ordinary piece's bytes and its token.
    vocab: BTreeMap<Vec<u8>, usize>,
    /// The bytes of every token, ordinary and added, by token.
    pieces: Vec<Vec<u8>>,
    /// The token of every single byte.
    initial: [Option<usize>; 256],
    /// The rank and the merged token of every merge pair.
    merges: BTreeMap<(usize, usize), (usize, usize)>,
    /// Every added token's spelling and token, in token order.
    added: Vec<(String, usize)>,
    /// The split expression, its lookahead branch left out.
    split: Regex,
    /// Whether a whitespace run leaves its last character to the next piece.
    lookahead: bool,
    /// Digits the explicit digit branch takes at most; zero leaves digits to
    /// the expression.
    digits: usize,
    /// Whether a piece the vocabulary spells whole skips the merges.
    ignore_merges: bool,
}

impl Tokenizer {
    /// Reads `tokenizer.json` of the checkpoint in `directory`.
    pub async fn load(directory: &Path) -> Result<Self, TokenizerError> {
        let path = directory.to_path_buf().join(TOKENIZER_FILE);
        let file =
            File::open(&path, FileOptions::default().read_only()).await?;
        let result = async {
            if file.metadata.size > MAX_TOKENIZER_BYTES {
                return Err(TokenizerError::Capacity);
            }
            let size = usize::try_from(file.metadata.size)
                .map_err(|_| TokenizerError::Capacity)?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(size)
                .map_err(|_| TokenizerError::Capacity)?;
            while bytes.len() < size {
                let offset = i64::try_from(bytes.len())
                    .map_err(|_| TokenizerError::Capacity)?;
                let left = u64::try_from(size - bytes.len())
                    .map_err(|_| TokenizerError::Capacity)?;
                if file.read_buf(&mut bytes, offset, left).await? == 0 {
                    return Err(TokenizerError::Format);
                }
            }
            Self::from_bytes(&bytes)
        }
        .await;
        file.close().await?;
        result
    }

    /// Builds the tables of one `tokenizer.json` document.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TokenizerError> {
        let document: Document = serde_json::from_slice(bytes)
            .map_err(|_| TokenizerError::Format)?;
        if document.model.kind != "BPE" {
            return Err(TokenizerError::Format);
        }
        let pattern = document
            .pre_tokenizer
            .as_ref()
            .and_then(PreTokenizer::pattern)
            .ok_or(TokenizerError::Format)?;
        let lookahead = pattern.contains(WHITESPACE_LOOKAHEAD);
        let split = Regex::new(&pattern.replace(WHITESPACE_LOOKAHEAD, ""))
            .map_err(|_| TokenizerError::Format)?;
        let digits = match pattern.split_once(NUMBER_BOUNDED) {
            Some((_, bound)) => bound
                .split_once('}')
                .and_then(|(bound, _)| bound.parse().ok())
                .ok_or(TokenizerError::Format)?,
            None => usize::from(pattern.contains(NUMBER_SINGLE)),
        };
        let count = document
            .model
            .vocab
            .values()
            .chain(document.added_tokens.iter().map(|token| &token.id))
            .max()
            .map_or(0, |last| last + 1);
        let mut pieces = vec![Vec::new(); count];
        let mut vocab = BTreeMap::new();
        for (spelling, &id) in &document.model.vocab {
            let bytes = spelling
                .chars()
                .map(ByteLevel::decode)
                .collect::<Option<Vec<u8>>>()
                .ok_or(TokenizerError::Format)?;
            pieces[id].clone_from(&bytes);
            vocab.insert(bytes, id);
        }
        let mut initial = [None; 256];
        for (byte, slot) in initial.iter_mut().enumerate() {
            *slot = vocab
                .get(
                    [u8::try_from(byte).map_err(|_| TokenizerError::Format)?]
                        .as_slice(),
                )
                .copied();
        }
        let mut merges = BTreeMap::new();
        for (rank, merge) in document.model.merges.iter().enumerate() {
            let (left, right) = merge.pair().ok_or(TokenizerError::Format)?;
            let token = |spelling: &str| {
                document
                    .model
                    .vocab
                    .get(spelling)
                    .copied()
                    .ok_or(TokenizerError::Format)
            };
            let merged = token(&[left, right].concat())?;
            merges
                .entry((token(left)?, token(right)?))
                .or_insert((rank, merged));
        }
        let mut added = Vec::with_capacity(document.added_tokens.len());
        for token in document.added_tokens {
            pieces[token.id] = token.content.as_bytes().to_vec();
            added.push((token.content, token.id));
        }
        added.sort_by_key(|&(_, id)| id);
        Ok(Self {
            vocab,
            pieces,
            initial,
            merges,
            added,
            split,
            lookahead,
            digits,
            ignore_merges: document.model.ignore_merges,
        })
    }

    /// Tokens the document defines, ordinary and added: the width of the
    /// greedy selection over a logits row.
    pub fn len(&self) -> usize {
        self.pieces.len()
    }

    /// Whether the document defines zero tokens.
    pub fn is_empty(&self) -> bool {
        self.pieces.is_empty()
    }

    /// The token of one added spelling.
    pub fn added(&self, content: &str) -> Option<usize> {
        self.added
            .iter()
            .find(|(spelling, _)| spelling == content)
            .map(|&(_, id)| id)
    }

    /// Whether `token` is an added token.
    pub fn is_added(&self, token: usize) -> bool {
        self.added.iter().any(|&(_, id)| id == token)
    }

    /// The bytes one ordinary or added token stands for.
    pub fn piece(&self, token: usize) -> Option<&[u8]> {
        self.pieces.get(token).map(Vec::as_slice)
    }

    /// The bytes one ordinary or added token stands for, owned.
    pub fn piece_bytes(&self, token: usize) -> Option<Vec<u8>> {
        self.piece(token).map(<[u8]>::to_vec)
    }

    /// The tokens of `text`: added tokens by spelling, the text between them
    /// split, mapped and merged.
    pub fn encode(&self, text: &str) -> Option<Vec<usize>> {
        let mut tokens = Vec::new();
        self.scan(text, &mut tokens).ok()?;
        Some(tokens)
    }

    /// The byte offset and the fragment of the first piece of `text` the
    /// vocabulary rejects.
    pub fn first_unencodable(&self, text: &str) -> Option<(usize, String)> {
        let (start, end) = self.scan(text, &mut Vec::new()).err()?;
        Some((start, text.get(start..end)?.to_string()))
    }

    /// One text per token, the bytes of every token reassembled into UTF-8:
    /// a character split across tokens lands on the token that completes
    /// it, and trailing partial bytes land on the last token.
    pub fn deltas(&self, tokens: &[usize]) -> Option<Vec<String>> {
        let mut deltas = Vec::with_capacity(tokens.len());
        let mut held = Utf8::default();
        for &token in tokens {
            deltas.push(held.push(self.piece(token)?)?);
        }
        let rest = held.finish();
        if !rest.is_empty() {
            deltas.last_mut()?.push_str(&rest);
        }
        Some(deltas)
    }

    /// Encodes `text` into `tokens`, answering the byte range of the first
    /// piece the vocabulary rejects.
    fn scan(
        &self,
        text: &str,
        tokens: &mut Vec<usize>,
    ) -> Result<(), (usize, usize)> {
        let mut at = 0;
        while at < text.len() {
            let rest = &text[at..];
            if let Some((spelling, id)) = self
                .added
                .iter()
                .filter(|(spelling, _)| rest.starts_with(spelling.as_str()))
                .max_by_key(|(spelling, _)| spelling.len())
            {
                tokens.push(*id);
                at += spelling.len();
                continue;
            }
            let next = self
                .added
                .iter()
                .filter_map(|(spelling, _)| rest.find(spelling.as_str()))
                .min()
                .map_or(text.len(), |offset| at + offset);
            self.scan_plain(text, at, next, tokens)?;
            at = next;
        }
        Ok(())
    }

    /// Splits `text[start..end]` and encodes every piece.
    fn scan_plain(
        &self,
        text: &str,
        start: usize,
        end: usize,
        tokens: &mut Vec<usize>,
    ) -> Result<(), (usize, usize)> {
        let plain = &text[..end];
        let mut at = start;
        while at < end {
            let bytes = plain.as_bytes();
            let stop = if self.digits > 0 && bytes[at].is_ascii_digit() {
                let mut stop = at + 1;
                while stop < end
                    && stop - at < self.digits
                    && bytes[stop].is_ascii_digit()
                {
                    stop += 1;
                }
                stop
            } else {
                let fragment = || {
                    let stop = plain[at..]
                        .char_indices()
                        .nth(FRAGMENT_CHARS)
                        .map_or(end, |(offset, _)| at + offset);
                    (at, stop)
                };
                let matched =
                    self.split.find_at(plain, at).ok_or_else(fragment)?;
                if matched.start() != at || matched.end() == at {
                    return Err(fragment());
                }
                let mut stop = matched.end();
                let piece = &plain[at..stop];
                // `\s+(?!\S)` leaves the last whitespace character of a run
                // before other text to that text's piece.
                if self.lookahead
                    && piece.chars().nth(1).is_some()
                    && piece.chars().all(char::is_whitespace)
                    && !piece.contains(['\r', '\n'])
                    && plain[stop..]
                        .chars()
                        .next()
                        .is_some_and(|next| !next.is_whitespace())
                    && let Some((last, _)) = piece.char_indices().last()
                {
                    stop = at + last;
                }
                stop
            };
            self.merge(&bytes[at..stop], tokens).ok_or((at, stop))?;
            at = stop;
        }
        Ok(())
    }

    /// Merges the bytes of one piece by rank into `tokens`.
    fn merge(&self, piece: &[u8], tokens: &mut Vec<usize>) -> Option<()> {
        if self.ignore_merges
            && let Some(&id) = self.vocab.get(piece)
        {
            tokens.push(id);
            return Some(());
        }
        let mut symbols = piece
            .iter()
            .map(|&byte| self.initial[usize::from(byte)])
            .collect::<Option<Vec<usize>>>()?;
        while symbols.len() > 1 {
            let mut best: Option<(usize, usize, usize)> = None;
            for (index, pair) in symbols.windows(2).enumerate() {
                if let Some(&(rank, merged)) =
                    self.merges.get(&(pair[0], pair[1]))
                    && best.is_none_or(|(_, held, _)| rank < held)
                {
                    best = Some((index, rank, merged));
                }
            }
            let Some((index, _, merged)) = best else {
                break;
            };
            symbols[index] = merged;
            symbols.remove(index + 1);
        }
        tokens.extend(symbols);
        Some(())
    }
}

/// UTF-8 reassembly over token bytes: each push answers the characters the
/// held bytes complete.
#[derive(Default)]
pub struct Utf8 {
    held: Vec<u8>,
}

impl Utf8 {
    /// Appends `bytes` and answers every character they complete.
    pub fn push(&mut self, bytes: &[u8]) -> Option<String> {
        self.held.extend_from_slice(bytes);
        let taken = match core::str::from_utf8(&self.held) {
            Ok(text) => text.len(),
            Err(error) => error.valid_up_to(),
        };
        let text = core::str::from_utf8(self.held.get(..taken)?)
            .ok()?
            .to_string();
        self.held.drain(..taken);
        Some(text)
    }

    /// The bytes still held, decoded with replacement characters.
    pub fn finish(&mut self) -> String {
        let text = String::from_utf8_lossy(&self.held).into_owned();
        self.held.clear();
        text
    }
}

/// The fields of `tokenizer.json` the encoder reads.
#[derive(Deserialize)]
struct Document {
    added_tokens: Vec<AddedToken>,
    pre_tokenizer: Option<PreTokenizer>,
    model: Model,
}

/// One added token.
#[derive(Deserialize)]
struct AddedToken {
    id: usize,
    content: String,
}

/// One pre-tokenizer, or a sequence of them.
#[derive(Deserialize)]
struct PreTokenizer {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    pretokenizers: Vec<PreTokenizer>,
    pattern: Option<Pattern>,
    use_regex: Option<bool>,
}

impl PreTokenizer {
    /// The split expression this pre-tokenizer applies: a `Split` regex, or
    /// the expression of a `ByteLevel` stage that carries its own.
    fn pattern(&self) -> Option<String> {
        if self.kind == SPLIT {
            return self.pattern.as_ref()?.regex.clone();
        }
        if self.kind == BYTE_LEVEL && self.use_regex == Some(true) {
            return Some(BYTE_LEVEL_SPLIT.to_string());
        }
        self.pretokenizers.iter().find_map(Self::pattern)
    }
}

/// A split pattern.
#[derive(Deserialize)]
struct Pattern {
    #[serde(rename = "Regex")]
    regex: Option<String>,
}

/// The BPE model.
#[derive(Deserialize)]
struct Model {
    #[serde(rename = "type")]
    kind: String,
    vocab: BTreeMap<String, usize>,
    merges: Vec<Merge>,
    #[serde(default)]
    ignore_merges: bool,
}

/// One merge, as a pair or as one space-separated line.
#[derive(Deserialize)]
#[serde(untagged)]
enum Merge {
    Pair([String; 2]),
    Line(String),
}

impl Merge {
    /// The two spellings this merge joins.
    fn pair(&self) -> Option<(&str, &str)> {
        match self {
            Self::Pair([left, right]) => Some((left.as_str(), right.as_str())),
            Self::Line(line) => line.split_once(' '),
        }
    }
}
