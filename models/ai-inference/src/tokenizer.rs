//! Source coordinates of the line notes: in transformers 5.1.0, FAST =
//! `tokenization_utils_tokenizers.py`, CONVERT = `convert_slow_tokenizer.py`,
//! TRIE = `tokenization_python.py` and QWEN =
//! `models/qwen2/tokenization_qwen2.py`; in tokenizers 0.22.2, BPE =
//! `models/__init__.pyi`, PRE = `pre_tokenizers/__init__.pyi` and DEC =
//! `decoders/__init__.pyi`; OUTPUTS = furiosa-llm 2026.3.0
//! `furiosa_llm/outputs.py`. The second line of each note names where the
//! call runs: `CPU` is the host, which reads the tokenizer once at placement
//! and encodes every prompt.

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

use crate::{
    checkpoint::{AssetError, read_exact_at},
    consts::tokenizer::*,
};

/// Why a `tokenizer.json` stopped the reader.
#[derive(Debug)]
pub enum TokenizerError {
    /// The file failed to open, read or close.
    Io,
    /// The file outruns the read bound.
    Capacity,
    /// The document carries another layout.
    Format,
}

impl From<Error> for TokenizerError {
    fn from(_: Error) -> Self {
        Self::Io
    }
}

impl From<AssetError> for TokenizerError {
    fn from(error: AssetError) -> Self {
        match error {
            AssetError::Io => Self::Io,
            AssetError::Format => Self::Format,
        }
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
        // FAST:55 TOKENIZER_FILE = "tokenizer.json"
        // CPU: the file path in the checkpoint directory.
        let path = directory.to_path_buf().join(TOKENIZER_FILE);
        let file =
            // FAST:115 TokenizerFast.from_file(fast_tokenizer_file)
            // CPU: the file opened read-only through wasm-direct-fs.
            File::open(&path, FileOptions::default().read_only()).await?;
        let result = async {
            let size = file.metadata.size;
            if size > MAX_TOKENIZER_BYTES {
                // FAST:115 TokenizerFast.from_file(fast_tokenizer_file)
                // CPU: a file past the read bound fails.
                return Err(TokenizerError::Capacity);
            }
            // FAST:115 TokenizerFast.from_file(fast_tokenizer_file)
            // CPU: the whole file read, then its tables built.
            Self::from_bytes(&read_exact_at(&file, 0, size).await?)
        }
        .await;
        // FAST:120-121 with open(…) as tokenizer_handle:
        // CPU: the file closed.
        file.close().await?;
        result
    }

    /// Builds the tables of one `tokenizer.json` document.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TokenizerError> {
        // FAST:121 tokenizer_json = json.load(tokenizer_handle)
        // CPU: the JSON document.
        let document: Document = serde_json::from_slice(bytes)
            // FAST:121 tokenizer_json = json.load(tokenizer_handle)
            // CPU: a malformed document fails.
            .map_err(|_| TokenizerError::Format)?;
        if document.model.kind != "BPE" {
            // FAST:137 model_type.__name__ == "BPE"
            // CPU: another model fails.
            return Err(TokenizerError::Format);
        }
        let pattern = document
            .pre_tokenizer
            // QWEN:74-87 pre_tokenizers.Sequence([Split(…), ByteLevel(…)])
            // CPU: the pre-tokenizer.
            .as_ref()
            // PRE:706-729 class Split(PreTokenizer)
            // CPU: its split expression.
            .and_then(PreTokenizer::pattern)
            // PRE:706 class Split(PreTokenizer)
            // CPU: a pre-tokenizer without one fails.
            .ok_or(TokenizerError::Format)?;
        // QWEN:33 PRETOKENIZE_REGEX = r"""…|\s+(?!\S)|\s+"""
        // CPU: the lookahead branch present.
        let lookahead = pattern.contains(WHITESPACE_LOOKAHEAD);
        // QWEN:78 Regex(PRETOKENIZE_REGEX)
        // CPU: the finite-automata expression without the lookahead.
        let split = Regex::new(&pattern.replace(WHITESPACE_LOOKAHEAD, ""))
            // QWEN:78 Regex(PRETOKENIZE_REGEX)
            // CPU: a malformed expression fails.
            .map_err(|_| TokenizerError::Format)?;
        // QWEN:33 PRETOKENIZE_REGEX  (a bounded \p{N} branch)
        // CPU: the digit bound.
        let digits = match pattern.split_once(NUMBER_BOUNDED) {
            Some((_, bound)) => bound
                // QWEN:33 PRETOKENIZE_REGEX  (\p{N}{1,3})
                // CPU: the bound's closing brace.
                .split_once('}')
                // QWEN:33 PRETOKENIZE_REGEX  (\p{N}{1,3})
                // CPU: the bound as a count.
                .and_then(|(bound, _)| bound.parse().ok())
                // QWEN:33 PRETOKENIZE_REGEX
                // CPU: a malformed bound fails.
                .ok_or(TokenizerError::Format)?,
            // QWEN:33 PRETOKENIZE_REGEX = r"""…|\p{N}|…"""
            // CPU: one digit a piece, or none.
            None => usize::from(pattern.contains(NUMBER_SINGLE)),
        };
        let count = document
            .model
            .vocab
            // BPE:98-99 vocab: A dictionary of string keys and their ids
            // CPU: the ordinary ids.
            .values()
            // FAST:239 added_tokens_decoder = kwargs.get(…)
            // CPU: the added ids beside them.
            .chain(document.added_tokens.iter().map(|token| &token.id))
            // FAST:547-551 def __len__(self) -> int
            // CPU: the largest id.
            .max()
            // FAST:551 get_vocab_size(with_added_tokens=True)
            // CPU: the token count.
            .map_or(0, |last| last + 1);
        // FAST:620 def _convert_id_to_token(self, index)
        // CPU: one byte string a token.
        let mut pieces = vec![Vec::new(); count];
        // BPE:98 vocab
        // CPU: the empty map.
        let mut vocab = BTreeMap::new();
        for (spelling, &id) in &document.model.vocab {
            let bytes = spelling
                // CONVERT:1803-1824 def bytes_to_unicode()
                // CPU: the spelling's characters.
                .chars()
                // CONVERT:1803-1824 bytes_to_unicode()  (its inverse)
                // CPU: each character's byte.
                .map(ByteLevel::decode)
                // CONVERT:1824 return dict(zip(bs, cs))
                // CPU: the piece's bytes.
                .collect::<Option<Vec<u8>>>()
                // CONVERT:1803 def bytes_to_unicode()
                // CPU: a character outside the map fails.
                .ok_or(TokenizerError::Format)?;
            // FAST:620 def _convert_id_to_token(self, index)
            // CPU: the token's bytes.
            pieces[id].clone_from(&bytes);
            // BPE:98 vocab
            // CPU: the bytes' token.
            vocab.insert(bytes, id);
        }
        let mut initial = [None; 256];
        // CONVERT:1817 for b in range(2**8):
        // CPU: each byte value.
        for (byte, slot) in initial.iter_mut().enumerate() {
            *slot = vocab
                // BPE:98 vocab  (the one-byte pieces)
                // CPU: the byte's token.
                .get(
                    // CONVERT:1817 for b in range(2**8):
                    // CPU: the byte value.
                    [u8::try_from(byte).map_err(|_| TokenizerError::Format)?]
                        // CONVERT:1817 for b in range(2**8):
                        // CPU: the one-byte key.
                        .as_slice(),
                )
                // BPE:98 vocab
                // CPU: the token id.
                .copied();
        }
        // BPE:101-102 merges: A list of pairs of tokens
        // CPU: the empty merge table.
        let mut merges = BTreeMap::new();
        // FAST:137-138 merges = tokenizer_json["model"]["merges"]
        // CPU: each merge with its rank.
        for (rank, merge) in document.model.merges.iter().enumerate() {
            // BPE:101-102 merges: [("a", "b"),...]
            // CPU: the merge's two spellings.
            let (left, right) = merge.pair().ok_or(TokenizerError::Format)?;
            let token = |spelling: &str| {
                document
                    .model
                    .vocab
                    // BPE:98 vocab
                    // CPU: the spelling's token.
                    .get(spelling)
                    // BPE:98 vocab
                    // CPU: the token id.
                    .copied()
                    // BPE:98 vocab
                    // CPU: a spelling outside the vocabulary fails.
                    .ok_or(TokenizerError::Format)
            };
            // BPE:101-102 merges: [("a", "b"),...]
            // CPU: the merged spelling's token.
            let merged = token(&[left, right].concat())?;
            merges
                // BPE:101-102 merges: [("a", "b"),...]
                // CPU: the pair's tokens.
                .entry((token(left)?, token(right)?))
                // BPE:101-102 merges  (the list order is the rank)
                // CPU: the first rank of the pair kept.
                .or_insert((rank, merged));
        }
        // FAST:523-530 def added_tokens_decoder(self)
        // CPU: room for the added tokens.
        let mut added = Vec::with_capacity(document.added_tokens.len());
        for token in document.added_tokens {
            // FAST:530 self._tokenizer.get_added_tokens_decoder()
            // CPU: the added token's spelling bytes.
            pieces[token.id] = token.content.as_bytes().to_vec();
            // FAST:532-539 def get_added_vocab(self)
            // CPU: the spelling and its id.
            added.push((token.content, token.id));
        }
        // FAST:539 sorted(…, key=lambda item: item[0])
        // CPU: the added tokens in id order.
        added.sort_by_key(|&(_, id)| id);
        // FAST:115 TokenizerFast.from_file(fast_tokenizer_file)
        // CPU: the tables.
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

    /// Tokens the document defines, ordinary and added: the bound of the ids
    /// a prompt names.
    pub fn len(&self) -> usize {
        // FAST:551 get_vocab_size(with_added_tokens=True)
        // CPU: the token count.
        self.pieces.len()
    }

    /// Whether the document defines zero tokens.
    pub fn is_empty(&self) -> bool {
        // FAST:551 get_vocab_size(with_added_tokens=True)
        // CPU: zero tokens.
        self.pieces.is_empty()
    }

    /// The token of one added spelling.
    pub fn added(&self, content: &str) -> Option<usize> {
        self.added
            // FAST:532 def get_added_vocab(self)
            // CPU: the added tokens.
            .iter()
            // FAST:539 {k.content: v for v, k in …}
            // CPU: the spelling.
            .find(|(spelling, _)| spelling == content)
            // FAST:539 {k.content: v for v, k in …}
            // CPU: its id.
            .map(|&(_, id)| id)
    }

    /// Whether `token` is an added token.
    pub fn is_added(&self, token: usize) -> bool {
        // FAST:523-530 def added_tokens_decoder(self)
        // CPU: an added id.
        self.added.iter().any(|&(_, id)| id == token)
    }

    /// The bytes one ordinary or added token stands for, zero bytes for a
    /// reserved id of the logits row past them.
    pub fn piece(&self, token: usize) -> Option<&[u8]> {
        // DEC:151-157 class ByteLevel(Decoder)
        // CPU: the token's bytes; a reserved id of the logits row past the
        // document's tokens stands for zero bytes.
        Some(self.pieces.get(token).map_or(&[][..], Vec::as_slice))
    }

    /// The bytes one ordinary or added token stands for, owned.
    pub fn piece_bytes(&self, token: usize) -> Option<Vec<u8>> {
        // DEC:151-157 class ByteLevel(Decoder)
        // CPU: the bytes owned.
        self.piece(token).map(<[u8]>::to_vec)
    }

    /// The tokens of `text`: added tokens by spelling, the text between them
    /// split, mapped and merged.
    pub fn encode(&self, text: &str) -> Option<Vec<usize>> {
        // FAST:856 encodings = self._tokenizer.encode_batch(
        // CPU: the empty id list.
        let mut tokens = Vec::new();
        // FAST:856 encodings = self._tokenizer.encode_batch(
        // CPU: added tokens, then split, mapped and merged text.
        self.scan(text, &mut tokens).ok()?;
        // FAST:856 encodings = self._tokenizer.encode_batch(
        // CPU: the ids.
        Some(tokens)
    }

    /// The byte offset and the fragment of the first piece of `text` the
    /// vocabulary rejects.
    pub fn first_unencodable(&self, text: &str) -> Option<(usize, String)> {
        // FAST:856 encodings = self._tokenizer.encode_batch(
        // CPU: the first rejected piece's range.
        let (start, end) = self.scan(text, &mut Vec::new()).err()?;
        // FAST:856 encodings = self._tokenizer.encode_batch(
        // CPU: the piece's text.
        Some((start, text.get(start..end)?.to_string()))
    }

    /// One text per token, the bytes of every token reassembled into UTF-8:
    /// a character split across tokens lands on the token that completes
    /// it, and trailing partial bytes land on the last token.
    pub fn deltas(&self, tokens: &[usize]) -> Option<Vec<String>> {
        // OUTPUTS:501-535 def push_decode(self, token_ids)
        // CPU: one text a token.
        let mut deltas = Vec::with_capacity(tokens.len());
        // OUTPUTS:339 decoders: list[StreamDecoder] = [
        // CPU: the UTF-8 reader.
        let mut held = Utf8::default();
        for &token in tokens {
            // OUTPUTS:522-524 self._decode(self.token_buffer) …
            // CPU: the text each token completes.
            deltas.push(held.push(self.piece(token)?)?);
        }
        // OUTPUTS:537-543 def flush(self) -> str
        // CPU: the bytes still held.
        let rest = held.finish();
        // OUTPUTS:541 decoded_text = self._decode(self.token_buffer)
        // CPU: any rest.
        if !rest.is_empty() {
            // OUTPUTS:537-543 def flush(self) -> str
            // CPU: the rest on the last token.
            deltas.last_mut()?.push_str(&rest);
        }
        // OUTPUTS:501-535 def push_decode(self, token_ids)
        // CPU: the texts.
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
        // TRIE:98 def split(self, text: str) -> list[str]
        // CPU: the text until its end.
        while at < text.len() {
            let rest = &text[at..];
            if let Some((spelling, id)) = self
                .added
                // TRIE:103 This trie will match the longest possible word first
                // CPU: the added spellings.
                .iter()
                // TRIE:98-103 def split(self, text: str)
                // CPU: those at this offset.
                .filter(|(spelling, _)| rest.starts_with(spelling.as_str()))
                // TRIE:103 the longest possible word first
                // CPU: the longest.
                .max_by_key(|(spelling, _)| spelling.len())
            {
                // FAST:530 self._tokenizer.get_added_tokens_decoder()
                // CPU: the added token.
                tokens.push(*id);
                // TRIE:98-103 def split(self, text)  (past the spelling)
                // CPU: the offset past the added spelling.
                at += spelling.len();
                continue;
            }
            // TRIE:98 def split(self, text: str)
            // CPU: the plain text up to the next added spelling.
            let next = self
                .added
                // TRIE:98 def split(self, text: str)
                // CPU: the added spellings.
                .iter()
                // TRIE:98 def split(self, text: str)
                // CPU: each one's next offset.
                .filter_map(|(spelling, _)| rest.find(spelling.as_str()))
                // TRIE:98 def split(self, text: str)
                // CPU: the nearest.
                .min()
                // TRIE:98 def split(self, text: str)
                // CPU: the plain text's end.
                .map_or(text.len(), |offset| at + offset);
            // PRE:706 class Split; BPE:93 class BPE(Model)
            // CPU: the plain text split and merged.
            self.scan_plain(text, at, next, tokens)?;
            at = next;
        }
        // TRIE:98 def split(self, text: str)
        // CPU: the text encoded.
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
            // PRE:119-125 class ByteLevel(PreTokenizer)
            // CPU: the text's bytes.
            let bytes = plain.as_bytes();
            // QWEN:33 PRETOKENIZE_REGEX  (\p{N})
            // CPU: a digit run at this offset.
            let stop = if self.digits > 0 && bytes[at].is_ascii_digit() {
                let mut stop = at + 1;
                while stop < end
                    && stop - at < self.digits
                    // QWEN:33 PRETOKENIZE_REGEX  (\p{N})
                    // CPU: the next byte a digit.
                    && bytes[stop].is_ascii_digit()
                {
                    stop += 1;
                }
                stop
            } else {
                let fragment = || {
                    let stop = plain[at..]
                        // PRE:706 class Split(PreTokenizer)
                        // CPU: the characters ahead.
                        .char_indices()
                        // PRE:706 class Split(PreTokenizer)
                        // CPU: the fragment's end.
                        .nth(FRAGMENT_CHARS)
                        // PRE:706 class Split(PreTokenizer)
                        // CPU: bounded by the plain text.
                        .map_or(end, |(offset, _)| at + offset);
                    (at, stop)
                };
                let matched =
                    // QWEN:76-80 Split(Regex(PRETOKENIZE_REGEX), …)
                    // CPU: the expression's next match.
                    self.split.find_at(plain, at).ok_or_else(fragment)?;
                // PRE:721-723 behavior … "isolated"
                // CPU: a gap or an empty match.
                if matched.start() != at || matched.end() == at {
                    // PRE:721-723 behavior … "isolated"
                    // CPU: that fragment fails.
                    return Err(fragment());
                }
                // QWEN:79 behavior="isolated"
                // CPU: the match's end.
                let mut stop = matched.end();
                let piece = &plain[at..stop];
                // QWEN:33 PRETOKENIZE_REGEX  (\s+(?!\S))
                // CPU: the lookahead branch applied after the match.
                // `\s+(?!\S)` leaves the last whitespace character of a run
                // before other text to that text's piece.
                if self.lookahead
                    // QWEN:33 \s+(?!\S)
                    // CPU: a run of two characters or more.
                    && piece.chars().nth(1).is_some()
                    // QWEN:33 \s+
                    // CPU: whitespace alone.
                    && piece.chars().all(char::is_whitespace)
                    // QWEN:33 \s*[\r\n]+
                    // CPU: without a line break.
                    && !piece.contains(['\r', '\n'])
                    && plain[stop..]
                        // QWEN:33 (?!\S)
                        // CPU: the characters after the run.
                        .chars()
                        // QWEN:33 (?!\S)
                        // CPU: the first one.
                        .next()
                        // QWEN:33 (?!\S)
                        // CPU: other text follows.
                        .is_some_and(|next| !next.is_whitespace())
                    // QWEN:33 \s+(?!\S)
                    // CPU: the run's last character.
                    && let Some((last, _)) = piece.char_indices().last()
                {
                    stop = at + last;
                }
                stop
            };
            // BPE:93-129 class BPE(Model)
            // CPU: the piece merged by rank.
            self.merge(&bytes[at..stop], tokens).ok_or((at, stop))?;
            at = stop;
        }
        // PRE:706 class Split(PreTokenizer)
        // CPU: the plain text encoded.
        Ok(())
    }

    /// Merges the bytes of one piece by rank into `tokens`.
    fn merge(&self, piece: &[u8], tokens: &mut Vec<usize>) -> Option<()> {
        if self.ignore_merges
            // BPE:127-128 ignore_merges: match tokens with the vocab first
            // CPU: the whole piece's token.
            && let Some(&id) = self.vocab.get(piece)
        {
            // BPE:127-128 ignore_merges
            // CPU: that token.
            tokens.push(id);
            // BPE:127-128 ignore_merges
            // CPU: the piece encoded.
            return Some(());
        }
        let mut symbols = piece
            // CONVERT:1803-1824 def bytes_to_unicode()
            // CPU: the piece's bytes.
            .iter()
            // PRE:119-125 class ByteLevel(PreTokenizer)
            // CPU: each byte's token.
            .map(|&byte| self.initial[usize::from(byte)])
            // PRE:119-125 class ByteLevel(PreTokenizer)
            // CPU: the symbols.
            .collect::<Option<Vec<usize>>>()?;
        // BPE:93-102 class BPE(Model)  (merges)
        // CPU: merges while two symbols remain.
        while symbols.len() > 1 {
            let mut best: Option<(usize, usize, usize)> = None;
            // BPE:101-102 merges: [("a", "b"),...]
            // CPU: each adjacent pair.
            for (index, pair) in symbols.windows(2).enumerate() {
                if let Some(&(rank, merged)) =
                    // BPE:101-102 merges
                    // CPU: the pair's rank and merged token.
                    self.merges.get(&(pair[0], pair[1]))
                    // BPE:101-102 merges  (the list order is the rank)
                    // CPU: the lowest rank.
                    && best.is_none_or(|(_, held, _)| rank < held)
                {
                    // BPE:101-102 merges
                    // CPU: the best pair so far.
                    best = Some((index, rank, merged));
                }
            }
            let Some((index, _, merged)) = best else {
                break;
            };
            symbols[index] = merged;
            // BPE:101-102 merges
            // CPU: the pair joined.
            symbols.remove(index + 1);
        }
        // FAST:856 encodings = self._tokenizer.encode_batch(
        // CPU: the piece's tokens.
        tokens.extend(symbols);
        // BPE:93 class BPE(Model)
        // CPU: the piece encoded.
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
        // OUTPUTS:522 self.token_buffer.append(token_id)
        // CPU: the bytes held.
        self.held.extend_from_slice(bytes);
        // OUTPUTS:524 decoded_text.endswith("�") holds the search
        // CPU: the complete prefix.
        let taken = match core::str::from_utf8(&self.held) {
            // OUTPUTS:524 decoded_text.endswith("�") holds the search
            // CPU: all of it.
            Ok(text) => text.len(),
            // OUTPUTS:524 decoded_text.endswith("�") holds the search
            // CPU: up to the open character.
            Err(error) => error.valid_up_to(),
        };
        // OUTPUTS:523 decoded_text = self._decode(self.token_buffer)
        // CPU: the complete characters.
        let text = core::str::from_utf8(self.held.get(..taken)?)
            // OUTPUTS:523 decoded_text = self._decode(self.token_buffer)
            // CPU: valid UTF-8.
            .ok()?
            // OUTPUTS:523 decoded_text = self._decode(self.token_buffer)
            // CPU: owned text.
            .to_string();
        // OUTPUTS:531-533 self.token_buffer.clear() / = token_ids[i + 1 :]
        // CPU: the open bytes kept.
        self.held.drain(..taken);
        // OUTPUTS:535 return decoded_text
        // CPU: the text.
        Some(text)
    }

    /// The bytes still held, decoded with replacement characters.
    pub fn finish(&mut self) -> String {
        // OUTPUTS:541 decoded_text = self._decode(self.token_buffer)
        // CPU: replacement characters for the open bytes.
        let text = String::from_utf8_lossy(&self.held).into_owned();
        // OUTPUTS:542 self.token_buffer.clear()
        // CPU: nothing held.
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
            // PRE:729 def __init__(self, pattern, behavior, invert=False)
            // CPU: the Split regex.
            return self.pattern.as_ref()?.regex.clone();
        }
        // PRE:119-134 class ByteLevel(…, use_regex=True)
        // CPU: a ByteLevel stage that splits by its own expression.
        if self.kind == BYTE_LEVEL && self.use_regex == Some(true) {
            // PRE:130-132 use_regex … the GPT2 specific regexp
            // CPU: the GPT-2 expression.
            return Some(BYTE_LEVEL_SPLIT.to_string());
        }
        // PRE:633 class Sequence(PreTokenizer)
        // CPU: the first stage that carries one.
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
            // BPE:101-102 merges: [("a", "b"),...]
            // CPU: the pair form.
            Self::Pair([left, right]) => Some((left.as_str(), right.as_str())),
            // FAST:137-138 merges = tokenizer_json["model"]["merges"]
            // CPU: the one-line form "a b".
            Self::Line(line) => line.split_once(' '),
        }
    }
}
