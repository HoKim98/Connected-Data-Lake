//! Checked byte-level BPE for the published GPT-OSS-120B tokenizer.
//!
//! `tokenizer.json` is the authority for the 199,998 ordinary token IDs,
//! 446,189 ordered merge pairs, 21 special tokens, and the Unicode split
//! expression. This reader validates those contracts before exposing an
//! encoder. The caller retains this owner across requests, and the decoder
//! borrows its token pieces by ID.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{fmt, marker::PhantomData};

use regex::Regex;
use serde::{
    Deserialize,
    de::{Error as _, MapAccess, Visitor},
};
use wasm_direct_core::{
    error::Error,
    fs::{File, FileOptions},
    path::Path,
};

const TOKENIZER_FILE: &str = "tokenizer.json";
const MAX_TOKENIZER_BYTES: u64 = 32 << 20;
const ORDINARY_TOKENS: usize = 199_998;
const MERGES: usize = 446_189;
const SPECIALS: [&str; 21] = [
    "<|startoftext|>",
    "<|endoftext|>",
    "<|reserved_200000|>",
    "<|reserved_200001|>",
    "<|return|>",
    "<|constrain|>",
    "<|reserved_200004|>",
    "<|channel|>",
    "<|start|>",
    "<|end|>",
    "<|message|>",
    "<|reserved_200009|>",
    "<|reserved_200010|>",
    "<|reserved_200011|>",
    "<|call|>",
    "<|reserved_200013|>",
    "<|reserved_200014|>",
    "<|reserved_200015|>",
    "<|reserved_200016|>",
    "<|reserved_200017|>",
    "<|endofprompt|>",
];

/// The published Unicode split expression. Its penultimate alternative uses
/// a negative lookahead; `regex` uses finite automata, so the encoder handles
/// that one whitespace boundary explicitly after matching the other branches.
const PUBLISHED_SPLIT: &str = r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?|[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?|\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n/]*|\s*[\r\n]+|\s+(?!\S)|\s+";

#[derive(Debug)]
pub enum TokenizerError {
    Io(Error),
    Capacity,
    Format,
}

impl From<Error> for TokenizerError {
    fn from(value: Error) -> Self {
        Self::Io(value)
    }
}

/// Owned official vocabulary and merge ranks.
pub struct OfficialTokenizer {
    vocab: BTreeMap<String, usize>,
    pieces: Vec<String>,
    merges: BTreeMap<(String, String), usize>,
    split: Regex,
    alphabet: [char; 256],
    reverse: BTreeMap<char, u8>,
}

impl OfficialTokenizer {
    /// Ordinary and added IDs defined by the published tokenizer.
    pub const fn token_count() -> usize {
        ORDINARY_TOKENS + SPECIALS.len()
    }

    /// Loads the published JSON through bounded guest file access.
    pub async fn load(directory: &Path) -> Result<Self, TokenizerError> {
        let path = directory.to_path_buf().join(TOKENIZER_FILE);
        let file =
            File::open(&path, FileOptions::default().read_only()).await?;
        let result = async {
            if file.metadata.size > MAX_TOKENIZER_BYTES {
                return Err(TokenizerError::Capacity);
            }
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(
                    usize::try_from(file.metadata.size)
                        .map_err(|_| TokenizerError::Capacity)?,
                )
                .map_err(|_| TokenizerError::Capacity)?;
            let mut offset = 0_u64;
            while offset < file.metadata.size {
                let read = file
                    .read_buf(
                        &mut bytes,
                        i64::try_from(offset)
                            .map_err(|_| TokenizerError::Capacity)?,
                        file.metadata.size - offset,
                    )
                    .await?;
                if read == 0 {
                    return Err(TokenizerError::Format);
                }
                offset = offset
                    .checked_add(read)
                    .ok_or(TokenizerError::Capacity)?;
            }
            Self::from_bytes(&bytes)
        }
        .await;
        file.close().await?;
        result
    }

    /// Validates all algorithm fields and builds the published BPE tables.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TokenizerError> {
        if bytes.len() as u64 > MAX_TOKENIZER_BYTES {
            return Err(TokenizerError::Capacity);
        }
        let parsed: TokenizerFile = serde_json::from_slice(bytes)
            .map_err(|_| TokenizerError::Format)?;
        if parsed.version != "1.0"
            || parsed.truncation.is_some()
            || parsed.padding.is_some()
            || parsed.normalizer.is_some()
            || parsed.pre_tokenizer.kind != "Sequence"
            || parsed.pre_tokenizer.pretokenizers.len() != 2
            || parsed.pre_tokenizer.pretokenizers[0].kind != "Split"
            || parsed.pre_tokenizer.pretokenizers[0].behavior.as_deref()
                != Some("Isolated")
            || parsed.pre_tokenizer.pretokenizers[0].invert != Some(false)
            || parsed.pre_tokenizer.pretokenizers[0]
                .pattern
                .as_ref()
                .map(|pattern| pattern.regex.as_str())
                != Some(PUBLISHED_SPLIT)
            || parsed.pre_tokenizer.pretokenizers[1].kind != "ByteLevel"
            || parsed.pre_tokenizer.pretokenizers[1].add_prefix_space
                != Some(false)
            || parsed.pre_tokenizer.pretokenizers[1].trim_offsets != Some(true)
            || parsed.pre_tokenizer.pretokenizers[1].use_regex != Some(false)
            || !parsed.decoder.matches_byte_level(true, true, true)
            || !parsed.post_processor.matches_byte_level(true, false, true)
            || parsed.model.kind != "BPE"
            || parsed.model.dropout.is_some()
            || parsed.model.unk_token.is_some()
            || parsed.model.continuing_subword_prefix.is_some()
            || parsed.model.end_of_word_suffix.is_some()
            || parsed.model.fuse_unk
            || parsed.model.byte_fallback
            || !parsed.model.ignore_merges
            || parsed.model.vocab.0.len() != ORDINARY_TOKENS
            || parsed.model.merges.len() != MERGES
            || parsed.added_tokens.len() != SPECIALS.len()
        {
            return Err(TokenizerError::Format);
        }
        let split_pattern = PUBLISHED_SPLIT.replace(r"\s+(?!\S)|\s+", r"\s+");
        let split =
            Regex::new(&split_pattern).map_err(|_| TokenizerError::Format)?;
        let mut pieces = vec![String::new(); ORDINARY_TOKENS];
        let mut seen = vec![false; ORDINARY_TOKENS];
        for (piece, id) in &parsed.model.vocab.0 {
            if piece.is_empty() || *id >= ORDINARY_TOKENS || seen[*id] {
                return Err(TokenizerError::Format);
            }
            seen[*id] = true;
            pieces[*id] = piece.clone();
        }
        if seen.iter().any(|seen| !seen) {
            return Err(TokenizerError::Format);
        }
        let mut merges = BTreeMap::new();
        for (rank, [left, right]) in parsed.model.merges.into_iter().enumerate()
        {
            if !parsed.model.vocab.0.contains_key(&left)
                || !parsed.model.vocab.0.contains_key(&right)
                || !parsed.model.vocab.0.contains_key(&(left.clone() + &right))
                || merges.insert((left, right), rank).is_some()
            {
                return Err(TokenizerError::Format);
            }
        }
        let mut added = parsed.added_tokens;
        added.sort_by_key(|token| token.id);
        for (index, token) in added.iter().enumerate() {
            if token.id != ORDINARY_TOKENS + index
                || token.content != SPECIALS[index]
                || !token.special
                || token.single_word
                || token.lstrip
                || token.rstrip
                || token.normalized
            {
                return Err(TokenizerError::Format);
            }
        }
        let mut alphabet = ['\0'; 256];
        let mut reverse = BTreeMap::new();
        let mut missing = 0_u32;
        for byte in 0..256_usize {
            let direct = (33..=126).contains(&byte)
                || (161..=172).contains(&byte)
                || (174..=255).contains(&byte);
            let codepoint = if direct {
                byte as u32
            } else {
                let value = 256 + missing;
                missing += 1;
                value
            };
            let character =
                char::from_u32(codepoint).ok_or(TokenizerError::Format)?;
            alphabet[byte] = character;
            if reverse.insert(character, byte as u8).is_some() {
                return Err(TokenizerError::Format);
            }
        }
        if missing != 68 {
            return Err(TokenizerError::Format);
        }
        if pieces.iter().any(|piece| {
            piece
                .chars()
                .any(|character| !reverse.contains_key(&character))
        }) {
            return Err(TokenizerError::Format);
        }
        Ok(Self {
            vocab: parsed.model.vocab.0,
            pieces,
            merges,
            split,
            alphabet,
            reverse,
        })
    }

    /// Encodes exact added tokens, Unicode splits, byte-level mapping, and BPE.
    pub fn encode(&self, text: &str) -> Option<Vec<usize>> {
        let mut tokens = Vec::new();
        let mut at = 0;
        while at < text.len() {
            if let Some((id, special)) = SPECIALS
                .iter()
                .enumerate()
                .find(|(_, special)| text[at..].starts_with(**special))
            {
                tokens.push(ORDINARY_TOKENS + id);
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

    /// Identifies the first split or vocabulary fragment rejected by `encode`.
    /// This runs only while reporting an unsuccessful HTTP request.
    pub fn first_unencodable(&self, text: &str) -> Option<(usize, String)> {
        let mut at = 0;
        let mut tokens = Vec::new();
        while at < text.len() {
            if let Some(special) = SPECIALS.iter().find(|special| text[at..].starts_with(**special)) {
                at += special.len();
                continue;
            }
            let next = SPECIALS
                .iter()
                .filter_map(|special| text[at..].find(special).map(|offset| at + offset))
                .min()
                .unwrap_or(text.len());
            let plain = &text[at..next];
            let mut within = 0;
            while within < plain.len() {
                if plain.as_bytes()[within].is_ascii_digit() {
                    let mut end = within + 1;
                    while end < plain.len()
                        && end - within < 3
                        && plain.as_bytes()[end].is_ascii_digit()
                    {
                        end += 1;
                    }
                    if self.encode_piece(&plain[within..end], &mut tokens).is_none() {
                        return Some((at + within, plain[within..end].to_string()));
                    }
                    within = end;
                    continue;
                }
                let Some(matched) = self.split.find_at(plain, within) else {
                    return Some((at + within, plain[within..].chars().take(32).collect()));
                };
                if matched.start() != within || matched.end() == within {
                    return Some((at + within, plain[within..].chars().take(32).collect()));
                }
                let mut end = matched.end();
                let piece = &plain[within..end];
                if piece.chars().count() > 1
                    && piece.chars().all(char::is_whitespace)
                    && !piece.contains(['\r', '\n'])
                    && plain[end..].chars().next().is_some_and(|next| !next.is_whitespace())
                {
                    let (last, _) = piece.char_indices().last()?;
                    end = within + last;
                }
                if self.encode_piece(&plain[within..end], &mut tokens).is_none() {
                    return Some((at + within, plain[within..end].to_string()));
                }
                within = end;
            }
            at = next;
        }
        None
    }

    fn encode_plain(&self, text: &str, tokens: &mut Vec<usize>) -> Option<()> {
        let mut at = 0;
        while at < text.len() {
            // This is the published `\p{N}{1,3}` branch for ASCII digits.
            // The explicit branch also keeps the digit boundary stable in
            // PolyASM's reduced Unicode regex execution.
            if text.as_bytes()[at].is_ascii_digit() {
                let mut end = at + 1;
                while end < text.len()
                    && end - at < 3
                    && text.as_bytes()[end].is_ascii_digit()
                {
                    end += 1;
                }
                self.encode_piece(&text[at..end], tokens)?;
                at = end;
                continue;
            }
            let matched = self.split.find_at(text, at)?;
            if matched.start() != at || matched.end() == at {
                return None;
            }
            let mut end = matched.end();
            let piece = &text[at..end];
            // The published `\s+(?!\S)` backtracks one whitespace code point
            // before following text; the final `\s+` branch takes any
            // remainder at the next scan position.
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
        let mut mapped = String::new();
        for byte in piece.bytes() {
            mapped.push(self.alphabet[byte as usize]);
        }
        if let Some(id) = self.vocab.get(&mapped) {
            tokens.push(*id);
            return Some(());
        }
        let mut symbols: Vec<String> =
            mapped.chars().map(|ch| ch.to_string()).collect();
        while symbols.len() > 1 {
            let mut best: Option<(usize, usize)> = None;
            for index in 0..symbols.len() - 1 {
                let rank = self
                    .merges
                    .get(&(symbols[index].clone(), symbols[index + 1].clone()));
                if let Some(&rank) = rank {
                    if best.is_none_or(|(_, held_rank)| rank < held_rank) {
                        best = Some((index, rank));
                    }
                }
            }
            let Some((index, _)) = best else { break };
            let right = symbols.remove(index + 1);
            symbols[index].push_str(&right);
        }
        for symbol in symbols {
            tokens.push(*self.vocab.get(&symbol)?);
        }
        Some(())
    }

    /// Returns the bytes represented by one ordinary or added token.
    pub fn piece_bytes(&self, token: usize) -> Option<Vec<u8>> {
        if let Some(piece) = self.pieces.get(token) {
            let mut bytes = Vec::new();
            for character in piece.chars() {
                bytes.push(*self.reverse.get(&character)?);
            }
            return Some(bytes);
        }
        SPECIALS
            .get(token.checked_sub(ORDINARY_TOKENS)?)
            .map(|special| special.as_bytes().to_vec())
    }

    /// The three published completion-ending IDs from generation_config.json.
    pub const fn is_stop(token: usize) -> bool {
        token == 200_002 || token == 199_999 || token == 200_012
    }

    /// Decodes ordinary generated tokens with byte-level UTF-8 reassembly.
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

    /// Extracts assistant final-channel text from generated Harmony tokens.
    ///
    /// The prompt ends at the assistant header. A generated analysis message
    /// may precede the final message, so channel headers and their other
    /// bodies occupy empty deltas while preserving the generated token count.
    pub fn final_deltas(&self, tokens: &[usize]) -> Option<Vec<String>> {
        self.channel_deltas(tokens, b"final")
    }

    pub fn channel_deltas(&self, tokens: &[usize], wanted: &[u8]) -> Option<Vec<String>> {
        #[derive(Clone, Copy)]
        enum Stage {
            Direct,
            Header,
            Hidden,
            Final,
        }

        let mut stage = if wanted == b"final" { Stage::Direct } else { Stage::Hidden };
        let mut has_channel = false;
        let mut channel = Vec::new();
        let mut held = Vec::new();
        let mut deltas = vec![String::new(); tokens.len()];
        let mut last_final = None;
        for (index, &token) in tokens.iter().enumerate() {
            match token {
                // <|start|> and <|end|> delimit assistant messages.
                200_006 | 200_007 => {
                    stage = Stage::Header;
                    has_channel = false;
                    channel.clear();
                }
                // <|channel|> introduces analysis, commentary, or final.
                200_005 => {
                    stage = Stage::Header;
                    has_channel = true;
                    channel.clear();
                }
                // <|message|> starts the named channel's body.
                200_008 => {
                    stage = if (!has_channel && wanted == b"final") || channel.as_slice() == wanted {
                        Stage::Final
                    } else {
                        Stage::Hidden
                    };
                    has_channel = false;
                    channel.clear();
                }
                token if token >= ORDINARY_TOKENS => {}
                _ => match stage {
                    Stage::Header if has_channel => {
                        channel.extend_from_slice(&self.piece_bytes(token)?);
                    }
                    Stage::Direct | Stage::Final => {
                        last_final = Some(index);
                        held.extend_from_slice(&self.piece_bytes(token)?);
                        let taken = match core::str::from_utf8(&held) {
                            Ok(text) => text.len(),
                            Err(error) => error.valid_up_to(),
                        };
                        let text = core::str::from_utf8(held.get(..taken)?).ok()?;
                        deltas[index].push_str(text);
                        held.drain(..taken);
                    }
                    Stage::Header | Stage::Hidden => {}
                },
            }
        }
        if !held.is_empty() {
            deltas
                .get_mut(last_final?)?
                .push_str(&String::from_utf8_lossy(&held));
        }
        Some(deltas)
    }
}

/// One visible GPT Chat stream event after Harmony header filtering.
pub enum StreamVisible {
    Skip,
    Reasoning(String),
    Content(String),
}

/// Incremental channel decoder for one generated GPT Harmony stream.
pub struct FinalStreamDecoder {
    stage: StreamStage,
    has_channel: bool,
    channel: Vec<u8>,
    held: Vec<u8>,
}

#[derive(Clone, Copy)]
enum StreamStage {
    Direct,
    Header,
    Reasoning,
    Final,
}

impl FinalStreamDecoder {
    pub fn new() -> Self {
        Self {
            stage: StreamStage::Direct,
            has_channel: false,
            channel: Vec::new(),
            held: Vec::new(),
        }
    }

    /// Accepts one generated ID and returns the own Chat SSE visible event.
    pub fn push(&mut self, tokenizer: &OfficialTokenizer, token: usize) -> Option<StreamVisible> {
        match token {
            200_006 | 200_007 => {
                self.stage = StreamStage::Header;
                self.has_channel = false;
                self.channel.clear();
            }
            200_005 => {
                self.stage = StreamStage::Header;
                self.has_channel = true;
                self.channel.clear();
            }
            200_008 => {
                self.stage = if !self.has_channel || self.channel.as_slice() == b"final" {
                    StreamStage::Final
                } else {
                    StreamStage::Reasoning
                };
                self.has_channel = false;
                self.channel.clear();
                return Some(match self.stage {
                    StreamStage::Final => StreamVisible::Content(String::new()),
                    StreamStage::Reasoning => StreamVisible::Reasoning(String::new()),
                    _ => StreamVisible::Skip,
                });
            }
            token if token >= ORDINARY_TOKENS => {}
            _ => match self.stage {
                StreamStage::Header if self.has_channel => {
                    self.channel.extend_from_slice(&tokenizer.piece_bytes(token)?);
                }
                StreamStage::Direct | StreamStage::Final | StreamStage::Reasoning => {
                    self.held.extend_from_slice(&tokenizer.piece_bytes(token)?);
                    let taken = match core::str::from_utf8(&self.held) {
                        Ok(text) => text.len(),
                        Err(error) => error.valid_up_to(),
                    };
                    let text = core::str::from_utf8(self.held.get(..taken)?).ok()?.to_string();
                    self.held.drain(..taken);
                    return Some(if matches!(self.stage, StreamStage::Reasoning) {
                        StreamVisible::Reasoning(text)
                    } else {
                        StreamVisible::Content(text)
                    });
                }
                StreamStage::Header => {}
            },
        }
        Some(StreamVisible::Skip)
    }

    /// Flushes any partial UTF-8 bytes after the backend has stopped.
    pub fn finish(&mut self) -> Option<StreamVisible> {
        if self.held.is_empty() {
            return None;
        }
        let text = String::from_utf8_lossy(&self.held).into_owned();
        self.held.clear();
        Some(if matches!(self.stage, StreamStage::Reasoning) {
            StreamVisible::Reasoning(text)
        } else {
            StreamVisible::Content(text)
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenizerFile {
    version: String,
    truncation: Option<serde_json::Value>,
    padding: Option<serde_json::Value>,
    added_tokens: Vec<AddedToken>,
    normalizer: Option<serde_json::Value>,
    pre_tokenizer: PreTokenizer,
    post_processor: ByteLevel,
    decoder: ByteLevel,
    model: BpeModel,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddedToken {
    id: usize,
    content: String,
    single_word: bool,
    lstrip: bool,
    rstrip: bool,
    normalized: bool,
    special: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreTokenizer {
    #[serde(rename = "type")]
    kind: String,
    pretokenizers: Vec<PreTokenizerPart>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreTokenizerPart {
    #[serde(rename = "type")]
    kind: String,
    pattern: Option<RegexPattern>,
    behavior: Option<String>,
    invert: Option<bool>,
    add_prefix_space: Option<bool>,
    trim_offsets: Option<bool>,
    use_regex: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegexPattern {
    #[serde(rename = "Regex")]
    regex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ByteLevel {
    #[serde(rename = "type")]
    kind: String,
    add_prefix_space: bool,
    trim_offsets: bool,
    use_regex: bool,
}

impl ByteLevel {
    fn matches_byte_level(
        &self,
        prefix: bool,
        trim: bool,
        regex: bool,
    ) -> bool {
        self.kind == "ByteLevel"
            && self.add_prefix_space == prefix
            && self.trim_offsets == trim
            && self.use_regex == regex
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BpeModel {
    #[serde(rename = "type")]
    kind: String,
    dropout: Option<f32>,
    unk_token: Option<String>,
    continuing_subword_prefix: Option<String>,
    end_of_word_suffix: Option<String>,
    fuse_unk: bool,
    byte_fallback: bool,
    ignore_merges: bool,
    vocab: UniqueMap<usize>,
    merges: Vec<[String; 2]>,
}

struct UniqueMap<T>(BTreeMap<String, T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for UniqueMap<T> {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        struct UniqueVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for UniqueVisitor<T> {
            type Value = UniqueMap<T>;

            fn expecting(
                &self,
                formatter: &mut fmt::Formatter<'_>,
            ) -> fmt::Result {
                formatter.write_str("an object with unique keys")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, T>()? {
                    if values.contains_key(&key) {
                        return Err(A::Error::custom("duplicate key"));
                    }
                    values.insert(key, value);
                }
                Ok(UniqueMap(values))
            }
        }
        deserializer.deserialize_map(UniqueVisitor(PhantomData))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    /// Reference IDs come from the released tokenizer.json loaded by
    /// Hugging Face `tokenizers` 0.22.1, with `add_special_tokens=false`.
    #[test]
    fn published_byte_bpe_matches_independent_reference_ids() {
        let Ok(directory) = std::env::var("GPT_OSS_CHECKPOINT_DIR") else {
            return;
        };
        let bytes = std::fs::read(
            std::path::Path::new(&directory).join(TOKENIZER_FILE),
        )
        .unwrap();
        let tokenizer = OfficialTokenizer::from_bytes(&bytes).unwrap();
        for (text, expected) in [
            ("Hello, world!", vec![13225, 11, 2375, 0]),
            ("  Hello  world", vec![220, 32949, 220, 2375]),
            ("Hello\nworld", vec![13225, 198, 24169]),
            (
                "한글과 English 123",
                vec![3748, 20442, 8562, 7725, 220, 7633],
            ),
            ("你好，世界", vec![177519, 979, 28428]),
            ("naïve café", vec![1503, 9954, 737, 30469]),
            ("   x", vec![256, 1215]),
            ("\t  word", vec![7758, 2195]),
            (
                "<|start|>user<|message|>Hello<|end|><|start|>assistant",
                vec![200006, 1428, 200008, 13225, 200007, 200006, 173781],
            ),
            ("a😊b", vec![64, 102630, 65]),
        ] {
            assert_eq!(tokenizer.encode(text), Some(expected), "{text:?}");
        }
        assert!(OfficialTokenizer::is_stop(200_002));
        assert!(OfficialTokenizer::is_stop(199_999));
        assert!(OfficialTokenizer::is_stop(200_012));
    }

    #[test]
    fn duplicate_vocabulary_keys_are_rejected() {
        let json = br#"{"x":1,"x":2}"#;
        assert!(serde_json::from_slice::<UniqueMap<usize>>(json).is_err());
    }
}
