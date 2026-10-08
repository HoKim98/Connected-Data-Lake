//! Tokenizers from a Hugging Face `tokenizer.json`: added tokens,
//! normalizers, pre-tokenizers, the BPE, WordPiece and Unigram models, post
//! processors and decoders, each read from the file's own configuration.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use serde_json::Value;
use wasm_direct_core::primitive::ShortPrimitive;

use crate::{
    consts::tokenizer::GPT2_SPLIT,
    regex::Regex,
    unicode::{Form, Unicode},
};

/// One entry of `added_tokens`.
#[derive(Clone, Debug)]
pub struct Added {
    pub id: u32,
    pub content: String,
    pub special: bool,
    lstrip: bool,
    rstrip: bool,
    single_word: bool,
}

/// One `normalizer` entry.
enum Normalizer {
    Unicode(Form),
    Lowercase,
    Strip {
        left: bool,
        right: bool,
    },
    StripAccents,
    Replace {
        pattern: Pattern,
        content: String,
    },
    Prepend(String),
    Clean {
        text: bool,
        chinese: bool,
        accents: bool,
        lowercase: bool,
    },
    Sequence(Vec<Normalizer>),
}

/// The pattern of a `Split` or `Replace`: literal text or a regex.
enum Pattern {
    Text(String),
    Regex(Box<Regex>),
}

/// Where a split places the matched text.
#[derive(Copy, Clone)]
enum Behavior {
    Removed,
    Isolated,
    MergedWithPrevious,
    MergedWithNext,
    Contiguous,
}

/// One `pre_tokenizer` entry.
enum Pre {
    Split {
        pattern: Pattern,
        behavior: Behavior,
        invert: bool,
    },
    ByteLevel {
        prefix: bool,
        split: Option<Box<Regex>>,
    },
    Metaspace {
        replacement: char,
        prepend: Prepend,
        split: bool,
    },
    Whitespace,
    WhitespaceSplit,
    Punctuation(Behavior),
    Digits {
        individual: bool,
    },
    Bert,
    Sequence(Vec<Pre>),
}

/// When a `Metaspace` prepends its replacement character.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Prepend {
    Always,
    First,
    Never,
}

/// The tokenization model.
enum Model {
    Bpe {
        merges: BTreeMap<(u32, u32), (u32, u32)>,
        unk: Option<u32>,
        prefix: String,
        suffix: String,
        fallback: bool,
        ignore: bool,
    },
    WordPiece {
        unk: Option<u32>,
        prefix: String,
        longest: usize,
    },
    Unigram {
        scores: Vec<f64>,
        unk: Option<u32>,
        fallback: bool,
        longest: usize,
    },
}

/// One `post_processor` entry.
enum Post {
    Template {
        single: Vec<Slot>,
        specials: BTreeMap<String, Vec<u32>>,
    },
    Wrap {
        first: u32,
        last: u32,
    },
    Sequence(Vec<Post>),
}

/// One piece of a `TemplateProcessing` template.
enum Slot {
    Special(String),
    Sequence,
}

/// One `decoder` entry.
enum Decoder {
    ByteLevel,
    Metaspace {
        replacement: char,
        prepend: Prepend,
    },
    Replace {
        pattern: String,
        content: String,
    },
    ByteFallback,
    Fuse,
    Strip {
        content: char,
        start: usize,
        stop: usize,
    },
    WordPiece {
        prefix: String,
    },
    Sequence(Vec<Decoder>),
}

/// A tokenizer read from `tokenizer.json`.
pub struct Tokenizer {
    vocab: BTreeMap<String, u32>,
    pieces: Vec<String>,
    added: Vec<Added>,
    starts: BTreeMap<char, Vec<usize>>,
    normalizer: Option<Normalizer>,
    pre: Option<Pre>,
    model: Model,
    post: Option<Post>,
    decoder: Option<Decoder>,
    bytes: [char; 256],
    unbytes: BTreeMap<char, u8>,
}

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(String::from)
}

fn flag(value: &Value, key: &str, default: bool) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn pattern(value: &Value) -> Result<Pattern, String> {
    let pattern = value
        .get("pattern")
        .ok_or_else(|| String::from("a pattern is missing"))?;
    if let Some(literal) = pattern.get("String").and_then(Value::as_str) {
        return Ok(Pattern::Text(String::from(literal)));
    }
    if let Some(expression) = pattern.get("Regex").and_then(Value::as_str) {
        return Ok(Pattern::Regex(Box::new(Regex::new(expression)?)));
    }
    Err(String::from("unsupported pattern"))
}

fn behavior(value: &Value) -> Behavior {
    match value.get("behavior").and_then(Value::as_str) {
        Some("Removed") => Behavior::Removed,
        Some("MergedWithPrevious") => Behavior::MergedWithPrevious,
        Some("MergedWithNext") => Behavior::MergedWithNext,
        Some("Contiguous") => Behavior::Contiguous,
        _ => Behavior::Isolated,
    }
}

fn prepend(value: &Value) -> Prepend {
    match value.get("prepend_scheme").and_then(Value::as_str) {
        Some("always") => Prepend::Always,
        Some("first") => Prepend::First,
        Some("never") => Prepend::Never,
        _ if flag(value, "add_prefix_space", true) => Prepend::Always,
        _ => Prepend::Never,
    }
}

fn replacement(value: &Value) -> char {
    value
        .get("replacement")
        .and_then(Value::as_str)
        .and_then(|text| text.chars().next())
        .unwrap_or('\u{2581}')
}

/// The GPT-2 byte alphabet: printable bytes stand for themselves, the rest
/// take the code points from 256 on.
fn byte_alphabet() -> [char; 256] {
    let mut table = ['\0'; 256];
    let mut extra = 0u32;
    for byte in 0..=255u8 {
        let point = u32::from(byte);
        let printable = (0x21..=0x7e).contains(&point)
            || (0xa1..=0xac).contains(&point)
            || (0xae..=0xff).contains(&point);
        table[usize::from(byte)] = if printable {
            char::from(byte)
        } else {
            extra += 1;
            char::from_u32(255 + extra).unwrap_or('\0')
        };
    }
    table
}

fn normalizer(value: &Value) -> Result<Option<Normalizer>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    Ok(Some(match kind {
        "NFC" => Normalizer::Unicode(Form::Nfc),
        "NFD" => Normalizer::Unicode(Form::Nfd),
        "NFKC" => Normalizer::Unicode(Form::Nfkc),
        "NFKD" => Normalizer::Unicode(Form::Nfkd),
        "Lowercase" => Normalizer::Lowercase,
        "Strip" => Normalizer::Strip {
            left: flag(value, "strip_left", true),
            right: flag(value, "strip_right", true),
        },
        "StripAccents" => Normalizer::StripAccents,
        "Replace" => Normalizer::Replace {
            pattern: pattern(value)?,
            content: text(value, "content").unwrap_or_default(),
        },
        "Prepend" => {
            Normalizer::Prepend(text(value, "prepend").unwrap_or_default())
        }
        "BertNormalizer" => Normalizer::Clean {
            text: flag(value, "clean_text", true),
            chinese: flag(value, "handle_chinese_chars", true),
            accents: value
                .get("strip_accents")
                .and_then(Value::as_bool)
                .unwrap_or(flag(value, "lowercase", true)),
            lowercase: flag(value, "lowercase", true),
        },
        "Sequence" => Normalizer::Sequence(
            value
                .get("normalizers")
                .and_then(Value::as_array)
                .map(|items| {
                    items.iter().map(normalizer).collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default()
                .into_iter()
                .flatten()
                .collect(),
        ),
        _ => return Err(format!("unsupported normalizer {kind}")),
    }))
}

fn pre(value: &Value) -> Result<Option<Pre>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    Ok(Some(match kind {
        "Split" => Pre::Split {
            pattern: pattern(value)?,
            behavior: behavior(value),
            invert: flag(value, "invert", false),
        },
        "ByteLevel" => Pre::ByteLevel {
            prefix: flag(value, "add_prefix_space", false),
            split: if flag(value, "use_regex", true) {
                Some(Box::new(Regex::new(GPT2_SPLIT)?))
            } else {
                None
            },
        },
        "Metaspace" => Pre::Metaspace {
            replacement: replacement(value),
            prepend: prepend(value),
            split: flag(value, "split", true),
        },
        "Whitespace" => Pre::Whitespace,
        "WhitespaceSplit" => Pre::WhitespaceSplit,
        "Punctuation" => Pre::Punctuation(behavior(value)),
        "Digits" => Pre::Digits {
            individual: flag(value, "individual_digits", false),
        },
        "BertPreTokenizer" => Pre::Bert,
        "Sequence" => Pre::Sequence(
            value
                .get("pretokenizers")
                .and_then(Value::as_array)
                .map(|items| {
                    items.iter().map(pre).collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default()
                .into_iter()
                .flatten()
                .collect(),
        ),
        _ => return Err(format!("unsupported pre-tokenizer {kind}")),
    }))
}

fn post(
    value: &Value,
    vocab: &BTreeMap<String, u32>,
) -> Result<Option<Post>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    let pair = |key: &str| -> Option<u32> {
        let entry = value.get(key)?.as_array()?;
        entry
            .get(1)
            .and_then(Value::as_u64)
            .and_then(|id| u32::try_from(id).ok())
            .or_else(|| {
                entry
                    .first()
                    .and_then(Value::as_str)
                    .and_then(|piece| vocab.get(piece).copied())
            })
    };
    Ok(Some(match kind {
        "TemplateProcessing" => {
            let mut single = Vec::new();
            for item in value
                .get("single")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(special) = item.get("SpecialToken") {
                    single.push(Slot::Special(
                        text(special, "id").unwrap_or_default(),
                    ));
                } else if item.get("Sequence").is_some() {
                    single.push(Slot::Sequence);
                }
            }
            let mut specials = BTreeMap::new();
            if let Some(map) =
                value.get("special_tokens").and_then(Value::as_object)
            {
                for (name, entry) in map {
                    let ids = entry
                        .get("ids")
                        .and_then(Value::as_array)
                        .map(|ids| {
                            ids.iter()
                                .filter_map(Value::as_u64)
                                .filter_map(|id| u32::try_from(id).ok())
                                .collect()
                        })
                        .unwrap_or_default();
                    specials.insert(name.clone(), ids);
                }
            }
            Post::Template { single, specials }
        }
        "RobertaProcessing" | "BertProcessing" => Post::Wrap {
            first: pair("cls")
                .ok_or_else(|| String::from("cls token missing"))?,
            last: pair("sep")
                .ok_or_else(|| String::from("sep token missing"))?,
        },
        "ByteLevel" => Post::Sequence(Vec::new()),
        "Sequence" => Post::Sequence(
            value
                .get("processors")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .map(|item| post(item, vocab))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default()
                .into_iter()
                .flatten()
                .collect(),
        ),
        _ => return Err(format!("unsupported post-processor {kind}")),
    }))
}

fn decoder(value: &Value) -> Result<Option<Decoder>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    Ok(Some(match kind {
        "ByteLevel" => Decoder::ByteLevel,
        "Metaspace" => Decoder::Metaspace {
            replacement: replacement(value),
            prepend: prepend(value),
        },
        "Replace" => {
            let literal = value
                .get("pattern")
                .and_then(|pattern| pattern.get("String"))
                .and_then(Value::as_str);
            Decoder::Replace {
                pattern: String::from(literal.ok_or_else(|| {
                    String::from("unsupported replace decoder")
                })?),
                content: text(value, "content").unwrap_or_default(),
            }
        }
        "ByteFallback" => Decoder::ByteFallback,
        "Fuse" => Decoder::Fuse,
        "Strip" => Decoder::Strip {
            content: text(value, "content")
                .and_then(|content| content.chars().next())
                .unwrap_or(' '),
            start: value
                .get("start")
                .and_then(Value::as_u64)
                .map_or(0, |count| usize::try_from(count).unwrap_or(0)),
            stop: value
                .get("stop")
                .and_then(Value::as_u64)
                .map_or(0, |count| usize::try_from(count).unwrap_or(0)),
        },
        "WordPiece" => Decoder::WordPiece {
            prefix: text(value, "prefix").unwrap_or_else(|| String::from("##")),
        },
        "Sequence" => Decoder::Sequence(
            value
                .get("decoders")
                .and_then(Value::as_array)
                .map(|items| {
                    items.iter().map(decoder).collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default()
                .into_iter()
                .flatten()
                .collect(),
        ),
        _ => return Err(format!("unsupported decoder {kind}")),
    }))
}

fn chinese(c: char) -> bool {
    matches!(u32::from(c), 0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0x20000..=0x2A6DF | 0x2A700..=0x2B73F | 0x2B740..=0x2B81F
        | 0x2B820..=0x2CEAF | 0xF900..=0xFAFF | 0x2F800..=0x2FA1F)
}

fn punctuation(unicode: &Unicode, c: char) -> bool {
    c.is_ascii_punctuation() || unicode.category(c)[0] == b'P'
}

/// Splits one piece around the spans `spans` (char ranges) as `behavior` says.
fn split_spans(
    piece: &[char],
    spans: &[(usize, usize)],
    behavior: Behavior,
    out: &mut Vec<String>,
) {
    let mut cuts: Vec<(usize, usize, bool)> = Vec::new();
    let mut at = 0usize;
    for (begin, end) in spans {
        if *begin > at {
            cuts.push((at, *begin, false));
        }
        cuts.push((*begin, *end, true));
        at = *end;
    }
    if at < piece.len() {
        cuts.push((at, piece.len(), false));
    }
    let collect = |range: (usize, usize)| -> String {
        piece[range.0..range.1].iter().collect()
    };
    match behavior {
        Behavior::Removed => out.extend(
            cuts.iter()
                .filter(|cut| !cut.2)
                .map(|cut| collect((cut.0, cut.1))),
        ),
        Behavior::Isolated => {
            out.extend(cuts.iter().map(|cut| collect((cut.0, cut.1))))
        }
        Behavior::Contiguous => {
            let mut merged: Vec<(usize, usize, bool)> = Vec::new();
            for cut in cuts {
                match merged.last_mut() {
                    Some(last) if last.2 && cut.2 => last.1 = cut.1,
                    _ => merged.push(cut),
                }
            }
            out.extend(merged.iter().map(|cut| collect((cut.0, cut.1))));
        }
        Behavior::MergedWithPrevious => {
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for cut in cuts {
                match merged.last_mut() {
                    Some(last) if cut.2 => last.1 = cut.1,
                    _ => merged.push((cut.0, cut.1)),
                }
            }
            out.extend(merged.into_iter().map(collect));
        }
        Behavior::MergedWithNext => {
            let mut merged: Vec<(usize, usize)> = Vec::new();
            let mut pending: Option<usize> = None;
            for cut in cuts {
                if cut.2 {
                    pending.get_or_insert(cut.0);
                    continue;
                }
                merged.push((pending.take().unwrap_or(cut.0), cut.1));
            }
            if let Some(start) = pending {
                merged.push((start, piece.len()));
            }
            out.extend(merged.into_iter().map(collect));
        }
    }
}

impl Tokenizer {
    /// Reads `tokenizer.json`.
    pub fn new(document: &[u8]) -> Result<Self, String> {
        let root: Value = serde_json::from_slice(document)
            .map_err(|error| format!("tokenizer.json: {error}"))?;
        let model = root
            .get("model")
            .ok_or_else(|| String::from("tokenizer.json holds no model"))?;
        let kind = model.get("type").and_then(Value::as_str).unwrap_or(
            if model.get("merges").is_some() {
                "BPE"
            } else {
                ""
            },
        );
        let mut vocab: BTreeMap<String, u32> = BTreeMap::new();
        let mut scores = Vec::new();
        match model.get("vocab") {
            Some(Value::Object(map)) => {
                for (piece, id) in map {
                    if let Some(id) =
                        id.as_u64().and_then(|id| u32::try_from(id).ok())
                    {
                        vocab.insert(piece.clone(), id);
                    }
                }
            }
            Some(Value::Array(entries)) => {
                for (index, entry) in entries.iter().enumerate() {
                    let piece =
                        entry.get(0).and_then(Value::as_str).unwrap_or("");
                    vocab.insert(
                        String::from(piece),
                        u32::try_from(index).unwrap_or(u32::MAX),
                    );
                    scores.push(
                        entry.get(1).and_then(Value::as_f64).unwrap_or(0.0),
                    );
                }
            }
            _ => {
                return Err(String::from("tokenizer.json holds no vocabulary"));
            }
        }
        let mut added = Vec::new();
        for entry in root
            .get("added_tokens")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(id) = entry
                .get("id")
                .and_then(Value::as_u64)
                .and_then(|id| u32::try_from(id).ok())
            else {
                continue;
            };
            let content = text(entry, "content").unwrap_or_default();
            if content.is_empty() {
                continue;
            }
            vocab.entry(content.clone()).or_insert(id);
            added.push(Added {
                id,
                content,
                special: flag(entry, "special", false),
                lstrip: flag(entry, "lstrip", false),
                rstrip: flag(entry, "rstrip", false),
                single_word: flag(entry, "single_word", false),
            });
        }
        let size = vocab
            .values()
            .copied()
            .max()
            .map_or(0, |id| id.to_usize() + 1);
        let mut pieces = vec![String::new(); size];
        for (piece, id) in &vocab {
            pieces[id.to_usize()] = piece.clone();
        }
        let longest = vocab
            .keys()
            .map(|piece| piece.chars().count())
            .max()
            .unwrap_or(1);
        let unk_name = text(model, "unk_token");
        let unk = unk_name.as_ref().and_then(|name| vocab.get(name).copied());
        let model = match kind {
            "BPE" => {
                let mut merges = BTreeMap::new();
                for (rank, entry) in model
                    .get("merges")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    let (left, right) = match entry {
                        Value::String(pair) => match pair.split_once(' ') {
                            Some((left, right)) => {
                                (String::from(left), String::from(right))
                            }
                            None => continue,
                        },
                        Value::Array(pair) => (
                            pair.first()
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            pair.get(1)
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                        ),
                        _ => continue,
                    };
                    let joined = format!("{left}{right}");
                    let prefix = text(model, "continuing_subword_prefix")
                        .unwrap_or_default();
                    let joined_id = vocab.get(&joined).copied().or_else(|| {
                        right.strip_prefix(prefix.as_str()).and_then(|rest| {
                            vocab.get(&format!("{left}{rest}")).copied()
                        })
                    });
                    if let (Some(a), Some(b), Some(merged)) =
                        (vocab.get(&left), vocab.get(&right), joined_id)
                    {
                        merges.entry((*a, *b)).or_insert((
                            u32::try_from(rank).unwrap_or(u32::MAX),
                            merged,
                        ));
                    }
                }
                Model::Bpe {
                    merges,
                    unk,
                    prefix: text(model, "continuing_subword_prefix")
                        .unwrap_or_default(),
                    suffix: text(model, "end_of_word_suffix")
                        .unwrap_or_default(),
                    fallback: flag(model, "byte_fallback", false),
                    ignore: flag(model, "ignore_merges", false),
                }
            }
            "WordPiece" => Model::WordPiece {
                unk,
                prefix: text(model, "continuing_subword_prefix")
                    .unwrap_or_else(|| String::from("##")),
                longest: model
                    .get("max_input_chars_per_word")
                    .and_then(Value::as_u64)
                    .map_or(100, |count| {
                        usize::try_from(count).unwrap_or(usize::MAX)
                    }),
            },
            "Unigram" => Model::Unigram {
                scores,
                unk: model
                    .get("unk_id")
                    .and_then(Value::as_u64)
                    .and_then(|id| u32::try_from(id).ok()),
                fallback: flag(model, "byte_fallback", false),
                longest,
            },
            _ => return Err(format!("unsupported tokenizer model {kind}")),
        };
        let bytes = byte_alphabet();
        let unbytes = bytes
            .iter()
            .enumerate()
            .map(|(byte, c)| (*c, u8::try_from(byte).unwrap_or(0)))
            .collect();
        let mut starts: BTreeMap<char, Vec<usize>> = BTreeMap::new();
        for (index, token) in added.iter().enumerate() {
            if let Some(first) = token.content.chars().next() {
                starts.entry(first).or_default().push(index);
            }
        }
        for list in starts.values_mut() {
            list.sort_by(|a, b| {
                added[*b].content.len().cmp(&added[*a].content.len())
            });
        }
        Ok(Self {
            post: post(
                root.get("post_processor").unwrap_or(&Value::Null),
                &vocab,
            )?,
            vocab,
            pieces,
            added,
            starts,
            normalizer: normalizer(
                root.get("normalizer").unwrap_or(&Value::Null),
            )?,
            pre: pre(root.get("pre_tokenizer").unwrap_or(&Value::Null))?,
            model,
            decoder: decoder(root.get("decoder").unwrap_or(&Value::Null))?,
            bytes,
            unbytes,
        })
    }

    /// The id of a vocabulary or added token spelled `piece`.
    pub fn id(&self, piece: &str) -> Option<u32> {
        self.vocab.get(piece).copied()
    }

    /// Ids the vocabulary holds.
    pub fn size(&self) -> usize {
        self.pieces.len()
    }

    /// Whether `id` is a special added token.
    pub fn special(&self, id: u32) -> bool {
        self.added
            .iter()
            .any(|token| token.special && token.id == id)
    }

    fn normalize(
        &self,
        unicode: &Unicode,
        normalizer: &Normalizer,
        text: String,
    ) -> String {
        match normalizer {
            Normalizer::Unicode(form) => unicode.normalize(&text, *form),
            Normalizer::Lowercase => text.to_lowercase(),
            Normalizer::Strip { left, right } => {
                let mut text = text.as_str();
                if *left {
                    text = text.trim_start();
                }
                if *right {
                    text = text.trim_end();
                }
                String::from(text)
            }
            Normalizer::StripAccents => {
                let decomposed = unicode.normalize(&text, Form::Nfd);
                decomposed
                    .chars()
                    .filter(|c| &unicode.category(*c) != b"Mn")
                    .collect()
            }
            Normalizer::Replace { pattern, content } => match pattern {
                Pattern::Text(literal) => {
                    text.replace(literal.as_str(), content)
                }
                Pattern::Regex(regex) => {
                    let chars: Vec<char> = text.chars().collect();
                    let mut out = String::new();
                    let mut at = 0usize;
                    for (begin, end) in regex.matches(unicode, &chars) {
                        out.extend(&chars[at..begin]);
                        out.push_str(content);
                        at = end;
                    }
                    out.extend(&chars[at..]);
                    out
                }
            },
            Normalizer::Prepend(prefix) => {
                if text.is_empty() {
                    text
                } else {
                    format!("{prefix}{text}")
                }
            }
            Normalizer::Clean {
                text: clean,
                chinese: wide,
                accents,
                lowercase,
            } => {
                let mut out = String::with_capacity(text.len());
                for c in text.chars() {
                    if *clean
                        && (c == '\0'
                            || c == '\u{fffd}'
                            || (c.is_control()
                                && !matches!(c, '\t' | '\n' | '\r')))
                    {
                        continue;
                    }
                    if *clean && c.is_whitespace() {
                        out.push(' ');
                    } else if *wide && chinese(c) {
                        out.push(' ');
                        out.push(c);
                        out.push(' ');
                    } else {
                        out.push(c);
                    }
                }
                if *accents {
                    out =
                        self.normalize(unicode, &Normalizer::StripAccents, out);
                }
                if *lowercase {
                    out = out.to_lowercase();
                }
                out
            }
            Normalizer::Sequence(items) => items
                .iter()
                .fold(text, |text, item| self.normalize(unicode, item, text)),
        }
    }

    fn pre_split(
        &self,
        unicode: &Unicode,
        pre: &Pre,
        pieces: Vec<String>,
        first: bool,
    ) -> Vec<String> {
        let mut out = Vec::with_capacity(pieces.len());
        for (index, piece) in pieces.into_iter().enumerate() {
            let chars: Vec<char> = piece.chars().collect();
            match pre {
                Pre::Split {
                    pattern,
                    behavior,
                    invert,
                } => {
                    let spans = match pattern {
                        Pattern::Regex(regex) => regex.matches(unicode, &chars),
                        Pattern::Text(literal) => {
                            Regex::literal(literal).matches(unicode, &chars)
                        }
                    };
                    let spans = if *invert {
                        let mut gaps = Vec::new();
                        let mut at = 0usize;
                        for (begin, end) in spans {
                            if begin > at {
                                gaps.push((at, begin));
                            }
                            at = end;
                        }
                        if at < chars.len() {
                            gaps.push((at, chars.len()));
                        }
                        gaps
                    } else {
                        spans
                    };
                    split_spans(&chars, &spans, *behavior, &mut out);
                }
                Pre::ByteLevel { prefix, split } => {
                    let piece = if *prefix && !piece.starts_with(' ') {
                        format!(" {piece}")
                    } else {
                        piece
                    };
                    let parts = match split {
                        Some(regex) => {
                            let chars: Vec<char> = piece.chars().collect();
                            let mut parts = Vec::new();
                            split_spans(
                                &chars,
                                &regex.matches(unicode, &chars),
                                Behavior::Isolated,
                                &mut parts,
                            );
                            parts
                        }
                        None => vec![piece],
                    };
                    for part in parts {
                        out.push(
                            part.bytes()
                                .map(|byte| self.bytes[usize::from(byte)])
                                .collect(),
                        );
                    }
                }
                Pre::Metaspace {
                    replacement,
                    prepend,
                    split,
                } => {
                    let mut replaced: String = piece
                        .chars()
                        .map(|c| if c == ' ' { *replacement } else { c })
                        .collect();
                    let add = match prepend {
                        Prepend::Always => true,
                        Prepend::First => first && index == 0,
                        Prepend::Never => false,
                    };
                    if add && !replaced.starts_with(*replacement) {
                        replaced.insert(0, *replacement);
                    }
                    if *split {
                        let chars: Vec<char> = replaced.chars().collect();
                        let spans: Vec<(usize, usize)> = chars
                            .iter()
                            .enumerate()
                            .filter(|(_, c)| **c == *replacement)
                            .map(|(at, _)| (at, at + 1))
                            .collect();
                        split_spans(
                            &chars,
                            &spans,
                            Behavior::MergedWithNext,
                            &mut out,
                        );
                    } else {
                        out.push(replaced);
                    }
                }
                Pre::Whitespace => {
                    let mut current = String::new();
                    let mut class = 0u8;
                    for c in chars {
                        let next = if c.is_whitespace() {
                            0
                        } else if c.is_alphanumeric() || c == '_' {
                            1
                        } else {
                            2
                        };
                        if next != class && !current.is_empty() {
                            out.push(core::mem::take(&mut current));
                        }
                        class = next;
                        if next != 0 {
                            current.push(c);
                        }
                    }
                    if !current.is_empty() {
                        out.push(current);
                    }
                }
                Pre::WhitespaceSplit => {
                    out.extend(piece.split_whitespace().map(String::from))
                }
                Pre::Punctuation(behavior) => {
                    let spans: Vec<(usize, usize)> = chars
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| punctuation(unicode, **c))
                        .map(|(at, _)| (at, at + 1))
                        .collect();
                    split_spans(&chars, &spans, *behavior, &mut out);
                }
                Pre::Digits { individual } => {
                    let spans: Vec<(usize, usize)> = if *individual {
                        chars
                            .iter()
                            .enumerate()
                            .filter(|(_, c)| c.is_ascii_digit())
                            .map(|(at, _)| (at, at + 1))
                            .collect()
                    } else {
                        let mut spans: Vec<(usize, usize)> = Vec::new();
                        for (at, c) in chars.iter().enumerate() {
                            if c.is_ascii_digit() {
                                match spans.last_mut() {
                                    Some(last) if last.1 == at => {
                                        last.1 = at + 1
                                    }
                                    _ => spans.push((at, at + 1)),
                                }
                            }
                        }
                        spans
                    };
                    split_spans(&chars, &spans, Behavior::Isolated, &mut out);
                }
                Pre::Bert => {
                    for word in piece.split_whitespace() {
                        let chars: Vec<char> = word.chars().collect();
                        let spans: Vec<(usize, usize)> = chars
                            .iter()
                            .enumerate()
                            .filter(|(_, c)| punctuation(unicode, **c))
                            .map(|(at, _)| (at, at + 1))
                            .collect();
                        split_spans(
                            &chars,
                            &spans,
                            Behavior::Isolated,
                            &mut out,
                        );
                    }
                }
                Pre::Sequence(items) => {
                    let mut parts = vec![piece];
                    for item in items {
                        parts = self.pre_split(
                            unicode,
                            item,
                            parts,
                            first && index == 0,
                        );
                    }
                    out.extend(parts);
                }
            }
        }
        out.retain(|piece| !piece.is_empty());
        out
    }

    fn fallback(&self, c: char, out: &mut Vec<u32>) -> bool {
        let mut buffer = [0u8; 4];
        let ids: Option<Vec<u32>> = c
            .encode_utf8(&mut buffer)
            .bytes()
            .map(|byte| self.vocab.get(&format!("<0x{byte:02X}>")).copied())
            .collect();
        match ids {
            Some(ids) => {
                out.extend(ids);
                true
            }
            None => false,
        }
    }

    fn model(&self, piece: &str, out: &mut Vec<u32>) {
        match &self.model {
            Model::Bpe {
                merges,
                unk,
                prefix,
                suffix,
                fallback,
                ignore,
            } => {
                if *ignore && let Some(id) = self.vocab.get(piece) {
                    out.push(*id);
                    return;
                }
                let chars: Vec<char> = piece.chars().collect();
                let mut symbols: Vec<u32> = Vec::with_capacity(chars.len());
                for (index, c) in chars.iter().enumerate() {
                    let mut name = String::new();
                    if index > 0 {
                        name.push_str(prefix);
                    }
                    name.push(*c);
                    if index + 1 == chars.len() {
                        name.push_str(suffix);
                    }
                    match self.vocab.get(&name) {
                        Some(id) => symbols.push(*id),
                        None => {
                            if !(*fallback && self.fallback(*c, &mut symbols))
                                && let Some(unk) = unk
                            {
                                symbols.push(*unk);
                            }
                        }
                    }
                }
                loop {
                    let mut best: Option<(usize, u32, u32)> = None;
                    for index in 0..symbols.len().saturating_sub(1) {
                        if let Some((rank, merged)) =
                            merges.get(&(symbols[index], symbols[index + 1]))
                            && best.is_none_or(|(_, top, _)| *rank < top)
                        {
                            best = Some((index, *rank, *merged));
                        }
                    }
                    let Some((index, _, merged)) = best else {
                        break;
                    };
                    symbols[index] = merged;
                    symbols.remove(index + 1);
                }
                out.extend(symbols);
            }
            Model::WordPiece {
                unk,
                prefix,
                longest,
            } => {
                let chars: Vec<char> = piece.chars().collect();
                if chars.len() > *longest {
                    out.extend(unk);
                    return;
                }
                let mut found = Vec::new();
                let mut start = 0usize;
                while start < chars.len() {
                    let mut end = chars.len();
                    let mut hit = None;
                    while end > start {
                        let mut name: String =
                            chars[start..end].iter().collect();
                        if start > 0 {
                            name.insert_str(0, prefix);
                        }
                        if let Some(id) = self.vocab.get(&name) {
                            hit = Some(*id);
                            break;
                        }
                        end -= 1;
                    }
                    match hit {
                        Some(id) => {
                            found.push(id);
                            start = end;
                        }
                        None => {
                            out.extend(unk);
                            return;
                        }
                    }
                }
                out.extend(found);
            }
            Model::Unigram {
                scores,
                unk,
                fallback,
                longest,
            } => {
                let chars: Vec<char> = piece.chars().collect();
                let count = chars.len();
                let mut best: Vec<(f64, usize, Option<u32>)> =
                    vec![(f64::NEG_INFINITY, 0, None); count + 1];
                best[0].0 = 0.0;
                for start in 0..count {
                    if best[start].0 == f64::NEG_INFINITY {
                        continue;
                    }
                    let mut matched = false;
                    for end in start + 1..=(start + longest).min(count) {
                        let name: String = chars[start..end].iter().collect();
                        if let Some(id) = self.vocab.get(&name) {
                            matched = matched || end == start + 1;
                            let score = best[start].0
                                + scores
                                    .get(id.to_usize())
                                    .copied()
                                    .unwrap_or(0.0);
                            if score > best[end].0 {
                                best[end] = (score, start, Some(*id));
                            }
                        }
                    }
                    if !matched {
                        let score = best[start].0 - 10.0;
                        if score > best[start + 1].0 {
                            best[start + 1] = (score, start, None);
                        }
                    }
                }
                let mut ids = Vec::new();
                let mut at = count;
                while at > 0 {
                    let (_, start, id) = best[at];
                    match id {
                        Some(id) => ids.push(vec![id]),
                        None => {
                            let mut bytes = Vec::new();
                            if !(*fallback
                                && self.fallback(chars[start], &mut bytes))
                            {
                                bytes.extend(unk);
                            }
                            ids.push(bytes);
                        }
                    }
                    at = start;
                }
                for part in ids.into_iter().rev() {
                    out.extend(part);
                }
            }
        }
    }

    /// Splits `text` around added tokens: `(text, None)` runs and `(_,
    /// Some(id))` tokens.
    fn segments<'t>(&self, text: &'t str) -> Vec<(&'t str, Option<u32>)> {
        let mut out = Vec::new();
        let mut start = 0usize;
        let mut at = 0usize;
        while at < text.len() {
            let c = text[at..].chars().next().unwrap_or('\0');
            let mut hit = None;
            if let Some(candidates) = self.starts.get(&c) {
                for index in candidates {
                    let token = &self.added[*index];
                    if !text[at..].starts_with(token.content.as_str()) {
                        continue;
                    }
                    let end = at + token.content.len();
                    if token.single_word {
                        let before = text[..at]
                            .chars()
                            .next_back()
                            .is_some_and(|c| c.is_alphanumeric());
                        let after = text[end..]
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_alphanumeric());
                        if before || after {
                            continue;
                        }
                    }
                    let mut begin = at;
                    if token.lstrip {
                        begin = text[start..at].trim_end().len() + start;
                    }
                    let mut finish = end;
                    if token.rstrip {
                        finish = text.len() - text[end..].trim_start().len();
                    }
                    hit = Some((begin, finish, token.id));
                    break;
                }
            }
            match hit {
                Some((begin, finish, id)) => {
                    if begin > start {
                        out.push((&text[start..begin], None));
                    }
                    out.push(("", Some(id)));
                    start = finish;
                    at = finish;
                }
                None => at += c.len_utf8(),
            }
        }
        if start < text.len() {
            out.push((&text[start..], None));
        }
        out
    }

    /// The ids of `text`; `special` applies the post-processor (the
    /// beginning and end tokens the tokenizer adds to one sequence).
    pub fn encode(
        &self,
        unicode: &Unicode,
        text: &str,
        special: bool,
    ) -> Vec<u32> {
        let mut ids = Vec::new();
        let mut first = true;
        for (segment, token) in self.segments(text) {
            if let Some(id) = token {
                ids.push(id);
                first = false;
                continue;
            }
            let normalized = match &self.normalizer {
                Some(normalizer) => {
                    self.normalize(unicode, normalizer, String::from(segment))
                }
                None => String::from(segment),
            };
            let pieces = match &self.pre {
                Some(pre) => {
                    self.pre_split(unicode, pre, vec![normalized], first)
                }
                None => vec![normalized],
            };
            for piece in pieces {
                self.model(&piece, &mut ids);
            }
            first = false;
        }
        if special && let Some(post) = &self.post {
            ids = Self::process(post, ids);
        }
        ids
    }

    fn process(post: &Post, ids: Vec<u32>) -> Vec<u32> {
        match post {
            Post::Template { single, specials } => {
                let mut out = Vec::with_capacity(ids.len() + 2);
                for slot in single {
                    match slot {
                        Slot::Special(name) => {
                            out.extend(specials.get(name).into_iter().flatten())
                        }
                        Slot::Sequence => out.extend(&ids),
                    }
                }
                out
            }
            Post::Wrap { first, last } => {
                let mut out = vec![*first];
                out.extend(ids);
                out.push(*last);
                out
            }
            Post::Sequence(items) => {
                items.iter().fold(ids, |ids, item| Self::process(item, ids))
            }
        }
    }

    fn decode_with(
        &self,
        decoder: &Decoder,
        tokens: Vec<Vec<u8>>,
        first: bool,
    ) -> Vec<Vec<u8>> {
        match decoder {
            Decoder::ByteLevel => tokens
                .into_iter()
                .map(|token| {
                    String::from_utf8_lossy(&token)
                        .chars()
                        .map(|c| self.unbytes.get(&c).copied().unwrap_or(b'?'))
                        .collect()
                })
                .collect(),
            Decoder::Metaspace {
                replacement,
                prepend,
            } => tokens
                .into_iter()
                .enumerate()
                .map(|(index, token)| {
                    let mut text: String = String::from_utf8_lossy(&token)
                        .chars()
                        .map(|c| if c == *replacement { ' ' } else { c })
                        .collect();
                    if index == 0
                        && first
                        && *prepend != Prepend::Never
                        && text.starts_with(' ')
                    {
                        text.remove(0);
                    }
                    text.into_bytes()
                })
                .collect(),
            Decoder::Replace { pattern, content } => tokens
                .into_iter()
                .map(|token| {
                    String::from_utf8_lossy(&token)
                        .replace(pattern.as_str(), content)
                        .into_bytes()
                })
                .collect(),
            Decoder::ByteFallback => {
                let mut out: Vec<Vec<u8>> = Vec::new();
                let mut pending: Vec<u8> = Vec::new();
                for token in tokens {
                    let byte = core::str::from_utf8(&token)
                        .ok()
                        .and_then(|text| text.strip_prefix("<0x"))
                        .and_then(|text| text.strip_suffix('>'))
                        .filter(|digits| digits.len() == 2)
                        .and_then(|digits| u8::from_str_radix(digits, 16).ok());
                    match byte {
                        Some(byte) => pending.push(byte),
                        None => {
                            if !pending.is_empty() {
                                out.push(
                                    String::from_utf8_lossy(&core::mem::take(
                                        &mut pending,
                                    ))
                                    .into_owned()
                                    .into_bytes(),
                                );
                            }
                            out.push(token);
                        }
                    }
                }
                if !pending.is_empty() {
                    out.push(pending);
                }
                out
            }
            Decoder::Fuse => vec![tokens.concat()],
            Decoder::Strip {
                content,
                start,
                stop,
            } => tokens
                .into_iter()
                .map(|token| {
                    let text = String::from_utf8_lossy(&token).into_owned();
                    let chars: Vec<char> = text.chars().collect();
                    let begin = chars
                        .iter()
                        .take(*start)
                        .take_while(|c| *c == content)
                        .count();
                    let end = chars.len()
                        - chars
                            .iter()
                            .rev()
                            .take(*stop)
                            .take_while(|c| *c == content)
                            .count();
                    chars[begin..end.max(begin)]
                        .iter()
                        .collect::<String>()
                        .into_bytes()
                })
                .collect(),
            Decoder::WordPiece { prefix } => tokens
                .into_iter()
                .enumerate()
                .map(|(index, token)| {
                    let text = String::from_utf8_lossy(&token).into_owned();
                    match text.strip_prefix(prefix.as_str()) {
                        Some(rest) => String::from(rest).into_bytes(),
                        None if index > 0 || !first => {
                            format!(" {text}").into_bytes()
                        }
                        None => text.into_bytes(),
                    }
                })
                .collect(),
            Decoder::Sequence(items) => {
                items.iter().fold(tokens, |tokens, item| {
                    self.decode_with(item, tokens, first)
                })
            }
        }
    }

    /// The bytes `ids` spell; special tokens are left out when `skip` holds.
    pub fn decode(&self, ids: &[u32], skip: bool) -> Vec<u8> {
        let tokens: Vec<Vec<u8>> = ids
            .iter()
            .filter(|id| !(skip && self.special(**id)))
            .map(|id| {
                self.pieces
                    .get(id.to_usize())
                    .cloned()
                    .unwrap_or_default()
                    .into_bytes()
            })
            .collect();
        match &self.decoder {
            Some(decoder) => self.decode_with(decoder, tokens, true).concat(),
            None => tokens.join(&b' '),
        }
    }

    /// The text of one token as the API reports it (`logprobs` entries).
    pub fn piece(&self, id: u32) -> Vec<u8> {
        self.decode(&[id], false)
    }
}
