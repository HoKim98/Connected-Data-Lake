//! Qwen3 byte-level BPE encoding and token decoding over a model directory.

use std::io::Write;

use clap::Args;
use dynmodel::{
    bpe, consts::QWEN_SMALL_VOCABULARY, merges::Merges, pretoken::Pieces,
    unicode::Categories, vocabulary::Vocabulary,
};
use wasm_direct_core::{error::ErrorKind, result::Result};
use wasm_direct_example_tensor_guest::consts::{
    CATEGORIES, MERGES, VOCABULARY,
};

use crate::checkpoint::Model;

/// Options of the decoding command.
#[derive(Clone, Debug, Args)]
pub struct Decode {
    #[command(flatten)]
    model: Model,
    /// Token ids to decode.
    #[arg(required = true)]
    tokens: Vec<usize>,
}

impl Decode {
    /// Writes the raw bytes of every token, incomplete UTF-8 included.
    pub fn run(&self, output: &mut dyn Write) -> Result<()> {
        let document =
            std::fs::read_to_string(self.model.directory.join(VOCABULARY))?;
        let vocabulary =
            Vocabulary::new(&document, vec![None; QWEN_SMALL_VOCABULARY])
                .ok_or(ErrorKind::InvalidData)?;
        let mut scratch = vec![u8::MIN; document.len()];
        for &token in &self.tokens {
            let piece = vocabulary.get(token).ok_or(ErrorKind::InvalidData)?;
            output.write_all(
                piece
                    .decode_into(&mut scratch)
                    .ok_or(ErrorKind::InvalidData)?,
            )?;
        }
        Ok(())
    }
}

/// Options of the encoding command.
#[derive(Clone, Debug, Args)]
pub struct Encode {
    #[command(flatten)]
    model: Model,
    /// Splits each argument by the Qwen3 pre-tokenization rules first; each
    /// argument is one piece otherwise.
    #[arg(long)]
    text: bool,
    /// Pieces, or ordinary text with `--text`.
    #[arg(required = true)]
    inputs: Vec<String>,
}

impl Encode {
    /// Writes the token ids of every piece.
    pub fn run(&self, output: &mut dyn Write) -> Result<()> {
        let directory = &self.model.directory;
        let categories_text =
            std::fs::read_to_string(directory.join(CATEGORIES))?;
        let categories = Categories::new(
            &categories_text,
            vec![None; categories_text.lines().count()],
        )
        .ok_or(ErrorKind::InvalidData)?;
        let pieces: Vec<&str> = if self.text {
            self.inputs
                .iter()
                .flat_map(|text| {
                    Pieces::new(text, |value| categories.classify(value))
                })
                .collect()
        } else {
            self.inputs.iter().map(String::as_str).collect()
        };
        let document = std::fs::read_to_string(directory.join(VOCABULARY))?;
        let vocabulary =
            Vocabulary::new(&document, vec![None; QWEN_SMALL_VOCABULARY])
                .ok_or(ErrorKind::InvalidData)?;
        let vocabulary = vocabulary
            .index(vec![None; vocabulary.len()])
            .ok_or(ErrorKind::InvalidData)?;
        let merges_text = std::fs::read_to_string(directory.join(MERGES))?;
        let merges = Merges::new(&merges_text)
            .and_then(|merges| {
                merges.index(vec![None; merges_text.lines().count()])
            })
            .ok_or(ErrorKind::InvalidData)?;
        for piece in pieces {
            let mut workspace = vec![None; piece.len()];
            let spans =
                bpe::merge(piece.as_bytes(), &mut workspace, |left, right| {
                    merges.rank(left, right)
                })
                .ok_or(ErrorKind::InvalidData)?;
            for span in spans {
                let span = span.as_ref().ok_or(ErrorKind::InvalidData)?;
                let id = piece
                    .as_bytes()
                    .get(span.clone())
                    .and_then(|bytes| vocabulary.find(bytes))
                    .ok_or(ErrorKind::InvalidData)?;
                output.write_all(
                    &u64::try_from(id)
                        .map_err(|_| ErrorKind::InvalidData)?
                        .to_le_bytes(),
                )?;
            }
        }
        Ok(())
    }
}
