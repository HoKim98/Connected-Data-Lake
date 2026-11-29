//! The EDF records an FXB carries: each member is an 8-byte little-endian
//! payload length and one CBOR value, printed here as a tree of paths.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use crate::{
    Fault, Outcome,
    consts::inspect::{SHOWN_CHARACTERS, SHOWN_ELEMENTS},
};

/// One `inspect` run.
#[derive(Clone, Debug, clap::Args)]
pub struct Inspect {
    /// The FXB archive whose EDF members print.
    pub archive: PathBuf,
    /// One member to print; every `.edf` member by default.
    #[arg(long)]
    pub entry: Option<String>,
    /// The tree depth the print reaches.
    #[arg(long, default_value_t = 6)]
    pub depth: usize,
    /// The elements of each array the print reaches.
    #[arg(long, default_value_t = SHOWN_ELEMENTS)]
    pub elements: usize,
}

/// One CBOR data item; a byte string keeps its place and size.
enum Item {
    Unsigned(u64),
    Negative(u64),
    Bytes { offset: usize, size: usize },
    Text(String),
    Array(Vec<Item>),
    Map(Vec<(Item, Item)>),
    Tag(u64, Box<Item>),
    Bool(bool),
    Null,
    Float(f64),
    Simple(u8),
}

impl Item {
    /// The item as one line of text.
    fn text(&self) -> String {
        match self {
            Self::Unsigned(value) => value.to_string(),
            Self::Negative(value) => format!("-{}", u128::from(*value) + 1),
            Self::Bytes { offset, size } => format!("bytes[{size}] @+{offset}"),
            Self::Text(text) => text.clone(),
            Self::Array(items) => format!("array[{}]", items.len()),
            Self::Map(pairs) => format!("map[{}]", pairs.len()),
            Self::Tag(tag, item) => format!("tag {tag} {}", item.text()),
            Self::Bool(value) => value.to_string(),
            Self::Null => "null".to_owned(),
            Self::Float(value) => value.to_string(),
            Self::Simple(value) => format!("simple {value}"),
        }
    }
}

/// A CBOR reader over one payload.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, count: usize) -> Outcome<&[u8]> {
        let end = self.at.saturating_add(count);
        let taken = self.bytes.get(self.at..end).ok_or_else(|| {
            Fault::new(format!("the CBOR payload ends at {}", self.bytes.len()))
        })?;
        self.at = end;
        Ok(taken)
    }

    fn argument(&mut self, low: u8) -> Outcome<u64> {
        let width = match low {
            0..=23 => return Ok(u64::from(low)),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => {
                return Err(Fault::new(format!(
                    "CBOR argument {low} at {} names a definite length",
                    self.at
                )));
            }
        };
        Ok(self
            .take(width)?
            .iter()
            .fold(0, |value, byte| value << 8 | u64::from(*byte)))
    }

    fn count(&mut self, low: u8) -> Outcome<usize> {
        usize::try_from(self.argument(low)?)
            .map_err(|_| Fault::new("a CBOR length fits the address space"))
    }

    fn item(&mut self) -> Outcome<Item> {
        let lead = self.take(1)?[0];
        let (major, low) = (lead >> 5, lead & 31);
        Ok(match major {
            0 => Item::Unsigned(self.argument(low)?),
            1 => Item::Negative(self.argument(low)?),
            2 => {
                let size = self.count(low)?;
                let offset = self.at;
                self.take(size)?;
                Item::Bytes { offset, size }
            }
            3 => {
                let size = self.count(low)?;
                Item::Text(
                    String::from_utf8_lossy(self.take(size)?).into_owned(),
                )
            }
            4 => {
                let size = self.count(low)?;
                Item::Array(
                    (0..size)
                        .map(|_| self.item())
                        .collect::<Outcome<Vec<_>>>()?,
                )
            }
            5 => {
                let size = self.count(low)?;
                Item::Map(
                    (0..size)
                        .map(|_| Ok((self.item()?, self.item()?)))
                        .collect::<Outcome<Vec<_>>>()?,
                )
            }
            6 => Item::Tag(self.argument(low)?, Box::new(self.item()?)),
            _ => match low {
                20 => Item::Bool(false),
                21 => Item::Bool(true),
                22 => Item::Null,
                25 => {
                    let bits = self.take(2)?;
                    Item::Float(half(u16::from_be_bytes([bits[0], bits[1]])))
                }
                26 => {
                    let bits = self.take(4)?;
                    Item::Float(f64::from(f32::from_be_bytes([
                        bits[0], bits[1], bits[2], bits[3],
                    ])))
                }
                27 => {
                    let bits = self.take(8)?;
                    let mut word = [0u8; 8];
                    word.copy_from_slice(bits);
                    Item::Float(f64::from_be_bytes(word))
                }
                24 => Item::Simple(self.take(1)?[0]),
                other => Item::Simple(other),
            },
        })
    }
}

/// An IEEE-754 half as a double.
fn half(bits: u16) -> f64 {
    let sign = if bits >> 15 == 0 { 1.0 } else { -1.0 };
    let exponent = i32::from((bits >> 10) & 0x1f);
    let fraction = f64::from(bits & 0x3ff);
    sign * match exponent {
        0 => fraction * 2f64.powi(-24),
        31 if fraction == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        _ => (1.0 + fraction / 1024.0) * 2f64.powi(exponent - 15),
    }
}

/// Reports `item` under `path` and its children to `depth`, the first
/// `elements` of each array.
fn show(item: &Item, path: &str, depth: usize, limit: usize, elements: usize) {
    if depth > limit {
        return;
    }
    let mut line = item.text();
    if let Some((cut, _)) = line.char_indices().nth(SHOWN_CHARACTERS) {
        line.truncate(cut);
    }
    ::wasm_direct_core::tracing::info!("{path}: {line}");
    match item {
        Item::Map(pairs) => {
            for (key, child) in pairs {
                show(
                    child,
                    &format!("{path}/{}", key.text()),
                    depth + 1,
                    limit,
                    elements,
                );
            }
        }
        Item::Array(items) => {
            for (index, child) in items.iter().take(elements).enumerate() {
                let at = format!("{path}/{index}");
                show(child, &at, depth + 1, limit, elements);
            }
        }
        _ => {}
    }
}

/// The bytes of one archive member, read through `unzip`.
fn member(archive: &Path, name: &str) -> Outcome<Vec<u8>> {
    let output = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg(name)
        .output()
        .map_err(|source| Fault::new(format!("unzip: {source}")))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(Fault::new(format!(
            "{} {name}: {}",
            archive.display(),
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

/// Prints the EDF members of the archive `inspect` names.
pub fn inspect(arguments: &Inspect) -> Outcome<()> {
    let names = match &arguments.entry {
        Some(entry) => vec![entry.clone()],
        None => {
            let listing = Command::new("unzip")
                .arg("-Z1")
                .arg(&arguments.archive)
                .output()
                .map_err(|source| Fault::new(format!("unzip: {source}")))?;
            String::from_utf8_lossy(&listing.stdout)
                .lines()
                .filter(|name| name.ends_with(".edf"))
                .map(str::to_owned)
                .collect()
        }
    };
    for name in names {
        let raw = member(&arguments.archive, &name)?;
        let payload = raw
            .get(..8)
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .map_or(0, u64::from_le_bytes);
        let mut reader = Reader {
            bytes: raw.get(8..).unwrap_or_default(),
            at: 0,
        };
        let item = reader.item()?;
        ::wasm_direct_core::tracing::info!(
            member = name,
            file = raw.len(),
            payload,
            parsed = reader.at,
            "the EDF member",
        );
        show(&item, "root", 0, arguments.depth, arguments.elements);
    }
    Ok(())
}
