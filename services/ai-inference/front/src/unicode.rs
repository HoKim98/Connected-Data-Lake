//! Unicode character data for tokenizers: general categories (`\p{..}` in
//! split patterns) and the four normalization forms.
//!
//! The data comes from the Unicode Character Database files the deployment
//! names (`UnicodeData.txt` and `CompositionExclusions.txt`), so the version
//! matches the reference tokenizer's. Without them the categories come from
//! the core character predicates, which agree on ASCII text.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

use crate::consts::unicode::{
    L_BASE, L_COUNT, N_COUNT, S_BASE, S_COUNT, T_BASE, T_COUNT, V_BASE, V_COUNT,
};

/// One normalization form of a `normalizer` entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Form {
    /// Canonical decomposition, then canonical composition.
    Nfc,
    /// Canonical decomposition.
    Nfd,
    /// Compatibility decomposition, then canonical composition.
    Nfkc,
    /// Compatibility decomposition.
    Nfkd,
}

/// Character properties from the Unicode Character Database.
#[derive(Default)]
pub struct Unicode {
    /// Sorted disjoint ranges of assigned code points and their category.
    categories: Vec<(u32, u32, [u8; 2])>,
    /// The canonical combining class of every non-starter.
    classes: BTreeMap<u32, u8>,
    /// The canonical decomposition of every code point that has one.
    canonical: BTreeMap<u32, Vec<u32>>,
    /// The compatibility decomposition of every code point that has one.
    compatible: BTreeMap<u32, Vec<u32>>,
    /// The primary composite of every composable pair.
    composites: BTreeMap<(u32, u32), u32>,
    /// Whether the database files were read.
    loaded: bool,
}

/// The code point a hexadecimal field spells.
fn code(text: &str) -> Option<u32> {
    u32::from_str_radix(text.trim(), 16).ok()
}

impl Unicode {
    /// Reads `UnicodeData.txt` and, when present, `CompositionExclusions.txt`.
    pub fn parse(data: &str, exclusions: Option<&str>) -> Self {
        let mut unicode = Self {
            loaded: true,
            ..Self::default()
        };
        let mut first: Option<u32> = None;
        for line in data.lines() {
            let fields: Vec<&str> = line.split(';').collect();
            if fields.len() < 6 {
                continue;
            }
            let Some(point) = code(fields[0]) else {
                continue;
            };
            let category = fields[2].as_bytes();
            let category = [
                category.first().copied().unwrap_or(b'C'),
                category.get(1).copied().unwrap_or(b'n'),
            ];
            if fields[1].ends_with(", First>") {
                first = Some(point);
                continue;
            }
            let start = if fields[1].ends_with(", Last>") {
                first.take().unwrap_or(point)
            } else {
                point
            };
            match unicode.categories.last_mut() {
                Some(last) if last.1 + 1 == start && last.2 == category => {
                    last.1 = point
                }
                _ => unicode.categories.push((start, point, category)),
            }
            if let Ok(class) = fields[3].trim().parse::<u8>()
                && class != 0
            {
                unicode.classes.insert(point, class);
            }
            let decomposition = fields[5].trim();
            if decomposition.is_empty() {
                continue;
            }
            if let Some(rest) = decomposition.strip_prefix('<') {
                let parts = rest.split_once('>').map_or("", |(_, parts)| parts);
                unicode.compatible.insert(
                    point,
                    parts.split_whitespace().filter_map(code).collect(),
                );
            } else {
                unicode.canonical.insert(
                    point,
                    decomposition.split_whitespace().filter_map(code).collect(),
                );
            }
        }
        let excluded: BTreeSet<u32> = exclusions
            .map(|text| {
                text.lines()
                    .filter_map(|line| {
                        code(line.split('#').next().unwrap_or(""))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let pairs: Vec<(u32, u32, u32)> = unicode
            .canonical
            .iter()
            .filter(|(point, parts)| {
                parts.len() == 2 && !excluded.contains(point)
            })
            .map(|(point, parts)| (*point, parts[0], parts[1]))
            .collect();
        for (point, left, right) in pairs {
            if unicode.class(point) == 0 && unicode.class(left) == 0 {
                unicode.composites.insert((left, right), point);
            }
        }
        unicode
    }

    /// Whether the database files were read.
    pub fn loaded(&self) -> bool {
        self.loaded
    }

    /// The two-letter general category of `c` (`Cn` when unassigned).
    pub fn category(&self, c: char) -> [u8; 2] {
        if !self.loaded {
            return approximate(c);
        }
        let point = u32::from(c);
        let at = self.categories.partition_point(|range| range.1 < point);
        match self.categories.get(at) {
            Some(range) if range.0 <= point => range.2,
            _ => *b"Cn",
        }
    }

    /// The canonical combining class of `point`.
    fn class(&self, point: u32) -> u8 {
        self.classes.get(&point).copied().unwrap_or(0)
    }

    /// Appends the full decomposition of `point` to `out`.
    fn decompose_into(&self, point: u32, compat: bool, out: &mut Vec<u32>) {
        if (S_BASE..S_BASE + S_COUNT).contains(&point) {
            let index = point - S_BASE;
            out.push(L_BASE + index / N_COUNT);
            out.push(V_BASE + (index % N_COUNT) / T_COUNT);
            if !index.is_multiple_of(T_COUNT) {
                out.push(T_BASE + index % T_COUNT);
            }
            return;
        }
        let parts = if compat {
            self.compatible
                .get(&point)
                .or_else(|| self.canonical.get(&point))
        } else {
            self.canonical.get(&point)
        };
        match parts {
            Some(parts) => {
                for part in parts {
                    self.decompose_into(*part, compat, out);
                }
            }
            None => out.push(point),
        }
    }

    /// The primary composite of `left` and `right`.
    fn compose(&self, left: u32, right: u32) -> Option<u32> {
        if (L_BASE..L_BASE + L_COUNT).contains(&left)
            && (V_BASE..V_BASE + V_COUNT).contains(&right)
        {
            return Some(
                S_BASE
                    + ((left - L_BASE) * V_COUNT + (right - V_BASE)) * T_COUNT,
            );
        }
        if (S_BASE..S_BASE + S_COUNT).contains(&left)
            && (left - S_BASE).is_multiple_of(T_COUNT)
            && right > T_BASE
            && right < T_BASE + T_COUNT
        {
            return Some(left + (right - T_BASE));
        }
        self.composites.get(&(left, right)).copied()
    }

    /// `text` in normalization form `form`.
    pub fn normalize(&self, text: &str, form: Form) -> String {
        if text.is_ascii()
            || (form == Form::Nfc && text.chars().all(|c| u32::from(c) < 0x300))
        {
            return String::from(text);
        }
        let compat = matches!(form, Form::Nfkc | Form::Nfkd);
        let mut points = Vec::with_capacity(text.len());
        for c in text.chars() {
            self.decompose_into(u32::from(c), compat, &mut points);
        }
        // Canonical ordering: a stable sort of every run of non-starters.
        for index in 1..points.len() {
            let mut at = index;
            let class = self.class(points[at]);
            while at > 0 && class != 0 && self.class(points[at - 1]) > class {
                points.swap(at, at - 1);
                at -= 1;
            }
        }
        if matches!(form, Form::Nfc | Form::Nfkc) && !points.is_empty() {
            let mut starter = 0usize;
            let mut last = if self.class(points[0]) == 0 {
                0i32
            } else {
                256
            };
            let mut kept = 1usize;
            for index in 1..points.len() {
                let point = points[index];
                let class = i32::from(self.class(point));
                let composite = self.compose(points[starter], point);
                match composite {
                    Some(composite) if last < class || last == 0 => {
                        points[starter] = composite
                    }
                    _ => {
                        if class == 0 {
                            starter = kept;
                        }
                        last = class;
                        points[kept] = point;
                        kept += 1;
                    }
                }
            }
            points.truncate(kept);
        }
        points.into_iter().filter_map(char::from_u32).collect()
    }
}

/// The category the core character predicates give, exact on ASCII.
fn approximate(c: char) -> [u8; 2] {
    if c.is_ascii() {
        return match c {
            'A'..='Z' => *b"Lu",
            'a'..='z' => *b"Ll",
            '0'..='9' => *b"Nd",
            ' ' => *b"Zs",
            '$' | '+' | '<' | '=' | '>' | '^' | '`' | '|' | '~' => *b"Sm",
            '_' => *b"Pc",
            '-' => *b"Pd",
            '(' | '[' | '{' => *b"Ps",
            ')' | ']' | '}' => *b"Pe",
            '!'..='~' => *b"Po",
            _ => *b"Cc",
        };
    }
    if c.is_uppercase() {
        *b"Lu"
    } else if c.is_lowercase() {
        *b"Ll"
    } else if c.is_alphabetic() {
        *b"Lo"
    } else if c.is_numeric() {
        *b"No"
    } else if c.is_whitespace() {
        *b"Zs"
    } else if c.is_control() {
        *b"Cc"
    } else {
        *b"So"
    }
}
