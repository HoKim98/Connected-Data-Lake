extern crate alloc;

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use polyasm::limits;
use wasm_direct_core::{error::bail, result::Result};

use crate::consts::{MAX_EXPANSIONS, MAX_INCLUDE_DEPTH};

/// One `#include`d translation unit supplied by an [`IncludeResolver`].
pub struct Include {
    /// Path recorded verbatim as the retained unit's identity.
    pub path: String,
    /// Exact bytes of the unit, retained for source recovery.
    pub contents: String,
}

/// Opens the units a C or C++ `#include` directive names.
///
/// Returning `None` keeps the directive lexical trivia, which is how a
/// freestanding `<stdint.h>` compiles: the six scalar spellings are lexer
/// keywords, so no header supplies them.
pub trait IncludeResolver {
    /// Resolves one spelled include, `angled` for the `<..>` form.
    fn resolve(&self, path: &str, angled: bool) -> Option<Include>;
}

/// The resolver that opens nothing, so every `#include` stays trivia.
pub struct NoIncludes;

impl IncludeResolver for NoIncludes {
    #[inline]
    fn resolve(&self, _path: &str, _angled: bool) -> Option<Include> {
        None
    }
}

/// A translation unit retained byte-exactly for source recovery.
pub(crate) struct Unit {
    pub(crate) path: String,
    pub(crate) contents: String,
}

/// One run of expanded text and the unit offset it was produced from.
struct Segment {
    start: usize,
    unit: u32,
    offset: usize,
    verbatim: bool,
}

/// The expanded translation unit plus every unit that produced it.
pub(crate) struct Preprocessed {
    text: String,
    units: Vec<Unit>,
    segments: Vec<Segment>,
}

impl Preprocessed {
    /// Wraps one source as its own single verbatim unit, running no directive.
    pub(crate) fn verbatim(source: &str, path: &str) -> Self {
        Self {
            text: source.to_string(),
            units: ::alloc::vec![Unit {
                path: path.to_string(),
                contents: source.to_string(),
            }],
            segments: ::alloc::vec![Segment {
                start: 0,
                unit: 0,
                offset: 0,
                verbatim: true,
            }],
        }
    }

    /// The expanded text the lexer and parser consume.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// Every retained unit, the primary translation unit first.
    pub(crate) fn units(&self) -> &[Unit] {
        &self.units
    }

    /// Resolves an expanded-text offset to `(unit, line, column)`.
    ///
    /// Bytes a macro produced resolve to their invocation site, so a location
    /// always names a byte the retained unit actually stores.
    pub(crate) fn position(&self, offset: usize) -> (u32, u32, u32) {
        let index = self
            .segments
            .partition_point(|segment| segment.start <= offset)
            .saturating_sub(1);
        let Some(segment) = self.segments.get(index) else {
            return (0, 1, 1);
        };
        let within = if segment.verbatim {
            offset.saturating_sub(segment.start)
        } else {
            0
        };
        let unit = &self.units[segment.unit as usize];
        let mut column = 1_u32;
        let mut line = 1_u32;
        let end = segment
            .offset
            .saturating_add(within)
            .min(unit.contents.len());
        for &byte in &unit.contents.as_bytes()[..end] {
            if byte == b'\n' {
                column = 1;
                line = line.saturating_add(1);
            } else {
                column = column.saturating_add(1);
            }
        }
        (segment.unit, line, column)
    }
}

/// An object-like or function-like macro definition.
struct Macro {
    name: String,
    parameters: Option<Vec<String>>,
    body: String,
}

/// One `#if` family frame: whether it is live and whether an arm already was.
struct Conditional {
    active: bool,
    taken: bool,
    seen_else: bool,
}

/// Preprocesses one C or C++ translation unit into expanded text.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "preprocess",
    level = tracing::Level::INFO,
    skip(source, resolver),
    err(Display),
))]
pub(crate) fn run<R: IncludeResolver + ?Sized>(
    source: &str,
    path: &str,
    resolver: &R,
) -> Result<Preprocessed> {
    let mut state = Preprocessor {
        conditionals: Vec::new(),
        expanding: Vec::new(),
        expansions: 0,
        macros: Vec::new(),
        once: Vec::new(),
        resolver,
        segments: Vec::new(),
        text: String::new(),
        units: Vec::new(),
    };
    state.units.push(Unit {
        path: path.to_string(),
        contents: source.to_string(),
    });
    state.unit(0, 0)?;
    if !state.conditionals.is_empty() {
        bail!(
            InvalidInput,
            "unterminated `#if` at end of translation unit"
        )
    }
    Ok(Preprocessed {
        segments: state.segments,
        text: state.text,
        units: state.units,
    })
}

struct Preprocessor<'resolver, R: IncludeResolver + ?Sized> {
    conditionals: Vec<Conditional>,
    expanding: Vec<String>,
    expansions: usize,
    macros: Vec<Macro>,
    once: Vec<String>,
    resolver: &'resolver R,
    segments: Vec<Segment>,
    text: String,
    units: Vec<Unit>,
}

impl<R: IncludeResolver + ?Sized> Preprocessor<'_, R> {
    /// Whether every open conditional frame currently admits text.
    fn live(&self) -> bool {
        self.conditionals.iter().all(|frame| frame.active)
    }

    /// Walks one retained unit line by line, obeying its directives.
    fn unit(&mut self, unit: u32, depth: usize) -> Result<()> {
        if depth > MAX_INCLUDE_DEPTH {
            bail!(InvalidInput, "`#include` nesting is too deep")
        }
        let contents = self.units[unit as usize].contents.clone();
        let bytes = contents.as_bytes();
        let opened = self.conditionals.len();
        let mut comment = false;
        let mut offset = 0;
        while offset < bytes.len() {
            let mut end = offset;
            while end < bytes.len() && bytes[end] != b'\n' {
                end += 1;
            }
            let mut next = (end + 1).min(bytes.len());
            let line = &contents[offset..end];
            if !comment && directive_name(line).is_some() {
                let mut logical = String::new();
                let mut spliced = line;
                loop {
                    match spliced.strip_suffix('\\') {
                        Some(head) if next < bytes.len() => {
                            logical.push_str(head);
                            offset = next;
                            end = next;
                            while end < bytes.len() && bytes[end] != b'\n' {
                                end += 1;
                            }
                            next = (end + 1).min(bytes.len());
                            spliced = &contents[offset..end];
                        }
                        _ => {
                            logical.push_str(spliced);
                            break;
                        }
                    }
                }
                self.directive(&logical, unit, depth)?;
            } else if self.live() {
                comment = self.emit(unit, offset, line, comment)?;
                self.text.push('\n');
            }
            offset = next;
        }
        if self.conditionals.len() != opened {
            bail!(InvalidInput, "`#if` crosses the end of its own unit")
        }
        Ok(())
    }

    /// Emits one live source line, expanding every macro it invokes.
    fn emit(
        &mut self,
        unit: u32,
        offset: usize,
        line: &str,
        comment: bool,
    ) -> Result<bool> {
        let bytes = line.as_bytes();
        let mut comment = comment;
        let mut cursor = 0;
        let mut copied = 0;
        while cursor < bytes.len() {
            if comment {
                if bytes[cursor] == b'*' && bytes.get(cursor + 1) == Some(&b'/')
                {
                    comment = false;
                    cursor += 2;
                } else {
                    cursor += 1;
                }
                continue;
            }
            if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'/') {
                break;
            }
            if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'*') {
                comment = true;
                cursor += 2;
                continue;
            }
            if !is_name_start(bytes[cursor]) {
                cursor += 1;
                continue;
            }
            let start = cursor;
            while cursor < bytes.len() && is_name_byte(bytes[cursor]) {
                cursor += 1;
            }
            let name = &line[start..cursor];
            let Some(index) = self.lookup(name) else {
                continue;
            };
            let (expanded, consumed) = match self.invoke(index, line, cursor)? {
                Some(pair) => pair,
                None => continue,
            };
            self.copy(unit, offset + copied, &line[copied..start]);
            self.push(unit, offset + start, &expanded);
            cursor = consumed;
            copied = consumed;
        }
        self.copy(unit, offset + copied, &line[copied..]);
        Ok(comment)
    }

    /// Appends verbatim unit bytes, keeping their own offsets addressable.
    fn copy(&mut self, unit: u32, offset: usize, text: &str) {
        if text.is_empty() {
            return;
        }
        self.segments.push(Segment {
            start: self.text.len(),
            unit,
            offset,
            verbatim: true,
        });
        self.text.push_str(text);
    }

    /// Appends produced bytes that resolve back to one invocation site.
    fn push(&mut self, unit: u32, offset: usize, text: &str) {
        self.segments.push(Segment {
            start: self.text.len(),
            unit,
            offset,
            verbatim: false,
        });
        self.text.push_str(text);
    }

    /// Returns the definition index of one macro name.
    fn lookup(&self, name: &str) -> Option<usize> {
        if self.expanding.iter().any(|active| active == name) {
            return None;
        }
        self.macros.iter().position(|entry| entry.name == name)
    }

    /// Substitutes one invocation, returning its text and the byte consumed.
    fn invoke(
        &mut self,
        index: usize,
        line: &str,
        after: usize,
    ) -> Result<Option<(String, usize)>> {
        self.expansions += 1;
        if self.expansions > MAX_EXPANSIONS {
            bail!(InvalidInput, "macro expansion does not terminate")
        }
        let Some(parameters) = self.macros[index].parameters.clone() else {
            let body = self.macros[index].body.clone();
            let name = self.macros[index].name.clone();
            return Ok(Some((self.rescan(name, body)?, after)));
        };
        let bytes = line.as_bytes();
        let mut cursor = after;
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'(') {
            return Ok(None);
        }
        let mut arguments: Vec<&str> = Vec::new();
        let mut depth = 0_usize;
        cursor += 1;
        let mut argument = cursor;
        loop {
            let Some(&byte) = bytes.get(cursor) else {
                bail!(
                    InvalidInput,
                    "macro invocation is not closed on its line"
                )
            };
            match byte {
                b'(' => depth += 1,
                b')' if depth == 0 => {
                    let last = &line[argument..cursor];
                    cursor += 1;
                    if !last.trim().is_empty() || !arguments.is_empty() {
                        arguments.push(last);
                    }
                    break;
                }
                b')' => depth -= 1,
                b',' if depth == 0 => {
                    arguments.push(&line[argument..cursor]);
                    argument = cursor + 1;
                }
                _ => {}
            }
            cursor += 1;
        }
        if arguments.len() != parameters.len() {
            bail!(
                InvalidInput,
                "macro `{}` takes {} arguments",
                self.macros[index].name,
                parameters.len()
            )
        }
        let mut body = String::new();
        let definition = self.macros[index].body.clone();
        let source = definition.as_bytes();
        let mut read = 0;
        while read < source.len() {
            if !is_name_start(source[read]) {
                body.push(source[read] as char);
                read += 1;
                continue;
            }
            let word = read;
            while read < source.len() && is_name_byte(source[read]) {
                read += 1;
            }
            // C substitutes an argument's own tokens, adding no grouping.
            match parameters.iter().position(|p| p == &definition[word..read]) {
                Some(slot) => body.push_str(arguments[slot].trim()),
                None => body.push_str(&definition[word..read]),
            }
        }
        let name = self.macros[index].name.clone();
        Ok(Some((self.rescan(name, body)?, cursor)))
    }

    /// Re-expands one substitution under the blue-paint re-entry guard.
    fn rescan(&mut self, name: String, body: String) -> Result<String> {
        self.expanding.push(name);
        let result = self.rescan_body(&body);
        self.expanding.pop();
        result
    }

    fn rescan_body(&mut self, body: &str) -> Result<String> {
        let bytes = body.as_bytes();
        let mut output = String::new();
        let mut cursor = 0;
        let mut copied = 0;
        while cursor < bytes.len() {
            if !is_name_start(bytes[cursor]) {
                cursor += 1;
                continue;
            }
            let start = cursor;
            while cursor < bytes.len() && is_name_byte(bytes[cursor]) {
                cursor += 1;
            }
            let Some(index) = self.lookup(&body[start..cursor]) else {
                continue;
            };
            let Some((expanded, consumed)) =
                self.invoke(index, body, cursor)?
            else {
                continue;
            };
            output.push_str(&body[copied..start]);
            output.push_str(&expanded);
            cursor = consumed;
            copied = consumed;
        }
        output.push_str(&body[copied..]);
        Ok(output)
    }

    /// Obeys one spliced directive line.
    fn directive(&mut self, line: &str, unit: u32, depth: usize) -> Result<()> {
        let Some((name, rest)) = directive_name(line) else {
            return Ok(());
        };
        macro_rules! conditional {
            ($taken:expr) => {{
                let live = self.live();
                let taken = live && $taken;
                self.conditionals.push(Conditional {
                    active: taken,
                    seen_else: false,
                    taken,
                });
                return Ok(());
            }};
        }
        match name {
            "if" => conditional!(self.condition(rest)?),
            "ifdef" => conditional!(self.defined(rest)?),
            "ifndef" => conditional!(!self.defined(rest)?),
            "elif" | "else" | "endif" => {
                let Some(frame) = self.conditionals.pop() else {
                    bail!(InvalidInput, "`#{name}` without `#if`")
                };
                if frame.seen_else && name != "endif" {
                    bail!(InvalidInput, "`#{name}` after `#else`")
                }
                if name == "endif" {
                    return Ok(());
                }
                let live = self.live();
                let arm = match name {
                    "else" => !frame.taken,
                    _ => !frame.taken && live && self.condition(rest)?,
                };
                self.conditionals.push(Conditional {
                    active: live && arm,
                    seen_else: name == "else",
                    taken: frame.taken || arm,
                });
                return Ok(());
            }
            _ => {}
        }
        if !self.live() {
            return Ok(());
        }
        match name {
            "define" => self.define(rest),
            "undef" => {
                let name = identifier(rest)?;
                self.macros.retain(|entry| entry.name != name);
                Ok(())
            }
            "include" => self.include(rest, depth),
            "error" => bail!(InvalidInput, "#error {}", rest.trim()),
            "line" | "pragma" | "warning" => {
                if name == "pragma" && rest.trim() == "once" {
                    let path = self.units[unit as usize].path.clone();
                    self.once.push(path);
                }
                Ok(())
            }
            _ => {
                bail!(InvalidInput, "unknown preprocessing directive `#{name}`")
            }
        }
    }

    /// Records one object-like or function-like macro definition.
    fn define(&mut self, rest: &str) -> Result<()> {
        let text = rest.trim_start();
        let bytes = text.as_bytes();
        if bytes.first().is_none_or(|&byte| !is_name_start(byte)) {
            bail!(InvalidInput, "`#define` needs a macro name")
        }
        let mut end = 0;
        while end < bytes.len() && is_name_byte(bytes[end]) {
            end += 1;
        }
        let name = text[..end].to_string();
        let (parameters, body) = if bytes.get(end) == Some(&b'(') {
            let Some(close) = text[end..].find(')') else {
                bail!(InvalidInput, "`#define {name}` never closes its list")
            };
            let list = &text[end + 1..end + close];
            let mut parameters = Vec::new();
            if !list.trim().is_empty() {
                for parameter in list.split(',') {
                    parameters.push(identifier(parameter)?);
                }
            }
            (Some(parameters), &text[end + close + 1..])
        } else {
            (None, &text[end..])
        };
        if body.contains('#') {
            bail!(
                InvalidInput,
                "`#` and `##` are unsupported in macro `{name}`"
            )
        }
        self.macros.retain(|entry| entry.name != name);
        self.macros.push(Macro {
            body: body.trim().to_string(),
            name,
            parameters,
        });
        Ok(())
    }

    /// Opens one `#include`d unit, or keeps the directive trivia.
    fn include(&mut self, rest: &str, depth: usize) -> Result<()> {
        let text = rest.trim();
        let (angled, spelled) = match text.as_bytes().first() {
            Some(b'<') => (
                true,
                text.strip_prefix('<')
                    .and_then(|text| text.strip_suffix('>')),
            ),
            Some(b'"') => (
                false,
                text.strip_prefix('"')
                    .and_then(|text| text.strip_suffix('"')),
            ),
            _ => bail!(InvalidInput, "`#include` needs `<path>` or \"path\""),
        };
        let Some(spelled) = spelled else {
            bail!(InvalidInput, "`#include` spelling is not closed")
        };
        let Some(include) = self.resolver.resolve(spelled, angled) else {
            return Ok(());
        };
        if self.once.iter().any(|path| path == &include.path) {
            return Ok(());
        }
        // One unit is retained once: a header opened twice is guarded by its
        // own `#ifndef`, so re-walking it adds nothing but a second record.
        if let Some(index) = self.units.iter().position(|unit| {
            unit.path == include.path && unit.contents == include.contents
        }) {
            let unit = u32::try_from(index).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "translation unit opens too many `#include`s"
                )
            })?;
            return self.unit(unit, depth + 1);
        }
        if self.units.len() >= limits::MAX_SOURCES {
            bail!(InvalidInput, "translation unit opens too many `#include`s")
        }
        if include.path.len() > limits::MAX_PATH_BYTES
            || include.contents.len() > limits::MAX_SOURCE_BYTES
        {
            bail!(InvalidInput, "included unit exceeds encoding limits")
        }
        let unit = u32::try_from(self.units.len()).map_err(|_| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "translation unit opens too many `#include`s"
            )
        })?;
        self.units.push(Unit {
            contents: include.contents,
            path: include.path,
        });
        self.unit(unit, depth + 1)
    }

    /// Whether `#ifdef`'s single operand names a live macro.
    fn defined(&mut self, rest: &str) -> Result<bool> {
        let name = identifier(rest)?;
        Ok(self.macros.iter().any(|entry| entry.name == name))
    }

    /// Folds one `#if`/`#elif` controlling constant expression.
    fn condition(&mut self, rest: &str) -> Result<bool> {
        let mut text = String::new();
        let bytes = rest.as_bytes();
        let mut cursor = 0;
        while cursor < bytes.len() {
            if !is_name_start(bytes[cursor]) {
                text.push(bytes[cursor] as char);
                cursor += 1;
                continue;
            }
            let start = cursor;
            while cursor < bytes.len() && is_name_byte(bytes[cursor]) {
                cursor += 1;
            }
            if &rest[start..cursor] != "defined" {
                text.push_str(&rest[start..cursor]);
                continue;
            }
            while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                cursor += 1;
            }
            let parenthesized = bytes.get(cursor) == Some(&b'(');
            if parenthesized {
                cursor += 1;
                while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                    cursor += 1;
                }
            }
            let name = cursor;
            while bytes.get(cursor).is_some_and(|&byte| is_name_byte(byte)) {
                cursor += 1;
            }
            let known = self
                .macros
                .iter()
                .any(|entry| entry.name == rest[name..cursor]);
            if parenthesized {
                while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                    cursor += 1;
                }
                if bytes.get(cursor) != Some(&b')') {
                    bail!(InvalidInput, "`defined` operand is not closed")
                }
                cursor += 1;
            }
            text.push(if known { '1' } else { '0' });
        }
        let expanded = self.rescan_body(&text)?;
        let mut tokens = Condition {
            bytes: expanded.as_bytes(),
            cursor: 0,
        };
        let value = tokens.ternary()?;
        tokens.skip();
        if tokens.cursor != tokens.bytes.len() {
            bail!(InvalidInput, "`#if` expression has trailing bytes")
        }
        Ok(value != 0)
    }
}

/// Recursive-descent folder for a `#if` controlling constant expression.
struct Condition<'text> {
    bytes: &'text [u8],
    cursor: usize,
}

macro_rules! binary_level {
    ($($name:ident -> $next:ident: $($token:literal => $fold:expr),+;)+) => {$(
        fn $name(&mut self) -> Result<i64> {
            let mut left = self.$next()?;
            loop {
                self.skip();
                let matched = [$($token),+]
                    .into_iter()
                    .find(|token| self.starts(token));
                let Some(token) = matched else { return Ok(left) };
                self.cursor += token.len();
                let right = self.$next()?;
                let fold: fn(i64, i64) -> Result<i64> = match token {
                    $($token => $fold as fn(i64, i64) -> Result<i64>,)+
                    _ => unreachable!(),
                };
                left = fold(left, right)?;
            }
        }
    )+};
}

impl Condition<'_> {
    fn skip(&mut self) {
        while self
            .bytes
            .get(self.cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.cursor += 1;
        }
    }

    fn starts(&self, token: &str) -> bool {
        if !self.bytes[self.cursor..].starts_with(token.as_bytes()) {
            return false;
        }
        let after = self.cursor + token.len();
        match token {
            "<" | ">" | "&" | "|" | "=" => !matches!(
                self.bytes.get(after),
                Some(b'<' | b'>' | b'&' | b'|' | b'=')
            ),
            "!" => self.bytes.get(after) != Some(&b'='),
            _ => true,
        }
    }

    binary_level! {
        or -> and: "||" => |a, b| Ok(i64::from(a != 0 || b != 0));
        and -> bit_or: "&&" => |a, b| Ok(i64::from(a != 0 && b != 0));
        bit_or -> bit_xor: "|" => |a, b| Ok(a | b);
        bit_xor -> bit_and: "^" => |a, b| Ok(a ^ b);
        bit_and -> equality: "&" => |a, b| Ok(a & b);
        equality -> relational:
            "==" => |a, b| Ok(i64::from(a == b)),
            "!=" => |a, b| Ok(i64::from(a != b));
        relational -> shift:
            "<=" => |a, b| Ok(i64::from(a <= b)),
            ">=" => |a, b| Ok(i64::from(a >= b)),
            "<" => |a, b| Ok(i64::from(a < b)),
            ">" => |a, b| Ok(i64::from(a > b));
        shift -> additive:
            "<<" => |a, b| Ok(a.wrapping_shl(b as u32)),
            ">>" => |a, b| Ok(a.wrapping_shr(b as u32));
        additive -> multiplicative:
            "+" => |a, b| Ok(a.wrapping_add(b)),
            "-" => |a, b| Ok(a.wrapping_sub(b));
        multiplicative -> unary:
            "*" => |a, b| Ok(a.wrapping_mul(b)),
            "/" => |a, b| a
                .checked_div(b)
                .ok_or_else(|| divide_by_zero()),
            "%" => |a, b| a
                .checked_rem(b)
                .ok_or_else(|| divide_by_zero());
    }

    fn ternary(&mut self) -> Result<i64> {
        let condition = self.or()?;
        self.skip();
        if !self.starts("?") {
            return Ok(condition);
        }
        self.cursor += 1;
        let taken = self.ternary()?;
        self.skip();
        if !self.starts(":") {
            bail!(InvalidInput, "`#if` conditional has no `:` arm")
        }
        self.cursor += 1;
        let other = self.ternary()?;
        Ok(if condition != 0 { taken } else { other })
    }

    fn unary(&mut self) -> Result<i64> {
        self.skip();
        for (token, fold) in [
            ("!", (|value| i64::from(value == 0)) as fn(i64) -> i64),
            ("~", |value| !value),
            ("-", i64::wrapping_neg),
            ("+", |value| value),
        ] {
            if self.starts(token) {
                self.cursor += token.len();
                return Ok(fold(self.unary()?));
            }
        }
        if self.starts("(") {
            self.cursor += 1;
            let value = self.ternary()?;
            self.skip();
            if !self.starts(")") {
                bail!(InvalidInput, "`#if` expression has an unclosed `(`")
            }
            self.cursor += 1;
            return Ok(value);
        }
        let start = self.cursor;
        while self
            .bytes
            .get(self.cursor)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            self.cursor += 1;
        }
        if start == self.cursor {
            bail!(InvalidInput, "`#if` expression is incomplete")
        }
        let word = ::core::str::from_utf8(&self.bytes[start..self.cursor])
            .map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "`#if` expression is not valid UTF-8"
                )
            })?;
        if !word.as_bytes()[0].is_ascii_digit() {
            // An identifier no live macro defines is zero, as C requires.
            return Ok(0);
        }
        let (value, _) =
            crate::literal::parse(word, ::polyasm::SourceLanguage::C)?;
        Ok(value as i64)
    }
}

fn divide_by_zero() -> ::wasm_direct_core::error::Error {
    ::wasm_direct_core::error::error!(
        InvalidInput,
        "`#if` expression divides by zero"
    )
}

/// Splits a directive line into its name and the bytes after it.
fn directive_name(line: &str) -> Option<(&str, &str)> {
    let text = line.trim_start().strip_prefix('#')?.trim_start();
    let end = text
        .as_bytes()
        .iter()
        .position(|byte| !is_name_byte(*byte))
        .unwrap_or(text.len());
    Some((&text[..end], &text[end..]))
}

/// Reads one bare identifier operand.
fn identifier(rest: &str) -> Result<String> {
    let text = rest.trim();
    if text.is_empty()
        || !is_name_start(text.as_bytes()[0])
        || !text.bytes().all(is_name_byte)
    {
        bail!(InvalidInput, "directive needs one identifier, got `{text}`")
    }
    Ok(text.to_string())
}

#[inline]
const fn is_name_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

#[inline]
const fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::ToString, vec::Vec};

    use crate::preprocess::{Include, IncludeResolver, NoIncludes, run};

    /// Serves one fixed header, so a test needs no filesystem at all.
    struct OneHeader(&'static str, &'static str);

    impl IncludeResolver for OneHeader {
        fn resolve(&self, path: &str, angled: bool) -> Option<Include> {
            (!angled && path == self.0).then(|| Include {
                contents: self.1.to_string(),
                path: path.to_string(),
            })
        }
    }

    fn expand(source: &str) -> ::alloc::string::String {
        run(source, "module.c", &NoIncludes).unwrap().text
    }

    #[test]
    fn unresolved_includes_stay_trivia_and_open_no_unit() {
        let unit =
            run("#include <stdint.h>\nint f(void);", "module.c", &NoIncludes)
                .unwrap();
        assert_eq!(unit.units().len(), 1);
        assert_eq!(
            unit.units()[0].contents,
            "#include <stdint.h>\nint f(void);"
        );
        assert_eq!(unit.text().trim(), "int f(void);");
    }

    #[test]
    fn a_resolved_unit_is_retained_verbatim_and_walked_once() {
        let header = "#ifndef G\n#define G\n#define K 7\n#endif\n";
        let unit = run(
            "#include \"g.h\"\n#include \"g.h\"\nint f(void) { return K; }\n",
            "module.c",
            &OneHeader("g.h", header),
        )
        .unwrap();
        assert_eq!(unit.units().len(), 2);
        assert_eq!(unit.units()[1].path, "g.h");
        assert_eq!(unit.units()[1].contents, header);
        assert!(unit.text().contains("return 7;"));
    }

    #[test]
    fn object_and_function_macros_expand_under_a_reentry_guard() {
        assert!(
            expand("#define A B\n#define B A\nint f(void){return A;}")
                .contains("return A;")
        );
        assert!(
            expand(
                "#define TWICE(v) ((v) + (v))\nint f(int x){return TWICE(x*2);}"
            )
            .contains("((x*2) + (x*2))")
        );
        assert!(
            expand("#define K 2\n#define S(v) ((v) << K)\nint f(int x){return S(x);}")
                .contains("((x) << 2)")
        );
    }

    #[test]
    fn conditionals_fold_defined_and_integer_constants() {
        for (source, kept) in [
            ("#if 1 + 1 == 2\nA\n#else\nB\n#endif", "A"),
            ("#if 0\nA\n#elif 3 > 2\nB\n#else\nC\n#endif", "B"),
            ("#ifdef NOPE\nA\n#else\nB\n#endif", "B"),
            ("#define K\n#ifndef K\nA\n#else\nB\n#endif", "B"),
            ("#if defined(K)\nA\n#else\nB\n#endif", "B"),
            ("#if (1 ? 0 : 1) || !0\nA\n#else\nB\n#endif", "A"),
            ("#if 0\n#if 1\nA\n#endif\nB\n#endif\nC", "C"),
        ] {
            assert_eq!(expand(source).trim(), kept, "{source}");
        }
    }

    #[test]
    fn a_commented_or_spliced_directive_is_read_exactly_once() {
        assert!(
            expand("/*\n#define K 1\n*/\nint f(void){return 0;}")
                .contains("return 0;")
        );
        assert_eq!(
            expand("#define K \\\n  9\nint f(void){return K;}")
                .contains("return 9;"),
            true
        );
    }

    #[test]
    fn every_token_keeps_the_unit_line_and_column_it_came_from() {
        let unit = run(
            "#include \"g.h\"\nint f(void) { return K; }\n",
            "module.c",
            &OneHeader("g.h", "#define K 5\n"),
        )
        .unwrap();
        let call = unit.text().find("return").unwrap();
        assert_eq!(unit.position(call), (0, 2, 15));
        let expanded = unit.text().find('5').unwrap();
        // Produced bytes name the invocation, which the unit really stores.
        assert_eq!(unit.position(expanded), (0, 2, 22));
    }

    #[test]
    fn malformed_directives_fail_closed() {
        for source in [
            "#endif\n",
            "#if 1\n",
            "#else\n",
            "#if 1\n#else\n#else\n#endif\n",
            "#error refused\n",
            "#nonsense\n",
            "#define BAD(x) #x\n",
            "#include stdint.h\n",
            "#if 1 /\n#endif\n",
            "#if 3 % 0\n#endif\n",
            "#define F(a) a\nint f(void){return F(1,2);}",
        ] {
            assert!(
                run(source, "module.c", &NoIncludes).is_err(),
                "accepted `{source}`"
            );
        }
    }

    #[test]
    fn include_recursion_is_bounded_rather_than_unbounded() {
        struct SelfInclude;

        impl IncludeResolver for SelfInclude {
            fn resolve(&self, path: &str, _angled: bool) -> Option<Include> {
                Some(Include {
                    contents: format!("#include \"{path}\"\n"),
                    path: format!("{path}."),
                })
            }
        }

        assert!(
            run("#include \"a\"\n", "module.c", &SelfInclude).is_err(),
            "unbounded `#include` recursion was accepted"
        );
    }

    #[test]
    fn pragma_once_retains_and_walks_one_unit_only() {
        let unit = run(
            "#include \"o.h\"\n#include \"o.h\"\nint f(void){return N;}\n",
            "module.c",
            &OneHeader("o.h", "#pragma once\n#define N 4\n"),
        )
        .unwrap();
        assert_eq!(unit.units().len(), 2);
        assert_eq!(
            unit.text().matches("4").collect::<Vec<_>>().len(),
            1,
            "{}",
            unit.text()
        );
    }
}
