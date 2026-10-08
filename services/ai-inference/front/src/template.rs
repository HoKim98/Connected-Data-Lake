//! Chat templates: the Jinja subset Hugging Face templates use, evaluated
//! the way `apply_chat_template` renders them (`trim_blocks`,
//! `lstrip_blocks`, loop controls, `raise_exception`, `tojson` with the
//! Python `json.dumps` spelling).

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    format,
    rc::Rc,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{cell::RefCell, fmt::Write};

use wasm_direct_core::primitive::U64Primitive;

use crate::consts::template::{DAYS, MONTHS, OPERATORS};

/// The named entries of a mapping or a namespace, in insertion order.
type Entries = Vec<(Rc<str>, V)>;

/// The positional and the named arguments of a call.
type Arguments = (Vec<Expr>, Vec<(String, Expr)>);

/// One template value, Python-shaped.
#[derive(Clone, Debug)]
pub enum V {
    Undefined,
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(Rc<str>),
    List(Rc<Vec<V>>),
    Map(Rc<Entries>),
    Namespace(Rc<RefCell<Entries>>),
    Method(Rc<(V, String)>),
    Function(Rc<str>),
    Macro(Rc<Macro>),
}

/// A `{% macro %}` definition: its parameters with their defaults and its
/// body.
#[derive(Debug)]
pub struct Macro {
    params: Vec<(String, Option<Expr>)>,
    body: Vec<Stmt>,
}

impl V {
    /// A string value.
    pub fn text(text: &str) -> Self {
        V::Str(Rc::from(text))
    }

    /// A mapping value of `entries`, in order.
    pub fn map(entries: Vec<(&str, V)>) -> Self {
        V::Map(Rc::new(
            entries
                .into_iter()
                .map(|(key, value)| (Rc::from(key), value))
                .collect(),
        ))
    }

    fn truthy(&self) -> bool {
        match self {
            V::Undefined | V::None => false,
            V::Bool(value) => *value,
            V::Int(value) => *value != 0,
            V::Float(value) => *value != 0.0,
            V::Str(text) => !text.is_empty(),
            V::List(items) => !items.is_empty(),
            V::Map(entries) => !entries.is_empty(),
            _ => true,
        }
    }

    fn get(&self, key: &str) -> V {
        match self {
            V::Map(entries) => entries
                .iter()
                .find(|(name, _)| &**name == key)
                .map(|(_, value)| value.clone())
                .unwrap_or(V::Undefined),
            V::Namespace(entries) => entries
                .borrow()
                .iter()
                .find(|(name, _)| &**name == key)
                .map(|(_, value)| value.clone())
                .unwrap_or(V::Undefined),
            _ => V::Undefined,
        }
    }

    fn items(&self) -> Vec<V> {
        match self {
            V::List(items) => items.as_ref().clone(),
            V::Map(entries) => {
                entries.iter().map(|(key, _)| V::Str(key.clone())).collect()
            }
            V::Str(text) => text
                .chars()
                .map(|c| V::Str(Rc::from(c.to_string().as_str())))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn number(&self) -> Option<f64> {
        match self {
            V::Int(value) => Some(float(*value)),
            V::Float(value) => Some(*value),
            V::Bool(value) => Some(if *value { 1.0 } else { 0.0 }),
            _ => None,
        }
    }
}

/// The binary64 value of `value`, the way Python's `float(int)` rounds it.
#[expect(
    clippy::as_conversions,
    reason = "the conversion rounds to the nearest binary64, which is \
Python's `float(int)`"
)]
fn float(value: i64) -> f64 {
    value as f64
}

/// The integer part of `value`, the way Python's `int(float)` takes it,
/// saturated at the `i64` bounds.
#[expect(
    clippy::as_conversions,
    reason = "the conversion truncates toward zero and saturates, which is \
Python's `int(float)` within the `i64` range"
)]
fn truncate(value: f64) -> i64 {
    value as i64
}

fn python_float(value: f64) -> String {
    if value.is_nan() {
        return String::from("nan");
    }
    if value.is_infinite() {
        return String::from(if value > 0.0 { "inf" } else { "-inf" });
    }
    let magnitude = value.abs();
    if magnitude != 0.0 && !(1e-4..1e16).contains(&magnitude) {
        let text = format!("{value:e}");
        let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
        let exponent: i32 = exponent.parse().unwrap_or(0);
        let sign = if exponent < 0 { '-' } else { '+' };
        return format!("{mantissa}e{sign}{:02}", exponent.abs());
    }
    format!("{value:?}")
}

fn repr_text(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn repr(value: &V) -> String {
    match value {
        V::Str(text) => repr_text(text),
        other => display(other),
    }
}

fn display(value: &V) -> String {
    match value {
        V::Undefined => String::new(),
        V::None => String::from("None"),
        V::Bool(value) => String::from(if *value { "True" } else { "False" }),
        V::Int(value) => format!("{value}"),
        V::Float(value) => python_float(*value),
        V::Str(text) => String::from(&**text),
        V::List(items) => format!(
            "[{}]",
            items.iter().map(repr).collect::<Vec<_>>().join(", ")
        ),
        V::Map(entries) => {
            format!(
                "{{{}}}",
                entries
                    .iter()
                    .map(|(key, value)| format!(
                        "{}: {}",
                        repr_text(key),
                        repr(value)
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
        V::Namespace(_) => String::from("<Namespace>"),
        V::Method(_) | V::Function(_) | V::Macro(_) => {
            String::from("<function>")
        }
    }
}

fn json_text(text: &str, out: &mut String, ascii: bool) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if u32::from(c) < 0x20 || (ascii && !c.is_ascii()) => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `json.dumps(value, ensure_ascii=ascii, indent=indent, sort_keys=sort)`.
fn json(
    value: &V,
    indent: Option<usize>,
    sort: bool,
    ascii: bool,
    depth: usize,
    out: &mut String,
) {
    let (item, key) = if indent.is_some() {
        (",", ": ")
    } else {
        (", ", ": ")
    };
    let newline = |out: &mut String, depth: usize| {
        if let Some(width) = indent {
            out.push('\n');
            for _ in 0..width * depth {
                out.push(' ');
            }
        }
    };
    match value {
        V::Undefined | V::None => out.push_str("null"),
        V::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
        V::Int(value) => {
            let _ = write!(out, "{value}");
        }
        V::Float(value) => out.push_str(&if value.is_finite() {
            python_float(*value)
        } else if value.is_nan() {
            String::from("NaN")
        } else if *value > 0.0 {
            String::from("Infinity")
        } else {
            String::from("-Infinity")
        }),
        V::Str(text) => json_text(text, out, ascii),
        V::List(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (index, element) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(item);
                }
                newline(out, depth + 1);
                json(element, indent, sort, ascii, depth + 1, out);
            }
            newline(out, depth);
            out.push(']');
        }
        V::Map(_) | V::Namespace(_) => {
            let mut entries: Vec<(Rc<str>, V)> = match value {
                V::Map(entries) => entries.as_ref().clone(),
                V::Namespace(entries) => entries.borrow().clone(),
                _ => Vec::new(),
            };
            if sort {
                entries.sort_by(|a, b| a.0.cmp(&b.0));
            }
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (index, (name, element)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push_str(item);
                }
                newline(out, depth + 1);
                json_text(name, out, ascii);
                out.push_str(key);
                json(element, indent, sort, ascii, depth + 1, out);
            }
            newline(out, depth);
            out.push('}');
        }
        _ => out.push_str("null"),
    }
}

// ---------------------------------------------------------------------------------------------
// JSON documents as template values, keys in document order.

/// The JSON reader `from_json` runs over a document.
struct Json<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Json<'_> {
    fn blank(&mut self) {
        while self
            .bytes
            .get(self.at)
            .is_some_and(|byte| byte.is_ascii_whitespace())
        {
            self.at += 1;
        }
    }

    fn text(&mut self) -> Option<String> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let byte = *self.bytes.get(self.at)?;
            self.at += 1;
            match byte {
                b'"' => return Some(out),
                b'\\' => {
                    let escape = *self.bytes.get(self.at)?;
                    self.at += 1;
                    match escape {
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'u' => {
                            let unit = |at: usize| {
                                core::str::from_utf8(
                                    self.bytes.get(at..at + 4)?,
                                )
                                .ok()
                                .and_then(
                                    |hex| u32::from_str_radix(hex, 16).ok(),
                                )
                            };
                            let first = unit(self.at)?;
                            self.at += 4;
                            let point = if (0xD800..0xDC00).contains(&first)
                                && self.bytes.get(self.at..self.at + 2)
                                    == Some(b"\\u")
                            {
                                let second = unit(self.at + 2)?;
                                self.at += 6;
                                0x10000
                                    + ((first - 0xD800) << 10)
                                    + (second - 0xDC00)
                            } else {
                                first
                            };
                            out.push(
                                char::from_u32(point).unwrap_or('\u{fffd}'),
                            );
                        }
                        other => out.push(char::from(other)),
                    }
                }
                _ => {
                    let start = self.at - 1;
                    let mut end = self.at;
                    while self
                        .bytes
                        .get(end)
                        .is_some_and(|byte| *byte != b'"' && *byte != b'\\')
                    {
                        end += 1;
                    }
                    out.push_str(
                        core::str::from_utf8(&self.bytes[start..end]).ok()?,
                    );
                    self.at = end;
                }
            }
        }
    }

    fn value(&mut self) -> Option<V> {
        self.blank();
        let byte = *self.bytes.get(self.at)?;
        Some(match byte {
            b'{' => {
                self.at += 1;
                let mut entries = Vec::new();
                loop {
                    self.blank();
                    match self.bytes.get(self.at)? {
                        b'}' => {
                            self.at += 1;
                            break;
                        }
                        b',' => self.at += 1,
                        b'"' => {
                            let key = self.text()?;
                            self.blank();
                            if self.bytes.get(self.at) != Some(&b':') {
                                return None;
                            }
                            self.at += 1;
                            let value = self.value()?;
                            entries.push((Rc::from(key.as_str()), value));
                        }
                        _ => return None,
                    }
                }
                V::Map(Rc::new(entries))
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                loop {
                    self.blank();
                    match self.bytes.get(self.at)? {
                        b']' => {
                            self.at += 1;
                            break;
                        }
                        b',' => self.at += 1,
                        _ => items.push(self.value()?),
                    }
                }
                V::List(Rc::new(items))
            }
            b'"' => V::Str(Rc::from(self.text()?.as_str())),
            b't' if self.bytes[self.at..].starts_with(b"true") => {
                self.at += 4;
                V::Bool(true)
            }
            b'f' if self.bytes[self.at..].starts_with(b"false") => {
                self.at += 5;
                V::Bool(false)
            }
            b'n' if self.bytes[self.at..].starts_with(b"null") => {
                self.at += 4;
                V::None
            }
            _ => {
                let start = self.at;
                while self.bytes.get(self.at).is_some_and(|byte| {
                    matches!(
                        byte,
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                }) {
                    self.at += 1;
                }
                let text =
                    core::str::from_utf8(&self.bytes[start..self.at]).ok()?;
                match text.parse::<i64>() {
                    Ok(value) => V::Int(value),
                    Err(_) => V::Float(text.parse().ok()?),
                }
            }
        })
    }
}

/// A JSON document as a template value, keys in document order.
pub fn from_json(bytes: &[u8]) -> Option<V> {
    Json { bytes, at: 0 }.value()
}

// ---------------------------------------------------------------------------------------------
// Expressions

/// One template expression.
#[derive(Clone, Debug)]
enum Expr {
    Literal(V),
    Name(String),
    List(Vec<Expr>),
    Dict(Vec<(Expr, Expr)>),
    Attr(Box<Expr>, String),
    Item(Box<Expr>, Box<Expr>),
    Slice(
        Box<Expr>,
        Option<Box<Expr>>,
        Option<Box<Expr>>,
        Option<Box<Expr>>,
    ),
    Call(Box<Expr>, Vec<Expr>, Vec<(String, Expr)>),
    Filter(Box<Expr>, String, Vec<Expr>, Vec<(String, Expr)>),
    Is(Box<Expr>, String, Vec<Expr>, bool),
    Negate(Box<Expr>),
    Binary(String, Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Cond(Box<Expr>, Box<Expr>, Option<Box<Expr>>),
}

/// One expression token.
#[derive(Clone, Debug, PartialEq)]
enum Token {
    Name(String),
    Str(String),
    Int(i64),
    Float(f64),
    Op(&'static str),
}

fn lex(source: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut at = 0usize;
    while at < chars.len() {
        let c = chars[at];
        if c.is_whitespace() {
            at += 1;
        } else if c.is_alphabetic() || c == '_' {
            let start = at;
            while at < chars.len()
                && (chars[at].is_alphanumeric() || chars[at] == '_')
            {
                at += 1;
            }
            tokens.push(Token::Name(chars[start..at].iter().collect()));
        } else if c.is_ascii_digit() {
            let start = at;
            while at < chars.len()
                && (chars[at].is_ascii_digit() || chars[at] == '_')
            {
                at += 1;
            }
            let mut float = false;
            if at + 1 < chars.len()
                && chars[at] == '.'
                && chars[at + 1].is_ascii_digit()
            {
                float = true;
                at += 1;
                while at < chars.len() && chars[at].is_ascii_digit() {
                    at += 1;
                }
            }
            if at < chars.len() && (chars[at] == 'e' || chars[at] == 'E') {
                float = true;
                at += 1;
                if at < chars.len() && (chars[at] == '+' || chars[at] == '-') {
                    at += 1;
                }
                while at < chars.len() && chars[at].is_ascii_digit() {
                    at += 1;
                }
            }
            let text: String =
                chars[start..at].iter().filter(|c| **c != '_').collect();
            tokens.push(if float {
                Token::Float(
                    text.parse().map_err(|_| format!("bad number {text}"))?,
                )
            } else {
                Token::Int(
                    text.parse().map_err(|_| format!("bad number {text}"))?,
                )
            });
        } else if c == '\'' || c == '"' {
            at += 1;
            let mut text = String::new();
            while at < chars.len() && chars[at] != c {
                if chars[at] == '\\' && at + 1 < chars.len() {
                    at += 1;
                    text.push(match chars[at] {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        '0' => '\0',
                        other => other,
                    });
                } else {
                    text.push(chars[at]);
                }
                at += 1;
            }
            at += 1;
            tokens.push(Token::Str(text));
        } else {
            let rest: String =
                chars[at..(at + 2).min(chars.len())].iter().collect();
            let operator = OPERATORS
                .iter()
                .find(|operator| rest.starts_with(**operator))
                .ok_or_else(|| format!("unexpected {c:?}"))?;
            at += operator.chars().count();
            tokens.push(Token::Op(operator));
        }
    }
    Ok(tokens)
}

/// The expression parser: the tokens and its cursor.
struct Parser {
    tokens: Vec<Token>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn op(&mut self, operator: &str) -> bool {
        if matches!(self.peek(), Some(Token::Op(found)) if *found == operator) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn keyword(&mut self, word: &str) -> bool {
        if matches!(self.peek(), Some(Token::Name(found)) if found == word) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn keyword_ahead(&self, word: &str, offset: usize) -> bool {
        matches!(self.tokens.get(self.at + offset), Some(Token::Name(found)) if found == word)
    }

    fn expect(&mut self, operator: &str) -> Result<(), String> {
        if self.op(operator) {
            Ok(())
        } else {
            Err(format!("expected {operator:?} at {:?}", self.peek()))
        }
    }

    fn name(&mut self) -> Result<String, String> {
        match self.peek().cloned() {
            Some(Token::Name(name)) => {
                self.at += 1;
                Ok(name)
            }
            other => Err(format!("expected a name, found {other:?}")),
        }
    }

    fn expression(&mut self) -> Result<Expr, String> {
        let value = self.or()?;
        if self.keyword("if") {
            let condition = self.or()?;
            let otherwise = if self.keyword("else") {
                Some(Box::new(self.expression()?))
            } else {
                None
            };
            return Ok(Expr::Cond(
                Box::new(condition),
                Box::new(value),
                otherwise,
            ));
        }
        Ok(value)
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut left = self.and()?;
        while self.keyword("or") {
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut left = self.not()?;
        while self.keyword("and") {
            left = Expr::And(Box::new(left), Box::new(self.not()?));
        }
        Ok(left)
    }

    fn not(&mut self) -> Result<Expr, String> {
        if self.keyword("not") {
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.compare()
    }

    fn compare(&mut self) -> Result<Expr, String> {
        let left = self.concat()?;
        let operator = match self.peek() {
            Some(Token::Op(operator))
                if ["==", "!=", "<", ">", "<=", ">="].contains(operator) =>
            {
                String::from(*operator)
            }
            Some(Token::Name(word)) if word == "in" => String::from("in"),
            Some(Token::Name(word))
                if word == "not" && self.keyword_ahead("in", 1) =>
            {
                self.at += 1;
                String::from("not in")
            }
            _ => return Ok(left),
        };
        self.at += 1;
        let right = self.concat()?;
        Ok(Expr::Binary(operator, Box::new(left), Box::new(right)))
    }

    fn concat(&mut self) -> Result<Expr, String> {
        let mut left = self.sum()?;
        while self.op("~") {
            left = Expr::Binary(
                String::from("~"),
                Box::new(left),
                Box::new(self.sum()?),
            );
        }
        Ok(left)
    }

    fn sum(&mut self) -> Result<Expr, String> {
        let mut left = self.product()?;
        loop {
            let operator = if self.op("+") {
                "+"
            } else if self.op("-") {
                "-"
            } else {
                return Ok(left);
            };
            left = Expr::Binary(
                String::from(operator),
                Box::new(left),
                Box::new(self.product()?),
            );
        }
    }

    fn product(&mut self) -> Result<Expr, String> {
        let mut left = self.power()?;
        loop {
            let operator = if self.op("*") {
                "*"
            } else if self.op("//") {
                "//"
            } else if self.op("/") {
                "/"
            } else if self.op("%") {
                "%"
            } else {
                return Ok(left);
            };
            left = Expr::Binary(
                String::from(operator),
                Box::new(left),
                Box::new(self.power()?),
            );
        }
    }

    fn power(&mut self) -> Result<Expr, String> {
        let left = self.unary()?;
        if self.op("**") {
            return Ok(Expr::Binary(
                String::from("**"),
                Box::new(left),
                Box::new(self.unary()?),
            ));
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr, String> {
        if self.op("-") {
            let inner = self.unary_bare()?;
            return self.filters(Expr::Negate(Box::new(inner)));
        }
        if self.op("+") {
            return self.unary();
        }
        let primary = self.primary()?;
        let postfix = self.postfix(primary)?;
        self.filters(postfix)
    }

    fn unary_bare(&mut self) -> Result<Expr, String> {
        if self.op("-") {
            return Ok(Expr::Negate(Box::new(self.unary_bare()?)));
        }
        let primary = self.primary()?;
        self.postfix(primary)
    }

    fn arguments(&mut self) -> Result<Arguments, String> {
        let mut positional = Vec::new();
        let mut named = Vec::new();
        while !self.op(")") {
            if let (Some(Token::Name(name)), Some(Token::Op("="))) = (
                self.tokens.get(self.at).cloned(),
                self.tokens.get(self.at + 1),
            ) {
                self.at += 2;
                named.push((name, self.expression()?));
            } else {
                positional.push(self.expression()?);
            }
            if !self.op(",") {
                self.expect(")")?;
                break;
            }
        }
        Ok((positional, named))
    }

    fn postfix(&mut self, mut node: Expr) -> Result<Expr, String> {
        loop {
            if self.op(".") {
                let name = match self.peek().cloned() {
                    Some(Token::Name(name)) => name,
                    Some(Token::Int(index)) => format!("{index}"),
                    other => return Err(format!("bad attribute {other:?}")),
                };
                self.at += 1;
                node = Expr::Attr(Box::new(node), name);
            } else if self.op("[") {
                let mut parts: Vec<Option<Box<Expr>>> = vec![None];
                let mut slice = false;
                loop {
                    if self.op("]") {
                        break;
                    }
                    if self.op(":") {
                        slice = true;
                        parts.push(None);
                        continue;
                    }
                    let value = self.expression()?;
                    *parts.last_mut().unwrap_or(&mut None) =
                        Some(Box::new(value));
                }
                node =
                    if slice {
                        parts.resize(3, None);
                        let mut parts = parts.into_iter();
                        Expr::Slice(
                            Box::new(node),
                            parts.next().flatten(),
                            parts.next().flatten(),
                            parts.next().flatten(),
                        )
                    } else {
                        Expr::Item(
                            Box::new(node),
                            parts.into_iter().next().flatten().ok_or_else(
                                || String::from("empty subscript"),
                            )?,
                        )
                    };
            } else if self.op("(") {
                let (positional, named) = self.arguments()?;
                node = Expr::Call(Box::new(node), positional, named);
            } else {
                return Ok(node);
            }
        }
    }

    fn filters(&mut self, mut node: Expr) -> Result<Expr, String> {
        loop {
            if self.op("|") {
                let name = self.name()?;
                let (positional, named) = if self.op("(") {
                    self.arguments()?
                } else {
                    (Vec::new(), Vec::new())
                };
                node = Expr::Filter(Box::new(node), name, positional, named);
            } else if self.keyword("is") {
                let negate = self.keyword("not");
                let name = self.name()?;
                let arguments = if self.op("(") {
                    self.arguments()?.0
                } else {
                    match self.peek() {
                        Some(
                            Token::Str(_) | Token::Int(_) | Token::Float(_),
                        ) => vec![self.primary()?],
                        Some(Token::Name(word))
                            if ![
                                "else",
                                "or",
                                "and",
                                "if",
                                "in",
                                "is",
                                "not",
                                "for",
                                "recursive",
                            ]
                            .contains(&word.as_str()) =>
                        {
                            vec![self.primary()?]
                        }
                        _ => Vec::new(),
                    }
                };
                node = Expr::Is(Box::new(node), name, arguments, negate);
            } else {
                return Ok(node);
            }
        }
    }

    fn primary(&mut self) -> Result<Expr, String> {
        let token = self
            .peek()
            .cloned()
            .ok_or_else(|| String::from("unexpected end of expression"))?;
        self.at += 1;
        Ok(match token {
            Token::Str(mut text) => {
                while let Some(Token::Str(more)) = self.peek().cloned() {
                    self.at += 1;
                    text.push_str(&more);
                }
                Expr::Literal(V::text(&text))
            }
            Token::Int(value) => Expr::Literal(V::Int(value)),
            Token::Float(value) => Expr::Literal(V::Float(value)),
            Token::Name(name) => match name.as_str() {
                "true" | "True" => Expr::Literal(V::Bool(true)),
                "false" | "False" => Expr::Literal(V::Bool(false)),
                "none" | "None" => Expr::Literal(V::None),
                _ => Expr::Name(name),
            },
            Token::Op("(") => {
                let first = self.expression()?;
                if self.op(",") {
                    let mut items = vec![first];
                    while !self.op(")") {
                        items.push(self.expression()?);
                        if !self.op(",") {
                            self.expect(")")?;
                            break;
                        }
                    }
                    Expr::List(items)
                } else {
                    self.expect(")")?;
                    first
                }
            }
            Token::Op("[") => {
                let mut items = Vec::new();
                while !self.op("]") {
                    items.push(self.expression()?);
                    if !self.op(",") {
                        self.expect("]")?;
                        break;
                    }
                }
                Expr::List(items)
            }
            Token::Op("{") => {
                let mut entries = Vec::new();
                while !self.op("}") {
                    let key = self.expression()?;
                    self.expect(":")?;
                    entries.push((key, self.expression()?));
                    if !self.op(",") {
                        self.expect("}")?;
                        break;
                    }
                }
                Expr::Dict(entries)
            }
            other => return Err(format!("unexpected {other:?}")),
        })
    }
}

fn parse_expression(source: &str) -> Result<Expr, String> {
    let mut parser = Parser {
        tokens: lex(source)?,
        at: 0,
    };
    let expression = parser.expression()?;
    if parser.at != parser.tokens.len() {
        return Err(format!(
            "unexpected {:?} in {{{{ {source} }}}}",
            parser.tokens[parser.at]
        ));
    }
    Ok(expression)
}

// ---------------------------------------------------------------------------------------------
// Statements

/// The target of a `{% set %}`.
#[derive(Clone, Debug)]
enum Target {
    Names(Vec<String>),
    Attr(String, String),
}

/// One template statement.
#[derive(Clone, Debug)]
enum Stmt {
    Text(String),
    Emit(Expr),
    If(Vec<(Expr, Vec<Stmt>)>, Vec<Stmt>),
    For {
        targets: Vec<String>,
        items: Expr,
        condition: Option<Expr>,
        body: Vec<Stmt>,
        otherwise: Vec<Stmt>,
    },
    Set(Target, Expr),
    SetBlock(String, Vec<Stmt>),
    Macro(String, Rc<Macro>),
    Do(Expr),
    Break,
    Continue,
}

/// One piece of the template source: text, an expression or a statement.
enum Piece {
    Text(String),
    Emit(String),
    Tag(String),
}

/// Splits the source into text, `{{ }}` and `{% %}` pieces, applying the
/// `-` markers, `trim_blocks` and `lstrip_blocks`.
fn pieces(source: &str) -> Result<Vec<Piece>, String> {
    let mut out: Vec<Piece> = Vec::new();
    let mut rest = source;
    let mut trim_next = false;
    let mut newline_next = false;
    loop {
        let next = ["{{", "{%", "{#"]
            .iter()
            .filter_map(|open| rest.find(open).map(|at| (at, *open)))
            .min_by_key(|(at, _)| *at);
        let (text, tag) = match next {
            Some((at, open)) => (&rest[..at], Some(open)),
            None => (rest, None),
        };
        let mut text = String::from(text);
        if trim_next {
            text = String::from(text.trim_start());
        } else if newline_next {
            if let Some(stripped) = text.strip_prefix('\n') {
                text = String::from(stripped);
            } else if let Some(stripped) = text.strip_prefix("\r\n") {
                text = String::from(stripped);
            }
        }
        let Some(open) = tag else {
            out.push(Piece::Text(text));
            break;
        };
        let body_start = next.map_or(0, |(at, _)| at) + 2;
        let close = match open {
            "{{" => "}}",
            "{%" => "%}",
            _ => "#}",
        };
        let end = rest[body_start..]
            .find(close)
            .ok_or_else(|| format!("unclosed {open}"))?
            + body_start;
        let mut inner = &rest[body_start..end];
        let strip_before = inner.starts_with('-');
        let keep_before = inner.starts_with('+');
        if strip_before || keep_before {
            inner = &inner[1..];
        }
        let strip_after = inner.ends_with('-');
        if strip_after || inner.ends_with('+') {
            inner = &inner[..inner.len() - 1];
        }
        if strip_before {
            text = String::from(text.trim_end());
        } else if open != "{{" && !keep_before {
            // lstrip_blocks: the tag opens its source line after blanks only.
            let raw = match next {
                Some((at, _)) => &rest[..at],
                None => rest,
            };
            let line_start = raw.rfind('\n').map_or(out.is_empty(), |_| true);
            let tail = &raw[raw.rfind('\n').map_or(0, |at| at + 1)..];
            if line_start && tail.chars().all(|c| c == ' ' || c == '\t') {
                let kept = text.trim_end_matches([' ', '\t']).len();
                text.truncate(kept);
            }
        }
        out.push(Piece::Text(text));
        match open {
            "{{" => out.push(Piece::Emit(String::from(inner.trim()))),
            "{%" => out.push(Piece::Tag(String::from(inner.trim()))),
            _ => {}
        }
        trim_next = strip_after;
        newline_next = open != "{{";
        rest = &rest[end + 2..];
    }
    Ok(out)
}

/// The statement builder over the source pieces.
struct Builder {
    pieces: Vec<Piece>,
    at: usize,
}

impl Builder {
    /// Statements up to one of `ends`; answers the ending tag's text.
    fn block(
        &mut self,
        ends: &[&str],
    ) -> Result<(Vec<Stmt>, Option<String>), String> {
        let mut body = Vec::new();
        while self.at < self.pieces.len() {
            let index = self.at;
            self.at += 1;
            match &self.pieces[index] {
                Piece::Text(text) => {
                    if !text.is_empty() {
                        body.push(Stmt::Text(text.clone()));
                    }
                }
                Piece::Emit(source) => {
                    body.push(Stmt::Emit(parse_expression(source)?))
                }
                Piece::Tag(source) => {
                    let source = source.clone();
                    let word = source.split_whitespace().next().unwrap_or("");
                    if ends.contains(&word) {
                        return Ok((body, Some(source)));
                    }
                    body.push(self.statement(&source)?);
                }
            }
        }
        if ends.is_empty() {
            Ok((body, None))
        } else {
            Err(format!("missing {}", ends.join(" or ")))
        }
    }

    fn statement(&mut self, source: &str) -> Result<Stmt, String> {
        let (word, rest) = source
            .split_once(char::is_whitespace)
            .unwrap_or((source, ""));
        let rest = rest.trim();
        Ok(match word {
            "if" => {
                let mut branches = Vec::new();
                let mut condition = parse_expression(rest)?;
                let mut otherwise = Vec::new();
                loop {
                    let (body, end) = self.block(&["elif", "else", "endif"])?;
                    branches.push((condition, body));
                    let end = end.unwrap_or_default();
                    if let Some(next) = end.strip_prefix("elif") {
                        condition = parse_expression(next.trim())?;
                    } else if end == "else" {
                        otherwise = self.block(&["endif"])?.0;
                        break;
                    } else {
                        break;
                    }
                }
                Stmt::If(branches, otherwise)
            }
            "for" => {
                let mut parser = Parser {
                    tokens: lex(rest)?,
                    at: 0,
                };
                let mut targets = vec![parser.name()?];
                while parser.op(",") {
                    targets.push(parser.name()?);
                }
                if !parser.keyword("in") {
                    return Err(String::from("for without in"));
                }
                let items = parser.or()?;
                let condition = if parser.keyword("if") {
                    Some(parser.expression()?)
                } else {
                    None
                };
                parser.keyword("recursive");
                let (body, end) = self.block(&["else", "endfor"])?;
                let otherwise = if end.as_deref() == Some("else") {
                    self.block(&["endfor"])?.0
                } else {
                    Vec::new()
                };
                Stmt::For {
                    targets,
                    items,
                    condition,
                    body,
                    otherwise,
                }
            }
            "set" => match rest.split_once('=') {
                Some((target, value))
                    if !target.contains(['(', '[', '"', '\'']) =>
                {
                    let target = target.trim();
                    let target = match target.split_once('.') {
                        Some((name, attr)) => Target::Attr(
                            String::from(name.trim()),
                            String::from(attr.trim()),
                        ),
                        None => Target::Names(
                            target
                                .split(',')
                                .map(|name| String::from(name.trim()))
                                .collect(),
                        ),
                    };
                    Stmt::Set(target, parse_expression(value.trim())?)
                }
                _ => Stmt::SetBlock(
                    String::from(rest),
                    self.block(&["endset"])?.0,
                ),
            },
            "macro" => {
                let mut parser = Parser {
                    tokens: lex(rest)?,
                    at: 0,
                };
                let name = parser.name()?;
                parser.expect("(")?;
                let mut params = Vec::new();
                while !parser.op(")") {
                    let param = parser.name()?;
                    let default = if parser.op("=") {
                        Some(parser.expression()?)
                    } else {
                        None
                    };
                    params.push((param, default));
                    if !parser.op(",") {
                        parser.expect(")")?;
                        break;
                    }
                }
                let body = self.block(&["endmacro"])?.0;
                Stmt::Macro(name, Rc::new(Macro { params, body }))
            }
            "do" => Stmt::Do(parse_expression(rest)?),
            "break" => Stmt::Break,
            "continue" => Stmt::Continue,
            "generation" => Stmt::If(
                vec![(
                    Expr::Literal(V::Bool(true)),
                    self.block(&["endgeneration"])?.0,
                )],
                Vec::new(),
            ),
            _ => return Err(format!("unsupported tag {word}")),
        })
    }
}

/// A parsed template.
#[derive(Debug)]
pub struct Template {
    body: Vec<Stmt>,
}

/// How a statement list ends: normally, on `break` or on `continue`.
enum Flow {
    Normal,
    Break,
    Continue,
}

/// The variables of one render: the frames of the enclosing blocks.
struct Scope {
    frames: Vec<BTreeMap<String, V>>,
    now: i64,
}

fn number_value(value: f64) -> V {
    V::Float(value)
}

fn equal(left: &V, right: &V) -> bool {
    match (left, right) {
        (V::Str(a), V::Str(b)) => a == b,
        (V::List(a), V::List(b)) => {
            a.len() == b.len()
                && a.iter().zip(b.iter()).all(|(a, b)| equal(a, b))
        }
        (V::Map(a), V::Map(b)) => {
            a.len() == b.len()
                && a.iter().all(|(key, value)| {
                    b.iter()
                        .any(|(other, more)| other == key && equal(value, more))
                })
        }
        (V::None, V::None) | (V::Undefined, V::Undefined) => true,
        _ => match (left.number(), right.number()) {
            (Some(a), Some(b))
                if !matches!(left, V::Str(_))
                    && !matches!(right, V::Str(_)) =>
            {
                a == b
            }
            _ => false,
        },
    }
}

fn order(left: &V, right: &V) -> Result<core::cmp::Ordering, String> {
    match (left, right) {
        (V::Str(a), V::Str(b)) => Ok(a.cmp(b)),
        _ => match (left.number(), right.number()) {
            (Some(a), Some(b)) => a
                .partial_cmp(&b)
                .ok_or_else(|| String::from("unordered numbers")),
            _ => Err(format!(
                "cannot order {} and {}",
                display(left),
                display(right)
            )),
        },
    }
}

fn index_of(length: usize, index: i64) -> Option<usize> {
    let index = if index < 0 {
        index + length.to_i64()
    } else {
        index
    };
    usize::try_from(index).ok().filter(|index| *index < length)
}

fn strftime(now: i64, format: &str) -> String {
    let days = now.div_euclid(86_400);
    let seconds = now.rem_euclid(86_400);
    // Civil date from days since the epoch (proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let weekday = DAYS[usize::try_from(days.rem_euclid(7)).unwrap_or(0)];
    let month_name = MONTHS[usize::try_from(month - 1).unwrap_or(0)];
    let mut out = String::new();
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('d') => {
                let _ = write!(out, "{day:02}");
            }
            Some('-') => match chars.next() {
                Some('d') => {
                    let _ = write!(out, "{day}");
                }
                Some('m') => {
                    let _ = write!(out, "{month}");
                }
                Some(other) => out.push(other),
                None => {}
            },
            Some('m') => {
                let _ = write!(out, "{month:02}");
            }
            Some('Y') => {
                let _ = write!(out, "{year}");
            }
            Some('y') => {
                let _ = write!(out, "{:02}", year % 100);
            }
            Some('b') => out.push_str(&month_name[..3]),
            Some('B') => out.push_str(month_name),
            Some('a') => out.push_str(&weekday[..3]),
            Some('A') => out.push_str(weekday),
            Some('H') => {
                let _ = write!(out, "{:02}", seconds / 3600);
            }
            Some('M') => {
                let _ = write!(out, "{:02}", seconds / 60 % 60);
            }
            Some('S') => {
                let _ = write!(out, "{:02}", seconds % 60);
            }
            Some('%') => out.push('%'),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

impl Scope {
    fn lookup(&self, name: &str) -> V {
        for frame in self.frames.iter().rev() {
            if let Some(value) = frame.get(name) {
                return value.clone();
            }
        }
        match name {
            "raise_exception" | "namespace" | "range" | "strftime_now"
            | "dict" => V::Function(Rc::from(name)),
            _ => V::Undefined,
        }
    }

    fn assign(&mut self, name: &str, value: V) {
        if let Some(frame) = self.frames.last_mut() {
            frame.insert(String::from(name), value);
        }
    }

    fn eval(&mut self, expr: &Expr) -> Result<V, String> {
        Ok(match expr {
            Expr::Literal(value) => value.clone(),
            Expr::Name(name) => self.lookup(name),
            Expr::List(items) => V::List(Rc::new(
                items
                    .iter()
                    .map(|item| self.eval(item))
                    .collect::<Result<_, _>>()?,
            )),
            Expr::Dict(entries) => {
                let mut out = Vec::new();
                for (key, value) in entries {
                    let key = display(&self.eval(key)?);
                    out.push((Rc::from(key.as_str()), self.eval(value)?));
                }
                V::Map(Rc::new(out))
            }
            Expr::Attr(target, name) => {
                let target = self.eval(target)?;
                self.attribute(target, name)
            }
            Expr::Item(target, key) => {
                let target = self.eval(target)?;
                let key = self.eval(key)?;
                match (&target, &key) {
                    (V::List(items), V::Int(index)) => {
                        index_of(items.len(), *index)
                            .map(|at| items[at].clone())
                            .unwrap_or(V::Undefined)
                    }
                    (V::Str(text), V::Int(index)) => {
                        let chars: Vec<char> = text.chars().collect();
                        index_of(chars.len(), *index)
                            .map(|at| V::text(&chars[at].to_string()))
                            .unwrap_or(V::Undefined)
                    }
                    (_, V::Str(name)) => self.attribute(target.clone(), name),
                    _ => V::Undefined,
                }
            }
            Expr::Slice(target, start, stop, step) => {
                let target = self.eval(target)?;
                let mut bound =
                    |part: &Option<Box<Expr>>| -> Result<Option<i64>, String> {
                        match part {
                            Some(part) => match self.eval(part)? {
                                V::Int(value) => Ok(Some(value)),
                                V::None => Ok(None),
                                other => Err(format!(
                                    "bad slice bound {}",
                                    display(&other)
                                )),
                            },
                            None => Ok(None),
                        }
                    };
                let (start, stop, step) =
                    (bound(start)?, bound(stop)?, bound(step)?.unwrap_or(1));
                let items = target.items();
                let length = items.len().to_i64();
                let item = |at: i64| {
                    usize::try_from(at)
                        .ok()
                        .and_then(|at| items.get(at))
                        .cloned()
                };
                let clamp =
                    |value: i64, low: i64, high: i64| value.max(low).min(high);
                let resolve =
                    |value: i64| if value < 0 { value + length } else { value };
                let mut picked = Vec::new();
                if step > 0 {
                    let mut at = clamp(start.map_or(0, resolve), 0, length);
                    let end = clamp(stop.map_or(length, resolve), 0, length);
                    while at < end {
                        picked.extend(item(at));
                        at += step;
                    }
                } else if step < 0 {
                    let mut at = clamp(
                        start.map_or(length - 1, resolve),
                        -1,
                        length - 1,
                    );
                    let end = clamp(stop.map_or(-1, resolve), -1, length - 1);
                    while at > end {
                        picked.extend(item(at));
                        at += step;
                    }
                }
                match target {
                    V::Str(_) => {
                        V::text(&picked.iter().map(display).collect::<String>())
                    }
                    _ => V::List(Rc::new(picked)),
                }
            }
            Expr::Call(target, positional, named) => {
                let callee = self.eval(target)?;
                let positional = positional
                    .iter()
                    .map(|item| self.eval(item))
                    .collect::<Result<Vec<_>, _>>()?;
                let mut named_values = Vec::new();
                for (name, value) in named {
                    named_values.push((name.clone(), self.eval(value)?));
                }
                self.call(callee, positional, named_values)?
            }
            Expr::Filter(target, name, positional, named) => {
                let value = self.eval(target)?;
                let positional = positional
                    .iter()
                    .map(|item| self.eval(item))
                    .collect::<Result<Vec<_>, _>>()?;
                let mut named_values = Vec::new();
                for (key, item) in named {
                    named_values.push((key.clone(), self.eval(item)?));
                }
                self.filter(value, name, positional, named_values)?
            }
            Expr::Is(target, name, arguments, negate) => {
                let value = self.eval(target)?;
                let arguments = arguments
                    .iter()
                    .map(|item| self.eval(item))
                    .collect::<Result<Vec<_>, _>>()?;
                V::Bool(self.is(&value, name, &arguments)? != *negate)
            }
            Expr::Negate(inner) => match self.eval(inner)? {
                V::Int(value) => V::Int(-value),
                V::Float(value) => V::Float(-value),
                other => {
                    return Err(format!("cannot negate {}", display(&other)));
                }
            },
            Expr::Not(inner) => V::Bool(!self.eval(inner)?.truthy()),
            Expr::And(left, right) => {
                let left = self.eval(left)?;
                if left.truthy() {
                    self.eval(right)?
                } else {
                    left
                }
            }
            Expr::Or(left, right) => {
                let left = self.eval(left)?;
                if left.truthy() {
                    left
                } else {
                    self.eval(right)?
                }
            }
            Expr::Cond(condition, value, otherwise) => {
                if self.eval(condition)?.truthy() {
                    self.eval(value)?
                } else {
                    match otherwise {
                        Some(otherwise) => self.eval(otherwise)?,
                        None => V::Undefined,
                    }
                }
            }
            Expr::Binary(operator, left, right) => {
                let left = self.eval(left)?;
                let right = self.eval(right)?;
                self.binary(operator, left, right)?
            }
        })
    }

    fn binary(
        &mut self,
        operator: &str,
        left: V,
        right: V,
    ) -> Result<V, String> {
        Ok(match operator {
            "==" => V::Bool(equal(&left, &right)),
            "!=" => V::Bool(!equal(&left, &right)),
            "<" => V::Bool(order(&left, &right)?.is_lt()),
            ">" => V::Bool(order(&left, &right)?.is_gt()),
            "<=" => V::Bool(order(&left, &right)?.is_le()),
            ">=" => V::Bool(order(&left, &right)?.is_ge()),
            "in" | "not in" => {
                let found = match &right {
                    V::Str(text) => text.contains(&*display(&left)),
                    V::List(items) => {
                        items.iter().any(|item| equal(item, &left))
                    }
                    V::Map(entries) => {
                        entries.iter().any(|(key, _)| **key == *display(&left))
                    }
                    V::Namespace(entries) => entries
                        .borrow()
                        .iter()
                        .any(|(key, _)| **key == *display(&left)),
                    _ => false,
                };
                V::Bool(found == (operator == "in"))
            }
            "~" => V::text(&format!("{}{}", display(&left), display(&right))),
            "+" => match (&left, &right) {
                (V::Str(a), V::Str(b)) => V::text(&format!("{a}{b}")),
                (V::List(a), V::List(b)) => V::List(Rc::new(
                    a.iter().chain(b.iter()).cloned().collect(),
                )),
                (V::Int(a), V::Int(b)) => V::Int(a + b),
                _ => match (left.number(), right.number()) {
                    (Some(a), Some(b)) => number_value(a + b),
                    _ => {
                        return Err(format!(
                            "cannot add {} and {}",
                            repr(&left),
                            repr(&right)
                        ));
                    }
                },
            },
            "-" | "*" | "/" | "//" | "%" | "**" => {
                if let (V::Int(a), V::Int(b)) = (&left, &right) {
                    let (a, b) = (*a, *b);
                    return Ok(match operator {
                        "-" => V::Int(a - b),
                        "*" => V::Int(a * b),
                        "/" => V::Float(float(a) / float(b)),
                        "//" if b != 0 => V::Int(
                            a.div_euclid(b)
                                - i64::from(b < 0 && a.rem_euclid(b) != 0),
                        ),
                        "%" if b != 0 => V::Int(((a % b) + b) % b),
                        "**" if b >= 0 => {
                            V::Int(a.pow(u32::try_from(b).unwrap_or(0)))
                        }
                        _ => return Err(String::from("division by zero")),
                    });
                }
                if operator == "*"
                    && let (V::Str(text), V::Int(count))
                    | (V::Int(count), V::Str(text)) = (&left, &right)
                {
                    return Ok(V::text(
                        &text.repeat(usize::try_from(*count).unwrap_or(0)),
                    ));
                }
                let (Some(a), Some(b)) = (left.number(), right.number()) else {
                    return Err(format!("unsupported operands for {operator}"));
                };
                match operator {
                    "-" => V::Float(a - b),
                    "*" => V::Float(a * b),
                    "/" => V::Float(a / b),
                    "//" => V::Float(libm::floor(a / b)),
                    "%" => V::Float(a - b * libm::floor(a / b)),
                    _ => V::Float(libm::pow(a, b)),
                }
            }
            _ => return Err(format!("unsupported operator {operator}")),
        })
    }

    fn attribute(&mut self, target: V, name: &str) -> V {
        match &target {
            V::Map(_) | V::Namespace(_) => {
                let value = target.get(name);
                if matches!(value, V::Undefined)
                    && matches!(name, "items" | "keys" | "values" | "get")
                {
                    return V::Method(Rc::new((target, String::from(name))));
                }
                value
            }
            V::Str(_) | V::List(_) => {
                V::Method(Rc::new((target, String::from(name))))
            }
            _ => V::Undefined,
        }
    }

    fn call(
        &mut self,
        callee: V,
        positional: Vec<V>,
        named: Vec<(String, V)>,
    ) -> Result<V, String> {
        let argument = |index: usize| {
            positional.get(index).cloned().unwrap_or(V::Undefined)
        };
        match callee {
            V::Function(name) => Ok(match &*name {
                "raise_exception" => return Err(display(&argument(0))),
                "namespace" | "dict" => {
                    let mut entries: Vec<(Rc<str>, V)> = Vec::new();
                    if let V::Map(initial) = argument(0) {
                        entries.extend(initial.iter().cloned());
                    }
                    entries.extend(
                        named.into_iter().map(|(key, value)| {
                            (Rc::from(key.as_str()), value)
                        }),
                    );
                    if &*name == "dict" {
                        V::Map(Rc::new(entries))
                    } else {
                        V::Namespace(Rc::new(RefCell::new(entries)))
                    }
                }
                "range" => {
                    let numbers: Vec<i64> = positional
                        .iter()
                        .filter_map(|value| {
                            if let V::Int(value) = value {
                                Some(*value)
                            } else {
                                None
                            }
                        })
                        .collect();
                    let (start, stop, step) = match numbers.as_slice() {
                        [stop] => (0, *stop, 1),
                        [start, stop] => (*start, *stop, 1),
                        [start, stop, step] => (*start, *stop, *step),
                        _ => return Err(String::from("range takes integers")),
                    };
                    let mut items = Vec::new();
                    let mut at = start;
                    while (step > 0 && at < stop) || (step < 0 && at > stop) {
                        items.push(V::Int(at));
                        at += step;
                    }
                    V::List(Rc::new(items))
                }
                "strftime_now" => {
                    V::text(&strftime(self.now, &display(&argument(0))))
                }
                _ => V::Undefined,
            }),
            V::Macro(definition) => {
                let mut frame = BTreeMap::new();
                for (index, (param, default)) in
                    definition.params.iter().enumerate()
                {
                    let value = match positional.get(index) {
                        Some(value) => value.clone(),
                        None => {
                            match named.iter().find(|(name, _)| name == param) {
                                Some((_, value)) => value.clone(),
                                None => match default {
                                    Some(default) => self.eval(default)?,
                                    None => V::Undefined,
                                },
                            }
                        }
                    };
                    frame.insert(param.clone(), value);
                }
                self.frames.push(frame);
                let mut out = String::new();
                let result = self.run(&definition.body, &mut out);
                self.frames.pop();
                result?;
                Ok(V::text(&out))
            }
            V::Method(bound) => {
                let (target, name) = (&bound.0, bound.1.as_str());
                self.method(target, name, &positional)
            }
            other => Err(format!("{} is not callable", display(&other))),
        }
    }

    fn method(
        &mut self,
        target: &V,
        name: &str,
        arguments: &[V],
    ) -> Result<V, String> {
        let argument = |index: usize| arguments.get(index).map(display);
        Ok(match target {
            V::Str(text) => match name {
                "startswith" => {
                    V::Bool(text.starts_with(&*argument(0).unwrap_or_default()))
                }
                "endswith" => {
                    V::Bool(text.ends_with(&*argument(0).unwrap_or_default()))
                }
                "strip" | "lstrip" | "rstrip" => {
                    let set: Option<Vec<char>> =
                        argument(0).map(|chars| chars.chars().collect());
                    let matches = |c: char| {
                        set.as_ref()
                            .map_or(c.is_whitespace(), |set| set.contains(&c))
                    };
                    V::text(match name {
                        "strip" => text.trim_matches(matches),
                        "lstrip" => text.trim_start_matches(matches),
                        _ => text.trim_end_matches(matches),
                    })
                }
                "upper" => V::text(&text.to_uppercase()),
                "lower" => V::text(&text.to_lowercase()),
                "title" => V::text(&title(text)),
                "capitalize" => V::text(&capitalize(text)),
                "replace" => V::text(&text.replace(
                    &*argument(0).unwrap_or_default(),
                    &argument(1).unwrap_or_default(),
                )),
                "split" => {
                    let parts: Vec<V> = match argument(0) {
                        Some(separator)
                            if !matches!(arguments.first(), Some(V::None)) =>
                        {
                            text.split(separator.as_str())
                                .map(V::text)
                                .collect()
                        }
                        _ => text.split_whitespace().map(V::text).collect(),
                    };
                    V::List(Rc::new(parts))
                }
                "join" => V::text(
                    &arguments
                        .first()
                        .map(|items| {
                            items
                                .items()
                                .iter()
                                .map(display)
                                .collect::<Vec<_>>()
                                .join(text)
                        })
                        .unwrap_or_default(),
                ),
                "count" => V::Int(
                    i64::try_from(
                        text.matches(&*argument(0).unwrap_or_default()).count(),
                    )
                    .unwrap_or(0),
                ),
                "find" => {
                    V::Int(text.find(&*argument(0).unwrap_or_default()).map_or(
                        -1,
                        |at| {
                            i64::try_from(text[..at].chars().count())
                                .unwrap_or(-1)
                        },
                    ))
                }
                "isdigit" => V::Bool(
                    !text.is_empty()
                        && text.chars().all(|c| c.is_ascii_digit()),
                ),
                "format" => {
                    let mut out = String::new();
                    let mut parts = text.split("{}");
                    if let Some(first) = parts.next() {
                        out.push_str(first);
                    }
                    for (index, part) in parts.enumerate() {
                        out.push_str(&argument(index).unwrap_or_default());
                        out.push_str(part);
                    }
                    V::text(&out)
                }
                _ => return Err(format!("unsupported string method {name}")),
            },
            V::List(items) => match name {
                "index" => V::Int(
                    items
                        .iter()
                        .position(|item| {
                            arguments
                                .first()
                                .is_some_and(|wanted| equal(item, wanted))
                        })
                        .map_or(-1, |at| at.to_i64()),
                ),
                "count" => V::Int(
                    items
                        .iter()
                        .filter(|item| {
                            arguments
                                .first()
                                .is_some_and(|wanted| equal(item, wanted))
                        })
                        .count()
                        .to_i64(),
                ),
                _ => return Err(format!("unsupported list method {name}")),
            },
            V::Map(_) | V::Namespace(_) => {
                let entries: Vec<(Rc<str>, V)> = match target {
                    V::Map(entries) => entries.as_ref().clone(),
                    V::Namespace(entries) => entries.borrow().clone(),
                    _ => Vec::new(),
                };
                match name {
                    "items" => V::List(Rc::new(
                        entries
                            .into_iter()
                            .map(|(key, value)| {
                                V::List(Rc::new(vec![V::Str(key), value]))
                            })
                            .collect(),
                    )),
                    "keys" => V::List(Rc::new(
                        entries
                            .into_iter()
                            .map(|(key, _)| V::Str(key))
                            .collect(),
                    )),
                    "values" => V::List(Rc::new(
                        entries.into_iter().map(|(_, value)| value).collect(),
                    )),
                    "get" => {
                        let key = argument(0).unwrap_or_default();
                        entries
                            .into_iter()
                            .find(|(name, _)| **name == *key)
                            .map(|(_, value)| value)
                            .unwrap_or_else(|| {
                                arguments.get(1).cloned().unwrap_or(V::None)
                            })
                    }
                    _ => {
                        return Err(format!(
                            "unsupported mapping method {name}"
                        ));
                    }
                }
            }
            _ => return Err(format!("unsupported method {name}")),
        })
    }

    fn is(
        &mut self,
        value: &V,
        name: &str,
        arguments: &[V],
    ) -> Result<bool, String> {
        let argument = arguments.first().cloned().unwrap_or(V::Undefined);
        Ok(match name {
            "defined" => !matches!(value, V::Undefined),
            "undefined" => matches!(value, V::Undefined),
            "none" => matches!(value, V::None),
            "boolean" => matches!(value, V::Bool(_)),
            "true" => matches!(value, V::Bool(true)),
            "false" => matches!(value, V::Bool(false)),
            "string" => matches!(value, V::Str(_)),
            "number" => matches!(value, V::Int(_) | V::Float(_)),
            "integer" => matches!(value, V::Int(_)),
            "float" => matches!(value, V::Float(_)),
            "mapping" => matches!(value, V::Map(_) | V::Namespace(_)),
            "iterable" => matches!(value, V::List(_) | V::Map(_) | V::Str(_)),
            "sequence" => matches!(value, V::List(_) | V::Str(_) | V::Map(_)),
            "callable" => {
                matches!(value, V::Function(_) | V::Macro(_) | V::Method(_))
            }
            "equalto" | "eq" | "==" | "sameas" => equal(value, &argument),
            "ne" | "!=" => !equal(value, &argument),
            "lt" | "lessthan" | "<" => order(value, &argument)?.is_lt(),
            "gt" | "greaterthan" | ">" => order(value, &argument)?.is_gt(),
            "le" | "<=" => order(value, &argument)?.is_le(),
            "ge" | ">=" => order(value, &argument)?.is_ge(),
            "in" => matches!(
                self.binary("in", value.clone(), argument)?,
                V::Bool(true)
            ),
            "odd" => matches!(value, V::Int(number) if number % 2 != 0),
            "even" => matches!(value, V::Int(number) if number % 2 == 0),
            "divisibleby" => {
                matches!((value, &argument), (V::Int(a), V::Int(b)) if *b != 0 && a % b == 0)
            }
            "lower" => {
                matches!(value, V::Str(text) if text.chars().all(|c| !c.is_uppercase()))
            }
            "upper" => {
                matches!(value, V::Str(text) if text.chars().all(|c| !c.is_lowercase()))
            }
            _ => return Err(format!("unsupported `is {name}`")),
        })
    }

    fn filter(
        &mut self,
        value: V,
        name: &str,
        positional: Vec<V>,
        named: Vec<(String, V)>,
    ) -> Result<V, String> {
        let named_value = |key: &str| {
            named
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        };
        let argument = |index: usize, key: &str| {
            positional.get(index).cloned().or_else(|| named_value(key))
        };
        Ok(match name {
            "trim" | "strip" => V::text(display(&value).trim()),
            "length" | "count" => V::Int(match &value {
                V::Str(text) => text.chars().count().to_i64(),
                V::Namespace(entries) => entries.borrow().len().to_i64(),
                V::Map(entries) => entries.len().to_i64(),
                other => other.items().len().to_i64(),
            }),
            "tojson" => {
                let indent = argument(0, "indent").and_then(|indent| {
                    if let V::Int(width) = indent {
                        usize::try_from(width).ok()
                    } else {
                        None
                    }
                });
                let sort =
                    argument(1, "sort_keys").is_some_and(|sort| sort.truthy());
                let ascii = named_value("ensure_ascii")
                    .is_some_and(|ascii| ascii.truthy());
                let mut out = String::new();
                json(&value, indent, sort, ascii, 0, &mut out);
                V::text(&out)
            }
            "join" => {
                let separator = argument(0, "d")
                    .map(|separator| display(&separator))
                    .unwrap_or_default();
                let attribute = named_value("attribute")
                    .map(|attribute| display(&attribute));
                let parts: Vec<String> = value
                    .items()
                    .iter()
                    .map(|item| match &attribute {
                        Some(attribute) => display(&item.get(attribute)),
                        None => display(item),
                    })
                    .collect();
                V::text(&parts.join(&separator))
            }
            "upper" => V::text(&display(&value).to_uppercase()),
            "lower" => V::text(&display(&value).to_lowercase()),
            "title" => V::text(&title(&display(&value))),
            "capitalize" => V::text(&capitalize(&display(&value))),
            "replace" => V::text(&display(&value).replace(
                &*display(&argument(0, "old").unwrap_or(V::Undefined)),
                &display(&argument(1, "new").unwrap_or(V::Undefined)),
            )),
            "default" | "d" => {
                let boolean =
                    argument(1, "boolean").is_some_and(|flag| flag.truthy());
                if matches!(value, V::Undefined) || (boolean && !value.truthy())
                {
                    argument(0, "default_value").unwrap_or(V::text(""))
                } else {
                    value
                }
            }
            "list" => V::List(Rc::new(value.items())),
            "items" => self.method(&value, "items", &[])?,
            "first" => value.items().into_iter().next().unwrap_or(V::Undefined),
            "last" => value.items().into_iter().last().unwrap_or(V::Undefined),
            "reverse" => match &value {
                V::Str(text) => {
                    V::text(&text.chars().rev().collect::<String>())
                }
                _ => {
                    V::List(Rc::new(value.items().into_iter().rev().collect()))
                }
            },
            "sort" | "dictsort" => {
                let mut items = if name == "dictsort" {
                    self.method(&value, "items", &[])?.items()
                } else {
                    value.items()
                };
                let attribute = named_value("attribute")
                    .map(|attribute| display(&attribute));
                let key = |item: &V| match &attribute {
                    Some(attribute) => item.get(attribute),
                    None if name == "dictsort" => {
                        item.items().into_iter().next().unwrap_or(V::Undefined)
                    }
                    None => item.clone(),
                };
                items.sort_by(|a, b| {
                    order(&key(a), &key(b))
                        .unwrap_or(core::cmp::Ordering::Equal)
                });
                if argument(0, "reverse")
                    .is_some_and(|reverse| reverse.truthy())
                {
                    items.reverse();
                }
                V::List(Rc::new(items))
            }
            "unique" => {
                let mut kept: Vec<V> = Vec::new();
                for item in value.items() {
                    if !kept.iter().any(|seen| equal(seen, &item)) {
                        kept.push(item);
                    }
                }
                V::List(Rc::new(kept))
            }
            "string" | "safe" | "e" | "escape" => match name {
                "e" | "escape" => V::text(
                    &display(&value)
                        .replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;")
                        .replace('"', "&#34;")
                        .replace('\'', "&#39;"),
                ),
                _ => V::text(&display(&value)),
            },
            "int" => V::Int(match &value {
                V::Str(text) => text.trim().parse().unwrap_or(0),
                other => other.number().map_or(0, truncate),
            }),
            "float" => V::Float(match &value {
                V::Str(text) => text.trim().parse().unwrap_or(0.0),
                other => other.number().unwrap_or(0.0),
            }),
            "abs" => match value {
                V::Int(number) => V::Int(number.abs()),
                other => V::Float(other.number().unwrap_or(0.0).abs()),
            },
            "round" => {
                let digits = argument(0, "precision")
                    .and_then(|digits| {
                        if let V::Int(digits) = digits {
                            Some(digits)
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                let scale = libm::pow(10.0, float(digits));
                V::Float(
                    libm::round(value.number().unwrap_or(0.0) * scale) / scale,
                )
            }
            "sum" => {
                let mut total = V::Int(0);
                for item in value.items() {
                    total = self.binary("+", total, item)?;
                }
                total
            }
            "min" | "max" => {
                let items = value.items();
                let mut best: Option<V> = None;
                for item in items {
                    best = Some(match best {
                        None => item,
                        Some(current) => {
                            let ordering = order(&item, &current)?;
                            if (name == "min" && ordering.is_lt())
                                || (name == "max" && ordering.is_gt())
                            {
                                item
                            } else {
                                current
                            }
                        }
                    });
                }
                best.unwrap_or(V::Undefined)
            }
            "map" => {
                let attribute = named_value("attribute")
                    .map(|attribute| display(&attribute));
                let mut out = Vec::new();
                for item in value.items() {
                    out.push(match (&attribute, positional.first()) {
                        (Some(attribute), _) => item.get(attribute),
                        (None, Some(filter)) => self.filter(
                            item,
                            &display(filter),
                            positional[1..].to_vec(),
                            Vec::new(),
                        )?,
                        (None, None) => item,
                    });
                }
                V::List(Rc::new(out))
            }
            "select" | "reject" | "selectattr" | "rejectattr" => {
                let by_attribute = name.ends_with("attr");
                let keep_hits = name.starts_with("select");
                let (attribute, rest) = if by_attribute {
                    (
                        positional.first().map(display),
                        &positional[1.min(positional.len())..],
                    )
                } else {
                    (None, &positional[..])
                };
                let predicate = rest.first().map(display);
                let arguments =
                    rest.get(1..).map(<[V]>::to_vec).unwrap_or_default();
                let mut out = Vec::new();
                for item in value.items() {
                    let subject = match &attribute {
                        Some(attribute) => item.get(attribute),
                        None => item.clone(),
                    };
                    let hit = match &predicate {
                        Some(predicate) => {
                            self.is(&subject, predicate, &arguments)?
                        }
                        None => subject.truthy(),
                    };
                    if hit == keep_hits {
                        out.push(item);
                    }
                }
                V::List(Rc::new(out))
            }
            "indent" => {
                let width = argument(0, "width")
                    .and_then(|width| {
                        if let V::Int(width) = width {
                            usize::try_from(width).ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(4);
                let first =
                    argument(1, "first").is_some_and(|first| first.truthy());
                let blank =
                    argument(2, "blank").is_some_and(|blank| blank.truthy());
                let pad = " ".repeat(width);
                let text = display(&value);
                let mut out = String::new();
                for (index, line) in text.split('\n').enumerate() {
                    if index > 0 {
                        out.push('\n');
                    }
                    if (index > 0 || first) && (blank || !line.is_empty()) {
                        out.push_str(&pad);
                    }
                    out.push_str(line);
                }
                V::text(&out)
            }
            "wordcount" => {
                V::Int(display(&value).split_whitespace().count().to_i64())
            }
            _ => return Err(format!("unsupported filter {name}")),
        })
    }

    fn run(&mut self, body: &[Stmt], out: &mut String) -> Result<Flow, String> {
        for stmt in body {
            match stmt {
                Stmt::Text(text) => out.push_str(text),
                Stmt::Emit(expr) => {
                    let value = self.eval(expr)?;
                    out.push_str(&display(&value));
                }
                Stmt::If(branches, otherwise) => {
                    let mut taken = false;
                    for (condition, branch) in branches {
                        if self.eval(condition)?.truthy() {
                            taken = true;
                            match self.run(branch, out)? {
                                Flow::Normal => {}
                                flow => return Ok(flow),
                            }
                            break;
                        }
                    }
                    if !taken {
                        match self.run(otherwise, out)? {
                            Flow::Normal => {}
                            flow => return Ok(flow),
                        }
                    }
                }
                Stmt::For {
                    targets,
                    items,
                    condition,
                    body,
                    otherwise,
                } => {
                    let source = self.eval(items)?;
                    let mut entries = match &source {
                        V::Map(_) | V::Namespace(_) if targets.len() == 2 => {
                            self.method(&source, "items", &[])?.items()
                        }
                        _ => source.items(),
                    };
                    if let Some(condition) = condition {
                        let mut kept = Vec::new();
                        for entry in entries {
                            self.frames.push(BTreeMap::new());
                            self.bind(targets, &entry);
                            let keep = self.eval(condition);
                            self.frames.pop();
                            if keep?.truthy() {
                                kept.push(entry);
                            }
                        }
                        entries = kept;
                    }
                    if entries.is_empty() {
                        match self.run(otherwise, out)? {
                            Flow::Normal => {}
                            flow => return Ok(flow),
                        }
                        continue;
                    }
                    let length = entries.len();
                    for (index, entry) in entries.iter().enumerate() {
                        let mut frame = BTreeMap::new();
                        frame.insert(
                            String::from("loop"),
                            V::map(vec![
                                ("index", V::Int(index.to_i64() + 1)),
                                ("index0", V::Int(index.to_i64())),
                                ("revindex", V::Int((length - index).to_i64())),
                                (
                                    "revindex0",
                                    V::Int((length - index - 1).to_i64()),
                                ),
                                ("first", V::Bool(index == 0)),
                                ("last", V::Bool(index + 1 == length)),
                                ("length", V::Int(length.to_i64())),
                                (
                                    "previtem",
                                    if index > 0 {
                                        entries[index - 1].clone()
                                    } else {
                                        V::Undefined
                                    },
                                ),
                                (
                                    "nextitem",
                                    entries
                                        .get(index + 1)
                                        .cloned()
                                        .unwrap_or(V::Undefined),
                                ),
                            ]),
                        );
                        self.frames.push(frame);
                        self.bind(targets, entry);
                        let flow = self.run(body, out);
                        self.frames.pop();
                        if matches!(flow?, Flow::Break) {
                            break;
                        }
                    }
                }
                Stmt::Set(target, expr) => {
                    let value = self.eval(expr)?;
                    match target {
                        Target::Names(names) if names.len() == 1 => {
                            self.assign(&names[0], value)
                        }
                        Target::Names(names) => {
                            let items = value.items();
                            for (name, item) in names.iter().zip(items) {
                                self.assign(name, item);
                            }
                        }
                        Target::Attr(name, attribute) => {
                            match self.lookup(name) {
                                V::Namespace(entries) => {
                                    let mut entries = entries.borrow_mut();
                                    match entries
                                        .iter_mut()
                                        .find(|(key, _)| **key == **attribute)
                                    {
                                        Some(entry) => entry.1 = value,
                                        None => entries.push((
                                            Rc::from(attribute.as_str()),
                                            value,
                                        )),
                                    }
                                }
                                _ => {
                                    return Err(format!(
                                        "{name} is no namespace"
                                    ));
                                }
                            }
                        }
                    }
                }
                Stmt::SetBlock(name, body) => {
                    let mut captured = String::new();
                    self.run(body, &mut captured)?;
                    self.assign(name, V::text(&captured));
                }
                Stmt::Macro(name, definition) => {
                    self.assign(name, V::Macro(definition.clone()))
                }
                Stmt::Do(expr) => {
                    self.eval(expr)?;
                }
                Stmt::Break => return Ok(Flow::Break),
                Stmt::Continue => return Ok(Flow::Continue),
            }
        }
        Ok(Flow::Normal)
    }

    fn bind(&mut self, targets: &[String], entry: &V) {
        if targets.len() == 1 {
            self.assign(&targets[0], entry.clone());
        } else {
            for (name, item) in targets.iter().zip(entry.items()) {
                self.assign(name, item);
            }
        }
    }
}

fn title(text: &str) -> String {
    let mut out = String::new();
    let mut start = true;
    for c in text.chars() {
        if start {
            out.extend(c.to_uppercase());
        } else {
            out.extend(c.to_lowercase());
        }
        start = !c.is_alphanumeric();
    }
    out
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first
            .to_uppercase()
            .chain(chars.flat_map(char::to_lowercase))
            .collect(),
        None => String::new(),
    }
}

impl Template {
    /// Parses a template source.
    pub fn new(source: &str) -> Result<Self, String> {
        let mut builder = Builder {
            pieces: pieces(source)?,
            at: 0,
        };
        let (body, _) = builder.block(&[])?;
        Ok(Self { body })
    }

    /// Renders with the top-level variables `context`; `now` (seconds since
    /// the epoch) serves `strftime_now`.
    pub fn render(
        &self,
        context: Vec<(String, V)>,
        now: i64,
    ) -> Result<String, String> {
        let mut scope = Scope {
            frames: vec![context.into_iter().collect()],
            now,
        };
        let mut out = String::new();
        scope.run(&self.body, &mut out)?;
        Ok(out)
    }
}
