#![cfg_attr(feature = "std", allow(dead_code))]

use alloc::{
    borrow::Cow,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{fmt, fmt::Write as _, str};

use serde::{
    Serialize,
    de::{
        self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor,
    },
    ser::{
        self, Impossible, SerializeMap, SerializeSeq, SerializeStruct,
        SerializeStructVariant, SerializeTuple, SerializeTupleStruct,
        SerializeTupleVariant,
    },
};
use wasm_direct_core::primitive::ShortPrimitive;

use crate::codec::Error;

const TEXT_KEY: &str = "$text";
const VALUE_KEY: &str = "$value";

/// The largest XML document body this decoder will parse.
///
/// A Rust allocation cannot exceed [`isize::MAX`] bytes, so this is the widest
/// slice that can be handed here at all rather than a policy chosen for XML.
const MAX_XML_DOCUMENT_BYTES: usize = isize::MAX.to_usize();
const MAX_XML_DEPTH: usize = 256;

pub(crate) fn from_slice<T>(input: &[u8]) -> Result<T, Error>
where
    T: DeserializeOwned,
{
    cfg_select! {
        feature = "std" => {
            ::quick_xml::de::from_reader(input).map_err(|error| match error {
                ::quick_xml::DeError::UnexpectedEof => {
                    Error::unexpected_eof(error)
                }
                _ => Error::invalid(error),
            })
        }
        _ => {
            if input.len() > MAX_XML_DOCUMENT_BYTES {
                return Err(Error::unsupported(
                    "XML document exceeds the HTTP body limit",
                ));
            }
            let input = decode_document(input);
            let element = Parser::new(input.as_ref()).document()?;
            T::deserialize(Value::Root(element))
        }
    }
}

#[inline]
pub(crate) fn to_string<T>(value: &T) -> Result<String, Error>
where
    T: Serialize + ?Sized,
{
    let mut output = String::new();
    value.serialize(RootSerializer {
        output: &mut output,
    })?;
    Ok(output)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Element {
    name: String,
    attributes: Vec<(String, String)>,
    children: Vec<Node>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    Element(Element),
    Text(String),
}

struct Parser<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Parser<'a> {
    #[inline]
    const fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn document(mut self) -> Result<Element, Error> {
        if self.input.starts_with(&[0xef, 0xbb, 0xbf]) {
            self.offset = 3;
        }
        self.prolog()?;
        if self.offset == self.input.len() {
            return Err(Error::unexpected_eof("expected an XML root element"));
        }
        let (root, closed) = self.start_element()?;
        let root = if closed {
            root
        } else {
            let mut stack = Vec::with_capacity(8);
            stack.push(root);
            loop {
                if self.consume(b"</") {
                    let end = self.name()?;
                    self.whitespace();
                    self.expect(b">")?;
                    let completed = stack.pop().ok_or_else(|| {
                        Error::invalid("closing tag without an open element")
                    })?;
                    if end != completed.name {
                        return Err(Error::invalid(format!(
                            "mismatched closing tag: expected {:?}, got {end:?}",
                            completed.name,
                        )));
                    }
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(Node::Element(completed));
                    } else {
                        break completed;
                    }
                    continue;
                }
                if self.consume(b"<!--") {
                    self.take_until(b"-->", "unterminated XML comment")?;
                    continue;
                }
                if self.consume(b"<![CDATA[") {
                    let data = self.take_until(b"]]>", "unterminated CDATA")?;
                    let data = str::from_utf8(data)
                        .map_err(|_| Error::invalid("CDATA is not UTF-8"))?;
                    let parent = stack.last_mut().ok_or_else(|| {
                        Error::invalid("CDATA outside the root element")
                    })?;
                    push_text(
                        &mut parent.children,
                        normalize_line_endings(data, false),
                    );
                    continue;
                }
                if self.consume(b"<?") {
                    self.take_until(
                        b"?>",
                        "unterminated processing instruction",
                    )?;
                    continue;
                }
                if self.starts_with(b"<!") {
                    return Err(Error::unsupported(
                        "DTD and declarations inside elements are unsupported",
                    ));
                }
                if self.starts_with(b"<") {
                    if stack.len() >= MAX_XML_DEPTH {
                        return Err(Error::unsupported(format!(
                            "XML nesting exceeds the maximum depth of {MAX_XML_DEPTH}",
                        )));
                    }
                    let (element, closed) = self.start_element()?;
                    if closed {
                        let parent = stack.last_mut().ok_or_else(|| {
                            Error::invalid("element outside the root element")
                        })?;
                        parent.children.push(Node::Element(element));
                    } else {
                        stack.push(element);
                    }
                    continue;
                }
                if self.offset == self.input.len() {
                    let name = stack
                        .last()
                        .map(|element| element.name.as_str())
                        .unwrap_or("root");
                    return Err(Error::invalid(format!(
                        "unterminated element {name:?}",
                    )));
                }

                let start = self.offset;
                while self.offset < self.input.len()
                    && self.input[self.offset] != b'<'
                {
                    self.offset += 1;
                }
                let text =
                    decode_entities(&self.input[start..self.offset], false)?;
                let parent = stack.last_mut().ok_or_else(|| {
                    Error::invalid("text outside the root element")
                })?;
                push_text(&mut parent.children, text);
            }
        };
        self.misc()?;
        if self.offset != self.input.len() {
            return Err(Error::invalid("content after the root element"));
        }
        Ok(root)
    }

    fn start_element(&mut self) -> Result<(Element, bool), Error> {
        self.expect(b"<")?;
        if self.starts_with(b"/")
            || self.starts_with(b"!")
            || self.starts_with(b"?")
        {
            return Err(Error::invalid("expected an element name"));
        }

        let name = self.name()?;
        let mut attributes = Vec::new();
        loop {
            self.whitespace();
            if self.consume(b"/>") {
                return Ok((
                    Element {
                        name,
                        attributes,
                        children: Vec::new(),
                    },
                    true,
                ));
            }
            if self.consume(b">") {
                break;
            }

            let key = self.name()?;
            if attributes.iter().any(|(present, _)| present == &key) {
                return Err(Error::invalid("duplicate XML attribute"));
            }
            self.whitespace();
            self.expect(b"=")?;
            self.whitespace();
            let quote = self
                .input
                .get(self.offset)
                .copied()
                .ok_or_else(|| Error::invalid("unterminated attribute"))?;
            if quote != b'\'' && quote != b'"' {
                return Err(Error::invalid("attribute value is not quoted"));
            }
            self.offset += 1;
            let start = self.offset;
            while self.input.get(self.offset).copied() != Some(quote) {
                if self.offset == self.input.len() {
                    return Err(Error::invalid("unterminated attribute value"));
                }
                if self.input[self.offset] == b'<' {
                    return Err(Error::invalid("'<' in an attribute value"));
                }
                self.offset += 1;
            }
            let value = decode_entities(&self.input[start..self.offset], true)?;
            self.offset += 1;
            attributes.push((key, value));
        }

        Ok((
            Element {
                name,
                attributes,
                children: Vec::new(),
            },
            false,
        ))
    }

    fn prolog(&mut self) -> Result<(), Error> {
        let mut found_doctype = false;
        loop {
            self.misc()?;
            if !self.consume(b"<!DOCTYPE") {
                return Ok(());
            }
            if found_doctype {
                return Err(Error::invalid("duplicate XML DOCTYPE"));
            }
            let next = self.input.get(self.offset).copied();
            if !next.is_some_and(|byte| byte.is_ascii_whitespace()) {
                return Err(Error::invalid("invalid XML DOCTYPE"));
            }
            self.doctype()?;
            found_doctype = true;
        }
    }

    fn doctype(&mut self) -> Result<(), Error> {
        let mut quote = None;
        let mut subset_depth = 0_usize;
        while let Some(byte) = self.input.get(self.offset).copied() {
            self.offset += 1;
            if let Some(delimiter) = quote {
                if byte == delimiter {
                    quote = None;
                }
                continue;
            }
            match byte {
                b'\'' | b'"' => quote = Some(byte),
                b'[' => subset_depth = subset_depth.saturating_add(1),
                b']' if subset_depth != 0 => subset_depth -= 1,
                b'>' if subset_depth == 0 => return Ok(()),
                _ => {}
            }
        }
        Err(Error::unexpected_eof("unterminated XML DOCTYPE"))
    }

    fn misc(&mut self) -> Result<(), Error> {
        loop {
            self.whitespace();
            if self.consume(b"<!--") {
                self.take_until(b"-->", "unterminated XML comment")?;
            } else if self.consume(b"<?") {
                self.take_until(b"?>", "unterminated processing instruction")?;
            } else {
                return Ok(());
            }
        }
    }

    fn name(&mut self) -> Result<String, Error> {
        let start = self.offset;
        while let Some(byte) = self.input.get(self.offset).copied() {
            if byte.is_ascii_whitespace()
                || matches!(byte, b'/' | b'>' | b'=' | b'?' | b'!')
            {
                break;
            }
            self.offset += 1;
        }
        if start == self.offset {
            return Err(Error::invalid("expected an XML name"));
        }
        let name = str::from_utf8(&self.input[start..self.offset])
            .map_err(|_| Error::invalid("XML name is not UTF-8"))?;
        validate_name(name)?;
        Ok(name.to_string())
    }

    #[inline]
    fn starts_with(&self, value: &[u8]) -> bool {
        self.input[self.offset..].starts_with(value)
    }

    #[inline]
    fn consume(&mut self, value: &[u8]) -> bool {
        if self.starts_with(value) {
            self.offset += value.len();
            true
        } else {
            false
        }
    }

    #[inline]
    fn expect(&mut self, value: &[u8]) -> Result<(), Error> {
        if self.consume(value) {
            Ok(())
        } else {
            Err(Error::invalid("unexpected XML token"))
        }
    }

    #[inline]
    fn take_until(
        &mut self,
        delimiter: &[u8],
        eof: &'static str,
    ) -> Result<&'a [u8], Error> {
        let start = self.offset;
        let relative = self.input[start..]
            .windows(delimiter.len())
            .position(|window| window == delimiter)
            .ok_or_else(|| Error::invalid(eof))?;
        let end = start + relative;
        self.offset = end + delimiter.len();
        Ok(&self.input[start..end])
    }

    #[inline]
    fn whitespace(&mut self) {
        while self
            .input
            .get(self.offset)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.offset += 1;
        }
    }
}

fn decode_document(input: &[u8]) -> Cow<'_, [u8]> {
    if input.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Cow::Borrowed(input);
    }
    let encoding = declared_encoding(input);
    if encoding.is_some_and(is_windows_1252_label) {
        let mut output = String::with_capacity(input.len());
        for &byte in input {
            let value = match byte {
                0x80 => '\u{20ac}',
                0x81 => '\u{81}',
                0x82 => '\u{201a}',
                0x83 => '\u{192}',
                0x84 => '\u{201e}',
                0x85 => '\u{2026}',
                0x86 => '\u{2020}',
                0x87 => '\u{2021}',
                0x88 => '\u{2c6}',
                0x89 => '\u{2030}',
                0x8a => '\u{160}',
                0x8b => '\u{2039}',
                0x8c => '\u{152}',
                0x8d => '\u{8d}',
                0x8e => '\u{17d}',
                0x8f => '\u{8f}',
                0x90 => '\u{90}',
                0x91 => '\u{2018}',
                0x92 => '\u{2019}',
                0x93 => '\u{201c}',
                0x94 => '\u{201d}',
                0x95 => '\u{2022}',
                0x96 => '\u{2013}',
                0x97 => '\u{2014}',
                0x98 => '\u{2dc}',
                0x99 => '\u{2122}',
                0x9a => '\u{161}',
                0x9b => '\u{203a}',
                0x9c => '\u{153}',
                0x9d => '\u{9d}',
                0x9e => '\u{17e}',
                0x9f => '\u{178}',
                byte => char::from(byte),
            };
            output.push(value);
        }
        return Cow::Owned(output.into_bytes());
    }
    Cow::Borrowed(input)
}

fn declared_encoding(input: &[u8]) -> Option<&str> {
    let declaration = input.strip_prefix(b"<?xml")?;
    let end = declaration.windows(2).position(|window| window == b"?>")?;
    let declaration = &declaration[..end];
    let mut offset = 0;
    while offset < declaration.len() {
        while declaration.get(offset).is_some_and(u8::is_ascii_whitespace) {
            offset += 1;
        }
        let start = offset;
        while declaration.get(offset).is_some_and(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-')
        }) {
            offset += 1;
        }
        if start == offset {
            offset += 1;
            continue;
        }
        let name = &declaration[start..offset];
        while declaration.get(offset).is_some_and(u8::is_ascii_whitespace) {
            offset += 1;
        }
        if declaration.get(offset) != Some(&b'=') {
            continue;
        }
        offset += 1;
        while declaration.get(offset).is_some_and(u8::is_ascii_whitespace) {
            offset += 1;
        }
        let quote = declaration.get(offset).copied()?;
        if !matches!(quote, b'\'' | b'"') {
            continue;
        }
        offset += 1;
        let value_start = offset;
        while declaration.get(offset).copied() != Some(quote) {
            offset += 1;
            if offset == declaration.len() {
                return None;
            }
        }
        if name.eq_ignore_ascii_case(b"encoding") {
            return str::from_utf8(&declaration[value_start..offset]).ok();
        }
        offset += 1;
    }
    None
}

fn is_windows_1252_label(label: &str) -> bool {
    let label = label.trim_matches(char::is_whitespace);
    [
        "ansi_x3.4-1968",
        "ascii",
        "cp1252",
        "cp819",
        "csisolatin1",
        "ibm819",
        "iso-8859-1",
        "iso-ir-100",
        "iso8859-1",
        "iso88591",
        "iso_8859-1",
        "iso_8859-1:1987",
        "l1",
        "latin1",
        "us-ascii",
        "windows-1252",
        "x-cp1252",
    ]
    .iter()
    .any(|candidate| label.eq_ignore_ascii_case(candidate))
}

#[inline]
fn push_text(children: &mut Vec<Node>, value: String) {
    if value.is_empty() {
        return;
    }
    match children.last_mut() {
        Some(Node::Text(previous)) => previous.push_str(&value),
        _ => children.push(Node::Text(value)),
    }
}

fn decode_entities(input: &[u8], attribute: bool) -> Result<String, Error> {
    let input = str::from_utf8(input)
        .map_err(|_| Error::invalid("XML content is not UTF-8"))?;
    let normalized = normalize_line_endings(input, attribute);
    let input = normalized.as_str();
    if !input.as_bytes().contains(&b'&') {
        return Ok(input.to_string());
    }

    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(offset) = rest.find('&') {
        output.push_str(&rest[..offset]);
        rest = &rest[offset + 1..];
        let end = rest
            .find(';')
            .ok_or_else(|| Error::invalid("unterminated XML entity"))?;
        let entity = &rest[..end];
        rest = &rest[end + 1..];
        let value = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let number = if let Some(hex) = entity.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(decimal) = entity.strip_prefix('#') {
                    decimal.parse().ok()
                } else {
                    None
                };
                number
                    .and_then(char::from_u32)
                    .filter(|value| is_xml_char(*value))
                    .ok_or_else(|| Error::invalid("unknown XML entity"))?
            }
        };
        output.push(value);
    }
    output.push_str(rest);
    Ok(output)
}

fn normalize_line_endings(input: &str, attribute: bool) -> String {
    let needs_normalization = input.as_bytes().iter().any(|byte| {
        *byte == b'\r' || (attribute && matches!(*byte, b'\t' | b'\n'))
    });
    if !needs_normalization {
        return input.to_string();
    }
    let mut output = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(value) = chars.next() {
        let value = if value == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            '\n'
        } else {
            value
        };
        if attribute && matches!(value, '\t' | '\n' | '\r') {
            output.push(' ');
        } else {
            output.push(value);
        }
    }
    output
}

#[inline]
const fn is_xml_char(value: char) -> bool {
    matches!(value, '\u{9}' | '\u{a}' | '\u{d}')
        || (value >= '\u{20}' && value <= '\u{d7ff}')
        || (value >= '\u{e000}' && value <= '\u{fffd}')
        || (value >= '\u{10000}' && value <= '\u{10ffff}')
}

fn validate_name(name: &str) -> Result<(), Error> {
    let mut chars = name.chars();
    let first = chars
        .next()
        .ok_or_else(|| Error::invalid("empty XML name"))?;
    if !(first == '_' || first == ':' || first.is_alphabetic()) {
        return Err(Error::invalid("invalid first character in XML name"));
    }
    if chars.any(|value| {
        !(value == '_'
            || value == ':'
            || value == '-'
            || value == '.'
            || value.is_alphanumeric())
    }) {
        return Err(Error::invalid("invalid character in XML name"));
    }
    Ok(())
}

#[inline]
fn validate_serialized_name(name: &str) -> Result<(), Error> {
    validate_name(name).map_err(|_| {
        Error::unsupported(format!("{name:?} is not a valid XML name"))
    })
}

#[inline]
fn escape_text(output: &mut String, value: &str) {
    for value in value.chars() {
        match value {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            _ => output.push(value),
        }
    }
}

#[inline]
fn write_empty(output: &mut String, name: &str) -> Result<(), Error> {
    validate_serialized_name(name)?;
    output.push('<');
    output.push_str(name);
    output.push_str("/>");
    Ok(())
}

fn write_text_element(
    output: &mut String,
    name: &str,
    value: &str,
) -> Result<(), Error> {
    validate_serialized_name(name)?;
    if value.is_empty() {
        return write_empty(output, name);
    }
    output.push('<');
    output.push_str(name);
    output.push('>');
    escape_text(output, value);
    output.push_str("</");
    output.push_str(name);
    output.push('>');
    Ok(())
}

#[inline]
fn display(value: impl fmt::Display) -> Result<String, Error> {
    let mut output = String::new();
    write!(output, "{value}")
        .map_err(|_| Error::invalid("failed to format scalar value"))?;
    Ok(output)
}

struct RootSerializer<'a> {
    output: &'a mut String,
}

macro_rules! unsupported_root {
    ($($method:ident($ty:ty)),* $(,)?) => {$(
        fn $method(self, _value: $ty) -> Result<Self::Ok, Self::Error> {
            Err(Error::unsupported("a scalar XML document has no root name"))
        }
    )*};
}

impl<'a> ser::Serializer for RootSerializer<'a> {
    type Error = Error;
    type Ok = ();
    type SerializeMap = Impossible<(), Error>;
    type SerializeSeq = Impossible<(), Error>;
    type SerializeStruct = StructSerializer<'a, 'static>;
    type SerializeStructVariant = StructSerializer<'a, 'static>;
    type SerializeTuple = Impossible<(), Error>;
    type SerializeTupleStruct = ElementSequence<'a, 'static>;
    type SerializeTupleVariant = VariantSequence<'a, 'static>;

    unsupported_root! {
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_i128(i128),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_u128(u128),
        serialize_f32(f32),
        serialize_f64(f64),
        serialize_char(char),
        serialize_str(&str),
        serialize_bytes(&[u8]),
    }

    #[inline]
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }

    #[inline]
    fn serialize_some<T>(self, value: &T) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Err(Error::unsupported("unit has no XML root name"))
    }

    #[inline]
    fn serialize_unit_struct(
        self,
        name: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        write_empty(self.output, name)
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        if variant == TEXT_KEY {
            Err(Error::unsupported(format!(
                "cannot serialize enum unit variant {name}::$text as text content",
            )))
        } else {
            write_empty(self.output, variant)
        }
    }

    #[inline]
    fn serialize_newtype_struct<T>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(ElementSerializer {
            output: self.output,
            key: name,
        })
    }

    #[inline]
    fn serialize_newtype_variant<T>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        if variant == TEXT_KEY {
            value.serialize(SimpleSerializer {
                output: self.output,
                target: SimpleTarget::Text,
            })
        } else {
            value.serialize(ElementSerializer {
                output: self.output,
                key: variant,
            })
        }
    }

    #[inline]
    fn serialize_seq(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeSeq, Self::Error> {
        Err(Error::unsupported("a sequence has no XML root name"))
    }

    #[inline]
    fn serialize_tuple(
        self,
        _len: usize,
    ) -> Result<Self::SerializeTuple, Self::Error> {
        Err(Error::unsupported("a tuple has no XML root name"))
    }

    #[inline]
    fn serialize_tuple_struct(
        self,
        name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        validate_serialized_name(name)?;
        Ok(ElementSequence {
            output: self.output,
            key: name,
        })
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        if variant == TEXT_KEY {
            Ok(VariantSequence::Text(SimpleSequence::new(
                self.output,
                SimpleTarget::Text,
            )))
        } else {
            validate_serialized_name(variant)?;
            Ok(VariantSequence::Element(ElementSequence {
                output: self.output,
                key: variant,
            }))
        }
    }

    #[inline]
    fn serialize_map(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeMap, Self::Error> {
        Err(Error::unsupported("a map has no XML root name"))
    }

    #[inline]
    fn serialize_struct(
        self,
        name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        StructSerializer::new(self.output, name)
    }

    #[inline]
    fn serialize_struct_variant(
        self,
        name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        if variant == TEXT_KEY {
            Err(Error::unsupported(format!(
                "cannot serialize enum struct variant {name}::$text as text content",
            )))
        } else {
            StructSerializer::new(self.output, variant)
        }
    }
}

struct ElementSerializer<'a, 'k> {
    output: &'a mut String,
    key: &'k str,
}

macro_rules! element_display {
    ($($method:ident($ty:ty)),* $(,)?) => {$(
        fn $method(self, value: $ty) -> Result<Self::Ok, Self::Error> {
            let value = display(value)?;
            write_text_element(self.output, self.key, &value)
        }
    )*};
}

impl<'a, 'k> ser::Serializer for ElementSerializer<'a, 'k> {
    type Error = Error;
    type Ok = ();
    type SerializeMap = ElementMapSerializer<'a, 'k>;
    type SerializeSeq = ElementSequence<'a, 'k>;
    type SerializeStruct = StructSerializer<'a, 'k>;
    type SerializeStructVariant = Impossible<(), Error>;
    type SerializeTuple = ElementSequence<'a, 'k>;
    type SerializeTupleStruct = ElementSequence<'a, 'k>;
    type SerializeTupleVariant = Impossible<(), Error>;

    element_display! {
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_i128(i128),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_u128(u128),
        serialize_f32(f32),
        serialize_f64(f64),
        serialize_char(char),
    }

    #[inline]
    fn serialize_str(self, value: &str) -> Result<Self::Ok, Self::Error> {
        write_text_element(self.output, self.key, value)
    }

    #[inline]
    fn serialize_bytes(self, _value: &[u8]) -> Result<Self::Ok, Self::Error> {
        Err(Error::unsupported("XML byte serialization"))
    }

    #[inline]
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        write_empty(self.output, self.key)
    }

    #[inline]
    fn serialize_some<T>(self, value: &T) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        write_empty(self.output, self.key)
    }

    #[inline]
    fn serialize_unit_struct(
        self,
        _name: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        write_empty(self.output, self.key)
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        if variant == TEXT_KEY {
            write_empty(self.output, self.key)
        } else {
            write_text_element(self.output, self.key, variant)
        }
    }

    #[inline]
    fn serialize_newtype_struct<T>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_newtype_variant<T>(
        self,
        name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        Err(Error::unsupported(format!(
            "cannot serialize enum newtype variant {name}::{variant} in a named field",
        )))
    }

    #[inline]
    fn serialize_seq(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeSeq, Self::Error> {
        validate_serialized_name(self.key)?;
        Ok(ElementSequence {
            output: self.output,
            key: self.key,
        })
    }

    #[inline]
    fn serialize_tuple(
        self,
        _len: usize,
    ) -> Result<Self::SerializeTuple, Self::Error> {
        validate_serialized_name(self.key)?;
        Ok(ElementSequence {
            output: self.output,
            key: self.key,
        })
    }

    #[inline]
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        validate_serialized_name(self.key)?;
        Ok(ElementSequence {
            output: self.output,
            key: self.key,
        })
    }

    #[inline]
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(Error::unsupported("XML tuple variant in a named field"))
    }

    #[inline]
    fn serialize_map(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeMap, Self::Error> {
        Ok(ElementMapSerializer {
            serializer: StructSerializer::new(self.output, self.key)?,
            key: None,
        })
    }

    #[inline]
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        StructSerializer::new(self.output, self.key)
    }

    #[inline]
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(Error::unsupported("XML struct variant in a named field"))
    }
}

struct ElementSequence<'a, 'k> {
    output: &'a mut String,
    key: &'k str,
}

impl SerializeSeq for ElementSequence<'_, '_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_element<T>(&mut self, value: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(ElementSerializer {
            output: self.output,
            key: self.key,
        })
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }
}

impl SerializeTuple for ElementSequence<'_, '_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_element<T>(&mut self, value: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        SerializeSeq::serialize_element(self, value)
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }
}

impl SerializeTupleStruct for ElementSequence<'_, '_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_field<T>(&mut self, value: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        SerializeSeq::serialize_element(self, value)
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }
}

enum VariantSequence<'a, 'k> {
    Element(ElementSequence<'a, 'k>),
    Text(SimpleSequence<'a>),
}

impl SerializeTupleVariant for VariantSequence<'_, '_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_field<T>(&mut self, value: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        match self {
            Self::Element(serializer) => {
                SerializeTuple::serialize_element(serializer, value)
            }
            Self::Text(serializer) => {
                SerializeTuple::serialize_element(serializer, value)
            }
        }
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        match self {
            Self::Element(serializer) => SerializeTuple::end(serializer),
            Self::Text(serializer) => SerializeTuple::end(serializer),
        }
    }
}

struct ElementMapSerializer<'a, 'k> {
    serializer: StructSerializer<'a, 'k>,
    key: Option<String>,
}

impl ElementMapSerializer<'_, '_> {
    #[inline]
    fn make_key<T>(key: &T) -> Result<String, Error>
    where
        T: Serialize + ?Sized,
    {
        key.serialize(NameSerializer {
            output: String::new(),
        })
    }
}

impl SerializeMap for ElementMapSerializer<'_, '_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_key<T>(&mut self, key: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        if self.key.is_some() {
            return Err(Error::invalid(
                "XML map key serialized twice without a value",
            ));
        }
        self.key = Some(Self::make_key(key)?);
        Ok(())
    }

    #[inline]
    fn serialize_value<T>(&mut self, value: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        let key = self
            .key
            .take()
            .ok_or_else(|| Error::invalid("XML map value has no key"))?;
        self.serializer.field(&key, value)
    }

    #[inline]
    fn serialize_entry<K, V>(
        &mut self,
        key: &K,
        value: &V,
    ) -> Result<(), Self::Error>
    where
        K: Serialize + ?Sized,
        V: Serialize + ?Sized,
    {
        let key = Self::make_key(key)?;
        self.serializer.field(&key, value)
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        if let Some(key) = self.key {
            return Err(Error::invalid(format!(
                "XML map key {key:?} has no value",
            )));
        }
        SerializeStruct::end(self.serializer)
    }
}

struct NameSerializer {
    output: String,
}

macro_rules! name_display {
    ($($method:ident($ty:ty)),* $(,)?) => {$(
        fn $method(mut self, value: $ty) -> Result<Self::Ok, Self::Error> {
            write!(self.output, "{value}")
                .map_err(|_| Error::invalid("failed to format XML map key"))?;
            Ok(self.output)
        }
    )*};
}

impl ser::Serializer for NameSerializer {
    type Error = Error;
    type Ok = String;
    type SerializeMap = Impossible<String, Error>;
    type SerializeSeq = Impossible<String, Error>;
    type SerializeStruct = Impossible<String, Error>;
    type SerializeStructVariant = Impossible<String, Error>;
    type SerializeTuple = Impossible<String, Error>;
    type SerializeTupleStruct = Impossible<String, Error>;
    type SerializeTupleVariant = Impossible<String, Error>;

    name_display! {
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_i128(i128),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_u128(u128),
        serialize_f32(f32),
        serialize_f64(f64),
        serialize_char(char),
    }

    #[inline]
    fn serialize_str(mut self, value: &str) -> Result<Self::Ok, Self::Error> {
        self.output.push_str(value);
        Ok(self.output)
    }

    #[inline]
    fn serialize_bytes(self, _value: &[u8]) -> Result<Self::Ok, Self::Error> {
        Err(Error::unsupported("XML byte map key"))
    }

    #[inline]
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Ok(self.output)
    }

    #[inline]
    fn serialize_some<T>(self, value: &T) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Err(Error::unsupported("unit cannot be an XML map key"))
    }

    #[inline]
    fn serialize_unit_struct(
        self,
        _name: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        Err(Error::unsupported("unit struct cannot be an XML map key"))
    }

    #[inline]
    fn serialize_unit_variant(
        mut self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        self.output.push_str(variant);
        Ok(self.output)
    }

    #[inline]
    fn serialize_newtype_struct<T>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_newtype_variant<T>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        Err(Error::unsupported(
            "newtype variant cannot be an XML map key",
        ))
    }

    #[inline]
    fn serialize_seq(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeSeq, Self::Error> {
        Err(Error::unsupported("sequence cannot be an XML map key"))
    }

    #[inline]
    fn serialize_tuple(
        self,
        _len: usize,
    ) -> Result<Self::SerializeTuple, Self::Error> {
        Err(Error::unsupported("tuple cannot be an XML map key"))
    }

    #[inline]
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(Error::unsupported("tuple struct cannot be an XML map key"))
    }

    #[inline]
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(Error::unsupported("tuple variant cannot be an XML map key"))
    }

    #[inline]
    fn serialize_map(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeMap, Self::Error> {
        Err(Error::unsupported("map cannot be an XML map key"))
    }

    #[inline]
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(Error::unsupported("struct cannot be an XML map key"))
    }

    #[inline]
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(Error::unsupported(
            "struct variant cannot be an XML map key",
        ))
    }
}

struct StructSerializer<'a, 'n> {
    output: &'a mut String,
    name: &'n str,
    attributes: String,
    children: String,
}

impl<'a, 'n> StructSerializer<'a, 'n> {
    #[inline]
    fn new(output: &'a mut String, name: &'n str) -> Result<Self, Error> {
        validate_serialized_name(name)?;
        Ok(Self {
            output,
            name,
            attributes: String::new(),
            children: String::new(),
        })
    }

    fn field<T>(&mut self, key: &str, value: &T) -> Result<(), Error>
    where
        T: Serialize + ?Sized,
    {
        if let Some(key) = key.strip_prefix('@') {
            validate_serialized_name(key)?;
            self.attributes.push(' ');
            self.attributes.push_str(key);
            self.attributes.push_str("=\"");
            value.serialize(SimpleSerializer {
                output: &mut self.attributes,
                target: SimpleTarget::Attribute,
            })?;
            self.attributes.push('"');
        } else if key == TEXT_KEY {
            value.serialize(SimpleSerializer {
                output: &mut self.children,
                target: SimpleTarget::Text,
            })?;
        } else if key == VALUE_KEY {
            value.serialize(ContentSerializer {
                output: &mut self.children,
            })?;
        } else {
            value.serialize(ElementSerializer {
                output: &mut self.children,
                key,
            })?;
        }
        Ok(())
    }

    fn finish(self) -> Result<(), Error> {
        self.output.push('<');
        self.output.push_str(self.name);
        self.output.push_str(&self.attributes);
        if self.children.is_empty() {
            self.output.push_str("/>");
        } else {
            self.output.push('>');
            self.output.push_str(&self.children);
            self.output.push_str("</");
            self.output.push_str(self.name);
            self.output.push('>');
        }
        Ok(())
    }
}

impl SerializeStruct for StructSerializer<'_, '_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_field<T>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        self.field(key, value)
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.finish()
    }
}

impl SerializeStructVariant for StructSerializer<'_, '_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_field<T>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        self.field(key, value)
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.finish()
    }
}

#[derive(Copy, Clone)]
enum SimpleTarget {
    Attribute,
    Text,
}

fn escape_simple(
    output: &mut String,
    value: &str,
    target: SimpleTarget,
    list_item: bool,
) {
    for value in value.chars() {
        match value {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' if matches!(target, SimpleTarget::Attribute) => {
                output.push_str("&quot;");
            }
            '\t' if list_item => output.push_str("&#9;"),
            '\n' if list_item => output.push_str("&#10;"),
            '\r' if list_item => output.push_str("&#13;"),
            ' ' if list_item => output.push_str("&#32;"),
            _ => output.push(value),
        }
    }
}

struct SimpleSerializer<'a> {
    output: &'a mut String,
    target: SimpleTarget,
}

macro_rules! simple_display {
    ($($method:ident($ty:ty)),* $(,)?) => {$(
        fn $method(self, value: $ty) -> Result<Self::Ok, Self::Error> {
            write!(self.output, "{value}")
                .map_err(|_| Error::invalid("failed to format scalar value"))?;
            Ok(())
        }
    )*};
}

impl<'a> ser::Serializer for SimpleSerializer<'a> {
    type Error = Error;
    type Ok = ();
    type SerializeMap = Impossible<(), Error>;
    type SerializeSeq = SimpleSequence<'a>;
    type SerializeStruct = Impossible<(), Error>;
    type SerializeStructVariant = Impossible<(), Error>;
    type SerializeTuple = SimpleSequence<'a>;
    type SerializeTupleStruct = SimpleSequence<'a>;
    type SerializeTupleVariant = Impossible<(), Error>;

    simple_display! {
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_i128(i128),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_u128(u128),
        serialize_f32(f32),
        serialize_f64(f64),
    }

    #[inline]
    fn serialize_char(self, value: char) -> Result<Self::Ok, Self::Error> {
        self.serialize_str(value.encode_utf8(&mut [0; 4]))
    }

    #[inline]
    fn serialize_str(self, value: &str) -> Result<Self::Ok, Self::Error> {
        escape_simple(self.output, value, self.target, false);
        Ok(())
    }

    #[inline]
    fn serialize_bytes(self, _value: &[u8]) -> Result<Self::Ok, Self::Error> {
        Err(Error::unsupported("XML byte serialization"))
    }

    #[inline]
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }

    #[inline]
    fn serialize_some<T>(self, value: &T) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }

    #[inline]
    fn serialize_unit_struct(
        self,
        _name: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        self.serialize_str(variant)
    }

    #[inline]
    fn serialize_newtype_struct<T>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_newtype_variant<T>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        Err(Error::unsupported("XML simple newtype variant"))
    }

    #[inline]
    fn serialize_seq(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeSeq, Self::Error> {
        Ok(SimpleSequence::new(self.output, self.target))
    }

    #[inline]
    fn serialize_tuple(
        self,
        _len: usize,
    ) -> Result<Self::SerializeTuple, Self::Error> {
        Ok(SimpleSequence::new(self.output, self.target))
    }

    #[inline]
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Ok(SimpleSequence::new(self.output, self.target))
    }

    #[inline]
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(Error::unsupported("XML simple tuple variant"))
    }

    #[inline]
    fn serialize_map(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeMap, Self::Error> {
        Err(Error::unsupported("XML simple map"))
    }

    #[inline]
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(Error::unsupported("XML simple struct"))
    }

    #[inline]
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(Error::unsupported("XML simple struct variant"))
    }
}

struct AtomicSerializer<'a> {
    output: &'a mut String,
    target: SimpleTarget,
    delimiter: bool,
}

impl AtomicSerializer<'_> {
    #[inline]
    fn delimiter(&mut self) {
        if self.delimiter {
            self.output.push(' ');
            self.delimiter = false;
        }
    }
}

macro_rules! atomic_display {
    ($($method:ident($ty:ty)),* $(,)?) => {$(
        fn $method(mut self, value: $ty) -> Result<Self::Ok, Self::Error> {
            self.delimiter();
            write!(self.output, "{value}")
                .map_err(|_| Error::invalid("failed to format scalar value"))?;
            Ok(true)
        }
    )*};
}

impl ser::Serializer for AtomicSerializer<'_> {
    type Error = Error;
    type Ok = bool;
    type SerializeMap = Impossible<bool, Error>;
    type SerializeSeq = Impossible<bool, Error>;
    type SerializeStruct = Impossible<bool, Error>;
    type SerializeStructVariant = Impossible<bool, Error>;
    type SerializeTuple = Impossible<bool, Error>;
    type SerializeTupleStruct = Impossible<bool, Error>;
    type SerializeTupleVariant = Impossible<bool, Error>;

    atomic_display! {
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_i128(i128),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_u128(u128),
        serialize_f32(f32),
        serialize_f64(f64),
    }

    #[inline]
    fn serialize_char(self, value: char) -> Result<Self::Ok, Self::Error> {
        self.serialize_str(value.encode_utf8(&mut [0; 4]))
    }

    #[inline]
    fn serialize_str(mut self, value: &str) -> Result<Self::Ok, Self::Error> {
        if value.is_empty() {
            return Ok(false);
        }
        self.delimiter();
        escape_simple(self.output, value, self.target, true);
        Ok(true)
    }

    #[inline]
    fn serialize_bytes(self, _value: &[u8]) -> Result<Self::Ok, Self::Error> {
        Err(Error::unsupported("XML byte list item"))
    }

    #[inline]
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Ok(false)
    }

    #[inline]
    fn serialize_some<T>(self, value: &T) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Err(Error::unsupported("unit cannot be an XML list item"))
    }

    #[inline]
    fn serialize_unit_struct(
        self,
        _name: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        Err(Error::unsupported("unit struct cannot be an XML list item"))
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        self.serialize_str(variant)
    }

    #[inline]
    fn serialize_newtype_struct<T>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_newtype_variant<T>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        Err(Error::unsupported(
            "newtype variant cannot be an XML list item",
        ))
    }

    #[inline]
    fn serialize_seq(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeSeq, Self::Error> {
        Err(Error::unsupported("sequence cannot be an XML list item"))
    }

    #[inline]
    fn serialize_tuple(
        self,
        _len: usize,
    ) -> Result<Self::SerializeTuple, Self::Error> {
        Err(Error::unsupported("tuple cannot be an XML list item"))
    }

    #[inline]
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(Error::unsupported(
            "tuple struct cannot be an XML list item",
        ))
    }

    #[inline]
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(Error::unsupported(
            "tuple variant cannot be an XML list item",
        ))
    }

    #[inline]
    fn serialize_map(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeMap, Self::Error> {
        Err(Error::unsupported("map cannot be an XML list item"))
    }

    #[inline]
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(Error::unsupported("struct cannot be an XML list item"))
    }

    #[inline]
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(Error::unsupported(
            "struct variant cannot be an XML list item",
        ))
    }
}

struct SimpleSequence<'a> {
    output: &'a mut String,
    target: SimpleTarget,
    wrote: bool,
}

impl<'a> SimpleSequence<'a> {
    #[inline]
    const fn new(output: &'a mut String, target: SimpleTarget) -> Self {
        Self {
            output,
            target,
            wrote: false,
        }
    }

    #[inline]
    fn item<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: Serialize + ?Sized,
    {
        if value.serialize(AtomicSerializer {
            output: self.output,
            target: self.target,
            delimiter: self.wrote,
        })? {
            self.wrote = true;
        }
        Ok(())
    }
}

impl SerializeSeq for SimpleSequence<'_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_element<T>(&mut self, value: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        self.item(value)
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }
}

impl SerializeTuple for SimpleSequence<'_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_element<T>(&mut self, value: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        self.item(value)
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }
}

impl SerializeTupleStruct for SimpleSequence<'_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_field<T>(&mut self, value: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        self.item(value)
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }
}

struct ContentSerializer<'a> {
    output: &'a mut String,
}

macro_rules! content_display {
    ($($method:ident($ty:ty)),* $(,)?) => {$(
        fn $method(self, value: $ty) -> Result<Self::Ok, Self::Error> {
            let value = display(value)?;
            escape_text(self.output, &value);
            Ok(())
        }
    )*};
}

impl<'a> ser::Serializer for ContentSerializer<'a> {
    type Error = Error;
    type Ok = ();
    type SerializeMap = Impossible<(), Error>;
    type SerializeSeq = ContentSequence<'a>;
    type SerializeStruct = StructSerializer<'a, 'static>;
    type SerializeStructVariant = StructSerializer<'a, 'static>;
    type SerializeTuple = ContentSequence<'a>;
    type SerializeTupleStruct = ContentSequence<'a>;
    type SerializeTupleVariant = VariantSequence<'a, 'static>;

    content_display! {
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_i128(i128),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_u128(u128),
        serialize_f32(f32),
        serialize_f64(f64),
        serialize_char(char),
    }

    #[inline]
    fn serialize_str(self, value: &str) -> Result<Self::Ok, Self::Error> {
        escape_text(self.output, value);
        Ok(())
    }

    #[inline]
    fn serialize_bytes(self, _value: &[u8]) -> Result<Self::Ok, Self::Error> {
        Err(Error::unsupported("XML byte serialization"))
    }

    #[inline]
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }

    #[inline]
    fn serialize_some<T>(self, value: &T) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }

    #[inline]
    fn serialize_unit_struct(
        self,
        _name: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        if variant == TEXT_KEY {
            Ok(())
        } else {
            write_empty(self.output, variant)
        }
    }

    #[inline]
    fn serialize_newtype_struct<T>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_newtype_variant<T>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error>
    where
        T: Serialize + ?Sized,
    {
        if variant == TEXT_KEY {
            value.serialize(SimpleSerializer {
                output: self.output,
                target: SimpleTarget::Text,
            })
        } else {
            value.serialize(ElementSerializer {
                output: self.output,
                key: variant,
            })
        }
    }

    #[inline]
    fn serialize_seq(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeSeq, Self::Error> {
        Ok(ContentSequence {
            output: self.output,
        })
    }

    #[inline]
    fn serialize_tuple(
        self,
        _len: usize,
    ) -> Result<Self::SerializeTuple, Self::Error> {
        Ok(ContentSequence {
            output: self.output,
        })
    }

    #[inline]
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Ok(ContentSequence {
            output: self.output,
        })
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        if variant == TEXT_KEY {
            Ok(VariantSequence::Text(SimpleSequence::new(
                self.output,
                SimpleTarget::Text,
            )))
        } else {
            validate_serialized_name(variant)?;
            Ok(VariantSequence::Element(ElementSequence {
                output: self.output,
                key: variant,
            }))
        }
    }

    #[inline]
    fn serialize_map(
        self,
        _len: Option<usize>,
    ) -> Result<Self::SerializeMap, Self::Error> {
        Err(Error::unsupported("XML map in a $value field"))
    }

    #[inline]
    fn serialize_struct(
        self,
        name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        StructSerializer::new(self.output, name)
    }

    #[inline]
    fn serialize_struct_variant(
        self,
        name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        if variant == TEXT_KEY {
            Err(Error::unsupported(format!(
                "cannot serialize $text struct variant of enum {name}",
            )))
        } else {
            StructSerializer::new(self.output, variant)
        }
    }
}

struct ContentSequence<'a> {
    output: &'a mut String,
}

impl ContentSequence<'_> {
    fn item<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: Serialize + ?Sized,
    {
        let mut encoded = String::new();
        value.serialize(ContentSerializer {
            output: &mut encoded,
        })?;
        let is_element = encoded.starts_with('<');
        let primitive = !encoded.is_empty() && !is_element;
        if primitive {
            return Err(Error::unsupported(
                "consequent XML primitives have no delimiter",
            ));
        }
        self.output.push_str(&encoded);
        Ok(())
    }
}

impl SerializeSeq for ContentSequence<'_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_element<T>(&mut self, value: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        self.item(value)
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }
}

impl SerializeTuple for ContentSequence<'_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_element<T>(&mut self, value: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        self.item(value)
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }
}

impl SerializeTupleStruct for ContentSequence<'_> {
    type Error = Error;
    type Ok = ();

    #[inline]
    fn serialize_field<T>(&mut self, value: &T) -> Result<(), Self::Error>
    where
        T: Serialize + ?Sized,
    {
        self.item(value)
    }

    #[inline]
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }
}

enum Value {
    Element(Element),
    Elements(Vec<Element>),
    Content(Vec<Node>),
    Root(Element),
    Text(String),
    Empty,
}

impl Element {
    fn into_entries(
        self,
        fields: &'static [&'static str],
    ) -> Vec<(String, Value)> {
        let has_value = fields.contains(&VALUE_KEY);
        let has_elements = self
            .children
            .iter()
            .any(|node| matches!(node, Node::Element(_)));
        let mut entries = Vec::new();

        for (key, value) in self.attributes {
            push_entry(&mut entries, format!("@{key}"), Value::Text(value));
        }

        for child in self.children {
            match child {
                Node::Element(element) => {
                    let key = if has_value
                        && !fields.iter().any(|field| *field == element.name)
                    {
                        VALUE_KEY.to_string()
                    } else {
                        element.name.clone()
                    };
                    if key == VALUE_KEY {
                        push_content(&mut entries, key, Node::Element(element));
                    } else if fields.is_empty() {
                        push_entry(&mut entries, key, Value::Element(element));
                    } else {
                        push_element(&mut entries, key, element);
                    }
                }
                Node::Text(text) => {
                    if text.chars().all(char::is_whitespace) && has_elements {
                        continue;
                    }
                    if has_value {
                        push_content(
                            &mut entries,
                            VALUE_KEY.to_string(),
                            Node::Text(text),
                        );
                    } else {
                        push_text_value(
                            &mut entries,
                            TEXT_KEY.to_string(),
                            text,
                        );
                    }
                }
            }
        }
        entries
    }

    fn into_text(self) -> Result<String, Error> {
        if !self.attributes.is_empty() {
            return Err(Error::invalid("expected XML text, found attributes"));
        }
        let mut output = String::new();
        for child in self.children {
            match child {
                Node::Text(text) => output.push_str(&text),
                Node::Element(_) => {
                    return Err(Error::invalid(
                        "expected XML text, found a nested element",
                    ));
                }
            }
        }
        Ok(output)
    }
}

#[inline]
fn push_entry(entries: &mut Vec<(String, Value)>, key: String, value: Value) {
    entries.push((key, value));
}

fn push_element(
    entries: &mut Vec<(String, Value)>,
    key: String,
    element: Element,
) {
    if let Some((_, value)) = entries.iter_mut().find(|(name, _)| name == &key)
    {
        match value {
            Value::Element(previous) => {
                let previous = ::core::mem::replace(
                    previous,
                    Element {
                        name: String::new(),
                        attributes: Vec::new(),
                        children: Vec::new(),
                    },
                );
                *value = Value::Elements(::alloc::vec![previous, element]);
            }
            Value::Elements(elements) => elements.push(element),
            _ => entries.push((key, Value::Element(element))),
        }
    } else {
        entries.push((key, Value::Element(element)));
    }
}

#[inline]
fn push_content(entries: &mut Vec<(String, Value)>, key: String, node: Node) {
    if let Some((_, Value::Content(nodes))) =
        entries.iter_mut().find(|(name, _)| name == &key)
    {
        nodes.push(node);
    } else {
        entries.push((key, Value::Content(::alloc::vec![node])));
    }
}

#[inline]
fn push_text_value(
    entries: &mut Vec<(String, Value)>,
    key: String,
    text: String,
) {
    if let Some((_, Value::Text(previous))) =
        entries.iter_mut().find(|(name, _)| name == &key)
    {
        previous.push_str(&text);
    } else {
        entries.push((key, Value::Text(text)));
    }
}

impl Value {
    fn into_text(self) -> Result<String, Error> {
        match self {
            Self::Text(value) => Ok(value),
            Self::Element(value) | Self::Root(value) => value.into_text(),
            Self::Elements(mut values) if values.len() == 1 => {
                values.pop().unwrap().into_text()
            }
            Self::Content(values) => {
                let mut output = String::new();
                for value in values {
                    match value {
                        Node::Text(value) => output.push_str(&value),
                        Node::Element(value) => {
                            output.push_str(&value.into_text()?);
                        }
                    }
                }
                Ok(output)
            }
            Self::Empty => Ok(String::new()),
            Self::Elements(_) => {
                Err(Error::invalid("multiple XML values for a scalar field"))
            }
        }
    }

    fn into_sequence(self) -> Result<Vec<Value>, Error> {
        match self {
            Self::Elements(values) => {
                Ok(values.into_iter().map(Self::Element).collect())
            }
            Self::Content(values) => Ok(values
                .into_iter()
                .filter_map(|value| match value {
                    Node::Text(value)
                        if value.chars().all(char::is_whitespace) =>
                    {
                        None
                    }
                    Node::Text(value) => Some(Self::Text(value)),
                    Node::Element(value) => Some(Self::Element(value)),
                })
                .collect()),
            Self::Element(value) | Self::Root(value) => {
                Ok(::alloc::vec![Self::Element(value)])
            }
            Self::Text(value) => Ok(value
                .split(' ')
                .filter(|value| !value.is_empty())
                .map(|value| Self::Text(value.to_string()))
                .collect()),
            Self::Empty => Ok(Vec::new()),
        }
    }
}

macro_rules! deserialize_number {
    ($($method:ident($visit:ident, $ty:ty)),* $(,)?) => {$(
        fn $method<V>(self, visitor: V) -> Result<V::Value, Self::Error>
        where
            V: Visitor<'de>,
        {
            let value = self.into_text()?;
            let value = value
                .parse::<$ty>()
                .map_err(de::Error::custom)?;
            visitor.$visit(value)
        }
    )*};
}

impl<'de> de::Deserializer<'de> for Value {
    type Error = Error;

    deserialize_number! {
        deserialize_i8(visit_i8, i8),
        deserialize_i16(visit_i16, i16),
        deserialize_i32(visit_i32, i32),
        deserialize_i64(visit_i64, i64),
        deserialize_i128(visit_i128, i128),
        deserialize_u8(visit_u8, u8),
        deserialize_u16(visit_u16, u16),
        deserialize_u32(visit_u32, u32),
        deserialize_u64(visit_u64, u64),
        deserialize_u128(visit_u128, u128),
        deserialize_f32(visit_f32, f32),
        deserialize_f64(visit_f64, f64),
    }

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self {
            Self::Element(element) | Self::Root(element)
                if element.attributes.is_empty()
                    && !element
                        .children
                        .iter()
                        .any(|node| matches!(node, Node::Element(_))) =>
            {
                visitor.visit_string(element.into_text()?)
            }
            Self::Element(element) | Self::Root(element) => {
                visitor.visit_map(ElementMap::new(element, &[]))
            }
            Self::Elements(values) => visitor.visit_seq(ValueSequence::new(
                values.into_iter().map(Self::Element).collect(),
            )),
            Self::Content(values) => visitor.visit_seq(ValueSequence::new(
                Self::Content(values).into_sequence()?,
            )),
            Self::Text(value) => visitor.visit_string(value),
            Self::Empty => visitor.visit_unit(),
        }
    }

    #[inline]
    fn deserialize_bool<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = match self.into_text()?.as_str() {
            "true" | "1" => true,
            "false" | "0" => false,
            value => {
                return Err(de::Error::invalid_value(
                    de::Unexpected::Str(value),
                    &"true, false, 1, or 0",
                ));
            }
        };
        visitor.visit_bool(value)
    }

    fn deserialize_char<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = self.into_text()?;
        let mut chars = value.chars();
        let first = chars
            .next()
            .ok_or_else(|| de::Error::invalid_length(0, &"one character"))?;
        if chars.next().is_some() {
            return Err(de::Error::invalid_length(
                value.chars().count(),
                &"one character",
            ));
        }
        visitor.visit_char(first)
    }

    #[inline]
    fn deserialize_str<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_string(self.into_text()?)
    }

    #[inline]
    fn deserialize_string<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_string(self.into_text()?)
    }

    #[inline]
    fn deserialize_bytes<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_byte_buf(self.into_text()?.into_bytes())
    }

    #[inline]
    fn deserialize_byte_buf<V>(
        self,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_byte_buf(self.into_text()?.into_bytes())
    }

    #[inline]
    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_some(self)
    }

    #[inline]
    fn deserialize_unit<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = self.into_text()?;
        if value.is_empty() {
            visitor.visit_unit()
        } else {
            Err(de::Error::invalid_type(
                de::Unexpected::Str(&value),
                &"an empty XML element",
            ))
        }
    }

    #[inline]
    fn deserialize_unit_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_unit(visitor)
    }

    #[inline]
    fn deserialize_newtype_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_newtype_struct(self)
    }

    #[inline]
    fn deserialize_seq<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_seq(ValueSequence::new(self.into_sequence()?))
    }

    #[inline]
    fn deserialize_tuple<V>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    #[inline]
    fn deserialize_tuple_struct<V>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    #[inline]
    fn deserialize_map<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self {
            Self::Element(element) | Self::Root(element) => {
                visitor.visit_map(ElementMap::new(element, &[]))
            }
            Self::Elements(mut elements) if elements.len() == 1 => {
                visitor.visit_map(ElementMap::new(elements.pop().unwrap(), &[]))
            }
            _ => Err(de::Error::custom("expected one XML element")),
        }
    }

    #[inline]
    fn deserialize_struct<V>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self {
            Self::Element(element) | Self::Root(element) => {
                visitor.visit_map(ElementMap::new(element, fields))
            }
            Self::Elements(mut elements) if elements.len() == 1 => visitor
                .visit_map(ElementMap::new(elements.pop().unwrap(), fields)),
            _ => Err(de::Error::custom("expected one XML element")),
        }
    }

    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self {
            Self::Root(element) => {
                let variant = element.name.clone();
                visitor.visit_enum(XmlEnumAccess {
                    variant,
                    value: Some(Self::Element(element)),
                })
            }
            Self::Content(mut nodes)
                if !nodes.is_empty()
                    && matches!(
                        &nodes[0],
                        Node::Element(first)
                            if nodes.iter().all(|node| {
                                matches!(
                                    node,
                                    Node::Element(element)
                                        if element.name == first.name
                                )
                            })
                    ) =>
            {
                let variant = match &nodes[0] {
                    Node::Element(element) => element.name.clone(),
                    Node::Text(_) => unreachable!(),
                };
                let mut elements = Vec::with_capacity(nodes.len());
                for node in nodes.drain(..) {
                    match node {
                        Node::Element(element) => elements.push(element),
                        Node::Text(_) => unreachable!(),
                    }
                }
                let value = if elements.len() == 1 {
                    Self::Element(elements.pop().unwrap())
                } else {
                    Self::Elements(elements)
                };
                visitor.visit_enum(XmlEnumAccess {
                    variant,
                    value: Some(value),
                })
            }
            value => visitor.visit_enum(XmlEnumAccess {
                variant: value.into_text()?,
                value: None,
            }),
        }
    }

    #[inline]
    fn deserialize_identifier<V>(
        self,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_string(visitor)
    }

    #[inline]
    fn deserialize_ignored_any<V>(
        self,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_unit()
    }
}

struct ElementMap {
    entries: ::alloc::vec::IntoIter<(String, Value)>,
    value: Option<Value>,
}

impl ElementMap {
    #[inline]
    fn new(element: Element, fields: &'static [&'static str]) -> Self {
        Self {
            entries: element.into_entries(fields).into_iter(),
            value: None,
        }
    }
}

impl<'de> MapAccess<'de> for ElementMap {
    type Error = Error;

    #[inline]
    fn next_key_seed<K>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error>
    where
        K: DeserializeSeed<'de>,
    {
        match self.entries.next() {
            Some((key, value)) => {
                self.value = Some(value);
                let key =
                    ::serde::de::value::StringDeserializer::<Error>::new(key);
                seed.deserialize(key).map(Some)
            }
            None => Ok(None),
        }
    }

    #[inline]
    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let value = self
            .value
            .take()
            .ok_or_else(|| de::Error::custom("XML map value was not read"))?;
        seed.deserialize(value)
    }
}

struct ValueSequence {
    values: ::alloc::vec::IntoIter<Value>,
}

impl ValueSequence {
    #[inline]
    fn new(values: Vec<Value>) -> Self {
        Self {
            values: values.into_iter(),
        }
    }
}

impl<'de> SeqAccess<'de> for ValueSequence {
    type Error = Error;

    #[inline]
    fn next_element_seed<T>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        match self.values.next() {
            Some(value) => seed.deserialize(value).map(Some),
            None => Ok(None),
        }
    }
}

struct XmlEnumAccess {
    variant: String,
    value: Option<Value>,
}

impl<'de> de::EnumAccess<'de> for XmlEnumAccess {
    type Error = Error;
    type Variant = XmlVariantAccess;

    #[inline]
    fn variant_seed<V>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let variant =
            ::serde::de::value::StringDeserializer::<Error>::new(self.variant);
        let variant = seed.deserialize(variant)?;
        Ok((variant, XmlVariantAccess { value: self.value }))
    }
}

struct XmlVariantAccess {
    value: Option<Value>,
}

impl<'de> de::VariantAccess<'de> for XmlVariantAccess {
    type Error = Error;

    #[inline]
    fn unit_variant(self) -> Result<(), Self::Error> {
        match self.value {
            Some(value) => {
                value.into_text()?;
                Ok(())
            }
            None => Ok(()),
        }
    }

    #[inline]
    fn newtype_variant_seed<T>(self, seed: T) -> Result<T::Value, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        seed.deserialize(self.value.unwrap_or(Value::Empty))
    }

    #[inline]
    fn tuple_variant<V>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        de::Deserializer::deserialize_seq(
            self.value.unwrap_or(Value::Empty),
            visitor,
        )
    }

    #[inline]
    fn struct_variant<V>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        de::Deserializer::deserialize_struct(
            self.value.unwrap_or(Value::Empty),
            "",
            fields,
            visitor,
        )
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::{
        boxed::Box,
        collections::BTreeMap,
        format,
        string::{String, ToString},
        vec,
        vec::Vec,
    };
    use std::{hint::black_box, time::Instant};

    use cdl_model_s3::{
        api::{
            copy_object::CopyObjectResult,
            delete_object::{Delete, DeleteResult, Deleted},
            get_bucket_location::LocationConstraint,
            get_bucket_versioning::{
                MfaDelete, Status, VersioningConfiguration,
            },
            get_object_lock_configuration::{
                ObjectLockConfiguration, ObjectLockEnabled,
            },
            list_buckets::{
                BucketContainer, BucketInfo, ListAllMyBucketsResult,
            },
            list_objects_v2::{
                CommonPrefix, Delimiter, ListObjectsResult, ObjectContent,
                StorageClass,
            },
        },
        user::BucketOwner,
    };
    use jiff::Timestamp;
    use serde::{
        Deserialize, Serialize, de::DeserializeOwned, ser::SerializeMap as _,
    };

    use crate::codec::ErrorKind;

    fn assert_encode<T>(value: &T)
    where
        T: Serialize + ?Sized,
    {
        let ours = crate::codec::xml::to_string(value).unwrap();
        let oracle = ::quick_xml::se::to_string(value).unwrap();
        assert_eq!(ours, oracle);
    }

    #[track_caller]
    fn assert_encode_result<T>(value: &T)
    where
        T: Serialize + ?Sized,
    {
        let ours = crate::codec::xml::to_string(value);
        let oracle = ::quick_xml::se::to_string(value);
        match (ours, oracle) {
            (Ok(ours), Ok(oracle)) => assert_eq!(ours, oracle),
            (Err(ours), Err(oracle)) => {
                let oracle = match oracle {
                    ::quick_xml::SeError::Unsupported(_) => {
                        ErrorKind::Unsupported
                    }
                    _ => ErrorKind::InvalidData,
                };
                assert_eq!(ours.kind, oracle);
            }
            (ours, oracle) => {
                panic!(
                    "candidate/oracle result mismatch: {ours:?} != {oracle:?}"
                )
            }
        }
    }

    #[derive(Serialize)]
    struct Newtype(&'static str);

    #[derive(Serialize)]
    struct Tuple(&'static str, u32);

    #[derive(Serialize)]
    struct GenericSurface {
        newtype: Newtype,
        tuple: Tuple,
        map: BTreeMap<&'static str, i32>,
        #[serde(rename = "@list")]
        attribute: Vec<&'static str>,
        #[serde(rename = "$text")]
        text: Vec<&'static str>,
    }

    struct SpecialMap;

    impl Serialize for SpecialMap {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: ::serde::Serializer,
        {
            let mut map = serializer.serialize_map(Some(4))?;
            map.serialize_entry("@kind", "a\"&<>")?;
            map.serialize_entry("$text", "head & <text>")?;
            map.serialize_entry("child", "body & <child>")?;
            map.serialize_entry("$value", "tail & <value>")?;
            map.end()
        }
    }

    #[derive(Serialize)]
    struct MapSurface {
        fields: SpecialMap,
    }

    #[derive(Serialize)]
    enum Variants {
        Unit,
        Newtype(u32),
        Tuple(&'static str, u32),
        Struct { name: &'static str, count: u32 },
    }

    #[derive(Serialize)]
    struct NamedVariant {
        value: Variants,
    }

    #[derive(Serialize)]
    struct ValueVariant {
        #[serde(rename = "$value")]
        value: Variants,
    }

    #[derive(Serialize)]
    enum TextUnit {
        #[serde(rename = "$text")]
        Value,
    }

    #[derive(Serialize)]
    enum TextNewtype {
        #[serde(rename = "$text")]
        Value(&'static str),
    }

    #[derive(Serialize)]
    enum TextTuple {
        #[serde(rename = "$text")]
        Value(&'static str, u32),
    }

    #[derive(Serialize)]
    enum TextStruct {
        #[serde(rename = "$text")]
        Value { name: &'static str },
    }

    #[derive(Serialize)]
    struct TextValue<T> {
        #[serde(rename = "$value")]
        value: T,
    }

    #[derive(Serialize)]
    struct ScalarSurface {
        boolean: bool,
        i8_: i8,
        i16_: i16,
        i32_: i32,
        i64_: i64,
        i128_: i128,
        u8_: u8,
        u16_: u16,
        u32_: u32,
        u64_: u64,
        u128_: u128,
        f32_: f32,
        f64_: f64,
        char_: char,
        string: &'static str,
        unit: (),
        option: Option<&'static str>,
    }

    #[derive(Serialize)]
    struct SimpleOptionSurface {
        #[serde(rename = "@attribute")]
        attribute: Vec<Option<&'static str>>,
        #[serde(rename = "$text")]
        text: Vec<Option<&'static str>>,
    }

    #[derive(Serialize)]
    struct TextField<T> {
        #[serde(rename = "$text")]
        value: T,
    }

    #[derive(Serialize)]
    struct AttributeField<T> {
        #[serde(rename = "@value")]
        value: T,
    }

    #[derive(Serialize)]
    struct ValueField<T> {
        #[serde(rename = "$value")]
        value: T,
    }

    struct Bytes(&'static [u8]);

    impl Serialize for Bytes {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: ::serde::Serializer,
        {
            serializer.serialize_bytes(self.0)
        }
    }

    enum MapProtocol {
        KeyTwice,
        PendingKey,
        ValueFirst,
    }

    impl Serialize for MapProtocol {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: ::serde::Serializer,
        {
            let mut map = serializer.serialize_map(Some(1))?;
            match self {
                Self::KeyTwice => {
                    map.serialize_key("first")?;
                    map.serialize_key("second")?;
                }
                Self::PendingKey => map.serialize_key("pending")?,
                Self::ValueFirst => map.serialize_value(&42)?,
            }
            map.end()
        }
    }

    #[derive(Serialize)]
    struct ProtocolSurface {
        map: MapProtocol,
    }

    #[test]
    fn matches_oracle_for_generic_serializer_surface() {
        assert_encode(&ScalarSurface {
            boolean: true,
            i8_: i8::MIN,
            i16_: i16::MIN,
            i32_: i32::MIN,
            i64_: i64::MIN,
            i128_: i128::MIN,
            u8_: u8::MAX,
            u16_: u16::MAX,
            u32_: u32::MAX,
            u64_: u64::MAX,
            u128_: u128::MAX,
            f32_: -1234.5,
            f64_: 6789.125,
            char_: '<',
            string: "text & < > \" '",
            unit: (),
            option: None,
        });
        assert_encode(&GenericSurface {
            newtype: Newtype("new & <type>"),
            tuple: Tuple("tuple & <value>", 42),
            map: BTreeMap::from([("_one", 1), ("two", -2)]),
            attribute: vec!["a b", "c\t\n\rd", "", "e&<>\""],
            text: vec!["x y", "z\t\n\r", "", "a&<>"],
        });
        assert_encode(&SimpleOptionSurface {
            attribute: vec![None, Some("a b"), None, Some("c\t\n\rd")],
            text: vec![None, Some("e f"), None, Some("g\t\n\rh")],
        });
        assert_encode(&MapSurface { fields: SpecialMap });

        for value in [
            Variants::Unit,
            Variants::Newtype(42),
            Variants::Tuple("tuple", 42),
            Variants::Struct {
                name: "struct",
                count: 42,
            },
        ] {
            assert_encode(&value);
        }
        for value in [
            ValueVariant {
                value: Variants::Unit,
            },
            ValueVariant {
                value: Variants::Newtype(42),
            },
            ValueVariant {
                value: Variants::Tuple("tuple", 42),
            },
            ValueVariant {
                value: Variants::Struct {
                    name: "struct",
                    count: 42,
                },
            },
        ] {
            assert_encode(&value);
        }

        assert_encode_result(&NamedVariant {
            value: Variants::Unit,
        });
        assert_encode_result(&NamedVariant {
            value: Variants::Newtype(42),
        });
        assert_encode_result(&NamedVariant {
            value: Variants::Tuple("tuple", 42),
        });
        assert_encode_result(&NamedVariant {
            value: Variants::Struct {
                name: "struct",
                count: 42,
            },
        });

        assert_encode_result(&TextUnit::Value);
        assert_encode_result(&TextNewtype::Value("new & <type>"));
        assert_encode_result(&TextTuple::Value("tuple item", 42));
        assert_encode_result(&TextStruct::Value { name: "struct" });
        assert_encode_result(&TextValue {
            value: TextUnit::Value,
        });
        assert_encode_result(&TextValue {
            value: TextNewtype::Value("new & <type>"),
        });
        assert_encode_result(&TextValue {
            value: TextTuple::Value("tuple item", 42),
        });
        assert_encode_result(&TextValue {
            value: TextStruct::Value { name: "struct" },
        });
        assert_encode_result(&TextField {
            value: Variants::Unit,
        });
        assert_encode_result(&TextField {
            value: Variants::Newtype(42),
        });
        assert_encode_result(&TextField {
            value: Variants::Tuple("tuple", 42),
        });
        assert_encode_result(&TextField {
            value: Variants::Struct {
                name: "struct",
                count: 42,
            },
        });
        assert_encode_result(&AttributeField {
            value: Variants::Unit,
        });
        assert_encode_result(&AttributeField {
            value: Variants::Newtype(42),
        });
        assert_encode_result(&AttributeField {
            value: Variants::Tuple("tuple", 42),
        });
        assert_encode_result(&AttributeField {
            value: Variants::Struct {
                name: "struct",
                count: 42,
            },
        });
        assert_encode_result(&ValueField {
            value: BTreeMap::from([("key", 42)]),
        });
        assert_encode_result(&ValueField { value: vec![42] });
        assert_encode_result(&ValueField {
            value: vec![42, 43],
        });
        assert_encode_result(&ValueField {
            value: vec![None, Some(42), None, Some(43)],
        });
        assert_encode_result(&TextField {
            value: Bytes(b"bytes"),
        });
        assert_encode_result(&AttributeField {
            value: Bytes(b"bytes"),
        });
        assert_encode_result(&ProtocolSurface {
            map: MapProtocol::KeyTwice,
        });
        assert_encode_result(&ProtocolSurface {
            map: MapProtocol::PendingKey,
        });
        assert_encode_result(&ProtocolSurface {
            map: MapProtocol::ValueFirst,
        });

        assert_encode_result(&GenericSurface {
            newtype: Newtype("value"),
            tuple: Tuple("tuple", 42),
            map: BTreeMap::from([("invalid key", 1)]),
            attribute: Vec::new(),
            text: Vec::new(),
        });
    }

    #[derive(Debug, Deserialize)]
    #[expect(
        dead_code,
        reason = "the decoder writes these fields and the test asserts the shape parses"
    )]
    struct DecodeMap {
        map: BTreeMap<String, i32>,
    }

    #[derive(Debug, Deserialize)]
    #[expect(
        dead_code,
        reason = "the decoder writes these fields and the test asserts the shape parses"
    )]
    struct DecodeSimple {
        #[serde(rename = "@attribute")]
        attribute: Vec<String>,
        #[serde(rename = "$text")]
        text: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[expect(
        dead_code,
        reason = "the decoder writes these fields and the test asserts the shape parses"
    )]
    enum DecodeVariants {
        Unit,
        Newtype(u32),
        Tuple(String, u32),
        Struct { name: String, count: u32 },
    }

    #[derive(Debug, Deserialize)]
    #[expect(
        dead_code,
        reason = "the decoder writes these fields and the test asserts the shape parses"
    )]
    struct DecodeValue {
        #[serde(rename = "$value")]
        value: DecodeVariants,
    }

    #[derive(Debug, Deserialize)]
    #[expect(
        dead_code,
        reason = "the decoder writes these fields and the test asserts the shape parses"
    )]
    struct DecodeNamed {
        value: DecodeVariants,
    }

    fn assert_decode<T>(xml: &str)
    where
        T: ::core::fmt::Debug + DeserializeOwned,
    {
        let ours = crate::codec::xml::from_slice::<T>(xml.as_bytes());
        let oracle = ::quick_xml::de::from_str::<T>(xml);
        match (ours, oracle) {
            (Ok(ours), Ok(oracle)) => assert_eq!(
                format!("{ours:?}"),
                format!("{oracle:?}"),
                "input {xml:?}",
            ),
            (Err(ours), Err(oracle)) => {
                let oracle = match oracle {
                    ::quick_xml::DeError::UnexpectedEof => {
                        ErrorKind::UnexpectedEof
                    }
                    _ => ErrorKind::InvalidData,
                };
                assert_eq!(ours.kind, oracle, "input {xml:?}");
            }
            (ours, oracle) => {
                panic!(
                    "candidate/oracle result mismatch for {xml:?}: {ours:?} != {oracle:?}",
                )
            }
        }
    }

    #[test]
    fn matches_oracle_for_generic_deserializer_surface() {
        for xml in [
            "<DecodeMap><map><negative>-1</negative><positive>2</positive></map></DecodeMap>",
            "<DecodeMap><map/></DecodeMap>",
            "<DecodeMap><map><duplicate>1</duplicate><duplicate>2</duplicate></map></DecodeMap>",
        ] {
            assert_decode::<DecodeMap>(xml);
        }

        for xml in [
            "<DecodeSimple attribute=\"a&#32;b c&#9;d\">e&#32;f g&#10;h</DecodeSimple>",
            "<DecodeSimple attribute=\"\"/>",
            "<DecodeSimple attribute=\"a b\"></DecodeSimple>",
        ] {
            assert_decode::<DecodeSimple>(xml);
        }

        for xml in [
            "<Unit/>",
            "<Newtype>42</Newtype>",
            "<Struct><name>name</name><count>42</count></Struct>",
        ] {
            assert_decode::<DecodeVariants>(xml);
        }
        for xml in [
            "<DecodeValue><Unit/></DecodeValue>",
            "<DecodeValue><Newtype>42</Newtype></DecodeValue>",
            "<DecodeValue><Tuple>tuple</Tuple><Tuple>42</Tuple></DecodeValue>",
            "<DecodeValue><Struct><name>name</name><count>42</count></Struct></DecodeValue>",
        ] {
            assert_decode::<DecodeValue>(xml);
        }
        for xml in [
            "<DecodeNamed><value>Unit</value></DecodeNamed>",
            "<DecodeNamed><value>Unknown</value></DecodeNamed>",
        ] {
            assert_decode::<DecodeNamed>(xml);
        }
        for xml in [
            "",
            "<DecodeMap>",
            "<DecodeMap><map></DecodeMap>",
            "<DecodeMap><map><key>&unknown;</key></map></DecodeMap>",
            "<DecodeMap><map><key>not-an-integer</key></map></DecodeMap>",
            "<DecodeMap/><Other/>",
        ] {
            assert_decode::<DecodeMap>(xml);
        }
    }

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Nested {
        #[serde(rename = "@id")]
        id: String,
        item: Vec<Item>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        optional: Option<String>,
        mode: Mode,
    }

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Item {
        name: String,
        count: u64,
    }

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    enum Mode {
        Enabled,
        Disabled,
    }

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    struct TextRoot {
        #[serde(rename = "$value")]
        text: Option<String>,
    }

    #[derive(Debug, Serialize)]
    struct OptionalFields {
        named: Option<String>,
        #[serde(rename = "@attribute")]
        attribute: Option<String>,
    }

    #[test]
    fn matches_oracle_for_nested_serde_shapes() {
        let value = Nested {
            id: "a\"&<>".into(),
            item: vec![
                Item {
                    name: "one & <two>".into(),
                    count: 1,
                },
                Item {
                    name: String::new(),
                    count: u64::MAX,
                },
            ],
            optional: None,
            mode: Mode::Enabled,
        };
        assert_encode(&value);
        let disabled = Nested {
            id: "disabled".into(),
            item: Vec::new(),
            optional: Some(String::new()),
            mode: Mode::Disabled,
        };
        assert_encode(&disabled);

        let xml = ::quick_xml::se::to_string(&value).unwrap();
        let ours: Nested =
            crate::codec::xml::from_slice(xml.as_bytes()).unwrap();
        let oracle: Nested = ::quick_xml::de::from_str(&xml).unwrap();
        assert_eq!(ours, oracle);

        for value in [None, Some(String::new()), Some("a&<b>".into())] {
            let value = TextRoot { text: value };
            assert_encode(&value);
            let xml = ::quick_xml::se::to_string(&value).unwrap();
            let ours: TextRoot =
                crate::codec::xml::from_slice(xml.as_bytes()).unwrap();
            let oracle: TextRoot = ::quick_xml::de::from_str(&xml).unwrap();
            assert_eq!(ours, oracle);
        }
    }

    #[test]
    fn matches_oracle_for_optional_elements_and_attributes() {
        for (named, attribute) in [
            (None, None),
            (Some(String::new()), Some(String::new())),
            (Some("named".into()), Some("attribute&\"<>".into())),
        ] {
            assert_encode(&OptionalFields { named, attribute });
        }
    }

    #[test]
    fn matches_oracle_for_all_s3_response_models() {
        let timestamp: Timestamp =
            "2026-08-16T12:34:56.123456789Z".parse().unwrap();

        assert_encode(&LocationConstraint { region: None });
        assert_encode(&LocationConstraint {
            region: Some("us-east-1 & <primary>".into()),
        });
        assert_encode(&VersioningConfiguration {
            status: None,
            mfa_delete: None,
        });
        assert_encode(&VersioningConfiguration {
            status: Some(Status::Enabled),
            mfa_delete: Some(MfaDelete::Disabled),
        });
        assert_encode(&ObjectLockConfiguration { enabled: None });
        assert_encode(&ObjectLockConfiguration {
            enabled: Some(ObjectLockEnabled::Enabled),
        });
        assert_encode(&CopyObjectResult {
            etag: Some("\"abc&def\"".into()),
            last_modified: Some(timestamp),
        });
        assert_encode(&CopyObjectResult::default());
        assert_encode(&Delete::default());
        assert_encode(&DeleteResult::default());
        assert_encode(&DeleteResult {
            deleted: vec![Deleted {
                key: "a&b/<c>".into(),
            }],
        });
        assert_encode(&ListAllMyBucketsResult {
            owner: BucketOwner {
                id: "owner&1".into(),
                display_name: Some("display <name>".into()),
            },
            buckets: BucketContainer {
                bucket: vec![BucketInfo::<String> {
                    name: "bucket-a".into(),
                    creation_date: timestamp,
                }],
            },
        });
        assert_encode(&ListAllMyBucketsResult::<String> {
            owner: BucketOwner {
                id: "owner-empty".into(),
                display_name: None,
            },
            buckets: BucketContainer::default(),
        });
        assert_encode(&ListObjectsResult::default());
        assert_encode(&ListObjectsResult {
            name: "bucket-a".into(),
            prefix: "prefix/".into(),
            key_count: 1,
            max_keys: 1000,
            delimiter: Delimiter::Slash,
            is_truncated: false,
            contents: vec![ObjectContent {
                key: "prefix/a&b".into(),
                last_modified: Some(timestamp),
                etag: Some("etag".into()),
                size: 42,
                storage_class: StorageClass::Standard,
            }],
            common_prefixes: Some(vec![CommonPrefix {
                prefix: "prefix/nested/".into(),
            }]),
        });

        for (status, mfa_delete) in [
            (Some(Status::Enabled), Some(MfaDelete::Enabled)),
            (Some(Status::Suspended), Some(MfaDelete::Disabled)),
        ] {
            assert_encode(&VersioningConfiguration { status, mfa_delete });
        }
        for delimiter in [Delimiter::None, Delimiter::Slash] {
            assert_encode(&ListObjectsResult {
                delimiter,
                contents: vec![ObjectContent {
                    storage_class: StorageClass::Standard,
                    ..ObjectContent::default()
                }],
                ..ListObjectsResult::default()
            });
        }
    }

    #[test]
    fn matches_oracle_for_s3_delete_request() {
        for xml in [
            "<Delete/>",
            "<Delete><Quiet>false</Quiet></Delete>",
            "<Delete><Object><Key>a&amp;b</Key></Object><Quiet>true</Quiet><Object><Key>c&lt;d</Key></Object></Delete>",
            "<?xml version=\"1.0\"?><Delete>\n<Object><Key><![CDATA[a&<b>]]></Key></Object>\n</Delete>",
        ] {
            let ours: Delete =
                crate::codec::xml::from_slice(xml.as_bytes()).unwrap();
            let oracle: Delete = ::quick_xml::de::from_str(xml).unwrap();
            assert_eq!(format!("{ours:?}"), format!("{oracle:?}"), "{xml}");
            assert_encode(&ours);
        }
    }

    #[test]
    fn matches_oracle_for_entities_and_malformed_input() {
        #[derive(Debug, Deserialize, PartialEq)]
        struct Scalar {
            value: String,
        }

        for xml in [
            "<Scalar><value>&amp;&lt;&gt;&quot;&apos;&#65;&#x1F980;</value></Scalar>",
            "<Scalar><value>line1\r\nline2</value></Scalar>",
        ] {
            let ours: Scalar =
                crate::codec::xml::from_slice(xml.as_bytes()).unwrap();
            let oracle: Scalar = ::quick_xml::de::from_str(xml).unwrap();
            assert_eq!(ours, oracle, "{xml}");
        }

        for xml in [
            "",
            "<Scalar>",
            "<Scalar></Other>",
            "<Scalar><value>&unknown;</value></Scalar>",
            "<Scalar><value>&#0;</value></Scalar>",
            "<Scalar><value></Scalar>",
            "<Scalar/><Other/>",
        ] {
            assert_eq!(
                crate::codec::xml::from_slice::<Scalar>(xml.as_bytes())
                    .is_err(),
                ::quick_xml::de::from_str::<Scalar>(xml).is_err(),
                "{xml}",
            );
        }
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct EncodedRoot {
        #[serde(rename = "$value")]
        text: String,
    }

    #[track_caller]
    fn assert_decode_bytes(input: &[u8], expected: Option<&str>) {
        let ours = crate::codec::xml::from_slice::<EncodedRoot>(input);
        let oracle = ::quick_xml::de::from_reader::<_, EncodedRoot>(input);
        assert_eq!(ours.is_ok(), oracle.is_ok(), "input={input:?}");
        match (ours, oracle, expected) {
            (Ok(ours), Ok(oracle), Some(expected)) => {
                assert_eq!(ours, oracle);
                assert_eq!(ours.text, expected);
            }
            (Err(_), Err(_), None) => {}
            (ours, oracle, expected) => panic!(
                "unexpected byte-decoder results: {ours:?}, {oracle:?}, expected={expected:?}",
            ),
        }
    }

    fn utf16le(value: &str, bom: bool) -> Vec<u8> {
        let mut output = if bom { vec![0xff, 0xfe] } else { Vec::new() };
        for unit in value.encode_utf16() {
            output.extend_from_slice(&unit.to_le_bytes());
        }
        output
    }

    #[test]
    fn matches_oracle_for_doctype_and_declared_encodings() {
        for input in [
            b"<!DOCTYPE EncodedRoot><EncodedRoot>text</EncodedRoot>".as_slice(),
            b"<!DOCTYPE EncodedRoot [<!ENTITY x \"expanded\">]><EncodedRoot>text</EncodedRoot>",
            b"<!DOCTYPE EncodedRoot SYSTEM \"file:///definitely-not-read\"><EncodedRoot>text</EncodedRoot>",
            b"<!DOCTYPE EncodedRoot [<!ENTITY x \"a>b\">]><EncodedRoot>text</EncodedRoot>",
        ] {
            assert_decode_bytes(input, Some("text"));
        }
        for input in [
            b"<!DOCTYPE EncodedRoot [<!ENTITY x \"expanded\">]><EncodedRoot>&x;</EncodedRoot>".as_slice(),
            b"<!DOCTYPE EncodedRoot [<!ENTITY x SYSTEM \"file:///definitely-not-read\">]><EncodedRoot>&x;</EncodedRoot>",
            b"<!DOCTYPE EncodedRoot [><EncodedRoot>text</EncodedRoot>",
        ] {
            assert_decode_bytes(input, None);
        }

        let mut windows = b"<?xml version=\"1.0\" encoding=\"windows-1252\"?><EncodedRoot>caf".to_vec();
        windows.push(0xe9);
        windows.extend_from_slice(b"</EncodedRoot>");
        assert_decode_bytes(&windows, Some("caf\u{e9}"));
        assert_decode_bytes(
            b"<?xml version=\"1.0\" encoding=\"x-unknown\"?><EncodedRoot>text</EncodedRoot>",
            Some("text"),
        );

        let utf16 = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><EncodedRoot>caf\u{e9}</EncodedRoot>";
        assert_decode_bytes(&utf16le(utf16, true), None);
        assert_decode_bytes(&utf16le(utf16, false), None);
    }

    #[test]
    fn rejects_excessive_depth_without_recursive_element_descent() {
        fn nested(depth: usize) -> String {
            let mut xml = String::with_capacity(depth * 7);
            for _ in 0..depth {
                xml.push_str("<n>");
            }
            for _ in 0..depth {
                xml.push_str("</n>");
            }
            xml
        }

        let accepted = nested(crate::codec::xml::MAX_XML_DEPTH);
        assert!(
            crate::codec::xml::Parser::new(accepted.as_bytes())
                .document()
                .is_ok()
        );
        let rejected = nested(crate::codec::xml::MAX_XML_DEPTH + 1);
        let error = crate::codec::xml::Parser::new(rejected.as_bytes())
            .document()
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Unsupported);
    }

    #[derive(Deserialize)]
    struct LargeDocument {
        #[serde(default)]
        item: Vec<String>,
    }

    #[derive(Deserialize)]
    struct DeepDocument {
        n: Option<Box<DeepDocument>>,
    }

    fn resource_documents() -> (String, String) {
        let mut large = String::from("<LargeDocument>");
        for index in 0..1000 {
            large.push_str("<item>0123456789abcdef-");
            large.push_str(&index.to_string());
            large.push_str("</item>");
        }
        large.push_str("</LargeDocument>");

        let mut deep = String::from("<DeepDocument>");
        for _ in 1..crate::codec::xml::MAX_XML_DEPTH {
            deep.push_str("<n>");
        }
        for _ in 1..crate::codec::xml::MAX_XML_DEPTH {
            deep.push_str("</n>");
        }
        deep.push_str("</DeepDocument>");
        (large, deep)
    }

    fn measure_candidate_resources(
        large: &[u8],
        deep: &[u8],
        iterations: usize,
    ) -> u128 {
        let started = Instant::now();
        for _ in 0..iterations {
            let large: LargeDocument =
                crate::codec::xml::from_slice(large).unwrap();
            black_box(large.item.len());
            let deep: DeepDocument =
                crate::codec::xml::from_slice(deep).unwrap();
            black_box(deep.n);
        }
        started.elapsed().as_nanos()
    }

    fn measure_oracle_resources(
        large: &[u8],
        deep: &[u8],
        iterations: usize,
    ) -> u128 {
        let started = Instant::now();
        for _ in 0..iterations {
            let large: LargeDocument =
                ::quick_xml::de::from_reader(large).unwrap();
            black_box(large.item.len());
            let deep: DeepDocument =
                ::quick_xml::de::from_reader(deep).unwrap();
            black_box(deep.n);
        }
        started.elapsed().as_nanos()
    }

    #[test]
    #[ignore = "pinned host resource performance gate"]
    fn size_and_depth_benchmark_has_no_median_regression() {
        let (large, deep) = resource_documents();
        measure_candidate_resources(large.as_bytes(), deep.as_bytes(), 2);
        measure_oracle_resources(large.as_bytes(), deep.as_bytes(), 2);

        let mut candidate = Vec::with_capacity(21);
        let mut oracle = Vec::with_capacity(21);
        for sample in 0..21 {
            if sample % 2 == 0 {
                candidate.push(measure_candidate_resources(
                    large.as_bytes(),
                    deep.as_bytes(),
                    10,
                ));
                oracle.push(measure_oracle_resources(
                    large.as_bytes(),
                    deep.as_bytes(),
                    10,
                ));
            } else {
                oracle.push(measure_oracle_resources(
                    large.as_bytes(),
                    deep.as_bytes(),
                    10,
                ));
                candidate.push(measure_candidate_resources(
                    large.as_bytes(),
                    deep.as_bytes(),
                    10,
                ));
            }
        }
        candidate.sort_unstable();
        oracle.sort_unstable();
        let candidate = candidate[10];
        let oracle = oracle[10];
        self::std::println!(
            "xml-resource-21-sample-median candidate={candidate}ns oracle={oracle}ns",
        );
        assert!(
            candidate <= oracle,
            "XML resource median regressed: candidate={candidate}ns oracle={oracle}ns",
        );
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    struct BenchQuery {
        #[serde(default)]
        prefix: Option<String>,
        #[serde(default)]
        list_type: Option<u8>,
    }

    fn measure_candidate(
        response: &ListObjectsResult,
        delete: &[u8],
        iterations: usize,
    ) -> u128 {
        let started = Instant::now();
        for _ in 0..iterations {
            black_box(crate::codec::xml::to_string(response).unwrap());
            let delete: Delete = crate::codec::xml::from_slice(delete).unwrap();
            black_box(delete);
            let query: BenchQuery =
                crate::codec::form::from_str("prefix=a%2Fb&list-type=2")
                    .unwrap();
            black_box(query.prefix);
            black_box(query.list_type);
        }
        started.elapsed().as_nanos()
    }

    fn measure_oracle(
        response: &ListObjectsResult,
        delete: &[u8],
        iterations: usize,
    ) -> u128 {
        let started = Instant::now();
        for _ in 0..iterations {
            black_box(::quick_xml::se::to_string(response).unwrap());
            let delete: Delete = ::quick_xml::de::from_reader(delete).unwrap();
            black_box(delete);
            let query: BenchQuery =
                ::serde_urlencoded::from_str("prefix=a%2Fb&list-type=2")
                    .unwrap();
            black_box(query.prefix);
            black_box(query.list_type);
        }
        started.elapsed().as_nanos()
    }

    #[test]
    #[ignore = "pinned host performance gate"]
    fn component_benchmark_has_no_median_regression() {
        let timestamp: Timestamp =
            "2026-08-16T12:34:56.123456789Z".parse().unwrap();
        let response = ListObjectsResult {
            name: "bucket-a".into(),
            prefix: "prefix/".into(),
            key_count: 2,
            max_keys: 1000,
            delimiter: Delimiter::Slash,
            is_truncated: false,
            contents: vec![
                ObjectContent {
                    key: "prefix/a&b".into(),
                    last_modified: Some(timestamp),
                    etag: Some("etag-a".into()),
                    size: 42,
                    storage_class: StorageClass::Standard,
                },
                ObjectContent {
                    key: "prefix/c<d>".into(),
                    last_modified: Some(timestamp),
                    etag: Some("etag-b".into()),
                    size: 84,
                    storage_class: StorageClass::Standard,
                },
            ],
            common_prefixes: Some(vec![CommonPrefix {
                prefix: "prefix/nested/".into(),
            }]),
        };
        let delete = b"<Delete><Object><Key>a&amp;b</Key></Object><Quiet>false</Quiet><Object><Key>c</Key></Object></Delete>";

        measure_candidate(&response, delete, 100);
        measure_oracle(&response, delete, 100);

        let mut candidate = Vec::with_capacity(21);
        let mut oracle = Vec::with_capacity(21);
        for sample in 0..21 {
            if sample % 2 == 0 {
                candidate.push(measure_candidate(&response, delete, 500));
                oracle.push(measure_oracle(&response, delete, 500));
            } else {
                oracle.push(measure_oracle(&response, delete, 500));
                candidate.push(measure_candidate(&response, delete, 500));
            }
        }
        candidate.sort_unstable();
        oracle.sort_unstable();
        let candidate = candidate[10];
        let oracle = oracle[10];
        self::std::println!(
            "codec-21-sample-median candidate={candidate}ns oracle={oracle}ns",
        );
        assert!(
            candidate <= oracle,
            "codec median regressed: candidate={candidate}ns oracle={oracle}ns",
        );
    }
}
