//! Kubernetes protobuf request bodies as JSON.
//!
//! kubectl's typed clients (`kubectl create namespace`, `create configmap`,
//! `create deployment`, eviction and the like) send
//! `application/vnd.kubernetes.protobuf`: the magic `k8s\0`, then a
//! `runtime.Unknown` whose `typeMeta` names the kind and whose `raw` holds
//! the object. The table below carries the field numbers of the
//! `generated.proto` messages these clients write; a field outside it drops.

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
};

use base64::Engine as _;
use serde_json::{Map, Value, json};

use crate::consts::proto::{SCHEMA, SET_ZEROS};

use self::Ty::{
    Bool, Int, IntOrString, MapBytes, MapQuantity, MapStr, Msg, Str, Time,
};

/// How one field reads.
#[derive(Copy, Clone)]
pub(crate) enum Ty {
    Str,
    Bool,
    Int,
    Msg(&'static str),
    MapStr,
    MapBytes,
    MapQuantity,
    Time,
    IntOrString,
}

/// One field: number, JSON name, type, repeated.
pub(crate) type Field = (u32, &'static str, Ty, bool);

pub(crate) const fn f(number: u32, name: &'static str, ty: Ty) -> Field {
    (number, name, ty, false)
}

pub(crate) const fn r(number: u32, name: &'static str, ty: Ty) -> Field {
    (number, name, ty, true)
}

fn schema(message: &str) -> &'static [Field] {
    SCHEMA
        .iter()
        .find(|(names, _)| names.contains(&message))
        .map_or(&[], |(_, fields)| fields)
}

/// A protobuf reader over one message.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Result<u64, String> {
        let mut value: u64 = 0;
        let mut shift = 0u32;
        loop {
            let byte = *self
                .bytes
                .get(self.at)
                .ok_or_else(|| String::from("a varint runs past the body"))?;
            self.at += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift > 63 {
                return Err(String::from("a varint runs past 64 bits"));
            }
        }
    }

    fn chunk(&mut self) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.varint()?)
            .map_err(|_| String::from("a length runs past memory"))?;
        let end = self
            .at
            .checked_add(len)
            .filter(|end| *end <= self.bytes.len());
        let end =
            end.ok_or_else(|| String::from("a field runs past the body"))?;
        let chunk = &self.bytes[self.at..end];
        self.at = end;
        Ok(chunk)
    }

    /// The next field: number and wire value.
    fn next(&mut self) -> Result<Option<(u32, Wire<'a>)>, String> {
        if self.at >= self.bytes.len() {
            return Ok(None);
        }
        let key = self.varint()?;
        let number = u32::try_from(key >> 3)
            .map_err(|_| String::from("a field number runs past 32 bits"))?;
        let wire = match key & 7 {
            0 => Wire::Varint(self.varint()?),
            1 => {
                self.at += 8;
                Wire::Fixed
            }
            2 => Wire::Chunk(self.chunk()?),
            5 => {
                self.at += 4;
                Wire::Fixed
            }
            other => return Err(format!("the wire type {other} is unknown")),
        };
        Ok(Some((number, wire)))
    }
}

enum Wire<'a> {
    Varint(u64),
    Chunk(&'a [u8]),
    Fixed,
}

fn text(bytes: &[u8]) -> Value {
    Value::String(String::from_utf8_lossy(bytes).into_owned())
}

/// A two-field message (`key = 1`, `value = 2`) as its parts.
fn entry(bytes: &[u8]) -> Result<(String, &[u8]), String> {
    let mut reader = Reader { bytes, at: 0 };
    let mut key = String::new();
    let mut value: &[u8] = &[];
    while let Some((number, wire)) = reader.next()? {
        match (number, wire) {
            (1, Wire::Chunk(chunk)) => {
                key = String::from_utf8_lossy(chunk).into_owned()
            }
            (2, Wire::Chunk(chunk)) => value = chunk,
            _ => {}
        }
    }
    Ok((key, value))
}

fn time(bytes: &[u8]) -> Result<Value, String> {
    let mut reader = Reader { bytes, at: 0 };
    let mut seconds: i64 = 0;
    while let Some((number, wire)) = reader.next()? {
        if let (1, Wire::Varint(value)) = (number, wire) {
            seconds = i64::from_ne_bytes(value.to_ne_bytes());
        }
    }
    let stamp = jiff::Timestamp::from_second(seconds)
        .map_err(|_| String::from("a time runs out of range"))?;
    Ok(json!(format!("{stamp}")))
}

fn single(ty: Ty, wire: Wire<'_>) -> Result<Option<Value>, String> {
    Ok(Some(match (ty, wire) {
        (Str, Wire::Chunk(chunk)) => text(chunk),
        (Bool, Wire::Varint(value)) => json!(value != 0),
        (Int, Wire::Varint(value)) => {
            json!(i64::from_ne_bytes(value.to_ne_bytes()))
        }
        (Msg(name), Wire::Chunk(chunk)) => message(name, chunk)?,
        (Time, Wire::Chunk(chunk)) => time(chunk)?,
        (IntOrString, Wire::Chunk(chunk)) => {
            let mut reader = Reader {
                bytes: chunk,
                at: 0,
            };
            let (mut kind, mut int, mut string) = (0u64, 0i64, String::new());
            while let Some((number, wire)) = reader.next()? {
                match (number, wire) {
                    (1, Wire::Varint(value)) => kind = value,
                    (2, Wire::Varint(value)) => {
                        int = i64::from(i32::from_ne_bytes(
                            u32::try_from(value & 0xffff_ffff)
                                .unwrap_or(0)
                                .to_ne_bytes(),
                        ))
                    }
                    (3, Wire::Chunk(chunk)) => {
                        string = String::from_utf8_lossy(chunk).into_owned()
                    }
                    _ => {}
                }
            }
            if kind == 1 { json!(string) } else { json!(int) }
        }
        _ => return Ok(None),
    }))
}

fn empty(value: &Value) -> bool {
    match value {
        Value::String(text) => text.is_empty(),
        Value::Bool(flag) => !flag,
        Value::Number(number) => number.as_i64() == Some(0),
        _ => false,
    }
}

/// One message as a JSON object.
fn message(name: &str, bytes: &[u8]) -> Result<Value, String> {
    let fields = schema(name);
    let mut out = Map::new();
    let mut reader = Reader { bytes, at: 0 };
    while let Some((number, wire)) = reader.next()? {
        let Some(&(_, field, ty, repeated)) =
            fields.iter().find(|(known, ..)| *known == number)
        else {
            continue;
        };
        match ty {
            MapStr | MapBytes | MapQuantity => {
                let Wire::Chunk(chunk) = wire else {
                    continue;
                };
                let (key, value) = entry(chunk)?;
                let value = match ty {
                    MapStr => text(value),
                    MapBytes => json!(
                        base64::engine::general_purpose::STANDARD.encode(value)
                    ),
                    _ => json!(entry(value)?.0),
                };
                if let Value::Object(map) =
                    out.entry(field.to_owned()).or_insert_with(|| json!({}))
                {
                    map.insert(key, value);
                }
            }
            _ => {
                let Some(value) = single(ty, wire)? else {
                    continue;
                };
                if repeated {
                    if let Value::Array(items) =
                        out.entry(field.to_owned()).or_insert_with(|| json!([]))
                    {
                        items.push(value);
                    }
                } else if !empty(&value) || SET_ZEROS.contains(&field) {
                    out.insert(field.to_owned(), value);
                }
            }
        }
    }
    Ok(Value::Object(out))
}

/// Whether a body carries the Kubernetes protobuf envelope.
pub fn is_envelope(bytes: &[u8]) -> bool {
    bytes.starts_with(b"k8s\0")
}

/// A `k8s\0` + `runtime.Unknown` body as the JSON object it carries.
pub fn decode(bytes: &[u8]) -> Result<Value, String> {
    let body = bytes
        .strip_prefix(b"k8s\0")
        .ok_or_else(|| String::from("the body lacks the k8s envelope"))?;
    let mut reader = Reader { bytes: body, at: 0 };
    let (mut api_version, mut kind, mut raw): (String, String, &[u8]) =
        (String::new(), String::new(), &[]);
    while let Some((number, wire)) = reader.next()? {
        match (number, wire) {
            (1, Wire::Chunk(chunk)) => {
                let mut meta = Reader {
                    bytes: chunk,
                    at: 0,
                };
                while let Some((number, wire)) = meta.next()? {
                    match (number, wire) {
                        (1, Wire::Chunk(text)) => {
                            api_version =
                                String::from_utf8_lossy(text).into_owned()
                        }
                        (2, Wire::Chunk(text)) => {
                            kind = String::from_utf8_lossy(text).into_owned()
                        }
                        _ => {}
                    }
                }
            }
            (2, Wire::Chunk(chunk)) => raw = chunk,
            _ => {}
        }
    }
    if schema(&kind).is_empty() {
        return Err(format!(
            "the protobuf body of kind {kind:?} reads through JSON only"
        ));
    }
    let mut object = message(&kind, raw)?;
    if let Value::Object(map) = &mut object {
        map.insert("apiVersion".to_string(), Value::String(api_version));
        map.insert("kind".to_string(), Value::String(kind));
    }
    Ok(object)
}
