//! Desktop/modec/src/service.rs modem actor and provider response parsing.

use alloc::{borrow::ToOwned, format, string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::Request;

mod device;
pub use self::device::{Client, Device};
mod sms;
pub use self::sms::Sms;
mod response;
pub use self::response::{Handler, acknowledge};
mod runtime;
pub use self::runtime::{Bindings, Service};
mod host;
pub use self::host::{Host, SerialBindings, Status};

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Control {
    At { command: String },
    Send { number: String, text: String },
    Submit { request: Request, deliver: bool },
    Acknowledge { request: Request },
}
fn decode(text: &str) -> String {
    if text.len().is_multiple_of(4)
        && !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let units: Vec<u16> = (0..text.len())
            .step_by(4)
            .filter_map(|i| u16::from_str_radix(&text[i..i + 4], 16).ok())
            .collect();
        if units.iter().any(|u| *u > 127) {
            return String::from_utf16_lossy(&units);
        }
    }
    text.to_owned()
}
pub fn messages(reply: &str) -> Vec<(String, String, String)> {
    let mut records = Vec::new();
    let mut lines = reply.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(header) = line.strip_prefix("+CMGL:") else {
            continue;
        };
        let columns: Vec<_> = header.split(',').collect();
        let sender =
            decode(columns.get(2).unwrap_or(&"").trim().trim_matches('"'));
        let mut body = Vec::new();
        while let Some(next) = lines.peek() {
            if next.starts_with("+CMGL:") || next.trim() == "OK" {
                break;
            }
            body.push(lines.next().unwrap_or_default().trim());
        }
        let id = format!(
            "{}:{}",
            columns.first().unwrap_or(&""),
            columns
                .iter()
                .skip(2)
                .copied()
                .collect::<Vec<_>>()
                .join(",")
        );
        records.push((sender, id, decode(body.join("\n").trim())));
    }
    records
}
pub fn voice_call(reply: &str) -> Option<(u8, String, u8)> {
    reply
        .lines()
        .filter_map(|line| line.trim().strip_prefix("+CLCC:"))
        .filter_map(|line| {
            let values: Vec<_> = line.split(',').map(str::trim).collect();
            if values.get(3) != Some(&"0") {
                return None;
            }
            let state = values.get(2)?.parse::<u8>().ok()?;
            if !matches!(state, 0 | 4 | 5) {
                return None;
            }
            let number = values.get(5)?.trim_matches('"').to_owned();
            if number.is_empty() {
                return None;
            }
            Some((values.first()?.parse::<u8>().ok()?, number, state))
        })
        .min_by_key(|(_, _, state)| if *state == 0 { 0 } else { 1 })
}
