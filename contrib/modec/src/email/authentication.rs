//! RFC 8601 results from the mail receiver selected by the service owner.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

/// The version of the RFC 8601 header fields and methods this reader takes.
const VERSION: &str = "1";

#[derive(PartialEq)]
enum Token {
    Word(String),
    Equal,
    Separator,
}

fn tokens(value: &str) -> Option<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut comment = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for c in value.chars() {
        if escaped {
            if comment == 0 {
                word.push(c);
            }
            escaped = false;
            continue;
        }
        if c == '\\' && (quoted || comment != 0) {
            escaped = true;
            continue;
        }
        if comment != 0 {
            match c {
                '(' => comment = comment.checked_add(1)?,
                ')' => comment -= 1,
                _ => {}
            }
            continue;
        }
        if quoted {
            if c == '"' {
                quoted = false;
                tokens.push(Token::Word(core::mem::take(&mut word)));
            } else {
                word.push(c);
            }
            continue;
        }
        if c.is_ascii_whitespace() || matches!(c, '(' | '"' | '=' | ';') {
            if !word.is_empty() {
                tokens.push(Token::Word(core::mem::take(&mut word)));
            }
            match c {
                '(' => comment = 1,
                '"' => quoted = true,
                '=' => tokens.push(Token::Equal),
                ';' => tokens.push(Token::Separator),
                _ => {}
            }
        } else if c.is_control() || c == ')' {
            return None;
        } else {
            word.push(c);
        }
    }
    if quoted || comment != 0 || escaped {
        return None;
    }
    if !word.is_empty() {
        tokens.push(Token::Word(word));
    }
    Some(tokens)
}

pub fn verified(results: &[String], service: &str, sender: &str) -> bool {
    let Some(tokens) = results.first().and_then(|value| tokens(value)) else {
        return false;
    };
    let mut segments = tokens.split(|token| *token == Token::Separator);
    let Some(first) = segments.next() else {
        return false;
    };
    let Some(Token::Word(server)) = first.first() else {
        return false;
    };
    if !server.eq_ignore_ascii_case(service) || first.len() > 2 {
        return false;
    }
    if first.len() == 2
        && !matches!(&first[1], Token::Word(version) if version == VERSION)
    {
        return false;
    }
    let Some((_, domain)) = sender.rsplit_once('@') else {
        return false;
    };
    let mut matched = false;
    let mut methods = BTreeMap::new();
    for segment in segments {
        let [
            Token::Word(method),
            Token::Equal,
            Token::Word(result),
            rest @ ..,
        ] = segment
        else {
            return false;
        };
        let (method, version) =
            method.split_once('/').unwrap_or((method, VERSION));
        if version != VERSION {
            return false;
        }
        let method = method.to_ascii_lowercase();
        let mut properties = BTreeMap::new();
        for triple in rest.chunks(3) {
            let [Token::Word(name), Token::Equal, Token::Word(value)] = triple
            else {
                return false;
            };
            if properties
                .insert(name.to_ascii_lowercase(), value)
                .is_some()
            {
                return false;
            }
        }
        if !matches!(method.as_str(), "dmarc" | "auth") {
            continue;
        }
        if methods.insert(method.clone(), ()).is_some() {
            return false;
        }
        let identity = if method == "dmarc" {
            properties
                .get("header.from")
                .is_some_and(|value| value.eq_ignore_ascii_case(domain))
        } else {
            properties
                .get("smtp.auth")
                .is_some_and(|value| value.as_str() == sender)
        };
        matched |= result.eq_ignore_ascii_case("pass") && identity;
    }
    matched
}
