use super::{AssertionEnvironment, InputDomain, SignalRelation};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap, fmt::Write, format, fs, io, path::Path,
    string::String, vec, vec::Vec,
};

const MAX_BITS: usize = 1 << 20;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "signal relation expression or width",
    )
}

fn decimal(text: &str, width: usize) -> io::Result<Vec<Value>> {
    let value = text.parse::<i64>().map_err(|_| invalid())?;
    Ok((0..width)
        .map(|index| {
            json!(if if index < 64 {
                (value as u64 >> index) & 1 != 0
            } else {
                value < 0
            } {
                "1"
            } else {
                "0"
            })
        })
        .collect())
}

fn constant(text: &str) -> io::Result<Vec<Value>> {
    let text = text.replace('_', "");
    let Some((width, value)) = text.split_once('\'') else {
        return decimal(&text, 32);
    };
    if width.is_empty() && matches!(value, "0" | "1" | "x" | "z") {
        return Ok(vec![json!(value)]);
    }
    let width = if width.is_empty() {
        32
    } else {
        width.parse().map_err(|_| invalid())?
    };
    if width == 0 || width > MAX_BITS {
        return Err(invalid());
    }
    let value = value
        .strip_prefix('s')
        .or_else(|| value.strip_prefix('S'))
        .unwrap_or(value);
    let (radix, digits) = value.split_at_checked(1).ok_or_else(invalid)?;
    if matches!(radix, "d" | "D") {
        return decimal(digits, width);
    }
    let shift = match radix {
        "b" | "B" => 1,
        "o" | "O" => 3,
        "h" | "H" => 4,
        _ => return Err(invalid()),
    };
    if digits.is_empty() || digits.len() > MAX_BITS {
        return Err(invalid());
    }
    let mut bits = Vec::new();
    for digit in digits.chars().rev() {
        if matches!(digit, 'x' | 'X' | 'z' | 'Z' | '?') {
            let bit = if matches!(digit, 'z' | 'Z' | '?') {
                "z"
            } else {
                "x"
            };
            for _ in 0..shift {
                bits.push(json!(bit));
            }
        } else {
            let value = digit.to_digit(1 << shift).ok_or_else(invalid)?;
            for bit in 0..shift {
                bits.push(json!(if value & (1 << bit) != 0 {
                    "1"
                } else {
                    "0"
                }));
            }
        }
    }
    let extension = bits
        .last()
        .filter(|bit| matches!(bit.as_str(), Some("x" | "z")))
        .cloned()
        .unwrap_or(json!("0"));
    bits.resize(width, extension);
    Ok(bits)
}

fn expression(module: &Value, text: &str) -> io::Result<(Vec<Value>, bool)> {
    if text.is_empty() || text.len() > MAX_BITS || text.starts_with('@') {
        return Err(invalid());
    }
    let mut bits = Vec::new();
    let mut parts = 0usize;
    for token in text
        .split(',')
        .rev()
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        parts += 1;
        let mut part = if token
            .starts_with(|ch: char| ch.is_ascii_digit() || ch == '\'')
        {
            constant(token)?
        } else {
            let name = token.strip_prefix('\\').unwrap_or(token);
            let names = module["netnames"].as_object().ok_or_else(invalid)?;
            if let Some(wire) = names.get(name) {
                wire["bits"].as_array().ok_or_else(invalid)?.clone()
            } else {
                let (name, range) = name
                    .strip_suffix(']')
                    .and_then(|text| text.rsplit_once('['))
                    .ok_or_else(invalid)?;
                let wire = names.get(name).ok_or_else(invalid)?;
                let bits = wire["bits"].as_array().ok_or_else(invalid)?;
                let (a, b) = range.split_once(':').unwrap_or((range, range));
                let a: usize = a.parse().map_err(|_| invalid())?;
                let b: usize = b.parse().map_err(|_| invalid())?;
                bits.get(a.min(b)..=a.max(b)).ok_or_else(invalid)?.to_vec()
            }
        };
        if bits
            .len()
            .checked_add(part.len())
            .is_none_or(|width| width > MAX_BITS)
        {
            return Err(invalid());
        }
        bits.append(&mut part);
    }
    if bits.is_empty() {
        return Err(invalid());
    }
    Ok((bits, parts == 1))
}

fn equation(
    module: &Value,
    relation: &SignalRelation<'_>,
    domain: InputDomain,
) -> io::Result<(Vec<Value>, Vec<Value>)> {
    let (left, chunk) = expression(module, relation.left)?;
    let width = left.len();
    let right = if relation.right == "0" || relation.right == "~0" {
        vec![json!(if relation.right == "0" { "0" } else { "1" }); width]
    } else if chunk && relation.right.parse::<i64>().is_ok() {
        decimal(relation.right, width)?
    } else {
        let (mut right, _) = expression(module, relation.right)?;
        right.truncate(width);
        if right.len() != width {
            return Err(invalid());
        }
        right
    };
    if matches!(domain, InputDomain::Binary)
        && left
            .iter()
            .chain(&right)
            .any(|bit| matches!(bit.as_str(), Some("x" | "z")))
    {
        return Err(invalid());
    }
    Ok((left, right))
}

pub(super) fn apply(
    path: &Path,
    top: &str,
    environment: &AssertionEnvironment<'_>,
    encoded: bool,
) -> io::Result<(String, String)> {
    let mut design: Value =
        serde_json::from_slice(&fs::read(path)?).map_err(|_| invalid())?;
    let module = design["modules"].get_mut(top).ok_or_else(invalid)?;
    let mut pairs = Vec::new();
    let mut covered = [BTreeMap::new(), BTreeMap::new()];
    let mut initial_steps: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    for &(step, input, _) in environment.initial_inputs {
        let port = &module["ports"][input];
        if port["direction"] != "input" {
            return Err(invalid());
        }
        for bit in port["bits"].as_array().ok_or_else(invalid)? {
            initial_steps
                .entry(bit.as_u64().ok_or_else(invalid)?)
                .or_default()
                .push(step);
        }
    }
    for steps in initial_steps.values_mut() {
        steps.sort_unstable();
        steps.dedup();
    }
    let mut total_bits = 0usize;
    for (relation, constrained) in environment
        .relations
        .iter()
        .map(|r| (r, false))
        .chain(environment.constraints.iter().map(|r| (r, true)))
    {
        let (left, right) =
            equation(module, relation, environment.input_domain)?;
        total_bits = total_bits
            .checked_add(left.len())
            .filter(|width| *width <= MAX_BITS)
            .ok_or_else(invalid)?;
        for (bit, value) in left.iter().zip(&right) {
            if let Some(bit) = bit.as_u64() {
                if covered[usize::from(constrained)]
                    .insert(bit, value.clone())
                    .is_some_and(|previous| previous != *value)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "overlapping signal relations require an explicit combined equation",
                    ));
                }
            }
        }
        if constrained {
            let mut groups: BTreeMap<Vec<u32>, (Vec<Value>, Vec<Value>)> =
                BTreeMap::new();
            for (bit, value) in left.into_iter().zip(right) {
                let steps = bit
                    .as_u64()
                    .and_then(|bit| initial_steps.get(&bit))
                    .cloned()
                    .unwrap_or_default();
                let pair = groups.entry(steps).or_default();
                pair.0.push(bit);
                pair.1.push(value);
            }
            for (steps, (left, right)) in groups {
                pairs.push((left, right, Some(steps)));
            }
        } else {
            pairs.push((left, right, None));
        }
    }
    let mut maximum = 1u64;
    for section in ["netnames", "ports"] {
        for wire in module[section].as_object().ok_or_else(invalid)?.values() {
            for bit in wire["bits"].as_array().ok_or_else(invalid)? {
                maximum = maximum.max(bit.as_u64().unwrap_or(0));
            }
        }
    }
    for cell in module["cells"].as_object().ok_or_else(invalid)?.values() {
        for bits in cell["connections"]
            .as_object()
            .ok_or_else(invalid)?
            .values()
        {
            for bit in bits.as_array().ok_or_else(invalid)? {
                maximum = maximum.max(bit.as_u64().unwrap_or(0));
            }
        }
    }
    let prefix = (0u64..)
        .map(|index| format!("sigbpf_relation_{index}"))
        .find(|prefix| {
            ["netnames", "ports", "cells"].iter().all(|section| {
                module[*section].as_object().is_some_and(|entries| {
                    entries.keys().all(|name| !name.starts_with(prefix))
                })
            })
        })
        .ok_or_else(invalid)?;
    if environment.replace_assertions {
        module["cells"]
            .as_object_mut()
            .ok_or_else(invalid)?
            .retain(|_, cell| cell["type"] != "$assert");
    }
    let mut constraints = String::new();
    let mut overrides = String::new();
    for (index, (left, right, steps)) in pairs.into_iter().enumerate() {
        maximum = maximum.checked_add(1).ok_or_else(invalid)?;
        let equal = format!("{prefix}_equal_{index}");
        let wire = format!("{prefix}_wire_{index}");
        let property = format!("{prefix}_assert_{index}");
        let width = format!("{:032b}", left.len());
        module["netnames"][&wire] =
            json!({"hide_name":1,"bits":[maximum],"attributes":{}});
        module["cells"][&equal] = json!({"hide_name":1,"type":"$eqx","attributes":{},"parameters":{"A_WIDTH":width,"B_WIDTH":width,"Y_WIDTH":"00000000000000000000000000000001","A_SIGNED":"00000000000000000000000000000000","B_SIGNED":"00000000000000000000000000000000"},"connections":{"A":left,"B":right,"Y":[maximum]}});
        if let Some(steps) = steps {
            module["netnames"][&wire]["hide_name"] = json!(0);
            module["ports"][&wire] =
                json!({"direction":"output","bits":[maximum]});
            let target = if encoded {
                format!("{wire}_d")
            } else {
                wire.clone()
            };
            write!(constraints, " -set {target} 1").unwrap();
            if encoded {
                write!(constraints, " -set {wire}_x 0").unwrap();
            }
            for step in steps {
                write!(overrides, " -unset-at {step} {target}").unwrap();
            }
        } else {
            module["cells"][&property] = json!({"hide_name":1,"type":"$assert","attributes":{},"parameters":{},"connections":{"A":[maximum],"EN":["1"]}});
        }
    }
    fs::write(path, serde_json::to_vec(&design).map_err(|_| invalid())?)?;
    Ok((constraints, overrides))
}
