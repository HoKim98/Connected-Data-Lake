//! Debug-recovered `let` identifiers for structural Rust registers.

extern crate alloc;

use alloc::{string::String, vec, vec::Vec};

use crate::graph::{Module, Register, SourceMapping};

/// One function's recovered structural register identifiers.
///
/// Structural emission prints every virtual register as `rN`. A debug profile
/// bundles the Rust source and one mapping per instruction, so a `let` binding
/// whose mapped instruction defines exactly one register recovers that
/// register's original name. A register claiming two names, a name claimed by
/// two registers and a reserved identifier all keep `rN`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct RegisterNames {
    names: Vec<Option<String>>,
}

impl RegisterNames {
    /// Recovers one entry per module function, in function order.
    pub(super) fn recover(module: &Module) -> Vec<Self> {
        let mut claims = vec![Vec::new(); module.functions.len()];
        if let Some(debug) = module.debug.as_ref() {
            for mapping in &debug.mappings {
                let Some(register) = defined_register(module, mapping) else {
                    continue;
                };
                let Some(name) =
                    binding_name(&debug.rust, mapping.source_start)
                else {
                    continue;
                };
                claims[mapping.function as usize].push((register, name));
            }
        }
        claims
            .iter()
            .zip(&module.functions)
            .map(|(claims, function)| {
                Self::resolve(claims, function.registers.len())
            })
            .collect()
    }

    /// Renames every canonical `rN` identifier in emitted structural Rust.
    pub(super) fn apply(&self, text: &str) -> String {
        if self.names.iter().all(Option::is_none) {
            return String::from(text);
        }
        let bytes = text.as_bytes();
        let mut output = String::with_capacity(text.len());
        let mut copied = 0;
        let mut index = 0;
        while index < bytes.len() {
            if !is_identifier_start(bytes[index])
                || (index != 0 && is_identifier_byte(bytes[index - 1]))
            {
                index += 1;
                continue;
            }
            let mut end = index + 1;
            while end < bytes.len() && is_identifier_byte(bytes[end]) {
                end += 1;
            }
            if let Some(name) = self.recovered(&text[index..end]) {
                output.push_str(&text[copied..index]);
                output.push_str(name);
                copied = end;
            }
            index = end;
        }
        output.push_str(&text[copied..]);
        output
    }

    fn resolve(claims: &[(Register, String)], registers: usize) -> Self {
        let mut names = vec![None; registers];
        for (register, name) in claims {
            let unique = claims.iter().all(|(other, candidate)| {
                (other == register) == (candidate == name)
            });
            if unique && (*register as usize) < names.len() {
                names[*register as usize] = Some(name.clone());
            }
        }
        Self { names }
    }

    fn recovered(&self, identifier: &str) -> Option<&str> {
        let register = identifier.strip_prefix('r')?;
        if !register.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        self.names.get(register.parse::<usize>().ok()?)?.as_deref()
    }
}

/// Returns the one register the mapped instruction defines.
fn defined_register(
    module: &Module,
    mapping: &SourceMapping,
) -> Option<Register> {
    let function = module.functions.get(mapping.function as usize)?;
    let block = function.blocks.get(mapping.block as usize)?;
    let instruction = block.instructions.get(mapping.instruction as usize)?;
    let mut defined = None;
    let mut definitions = 0_usize;
    instruction.visit_outputs(|register| {
        defined = Some(register);
        definitions += 1;
    });
    (definitions == 1).then_some(defined).flatten()
}

/// Reads the identifier a `let` binding introduces at a mapped offset.
fn binding_name(source: &[u8], offset: u32) -> Option<String> {
    let text = source.get(offset as usize..)?;
    let text = skip_keyword(text, b"let")?;
    let text = skip_keyword(text, b"mut").unwrap_or(text);
    let end = text
        .iter()
        .position(|byte| !is_identifier_byte(*byte))
        .unwrap_or(text.len());
    if end == 0 || !is_identifier_start(text[0]) || text.get(end) == Some(&b'#')
    {
        return None;
    }
    let name = core::str::from_utf8(text.get(..end)?).ok()?;
    if name == "_"
        || name.starts_with("__")
        || name.starts_with("polyasm_")
        || is_canonical_register(name)
    {
        return None;
    }
    Some(String::from(name))
}

/// Skips one keyword and the whitespace that must follow it.
fn skip_keyword<'a>(text: &'a [u8], keyword: &[u8]) -> Option<&'a [u8]> {
    let text = text.strip_prefix(keyword)?;
    let end = text.iter().position(|byte| !byte.is_ascii_whitespace())?;
    (end != 0).then(|| &text[end..])
}

fn is_canonical_register(name: &str) -> bool {
    name.strip_prefix('r').is_some_and(|register| {
        !register.is_empty()
            && register.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn is_identifier_byte(byte: u8) -> bool {
    is_identifier_start(byte) || byte.is_ascii_digit()
}

fn is_identifier_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic()
}
