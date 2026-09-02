//! Compiler-authored lexical identifiers for structural Rust registers.

extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};

use crate::graph::{
    DebugProjection, DebugVariable, Function, Module, Register,
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

/// One function's verified structural register identifiers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct RegisterNames {
    names: Vec<Option<String>>,
}

impl RegisterNames {
    /// Resolves typed variable records without inspecting embedded source text.
    pub(super) fn recover(module: &Module) -> Vec<Self> {
        module.functions.iter().map(Self::from_function).collect()
    }

    fn from_function(function: &Function) -> Self {
        let candidates = function
            .debug_variables
            .iter()
            .filter_map(candidate)
            .collect::<Vec<_>>();
        let uses = register_uses(function);
        let mut names = vec![None; function.registers.len()];
        for register in 0..function.registers.len() {
            let mut eligible = candidates
                .iter()
                .filter(|candidate| usize::from(candidate.register) == register)
                .filter(|candidate| covers(candidate, &uses[register]));
            let Some(selected) = eligible.next() else {
                continue;
            };
            if eligible.any(|candidate| !same_binding(selected, candidate)) {
                continue;
            }
            let collides = candidates.iter().any(|candidate| {
                candidate.register != selected.register
                    && candidate.name == selected.name
                    && uses
                        .get(candidate.register.to_usize())
                        .is_some_and(|uses| covers(candidate, uses))
            });
            names[register] = Some(if collides {
                projected_name(selected.variable).unwrap_or_else(|| {
                    format!(
                        "{}__scope{}_local{}",
                        selected.name, selected.scope, selected.local
                    )
                })
            } else {
                selected.name.clone()
            });
        }
        for register in 0..names.len() {
            let Some(name) = names[register].clone() else {
                continue;
            };
            if names.iter().enumerate().any(|(other, candidate)| {
                other != register && candidate.as_ref() == Some(&name)
            }) {
                names[register] = None;
            }
        }
        Self { names }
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

    fn recovered(&self, identifier: &str) -> Option<&str> {
        let register = identifier.strip_prefix('r')?;
        if !register.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        self.names.get(register.parse::<usize>().ok()?)?.as_deref()
    }
}

struct Candidate<'a> {
    local: u32,
    name: String,
    register: Register,
    scope: u32,
    variable: &'a DebugVariable,
}

fn candidate(variable: &DebugVariable) -> Option<Candidate<'_>> {
    let register = variable.register?;
    let name = valid_name(&variable.name)?;
    variable
        .ranges
        .iter()
        .try_fold(0_u64, |total, range| {
            total.checked_add(u64::from(range.end.checked_sub(range.start)?))
        })
        .filter(|live| *live != 0)?;
    Some(Candidate {
        local: variable.local,
        name,
        register,
        scope: variable.scope,
        variable,
    })
}

fn register_uses(function: &Function) -> Vec<Vec<u32>> {
    let mut uses = vec![Vec::new(); function.registers.len()];
    let mut pc = 0_u32;
    for block in &function.blocks {
        for instruction in &block.instructions {
            instruction.visit_inputs(|register| {
                if let Some(uses) = uses.get_mut(register.to_usize()) {
                    uses.push(pc);
                }
            });
            instruction.visit_outputs(|register| {
                if let Some(uses) = uses.get_mut(register.to_usize()) {
                    uses.push(pc);
                }
            });
            pc += 1;
        }
        block.terminator.visit_inputs(|register| {
            if let Some(uses) = uses.get_mut(register.to_usize()) {
                uses.push(pc);
            }
        });
        pc += 1;
    }
    uses
}

fn covers(candidate: &Candidate<'_>, uses: &[u32]) -> bool {
    uses.iter().all(|pc| {
        candidate
            .variable
            .ranges
            .iter()
            .any(|range| range.start <= *pc && *pc < range.end)
    })
}

fn same_binding(left: &Candidate<'_>, right: &Candidate<'_>) -> bool {
    left.name == right.name
        && left.scope == right.scope
        && left.local == right.local
        && left.variable.projections == right.variable.projections
}

fn projected_name(variable: &DebugVariable) -> Option<String> {
    let name = valid_name(&variable.name)?;
    variable
        .projections
        .iter()
        .rev()
        .find_map(|projection| match projection {
            DebugProjection::Field(field) => {
                Some(format!("{name}__field{field}"))
            }
            DebugProjection::Downcast(variant) => {
                Some(format!("{name}__variant{variant}"))
            }
            _ => None,
        })
}

fn valid_name(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || !is_identifier_start(bytes[0])
        || !bytes[1..].iter().copied().all(is_identifier_byte)
        || name == "_"
        || name.starts_with("__")
        || name.starts_with("polyasm_")
        || is_canonical_register(name)
    {
        return None;
    }
    if matches!(name, "Self" | "crate" | "false" | "self" | "super" | "true") {
        return None;
    }
    Some(if is_rust_keyword(name) {
        format!("r#{name}")
    } else {
        String::from(name)
    })
}

fn is_rust_keyword(name: &str) -> bool {
    matches!(
        name,
        "abstract"
            | "as"
            | "async"
            | "await"
            | "become"
            | "box"
            | "break"
            | "const"
            | "continue"
            | "do"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "final"
            | "fn"
            | "for"
            | "gen"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "macro"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "override"
            | "priv"
            | "pub"
            | "ref"
            | "return"
            | "safe"
            | "static"
            | "struct"
            | "trait"
            | "try"
            | "type"
            | "typeof"
            | "unsafe"
            | "unsized"
            | "use"
            | "virtual"
            | "where"
            | "while"
            | "yield"
    )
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
