use alloc::{string::String, vec::Vec};

use polyasm::ValueType;

use crate::{
    error::{Error, Result},
    rust_mir::model::{
        Assignment, Block, Call, Function, LocalType, Program, SwitchCase,
        Terminator,
    },
    rust_mir::syntax::{
        local_type, matching, parse_operand, parse_place, parse_rvalue,
        split_top_level,
    },
};

type FunctionSignature = (String, Vec<ValueType>, Option<ValueType>);

/// Parses the stable subset of rustc's textual MIR consumed by PolyASM.
pub(crate) fn parse(input: &str) -> Result<Program> {
    let lines = input.lines().collect::<Vec<_>>();
    let mut functions = Vec::new();
    let mut line = 0;
    while line < lines.len() {
        if !lines[line].starts_with("fn ") {
            line += 1;
            continue;
        }
        let start = line;
        let mut depth = brace_depth(lines[line])?;
        if depth <= 0 {
            return invalid("rustc MIR function has no body");
        }
        line += 1;
        while line < lines.len() && depth > 0 {
            depth += brace_depth(lines[line])?;
            line += 1;
        }
        if depth != 0 {
            return invalid("unterminated rustc MIR function");
        }
        if let Some(function) = parse_function(&lines[start..line])? {
            if functions
                .iter()
                .any(|other: &Function| other.name == function.name)
            {
                return invalid("duplicate rustc MIR function");
            }
            functions.push(function);
        }
    }
    if functions.is_empty() {
        return invalid("rustc MIR contains no supported function bodies");
    }
    Ok(Program { functions })
}

fn parse_function(lines: &[&str]) -> Result<Option<Function>> {
    let (name, parameter_types, result) = match signature(lines[0])? {
        Some(signature) => signature,
        None => return Ok(None),
    };
    let mut locals = Vec::new();
    ensure_local(&mut locals, 0);
    locals[0] = Some(result.map_or(LocalType::Unit, LocalType::Scalar));
    for (index, ty) in parameter_types.iter().copied().enumerate() {
        ensure_local(&mut locals, index + 1);
        locals[index + 1] = Some(LocalType::Scalar(ty));
    }

    for source in &lines[1..lines.len() - 1] {
        let source = source.trim();
        if !source.starts_with("let ") {
            continue;
        }
        let (local, ty) = local_declaration(source)?;
        ensure_local(&mut locals, local);
        if locals[local]
            .as_ref()
            .is_some_and(|existing| existing != &ty)
        {
            return invalid("rustc MIR local has conflicting types");
        }
        locals[local] = Some(ty);
    }

    let mut blocks = Vec::new();
    let mut line = 1;
    while line + 1 < lines.len() {
        let source = lines[line].trim();
        if let Some(index) = block_header(source)? {
            line += 1;
            let start = line;
            while line + 1 < lines.len() && lines[line].trim() != "}" {
                line += 1;
            }
            if line + 1 >= lines.len() {
                return invalid("unterminated rustc MIR basic block");
            }
            blocks.push(parse_block(index, &lines[start..line])?);
        }
        line += 1;
    }
    if blocks.is_empty() {
        return invalid("rustc MIR function contains no basic blocks");
    }
    blocks.sort_unstable_by_key(|block| block.index);
    for (expected, block) in blocks.iter().enumerate() {
        if block.index as usize != expected {
            return invalid("rustc MIR basic blocks are not contiguous");
        }
    }

    Ok(Some(Function {
        blocks,
        locals,
        name,
        parameters: parameter_types,
        result,
    }))
}

fn signature(source: &str) -> Result<Option<FunctionSignature>> {
    let source = source
        .strip_prefix("fn ")
        .and_then(|source| source.strip_suffix(" {"))
        .ok_or_else(|| Error::message("invalid rustc MIR function header"))?;
    let open = source
        .find('(')
        .ok_or_else(|| Error::message("invalid rustc MIR function header"))?;
    let close = matching(source, open, '(', ')')?;
    let name = source[..open].trim();
    if name.is_empty() {
        return invalid("rustc MIR function has no name");
    }
    let result =
        source[close + 1..]
            .trim()
            .strip_prefix("-> ")
            .ok_or_else(|| {
                Error::message("rustc MIR function has no result type")
            })?;
    let Some(result) = local_type(result)? else {
        return Ok(None);
    };
    let result = match result {
        LocalType::Scalar(ty) => Some(ty),
        LocalType::Unit => None,
        LocalType::Never => return Ok(None),
        LocalType::Tuple(_) => return Ok(None),
    };

    let mut parameters = Vec::new();
    for parameter in split_top_level(&source[open + 1..close], ',')? {
        if parameter.trim().is_empty() {
            continue;
        }
        let (_, ty) = parameter
            .split_once(':')
            .ok_or_else(|| Error::message("invalid rustc MIR parameter"))?;
        let Some(LocalType::Scalar(ty)) = local_type(ty.trim())? else {
            return Ok(None);
        };
        parameters.push(ty);
    }
    Ok(Some((String::from(name), parameters, result)))
}

fn local_declaration(source: &str) -> Result<(usize, LocalType)> {
    let source = source
        .strip_prefix("let ")
        .and_then(|source| source.strip_suffix(';'))
        .ok_or_else(|| Error::message("invalid rustc MIR local declaration"))?;
    let source = source.strip_prefix("mut ").unwrap_or(source);
    let (place, ty) = source
        .split_once(':')
        .ok_or_else(|| Error::message("invalid rustc MIR local declaration"))?;
    let place = parse_place(place.trim())?;
    if place.field.is_some() {
        return invalid("rustc MIR declaration projects a local");
    }
    let ty = local_type(ty.trim())?
        .ok_or_else(|| Error::message("unsupported rustc MIR local type"))?;
    Ok((place.local, ty))
}

fn block_header(source: &str) -> Result<Option<u32>> {
    let Some(source) = source
        .strip_prefix("bb")
        .and_then(|source| source.strip_suffix(": {"))
    else {
        return Ok(None);
    };
    Ok(Some(parse_u32(source, "rustc MIR basic-block index")?))
}

fn parse_block(index: u32, lines: &[&str]) -> Result<Block> {
    let mut assignments = Vec::new();
    let statements = statements(lines)?;
    let mut terminator = None;
    for statement in statements {
        if terminator.is_some() {
            return invalid("rustc MIR statement follows a terminator");
        }
        if ignored_statement(&statement) {
            continue;
        }
        if let Some(parsed) = parse_terminator(&statement)? {
            terminator = Some(parsed);
        } else {
            assignments.push(parse_assignment(&statement)?);
        }
    }
    let terminator = terminator
        .ok_or_else(|| Error::message("rustc MIR block has no terminator"))?;
    Ok(Block {
        assignments,
        index,
        terminator,
    })
}

fn statements(lines: &[&str]) -> Result<Vec<String>> {
    let mut output = Vec::new();
    let mut current = String::new();
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(line);
        if line.ends_with(';') {
            output.push(core::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        return invalid("unterminated rustc MIR statement");
    }
    Ok(output)
}

fn ignored_statement(source: &str) -> bool {
    source == "nop;"
        || source.starts_with("StorageLive(")
        || source.starts_with("StorageDead(")
}

fn parse_terminator(source: &str) -> Result<Option<Terminator>> {
    let source = source
        .strip_suffix(';')
        .ok_or_else(|| Error::message("unterminated rustc MIR statement"))?;
    if source == "return" {
        return Ok(Some(Terminator::Return));
    }
    if source == "unreachable" || source == "abort" {
        return Ok(Some(Terminator::Trap));
    }
    if let Some(target) = source.strip_prefix("goto -> bb") {
        return Ok(Some(Terminator::Goto(parse_u32(
            target,
            "rustc MIR goto target",
        )?)));
    }
    if source.starts_with("switchInt(") {
        return Ok(Some(parse_switch(source)?));
    }
    if source.starts_with("assert(") {
        return Ok(Some(parse_assert(source)?));
    }
    if source.contains(" -> [") && source.contains(" = ") {
        return Ok(Some(Terminator::Call(parse_call(source)?)));
    }
    Ok(None)
}

fn parse_switch(source: &str) -> Result<Terminator> {
    let open = source
        .find('(')
        .ok_or_else(|| Error::message("invalid rustc MIR switch"))?;
    let close = matching(source, open, '(', ')')?;
    let discriminator = parse_operand(&source[open + 1..close])?;
    let targets = source[close + 1..]
        .trim()
        .strip_prefix("-> [")
        .and_then(|source| source.strip_suffix(']'))
        .ok_or_else(|| Error::message("invalid rustc MIR switch targets"))?;
    let mut cases = Vec::new();
    let mut otherwise = None;
    for target in split_top_level(targets, ',')? {
        let (value, target) = target
            .split_once(':')
            .ok_or_else(|| Error::message("invalid rustc MIR switch target"))?;
        let target = target
            .trim()
            .strip_prefix("bb")
            .ok_or_else(|| Error::message("invalid rustc MIR switch block"))?;
        let target = parse_u32(target, "rustc MIR switch block")?;
        if value.trim() == "otherwise" {
            otherwise = Some(target);
        } else {
            cases.push(SwitchCase {
                target,
                value: parse_u64(value.trim(), "rustc MIR switch value")?,
            });
        }
    }
    let otherwise = otherwise
        .ok_or_else(|| Error::message("rustc MIR switch has no fallback"))?;
    Ok(Terminator::Switch {
        cases,
        discriminator,
        otherwise,
    })
}

fn parse_assert(source: &str) -> Result<Terminator> {
    let arrow = source
        .rfind(") -> [")
        .ok_or_else(|| Error::message("invalid rustc MIR assertion"))?;
    require_unwind_unreachable(&source[arrow + 6..])?;
    let target = named_target(&source[arrow + 6..], "success")?;
    let arguments = &source[7..arrow];
    let condition = split_top_level(arguments, ',')?
        .into_iter()
        .next()
        .ok_or_else(|| {
            Error::message("rustc MIR assertion has no condition")
        })?;
    let condition = condition.trim();
    let (condition, expected) = condition
        .strip_prefix('!')
        .map_or((condition, true), |condition| (condition, false));
    Ok(Terminator::Assert {
        condition: parse_operand(condition)?,
        expected,
        target,
    })
}

fn parse_call(source: &str) -> Result<Call> {
    let (assignment, targets) = source
        .rsplit_once(" -> [")
        .ok_or_else(|| Error::message("invalid rustc MIR call"))?;
    require_unwind_unreachable(targets)?;
    let target = named_target(targets, "return")?;
    let (destination, invocation) = assignment
        .split_once(" = ")
        .ok_or_else(|| Error::message("invalid rustc MIR call assignment"))?;
    let open = invocation
        .find('(')
        .ok_or_else(|| Error::message("invalid rustc MIR invocation"))?;
    let close = matching(invocation, open, '(', ')')?;
    if close + 1 != invocation.len() {
        return invalid("unsupported rustc MIR call suffix");
    }
    let function = invocation[..open].trim();
    if function.is_empty() || function.starts_with('<') {
        return invalid("unsupported rustc MIR call target");
    }
    let mut arguments = Vec::new();
    for argument in split_top_level(&invocation[open + 1..close], ',')? {
        if !argument.trim().is_empty() {
            arguments.push(parse_operand(argument)?);
        }
    }
    Ok(Call {
        arguments,
        destination: parse_place(destination)?,
        function: String::from(function),
        target,
    })
}

fn require_unwind_unreachable(source: &str) -> Result<()> {
    if source.contains("unwind unreachable") || !source.contains("unwind") {
        Ok(())
    } else {
        invalid("rustc MIR call or assertion may unwind")
    }
}

fn named_target(source: &str, name: &str) -> Result<u32> {
    let needle = alloc::format!("{name}: bb");
    let start = source
        .find(&needle)
        .ok_or_else(|| Error::message("rustc MIR continuation is missing"))?
        + needle.len();
    let digits = source[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>();
    parse_u32(&digits, "rustc MIR continuation")
}

fn parse_assignment(source: &str) -> Result<Assignment> {
    let source = source
        .strip_suffix(';')
        .ok_or_else(|| Error::message("unterminated rustc MIR assignment"))?;
    let (destination, value) = source
        .split_once(" = ")
        .ok_or_else(|| Error::message("unsupported rustc MIR statement"))?;
    Ok(Assignment {
        destination: parse_place(destination)?,
        value: parse_rvalue(value)?,
    })
}

fn brace_depth(source: &str) -> Result<i32> {
    let mut depth = 0_i32;
    let mut quoted = false;
    let mut escaped = false;
    for character in source.chars() {
        if quoted {
            if character == '"' && !escaped {
                quoted = false;
            }
            escaped = character == '\\' && !escaped;
            if character != '\\' {
                escaped = false;
            }
            continue;
        }
        match character {
            '"' => quoted = true,
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
    }
    if quoted {
        invalid("unterminated string in rustc MIR")
    } else {
        Ok(depth)
    }
}

fn ensure_local(locals: &mut Vec<Option<LocalType>>, local: usize) {
    if locals.len() <= local {
        locals.resize(local + 1, None);
    }
}

fn parse_u32(source: &str, context: &str) -> Result<u32> {
    source
        .parse::<u32>()
        .map_err(|_| Error::message(alloc::format!("invalid {context}")))
}

fn parse_u64(source: &str, context: &str) -> Result<u64> {
    source
        .parse::<u64>()
        .map_err(|_| Error::message(alloc::format!("invalid {context}")))
}

fn invalid<T>(message: &str) -> Result<T> {
    Err(Error::message(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIR: &str = r#"fn choose(_1: u32) -> u32 {
    debug value => _1;
    let mut _0: u32;
    let mut _2: bool;

    bb0: {
        _2 = Gt(copy _1, const 7_u32);
        switchInt(move _2) -> [0: bb2, otherwise: bb1];
    }

    bb1: {
        _0 = Sub(copy _1, const 2_u32);
        goto -> bb3;
    }

    bb2: {
        _0 = Add(copy _1, const 3_u32);
        goto -> bb3;
    }

    bb3: {
        return;
    }
}
"#;

    #[test]
    fn parses_typed_control_flow_without_source_text() {
        let program = parse(MIR).unwrap();
        assert_eq!(program.functions.len(), 1);
        let function = &program.functions[0];
        assert_eq!(function.name, "choose");
        assert_eq!(function.parameters, [ValueType::U32]);
        assert_eq!(function.blocks.len(), 4);
        assert!(matches!(
            function.blocks[0].terminator,
            Terminator::Switch { .. }
        ));
    }

    #[test]
    fn rejects_semantics_outside_the_supported_mir_subset() {
        let mir = MIR.replace(
            "_0 = Sub(copy _1, const 2_u32);",
            "_0 = AddressOf(mut _1);",
        );
        assert!(parse(&mir).is_err());
    }
}
