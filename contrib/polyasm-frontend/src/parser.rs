extern crate alloc;

::lalrpop_util::lalrpop_mod!(grammar);

use polyasm::SourceLanguage;
use wasm_direct_core::{error::Error, result::Result};

use crate::{
    ast::{Parameter, Program},
    lexer::{Lexer, Token},
};

type GeneratedError = ::lalrpop_util::ParseError<usize, Token, Error>;

/// Parses a source translation unit with the generated LALRPOP parser.
pub(crate) fn parse(source: &str, language: SourceLanguage) -> Result<Program> {
    let lexer = Lexer::new(source);
    match language {
        SourceLanguage::Rust => grammar::RustProgramParser::new()
            .parse(source, language, lexer)
            .map_err(normalize_error),
        SourceLanguage::C | SourceLanguage::Cpp => {
            grammar::CProgramParser::new()
                .parse(source, language, lexer)
                .map_err(normalize_error)
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum CTypeWord {
    Int,
    Long,
    Signed,
    Unsigned,
}

pub(super) fn validate_c_type(words: &[CTypeWord]) -> Result<(bool, bool)> {
    let mut int_count = 0;
    let mut long_count = 0;
    let mut signed_count = 0;
    let mut unsigned_count = 0;
    for word in words {
        match word {
            CTypeWord::Int => int_count += 1,
            CTypeWord::Long => long_count += 1,
            CTypeWord::Signed => signed_count += 1,
            CTypeWord::Unsigned => unsigned_count += 1,
        }
    }
    if int_count > 1 {
        return Err(wasm_direct_core::error::error!(
            InvalidInput,
            "C integer type contains duplicate int words"
        ));
    }
    if long_count > 2 {
        return Err(wasm_direct_core::error::error!(
            InvalidInput,
            "C integer type contains too many long words"
        ));
    }
    if signed_count > 1 || unsigned_count > 1 {
        return Err(wasm_direct_core::error::error!(
            InvalidInput,
            "C integer type contains a duplicate signedness word"
        ));
    }
    if signed_count != 0 && unsigned_count != 0 {
        return Err(wasm_direct_core::error::error!(
            InvalidInput,
            "C integer type cannot be both signed and unsigned"
        ));
    }
    Ok((unsigned_count != 0, long_count > 0))
}

pub(super) fn validate_c_function(
    language: SourceLanguage,
    noexcept: bool,
) -> Result<()> {
    if language == SourceLanguage::C && noexcept {
        return Err(wasm_direct_core::error::error!(
            InvalidInput,
            "C++ noexcept qualifier is invalid in C source"
        ));
    }
    Ok(())
}

pub(super) fn validate_parameters(parameters: &[Parameter]) -> Result<()> {
    for (index, parameter) in parameters.iter().enumerate() {
        if parameters[..index]
            .iter()
            .any(|existing| existing.name == parameter.name)
        {
            return Err(wasm_direct_core::error::error!(
                InvalidInput,
                "duplicate parameter {:?}",
                parameter.name
            ));
        }
    }
    Ok(())
}

fn normalize_error(error: GeneratedError) -> Error {
    match error {
        GeneratedError::User { error } => error,
        GeneratedError::InvalidToken { location } => {
            wasm_direct_core::error::error!(
                InvalidInput,
                "invalid token at source offset {location}"
            )
        }
        GeneratedError::UnrecognizedEof { location, .. } => {
            wasm_direct_core::error::error!(
                InvalidInput,
                "unexpected end of source at offset {location}"
            )
        }
        GeneratedError::UnrecognizedToken {
            token: (location, _, _),
            ..
        }
        | GeneratedError::ExtraToken {
            token: (location, _, _),
        } => wasm_direct_core::error::error!(
            InvalidInput,
            "unexpected token at source offset {location}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use polyasm::SourceLanguage;
    use wasm_direct_core::error::ErrorKind;

    use crate::ast::{
        BinaryOperator, ExpressionKind, ScalarType, StatementKind,
    };

    use super::parse;

    #[test]
    fn multiple_functions_statements_and_calls_are_parsed() {
        let program = parse(
            "fn twice(x: i32) -> i32 { x * 2 }\n\
             fn run(mut x: i32) -> i32 { let y = twice(x); x = y; return x; }",
            SourceLanguage::Rust,
        )
        .unwrap();
        assert_eq!(program.functions.len(), 2);
        assert_eq!(program.functions[1].body.statements.len(), 3);
        assert!(matches!(
            program.functions[1].body.statements[0].kind,
            StatementKind::Let { .. }
        ));
    }

    #[test]
    fn wrap_function_qualifier_is_explicit_and_order_independent() {
        for source in [
            "wrap fn run() -> i32 { 1 }",
            "pub wrap fn run() -> i32 { 1 }",
            "wrap pub fn run() -> i32 { 1 }",
        ] {
            let program = parse(source, SourceLanguage::Rust).unwrap();
            assert!(program.functions[0].wrapped);
            assert_eq!(program.functions[0].offset, 0);
        }
        let program =
            parse("fn run() -> i32 { 1 }", SourceLanguage::Rust).unwrap();
        assert!(!program.functions[0].wrapped);
        assert!(
            parse("wrap pub wrap fn run() -> i32 { 1 }", SourceLanguage::Rust,)
                .is_err()
        );
    }

    #[test]
    fn c_integer_types_and_control_flow_are_normalized() {
        let program = parse(
            "unsigned long f(signed int a, long long b) {\n\
             int x = 0; while (x < 2) { x = x + 1; }\n\
             if (a) { return b; } else { return x; } }",
            SourceLanguage::C,
        )
        .unwrap();
        assert_eq!(program.functions[0].result, Some(ScalarType::U64));
        assert_eq!(program.functions[0].parameters[0].ty, ScalarType::I32);
        assert_eq!(program.functions[0].parameters[1].ty, ScalarType::I64);
    }

    #[test]
    fn precedence_and_select_forms_are_parsed() {
        let rust = parse(
            "fn f(a: i32, b: i32) -> i32 { a + b * 2 }",
            SourceLanguage::Rust,
        )
        .unwrap();
        let ExpressionKind::Binary { operator, rhs, .. } =
            rust.functions[0].body.tail.as_ref().unwrap().kind.clone()
        else {
            panic!("expected binary expression")
        };
        assert_eq!(operator, BinaryOperator::Add);
        assert!(matches!(rhs.kind, ExpressionKind::Binary { .. }));

        parse(
            "int choose(int c, int a, int b) { return c ? a : b; }",
            SourceLanguage::C,
        )
        .unwrap();
        parse(
            "fn choose(c: i32, a: i32, b: i32) -> i32 {\n\
             let x = if c { a } else { b }; x }",
            SourceLanguage::Rust,
        )
        .unwrap();
    }

    #[test]
    fn duplicate_parameters_and_unbraced_control_flow_are_rejected() {
        let error =
            parse("fn f(a: i32, a: i32) -> i32 { a }", SourceLanguage::Rust)
                .unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);
        assert!(
            parse(
                "int f(int a) { if (a) return 1; return 0; }",
                SourceLanguage::C,
            )
            .is_err()
        );
    }

    #[test]
    fn rust_comparison_chains_and_c_noexcept_are_language_specific() {
        assert!(
            parse(
                "fn f(a: i32, b: i32, c: i32) -> i32 { a < b < c }",
                SourceLanguage::Rust,
            )
            .is_err()
        );
        assert!(
            parse("int f(void) noexcept { return 1; }", SourceLanguage::C)
                .is_err()
        );
        parse("int f(void) noexcept { return 1; }", SourceLanguage::Cpp)
            .unwrap();
    }
}
