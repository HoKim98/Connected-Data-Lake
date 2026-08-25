use crate::test_support::{Path, PathBuf, files_below, fs};

pub(crate) fn assert_no_wrapper_sidecar(artifact: &Path) {
    assert!(
        !PathBuf::from(format!("{}.mir", artifact.display())).exists(),
        "the builtin target must not depend on a wrapper-generated MIR sidecar"
    );
}

pub(crate) fn assert_single_cfg_macro_free_lib(root: &Path) {
    let package = root.join("contrib/polyasm-cargo-example");
    let source = package.join("src/lib.rs");
    let rust_sources = files_below(&package)
        .into_iter()
        .filter(|path| {
            path.extension().and_then(|extension| extension.to_str())
                == Some("rs")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rust_sources,
        [source.clone()],
        "the mixed package must contain exactly one Rust lib.rs source",
    );
    let source_text = fs::read_to_string(&source).unwrap();
    assert_eq!(
        source_text.matches("pub fn polyasm_entry(").count(),
        1,
        "the mixed package must expose exactly one crate-root entry",
    );
    for public_runtime_api in [
        "pub fn runtime_function_choice(left_ticks: u64, right_ticks: u64)",
        "pub fn runtime_closure_choice(left_ticks: u64, right_ticks: u64)",
        "pub fn runtime_capturing_closure_choice(\n    left_ticks: u64,\n    right_ticks: u64,\n)",
    ] {
        assert!(
            source_text.contains(public_runtime_api),
            "the mixed source lost public runtime API {public_runtime_api:?}",
        );
    }
    assert!(
        source_text.contains(
            "let a = 42;\n    let b = &a as *const i32;\n    let c = unsafe { *b };",
        ),
        "the mixed source lost the required ordinary raw-pointer program",
    );
    for runtime_api in [
        "RuntimeCallable::new(runtime_function_left, left_sample)",
        "RuntimeCallable::new(runtime_function_right, right_sample)",
        "RuntimeCallable::new(|| runtime_closure_left(), left_sample)",
        "RuntimeCallable::new(|| runtime_closure_right(), right_sample)",
        "move || runtime_capturing_closure_left(left_value)",
        "move || runtime_capturing_closure_right(right_value)",
    ] {
        assert!(
            source_text.contains(runtime_api),
            "the mixed source lost runtime callable API case {runtime_api:?}",
        );
    }
    let tokens = rust_code_tokens(&source_text);
    assert!(
        tokens.iter().all(|token| {
            !matches!(token, RustCodeToken::Identifier(identifier)
                if identifier == "cfg" || identifier == "cfg_attr")
        }),
        "the mixed source contains a cfg/cfg_attr token: {tokens:?}",
    );
    assert!(
        tokens.windows(2).all(|tokens| {
            !matches!(
                tokens,
                [
                    RustCodeToken::Identifier(_),
                    RustCodeToken::Punctuation('!')
                ]
            )
        }),
        "the mixed source contains a Rust macro invocation: {tokens:?}",
    );
}

#[derive(Debug, PartialEq, Eq)]
enum RustCodeToken {
    Identifier(String),
    Punctuation(char),
}

fn rust_code_tokens(source: &str) -> Vec<RustCodeToken> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"//") {
            index += 2;
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        if bytes[index..].starts_with(b"/*") {
            index += 2;
            let mut depth = 1_u32;
            while index < bytes.len() && depth != 0 {
                if bytes[index..].starts_with(b"/*") {
                    depth += 1;
                    index += 2;
                } else if bytes[index..].starts_with(b"*/") {
                    depth -= 1;
                    index += 2;
                } else {
                    index += 1;
                }
            }
            assert_eq!(
                depth, 0,
                "mixed source has an unterminated block comment"
            );
            continue;
        }
        if let Some(end) = rust_raw_string_end(bytes, index) {
            index = end;
            continue;
        }
        if bytes[index] == b'"'
            || (bytes[index] == b'b' && bytes.get(index + 1) == Some(&b'"'))
            || (bytes[index] == b'c' && bytes.get(index + 1) == Some(&b'"'))
        {
            if bytes[index] != b'"' {
                index += 1;
            }
            index = rust_quoted_end(bytes, index, b'"');
            continue;
        }
        if bytes[index] == b'\''
            && bytes
                .get(index + 1..)
                .and_then(|rest| rest.iter().position(|&byte| byte == b'\''))
                .is_some_and(|relative| relative <= 4)
        {
            index = rust_quoted_end(bytes, index, b'\'');
            continue;
        }
        if bytes[index].is_ascii_alphabetic() || bytes[index] == b'_' {
            let start = index;
            index += 1;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric()
                    || bytes[index] == b'_')
            {
                index += 1;
            }
            tokens.push(RustCodeToken::Identifier(
                source[start..index].to_owned(),
            ));
            continue;
        }
        if bytes[index].is_ascii_punctuation() {
            tokens.push(RustCodeToken::Punctuation(bytes[index] as char));
        }
        index += 1;
    }
    tokens
}

fn rust_raw_string_end(bytes: &[u8], index: usize) -> Option<usize> {
    let prefix = if bytes[index..].starts_with(b"br")
        || bytes[index..].starts_with(b"cr")
    {
        2
    } else if bytes[index..].starts_with(b"r") {
        1
    } else {
        return None;
    };
    let mut quote = index + prefix;
    while bytes.get(quote) == Some(&b'#') {
        quote += 1;
    }
    if bytes.get(quote) != Some(&b'"') {
        return None;
    }
    let hashes = quote - index - prefix;
    let mut end = quote + 1;
    while end < bytes.len() {
        if bytes[end] == b'"'
            && bytes
                .get(end + 1..end + 1 + hashes)
                .is_some_and(|suffix| suffix.iter().all(|&byte| byte == b'#'))
        {
            return Some(end + 1 + hashes);
        }
        end += 1;
    }
    panic!("mixed source has an unterminated raw string")
}

fn rust_quoted_end(bytes: &[u8], quote: usize, delimiter: u8) -> usize {
    let mut index = quote + 1;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index = (index + 2).min(bytes.len());
        } else if bytes[index] == delimiter {
            return index + 1;
        } else {
            index += 1;
        }
    }
    panic!("mixed source has an unterminated quoted token")
}
