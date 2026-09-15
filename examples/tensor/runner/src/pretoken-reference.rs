//! Optional independent PCRE2 check; see QWEN3.md for the standalone command.
//! PCRE2 is used only by this validation executable, never by the tokenizer.
#![no_std]
use core::{ffi::c_void, ptr};

#[link(name = "pcre2-8")]
unsafe extern "C" {
    fn pcre2_compile_8(
        pattern: *const u8,
        length: usize,
        options: u32,
        error: *mut i32,
        offset: *mut usize,
        context: *mut c_void,
    ) -> *mut c_void;
    fn pcre2_match_data_create_from_pattern_8(
        code: *const c_void,
        context: *mut c_void,
    ) -> *mut c_void;
    fn pcre2_match_8(
        code: *const c_void,
        text: *const u8,
        length: usize,
        start: usize,
        options: u32,
        data: *mut c_void,
        context: *mut c_void,
    ) -> i32;
    fn pcre2_get_ovector_pointer_8(data: *mut c_void) -> *mut usize;
    fn pcre2_match_data_free_8(data: *mut c_void);
    fn pcre2_code_free_8(code: *mut c_void);
}

#[test]
fn qwen_split_matches_independent_unicode_regex() {
    let categories = dynmodel::unicode::Categories::new(
        include_str!(env!("QWEN_UCD_REFERENCE")),
        [None; 8192],
    )
    .unwrap();
    let pattern = br"(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+(?!\S)|\s+";
    let mut error = 0;
    let mut error_offset = 0;
    unsafe {
        let code = pcre2_compile_8(
            pattern.as_ptr(),
            pattern.len(),
            0x000a0000,
            &mut error,
            &mut error_offset,
            ptr::null_mut(),
        );
        assert!(!code.is_null(), "compile error {error} at {error_offset}");
        let data =
            pcre2_match_data_create_from_pattern_8(code, ptr::null_mut());
        assert!(!data.is_null());
        let alphabet = [
            'a', 'S', '\'', 'r', 'e', 'v', 'l', 't', '0', '²', 'Ⅲ', '한', '中',
            '\u{345}', '🙂', '!', ' ', '\t', '\r', '\n', '\u{85}', '\u{a0}',
            'ſ',
        ];
        // Exhaustive four-character strings cover every alternation boundary,
        // optional prefix and whitespace lookahead on this mixed alphabet.
        for encoded in 0..alphabet.len().pow(4) {
            let mut number = encoded;
            let mut bytes = [0u8; 16];
            let mut length = 0;
            for _ in 0..4 {
                let value = alphabet[number % alphabet.len()];
                number /= alphabet.len();
                length += value.encode_utf8(&mut bytes[length..]).len();
            }
            let text = core::str::from_utf8(&bytes[..length]).unwrap();
            let mut offset = 0;
            for piece in dynmodel::pretoken::Pieces::new(text, |value| {
                categories.classify(value)
            }) {
                assert!(
                    pcre2_match_8(
                        code,
                        text.as_ptr(),
                        text.len(),
                        offset,
                        0,
                        data,
                        ptr::null_mut()
                    ) > 0,
                    "{text:?}"
                );
                let span = pcre2_get_ovector_pointer_8(data);
                assert_eq!(*span, offset, "{text:?}");
                assert_eq!(
                    &text[*span..*span.add(1)],
                    piece,
                    "{text:?} at {offset}"
                );
                offset += piece.len();
            }
            assert_eq!(offset, text.len());
        }
        pcre2_match_data_free_8(data);
        pcre2_code_free_8(code);
    }
}
