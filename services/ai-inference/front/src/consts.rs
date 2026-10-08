//! Every constant this crate defines.

/// Constants of [`crate::openai`].
pub(crate) mod openai {
    /// The event that ends a stream.
    pub(crate) const DONE: &[u8] = b"data: [DONE]\n\n";
}

/// Constants of [`crate::step`].
pub(crate) mod step {
    /// The root a gateway's guests name their files in: the gateway runs
    /// inside its `--fs-root`.
    pub(crate) const ROOT: &str = ".";
}

/// Constants of [`crate::template`].
pub(crate) mod template {
    /// The weekday names `strftime` spells, from the weekday of the Unix
    /// epoch on.
    pub(crate) const DAYS: [&str; 7] = [
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
    ];

    /// The month names `strftime` spells.
    pub(crate) const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];

    /// The operators the lexer reads, longest first.
    pub(crate) const OPERATORS: [&str; 26] = [
        "**", "//", "==", "!=", "<=", ">=", "+", "-", "*", "/", "%", "~", "<",
        ">", "(", ")", "[", "]", "{", "}", ",", ".", ":", "|", "=", "?",
    ];
}

/// Constants of [`crate::tokenizer`].
pub(crate) mod tokenizer {
    /// The GPT-2 split pattern of a `ByteLevel` pre-tokenizer that splits.
    pub(crate) const GPT2_SPLIT: &str = r"'s|'t|'re|'ve|'m|'ll|'d| ?\p{L}+| ?\p{N}+| ?[^\s\p{L}\p{N}]+|\s+(?!\S)|\s+";
}

/// Constants of [`crate::unicode`]: the Hangul syllable arithmetic of the
/// Unicode Standard.
pub(crate) mod unicode {
    /// The first Hangul leading consonant.
    pub(crate) const L_BASE: u32 = 0x1100;

    /// The Hangul leading consonants.
    pub(crate) const L_COUNT: u32 = 19;

    /// The Hangul syllables of one leading consonant.
    pub(crate) const N_COUNT: u32 = V_COUNT * T_COUNT;

    /// The first precomposed Hangul syllable.
    pub(crate) const S_BASE: u32 = 0xAC00;

    /// The precomposed Hangul syllables.
    pub(crate) const S_COUNT: u32 = L_COUNT * N_COUNT;

    /// The code point before the first Hangul trailing consonant.
    pub(crate) const T_BASE: u32 = 0x11A7;

    /// The Hangul trailing consonants, the empty one included.
    pub(crate) const T_COUNT: u32 = 28;

    /// The first Hangul vowel.
    pub(crate) const V_BASE: u32 = 0x1161;

    /// The Hangul vowels.
    pub(crate) const V_COUNT: u32 = 21;
}
