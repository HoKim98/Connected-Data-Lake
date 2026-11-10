use alloc::{string::String, vec::Vec};

use crate::{SqlError, SqlResult, Value};

pub(crate) struct Decoder<'a> {
    delimiter: char,
    quote: Option<char>,
    header: bool,
    null: &'a str,
    field: String,
    row: Vec<Value>,
    rows: Vec<Vec<Value>>,
    quoted: bool,
    within: bool,
    closed: bool,
    skip_lf: bool,
    utf8: [u8; 4],
    utf8_len: usize,
}

impl<'a> Decoder<'a> {
    pub(crate) fn new(
        delimiter: char,
        quote: Option<char>,
        header: bool,
        null: &'a str,
    ) -> Self {
        Self {
            delimiter,
            quote,
            header,
            null,
            field: String::new(),
            row: Vec::new(),
            rows: Vec::new(),
            quoted: false,
            within: false,
            closed: false,
            skip_lf: false,
            utf8: [0; 4],
            utf8_len: 0,
        }
    }

    fn field(&mut self) {
        let value = if !self.quoted && self.field == self.null {
            self.field.clear();
            Value::Null
        } else {
            let text = core::mem::take(&mut self.field);
            if self.quote.is_some() {
                Value::Text(text)
            } else {
                let mut result = String::new();
                let mut chars = text.chars();
                while let Some(character) = chars.next() {
                    if character == '\\' {
                        match chars.next() {
                            Some('t') => result.push('\t'),
                            Some('n') => result.push('\n'),
                            Some('r') => result.push('\r'),
                            Some(character) => result.push(character),
                            None => result.push('\\'),
                        }
                    } else {
                        result.push(character);
                    }
                }
                Value::Text(result)
            }
        };
        self.row.push(value);
        self.quoted = false;
        self.closed = false;
    }

    fn row(&mut self) {
        if self.header {
            self.row.clear();
            self.header = false;
        } else {
            self.rows.push(core::mem::take(&mut self.row));
        }
    }

    fn character(&mut self, character: char) -> SqlResult<()> {
        if self.skip_lf {
            self.skip_lf = false;
            if character == '\n' {
                return Ok(());
            }
        }
        if self.within {
            if Some(character) == self.quote {
                self.within = false;
                self.closed = true;
            } else {
                self.field.push(character);
            }
        } else if self.closed && Some(character) == self.quote {
            self.field.push(character);
            self.within = true;
            self.closed = false;
        } else if Some(character) == self.quote
            && self.field.is_empty()
            && !self.closed
        {
            self.quoted = true;
            self.within = true;
        } else if character == self.delimiter
            || character == '\n'
            || character == '\r'
        {
            self.field();
            if character != self.delimiter {
                self.row();
                self.skip_lf = character == '\r';
            }
        } else if self.closed {
            return Err(SqlError::new(
                "22P04",
                "COPY CSV closing quote requires a field separator",
            ));
        } else {
            self.field.push(character);
        }
        Ok(())
    }

    /// Consumes each completed storage range while its arena owner remains
    /// live.
    pub(crate) fn push(&mut self, mut bytes: &[u8]) -> SqlResult<()> {
        while self.utf8_len > 0 && !bytes.is_empty() {
            self.utf8[self.utf8_len] = bytes[0];
            self.utf8_len += 1;
            bytes = &bytes[1..];
            match core::str::from_utf8(&self.utf8[..self.utf8_len]) {
                Ok(text) => {
                    let character =
                        text.chars().next().expect("completed UTF-8 character");
                    self.utf8_len = 0;
                    self.character(character)?;
                }
                Err(error)
                    if error.error_len().is_none() && self.utf8_len < 4 => {}
                Err(_) => {
                    return Err(SqlError::new(
                        "22021",
                        "COPY input requires UTF-8 text",
                    ));
                }
            }
        }
        if self.utf8_len > 0 {
            return Ok(());
        }
        let (text, tail) = match core::str::from_utf8(bytes) {
            Ok(text) => (text, &[][..]),
            Err(error) if error.error_len().is_none() => {
                let (prefix, tail) = bytes.split_at(error.valid_up_to());
                (core::str::from_utf8(prefix).expect("UTF-8 prefix"), tail)
            }
            Err(_) => {
                return Err(SqlError::new(
                    "22021",
                    "COPY input requires UTF-8 text",
                ));
            }
        };
        for character in text.chars() {
            self.character(character)?;
        }
        self.utf8[..tail.len()].copy_from_slice(tail);
        self.utf8_len = tail.len();
        Ok(())
    }

    pub(crate) fn finish(mut self) -> SqlResult<Vec<Vec<Value>>> {
        if self.utf8_len > 0 {
            return Err(SqlError::new(
                "22021",
                "COPY input requires a complete UTF-8 character",
            ));
        }
        if self.within {
            return Err(SqlError::new(
                "22P04",
                "COPY CSV field requires its closing quote",
            ));
        }
        if !self.field.is_empty() || !self.row.is_empty() || self.quoted {
            self.field();
            self.row();
        }
        Ok(self.rows)
    }
}
