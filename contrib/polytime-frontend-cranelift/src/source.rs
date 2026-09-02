//! The guest language this frontend accepts, and how one unit is read.
//!
//! The language is line-oriented and names nothing a lowering has to guess
//! at: a record is a body, a body is statements, and every value a statement
//! names is a local. Locals are what make the frontend's claim testable —
//! they are raised as Cranelift `Variable`s, so a local never becomes a frame
//! cell and a test may insist that no frame was ever taken.
//!
//! ```text
//! host host-allocate
//!
//! record copy-one-word
//!   copy base 0 base 4096 8
//!   const status 0
//!   ret status
//! end
//! ```

use ::alloc::{string::String, vec::Vec};
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

pub use crate::consts::{
    BASE_LOCAL, END_KEYWORD, HOST_KEYWORD, RECORD_KEYWORD, REMARK_PREFIX,
    REPEAT_KEYWORD,
};

/// One statement in a record body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Statement {
    /// Binds a local to an integer.
    Constant {
        /// The local defined.
        destination: usize,
        /// The integer bound.
        value: i64,
    },
    /// Binds a local to the sum of two locals.
    Add {
        /// The local defined.
        destination: usize,
        /// The left addend.
        left: usize,
        /// The right addend.
        right: usize,
    },
    /// Binds a local to a word read from guest memory.
    Load {
        /// The local defined.
        destination: usize,
        /// The local holding the base address.
        address: usize,
        /// The byte displacement added to the base address.
        offset: i32,
    },
    /// Writes a local into guest memory.
    Store {
        /// The local holding the base address.
        address: usize,
        /// The byte displacement added to the base address.
        offset: i32,
        /// The local written.
        source: usize,
    },
    /// Moves a run of words from one guest address to another.
    Copy {
        /// The local holding the destination base address.
        destination: usize,
        /// The byte displacement added to the destination base address.
        destination_offset: i32,
        /// The local holding the source base address.
        source: usize,
        /// The byte displacement added to the source base address.
        source_offset: i32,
        /// How many bytes are moved.
        bytes: u32,
    },
    /// Counts the bytes in a run that equal one value.
    Scan {
        /// The local defined, holding the count.
        destination: usize,
        /// The local holding the base address of the run.
        address: usize,
        /// The byte displacement added to the base address.
        offset: i32,
        /// How many bytes are read.
        length: u32,
        /// The byte counted.
        needle: u8,
    },
    /// Calls one named record with one argument.
    Call {
        /// The local defined, holding the answer.
        destination: usize,
        /// The record named.
        callee: String,
        /// The local passed.
        argument: usize,
    },
    /// Runs a body a fixed number of times.
    Repeat {
        /// How many times the body runs.
        count: u64,
        /// The body run.
        body: Vec<Statement>,
    },
    /// Answers a local and leaves the record.
    Return {
        /// The local answered.
        source: usize,
    },
}

/// One record read from a source unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    body: Vec<Statement>,
    host: bool,
    locals: Vec<String>,
    name: String,
}

impl Record {
    /// Answers the statements this record runs.
    #[inline]
    pub fn body(&self) -> &[Statement] {
        &self.body
    }

    /// Answers whether this record stands for a host operation.
    #[inline]
    pub const fn is_host(&self) -> bool {
        self.host
    }

    /// Answers how many locals this record names.
    #[inline]
    pub fn locals(&self) -> usize {
        self.locals.len()
    }

    /// Names this record.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// One source unit, read into records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unit {
    records: Vec<Record>,
}

impl Unit {
    /// Answers the records this unit declares, in the order they were read.
    #[inline]
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    /// Answers the index of the record one name reaches.
    #[inline]
    pub fn resolve(&self, name: &str) -> Option<usize> {
        self.records.iter().position(|record| record.name == name)
    }
}

struct Frame {
    body: Vec<Statement>,
    count: Option<u64>,
}

struct Reader {
    frames: Vec<Frame>,
    locals: Vec<String>,
    name: Option<String>,
    unit: Unit,
}

impl Reader {
    fn new() -> Self {
        Self {
            frames: Vec::new(),
            locals: Vec::new(),
            name: None,
            unit: Unit::default(),
        }
    }

    fn local(&mut self, name: &str) -> usize {
        match self.locals.iter().position(|local| local == name) {
            Some(index) => index,
            None => {
                self.locals.push(String::from(name));
                self.locals.len() - 1
            }
        }
    }

    fn push(&mut self, statement: Statement) -> Result<()> {
        match self.frames.last_mut() {
            Some(frame) => {
                frame.body.push(statement);
                Ok(())
            }
            None => bail!(InvalidInput, "a statement outside a record"),
        }
    }
}

fn integer<T>(token: Option<&str>) -> Result<T>
where
    T: ::core::str::FromStr,
{
    match token.and_then(|token| token.parse().ok()) {
        Some(value) => Ok(value),
        None => bail!(InvalidInput, "a statement wants an integer here"),
    }
}

fn word(token: Option<&str>) -> Result<&str> {
    match token {
        Some(token) => Ok(token),
        None => bail!(InvalidInput, "a statement wants a name here"),
    }
}

fn open(reader: &mut Reader, name: &str, host: bool) -> Result<()> {
    if reader.name.is_some() {
        bail!(InvalidInput, "a record opened inside another record")
    }
    if reader.unit.resolve(name).is_some() {
        bail!(InvalidInput, "a record name was declared twice")
    }
    reader.locals.clear();
    let _ = reader.local(BASE_LOCAL);
    reader.name = Some(String::from(name));
    reader.frames.push(Frame {
        body: Vec::new(),
        count: None,
    });
    if host {
        let destination = reader.local(BASE_LOCAL);
        reader.push(Statement::Return {
            source: destination,
        })?;
        close(reader, host)?;
    }
    Ok(())
}

fn close(reader: &mut Reader, host: bool) -> Result<()> {
    let frame = match reader.frames.pop() {
        Some(frame) => frame,
        None => bail!(InvalidInput, "an end closed nothing"),
    };
    match frame.count {
        Some(count) => reader.push(Statement::Repeat {
            count,
            body: frame.body,
        }),
        None => {
            let name = match reader.name.take() {
                Some(name) => name,
                None => bail!(InvalidInput, "an end closed nothing"),
            };
            let mut locals = Vec::new();
            ::core::mem::swap(&mut locals, &mut reader.locals);
            reader.unit.records.push(Record {
                body: frame.body,
                host,
                locals,
                name,
            });
            Ok(())
        }
    }
}

fn statement(reader: &mut Reader, line: &str) -> Result<()> {
    let mut tokens = line.split_whitespace();
    let head = match tokens.next() {
        Some(head) => head,
        None => return Ok(()),
    };
    match head {
        HOST_KEYWORD => open(reader, word(tokens.next())?, true),
        RECORD_KEYWORD => open(reader, word(tokens.next())?, false),
        END_KEYWORD => {
            let host = false;
            close(reader, host)
        }
        REPEAT_KEYWORD => {
            let count = integer(tokens.next())?;
            reader.frames.push(Frame {
                body: Vec::new(),
                count: Some(count),
            });
            Ok(())
        }
        "const" => {
            let destination = reader.local(word(tokens.next())?);
            let value = integer(tokens.next())?;
            reader.push(Statement::Constant { destination, value })
        }
        "add" => {
            let destination = reader.local(word(tokens.next())?);
            let left = reader.local(word(tokens.next())?);
            let right = reader.local(word(tokens.next())?);
            reader.push(Statement::Add {
                destination,
                left,
                right,
            })
        }
        "load" => {
            let destination = reader.local(word(tokens.next())?);
            let address = reader.local(word(tokens.next())?);
            let offset = integer(tokens.next())?;
            reader.push(Statement::Load {
                destination,
                address,
                offset,
            })
        }
        "store" => {
            let address = reader.local(word(tokens.next())?);
            let offset = integer(tokens.next())?;
            let source = reader.local(word(tokens.next())?);
            reader.push(Statement::Store {
                address,
                offset,
                source,
            })
        }
        "copy" => {
            let destination = reader.local(word(tokens.next())?);
            let destination_offset = integer(tokens.next())?;
            let source = reader.local(word(tokens.next())?);
            let source_offset = integer(tokens.next())?;
            let bytes = integer(tokens.next())?;
            reader.push(Statement::Copy {
                destination,
                destination_offset,
                source,
                source_offset,
                bytes,
            })
        }
        "scan" => {
            let destination = reader.local(word(tokens.next())?);
            let address = reader.local(word(tokens.next())?);
            let offset = integer(tokens.next())?;
            let length = integer(tokens.next())?;
            let needle = integer(tokens.next())?;
            reader.push(Statement::Scan {
                destination,
                address,
                offset,
                length,
                needle,
            })
        }
        "call" => {
            let destination = reader.local(word(tokens.next())?);
            let callee = String::from(word(tokens.next())?);
            let argument = reader.local(word(tokens.next())?);
            reader.push(Statement::Call {
                destination,
                callee,
                argument,
            })
        }
        "ret" => {
            let source = reader.local(word(tokens.next())?);
            reader.push(Statement::Return { source })
        }
        _ => bail!(InvalidInput, "a statement named nothing this reader knows"),
    }
}

/// Reads one source unit.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "clif_read_source",
    level = tracing::Level::INFO,
    skip(source),
    err(Display),
))]
pub fn read(source: &[u8]) -> Result<Unit> {
    let text = ::core::str::from_utf8(source)?;
    let mut reader = Reader::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(REMARK_PREFIX) {
            continue;
        }
        statement(&mut reader, line)?;
    }
    if reader.name.is_some() || !reader.frames.is_empty() {
        bail!(InvalidInput, "a record was never closed")
    }
    Ok(reader.unit)
}
