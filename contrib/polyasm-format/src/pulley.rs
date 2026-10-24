//! Pulley bytecode authority shared by the frontend that writes it and the
//! backend that reads it as its form.

extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{
    Section, SectionKind,
    consts::pulley::{
        FUNCTION_HEADER_SIZE, HEADER_SIZE, HOST_HEADER_SIZE, RELOCATION_SIZE,
    },
    error::{Error, ErrorKind},
    result::Result,
};

/// One function of the bytecode.
///
/// A caller writes the literal, `Function { record: .., offset: .., .. }`, so
/// the compiler reads the name of every `u32` field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// How many bytes the function spans.
    pub length: u32,

    /// Where the function's first byte stands in the bytecode.
    pub offset: u32,

    /// The record the function lowers, or [`crate::work::NO_FUNCTION`] for
    /// a function of the bytecode's own.
    pub record: u32,
}

/// One eight-byte word of the bytecode the loader writes an address into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// The bytes added to the address.
    pub addend: i64,

    /// The function whose address the word holds, as an index into
    /// [`Image::functions`].
    pub function: u32,

    /// Where the word stands in the bytecode.
    pub offset: u32,
}

/// The register file every function of the bytecode reads and writes.
///
/// Each function takes the host address of guest address zero and the host
/// address of this file, and answers a status word; the file holds the
/// integer registers from its head, then the floating and the vector
/// registers at the offsets named here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct File {
    /// How many bytes the whole file occupies.
    pub bytes: u32,

    /// Where the floating registers begin, in bytes.
    pub floats: u32,

    /// The status word a function answers where it returned.
    pub returned: u32,

    /// How many bytes one vector register occupies.
    pub vector_bytes: u32,

    /// Where the vector registers begin, in bytes.
    pub vectors: u32,
}

/// The Pulley bytecode of one container, whole.
///
/// Every call between two functions of the bytecode and every host call is
/// resolved when the section is written: a host call carries the index of
/// its name in [`Image::hosts`] as its immediate. What stays open is the
/// address of each function a word of the bytecode names, which only the
/// process that loads the bytecode knows, and [`Image::relocations`] lists
/// those words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// The bytecode of every function, laid end to end.
    pub code: Vec<u8>,

    /// The register file every function reads and writes.
    pub file: File,

    /// Every function of the bytecode, in the order it is laid.
    pub functions: Vec<Function>,

    /// The name of every host operation a host call enters, by its index.
    pub hosts: Vec<String>,

    /// Every word the loader writes a function's address into.
    pub relocations: Vec<Relocation>,
}

impl Image {
    /// Finds the function that lowers one record.
    #[inline]
    pub fn record(&self, record: u32) -> Option<&Function> {
        self.functions
            .iter()
            .find(|function| function.record == record)
    }
}

/// Encodes one bytecode image as its section.
pub fn encode(image: &Image) -> Result<Section> {
    let capacity = HEADER_SIZE
        .checked_add(image.code.len())
        .and_then(|len| {
            len.checked_add(
                image.functions.len().checked_mul(FUNCTION_HEADER_SIZE)?,
            )
        })
        .and_then(|len| {
            image.hosts.iter().try_fold(len, |len, host| {
                len.checked_add(HOST_HEADER_SIZE)?.checked_add(host.len())
            })
        })
        .and_then(|len| {
            len.checked_add(
                image.relocations.len().checked_mul(RELOCATION_SIZE)?,
            )
        })
        .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?;
    let mut writer = Writer::with_capacity(capacity)?;
    let File {
        bytes,
        floats,
        returned,
        vector_bytes,
        vectors,
    } = image.file;
    writer.u32(bytes);
    writer.u32(floats);
    writer.u32(vectors);
    writer.u32(vector_bytes);
    writer.u32(returned);
    writer.u32(u32_len(image.code.len())?);
    writer.u32(u32_len(image.functions.len())?);
    writer.u32(u32_len(image.hosts.len())?);
    writer.u32(u32_len(image.relocations.len())?);
    if writer.0.len() != HEADER_SIZE {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    writer.bytes(&image.code);
    for function in &image.functions {
        writer.u32(function.record);
        writer.u32(function.offset);
        writer.u32(function.length);
    }
    for host in &image.hosts {
        writer.u32(u32_len(host.len())?);
        writer.bytes(host.as_bytes());
    }
    for relocation in &image.relocations {
        writer.u32(relocation.offset);
        writer.u32(relocation.function);
        writer.i64(relocation.addend);
    }
    check(image)?;
    Ok(Section::standardized(SectionKind::Pulley, writer.0))
}

/// Decodes and structurally checks one Pulley bytecode section.
pub fn decode(section: &Section) -> Result<Image> {
    if section.standardized_kind() != SectionKind::Pulley {
        return Err(Error::at_offset(ErrorKind::InvalidSection, 0));
    }
    let mut cursor = Cursor {
        base: 0,
        bytes: section.contents(),
        position: 0,
    };
    let file = File {
        bytes: cursor.u32()?,
        floats: cursor.u32()?,
        vectors: cursor.u32()?,
        vector_bytes: cursor.u32()?,
        returned: cursor.u32()?,
    };
    let code_len = cursor.len()?;
    let function_count = cursor.len()?;
    let host_count = cursor.len()?;
    let relocation_count = cursor.len()?;
    let code = cursor.take(code_len)?.to_vec();
    let mut functions = Vec::new();
    functions
        .try_reserve_exact(function_count)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    for _ in 0..function_count {
        functions.push(Function {
            record: cursor.u32()?,
            offset: cursor.u32()?,
            length: cursor.u32()?,
        });
    }
    let mut hosts = Vec::new();
    hosts
        .try_reserve_exact(host_count)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    for _ in 0..host_count {
        let len = cursor.len()?;
        hosts.push(cursor.string(len)?);
    }
    let mut relocations = Vec::new();
    relocations
        .try_reserve_exact(relocation_count)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    for _ in 0..relocation_count {
        relocations.push(Relocation {
            offset: cursor.u32()?,
            function: cursor.u32()?,
            addend: cursor.i64()?,
        });
    }
    if cursor.remaining() != 0 {
        return Err(cursor.error(ErrorKind::TrailingData));
    }
    let image = Image {
        code,
        file,
        functions,
        hosts,
        relocations,
    };
    check(&image)?;
    Ok(image)
}

/// Finds the unique Pulley bytecode section among a container's sections.
pub fn decode_for_module(sections: &[Section]) -> Result<Option<Image>> {
    let mut image = None;
    for section in sections {
        if section.standardized_kind() != SectionKind::Pulley {
            continue;
        }
        if image.is_some() {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        image = Some(decode(section)?);
    }
    Ok(image)
}

/// Checks that every function and every relocated word stands inside the
/// bytecode, and every relocation names a function.
pub fn check(image: &Image) -> Result<()> {
    let code = image.code.len();
    for function in &image.functions {
        let end = usize::try_from(function.offset)
            .ok()
            .zip(usize::try_from(function.length).ok())
            .and_then(|(offset, length)| offset.checked_add(length));
        if end.is_none_or(|end| end > code) {
            return Err(Error::module(ErrorKind::InvalidEntry));
        }
    }
    for relocation in &image.relocations {
        let end = usize::try_from(relocation.offset)
            .ok()
            .and_then(|offset| offset.checked_add(8));
        if end.is_none_or(|end| end > code)
            || usize::try_from(relocation.function)
                .ok()
                .is_none_or(|function| function >= image.functions.len())
        {
            return Err(Error::module(ErrorKind::InvalidEntry));
        }
    }
    Ok(())
}

crate::little_endian_writer! {
    #[derive(Debug)]
    struct Writer {
        i64,
        u32,
        with_capacity,
    }
}

crate::little_endian_cursor! {
    #[derive(Copy, Clone, Debug)]
    struct Cursor {
        i64,
        len,
        string,
        u32,
    }
}

fn u32_len(len: usize) -> Result<u32> {
    u32::try_from(len).map_err(|_| Error::module(ErrorKind::LimitExceeded))
}
