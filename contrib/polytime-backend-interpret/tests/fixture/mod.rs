//! The guest every stepping fixture runs, assembled and read back as a real
//! one.
//!
//! A hand-written table of guest bodies belongs nowhere near the crate the
//! passes live in, because a mirror of the guest is a second truth: two
//! statements of one program are free to drift and the one nothing measures is
//! the one that stops being true. What is here is not a mirror and not a
//! table. It is a builder: a fixture names the instructions it wants, and they
//! are laid out, encoded through [`polyasm_format::executable::encode`],
//! wrapped in a `.poly` envelope, written to disk, read back and decoded
//! before anything runs them. So it is the codec and never this module that
//! decides the frames are well formed, and the records a fixture indexes by
//! are the records the image came back carrying.
//!
//! # Why a record's ordinal is checked and not assumed
//!
//! A fixture calls a record by the number [`Guest::record`] answered, and the
//! format numbers records by their order in the image, which is strictly
//! ascending name order. Those two numberings agree only while the names a
//! fixture gives ascend in the order it gives them, so [`Guest::build`]
//! refuses a guest whose names do not, and reads the names back off the
//! decoded image to say they came back in the order they went in. An
//! unchecked assumption here would put every call in every fixture one record
//! off with nothing failing.

use std::sync::atomic::{AtomicU64, Ordering};

use ::wasm_direct_core::primitive::Primitive;

use ::polyasm_format::{
    Container, Header, decode_container, decode_sections, encode_container,
    executable::{
        AbiParam, CallingConvention, Data, DefinedFunction, Function, Image,
        Linkage, ScalarType, decode, encode,
    },
    syscall::Id,
};
pub use ::polytime_machine_polyasm::{Body, OPERAND_OFFSET};
use ::polytime_machine_polyasm::{
    RECORD_ALIGNMENT, RECORD_NAME_BYTES, image::record_name,
};

pub const LINEAR_BYTES: usize = 4096;
pub const STACK_BASE: u64 = 2048;
pub const STACK_BYTES: u64 = 1024;
pub const MAX_ACCESS_BYTES: u32 = 8;
pub const WOKEN: Id = Id::RuntimeWake;

const NO_SOURCES: u32 = 0;

static WRITTEN: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
pub struct Guest {
    named: Vec<(String, Body)>,
    data: Vec<Data>,
    entry: Option<u32>,
}

impl Guest {
    pub fn record(&mut self, name: &str, body: Body) -> usize {
        let at = self.named.len();
        self.named.push((name.to_owned(), body));
        at
    }

    pub fn enter(&mut self, record: usize) {
        self.entry = u32::try_from_usize(record);
    }

    pub fn data(&mut self, data: Data) -> usize {
        let at = self.data.len();
        self.data.push(data);
        at
    }

    pub fn build(self) -> Result<Vec<u8>, String> {
        self.ascending()?;

        let mut image = Image::empty(self.entry);
        for data in self.data {
            image.push_data(data);
        }
        let mut expected = Vec::with_capacity(self.named.len());
        for (index, (fixture_name, body)) in self.named.into_iter().enumerate()
        {
            let ordinal = u32::try_from_usize(index)
                .ok_or("more records than an ordinal names")?;
            let emitted = body
                .finish()
                .map_err(|error| format!("record {fixture_name}: {error}"))?;
            let mut spelling = [0_u8; RECORD_NAME_BYTES];
            let name = record_name(ordinal, &mut spelling)
                .map_err(|error| format!("record {fixture_name}: {error}"))?;
            expected.push(name.to_owned());
            image.push_function(Function::defined(DefinedFunction {
                alignment: RECORD_ALIGNMENT,
                call_conv: CallingConvention::Fast,
                linkage: Linkage::Export,
                name: name.to_owned(),
                params: Vec::new(),
                returns: vec![AbiParam::normal(ScalarType::I32)],
                relocations: emitted.relocations,
                stream: emitted.stream,
            }))
        }

        let section =
            encode(&image).map_err(|error| format!("the image: {error}"))?;
        let functions = u32::try_from_usize(image.functions().len())
            .ok_or("more records than a container names")?;
        let memory_bytes = u64::try_from_usize(LINEAR_BYTES)
            .ok_or("more memory than a container names")?;
        let header = Header {
            entry: image.entry(),
            function_count: functions,
            memory_bytes,
            source_count: NO_SOURCES,
        };
        let bytes = encode_container(Container {
            domain: &[],
            header,
            sections: &[section],
        })
        .map_err(|error| format!("the container: {error}"))?;

        let read = saved(&bytes)?;
        came_back(&read, &expected)?;
        Ok(read)
    }

    fn ascending(&self) -> Result<(), String> {
        for pair in self.named.windows(2) {
            let [(before, _), (after, _)] = pair else {
                continue;
            };
            if before >= after {
                return Err(format!(
                    "record names do not ascend: {before} then {after}, so \
                     the ordinal this guest answered is not the ordinal the \
                     image carries"
                ));
            }
        }
        Ok(())
    }
}

fn came_back(bytes: &[u8], expected: &[String]) -> Result<(), String> {
    let view = decode_container(bytes)
        .map_err(|error| format!("the envelope: {error}"))?;
    let sections = decode_sections(view.payload())
        .map_err(|error| format!("the section table: {error}"))?;
    let section = sections.first().ok_or("the container holds no image")?;
    let image =
        decode(section).map_err(|error| format!("the image: {error}"))?;
    let carried: Vec<&str> = image
        .functions()
        .iter()
        .map(|function| function.name())
        .collect();
    let named: Vec<&str> = expected.iter().map(String::as_str).collect();
    if carried == named {
        return Ok(());
    }
    Err(format!(
        "the image came back carrying {carried:?} where {named:?} went in, \
         so a record's ordinal here is not its ordinal there"
    ))
}

fn saved(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let path = std::env::temp_dir().join(format!(
        "polytime-interpret-stepping-{}-{}.poly",
        std::process::id(),
        WRITTEN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, bytes)
        .map_err(|error| format!("the image reaches no file: {error}"))?;
    let read = std::fs::read(&path)
        .map_err(|error| format!("the image comes back not: {error}"))?;
    std::fs::remove_file(&path)
        .map_err(|error| format!("the file stays behind: {error}"))?;
    Ok(read)
}
