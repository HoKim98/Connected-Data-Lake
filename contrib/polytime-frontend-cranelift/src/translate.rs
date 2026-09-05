//! The [`Frontend`] this crate answers, and the pipeline behind it.

use ::alloc::vec::Vec;
use ::polyasm_format::{
    Container, Header, SectionKind, encode_container,
    executable::{
        AbiParam, CallingConvention, DefinedFunction, Function, Image,
        InstructionStream, Linkage, Relocation, ScalarType, encode,
    },
};
use ::polytime_core::{
    Result,
    frontend::Frontend,
    ir::{Image as ProgramImage, LinkedBytes},
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

pub use crate::consts::{DEFAULT_REGISTERS, LANGUAGE};
use crate::{
    build, lower, lower::wire, options::Options, shape::Shape, source::Record,
};

/// A frontend that raises one source unit through Cranelift and answers
/// PolyASM.
///
/// `REGISTERS` is the width of the file a record may name, held as a
/// parameter so the allocator's pool is a fixed array, in the same shape
/// [`::polytime_core::machine::Machine`] holds it.
#[derive(Clone, Debug, Default)]
pub struct CraneliftFrontend<const REGISTERS: usize = DEFAULT_REGISTERS> {
    options: Options,
}

impl<const REGISTERS: usize> CraneliftFrontend<REGISTERS> {
    /// Answers a frontend that translates under the given choices.
    #[inline]
    pub fn new(options: Options) -> Self {
        Self { options }
    }

    /// Answers the choices this frontend translates under.
    #[inline]
    pub const fn options(&self) -> &Options {
        &self.options
    }

    /// Raises, optimizes and lowers one source unit into a PolyASM image.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "clif_compile",
        level = tracing::Level::INFO,
        skip(self, source),
        err(Display),
    ))]
    pub fn compile(&self, source: &[u8]) -> Result<Image> {
        let unit = crate::source::read(source)?;
        let isa = build::target(&self.options)?;
        let mut order: Vec<usize> = (0..unit.records().len()).collect();
        order.sort_by_key(|index| unit.records().get(*index).map(Record::name));
        let mut placed = ::alloc::vec![0_usize; order.len()];
        for (slot, index) in order.iter().enumerate() {
            let Some(held) = placed.get_mut(*index) else {
                bail!(InvalidData, "a record is ordered into no slot")
            };
            *held = slot;
        }
        let mut image = Image::empty(Some(self.options.entry_record));
        for index in &order {
            let Some(record) = unit.records().get(*index) else {
                bail!(InvalidData, "a record is ordered that is not there")
            };
            let function = build::raise(
                &unit,
                record,
                *index,
                &self.options,
                isa.as_ref(),
            )?;
            let answer = lower::lower::<REGISTERS>(&function, &self.options)?;
            let mut relocations = Vec::with_capacity(answer.relocations.len());
            for relocation in &answer.relocations {
                let target =
                    match placed.get(relocation.target_index.to_usize()) {
                        Some(target) => *target,
                        None => bail!(
                            InvalidData,
                            "a call names a record the unit never declared"
                        ),
                    };
                let Some(target) = u32::try_from_usize(target) else {
                    bail!(
                        InvalidData,
                        "a unit names more records than an ordinal can count"
                    )
                };
                relocations.push(Relocation {
                    addend: relocation.addend,
                    kind: relocation.kind,
                    name: relocation.name.clone(),
                    offset: relocation.offset,
                    place_offset: relocation.place_offset,
                    target: relocation.target,
                    target_index: target,
                    target_offset: relocation.target_offset,
                });
            }
            let stream = wire(InstructionStream::try_encoded(&answer.records))?;
            image.push_function(Function::defined(DefinedFunction {
                alignment: self.options.record_alignment,
                call_conv: CallingConvention::Fast,
                linkage: Linkage::Export,
                name: ::alloc::string::String::from(record.name()),
                params: ::alloc::vec![AbiParam::normal(ScalarType::I64)],
                relocations,
                returns: ::alloc::vec![AbiParam::normal(ScalarType::I64)],
                stream,
            }));
        }
        Ok(image)
    }

    /// Reads what every record of one source unit is.
    #[inline]
    pub fn shapes(&self, source: &[u8], shapes: &mut [Shape]) -> Result<usize> {
        crate::shape::read(&self.compile(source)?, shapes)
    }

    /// Reads what one whole source unit is.
    #[inline]
    pub fn shape(&self, source: &[u8]) -> Result<Shape> {
        crate::shape::total(&self.compile(source)?)
    }

    /// Names the section kind an answered image is carried in.
    #[inline]
    pub const fn section_kind(&self) -> SectionKind {
        SectionKind::PolytimeExecutable
    }
}

impl<const REGISTERS: usize> Frontend for CraneliftFrontend<REGISTERS> {
    /// The container this frontend already produces, read as a program.
    ///
    /// Lowering ends with bytes because it lays out the frame and allocates
    /// the register set itself, so the cheapest shape to answer in is the one
    /// it already built. The type is `polytime-core`'s rather than this
    /// crate's: the LLVM frontend ends the same way, and two readings of one
    /// container format would drift apart.
    type Output = ProgramImage;

    #[inline]
    fn language(&self) -> Option<&str> {
        Some(LANGUAGE)
    }

    /// Answers the PolyASM program one source unit means.
    ///
    /// The executable section is wrapped in a container before it is read back,
    /// because a section alone carries no entry, no record count and no page
    /// declaration, and [`ProgramImage`] links what it is given, which needs
    /// all three. Wrapping here, and leaving nothing to a caller, is what
    /// makes the answer a whole program: a fragment that becomes one only if
    /// someone remembers to finish it never leaves this function.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the source does not parse, where a record names a
    /// call the unit never declared, or where the emitted image does not
    /// encode or link.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "clif_translate",
        level = tracing::Level::INFO,
        skip(self, source),
        err(Display),
    ))]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        let compiled = self.compile(source)?;
        let records = match u32::try_from(compiled.functions().len()) {
            Err(_) => bail!(
                InvalidData,
                "the unit carries more records than a container names"
            ),
            Ok(records) => records,
        };
        let header = Header {
            entry: compiled.entry(),
            function_count: records,
            memory_bytes: self.options.memory_bytes,
            source_count: 0,
        };
        let section = wire(encode(&compiled))?;
        let bytes = wire(encode_container(Container {
            domain: &[],
            header,
            sections: &[section],
        }))?;
        ProgramImage::try_linked(LinkedBytes {
            bytes,
            heap_end: Some(self.options.memory_bytes),
        })
    }
}
