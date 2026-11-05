//! The textual half of the [`Frontend`] of [`CraneliftFrontend`]: one source
//! unit, raised through Cranelift into the container one program is.
//!
//! [`Frontend`]: ::polytime_core::frontend::Frontend

use ::alloc::vec::Vec;
use ::polyasm_format::{
    Header,
    container::Container,
    encode_container,
    executable::{
        self, AbiParam, CallingConvention, DefinedFunction, Function, Image,
        InstructionStream, Linkage, Relocation, ScalarType,
    },
};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    CraneliftFrontend, build,
    consts::polysrc::{DEFAULT_REGISTERS, NO_SOURCES},
    lower,
    lower::wire,
    source::Record,
};

impl CraneliftFrontend {
    /// Raises, optimizes and lowers one source unit into a PolyASM image.
    #[::wasm_direct_core::tracing::instrument(
        name = "clif_compile",
        level = Level::INFO,
        skip(self, source),
        err(Display),
    )]
    fn compile(&self, source: &[u8]) -> Result<Image> {
        let unit = crate::source::read(source)?;
        let isa = build::target(&self.options)?;
        let mut order: Vec<usize> = (0..unit.records().len()).collect();
        order.sort_by_key(|index| unit.records().get(*index).map(Record::name));
        let mut placed = ::alloc::vec![0_usize; order.len()];
        for (slot, index) in order.iter().enumerate() {
            let Some(held) = placed.get_mut(*index) else {
                bail!(InvalidData, "a record is ordered into zero slots")
            };
            *held = slot;
        }
        let mut image = Image::empty(Some(self.options.entry_record));
        for index in &order {
            let Some(record) = unit.records().get(*index) else {
                bail!(
                    InvalidData,
                    "a record is ordered past the unit's records"
                )
            };
            let function = build::raise(
                &unit,
                record,
                *index,
                &self.options,
                isa.as_ref(),
            )?;
            let answer =
                lower::lower::<DEFAULT_REGISTERS>(&function, &self.options)?;
            let mut relocations = Vec::with_capacity(answer.relocations.len());
            for relocation in &answer.relocations {
                let target = match placed
                    .get(relocation.target_index.to_usize())
                {
                    Some(target) => *target,
                    None => bail!(
                        InvalidData,
                        "a call names a record outside the unit's declarations"
                    ),
                };
                let Some(target) = u32::try_from_usize(target) else {
                    bail!(
                        InvalidData,
                        "a unit names more records than an ordinal counts"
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

    /// Raises one source unit into the container it spells, beside the
    /// extent its heap boundary records are placed against.
    ///
    /// The executable section is wrapped in a container before it is read
    /// back, because a section alone carries zero entries, zero record counts
    /// and zero page declaration, and the program links what it is given,
    /// which needs all three. Wrapping here, and leaving zero work to a
    /// caller, is what makes the answer a whole program.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the source fails to parse, where a record names a
    /// call outside the unit's declarations, or where the emitted image fails
    /// to encode.
    #[::wasm_direct_core::tracing::instrument(
        name = "clif_translate",
        level = Level::INFO,
        skip(self, source),
        err(Display),
    )]
    pub(crate) fn raised(
        &self,
        source: &[u8],
    ) -> Result<(Vec<u8>, Option<u64>)> {
        let compiled = self.compile(source)?;
        let bytes = self.envelope(&compiled)?;
        Ok((bytes, Some(self.options.memory_bytes)))
    }

    /// Wraps one compiled executable image in the container a `.poly` file
    /// is.
    ///
    /// The entry and the function count are read off the image, so the
    /// header and the section it wraps agree by construction; the memory is
    /// the linear memory this frontend declares, and the source table stays
    /// empty because the records carry zero source units.
    fn envelope(&self, compiled: &Image) -> Result<Vec<u8>> {
        let section = match executable::encode(compiled) {
            Err(error) => {
                bail!(InvalidData, "the emitted image fails its check: {error}")
            }
            Ok(section) => section,
        };
        let Some(function_count) =
            u32::try_from_usize(compiled.functions().len())
        else {
            bail!(
                OutOfMemory,
                "an image carries more records than a container"
            )
        };
        match encode_container(Container {
            domain: &[],
            header: Header {
                entry: compiled.entry(),
                function_count,
                memory_bytes: self.options.memory_bytes,
                source_count: NO_SOURCES,
            },
            sections: &[section],
        }) {
            Err(error) => {
                bail!(InvalidData, "the container encoding stops: {error}")
            }
            Ok(bytes) => Ok(bytes),
        }
    }
}
