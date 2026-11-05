//! PolyASM IR carried through Cranelift all the way to a target's code: the
//! target direction of this frontend's `source -> PolyASM IR -> target`.
//!
//! [`image`] opens a container into the records the lowering reads,
//! [`flow`] solves the registers every record takes and answers over the
//! whole program, [`lower`] lowers one record into one Cranelift function,
//! and [`module`] builds every record, the dispatch and the entries of the
//! work ABI into one object through Cranelift's own module and object
//! writer. The object
//! stands beside the PolyASM IR as one target section of the container. A
//! Pulley target, `pulley32` or `pulley64`, compiles every record and the
//! dispatch through Cranelift's Pulley ISA into the [`bytecode`] module, and
//! the bytecode stands beside the PolyASM IR as the container's one Pulley
//! section. The ahead-of-time, just-in-time or Pulley form that code takes is
//! the backend's, and the machine a runtime composes this frontend with is
//! the target itself.

mod bytecode;
mod flow;
mod image;
mod lower;
mod module;

use ::alloc::vec::Vec;
use ::polyasm_format::{Header, Section, SectionKind};
use ::polytime_core::{
    Result,
    portable::container::{ExecutableContainer, decode},
};
use ::wasm_direct_core::error::bail;

use crate::CraneliftFrontend;

impl CraneliftFrontend {
    /// Carries the PolyASM IR of one container into `target`'s code and
    /// answers the container with the object beside its PolyASM IR, as one
    /// target section.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the target names an instruction set outside the
    /// target sections, the container fails to open, a record stops at
    /// lowering, or the container stops at encoding.
    #[::wasm_direct_core::tracing::instrument(
        name = "cranelift_target",
        level = Level::INFO,
        skip(self, bytes),
        err(Display),
    )]
    pub(crate) fn targeted(
        &self,
        bytes: Vec<u8>,
        target: &str,
    ) -> Result<Vec<u8>> {
        let kind = match target.split('-').next() {
            Some("x86_64") => SectionKind::NativeX86_64,
            Some("aarch64") => SectionKind::NativeAarch64,
            Some("pulley32" | "pulley64") => SectionKind::Pulley,
            Some(arch) if arch.starts_with("riscv64") => {
                SectionKind::NativeRiscv64
            }
            _ => bail!(
                Unsupported,
                "PolyASM translates into x86_64, aarch64, riscv64 and Pulley \
                 code, and {target} names another architecture"
            ),
        };
        let image = image::open(&bytes)?;
        let building = module::Building {
            image: &image,
            target,
            opt_level: &self.target_opt_level,
            flags: &self.target_flags,
        };
        let section = if kind == SectionKind::Pulley {
            match ::polyasm_format::pulley::encode(&module::bytecode(
                &building,
            )?) {
                Err(error) => {
                    bail!(InvalidData, "the bytecode stops encoding: {error}")
                }
                Ok(section) => section,
            }
        } else {
            Section::standardized(kind, module::build(&building)?)
        };
        let ExecutableContainer {
            header,
            mut sections,
        } = match decode(&bytes) {
            Err(error) => {
                bail!(InvalidData, "the image holds no container: {error}")
            }
            Ok(container) => container,
        };
        sections.retain(|section| section.standardized_kind() != kind);
        sections.push(section);
        match ::polyasm_format::container::encode_container(
            ::polyasm_format::container::Container {
                domain: &[],
                header: Header {
                    source_count: 0,
                    ..header
                },
                sections: &sections,
            },
        ) {
            Err(error) => {
                bail!(InvalidData, "the targeted image stops encoding: {error}")
            }
            Ok(encoded) => Ok(encoded),
        }
    }
}
