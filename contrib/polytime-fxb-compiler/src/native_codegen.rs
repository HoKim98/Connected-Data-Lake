//! Native device code for each PolyASM call carrying an NPU request.

use polytime::RuntimeImage;
use polytime_machine_host::raw::{self, Aarch64Image, Aarch64Replacement};

use crate::source::SourcePlan;

/// One whole marked callable, emitted as freestanding device instructions.
pub struct NativeCallable {
    pub root_record: u32,
    pub image: Aarch64Image,
}

/// Lowers source-derived NPU roots through Polytime's AArch64 emitter. The
/// device caller supplies the register file, linear-memory allocation and
/// stack, and the FXB linker assigns the final text address via relocation.
pub fn compile_marked(image: &RuntimeImage, polyasm_bytes: &[u8])
    -> Result<Vec<NativeCallable>, String>
{
    compile_marked_with_replacements(image, polyasm_bytes, &[])
}

/// Routes incoming calls to target-generated implementations selected from
/// the source instruction stream.
pub fn compile_marked_with_replacements(
    image: &RuntimeImage,
    polyasm_bytes: &[u8],
    replacements: &[Aarch64Replacement<'_>],
) -> Result<Vec<NativeCallable>, String> {
    let source = SourcePlan::discover(image)?;
    source.roots().iter().map(|root| {
        let native = raw::aarch64_with_replacements(polyasm_bytes, root.root_record, replacements)
            .map_err(|error| format!("device callable {} emission: {error:?}", root.root_record))?;
        Ok(NativeCallable { root_record: root.root_record, image: native })
    }).collect()
}
