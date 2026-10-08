//! Opening one `.poly` container as a linked, decoded image.

use polytime::{Runtime, RuntimeImage};

/// The linked image of one container, linked under the heap ceiling its
/// pointer width names.
pub fn open(bytes: &[u8]) -> Result<RuntimeImage, String> {
    let envelope = polytime_core::portable::container::decode(bytes)
        .map_err(|error| format!("container: {error:?}"))?;
    let width = envelope
        .sections
        .iter()
        .find(|section| {
            section.standardized_kind()
                == polyasm_format::SectionKind::PolytimeExecutable
        })
        .and_then(|section| polyasm_format::executable::decode(section).ok())
        .and_then(|image| image.pointer_width())
        .ok_or("the container carries no executable section")?;
    let heap_end =
        polytime_machine_host::portable::memory::stack_base_for(width)
            .map(|edge| edge.min(u64::from(u32::MAX)));
    Runtime::<(), (), (), ()>::default()
        .image(bytes, heap_end)
        .map_err(|error| format!("image: {error:?}"))
}
