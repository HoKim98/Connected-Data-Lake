//! Definition-coalescing policy for interchange codegen units and objects.
//!
//! The compiler merges its codegen units into one object and the final link
//! merges every object into one image, and both ask the same two questions of
//! a symbol defined twice. This is the one answer to both.

use polyasm_format::executable::Linkage;

/// Returns whether two definitions with one compiler symbol identity may be
/// represented by either definition in the closed image.
///
/// A Rust mono item can have a CGU-private body in several codegen units. Its
/// compiler-issued symbol is the semantic identity, while instruction bytes
/// and private relocation choices may differ after independent Cranelift
/// compilation. Arbitrary local symbols retain exact-definition checking.
pub fn definitions_may_coalesce(
    left: Linkage,
    right: Linkage,
    same_definition: bool,
    same_compiler_instance: bool,
) -> bool {
    let local =
        |linkage: Linkage| matches!(linkage, Linkage::Local | Linkage::Hidden);
    if local(left) && local(right) && same_compiler_instance {
        return true;
    }
    if !same_definition {
        return false;
    }
    matches!(left, Linkage::Preemptible)
        || matches!(right, Linkage::Preemptible)
        || local(left) && local(right)
}

/// Keeps compiler provenance attached to the body that survives a merge.
pub const fn retained_compiler_instance(
    left_defined: bool,
    left: bool,
    right_defined: bool,
    right: bool,
) -> bool {
    if !left_defined && right_defined {
        right
    } else {
        left
    }
}
