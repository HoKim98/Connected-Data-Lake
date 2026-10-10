//! The numeric work table every object's lifecycle fragment closes into.
//!
//! The compiler names every guest work by symbol, one
//! [`::polyasm::object::work::Fragment`] per object, and the final link turns
//! those names into the function indexes of the `polyasm_format::work` table.
//! Every signature and every manifest rule here is the format's own, the one
//! the LLVM lane builds its table by as well.

use ::alloc::{
    borrow::ToOwned, collections::BTreeMap, format, string::String, vec::Vec,
};
use ::polyasm::object::{
    FunctionSignature,
    work::{Fragment, WorkRecord},
};
use ::polyasm_format::{
    Section,
    executable::AbiParam,
    syscall::PointerWidth,
    work::{self, AbiPlace, Table, Work},
};

/// Closes every object's lifecycle fragment into one work section, through
/// `polyasm-format`'s one closing, [`work::closed`].
///
/// Answers `None` where zero objects define a work.
///
/// # Errors
///
/// Answers `Err` where a lifecycle record is absent after the link, its ABI
/// departs from its role's signature, two objects disagree about a work, or
/// the table stops at closing.
pub(crate) fn finish(
    width: PointerWidth,
    signatures: &[FunctionSignature],
    fragments: Vec<Fragment>,
) -> Result<Option<Section>, String> {
    let Some(first) = fragments.first() else {
        return Ok(None);
    };
    let mut indices = BTreeMap::new();
    for (index, signature) in signatures.iter().enumerate() {
        let index = u32::try_from(index)
            .map_err(|_| "PolyASM function index exceeds u32".to_owned())?;
        indices.insert(signature.name.as_str(), index);
    }
    let index = |name: &str, role: &str| {
        indices.get(name).copied().ok_or_else(|| {
            format!(
                "incomplete work lifecycle `{role}`: required function `{name}` is absent after final linkage"
            )
        })
    };
    for fragment in fragments.iter().skip(1) {
        if fragment.heap_alloc != first.heap_alloc
            || fragment.heap_dealloc != first.heap_dealloc
        {
            return Err(
                "work lifecycle fragments disagree on guest heap authority"
                    .to_owned(),
            );
        }
    }
    check_signature(width, signatures, &first.heap_alloc, AbiPlace::HeapAlloc)?;
    check_signature(
        width,
        signatures,
        &first.heap_dealloc,
        AbiPlace::HeapDealloc,
    )?;
    let heap_alloc = first.heap_alloc.clone();
    let heap_dealloc = first.heap_dealloc.clone();
    let mut merged = BTreeMap::<u32, WorkRecord>::new();
    for fragment in fragments {
        for work in fragment.works {
            if let Some(existing) = merged.insert(work.id, work.clone())
                && existing != work
            {
                return Err(format!(
                    "conflicting work lifecycle definitions for identity {:#010x}",
                    work.id
                ));
            }
        }
    }

    let mut table = Table {
        heap_alloc: index(&heap_alloc, "guest heap allocator")?,
        heap_dealloc: index(&heap_dealloc, "guest heap deallocator")?,
        works: Vec::new(),
    };
    for record in merged.into_values() {
        let id = record.id;
        check_signature(width, signatures, &record.alloc, AbiPlace::Alloc)?;
        for name in [&record.start, &record.poll] {
            check_signature(width, signatures, name, AbiPlace::Advance)?;
        }
        for name in [&record.drop, &record.dealloc] {
            check_signature(width, signatures, name, AbiPlace::Release)?;
        }
        let Some(manifest) = work::terminated(record.manifest) else {
            return Err(format!(
                "work lifecycle identity {id:#010x} manifest contains an interior NUL byte"
            ));
        };
        table.works.push(Work {
            alloc: index(&record.alloc, "work alloc")?,
            dealloc: index(&record.dealloc, "work dealloc")?,
            drop: index(&record.drop, "work drop")?,
            id,
            manifest,
            poll: index(&record.poll, "work poll")?,
            start: index(&record.start, "work start")?,
        });
    }
    let function_count = u32::try_from(signatures.len())
        .map_err(|_| "work lifecycle function count exceeds u32".to_owned())?;
    work::closed(table, function_count)
        .map(Some)
        .map_err(|error| {
            format!("the work lifecycle table stops at closing: {error}")
        })
}

/// Holds one linked lifecycle record to the ABI its role takes.
fn check_signature(
    width: PointerWidth,
    signatures: &[FunctionSignature],
    name: &str,
    role: AbiPlace,
) -> Result<(), String> {
    let Some(signature) =
        signatures.iter().find(|signature| signature.name == name)
    else {
        return Err(format!(
            "required lifecycle function `{name}` is absent after final linkage"
        ));
    };
    let (expected_params, expected_returns): (Vec<AbiParam>, Vec<AbiParam>) =
        role.signature_at(width);
    if signature.params != expected_params
        || signature.returns != expected_returns
    {
        return Err(format!(
            "lifecycle function `{name}` has ABI {:?} -> {:?}, expected {expected_params:?} -> {expected_returns:?}",
            signature.params, signature.returns
        ));
    }
    Ok(())
}
