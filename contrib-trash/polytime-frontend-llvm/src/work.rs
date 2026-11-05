//! The lifecycle table a guest is driven through.
//!
//! An image that decodes and links still exposes zero callable records: the
//! runtime reaches a guest through works, and a work is five records (allocate,
//! start, poll, drop, deallocate) named by one identity. The `#[export]` macro
//! emits those five as ordinary symbols under one prefix, so this reads the
//! prefix back out of the record names and rebuilds the table from them.
//! Every index here is read rather than invented; every one is a record the
//! image defines.

use std::collections::{BTreeMap, HashMap};

use ::polyasm_format::{
    Section,
    executable::Data,
    work::{
        AbiPlace, Symbol, Table, Work, closed, compiler_id, lifecycle_role,
        terminated,
    },
};
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::{consts, options::LlvmFrontendOptions};

/// Answers the signature one record name is held to, when it is held to one.
///
/// A record the lifecycle names is called by the runtime rather than by the
/// guest, so its signature is the runtime's to decide, outside what the
/// module declares. Every other record keeps the signature its own body
/// declares.
pub(crate) fn held_signature(
    name: &str,
    options: &LlvmFrontendOptions,
) -> Option<AbiPlace> {
    if name == options.heap_alloc {
        return Some(AbiPlace::HeapAlloc);
    }
    if name == options.heap_dealloc {
        return Some(AbiPlace::HeapDealloc);
    }
    let (_, role) = lifecycle_role(name, options.guest_prefix.as_str())?;
    Some(AbiPlace::from(role))
}

/// Builds the lifecycle section one image's records describe.
///
/// The table names its works in ascending identity, the order the section is
/// read in, apart from the order the records are found in; `polyasm-format`'s
/// [`closed`] writes it.
///
/// The image's data objects are read as well as its records, because a work
/// declares its manifest as one: the bytes a host reads to describe a work
/// stand in the image beside the work, and the data object alone says what
/// they are.
///
/// Answers `None` when the image names zero guest heaps or zero complete works,
/// which is what a library of records is, short of a loadable guest.
pub(crate) fn section(
    index_of: &HashMap<String, u32>,
    data: &[Data],
    options: &LlvmFrontendOptions,
) -> Result<Option<Section>> {
    let (Some(heap_alloc), Some(heap_dealloc)) = (
        index_of.get(options.heap_alloc.as_str()).copied(),
        index_of.get(options.heap_dealloc.as_str()).copied(),
    ) else {
        return Ok(None);
    };

    let mut found: BTreeMap<String, [Option<u32>; 5]> = BTreeMap::new();
    for (name, index) in index_of {
        let Some((label, role)) =
            lifecycle_role(name, options.guest_prefix.as_str())
        else {
            continue;
        };
        let Some(held) = found
            .entry(label.into())
            .or_insert([None; 5])
            .get_mut(usize::from(role.to_byte()))
        else {
            continue;
        };
        *held = Some(*index);
    }
    if found.is_empty() {
        return Ok(None);
    }

    let mut built = Vec::new();
    let mut seen = BTreeMap::new();
    for (label, roles) in &found {
        let [alloc, start, poll, drop, dealloc] = roles;
        let (Some(alloc), Some(start), Some(poll), Some(drop), Some(dealloc)) =
            (alloc, start, poll, drop, dealloc)
        else {
            bail!(
                Unsupported,
                "the work {label} names fewer than {} lifecycle records",
                Work::roles().len()
            );
        };
        let Some((namespace, name)) = label.split_once("::") else {
            bail!(Unsupported, "the work {label} names zero namespace");
        };
        let symbol = Symbol { namespace, name };
        let id = compiler_id(symbol);
        if let Some(other) = seen.insert(id, label.clone())
            && &other != label
        {
            bail!(
                InvalidData,
                "the works {other} and {label} share one identity"
            );
        }
        let Some(manifest) = manifest(label, data, options) else {
            bail!(
                InvalidData,
                "the work {label} carries a manifest with an interior NUL"
            );
        };
        built.push(Work {
            alloc: *alloc,
            dealloc: *dealloc,
            drop: *drop,
            id,
            manifest,
            poll: *poll,
            start: *start,
        });
    }
    let table = Table {
        heap_alloc,
        heap_dealloc,
        works: built,
    };

    let count = index_of.len();
    let Ok(count) = u32::try_from(count) else {
        bail!(
            OutOfMemory,
            "an image carries more records than a table counts"
        );
    };
    match closed(table, count) {
        Err(error) => {
            bail!(InvalidData, "the lifecycle stops at closing: {error}")
        }
        Ok(section) => Ok(Some(section)),
    }
}

/// Answers the wire manifest one work publishes.
///
/// A work declares its manifest by placing the bytes in a data object named
/// after itself, which is the one place in an image those bytes stand under a
/// name. The frontend reads them rather than deriving anything, so what a host
/// reads out of the work table is what the guest wrote; a work that declares
/// zero such objects is identified by its own label instead, which is what a
/// work silent about itself publishes.
///
/// Answers `None` for a manifest carrying a NUL of its own, so a manifest
/// keeps its whole length.
fn manifest(
    label: &str,
    data: &[Data],
    options: &LlvmFrontendOptions,
) -> Option<Vec<u8>> {
    let declared =
        format!("{}{label}{}", options.guest_prefix, consts::MANIFEST_KIND);
    let bytes = match data.iter().find(|held| held.name == declared) {
        Some(held) => held.bytes.clone(),
        None => label.as_bytes().to_vec(),
    };
    terminated(bytes)
}
