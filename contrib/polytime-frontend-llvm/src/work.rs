//! The lifecycle table a guest is driven through.
//!
//! An image that decodes and links still exposes nothing to call: the runtime
//! reaches a guest through works, and a work is five records (allocate, start,
//! poll, drop, deallocate) named by one identity. The `#[export]` macro
//! emits those five as ordinary symbols under one prefix, so this reads the
//! prefix back out of the record names and rebuilds the table from them.
//! Nothing here invents an index; every one is a record the image
//! defines.

use std::collections::{BTreeMap, HashMap};

use ::polyasm_format::{
    Section,
    executable::{AbiParam, Data, Extension, Purpose, ScalarType},
    work::{Role, Symbol, Table, Work, compiler_id, encode, verify_functions},
};
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::{consts, options::LlvmFrontendOptions};

/// Answers the suffix each of the five roles is named by.
///
/// The roles and their order are the table's, so they are read from the type
/// that defines the table rather than restated here, and a role added to the
/// format cannot be one this quietly stops looking for.
fn roles() -> [(Role, &'static str); 5] {
    Work::roles().map(|role| (role, Work::kind(role)))
}

/// One record's place in the ABI the lifecycle is verified against.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Contract {
    /// Answers a state pointer for a state size.
    Alloc,
    /// Answers a poll outcome for a state pointer.
    Advance,
    /// Answers nothing for a state pointer.
    Release,
    /// Answers a pointer for a size and an alignment.
    HeapAlloc,
    /// Answers nothing for a pointer, a size and an alignment.
    HeapDealloc,
}

impl Contract {
    /// Answers the exact signature the linker checks this record against.
    pub fn signature(self) -> (Vec<AbiParam>, Vec<AbiParam>) {
        self.signature_at(::polyasm_format::syscall::PointerWidth::Bits32)
    }

    /// Builds the lifecycle ABI at the module's declared address width.
    pub fn signature_at(
        self,
        width: ::polyasm_format::syscall::PointerWidth,
    ) -> (Vec<AbiParam>, Vec<AbiParam>) {
        let word = width.address();
        let outcome = AbiParam {
            extension: Extension::Unsigned,
            purpose: Purpose::Normal,
            struct_size: None,
            ty: ScalarType::I8,
        };
        match self {
            Self::Alloc => (vec![word], vec![word]),
            Self::Advance => (vec![word], vec![outcome]),
            Self::Release => (vec![word], Vec::new()),
            Self::HeapAlloc => (vec![word, word], vec![word]),
            Self::HeapDealloc => (vec![word, word, word], Vec::new()),
        }
    }
}

/// Answers the contract one record name is held to, when it is held to one.
///
/// A record the lifecycle names is called by the runtime rather than by the
/// guest, so its signature is the runtime's to decide and not something to be
/// read off the module. Every other record keeps the signature its own body
/// declares.
pub fn contract(name: &str, options: &LlvmFrontendOptions) -> Option<Contract> {
    if name == options.heap_alloc {
        return Some(Contract::HeapAlloc);
    }
    if name == options.heap_dealloc {
        return Some(Contract::HeapDealloc);
    }
    let label = name.strip_prefix(options.guest_prefix.as_str())?;
    let (_, role) = label.rsplit_once("::")?;
    let (role, _) = roles().into_iter().find(|(_, held)| *held == role)?;
    match role {
        Role::Alloc => Some(Contract::Alloc),
        Role::Start | Role::Poll => Some(Contract::Advance),
        Role::Drop | Role::Dealloc => Some(Contract::Release),
    }
}

/// Builds the lifecycle section one image's records describe.
///
/// The table names its works in ascending identity, which is the order the
/// section is verified in and not the order the records are found in.
///
/// The image's data objects are read as well as its records, because a work
/// declares its manifest as one: the bytes a host reads to describe a work
/// stand in the image beside the work, and nothing else in the module says
/// what they are.
///
/// Answers `None` when the image names no guest heap or no complete work,
/// which is what a library of records is, short of a loadable guest.
pub fn section(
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
        let Some(label) = name.strip_prefix(options.guest_prefix.as_str())
        else {
            continue;
        };
        let Some((prefix, role)) = label.rsplit_once("::") else {
            continue;
        };
        let Some(slot) = roles().iter().position(|(_, held)| *held == role)
        else {
            continue;
        };
        let Some(held) = found
            .entry(prefix.into())
            .or_insert([None; 5])
            .get_mut(slot)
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
            bail!(Unsupported, "the work {label} names no namespace");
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
    built.sort_by_key(|work| work.id);
    let table = Table {
        heap_alloc,
        heap_dealloc,
        works: built,
    };

    let count = index_of.len();
    let Ok(count) = u32::try_from(count) else {
        bail!(
            OutOfMemory,
            "an image carries more records than a table can"
        );
    };
    if let Err(error) = verify_functions(&table, count) {
        bail!(InvalidData, "the lifecycle names no such record: {error}");
    }
    match encode(&table) {
        Err(error) => {
            bail!(InvalidData, "the lifecycle does not encode: {error}")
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
/// no such object is identified by its own label instead, which is what a work
/// with nothing to say about itself has always published.
///
/// Answers `None` for a manifest carrying a NUL of its own, so a manifest is
/// never truncated at one.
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

/// Answers the wire form of one manifest's bytes.
///
/// The wire form is NUL-terminated and carries no NUL of its own, and a
/// declaration arrives either with its terminator or without it, because a
/// guest writes the bytes a host reads and a C string is how a host reads
/// them. One trailing NUL is therefore the terminator and never payload, and
/// any other NUL is a manifest this cannot carry whole.
fn terminated(mut bytes: Vec<u8>) -> Option<Vec<u8>> {
    if bytes.last() == Some(&0) {
        bytes.pop();
    }
    if bytes.contains(&0) {
        return None;
    }
    if !bytes.is_empty() {
        bytes.push(0);
    }
    Some(bytes)
}
