//! The lifecycle records a `POBJ` object carries.

use alloc::{string::String, vec::Vec};

use super::io::{Reader, Writer};
use crate::object::work::{Fragment, WorkRecord};

pub(super) fn encode_work(
    writer: &mut Writer,
    fragment: Option<&Fragment>,
) -> Result<(), String> {
    writer.byte(u8::from(fragment.is_some()));
    let Some(fragment) = fragment else {
        return Ok(());
    };
    writer.string(&fragment.heap_alloc)?;
    writer.string(&fragment.heap_dealloc)?;
    writer.count(fragment.works.len())?;
    for work in &fragment.works {
        writer.u32(work.id);
        writer.string(&work.alloc)?;
        writer.string(&work.start)?;
        writer.string(&work.poll)?;
        writer.string(&work.drop)?;
        writer.string(&work.dealloc)?;
        writer.blob(&work.manifest)?;
    }
    Ok(())
}

pub(super) fn decode_work(
    reader: &mut Reader<'_>,
) -> Result<Option<Fragment>, String> {
    if !reader.boolean()? {
        return Ok(None);
    }
    let heap_alloc = reader.string()?;
    let heap_dealloc = reader.string()?;
    let mut works = Vec::new();
    for _ in 0..reader.count()? {
        works.push(WorkRecord {
            id: reader.u32()?,
            alloc: reader.string()?,
            start: reader.string()?,
            poll: reader.string()?,
            drop: reader.string()?,
            dealloc: reader.string()?,
            manifest: reader.blob()?,
        });
    }
    Ok(Some(Fragment {
        heap_alloc,
        heap_dealloc,
        works,
    }))
}
