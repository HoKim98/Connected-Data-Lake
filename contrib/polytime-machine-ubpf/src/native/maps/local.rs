// SPDX-License-Identifier: MIT

use super::{
    BTreeMap, MapEntry, MapInvocation, MapKind, MapTable, String, Vec,
};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum LocalKind {
    Socket,
    Inode,
    Task,
    Cgroup,
}

pub(super) struct LocalMap {
    kind: LocalKind,
    owners: BTreeMap<u64, bool>,
    retired: Vec<usize>,
}

impl MapTable {
    pub fn enable_local_storage(
        &mut self,
        handle: u64,
        kind: LocalKind,
        owners: BTreeMap<u64, bool>,
        slots: Vec<usize>,
    ) -> Result<(), String> {
        let map = self
            .maps
            .iter()
            .find(|map| map.handle == handle)
            .ok_or("local storage handle")?;
        if map.key_size != 8
            || owners.is_empty() && !slots.is_empty()
            || owners.contains_key(&0)
            || self.local.contains_key(&handle)
            || map.entries.iter().any(|entry| {
                !owners.contains_key(&u64::from_ne_bytes(
                    entry.key[..].try_into().unwrap(),
                ))
            })
        {
            return Err("local storage owner domain".into());
        }
        if !owners.is_empty() {
            self.enable_mutations(
                handle,
                MapKind::Hash {
                    preallocated: false,
                },
                owners.len(),
                slots,
            )?;
        }
        self.local.insert(
            handle,
            LocalMap {
                kind,
                owners,
                retired: Vec::new(),
            },
        );
        Ok(())
    }
}

pub(super) unsafe fn invoke(
    invocation: &mut MapInvocation<'_>,
    ordinal: u32,
    args: &[u64],
    status: *mut u32,
) -> Result<u64, ()> {
    let (kind, get) = match ordinal {
        107 | 108 => (LocalKind::Socket, ordinal == 107),
        145 | 146 => (LocalKind::Inode, ordinal == 145),
        156 | 157 => (LocalKind::Task, ordinal == 156),
        210 | 211 => (LocalKind::Cgroup, ordinal == 210),
        _ => return Err(()),
    };
    let local = invocation.table.local.get(&args[0]).ok_or(())?;
    if local.kind != kind {
        return Err(());
    }
    if args[1] == 0 {
        return Ok(if get { 0 } else { (-22i64) as u64 });
    }
    if get && args[3] & !1 != 0 {
        return Ok(0);
    }
    let live = *local.owners.get(&args[1]).ok_or(())?;
    let map = invocation
        .table
        .maps
        .iter_mut()
        .find(|map| map.handle == args[0])
        .ok_or(())?;
    let key = args[1].to_ne_bytes();
    let index = map.entries.iter().position(|entry| entry.key == key);
    if get && let Some(index) = index {
        return Ok(unsafe {
            invocation.memory.add(map.entries[index].value_offset)
        } as u64);
    }
    let mutation = invocation.table.mutations.get_mut(&args[0]).ok_or(())?;
    if !get {
        let Some(index) = index else {
            return Ok((-2i64) as u64);
        };
        let offset = map.entries[index].value_offset;
        map.entries.swap_remove(index);
        invocation
            .table
            .local
            .get_mut(&args[0])
            .ok_or(())?
            .retired
            .push(offset);
        return Ok(0);
    }
    if args[3] == 0 || !live {
        return Ok(0);
    }
    let source = if args[2] == 0 {
        None
    } else {
        Some(
            super::super::stack_memory_address(
                invocation.stack,
                invocation.stack_length,
                invocation.stack_top,
                args[2],
                map.value_size,
            )
            .or_else(|| {
                [
                    (invocation.memory, invocation.length),
                    (invocation.stack, invocation.stack_length),
                ]
                .into_iter()
                .find_map(|(base, length)| {
                    let offset = usize::try_from(args[2])
                        .ok()?
                        .checked_sub(base as usize)?;
                    (offset.checked_add(map.value_size)? <= length)
                        .then(|| unsafe { base.add(offset) })
                })
            })
            .ok_or(())?,
        )
    };
    let Some(offset) = mutation.free.pop() else {
        return Ok(0);
    };
    let destination = unsafe { invocation.memory.add(offset) };
    if let Some(source) = source {
        unsafe { core::ptr::copy(source, destination, map.value_size) };
    } else {
        unsafe { core::ptr::write_bytes(destination, 0, map.value_size) };
    }
    let helper = invocation.helper.ok_or(())?;
    unsafe {
        helper(
            invocation.helper_owner,
            super::super::objects::INIT_SLOT,
            [destination as u64, 0, 0, 0, 0].as_ptr(),
            status,
        )
    };
    if unsafe { *status } != 0 {
        return Err(());
    }
    map.entries.push(MapEntry {
        key: key.to_vec(),
        value_offset: offset,
    });
    Ok(destination as u64)
}

pub(super) unsafe fn finish(
    invocation: &mut MapInvocation<'_>,
) -> Result<(), String> {
    for (&handle, local) in &mut invocation.table.local {
        if local.retired.is_empty() {
            continue;
        }
        let helper = invocation
            .helper
            .ok_or("local storage release dispatcher")?;
        let mutation = invocation
            .table
            .mutations
            .get_mut(&handle)
            .ok_or("local storage release pool")?;
        let size = invocation
            .table
            .maps
            .iter()
            .find(|map| map.handle == handle)
            .ok_or("local storage release map")?
            .value_size;
        if local.retired.iter().any(|offset| {
            offset
                .checked_add(size)
                .is_none_or(|end| end > invocation.length)
        }) {
            return Err("local storage release extent".into());
        }
        for offset in local.retired.drain(..) {
            let address = unsafe { invocation.memory.add(offset) } as u64;
            let mut status = 0;
            unsafe {
                helper(
                    invocation.helper_owner,
                    super::super::objects::CLEAR_SLOT,
                    [address, 0, 0, 0, 0].as_ptr(),
                    &mut status,
                )
            };
            if status != 0 {
                return Err("local storage owned release".into());
            }
            mutation.free.push(offset);
        }
    }
    Ok(())
}
