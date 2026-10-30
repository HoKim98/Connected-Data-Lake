// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Allocation, Arc, Box, Decision, KernelFunction, MapInfo, Number,
    ProgramBtf, State, Value, Vec, btf, irq, memory, reject, unsupported,
    visit_values,
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};

pub(super) struct Callback {
    pub entry: usize,
    pub arguments: [Value; 2],
}

pub(super) fn location(
    state: &State,
    pointer: Value,
    maps: &[MapInfo],
) -> Result<(irq::LockOwner, usize, u64, Vec<btf::MapField>), Box<Decision>> {
    let pc = state.pc;
    if let Some((map, fixed, offset)) = pointer.map_address() {
        let address = offset
            .displaced(fixed)
            .exact()
            .ok_or_else(|| reject(pc, "managed object variable offset"))?;
        return Ok((
            irq::LockOwner::Map(map),
            pointer.map_identity().unwrap(),
            address,
            btf::map_fields(&maps[map])?,
        ));
    }
    let Value::Memory(region) = pointer else {
        return Err(reject(pc, "managed object pointer argument"));
    };
    let local = region
        .local_type
        .ok_or_else(|| reject(pc, "managed object local type"))?;
    let type_id = local.id;
    if local.per_cpu
        || region.bounds.nullable
        || !region
            .reference
            .is_some_and(|reference| state.references.contains(&reference))
    {
        return Err(reject(pc, "managed object owning argument"));
    }
    let address = region
        .bounds
        .offset
        .displaced(region.bounds.fixed)
        .exact()
        .ok_or_else(|| reject(pc, "managed object variable offset"))?;
    let layout = state
        .object_layouts
        .get(&type_id)
        .ok_or_else(|| reject(pc, "managed object layout"))?;
    Ok((
        irq::LockOwner::Allocated,
        region.bounds.identity,
        address,
        layout.fields.clone(),
    ))
}

pub(super) fn expire_borrows(state: &mut State, privileged: bool) {
    visit_values(state, |value| {
        if matches!(*value, Value::Memory(region) if region.local_type.is_some_and(|local| local.non_owning))
        {
            *value = if privileged {
                Value::Scalar(None)
            } else {
                Value::Unset
            };
        }
    });
}

pub(super) fn result_region(
    state: &mut State,
    btf: ProgramBtf<'_>,
    type_id: u32,
    offset: u32,
    identity: usize,
    nullable: bool,
    owning: bool,
) -> Result<Value, Box<Decision>> {
    let layout = if let Some(layout) = state.object_layouts.get(&type_id) {
        layout.clone()
    } else {
        let layout = Arc::new(btf.allocation_layout(type_id)?);
        state.object_layouts.insert(type_id, layout.clone());
        layout
    };
    if owning {
        state.references.insert(identity);
    }
    Ok(Value::Memory(memory::Region {
        bounds: Allocation {
            identity,
            nullable,
            size: layout.size,
            fixed: i64::from(offset),
            offset: Number::constant(0),
        },
        read_only: false,
        untrusted: false,
        rcu: false,
        fixed_only: false,
        reference: owning.then_some(identity),
        dynptr: None,
        local_type: Some(memory::LocalType {
            id: type_id,
            per_cpu: false,
            rcu: !owning
                && layout
                    .fields
                    .iter()
                    .any(|field| field.opaque == Some(btf::Opaque::Refcount)),
            non_owning: !owning,
        }),
    }))
}

pub(super) fn call(
    state: &mut State,
    name: &[u8],
    function: &KernelFunction,
    maps: &[MapInfo],
    program_btf: Option<ProgramBtf<'_>>,
    identity: usize,
    in_rcu: bool,
) -> Result<Option<Callback>, Box<Decision>> {
    let pc = state.pc;
    let tree = name.starts_with(b"bpf_rbtree_");
    let add = name == b"bpf_rbtree_add_impl";
    let remove = name == b"bpf_rbtree_remove";
    let adjacent = matches!(name, b"bpf_rbtree_left" | b"bpf_rbtree_right");
    let push = matches!(
        name,
        b"bpf_list_push_front_impl" | b"bpf_list_push_back_impl"
    ) || add;
    let pop =
        matches!(name, b"bpf_list_pop_front" | b"bpf_list_pop_back") || remove;
    let acquire = name == b"bpf_refcount_acquire_impl";
    let flags = if acquire {
        133
    } else if push {
        0
    } else if pop {
        5
    } else {
        4
    };
    if function.allowed.is_none() || function.flags != flags {
        return Err(unsupported(pc, "managed object registration effects"));
    }
    let btf =
        program_btf.ok_or_else(|| reject(pc, "managed object program BTF"))?;
    let mut callback = None;
    let returned = if acquire {
        let Value::Memory(region) = state.regs[1] else {
            return Err(reject(pc, "refcount object argument"));
        };
        let type_id = region
            .local_type
            .ok_or_else(|| reject(pc, "refcount object local type"))?
            .id;
        if region.local_type.is_some_and(|local| local.per_cpu)
            || region.bounds.nullable
            || region.bounds.fixed != 0
            || region.bounds.offset.exact() != Some(0)
        {
            return Err(reject(pc, "refcount object base argument"));
        }
        let layout = state
            .object_layouts
            .get(&type_id)
            .ok_or_else(|| reject(pc, "refcount object layout"))?;
        if !layout
            .fields
            .iter()
            .any(|field| field.opaque == Some(btf::Opaque::Refcount))
        {
            return Err(reject(pc, "refcount object field"));
        }
        let owning = region
            .reference
            .is_some_and(|reference| state.references.contains(&reference));
        if !owning
            && (region.untrusted
                || !in_rcu
                || !region.local_type.is_some_and(|local| local.rcu))
        {
            return Err(reject(pc, "refcount borrowed object lifetime"));
        }
        result_region(
            state,
            btf,
            type_id,
            0,
            identity,
            region.local_type.unwrap().non_owning,
            true,
        )?
    } else {
        let (owner, allocation, address, fields) =
            location(state, state.regs[1], maps)?;
        let root_kind = if tree {
            btf::Opaque::TreeRoot
        } else {
            btf::Opaque::ListHead
        };
        let node_kind = if tree {
            btf::Opaque::TreeNode
        } else {
            btf::Opaque::ListNode
        };
        let graph = fields
            .iter()
            .find(|field| {
                field.offset.to_u64() == address
                    && field.opaque == Some(root_kind)
            })
            .and_then(|field| field.graph)
            .ok_or_else(|| reject(pc, "graph root field"))?;
        if !state
            .locks
            .iter()
            .any(|lock| lock.owner == owner && lock.identity == allocation)
        {
            return Err(reject(pc, "graph root allocation lock"));
        }
        if let irq::LockOwner::Map(map) = owner
            && maps[map].btf.as_deref() != Some(btf.bytes)
        {
            return Err(unsupported(
                pc,
                "graph root cross-object BTF identity",
            ));
        }
        if push || remove || adjacent {
            let Value::Memory(region) = state.regs[2] else {
                return Err(reject(pc, "graph node allocated argument"));
            };
            if region.bounds.nullable
                || region.local_type.map(|local| local.id)
                    != Some(graph.type_id)
                || region.untrusted
                || region.bounds.offset.displaced(region.bounds.fixed).exact()
                    != Some(u64::from(graph.node_offset))
            {
                return Err(reject(pc, "graph node type or offset"));
            }
            let layout = state
                .object_layouts
                .get(&graph.type_id)
                .ok_or_else(|| reject(pc, "graph node layout"))?;
            if !layout.fields.iter().any(|field| {
                field.offset == graph.node_offset.to_usize()
                    && field.opaque == Some(node_kind)
            }) {
                return Err(reject(pc, "graph node field"));
            }
            if (remove || adjacent)
                && state.frames.iter().any(|frame| frame.tree_callback)
            {
                return Err(reject(
                    pc,
                    "tree mutation or traversal in comparison callback",
                ));
            }
            if push {
                let rcu = layout
                    .fields
                    .iter()
                    .any(|field| field.opaque == Some(btf::Opaque::Refcount));
                if state.regs[if add { 5 } else { 4 }].number().is_none() {
                    return Err(reject(pc, "graph insertion offset scalar"));
                }
                let reference = region
                    .reference
                    .filter(|reference| state.references.remove(reference))
                    .ok_or_else(|| reject(pc, "graph node owning reference"))?;
                if add {
                    let Value::Function(entry) = state.regs[3] else {
                        return Err(reject(
                            pc,
                            "tree comparison callback argument",
                        ));
                    };
                    callback = Some(Callback {
                        entry,
                        arguments: [
                            result_region(
                                state,
                                btf,
                                graph.type_id,
                                graph.node_offset,
                                identity,
                                false,
                                false,
                            )?,
                            result_region(
                                state,
                                btf,
                                graph.type_id,
                                graph.node_offset,
                                identity | (1usize << (usize::BITS - 1)),
                                false,
                                false,
                            )?,
                        ],
                    });
                }
                visit_values(state, |value| {
                    if let Value::Memory(region) = value
                        && region.reference == Some(reference)
                    {
                        region.reference = None;
                        if let Some(local) = region.local_type.as_mut() {
                            local.non_owning = true;
                            local.rcu = rcu;
                        }
                    }
                });
            }
        }
        if push {
            Value::numeric(Number::unknown().narrow(), identity << 4)
        } else {
            result_region(
                state,
                btf,
                graph.type_id,
                graph.node_offset,
                identity,
                true,
                pop,
            )?
        }
    };
    state.regs[..6].fill(Value::Unset);
    state.regs[0] = returned;
    Ok(callback)
}
