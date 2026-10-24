// SPDX-License-Identifier: MIT

use super::{
    Allocation, Field, Layout, ObjectHeap, REFERENCE_CALL_BASE,
    REFERENCE_CALL_END,
};
use std::{string::String, vec, vec::Vec};

#[derive(Clone, Copy)]
pub enum ReferenceCall {
    Acquire(u64),
    Release,
    Borrow,
    Create {
        kind: u64,
        error_argument: Option<usize>,
    },
    Retire {
        kind: u64,
    },
}

impl ObjectHeap<'_> {
    pub fn bind_allocation(
        &mut self,
        kind: u64,
        layout: Layout,
    ) -> Result<(), String> {
        if kind == 0
            || kind & super::PER_CPU_KIND != 0
            || self.allocation_layouts.contains_key(&kind)
            || self.allocations.values().any(|object| object.kind == kind)
        {
            return Err("allocation layout binding".into());
        }
        self.allocation_layouts.insert(kind, layout);
        Ok(())
    }

    /// # Safety
    /// The caller retains exclusive access to this aligned stable object and
    /// maps its logical address to the same storage for native loads.
    pub unsafe fn bind_reference(
        &mut self,
        address: u64,
        kind: u64,
        pointer: *mut u8,
        length: usize,
        counter: usize,
    ) -> Result<(), String> {
        let layout = Layout::new(length, vec![Field::Refcount(counter)])?;
        let end = address
            .checked_add(length as u64)
            .ok_or("reference extent")?;
        if address == 0
            || address % 8 != 0
            || pointer.is_null()
            || pointer as usize % 8 != 0
            || (pointer as usize).checked_add(length).is_none()
            || self.allocations.iter().any(|(&base, object)| {
                base < end
                    && address < base.saturating_add(object.layout.size as u64)
            })
        {
            return Err("reference storage binding".into());
        }
        self.allocations.insert(
            address,
            Allocation {
                kind,
                layout,
                per_cpu_stride: None,
                _words: Vec::new(),
                pointer: pointer.cast(),
                retired: false,
            },
        );
        self.references.insert(address, counter);
        Ok(())
    }

    pub fn bind_reference_call(
        &mut self,
        ordinal: u32,
        call: ReferenceCall,
    ) -> Result<(), String> {
        if !(REFERENCE_CALL_BASE..=REFERENCE_CALL_END).contains(&ordinal)
            || self.reference_calls.contains_key(&ordinal)
            || matches!(call, ReferenceCall::Acquire(address) if !self.references.contains_key(&address))
            || matches!(call, ReferenceCall::Create { kind, error_argument } if !self.allocation_layouts.contains_key(&kind) || error_argument.is_some_and(|index| index >= 5))
            || matches!(call, ReferenceCall::Retire { kind } if !self.allocation_layouts.contains_key(&kind))
        {
            return Err("reference function binding".into());
        }
        self.reference_calls.insert(ordinal, call);
        Ok(())
    }

    pub(super) fn reference_count(
        &mut self,
        address: u64,
        increment: bool,
    ) -> Result<u64, String> {
        let offset = *self
            .references
            .get(&address)
            .ok_or("reference function object")?;
        let object = self
            .allocations
            .get_mut(&address)
            .ok_or("reference storage")?;
        let count = i32::from_ne_bytes(
            object.bytes()[offset..offset + 4].try_into().unwrap(),
        );
        // Stable references use refcount_inc/refcount_dec; reaching zero or
        // overflowing saturates the counter and preserves the object's
        // lifetime.
        let next = if increment {
            if count <= 0 || count == i32::MAX {
                i32::MIN / 2
            } else {
                count + 1
            }
        } else if count <= 1 {
            i32::MIN / 2
        } else {
            count - 1
        };
        object.bytes_mut()[offset..offset + 4]
            .copy_from_slice(&next.to_ne_bytes());
        Ok(address)
    }

    pub(super) fn reference_call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
    ) -> Result<(u64, Option<(u64, i32)>), String> {
        let argument = arguments[0];
        let value = match *self
            .reference_calls
            .get(&ordinal)
            .ok_or("reference function ordinal")?
        {
            ReferenceCall::Acquire(address) => {
                self.reference_count(address, true)
            }
            ReferenceCall::Release => {
                self.reference_count(argument, false)?;
                Ok(0)
            }
            ReferenceCall::Borrow => {
                if !self.references.contains_key(&argument) {
                    return Err("reference borrow domain".into());
                }
                Ok(0)
            }
            ReferenceCall::Create {
                kind,
                error_argument,
            } => {
                let address = self.allocate(kind)?;
                return Ok((
                    address,
                    if address == 0 {
                        error_argument
                            .map(|index| (arguments[index], -libc::ENOMEM))
                    } else {
                        None
                    },
                ));
            }
            ReferenceCall::Retire { kind } => {
                if argument == 0 {
                    Ok(0)
                } else {
                    if self
                        .allocations
                        .get(&argument)
                        .is_none_or(|object| object.kind != kind)
                    {
                        return Err("allocated reference release kind".into());
                    }
                    self.drop_kind(argument, false)
                }
            }
        }?;
        Ok((value, None))
    }
}
