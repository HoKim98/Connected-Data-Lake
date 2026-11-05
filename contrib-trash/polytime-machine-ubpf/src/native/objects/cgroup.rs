// SPDX-License-Identifier: MIT

use super::{Allocation, Layout, ObjectHeap};
use std::{string::String, vec::Vec};

#[derive(Copy, Clone)]
pub enum CgroupCounter {
    Permanent,
    PerCpu(*mut u64),
    Atomic(*mut u64),
}

pub(super) struct Cgroup {
    counter: CgroupCounter,
    ancestors: Vec<u64>,
    id: Option<u64>,
}

impl ObjectHeap<'_> {
    pub fn bind_task_cgroup(
        &mut self,
        task: u64,
        group: u64,
    ) -> Result<(), String> {
        if !self.tasks.contains_key(&task)
            || !self.cgroups.contains_key(&group)
            || self
                .task_cgroups
                .get(&task)
                .is_some_and(|&known| known != group)
        {
            return Err("task cgroup binding domain".into());
        }
        self.task_cgroups.insert(task, group);
        Ok(())
    }

    pub(super) fn task_under_cgroup(
        &self,
        task: u64,
        ancestor: u64,
    ) -> Result<u64, String> {
        let group = self.task_cgroups.get(&task).ok_or("task cgroup domain")?;
        if !self.cgroups.contains_key(&ancestor) {
            return Err("task cgroup ancestor domain".into());
        }
        Ok(u64::from(self.cgroups[group].ancestors.contains(&ancestor)))
    }

    /// # Safety
    /// The owner retains exclusive invocation access to the aligned object and
    /// counter storage throughout this heap's lifetime. Kernel reads bind the
    /// logical addresses to that same storage. The supplied hierarchy and ID
    /// visibility describe the captured kernel object.
    pub unsafe fn bind_cgroup(
        &mut self,
        address: u64,
        kind: u64,
        pointer: *mut u8,
        length: usize,
        counter: CgroupCounter,
        ancestors: Vec<u64>,
        id: Option<u64>,
    ) -> Result<(), String> {
        let layout = Layout::new(length, Vec::new())?;
        let end = address
            .checked_add(length as u64)
            .ok_or("cgroup address extent")?;
        if address == 0
            || address % 8 != 0
            || pointer.is_null()
            || pointer as usize % 8 != 0
            || (pointer as usize).checked_add(length).is_none()
            || ancestors.last() != Some(&address)
            || ancestors.iter().any(|&ancestor| ancestor == 0)
            || self.allocations.iter().any(|(&base, object)| {
                base < end
                    && address < base.saturating_add(object.layout.size as u64)
            })
            || id.is_some_and(|id| {
                self.cgroups.values().any(|group| group.id == Some(id))
            })
        {
            return Err("cgroup storage and hierarchy binding".into());
        }
        if let CgroupCounter::Atomic(counter) | CgroupCounter::PerCpu(counter) =
            counter
        {
            if counter.is_null() || counter as usize % 8 != 0 {
                return Err("cgroup counter storage".into());
            }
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
        self.cgroups.insert(
            address,
            Cgroup {
                counter,
                ancestors,
                id,
            },
        );
        Ok(())
    }

    pub(super) fn cgroup_acquire(
        &mut self,
        address: u64,
    ) -> Result<u64, String> {
        let group = self
            .cgroups
            .get(&address)
            .ok_or("cgroup acquisition domain")?;
        if self.allocations[&address].retired {
            return Ok(0);
        }
        match group.counter {
            CgroupCounter::Permanent => {}
            CgroupCounter::PerCpu(pointer) => {
                // SAFETY: bind_cgroup retains exclusive access to this counter.
                unsafe { *pointer = (*pointer).wrapping_add(1) };
            }
            CgroupCounter::Atomic(pointer) => {
                // SAFETY: The synchronous invocation owns the counter storage.
                let count = unsafe { *pointer };
                if count == 0 {
                    return Ok(0);
                }
                unsafe { *pointer = count.wrapping_add(1) };
            }
        }
        Ok(address)
    }

    pub(super) fn cgroup_release(
        &mut self,
        address: u64,
    ) -> Result<u64, String> {
        let group =
            self.cgroups.get(&address).ok_or("cgroup release domain")?;
        if self.allocations[&address].retired {
            return Err("cgroup released object".into());
        }
        match group.counter {
            CgroupCounter::Permanent => {}
            CgroupCounter::PerCpu(pointer) => {
                // SAFETY: bind_cgroup retains exclusive access to this counter.
                unsafe { *pointer = (*pointer).wrapping_sub(1) };
            }
            CgroupCounter::Atomic(pointer) => {
                // SAFETY: The synchronous invocation owns the counter storage.
                let count = unsafe { *pointer };
                if count == 0 {
                    return Err("cgroup reference underflow".into());
                }
                let next = count.wrapping_sub(1);
                unsafe { *pointer = next };
                if next == 0 {
                    self.allocations.get_mut(&address).unwrap().retired = true;
                }
            }
        }
        Ok(0)
    }

    pub(super) fn cgroup_ancestor(
        &mut self,
        address: u64,
        level: i32,
    ) -> Result<u64, String> {
        let group =
            self.cgroups.get(&address).ok_or("cgroup ancestor domain")?;
        let Some(&ancestor) = usize::try_from(level)
            .ok()
            .and_then(|level| group.ancestors.get(level))
        else {
            return Ok(0);
        };
        self.cgroup_acquire(ancestor)
    }

    pub(super) fn cgroup_from_id(&mut self, id: u64) -> Result<u64, String> {
        // kernfs allocates the low ID through the positive signed-int IDR
        // range.
        if id as u32 == 0 || id as u32 > i32::MAX as u32 {
            return Ok(0);
        }
        let address = self
            .cgroups
            .iter()
            .find_map(|(&address, group)| {
                (group.id == Some(id)).then_some(address)
            })
            .ok_or("cgroup ID outside captured domain")?;
        self.cgroup_acquire(address)
    }
}
