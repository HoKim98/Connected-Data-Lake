// SPDX-License-Identifier: MIT

use super::{Allocation, Field, Layout, ObjectHeap};
use std::collections::{BTreeMap, BTreeSet};
use std::{string::String, vec, vec::Vec};

pub(super) struct PidNamespace {
    entries: BTreeMap<i32, u64>,
    global: bool,
}

impl ObjectHeap<'_> {
    /// # Safety
    /// The owner retains the aligned storage and its exclusive native
    /// invocation access for this heap's lifetime. Kernel loads and read
    /// helpers use this same storage for the logical address.
    pub unsafe fn bind_task(
        &mut self,
        address: u64,
        kind: u64,
        pointer: *mut u8,
        length: usize,
        refcount: usize,
        pid: usize,
    ) -> Result<(), String> {
        let layout = Layout::new(length, vec![Field::Refcount(refcount)])?;
        let end = address
            .checked_add(length as u64)
            .ok_or("task address extent")?;
        if address == 0
            || address % 8 != 0
            || pointer.is_null()
            || pointer as usize % 8 != 0
            || (pointer as usize).checked_add(length).is_none()
            || pid.checked_add(4).is_none_or(|end| end > length)
            || self.allocations.iter().any(|(&base, object)| {
                base < end
                    && address < base.saturating_add(object.layout.size as u64)
            })
        {
            return Err("task storage binding".into());
        }
        let object = Allocation {
            kind,
            layout,
            per_cpu_stride: None,
            _words: Vec::new(),
            pointer: pointer.cast(),
            retired: false,
        };
        let pid = i32::from_ne_bytes(
            object.bytes()[pid..pid + 4].try_into().unwrap(),
        );
        if pid < 0 || self.tasks.values().any(|&other| other == pid) {
            return Err("task PID identity".into());
        }
        self.tasks.insert(address, pid);
        self.allocations.insert(address, object);
        Ok(())
    }

    pub(super) fn task_acquire(&mut self, address: u64) -> Result<u64, String> {
        if !self.tasks.contains_key(&address) {
            return Err("task acquisition domain".into());
        }
        self.acquire(address)
    }

    pub(super) fn task_release(&mut self, address: u64) -> Result<u64, String> {
        if !self.tasks.contains_key(&address) {
            return Err("task release domain".into());
        }
        self.release(address)?;
        Ok(0)
    }

    pub(super) fn task_from_pid(&mut self, pid: i32) -> Result<u64, String> {
        if pid <= 0 {
            return Ok(0);
        }
        if self.pid_namespace.as_ref().is_some_and(|ns| ns.global) {
            return self.task_from_vpid(pid);
        }
        let address = self
            .tasks
            .iter()
            .find_map(|(&address, &known)| (pid == known).then_some(address))
            .ok_or("task PID lookup outside captured domain")?;
        self.task_acquire(address)
    }

    pub fn bind_pid_namespace(
        &mut self,
        entries: impl IntoIterator<Item = (i32, u64)>,
        global: bool,
    ) -> Result<(), String> {
        if self.pid_namespace.is_some() {
            return Err("task namespace already bound".into());
        }
        let mut pids = BTreeMap::new();
        let mut tasks = BTreeSet::new();
        for (pid, address) in entries {
            if pid <= 0
                || pids.insert(pid, address).is_some()
                || address != 0
                    && (!self.tasks.contains_key(&address)
                        || !tasks.insert(address)
                        || global && self.tasks[&address] != pid)
            {
                return Err("task namespace PID identity".into());
            }
        }
        self.pid_namespace = Some(PidNamespace {
            entries: pids,
            global,
        });
        Ok(())
    }

    pub(super) fn task_from_vpid(&mut self, pid: i32) -> Result<u64, String> {
        if pid <= 0 {
            return Ok(0);
        }
        let namespace = self
            .pid_namespace
            .as_ref()
            .ok_or("task namespace lookup domain")?;
        let address = namespace.entries.get(&pid).copied().unwrap_or(0);
        if address == 0 {
            return Ok(0);
        }
        self.task_acquire(address)
    }
}
