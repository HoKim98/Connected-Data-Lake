// SPDX-License-Identifier: MIT

use super::NativeHelper;
use core::{
    ffi::c_void,
    sync::atomic::{AtomicU64, Ordering},
};
use std::{collections::BTreeMap, string::String, vec, vec::Vec};
mod cgroup;
mod crypto;
mod graph;
mod reference;
mod task;
mod timer;
pub use cgroup::CgroupCounter;
pub use crypto::{
    CRYPTO_ACQUIRE, CRYPTO_CREATE, CRYPTO_DECRYPT, CRYPTO_ENCRYPT,
    CRYPTO_RELEASE,
};
pub use reference::ReferenceCall;
pub use timer::{
    TIMER_ARGUMENT, TIMER_CANCEL_ASYNC, TIMER_INTERRUPT, TIMER_KEY,
    TIMER_RETURN, TimerEnvironment, TimerInput, TimerInvocation, TimerProgram,
};

pub const NEW: u32 = 0x8000_0300;
pub const DROP: u32 = 0x8000_0301;
pub const ACQUIRE: u32 = 0x8000_0302;
pub const NEW_PER_CPU: u32 = 0x8000_0303;
pub const DROP_PER_CPU: u32 = 0x8000_0304;
pub const RCU_LOCK: u32 = 0x8000_0305;
pub const RCU_UNLOCK: u32 = 0x8000_0306;
pub const CLEAR_SLOT: u32 = 0x8000_0307;
pub const INIT_SLOT: u32 = 0x8000_0308;
pub const COPY_SLOT: u32 = 0x8000_0309;
pub const ZERO_SLOT: u32 = 0x8000_030a;
pub const UPDATE_SLOT: u32 = 0x8000_030b;
pub const PER_CPU_KIND: u64 = 1 << 63;
pub const TREE_ADD: u32 = 0x8000_0310;
pub const TREE_STEP: u32 = 0x8000_0311;
pub const TREE_REMOVE: u32 = 0x8000_0312;
pub const TREE_FIRST: u32 = 0x8000_0313;
pub const TREE_ROOT: u32 = 0x8000_0314;
pub const TREE_LEFT: u32 = 0x8000_0315;
pub const TREE_RIGHT: u32 = 0x8000_0316;
pub const LIST_PUSH_FRONT: u32 = 0x8000_0320;
pub const LIST_PUSH_BACK: u32 = 0x8000_0321;
pub const LIST_POP_FRONT: u32 = 0x8000_0322;
pub const LIST_POP_BACK: u32 = 0x8000_0323;
pub const LIST_FRONT: u32 = 0x8000_0324;
pub const LIST_BACK: u32 = 0x8000_0325;
pub const TASK_ACQUIRE: u32 = 0x8000_0330;
pub const TASK_RELEASE: u32 = 0x8000_0331;
pub const TASK_FROM_PID: u32 = 0x8000_0332;
pub const TASK_FROM_VPID: u32 = 0x8000_0333;
pub const CGROUP_ACQUIRE: u32 = 0x8000_0340;
pub const CGROUP_RELEASE: u32 = 0x8000_0341;
pub const CGROUP_ANCESTOR: u32 = 0x8000_0342;
pub const CGROUP_FROM_ID: u32 = 0x8000_0343;
pub const TASK_UNDER_CGROUP: u32 = 0x8000_0344;
pub const REFERENCE_CALL_BASE: u32 = 0x8000_0400;
pub const REFERENCE_CALL_END: u32 = 0x8000_04ff;

#[derive(Clone, Debug)]
pub enum Field {
    Owned {
        offset: usize,
        kind: u64,
    },
    Unowned(usize),
    Refcount(usize),
    TreeNode(usize),
    ListNode(usize),
    Lock(usize),
    Timer(usize),
    Root {
        offset: usize,
        kind: u64,
        node_offset: usize,
        tree: bool,
    },
}

impl Field {
    fn extent(&self) -> (usize, usize) {
        match *self {
            Self::Owned { offset, .. } | Self::Unowned(offset) => (offset, 8),
            Self::Refcount(offset) | Self::Lock(offset) => (offset, 4),
            Self::TreeNode(offset) => (offset, 32),
            Self::ListNode(offset) => (offset, 24),
            Self::Root { offset, .. } => (offset, 16),
            Self::Timer(offset) => (offset, 16),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Layout {
    size: usize,
    fields: Vec<Field>,
}

impl Layout {
    pub fn new(size: usize, mut fields: Vec<Field>) -> Result<Self, String> {
        if size == 0 || size > isize::MAX as usize - 7 {
            return Err("object storage extent".into());
        }
        fields.sort_by_key(|field| field.extent().0);
        let mut end = 0;
        let mut refcounts = 0;
        for field in &fields {
            let (offset, width) = field.extent();
            if offset < end
                || offset % width.min(8) != 0
                || offset.checked_add(width).is_none_or(|end| end > size)
            {
                return Err("object field extent and alignment".into());
            }
            end = offset + width;
            refcounts += usize::from(matches!(field, Field::Refcount(_)));
        }
        if refcounts > 1 {
            return Err("object refcount cardinality".into());
        }
        Ok(Self { size, fields })
    }
}

struct Allocation {
    kind: u64,
    layout: Layout,
    per_cpu_stride: Option<usize>,
    _words: Vec<u64>,
    pointer: *mut u64,
    retired: bool,
}

impl Allocation {
    fn bytes(&self) -> &[u8] {
        unsafe {
            core::slice::from_raw_parts(
                self.pointer
                    .add(usize::from(self.per_cpu_stride.is_some()))
                    .cast(),
                self.layout.size,
            )
        }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        unsafe {
            core::slice::from_raw_parts_mut(
                self.pointer
                    .add(usize::from(self.per_cpu_stride.is_some()))
                    .cast(),
                self.layout.size,
            )
        }
    }

    fn initialize(&mut self) {
        let address = self.pointer as u64;
        for field in self.layout.fields.clone() {
            let (offset, size) = field.extent();
            self.bytes_mut()[offset..offset + size].fill(0);
            match field {
                Field::Refcount(_) => self.bytes_mut()[offset..offset + 4]
                    .copy_from_slice(&1u32.to_ne_bytes()),
                Field::TreeNode(_) => self.bytes_mut()[offset..offset + 8]
                    .copy_from_slice(&(address + offset as u64).to_ne_bytes()),
                Field::ListNode(_) | Field::Root { tree: false, .. } => {
                    self.bytes_mut()[offset..offset + 8].copy_from_slice(
                        &(address + offset as u64).to_ne_bytes(),
                    );
                    self.bytes_mut()[offset + 8..offset + 16].copy_from_slice(
                        &(address + offset as u64).to_ne_bytes(),
                    );
                }
                _ => {}
            }
        }
    }

    fn refcount(&self) -> Option<usize> {
        self.layout.fields.iter().find_map(|field| match field {
            Field::Refcount(offset) => Some(*offset),
            _ => None,
        })
    }
}

pub struct ObjectHeap<'a> {
    resolve: &'a dyn Fn(u64) -> Result<Layout, String>,
    allocations: BTreeMap<u64, Allocation>,
    tasks: BTreeMap<u64, i32>,
    pid_namespace: Option<task::PidNamespace>,
    cgroups: BTreeMap<u64, cgroup::Cgroup>,
    task_cgroups: BTreeMap<u64, u64>,
    references: BTreeMap<u64, usize>,
    reference_calls: BTreeMap<u32, ReferenceCall>,
    allocation_layouts: BTreeMap<u64, Layout>,
    crypto_kind: Option<u64>,
    crypto_state_offset: Option<usize>,
    crypto: BTreeMap<u64, crypto::Cipher>,
    bindings: BTreeMap<u64, Layout>,
    limit: usize,
    used: usize,
    error: Option<String>,
    region: Option<*mut u8>,
    insertion: Option<graph::Insertion>,
    locked: Option<u64>,
    per_cpu: Option<(u32, Option<u32>)>,
    rcu: bool,
    timers: timer::Timers,
}

impl<'a> ObjectHeap<'a> {
    pub fn new(
        resolve: &'a dyn Fn(u64) -> Result<Layout, String>,
        limit: usize,
    ) -> Self {
        Self {
            resolve,
            allocations: BTreeMap::new(),
            tasks: BTreeMap::new(),
            pid_namespace: None,
            cgroups: BTreeMap::new(),
            task_cgroups: BTreeMap::new(),
            references: BTreeMap::new(),
            reference_calls: BTreeMap::new(),
            allocation_layouts: BTreeMap::new(),
            crypto_kind: None,
            crypto_state_offset: None,
            crypto: BTreeMap::new(),
            bindings: BTreeMap::new(),
            limit,
            used: 0,
            error: None,
            region: None,
            insertion: None,
            locked: None,
            per_cpu: None,
            rcu: false,
            timers: timer::Timers::default(),
        }
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// # Safety
    /// The aligned region stays exclusively owned by this heap and its native
    /// invocation for the heap's lifetime. The owner includes it in the native
    /// image's memory domain and retains its allocation address.
    pub unsafe fn with_region(
        resolve: &'a dyn Fn(u64) -> Result<Layout, String>,
        region: *mut u8,
        length: usize,
    ) -> Result<Self, String> {
        if region.is_null()
            || region as usize % 8 != 0
            || (region as usize).checked_add(length).is_none()
            || length > isize::MAX as usize
        {
            return Err("owned arena extent and alignment".into());
        }
        let mut heap = Self::new(resolve, length);
        heap.region = Some(region);
        Ok(heap)
    }

    pub fn set_per_cpu(
        &mut self,
        count: u32,
        current: Option<u32>,
    ) -> Result<(), String> {
        if count == 0
            || count > 4096
            || current.is_some_and(|cpu| cpu >= count)
            || !self.allocations.is_empty()
        {
            return Err("per-CPU allocation domain".into());
        }
        self.per_cpu = Some((count, current));
        Ok(())
    }

    pub fn allocate(&mut self, kind: u64) -> Result<u64, String> {
        let mut layout =
            if let Some(layout) = self.allocation_layouts.get(&kind) {
                layout.clone()
            } else {
                (self.resolve)(kind)?
            };
        let per_cpu_stride = if kind & PER_CPU_KIND != 0 {
            let (count, _) = self.per_cpu.ok_or("per-CPU allocation count")?;
            if !layout.fields.is_empty() || layout.size > 512 {
                return Err("per-CPU scalar object layout".into());
            }
            let stride = (layout.size + 7) & !7;
            layout.size = stride * count as usize;
            Some(stride)
        } else {
            None
        };
        let count =
            layout.size.div_ceil(8) + usize::from(per_cpu_stride.is_some());
        let bytes = count * 8;
        if self
            .used
            .checked_add(bytes)
            .is_none_or(|end| end > self.limit)
        {
            return Ok(0);
        }
        let mut words = Vec::new();
        let pointer = if let Some(region) = self.region {
            let pointer = unsafe { region.add(self.used) };
            unsafe { core::ptr::write_bytes(pointer, 0, bytes) };
            pointer.cast()
        } else {
            if words.try_reserve_exact(count).is_err() {
                return Ok(0);
            }
            words.resize(count, 0);
            words.as_mut_ptr()
        };
        let address = pointer as u64;
        let mut object = Allocation {
            kind,
            layout,
            per_cpu_stride,
            _words: words,
            pointer,
            retired: false,
        };
        if per_cpu_stride.is_some() {
            unsafe { *pointer = address + 8 };
        }
        object.initialize();
        self.allocations.insert(address, object);
        self.used += bytes;
        Ok(address)
    }

    pub fn import(&mut self, kind: u64, bytes: &[u8]) -> Result<u64, String> {
        let address = self.allocate(kind)?;
        let object = self
            .allocations
            .get_mut(&address)
            .ok_or("object import capacity")?;
        if bytes.len() != object.layout.size {
            return Err("object import extent".into());
        }
        object.bytes_mut().copy_from_slice(bytes);
        object.initialize();
        if let Some(offset) = object.refcount() {
            let count = u32::from_ne_bytes(
                bytes[offset..offset + 4].try_into().unwrap(),
            );
            if count == 0 {
                return Err("live object refcount".into());
            }
            object.bytes_mut()[offset..offset + 4]
                .copy_from_slice(&count.to_ne_bytes());
        }
        Ok(address)
    }

    pub fn bytes(&self, address: u64) -> Result<&[u8], String> {
        self.allocations
            .get(&address)
            .filter(|object| !object.retired)
            .map(Allocation::bytes)
            .ok_or_else(|| "live object address".into())
    }

    pub fn per_cpu_stride(&self, address: u64) -> Option<usize> {
        self.allocations
            .get(&address)
            .and_then(|object| object.per_cpu_stride)
    }

    fn per_cpu_pointer(
        &self,
        address: u64,
        cpu: Option<u32>,
    ) -> Result<u64, String> {
        let object = self
            .allocations
            .get(&address)
            .ok_or("per-CPU object address")?;
        let stride = object.per_cpu_stride.ok_or("per-CPU object type")?;
        let (count, current) =
            self.per_cpu.ok_or("per-CPU allocation domain")?;
        let cpu = cpu.or(current).ok_or("per-CPU current processor")?;
        if object.retired && !self.rcu {
            return Err("per-CPU object lifetime".into());
        }
        if cpu >= count {
            return Ok(0);
        }
        Ok(address + 8 + cpu as u64 * stride as u64)
    }

    fn drop_kind(
        &mut self,
        address: u64,
        per_cpu: bool,
    ) -> Result<u64, String> {
        let object = self
            .allocations
            .get(&address)
            .ok_or("owned release address")?;
        if object.per_cpu_stride.is_some() != per_cpu
            || self.tasks.contains_key(&address)
            || self.cgroups.contains_key(&address)
            || self.crypto.contains_key(&address)
            || self.references.contains_key(&address)
        {
            return Err("owned release allocation kind".into());
        }
        self.release(address)?;
        Ok(0)
    }

    fn rcu_section(&mut self, enter: bool) -> Result<u64, String> {
        if self.rcu == enter {
            return Err("RCU section pairing".into());
        }
        self.rcu = enter;
        Ok(0)
    }

    pub fn finish_invocation(&self) -> Result<(), String> {
        if self.rcu || self.locked.is_some() || self.insertion.is_some() {
            return Err("owned invocation active section".into());
        }
        Ok(())
    }

    fn reset_slot(
        &mut self,
        address: u64,
        release: bool,
    ) -> Result<u64, String> {
        let Some(layout) = self.bindings.get(&address).cloned() else {
            return Ok(0);
        };
        self.reset_fields(address, layout.fields, release)
    }

    fn slot_fields(
        &self,
        address: u64,
        length: usize,
    ) -> Result<Vec<Field>, String> {
        let end = address
            .checked_add(length as u64)
            .ok_or("map value extent")?;
        let (&base, layout) = self
            .bindings
            .range(..=address)
            .next_back()
            .filter(|(base, layout)| end <= **base + layout.size as u64)
            .ok_or("map value binding")?;
        let relative = (address - base) as usize;
        let mut result = Vec::new();
        for field in &layout.fields {
            let (offset, size) = field.extent();
            if offset + size <= relative || offset >= relative + length {
                continue;
            }
            if offset < relative || offset + size > relative + length {
                return Err("map value field boundary".into());
            }
            let offset = offset - relative;
            result.push(match *field {
                Field::Owned { kind, .. } => Field::Owned { offset, kind },
                Field::Unowned(_) => Field::Unowned(offset),
                Field::Refcount(_) => Field::Refcount(offset),
                Field::Lock(_) => Field::Lock(offset),
                Field::Timer(_) => Field::Timer(offset),
                Field::TreeNode(_) => Field::TreeNode(offset),
                Field::ListNode(_) => Field::ListNode(offset),
                Field::Root {
                    kind,
                    node_offset,
                    tree,
                    ..
                } => Field::Root {
                    offset,
                    kind,
                    node_offset,
                    tree,
                },
            });
        }
        Ok(result)
    }

    unsafe fn copy_slot(
        &mut self,
        address: u64,
        source: Option<*const u8>,
        length: usize,
        release: bool,
    ) -> Result<u64, String> {
        let fields = self.slot_fields(address, length)?;
        let mut start = 0;
        for field in &fields {
            let (offset, size) = field.extent();
            // SAFETY: The dispatcher bounds the source; the binding owns the
            // destination.
            unsafe {
                if let Some(source) = source {
                    core::ptr::copy(
                        source.add(start),
                        (address as *mut u8).add(start),
                        offset - start,
                    )
                } else {
                    core::ptr::write_bytes(
                        (address as *mut u8).add(start),
                        0,
                        offset - start,
                    )
                }
            };
            start = offset + size;
        }
        unsafe {
            if let Some(source) = source {
                core::ptr::copy(
                    source.add(start),
                    (address as *mut u8).add(start),
                    length - start,
                )
            } else {
                core::ptr::write_bytes(
                    (address as *mut u8).add(start),
                    0,
                    length - start,
                )
            }
        };
        if release {
            self.reset_fields(address, fields, true)
        } else {
            Ok(0)
        }
    }

    fn reset_fields(
        &mut self,
        address: u64,
        fields: Vec<Field>,
        release: bool,
    ) -> Result<u64, String> {
        for field in fields {
            let (offset, size) = field.extent();
            if release {
                match field {
                    Field::Owned { .. } => {
                        let pointer =
                            self.exchange(address + offset as u64, 0)?;
                        if pointer != 0 {
                            self.release(pointer)?;
                        }
                    }
                    Field::Root { tree, .. } => {
                        for pointer in
                            self.drain_graph(address + offset as u64, tree)?
                        {
                            self.release(pointer)?;
                        }
                    }
                    Field::Unowned(_) => {}
                    Field::Timer(_) => {
                        self.timers.remove(address + offset as u64)
                    }
                    _ => continue,
                }
            }
            unsafe {
                core::ptr::write_bytes(
                    (address as *mut u8).add(offset),
                    0,
                    size,
                )
            };
        }
        Ok(0)
    }

    /// # Safety
    /// The caller owns aligned, initialized storage of the supplied layout
    /// throughout all invocations. Every nonzero owned pointer belongs to this
    /// heap. Native program access obeys the same ownership discipline.
    pub unsafe fn bind(
        &mut self,
        address: u64,
        layout: Layout,
    ) -> Result<(), String> {
        if address == 0
            || address % 8 != 0
            || address.checked_add(layout.size as u64).is_none()
        {
            return Err("object binding extent".into());
        }
        let end = address + layout.size as u64;
        if self.bindings.iter().any(|(&base, other)| {
            address < base + other.size as u64 && base < end
        }) {
            return Err("object binding alias".into());
        }
        self.bindings.insert(address, layout);
        Ok(())
    }

    fn slot_kind(&self, address: u64) -> Option<u64> {
        let field = |base: u64, layout: &Layout| {
            layout.fields.iter().find_map(|field| match *field {
                Field::Owned { offset, kind }
                    if base + offset as u64 == address =>
                {
                    Some(kind)
                }
                _ => None,
            })
        };
        if let Some((&base, object)) =
            self.allocations.range(..=address).next_back()
            && !object.retired
            && let Some(kind) = field(base, &object.layout)
        {
            return Some(kind);
        }
        self.bindings
            .range(..=address)
            .next_back()
            .and_then(|(&base, layout)| field(base, layout))
    }

    pub fn exchange(
        &mut self,
        address: u64,
        incoming: u64,
    ) -> Result<u64, String> {
        let kind = self.slot_kind(address).ok_or("owned pointer slot")?;
        if incoming != 0
            && self
                .allocations
                .get(&incoming)
                .is_none_or(|object| object.retired || object.kind != kind)
        {
            return Err("owned pointer incoming type".into());
        }
        let slot = unsafe { &*(address as *const AtomicU64) };
        let previous = slot.load(Ordering::SeqCst);
        if previous != 0
            && self
                .allocations
                .get(&previous)
                .is_none_or(|object| object.retired || object.kind != kind)
        {
            return Err("owned pointer previous type".into());
        }
        Ok(slot.swap(incoming, Ordering::SeqCst))
    }

    fn acquire(&mut self, address: u64) -> Result<u64, String> {
        let object = self
            .allocations
            .get_mut(&address)
            .ok_or("refcount object address")?;
        let offset = object.refcount().ok_or("refcount object field")?;
        let count = u32::from_ne_bytes(
            object.bytes()[offset..offset + 4].try_into().unwrap(),
        );
        if object.retired || count == 0 {
            return Ok(0);
        }
        // Linux refcount_t saturates at REFCOUNT_SATURATED after overflow.
        let next = if count >= i32::MAX as u32 {
            0xc000_0000
        } else {
            count + 1
        };
        object.bytes_mut()[offset..offset + 4]
            .copy_from_slice(&next.to_ne_bytes());
        Ok(address)
    }

    fn release(&mut self, address: u64) -> Result<(), String> {
        let mut pending = vec![address];
        while let Some(address) = pending.pop() {
            if self.references.contains_key(&address) {
                self.reference_count(address, false)?;
                continue;
            }
            if self.cgroups.contains_key(&address) {
                self.cgroup_release(address)?;
                continue;
            }
            let object = self
                .allocations
                .get_mut(&address)
                .filter(|object| !object.retired)
                .ok_or("owned object release address")?;
            if let Some(offset) = object.refcount() {
                let count = u32::from_ne_bytes(
                    object.bytes()[offset..offset + 4].try_into().unwrap(),
                );
                if count > i32::MAX as u32 {
                    continue;
                }
                let next = count
                    .checked_sub(1)
                    .ok_or("owned object refcount underflow")?;
                object.bytes_mut()[offset..offset + 4]
                    .copy_from_slice(&next.to_ne_bytes());
                if next != 0 {
                    continue;
                }
            }
            let fields = object.layout.fields.clone();
            for field in &fields {
                if let Field::Owned { offset, .. } = *field {
                    let pointer = u64::from_ne_bytes(
                        object.bytes()[offset..offset + 8].try_into().unwrap(),
                    );
                    object.bytes_mut()[offset..offset + 8].fill(0);
                    if pointer != 0 {
                        pending.push(pointer);
                    }
                }
            }
            for field in fields {
                if let Field::Root { offset, tree, .. } = field {
                    pending.extend(
                        self.drain_graph(address + offset as u64, tree)?,
                    );
                }
            }
            self.allocations.get_mut(&address).unwrap().retired = true;
        }
        // Retired allocations live through the whole invocation's RCU grace
        // period, including native loads holding a non-owning reference.
        Ok(())
    }
}

pub struct ObjectContext<'a, 'b> {
    pub heap: &'a mut ObjectHeap<'b>,
    pub helper: Option<NativeHelper>,
    pub owner: *mut c_void,
}

/// # Safety
/// `owner` points to a live exclusive `ObjectContext`; its delegate follows
/// `NativeHelper`'s requirements. Arguments and status have that ABI's extents.
pub unsafe extern "C" fn object_helper(
    owner: *mut c_void,
    ordinal: u32,
    arguments: *const u64,
    status: *mut u32,
) -> u64 {
    let context = unsafe { &mut *owner.cast::<ObjectContext<'_, '_>>() };
    let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
    let result = match ordinal {
        5 | 125 if context.heap.timer_has_inputs() => {
            context.heap.timer_clock(ordinal)
        }
        TIMER_INTERRUPT => context.heap.timer_interrupt(),
        TIMER_RETURN => context.heap.timer_return(),
        TIMER_ARGUMENT => context.heap.timer_argument(args[0]),
        169..=172 | TIMER_CANCEL_ASYNC => {
            context.heap.timers.call(ordinal, args)
        }
        NEW if args[0] <= u32::MAX as u64 => context.heap.allocate(args[0]),
        NEW_PER_CPU if args[0] <= u32::MAX as u64 => {
            context.heap.allocate(args[0] | PER_CPU_KIND)
        }
        DROP | DROP_PER_CPU => {
            context.heap.drop_kind(args[0], ordinal == DROP_PER_CPU)
        }
        ACQUIRE
            if !context.heap.tasks.contains_key(&args[0])
                && !context.heap.cgroups.contains_key(&args[0])
                && !context.heap.crypto.contains_key(&args[0])
                && !context.heap.references.contains_key(&args[0]) =>
        {
            context.heap.acquire(args[0])
        }
        TASK_ACQUIRE => context.heap.task_acquire(args[0]),
        TASK_RELEASE => context.heap.task_release(args[0]),
        TASK_FROM_PID => context.heap.task_from_pid(args[0] as u32 as i32),
        TASK_FROM_VPID => context.heap.task_from_vpid(args[0] as u32 as i32),
        CGROUP_ACQUIRE => context.heap.cgroup_acquire(args[0]),
        CGROUP_RELEASE => context.heap.cgroup_release(args[0]),
        CGROUP_ANCESTOR => {
            context.heap.cgroup_ancestor(args[0], args[1] as u32 as i32)
        }
        CGROUP_FROM_ID => context.heap.cgroup_from_id(args[0]),
        TASK_UNDER_CGROUP => context.heap.task_under_cgroup(args[0], args[1]),
        CRYPTO_CREATE | CRYPTO_ACQUIRE | CRYPTO_RELEASE | CRYPTO_ENCRYPT
        | CRYPTO_DECRYPT => unsafe {
            context.crypto_call(ordinal, args, status)
        },
        REFERENCE_CALL_BASE..=REFERENCE_CALL_END => context
            .heap
            .reference_call(ordinal, args)
            .map(|(value, output)| {
                if let Some((address, error)) = output {
                    if let Some(helper) = context.helper {
                        let output = [
                            address,
                            i64::from(error).cast_unsigned(),
                            0,
                            0,
                            0,
                        ];
                        unsafe {
                            helper(
                                context.owner,
                                super::linux::STORE_U32,
                                output.as_ptr(),
                                status,
                            )
                        };
                    } else {
                        unsafe { *status = 4 };
                    }
                }
                value
            }),
        RCU_LOCK | RCU_UNLOCK => context.heap.rcu_section(ordinal == RCU_LOCK),
        CLEAR_SLOT | INIT_SLOT => {
            if args[2] == 0 {
                context.heap.reset_slot(args[0], ordinal == CLEAR_SLOT)
            } else {
                context
                    .heap
                    .slot_fields(args[0], args[2] as usize)
                    .and_then(|fields| {
                        context.heap.reset_fields(
                            args[0],
                            fields,
                            ordinal == CLEAR_SLOT,
                        )
                    })
            }
        }
        COPY_SLOT | ZERO_SLOT | UPDATE_SLOT => unsafe {
            context.heap.copy_slot(
                args[0],
                (ordinal != ZERO_SLOT).then_some(args[1] as *const u8),
                args[2] as usize,
                ordinal == UPDATE_SLOT,
            )
        },
        153 | 154 if context.heap.allocations.contains_key(&args[0]) => {
            context.heap.per_cpu_pointer(
                args[0],
                (ordinal == 153).then_some(args[1] as u32),
            )
        }
        93 => context.heap.spin(args[0], true),
        94 => context.heap.spin(args[0], false),
        194 => context.heap.exchange(args[0], args[1]),
        TREE_ADD => context.heap.tree_begin(args[0], args[1]),
        TREE_STEP => context.heap.tree_step(args[0], args[1] != 0),
        TREE_REMOVE => context.heap.tree_remove(args[0], args[1]),
        TREE_FIRST | TREE_ROOT | TREE_LEFT | TREE_RIGHT => {
            context.heap.tree_read(args[0], args[1], ordinal)
        }
        LIST_PUSH_FRONT | LIST_PUSH_BACK => {
            context
                .heap
                .list_push(args[0], args[1], ordinal == LIST_PUSH_BACK)
        }
        LIST_POP_FRONT | LIST_POP_BACK | LIST_FRONT | LIST_BACK => {
            context.heap.list_read(
                args[0],
                matches!(ordinal, LIST_POP_BACK | LIST_BACK),
                matches!(ordinal, LIST_POP_FRONT | LIST_POP_BACK),
            )
        }
        _ => {
            return if let Some(helper) = context.helper {
                unsafe { helper(context.owner, ordinal, arguments, status) }
            } else {
                unsafe { *status = 4 };
                0
            };
        }
    };
    match result {
        Ok(value) => value,
        Err(error) => {
            context.heap.error = Some(error);
            unsafe { *status = 4 };
            0
        }
    }
}
