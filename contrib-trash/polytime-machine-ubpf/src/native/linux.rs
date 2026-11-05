//! Linux scalar helpers for a synchronous native invocation.

#[cfg(target_arch = "x86_64")]
use super::NativeHelper;
use core::ffi::c_void;
use std::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};

mod leaf;
pub use leaf::{LEAF_CALL_BASE, LEAF_CALL_END, LeafFunction};
mod slab;
pub use slab::{PageDescriptor, SlabMemory};
#[cfg(target_arch = "x86_64")]
mod format;
#[cfg(target_arch = "x86_64")]
pub use format::{
    PointerEncoding, PrintContext, PrintSymbol, RestrictedPointer,
};

pub const STORE_U32: u32 = 0x8000_0800;
pub const MEMORY_ADDRESS: u32 = 0x8000_0801;

pub use crate::consts::native::linux::{
    ITER_BITS_DESTROY, ITER_BITS_NEW, ITER_BITS_NEXT, ITER_NUM_DESTROY,
    ITER_NUM_NEW, ITER_NUM_NEXT, ITER_SLAB_DESTROY, ITER_SLAB_NEW,
    ITER_SLAB_NEXT, SESSION_COOKIE, SESSION_IS_RETURN, SLAB_CACHE,
    UNRESOLVED_CALL,
};
pub use crate::consts::native::strings::{
    STRCASECMP, STRCASESTR, STRCHR, STRCHRNUL, STRCMP, STRCSPN, STRLEN,
    STRNCASECMP, STRNCASESTR, STRNCHR, STRNLEN, STRNSTR, STRRCHR, STRSPN,
    STRSTR,
};

#[derive(Copy, Clone)]
pub struct KernelReadPolicy {
    user_end: u64,
    canonical_bits: u8,
    excluded: (u64, u64),
}

impl KernelReadPolicy {
    pub fn new(
        user_end: u64,
        canonical_bits: u8,
        excluded: (u64, u64),
    ) -> Result<Self, String> {
        if user_end == 0 || canonical_bits > 64 || excluded.0 > excluded.1 {
            return Err("kernel read address domain".into());
        }
        Ok(Self {
            user_end,
            canonical_bits,
            excluded,
        })
    }

    fn allows(self, address: u64) -> bool {
        if address < self.user_end
            || (self.excluded.0..self.excluded.1).contains(&address)
        {
            return false;
        }
        if self.canonical_bits == 0 || self.canonical_bits == 64 {
            return true;
        }
        let shift = 64 - self.canonical_bits;
        ((address << shift).cast_signed() >> shift).cast_unsigned() == address
    }
}

#[derive(Clone)]
pub struct UserRegion {
    address: u64,
    bytes: Arc<[u8]>,
}

impl UserRegion {
    pub fn new(address: u64, bytes: Vec<u8>) -> Result<Self, String> {
        if address.checked_add(bytes.len() as u64).is_none() {
            return Err("user memory address extent".into());
        }
        Ok(Self {
            address,
            bytes: bytes.into(),
        })
    }
}

#[cfg(target_arch = "x86_64")]
type PrintExtent = dyn Fn(u32) -> Result<usize, (i32, bool)>;
#[cfg(target_arch = "x86_64")]
type PrintValue = dyn Fn(
    u32,
    &[u8],
    u64,
    usize,
    &mut dyn FnMut(u64, bool) -> Option<Vec<u8>>,
) -> Option<(Vec<u8>, usize)>;

/// Explicit storage backing kernel-address operands in a native invocation.
#[cfg(target_arch = "x86_64")]
pub struct MemoryContext {
    data: *mut u8,
    data_length: usize,
    stack: *mut u8,
    stack_length: usize,
    stack_top: Option<u64>,
    helper: Option<NativeHelper>,
    helper_owner: *mut c_void,
    user: Vec<UserRegion>,
    kernel: Vec<UserRegion>,
    kernel_aliases: Vec<(u64, usize, usize)>,
    kernel_alias_base: *mut u8,
    function: Option<(u64, Vec<u64>, Option<u64>)>,
    function_ip: Option<(u64, u64)>,
    attach_cookie: Option<(u64, u64)>,
    per_cpu: Option<(Vec<u64>, Option<u32>, Vec<(u64, usize)>)>,
    session_return: Option<(u64, bool)>,
    session_cookie: Option<u64>,
    read_policy: Option<KernelReadPolicy>,
    current_task: Option<u64>,
    slab: Option<SlabMemory>,
    slab_catalog: Option<(Vec<u64>, usize)>,
    leaf_calls: BTreeMap<u32, LeafFunction>,
    sockets: BTreeMap<u64, usize>,
    socket_protocols: BTreeMap<u64, (usize, usize)>,
    bit_iterators: BTreeMap<usize, Vec<u64>>,
    kernel_holes: Vec<(u64, usize)>,
    ticks: Option<u64>,
    trace: Vec<Vec<u8>>,
    printing: Option<PrintContext>,
    printing_types: Option<(Arc<PrintExtent>, Arc<PrintValue>)>,
    formatted_outputs: Option<Vec<(u64, Vec<u8>)>>,
}

#[cfg(target_arch = "x86_64")]
impl MemoryContext {
    /// # Safety
    /// Both regions contain initialized bytes and remain exclusively owned
    /// throughout every synchronous invocation using this context. The
    /// delegate and its owner meet `NativeHelper`'s requirements. These
    /// regions represent kernel memory; converted context layouts belong
    /// outside the supplied regions.
    pub unsafe fn new(
        data: *mut u8,
        data_length: usize,
        stack: *mut u8,
        stack_length: usize,
        helper: Option<NativeHelper>,
        helper_owner: *mut c_void,
    ) -> Result<Self, String> {
        let data_end = (data as usize)
            .checked_add(data_length)
            .ok_or("data extent overflow")?;
        let stack_end = (stack as usize)
            .checked_add(stack_length)
            .ok_or("stack extent overflow")?;
        if (data.is_null() && data_length != 0)
            || stack.is_null()
            || ((data as usize) < stack_end && (stack as usize) < data_end)
        {
            return Err("kernel memory storage ownership".into());
        }
        Ok(Self {
            data,
            data_length,
            stack,
            stack_length,
            stack_top: None,
            helper,
            helper_owner,
            user: Vec::new(),
            kernel: Vec::new(),
            kernel_aliases: Vec::new(),
            kernel_alias_base: data,
            function: None,
            function_ip: None,
            attach_cookie: None,
            per_cpu: None,
            session_return: None,
            session_cookie: None,
            read_policy: None,
            current_task: None,
            slab: None,
            slab_catalog: None,
            leaf_calls: BTreeMap::new(),
            sockets: BTreeMap::new(),
            socket_protocols: BTreeMap::new(),
            bit_iterators: BTreeMap::new(),
            kernel_holes: Vec::new(),
            ticks: None,
            trace: Vec::new(),
            printing: None,
            printing_types: None,
            formatted_outputs: None,
        })
    }

    pub fn set_kernel_read_policy(&mut self, policy: KernelReadPolicy) {
        self.read_policy = Some(policy);
    }

    pub fn trace_messages(&self) -> &[Vec<u8>] {
        &self.trace
    }

    pub fn set_print_context(&mut self, context: PrintContext) {
        self.printing = Some(context);
    }

    pub fn capture_formatted_outputs(&mut self) {
        self.formatted_outputs = Some(Vec::new());
    }

    pub fn formatted_outputs(&self) -> Option<&[(u64, Vec<u8>)]> {
        self.formatted_outputs.as_deref()
    }

    pub fn set_print_types<E, F>(&mut self, extent: E, display: F)
    where
        E: Fn(u32) -> Result<usize, (i32, bool)> + 'static,
        F: Fn(
                u32,
                &[u8],
                u64,
                usize,
                &mut dyn FnMut(u64, bool) -> Option<Vec<u8>>,
            ) -> Option<(Vec<u8>, usize)>
            + 'static,
    {
        self.printing_types = Some((Arc::new(extent), Arc::new(display)));
    }

    pub fn set_kernel_holes(
        &mut self,
        holes: Vec<(u64, usize)>,
    ) -> Result<(), String> {
        for &(start, length) in &holes {
            let end = length
                .checked_sub(1)
                .and_then(|size| start.checked_add(size as u64))
                .ok_or("kernel hole extent")?;
            if self.kernel_aliases.iter().any(|&(base, _, size)| {
                size != 0
                    && base <= end
                    && base.saturating_add(size as u64 - 1) >= start
            }) || self.kernel.iter().any(|region| {
                !region.bytes.is_empty()
                    && region.address <= end
                    && region
                        .address
                        .saturating_add(region.bytes.len() as u64 - 1)
                        >= start
            }) {
                return Err("kernel hole overlaps captured memory".into());
            }
        }
        self.kernel_holes = holes;
        Ok(())
    }

    fn kernel_fault(&self, address: u64, length: usize) -> bool {
        let Some(last) = length
            .checked_sub(1)
            .and_then(|size| address.checked_add(size as u64))
        else {
            return length != 0;
        };
        self.kernel_holes.iter().any(|&(base, size)| {
            address <= base + (size as u64 - 1) && base <= last
        })
    }

    pub fn set_stack_top(&mut self, top: u64) -> Result<(), String> {
        if top.checked_sub(self.stack_length as u64).is_none()
            || !top.is_multiple_of(8)
        {
            return Err("stack address extent or alignment".into());
        }
        self.stack_top = Some(top);
        Ok(())
    }

    pub fn bind_leaf_call(
        &mut self,
        ordinal: u32,
        function: LeafFunction,
    ) -> Result<(), String> {
        if !(LEAF_CALL_BASE..=LEAF_CALL_END).contains(&ordinal)
            || self.leaf_calls.contains_key(&ordinal)
        {
            return Err("leaf function binding".into());
        }
        self.leaf_calls.insert(ordinal, function);
        Ok(())
    }

    pub fn bind_socket(
        &mut self,
        address: u64,
        length: usize,
        state: usize,
    ) -> Result<(), String> {
        if address == 0
            || state >= length
            || self.kernel_address(address, length).is_none()
            || self.sockets.contains_key(&address)
        {
            return Err("socket storage binding".into());
        }
        self.sockets.insert(address, state);
        Ok(())
    }

    pub fn set_ticks(&mut self, value: u64) {
        self.ticks = Some(value);
    }

    pub fn bind_socket_protocol(
        &mut self,
        address: u64,
        offset: usize,
        width: usize,
    ) -> Result<(), String> {
        if !self.sockets.contains_key(&address)
            || !matches!(width, 1 | 2)
            || address
                .checked_add(offset as u64)
                .and_then(|start| self.kernel_address(start, width))
                .is_none()
            || self.socket_protocols.contains_key(&address)
        {
            return Err("socket protocol binding".into());
        }
        self.socket_protocols.insert(address, (offset, width));
        Ok(())
    }

    pub fn set_current_task(&mut self, address: u64) -> Result<(), String> {
        if address == 0 || self.kernel_address(address, 1).is_none() {
            return Err("current task memory domain".into());
        }
        self.current_task = Some(address);
        Ok(())
    }

    pub fn set_slab_memory(&mut self, memory: SlabMemory) {
        self.slab = Some(memory);
    }

    pub fn set_slab_catalog(
        &mut self,
        caches: Vec<u64>,
        reference_offset: usize,
    ) -> Result<(), String> {
        let mut addresses = std::collections::BTreeSet::new();
        for &address in &caches {
            if address == 0
                || address & 7 != 0
                || !addresses.insert(address)
                || address
                    .checked_add(reference_offset as u64)
                    .and_then(|address| self.address(address, 4))
                    .is_none()
            {
                return Err("slab cache reference storage".into());
            }
        }
        self.slab_catalog = Some((caches, reference_offset));
        Ok(())
    }

    fn slab_reference(
        &self,
        address: u64,
        offset: usize,
        acquire: bool,
    ) -> Result<(), u32> {
        let pointer = address
            .checked_add(offset as u64)
            .and_then(|address| self.address(address, 4))
            .ok_or(5u32)?
            .cast::<i32>();
        // SAFETY: The invocation owns the complete cache reference field.
        let count = unsafe { pointer.read_unaligned() };
        let next = if count <= 0 {
            count
        } else if acquire {
            count.checked_add(1).ok_or(4u32)?
        } else if count > 1 {
            count - 1
        } else {
            // A final release also needs allocator and external owner state.
            return Err(4);
        };
        unsafe { pointer.write_unaligned(next) };
        Ok(())
    }

    pub fn set_user_regions(
        &mut self,
        mut regions: Vec<UserRegion>,
    ) -> Result<(), String> {
        regions.sort_by_key(|region| region.address);
        if regions.windows(2).any(|pair| {
            pair[0].address + pair[0].bytes.len() as u64 > pair[1].address
        }) {
            return Err("user memory overlap".into());
        }
        self.user = regions;
        Ok(())
    }

    pub fn set_kernel_regions(
        &mut self,
        mut regions: Vec<UserRegion>,
    ) -> Result<(), String> {
        regions.sort_by_key(|region| region.address);
        if regions.windows(2).any(|pair| {
            pair[0].address + pair[0].bytes.len() as u64 > pair[1].address
        }) {
            return Err("kernel memory overlap".into());
        }
        self.kernel = regions;
        Ok(())
    }

    pub fn set_kernel_aliases(
        &mut self,
        aliases: Vec<(u64, usize, usize)>,
    ) -> Result<(), String> {
        // SAFETY: new's caller retains this initialized allocation.
        unsafe {
            self.set_kernel_address_space(self.data, self.data_length, aliases)
        }
    }

    /// Binds logical addresses to an invocation-owned allocation, including
    /// packet storage outside the ordinary helper data region.
    ///
    /// # Safety
    /// The allocation contains `length` initialized bytes, stays at the same
    /// address, and remains exclusively owned throughout every synchronous
    /// invocation using this context. It is disjoint from invocation metadata.
    pub unsafe fn set_kernel_address_space(
        &mut self,
        data: *mut u8,
        length: usize,
        mut aliases: Vec<(u64, usize, usize)>,
    ) -> Result<(), String> {
        if length > isize::MAX as usize
            || data.is_null() && length != 0
            || (data as usize).checked_add(length).is_none()
        {
            return Err("kernel alias allocation extent".into());
        }
        aliases.sort_unstable_by_key(|alias| alias.0);
        if aliases.iter().any(|&(address, offset, size)| {
            address == 0
                || size == 0
                || address.checked_add(size as u64).is_none()
                || offset.checked_add(size).is_none_or(|end| end > length)
        }) || aliases
            .windows(2)
            .any(|pair| pair[0].0 + pair[0].2 as u64 > pair[1].0)
        {
            return Err("kernel alias storage extent".into());
        }
        self.kernel_alias_base = data;
        self.kernel_aliases = aliases;
        Ok(())
    }

    pub fn set_function_values(
        &mut self,
        context: u64,
        arguments: Vec<u64>,
        result: Option<u64>,
    ) -> Result<(), String> {
        if context == 0 || arguments.len() > 255 {
            return Err("function context extent".into());
        }
        self.function = Some((context, arguments, result));
        Ok(())
    }

    pub fn set_session_return(
        &mut self,
        context: u64,
        returning: bool,
    ) -> Result<(), String> {
        if context == 0 {
            return Err("session execution context".into());
        }
        self.session_return = Some((context, returning));
        Ok(())
    }

    pub fn set_function_ip(
        &mut self,
        context: u64,
        address: u64,
    ) -> Result<(), String> {
        if context == 0 {
            return Err("function address binding".into());
        }
        self.function_ip = Some((context, address));
        Ok(())
    }

    pub fn set_attach_cookie(
        &mut self,
        context: u64,
        cookie: u64,
    ) -> Result<(), String> {
        if context == 0 {
            return Err("attachment cookie context".into());
        }
        self.attach_cookie = Some((context, cookie));
        Ok(())
    }

    pub fn set_session_cookie(&mut self, address: u64) -> Result<(), String> {
        if self.address(address, 8).is_none() {
            return Err("session cookie storage extent".into());
        }
        self.session_cookie = Some(address);
        Ok(())
    }

    pub fn set_per_cpu_addresses(
        &mut self,
        offsets: Vec<u64>,
        cpu: Option<u32>,
        symbols: Vec<(u64, usize)>,
    ) -> Result<(), String> {
        if offsets.is_empty()
            || cpu.is_some_and(|cpu| cpu as usize >= offsets.len())
            || symbols.iter().any(|&(address, length)| {
                length == 0 || address.checked_add(length as u64).is_none()
            })
        {
            return Err("per CPU address extent".into());
        }
        self.per_cpu = Some((offsets, cpu, symbols));
        Ok(())
    }

    pub(super) fn kernel_address(
        &self,
        address: u64,
        length: usize,
    ) -> Option<*const u8> {
        if let Some(pointer) = self.address(address, length) {
            return Some(pointer.cast_const());
        }
        Self::captured_address(&self.kernel, address, length)
    }

    pub(super) fn user_address(
        &self,
        address: u64,
        length: usize,
    ) -> Option<*const u8> {
        Self::captured_address(&self.user, address, length)
    }

    fn captured_address(
        regions: &[UserRegion],
        address: u64,
        length: usize,
    ) -> Option<*const u8> {
        for region in regions {
            if let Some(offset) = address
                .checked_sub(region.address)
                .and_then(|value| usize::try_from(value).ok())
                && offset <= region.bytes.len()
                && length <= region.bytes.len() - offset
            {
                return Some(unsafe { region.bytes.as_ptr().add(offset) });
            }
        }
        None
    }

    pub(super) fn address(
        &self,
        address: u64,
        length: usize,
    ) -> Option<*mut u8> {
        if let Some(pointer) = super::stack_memory_address(
            self.stack,
            self.stack_length,
            self.stack_top,
            address,
            length,
        ) {
            return Some(pointer);
        }
        for &(base, offset, size) in &self.kernel_aliases {
            if let Some(relative) = address
                .checked_sub(base)
                .and_then(|value| usize::try_from(value).ok())
                && relative <= size
                && length <= size - relative
            {
                // SAFETY: The binding checked the complete range. Its owner
                // retains exclusive initialized storage for this invocation.
                return Some(unsafe {
                    self.kernel_alias_base.add(offset + relative)
                });
            }
        }
        let address = usize::try_from(address).ok()?;
        for (base, size) in [
            (self.data, self.data_length),
            (self.stack, self.stack_length),
        ] {
            if base.is_null() {
                continue;
            }
            if let Some(offset) = address.checked_sub(base as usize)
                && offset <= size
                && length <= size - offset
            {
                // SAFETY: new's caller retains the full allocation.
                return Some(unsafe { base.add(offset) });
            }
        }
        None
    }
}

/// # Safety
/// Each successful read supplies a live, initialized byte for the duration
/// of this synchronous comparison.
pub(super) unsafe fn compare_strings(
    first: u64,
    second: u64,
    length: u32,
    read: impl Fn(u64, usize) -> Option<*const u8>,
) -> Option<i64> {
    for offset in 0..u64::from(length) {
        let left = read(first.checked_add(offset)?, 1)?;
        let right = read(second.checked_add(offset)?, 1)?;
        // SAFETY: The caller supplies both readable byte bindings.
        let (left, right) = unsafe { (*left, *right) };
        if left != right {
            return Some(if left < right { -1 } else { 1 });
        }
        if left == 0 {
            break;
        }
    }
    Some(0)
}

/// Implements kernel reads over explicit owned storage and forwards other
/// helpers.
///
/// # Safety
/// The owner points to a live `MemoryContext` meeting its constructor's
/// requirements. Arguments holds five words and status is writable.
#[cfg(target_arch = "x86_64")]
pub unsafe extern "C" fn memory_helper(
    owner: *mut c_void,
    ordinal: u32,
    arguments: *const u64,
    status: *mut u32,
) -> u64 {
    if owner.is_null() {
        unsafe {
            *status = 4;
        }
        return 0;
    }
    let owner = unsafe { &mut *owner.cast::<MemoryContext>() };
    if ordinal == 149 {
        return format::snprintf_btf(
            owner,
            unsafe { &*arguments.cast::<[u64; 5]>() },
            status,
        );
    }
    if ordinal == 165 {
        return format::snprintf(
            owner,
            unsafe { &*arguments.cast::<[u64; 5]>() },
            status,
        );
    }
    if matches!(ordinal, 6 | 177) {
        return format::trace(
            owner,
            ordinal,
            unsafe { &*arguments.cast::<[u64; 5]>() },
            status,
        );
    }
    if ordinal == SLAB_CACHE {
        if let Some(memory) = &owner.slab
            && let Ok(cache) = memory.cache(unsafe { *arguments })
        {
            return cache;
        }
        unsafe { *status = 4 };
        return 0;
    }
    if ordinal == 118 {
        if let Some(value) = owner.ticks {
            return value;
        }
        unsafe { *status = 4 };
        return 0;
    }
    if matches!(ordinal, 35 | 158) {
        if let Some(address) = owner.current_task {
            return address;
        }
        unsafe { *status = 4 };
        return 0;
    }
    if ordinal == UNRESOLVED_CALL {
        unsafe { *status = 4 };
        return 0;
    }
    if ordinal == STORE_U32 {
        let address = unsafe { *arguments };
        let value = unsafe { *arguments.add(1) } as u32;
        let Some(pointer) = owner.address(address, 4) else {
            unsafe { *status = 5 };
            return 0;
        };
        unsafe { pointer.cast::<u32>().write_unaligned(value) };
        return 0;
    }
    if ordinal == MEMORY_ADDRESS {
        let address = unsafe { *arguments };
        let length = unsafe { *arguments.add(1) };
        if let Ok(length) = usize::try_from(length)
            && let Some(pointer) = owner.address(address, length)
        {
            return pointer as u64;
        }
        unsafe { *status = 5 };
        return 0;
    }
    if (LEAF_CALL_BASE..=LEAF_CALL_END).contains(&ordinal) {
        let Some(function) = owner.leaf_calls.get(&ordinal) else {
            unsafe { *status = 4 };
            return 0;
        };
        return function.execute(unsafe { &*arguments.cast::<[u64; 5]>() });
    }
    if matches!(ordinal, 95 | 96) {
        let address = unsafe { *arguments };
        let state = owner.sockets.get(&address).and_then(|&offset| {
            owner.kernel_address(address.checked_add(offset as u64)?, 1)
        });
        let Some(state) = state else {
            unsafe { *status = 5 };
            return 0;
        };
        let state = unsafe { *state };
        if state >= 32 {
            unsafe { *status = 5 };
            return 0;
        }
        if matches!(state, 6 | 12) {
            return 0;
        }
        if ordinal == 96 {
            let Some(&(offset, width)) = owner.socket_protocols.get(&address)
            else {
                unsafe { *status = 4 };
                return 0;
            };
            let Some(pointer) = address
                .checked_add(offset as u64)
                .and_then(|start| owner.kernel_address(start, width))
            else {
                unsafe { *status = 5 };
                return 0;
            };
            let protocol = if width == 1 {
                (unsafe { *pointer }) as u16
            } else {
                unsafe { pointer.cast::<u16>().read_unaligned() }
            };
            return if protocol == 6 { address } else { 0 };
        }
        return address;
    }
    if let Some(pointers) = super::strings::pointer_arguments(ordinal) {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        for &index in pointers {
            if owner.kernel_address(args[index], 0).is_some() {
                continue;
            }
            let Some(policy) = owner.read_policy else {
                unsafe { *status = 4 };
                return 0;
            };
            if !policy.allows(args[index]) {
                return (-i64::from(libc::ERANGE)).cast_unsigned();
            }
        }
        return super::strings::execute(ordinal, args, |address| {
            owner
                .kernel_address(address, 1)
                .map(|pointer| unsafe { *pointer })
        })
        .unwrap_or_else(|error| -i64::from(error))
        .cast_unsigned();
    }
    if ordinal == 182 {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        let result = unsafe {
            compare_strings(
                args[0],
                args[2],
                args[1] as u32,
                |address, size| owner.kernel_address(address, size),
            )
        };
        if let Some(value) = result {
            return value.cast_unsigned();
        }
        unsafe { *status = 5 };
        return 0;
    }
    if matches!(ordinal, 153 | 154) {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        let Some((offsets, cpu, symbols)) = &owner.per_cpu else {
            unsafe { *status = 4 };
            return 0;
        };
        let cpu = if ordinal == 153 {
            args[1] as u32
        } else if let Some(cpu) = cpu {
            *cpu
        } else {
            unsafe { *status = 4 };
            return 0;
        };
        let Some(offset) = offsets.get(cpu as usize) else {
            return 0;
        };
        if !symbols.iter().any(|&(address, length)| {
            args[0].wrapping_sub(address) < length as u64
        }) {
            unsafe { *status = 4 };
            return 0;
        }
        return args[0].wrapping_add(*offset);
    }
    if matches!(ordinal, 173 | 174) {
        let binding = if ordinal == 173 {
            owner.function_ip
        } else {
            owner.attach_cookie
        };
        let Some((context, value)) = binding else {
            unsafe { *status = 4 };
            return 0;
        };
        if unsafe { *arguments } != context {
            unsafe { *status = 5 };
            return 0;
        }
        return value;
    }
    if matches!(ordinal, SESSION_IS_RETURN | SESSION_COOKIE) {
        let Some((bound, returning)) = owner.session_return else {
            unsafe { *status = 4 };
            return 0;
        };
        let context = unsafe { *arguments };
        if bound != context {
            unsafe { *status = 5 };
            return 0;
        }
        if ordinal == SESSION_COOKIE {
            return match owner.session_cookie {
                Some(address) => address,
                _ => {
                    unsafe { *status = 4 };
                    0
                }
            };
        }
        return u64::from(returning);
    }
    if matches!(ordinal, 183..=185) {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        let Some((context, values, result)) = &owner.function else {
            unsafe { *status = 4 };
            return 0;
        };
        if args[0] != *context {
            unsafe { *status = 5 };
            return 0;
        }
        if ordinal == 185 {
            return values.len() as u64;
        }
        let (value, output) = if ordinal == 183 {
            let Some(&value) = values.get(args[1] as u32 as usize) else {
                return (-i64::from(libc::EINVAL)) as u64;
            };
            (value, args[2])
        } else {
            let Some(value) = *result else {
                return (-i64::from(libc::EOPNOTSUPP)) as u64;
            };
            (value, args[1])
        };
        let Some(destination) = owner.address(output, 8) else {
            unsafe { *status = 5 };
            return 0;
        };
        unsafe { core::ptr::write_unaligned(destination.cast::<u64>(), value) };
        return 0;
    }
    if matches!(ordinal, ITER_SLAB_NEW..=ITER_SLAB_DESTROY) {
        let address = unsafe { *arguments };
        let Some(storage) = owner.address(address, 8) else {
            unsafe { *status = 5 };
            return 0;
        };
        let storage = storage.cast::<u64>();
        if ordinal == ITER_SLAB_NEW {
            unsafe { storage.write_unaligned(1) };
            return 0;
        }
        let previous = unsafe { storage.read_unaligned() };
        if previous == 0 || ordinal == ITER_SLAB_DESTROY && previous == 1 {
            return 0;
        }
        let Some((caches, reference_offset)) = &owner.slab_catalog else {
            unsafe { *status = 4 };
            return 0;
        };
        if ordinal == ITER_SLAB_DESTROY {
            if !caches.contains(&previous) {
                unsafe { *status = 5 };
            } else if let Err(error) =
                owner.slab_reference(previous, *reference_offset, false)
            {
                unsafe { *status = error };
            }
            return 0;
        }
        if caches.is_empty() {
            return 0;
        }
        let next = if previous == 1 {
            caches[0]
        } else if let Some(index) =
            caches.iter().position(|&address| address == previous)
        {
            caches.get(index + 1).copied().unwrap_or(0)
        } else {
            unsafe { *status = 5 };
            return 0;
        };
        if next != 0
            && let Err(error) =
                owner.slab_reference(next, *reference_offset, true)
        {
            unsafe { *status = error };
            return 0;
        }
        if previous != 1
            && let Err(error) =
                owner.slab_reference(previous, *reference_offset, false)
        {
            unsafe { *status = error };
            return 0;
        }
        unsafe { storage.write_unaligned(next) };
        return next;
    }
    if matches!(ordinal, ITER_BITS_NEW..=ITER_BITS_DESTROY) {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        let Some(storage) = owner.address(args[0], 16) else {
            unsafe { *status = 5 };
            return 0;
        };
        let identity = storage as usize;
        if ordinal == ITER_BITS_NEW {
            owner.bit_iterators.remove(&identity);
            unsafe {
                core::ptr::write_bytes(storage, 0, 16);
                storage.add(12).cast::<i32>().write_unaligned(-1);
            }
            let words = args[2] as u32 as usize;
            if args[1] == 0 || words == 0 {
                return (-i64::from(libc::EINVAL)) as u64;
            }
            if words > 511 {
                return (-i64::from(libc::E2BIG)) as u64;
            }
            let Some(source) = owner.kernel_address(args[1], words * 8) else {
                if owner.kernel_fault(args[1], words * 8) {
                    return (-i64::from(libc::EFAULT)) as u64;
                }
                if owner
                    .read_policy
                    .is_some_and(|policy| !policy.allows(args[1]))
                {
                    return (-i64::from(if words == 1 {
                        libc::EFAULT
                    } else {
                        libc::ERANGE
                    })) as u64;
                }
                unsafe { *status = 4 };
                return 0;
            };
            let mut bits = Vec::new();
            if bits.try_reserve_exact(words).is_err() {
                return (-i64::from(libc::ENOMEM)) as u64;
            }
            for index in 0..words {
                bits.push(unsafe {
                    source.add(index * 8).cast::<u64>().read_unaligned()
                });
            }
            unsafe {
                storage.cast::<u64>().write_unaligned(if words == 1 {
                    bits[0]
                } else {
                    bits.as_ptr() as u64
                });
                storage
                    .add(8)
                    .cast::<i32>()
                    .write_unaligned((words * 64) as i32);
            }
            owner.bit_iterators.insert(identity, bits);
            return 0;
        }
        if ordinal == ITER_BITS_DESTROY {
            owner.bit_iterators.remove(&identity);
            return 0;
        }
        let count = unsafe { storage.add(8).cast::<i32>().read_unaligned() };
        let previous =
            unsafe { storage.add(12).cast::<i32>().read_unaligned() };
        if count == 0 || previous >= count {
            return 0;
        }
        let Some(bits) = owner.bit_iterators.get(&identity) else {
            unsafe { *status = 5 };
            return 0;
        };
        if previous < -1 || count < 0 || count as usize != bits.len() * 64 {
            unsafe { *status = 5 };
            return 0;
        }
        let mut next = (previous + 1) as usize;
        while next < count as usize {
            let word = bits[next / 64] & (u64::MAX << (next % 64));
            if word != 0 {
                next = (next / 64) * 64 + word.trailing_zeros() as usize;
                unsafe {
                    storage.add(12).cast::<i32>().write_unaligned(next as i32)
                };
                return args[0] + 12;
            }
            next = (next / 64 + 1) * 64;
        }
        unsafe { storage.add(12).cast::<i32>().write_unaligned(count) };
        return 0;
    }
    if matches!(ordinal, ITER_NUM_NEW..=ITER_NUM_DESTROY) {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        let Some(storage) = owner.address(args[0], 8) else {
            unsafe { *status = 5 };
            return 0;
        };
        let storage = storage.cast::<i32>();
        if ordinal == ITER_NUM_NEW {
            let start = args[1] as i32;
            let end = args[2] as i32;
            let error = if start > end {
                libc::EINVAL
            } else if i64::from(end) - i64::from(start) > 8 * 1024 * 1024 {
                libc::E2BIG
            } else {
                0
            };
            unsafe {
                core::ptr::write_unaligned(
                    storage,
                    if error == 0 { start.wrapping_sub(1) } else { 0 },
                );
                core::ptr::write_unaligned(
                    storage.add(1),
                    if error == 0 { end } else { 0 },
                );
            }
            return (-i64::from(error)) as u64;
        }
        if ordinal == ITER_NUM_NEXT {
            let next =
                unsafe { core::ptr::read_unaligned(storage) }.wrapping_add(1);
            let end = unsafe { core::ptr::read_unaligned(storage.add(1)) };
            if next < end {
                unsafe { core::ptr::write_unaligned(storage, next) };
                return args[0];
            }
        }
        unsafe { core::ptr::write_unaligned(storage.cast::<u64>(), 0) };
        return 0;
    }
    if matches!(ordinal, 105 | 106) {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        let Some(destination) = owner.address(args[3], 8) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        unsafe {
            core::ptr::write_unaligned(destination.cast::<u64>(), 0);
        }
        let Ok(length) = usize::try_from(args[1]) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        if length == 0
            || args[2] & !31 != 0
            || !matches!(args[2], 0 | 8 | 10 | 16)
        {
            return (-libc::EINVAL as i64) as u64;
        }
        let Some(source) = owner.address(args[0], length) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        let bytes = unsafe { core::slice::from_raw_parts(source, length) };
        match parse_number(bytes, args[2] as u32, ordinal == 105) {
            Ok((value, consumed)) => {
                unsafe {
                    core::ptr::write_unaligned(
                        destination.cast::<u64>(),
                        value,
                    );
                }
                consumed as u64
            }
            Err(errno) => (-errno as i64) as u64,
        }
    } else if !matches!(ordinal, 112..=115 | 148) {
        match owner.helper {
            Some(helper) => unsafe {
                helper(owner.helper_owner, ordinal, arguments, status)
            },
            None => {
                unsafe {
                    *status = 4;
                }
                0
            }
        }
    } else {
        let size = unsafe { *arguments.add(1) } as u32 as usize;
        let destination = unsafe { *arguments };
        let source = unsafe { *arguments.add(2) };
        let destination = if size == 0 {
            Some(core::ptr::NonNull::<u8>::dangling().as_ptr())
        } else {
            owner.address(destination, size)
        };
        let Some(destination) = destination else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        let user = matches!(ordinal, 112 | 114 | 148);
        match unsafe {
            probe_copy(
                destination,
                source,
                size,
                matches!(ordinal, 114 | 115),
                user,
                |address, length| {
                    if user {
                        owner.user_address(address, length)
                    } else {
                        owner.kernel_address(address, length)
                    }
                },
            )
        } {
            Ok(value) => {
                if (value as i64) < 0 {
                    unsafe { core::ptr::write_bytes(destination, 0, size) };
                }
                value
            }
            Err(()) => {
                unsafe { *status = 4 };
                0
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub(super) unsafe fn probe_copy(
    destination: *mut u8,
    source: u64,
    length: usize,
    string: bool,
    user: bool,
    address: impl Fn(u64, usize) -> Option<*const u8>,
) -> Result<u64, ()> {
    if string && length == 0 {
        return Ok(0);
    }
    if user {
        if source >= 1 << 63
            || source
                .checked_add(length as u64)
                .is_none_or(|end| end > 1 << 63)
        {
            return Ok((-i64::from(libc::EFAULT)) as u64);
        }
        if length == 0 {
            return Ok(0);
        }
    }
    if source == 0 {
        return Ok(
            (-i64::from(if user { libc::EFAULT } else { libc::ERANGE })) as u64,
        );
    }
    if string {
        let mut offset = 0;
        if user {
            while length - offset >= 8 {
                let source = source.checked_add(offset as u64).ok_or(())?;
                let pointer = address(source, 8).ok_or(())?;
                let mut bytes =
                    unsafe { core::ptr::read_unaligned(pointer.cast::<u64>()) }
                        .to_le_bytes();
                if let Some(end) = bytes.iter().position(|&byte| byte == 0) {
                    bytes[end..].fill(0);
                    unsafe {
                        core::ptr::write_unaligned(
                            destination.add(offset).cast::<u64>(),
                            u64::from_le_bytes(bytes),
                        );
                    }
                    return Ok((offset + end + 1) as u64);
                }
                unsafe {
                    core::ptr::write_unaligned(
                        destination.add(offset).cast::<u64>(),
                        u64::from_le_bytes(bytes),
                    );
                }
                offset += 8;
            }
            if offset == length {
                unsafe { *destination.add(length - 1) = 0 };
                return Ok(length as u64);
            }
        }
        for offset in offset..length {
            let source = source.checked_add(offset as u64).ok_or(())?;
            let pointer = address(source, 1).ok_or(())?;
            let byte = unsafe { *pointer };
            let done = byte == 0 || offset + 1 == length;
            unsafe { *destination.add(offset) = if done { 0 } else { byte } };
            if done {
                return Ok((offset + 1) as u64);
            }
        }
    } else {
        let source = address(source, length).ok_or(())?;
        let mut offset = 0;
        // Kernel nofault copies read each unit before writing, including
        // overlapping source and destination regions.
        for width in [8, 4, 2, 1] {
            while length - offset >= width {
                unsafe {
                    let src = source.add(offset);
                    let dst = destination.add(offset);
                    match width {
                        8 => core::ptr::write_unaligned(
                            dst.cast::<u64>(),
                            core::ptr::read_unaligned(src.cast::<u64>()),
                        ),
                        4 => core::ptr::write_unaligned(
                            dst.cast::<u32>(),
                            core::ptr::read_unaligned(src.cast::<u32>()),
                        ),
                        2 => core::ptr::write_unaligned(
                            dst.cast::<u16>(),
                            core::ptr::read_unaligned(src.cast::<u16>()),
                        ),
                        _ => *dst = *src,
                    }
                }
                offset += width;
            }
        }
    }
    Ok(0)
}

fn parse_number(
    bytes: &[u8],
    mut radix: u32,
    signed: bool,
) -> Result<(u64, usize), i32> {
    let mut at = 0;
    while bytes
        .get(at)
        .is_some_and(|byte| matches!(byte, 9..=13 | 32))
    {
        at += 1;
    }
    let negative = bytes.get(at) == Some(&b'-');
    at += usize::from(negative);
    let end = at.saturating_add(63).min(bytes.len());
    let hexadecimal = bytes.get(at) == Some(&b'0')
        && bytes
            .get(at + 1)
            .is_some_and(|byte| matches!(byte, b'x' | b'X'));
    if radix == 0 {
        radix =
            if hexadecimal && at + 2 < end && bytes[at + 2].is_ascii_hexdigit()
            {
                16
            } else if bytes.get(at) == Some(&b'0') {
                8
            } else {
                10
            };
    }
    if radix == 16 && hexadecimal {
        at += 2;
    }
    let first = at;
    let mut value = 0u64;
    while at < end {
        let digit = match bytes[at] {
            b'0'..=b'9' => bytes[at] - b'0',
            b'a'..=b'f' => bytes[at] - b'a' + 10,
            b'A'..=b'F' => bytes[at] - b'A' + 10,
            _ => break,
        } as u32;
        if digit >= radix {
            break;
        }
        value = value
            .checked_mul(radix as u64)
            .and_then(|value| value.checked_add(digit as u64))
            .ok_or(libc::ERANGE)?;
        at += 1;
    }
    if at == first || negative && !signed {
        return Err(libc::EINVAL);
    }
    if signed && value > i64::MAX as u64 + u64::from(negative) {
        return Err(libc::ERANGE);
    }
    Ok((
        if negative {
            value.wrapping_neg()
        } else {
            value
        },
        at,
    ))
}

pub(super) fn checksum_difference(from: &[u8], to: &[u8], seed: u32) -> u64 {
    let fold32 = |mut sum: u64| {
        while sum > u32::MAX as u64 {
            sum = (sum & u32::MAX as u64) + (sum >> 32);
        }
        sum as u32
    };
    let partial = |bytes: &[u8], seed: u32| {
        let mut sum = seed as u64;
        for pair in bytes.chunks(2) {
            sum += u16::from_le_bytes([
                pair[0],
                pair.get(1).copied().unwrap_or(0),
            ]) as u64;
        }
        fold32(sum)
    };
    let sum = match (from.is_empty(), to.is_empty()) {
        (true, true) => seed,
        (true, false) => partial(to, seed),
        (false, true) => !partial(from, !seed),
        (false, false) => {
            fold32(partial(to, seed) as u64 + (!partial(from, 0)) as u64)
        }
    };
    let folded = (sum & 0xffff) + (sum >> 16);
    ((folded & 0xffff) + (folded >> 16)) as u64
}

#[derive(Copy, Clone)]
pub struct TaskIdentity {
    pub pid: u32,
    pub tgid: u32,
    pub uid: u32,
    pub gid: u32,
}

pub struct ScalarContext {
    pub program_type: u32,
    pub context_address: u64,
    pub cgroup_classid: Option<u32>,
    pub cpu: Option<u32>,
    pub task: Option<TaskIdentity>,
    pub random: Option<std::collections::VecDeque<u32>>,
}

/// Supplies Linux scalar helpers from the invocation and operating system.
///
/// # Safety
/// The dispatcher supplies live arguments and a writable status cell. For
/// helpers 8, 14, 15 and 17, a non-null owner points to a live `ScalarContext`.
/// Helper 7 requires exclusive access to a non-null owner's input queue.
/// The caller supplies its task or socket class ID for the selected execution
/// context.
pub unsafe extern "C" fn scalar_helper(
    owner: *mut c_void,
    ordinal: u32,
    arguments: *const u64,
    status: *mut u32,
) -> u64 {
    if ordinal == 8 {
        if !owner.is_null()
            && let Some(cpu) = unsafe { &*owner.cast::<ScalarContext>() }.cpu
        {
            return u64::from(cpu);
        }
        #[cfg(target_os = "linux")]
        {
            let cpu = unsafe { libc::sched_getcpu() };
            if cpu >= 0 {
                return cpu as u64;
            }
        }
        unsafe {
            *status = 4;
        }
        return 0;
    }
    if ordinal == 14 {
        if !owner.is_null()
            && let Some(task) = unsafe { &*owner.cast::<ScalarContext>() }.task
        {
            return u64::from(task.tgid) << 32 | u64::from(task.pid);
        }
        return (unsafe { libc::getpid() } as u64) << 32
            | (unsafe { libc::syscall(libc::SYS_gettid) } as u32 as u64);
    }
    if ordinal == 15 {
        if !owner.is_null()
            && let Some(task) = unsafe { &*owner.cast::<ScalarContext>() }.task
        {
            return u64::from(task.gid) << 32 | u64::from(task.uid);
        }
        return (unsafe { libc::getgid() } as u64) << 32
            | unsafe { libc::getuid() } as u64;
    }
    if ordinal == 5 {
        let mut clock = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let outcome =
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) };
        let value = u64::try_from(clock.tv_sec)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000_000))
            .and_then(|n| {
                u64::try_from(clock.tv_nsec)
                    .ok()
                    .and_then(|s| n.checked_add(s))
            });
        if outcome == 0
            && let Some(value) = value
        {
            return value;
        }
        unsafe {
            *status = 5;
        }
        return 0;
    }
    if ordinal == 17 {
        if owner.is_null() {
            unsafe {
                *status = 4;
            }
            return 0;
        }
        let context = unsafe { &*owner.cast::<ScalarContext>() };
        if matches!(context.program_type, 3 | 4 | 10 | 11 | 12)
            && unsafe { *arguments } != context.context_address
        {
            unsafe {
                *status = 5;
            }
            return 0;
        }
        if let Some(classid) = context.cgroup_classid {
            return classid as u64;
        }
        unsafe {
            *status = 4;
        }
        return 0;
    }
    if ordinal != 7 {
        // SAFETY: The dispatcher supplies this live status cell.
        unsafe {
            *status = 4;
        }
        return 0;
    }
    if !owner.is_null()
        && let Some(samples) = unsafe { &mut *owner.cast::<ScalarContext>() }
            .random
            .as_mut()
    {
        if let Some(value) = samples.pop_front() {
            return u64::from(value);
        }
        unsafe {
            *status = 5;
        }
        return 0;
    }
    let mut bytes = [0u8; 4];
    let mut offset = 0;
    while offset < bytes.len() {
        // SAFETY: The writable suffix lies inside the local byte array.
        let n = unsafe {
            libc::getrandom(
                bytes[offset..].as_mut_ptr().cast(),
                bytes.len() - offset,
                0,
            )
        };
        if n < 0
            && std::io::Error::last_os_error().raw_os_error()
                == Some(libc::EINTR)
        {
            continue;
        }
        if n <= 0 {
            // SAFETY: The dispatcher supplies this live status cell.
            unsafe {
                *status = 5;
            }
            return 0;
        }
        offset += n as usize;
    }
    u32::from_ne_bytes(bytes) as u64
}
