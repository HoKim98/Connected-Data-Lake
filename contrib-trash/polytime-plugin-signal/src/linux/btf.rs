// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Arc, Box, Decision, Inputs, Instruction, KernelEnvironment, KernelOwner,
    KernelPointer, KernelType, MapInfo, Number, TypeError, Value, Vec, reject,
    unsupported,
};
use ::wasm_direct_core::primitive::{
    ShortPrimitive, SplitPrimitive, U64Primitive,
};

/// Original program BTF bytes and BPF_PROG_LOAD function records. Empty
/// records describe a load without function information. The owner retains
/// the BTF object and supplies its complete bytes, independently of admission.
#[derive(Copy, Clone, Debug)]
pub struct ProgramBtf<'a> {
    pub bytes: &'a [u8],
    pub functions: &'a [u8],
    pub record_size: usize,
}

#[derive(Copy, Clone)]
pub(super) struct Function {
    pub linkage: u32,
    pub exception_callback: bool,
    pub scalar_return: bool,
    pub argument_count: Option<usize>,
    pub invalid_arguments: bool,
    pub context_arguments: u8,
    pub arena_arguments: u8,
    pub dynptr_arguments: u8,
    pub memory_arguments: [Option<(u32, bool, bool)>; 5],
    pub kernel_arguments: [Option<(KernelType, bool, bool)>; 5],
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, Box<Decision>> {
    bytes
        .get(offset..offset.saturating_add(4))
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| reject(0, "BTF record bounds"))
}

struct Table<'a> {
    types: &'a [u8],
    strings: &'a [u8],
    offsets: Vec<usize>,
}

impl<'a> Table<'a> {
    fn read(bytes: &'a [u8]) -> Result<Self, Box<Decision>> {
        if bytes.get(..4) != Some(&[0x9f, 0xeb, 1, 0]) {
            return Err(reject(0, "BTF header encoding"));
        }
        let header = (word(bytes, 4)?).to_usize();
        if header < 24 || header > bytes.len() {
            return Err(reject(0, "BTF header bounds"));
        }
        let section =
            |offset: usize, length: usize| -> Result<&[u8], Box<Decision>> {
                let start = header
                    .checked_add(offset)
                    .ok_or_else(|| reject(0, "BTF section offset"))?;
                let end = start
                    .checked_add(length)
                    .ok_or_else(|| reject(0, "BTF section length"))?;
                bytes
                    .get(start..end)
                    .ok_or_else(|| reject(0, "BTF section bounds"))
            };
        let types = section(
            (word(bytes, 8)?).to_usize(),
            (word(bytes, 12)?).to_usize(),
        )?;
        let strings = section(
            (word(bytes, 16)?).to_usize(),
            (word(bytes, 20)?).to_usize(),
        )?;
        if strings.first() != Some(&0) || strings.last() != Some(&0) {
            return Err(reject(0, "BTF string table"));
        }
        let mut offsets = Vec::new();
        let mut cursor = 0usize;
        while cursor < types.len() {
            let name = (word(types, cursor)?).to_usize();
            if !strings.get(name..).is_some_and(|s| s.contains(&0)) {
                return Err(reject(0, "BTF type name bounds"));
            }
            let info = word(types, cursor + 4)?;
            let count = info.low_half().to_usize();
            let kind = (info >> 24) & 31;
            let extra = match kind {
                1 | 14 | 17 => 4,
                2 | 7..=12 | 16 | 18 => 0,
                3 => 12,
                4 | 5 | 15 | 19 => count * 12,
                6 | 13 => count * 8,
                _ => return Err(unsupported(0, "BTF type kind")),
            };
            let next = cursor
                .checked_add(12 + extra)
                .ok_or_else(|| reject(0, "BTF type extent"))?;
            if next > types.len() {
                return Err(reject(0, "BTF type extent"));
            }
            offsets.push(cursor);
            cursor = next;
            if offsets.len() > 0x00ff_ffff {
                return Err(reject(0, "BTF type count"));
            }
        }
        Ok(Self {
            types,
            strings,
            offsets,
        })
    }

    fn get(&self, id: u32) -> Result<usize, Box<Decision>> {
        id.checked_sub(1)
            .and_then(|id| self.offsets.get(id.to_usize()))
            .copied()
            .ok_or_else(|| reject(0, "BTF type reference"))
    }

    fn kind(&self, at: usize) -> Result<u32, Box<Decision>> {
        Ok((word(self.types, at + 4)? >> 24) & 31)
    }

    fn name(&self, at: usize) -> Result<&[u8], Box<Decision>> {
        let start = (word(self.types, at)?).to_usize();
        let bytes = self
            .strings
            .get(start..)
            .ok_or_else(|| reject(0, "BTF type name"))?;
        let end = bytes
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| reject(0, "BTF type name"))?;
        Ok(&bytes[..end])
    }

    fn resolved(&self, mut id: u32) -> Result<Option<usize>, Box<Decision>> {
        for _ in 0..32 {
            if id == 0 {
                return Ok(None);
            }
            let at = self.get(id)?;
            if matches!(self.kind(at)?, 8..=11 | 18) {
                id = word(self.types, at + 8)?;
            } else {
                return Ok(Some(at));
            }
        }
        Err(reject(0, "BTF type modifier chain"))
    }

    fn size(&self, id: u32, depth: usize) -> Result<u32, Box<Decision>> {
        if depth == 32 {
            return Err(unsupported(0, "map BTF type depth"));
        }
        let at = self.get(id)?;
        match self.kind(at)? {
            2 => Ok(8),
            1 | 4..=6 | 15 | 16 | 19 => word(self.types, at + 8),
            3 => self
                .size(word(self.types, at + 12)?, depth + 1)?
                .checked_mul(word(self.types, at + 20)?)
                .ok_or_else(|| reject(0, "map BTF array extent")),
            8..=11 | 14 | 18 => self.size(word(self.types, at + 8)?, depth + 1),
            _ => Err(unsupported(0, "map BTF value size kind")),
        }
    }

    fn managed(
        &self,
        at: usize,
        allocated: bool,
    ) -> Result<bool, Box<Decision>> {
        Ok(match self.name(at)? {
            b"bpf_spin_lock" | b"bpf_res_spin_lock" | b"bpf_list_head"
            | b"bpf_list_node" | b"bpf_rb_root" | b"bpf_rb_node"
            | b"bpf_refcount" => true,
            b"bpf_timer" | b"bpf_wq" | b"bpf_task_work" => !allocated,
            _ => false,
        })
    }

    fn plain(
        &self,
        id: u32,
        depth: usize,
        remaining: &mut usize,
        allocated: bool,
    ) -> Result<bool, Box<Decision>> {
        if depth == 32 || *remaining == 0 {
            return Err(unsupported(0, "map BTF layout complexity"));
        }
        *remaining -= 1;
        let at = self.get(id)?;
        match self.kind(at)? {
            1 | 6 | 16 | 19 => Ok(true),
            2 => {
                let mut target = word(self.types, at + 8)?;
                for _ in 0..32 {
                    if target == 0 {
                        return Ok(true);
                    }
                    let target_at = self.get(target)?;
                    match self.kind(target_at)? {
                        18 => {
                            if matches!(
                                self.name(target_at)?,
                                b"kptr" | b"kptr_untrusted" | b"percpu_kptr"
                            ) || !allocated
                                && self.name(target_at)? == b"uptr"
                            {
                                return Ok(false);
                            }
                            target = word(self.types, target_at + 8)?;
                        }
                        8..=11 => target = word(self.types, target_at + 8)?,
                        _ => return Ok(true),
                    }
                }
                Err(reject(0, "map BTF pointer type chain"))
            }
            3 => self.plain(
                word(self.types, at + 12)?,
                depth + 1,
                remaining,
                allocated,
            ),
            4 | 5 | 15 => {
                let kind = self.kind(at)?;
                if kind != 15 && self.managed(at, allocated)? {
                    return Ok(false);
                }
                let count = ((word(self.types, at + 4)?).low_half()).to_usize();
                for index in 0..count {
                    let member = at + 12 + index * 12;
                    let id = word(
                        self.types,
                        member + if kind == 15 { 0 } else { 4 },
                    )?;
                    if !self.plain(id, depth + 1, remaining, allocated)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            8..=11 | 14 | 18 => self.plain(
                word(self.types, at + 8)?,
                depth + 1,
                remaining,
                allocated,
            ),
            _ => Err(unsupported(0, "map BTF layout kind")),
        }
    }
}

impl ProgramBtf<'_> {
    pub fn per_cpu_layout(
        self,
        id: u32,
    ) -> Result<ObjectLayout, Box<Decision>> {
        fn scalars(
            table: &Table<'_>,
            at: usize,
            depth: usize,
            remaining: &mut usize,
        ) -> Result<bool, Box<Decision>> {
            if table.kind(at)? != 4 || depth >= 4 || table.managed(at, false)? {
                return Ok(false);
            }
            let count = ((word(table.types, at + 4)?).low_half()).to_usize();
            for index in 0..count {
                if *remaining == 0 {
                    return Err(unsupported(
                        0,
                        "per-CPU BTF layout complexity",
                    ));
                }
                *remaining -= 1;
                let id = word(table.types, at + 16 + index * 12)?;
                let Some(member) = table.resolved(id)? else {
                    return Ok(false);
                };
                match table.kind(member)? {
                    1 | 6 | 19 => {}
                    4 if scalars(table, member, depth + 1, remaining)? => {}
                    3 => {
                        if word(table.types, member + 20)? == 0 {
                            return Ok(false);
                        }
                        let Some(element) =
                            table.resolved(word(table.types, member + 12)?)?
                        else {
                            return Ok(false);
                        };
                        if !matches!(table.kind(element)?, 1 | 6 | 19) {
                            return Ok(false);
                        }
                    }
                    _ => return Ok(false),
                }
            }
            Ok(true)
        }
        let table = Table::read(self.bytes)?;
        let at = table.get(id)?;
        if !scalars(&table, at, 0, &mut 4096)? {
            return Err(reject(0, "per-CPU object scalar structure"));
        }
        let size = table.size(id, 0)?;
        if size > 512 {
            return Err(reject(0, "per-CPU object allocation size"));
        }
        Ok(ObjectLayout {
            size,
            fields: Vec::new(),
        })
    }

    pub fn allocation_layout(
        self,
        id: u32,
    ) -> Result<ObjectLayout, Box<Decision>> {
        let table = Table::read(self.bytes)?;
        let at = table.get(id)?;
        if !matches!(table.kind(at)?, 4 | 5) {
            return Err(reject(0, "allocated BTF structure kind"));
        }
        let size = table.size(id, 0)?;
        let fields = aggregate_fields(&table, id, 0, &mut 4096, true)?;
        if fields.len() > 11 {
            return Err(reject(0, "allocated BTF field capacity"));
        }
        let fields = field_layout(fields, size.to_usize())?;
        Ok(ObjectLayout { size, fields })
    }

    pub(super) fn exception_entry(
        self,
    ) -> Result<Option<usize>, Box<Decision>> {
        if self.functions.is_empty() {
            return Ok(None);
        }
        if !(8..=252).contains(&self.record_size)
            || !self.record_size.is_multiple_of(4)
            || !self.functions.len().is_multiple_of(self.record_size)
        {
            return Err(reject(0, "BTF function record dimensions"));
        }
        let table = Table::read(self.bytes)?;
        let main = word(self.functions, 4)?;
        let mut name = None;
        for &tag in &table.offsets {
            if table.kind(tag)? == 17
                && word(table.types, tag + 8)? == main
                && word(table.types, tag + 12)? == u32::MAX
                && let Some(value) =
                    table.name(tag)?.strip_prefix(b"exception_callback:")
                && name.replace(value).is_some()
            {
                return Err(reject(0, "multiple exception callback tags"));
            }
        }
        let Some(name) = name else { return Ok(None) };
        for record in self.functions.chunks_exact(self.record_size) {
            let function = table.get(word(record, 4)?)?;
            if table.kind(function)? == 12 && table.name(function)? == name {
                let entry = (word(record, 0)?).to_usize();
                if entry == 0 {
                    return Err(reject(0, "exception callback entry"));
                }
                return Ok(Some(entry));
            }
        }
        Err(reject(0, "exception callback function record"))
    }

    pub(super) fn functions(
        self,
        starts: &[usize],
        program_type: u32,
        attach_type: u32,
        kernel: Option<&KernelEnvironment<'_>>,
    ) -> Result<Vec<Function>, Box<Decision>> {
        if self.functions.is_empty() {
            return Ok(Vec::new());
        }
        if !(8..=252).contains(&self.record_size)
            || !self.record_size.is_multiple_of(4)
            || !self.functions.len().is_multiple_of(self.record_size)
            || self.functions.len() / self.record_size != starts.len()
        {
            return Err(reject(0, "BTF function record dimensions"));
        }
        let table = Table::read(self.bytes)?;
        let types = table.types;
        let get = |id| table.get(id);
        let context_names = kernel
            .map(|kernel| kernel.types.context_user_names(program_type))
            .transpose()
            .map_err(|error| type_error(0, error))?
            .unwrap_or_default();
        let main_id = word(self.functions, 4)?;
        let mut exception_name = None;
        for &tag in &table.offsets {
            if table.kind(tag)? == 17
                && word(types, tag + 8)? == main_id
                && word(types, tag + 12)? == u32::MAX
                && let Some(name) =
                    table.name(tag)?.strip_prefix(b"exception_callback:")
                && exception_name.replace(name).is_some()
            {
                return Err(reject(0, "multiple exception callback tags"));
            }
        }
        let mut result = Vec::with_capacity(starts.len());
        for (index, record) in
            self.functions.chunks_exact(self.record_size).enumerate()
        {
            let entry = (word(record, 0)?).to_usize();
            if entry != starts[index] || record[8..].iter().any(|&b| b != 0) {
                return Err(reject(entry, "BTF function layout"));
            }
            let function_id = word(record, 4)?;
            let function = get(function_id)?;
            let info = word(types, function + 4)?;
            if (info >> 24) & 31 != 12 || info.low_half() > 2 {
                return Err(reject(entry, "BTF function type"));
            }
            let prototype = get(word(types, function + 8)?)?;
            if (word(types, prototype + 4)? >> 24) & 31 != 13 {
                return Err(reject(entry, "BTF function prototype"));
            }
            let linkage = u32::from(info.low_half());
            let exception_callback =
                exception_name == Some(table.name(function)?);
            if exception_callback && (entry == 0 || linkage != 1) {
                return Err(reject(entry, "exception callback linkage"));
            }
            let count = ((word(types, prototype + 4)?).low_half()).to_usize();
            let mut argument_count = (count <= 5).then_some(count);
            let mut invalid_arguments = count > 5;
            let mut context_arguments = 0;
            let mut arena_arguments = 0;
            let mut dynptr_arguments = 0;
            let mut memory_arguments = [None; 5];
            let mut kernel_arguments = [None; 5];
            for argument in 0..count {
                let mut id = word(types, prototype + 12 + argument * 8 + 4)?;
                let mut scalar = false;
                for _ in 0..32 {
                    if id == 0 {
                        break;
                    }
                    let at = get(id)?;
                    match table.kind(at)? {
                        8..=11 => id = word(types, at + 8)?,
                        1 | 6 | 19 => {
                            scalar = word(types, at + 8)? <= 8;
                            break;
                        }
                        _ => break,
                    }
                }
                if scalar {
                    for &tag in &table.offsets {
                        if table.kind(tag)? == 17
                            && word(types, tag + 8)? == function_id
                            && word(types, tag + 12)?
                                == argument.to_u64().low_half()
                            && table.name(tag)?.starts_with(b"arg:")
                        {
                            argument_count = None;
                        }
                    }
                } else {
                    let mut context_tag = false;
                    let mut other_tag = false;
                    let mut tags = 0u8;
                    for &tag in &table.offsets {
                        if table.kind(tag)? == 17
                            && word(types, tag + 8)? == function_id
                            && word(types, tag + 12)?
                                == argument.to_u64().low_half()
                        {
                            match table.name(tag)? {
                                b"arg:ctx" => context_tag = true,
                                b"arg:nonnull" => {
                                    other_tag = true;
                                    tags |= 1;
                                }
                                b"arg:trusted" => {
                                    other_tag = true;
                                    tags |= 2;
                                }
                                b"arg:untrusted" => {
                                    other_tag = true;
                                    tags |= 4;
                                }
                                b"arg:nullable" => {
                                    other_tag = true;
                                    tags |= 8;
                                }
                                b"arg:arena" => {
                                    other_tag = true;
                                    tags |= 32;
                                }
                                name if name.starts_with(b"arg:") => {
                                    other_tag = true;
                                    tags |= 16;
                                }
                                _ => {}
                            }
                        }
                    }
                    if tags & 32 != 0 {
                        if tags != 32 || context_tag {
                            return Err(reject(
                                0,
                                "arena argument tag combination",
                            ));
                        }
                        let pointer = table.resolved(id)?.ok_or_else(|| {
                            reject(0, "arena argument pointer type")
                        })?;
                        if table.kind(pointer)? != 2 {
                            return Err(reject(
                                0,
                                "arena argument pointer type",
                            ));
                        }
                        arena_arguments |= 1 << argument;
                        continue;
                    }
                    if tags & 4 != 0 && (tags != 4 || context_tag) {
                        return Err(reject(
                            0,
                            "untrusted argument tag combination",
                        ));
                    }
                    if tags & 2 != 0 && tags & 1 != 0 {
                        return Err(reject(
                            0,
                            "trusted argument tag combination",
                        ));
                    }
                    let is_context = if let Some(pointer) =
                        table.resolved(id)?
                    {
                        if table.kind(pointer)? == 2 {
                            let target =
                                table.resolved(word(types, pointer + 8)?)?;
                            let canonical: &[u8] = match program_type {
                                1 | 3 | 4 | 8 | 10 | 11 | 12 | 14 | 19 | 22 => {
                                    b"__sk_buff"
                                }
                                2 => b"pt_regs",
                                6 => b"xdp_md",
                                7 => b"bpf_perf_event_data",
                                9 => b"bpf_sock",
                                13 => b"bpf_sock_ops",
                                15 => b"bpf_sock",
                                16 => b"sk_msg_md",
                                17 | 24 => b"bpf_raw_tracepoint_args",
                                18 => b"bpf_sock_addr",
                                21 => b"sk_reuseport_md",
                                23 => b"bpf_sysctl",
                                25 => b"bpf_sockopt",
                                30 => b"bpf_sk_lookup",
                                _ => b"",
                            };
                            match target {
                                None => context_tag,
                                Some(target) => {
                                    let kind = table.kind(target)?;
                                    let name = table.name(target)?;
                                    let named = kind == 4
                                        && ((!canonical.is_empty()
                                            && name == canonical)
                                            || context_names.iter().any(
                                                |candidate| {
                                                    candidate.as_slice() == name
                                                },
                                            ));
                                    named || context_tag && (
                                        matches!(program_type, 5 | 28 | 31)
                                        || program_type == 7 && kind == 4 && name == b"pt_regs"
                                        || matches!(program_type, 17 | 24 | 27 | 29) && kind == 1 && word(types, target + 8)? == 8
                                        || program_type == 26 && (
                                            matches!(attach_type, 23..=26 | 58) && kind == 1 && word(types, target + 8)? == 8
                                            || attach_type == 23 && kind == 4 && name == b"bpf_raw_tracepoint_args"
                                            || attach_type == 28 && kind == 4 && name.starts_with(b"bpf_iter__")
                                        )
                                    )
                                }
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if is_context && !other_tag && argument < 5 {
                        context_arguments |= 1 << argument;
                    } else {
                        let pointer = table.resolved(id)?;
                        let target_id = pointer
                            .filter(|&at| table.kind(at).ok() == Some(2))
                            .map(|at| word(types, at + 8))
                            .transpose()?;
                        let target = target_id
                            .map(|id| table.resolved(id))
                            .transpose()?
                            .flatten();
                        if argument < 5
                            && target.is_some_and(|at| {
                                (table.kind(at).is_ok_and(|kind| kind == 4)
                                    || table
                                        .kind(at)
                                        .is_ok_and(|kind| kind == 7)
                                        && word(types, at + 4)
                                            .is_ok_and(|info| info >> 31 == 0))
                                    && table
                                        .name(at)
                                        .is_ok_and(|name| name == b"bpf_dynptr")
                            })
                        {
                            if tags != 0 || context_tag {
                                return Err(reject(
                                    0,
                                    "dynamic pointer argument tags",
                                ));
                            }
                            dynptr_arguments |= 1 << argument;
                            continue;
                        }
                        if argument < 5
                            && !context_tag
                            && tags & 16 == 0
                            && let Some(target_id) = target_id
                        {
                            if tags == 4
                                && target.is_none_or(|at| {
                                    matches!(
                                        table.kind(at),
                                        Ok(1 | 6 | 16 | 19)
                                    )
                                })
                            {
                                memory_arguments[argument] =
                                    Some((0, false, true));
                                continue;
                            }
                            if matches!(tags, 2 | 4 | 10) {
                                if let (Some(target), Some(kernel)) =
                                    (target, kernel)
                                    && matches!(table.kind(target)?, 4 | 5)
                                {
                                    let name = table.name(target)?;
                                    let end = name
                                        .windows(3)
                                        .position(|s| s == b"___")
                                        .unwrap_or(name.len());
                                    match kernel
                                        .types
                                        .resolve_struct(&name[..end])
                                    {
                                        Ok(target) => {
                                            kernel_arguments[argument] = Some(
                                                (target, tags == 10, tags != 4),
                                            );
                                            continue;
                                        }
                                        Err(TypeError::Unsupported(
                                            "kernel struct name unavailable",
                                        )) => {
                                            return Err(reject(
                                                0,
                                                "global argument kernel type identity",
                                            ));
                                        }
                                        Err(error) => {
                                            return Err(type_error(0, error));
                                        }
                                    }
                                }
                            } else if matches!(tags, 0 | 1)
                                && let Ok(size) = table.size(target_id, 0)
                                && size < 1 << 29
                            {
                                memory_arguments[argument] =
                                    Some((size, tags == 0, false));
                                continue;
                            }
                        }
                        invalid_arguments |= target.is_some_and(|at| {
                            table.kind(at).is_ok_and(|kind| kind == 7)
                        });
                        argument_count = None;
                    }
                }
            }
            let mut returned = word(types, prototype + 8)?;
            let mut scalar_return = false;
            for depth in 0..=32 {
                if returned == 0 {
                    break;
                }
                let at = get(returned)?;
                let kind = (word(types, at + 4)? >> 24) & 31;
                if matches!(kind, 8..=11 | 18) {
                    if depth == 32 {
                        return Err(reject(entry, "BTF return type chain"));
                    }
                    returned = word(types, at + 8)?;
                } else {
                    scalar_return = matches!(kind, 6 | 19)
                        || kind == 1 && word(types, at + 8)? <= 8;
                    break;
                }
            }
            if exception_callback
                && (!scalar_return
                    || argument_count != Some(1)
                    || context_arguments != 0
                    || arena_arguments != 0
                    || dynptr_arguments != 0
                    || memory_arguments.iter().any(Option::is_some)
                    || kernel_arguments.iter().any(Option::is_some))
            {
                return Err(reject(
                    entry,
                    "exception callback scalar signature",
                ));
            }
            result.push(Function {
                linkage,
                exception_callback,
                scalar_return,
                argument_count,
                invalid_arguments,
                context_arguments,
                arena_arguments,
                dynptr_arguments,
                memory_arguments,
                kernel_arguments,
            });
        }
        if exception_name.is_some()
            && !result.iter().any(|function| function.exception_callback)
        {
            return Err(reject(0, "exception callback function record"));
        }
        Ok(result)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MapField {
    pub offset: usize,
    pub lock: bool,
    timer: bool,
    pub opaque: Option<Opaque>,
    pub graph: Option<GraphTarget>,
    referenced: bool,
    restricted: bool,
    pinned: bool,
    target: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjectLayout {
    pub size: u32,
    pub fields: Vec<MapField>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GraphTarget {
    pub type_id: u32,
    pub node_offset: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Opaque {
    WorkQueue,
    TaskWork,
    ResourceLock,
    ListHead,
    ListNode,
    TreeRoot,
    TreeNode,
    Refcount,
}

impl Opaque {
    fn size(self) -> usize {
        match self {
            Self::WorkQueue | Self::ListHead | Self::TreeRoot => 16,
            Self::TaskWork => 8,
            Self::ResourceLock | Self::Refcount => 4,
            Self::ListNode => 24,
            Self::TreeNode => 32,
        }
    }

    fn alignment(self) -> usize {
        if matches!(self, Self::ResourceLock | Self::Refcount) {
            4
        } else {
            8
        }
    }
}

impl MapField {
    pub fn is_timer(self) -> bool {
        self.timer
    }

    pub fn pointer_target(self) -> Option<u32> {
        (self.target != 0).then_some(self.target)
    }

    pub fn owns_pointer(self) -> bool {
        self.target != 0 && self.referenced && !self.pinned
    }

    pub fn per_cpu_pointer(self) -> bool {
        self.owns_pointer() && self.restricted
    }

    pub fn size(self) -> usize {
        if self.lock {
            4
        } else if self.timer {
            16
        } else if let Some(opaque) = self.opaque {
            opaque.size()
        } else {
            8
        }
    }
}

/// The map owner supplies the loaded object's BTF, and field layouts come from
/// that BTF alone, apart from inference and from other admission engines.
pub fn map_fields(map: &MapInfo) -> Result<Vec<MapField>, Box<Decision>> {
    if map.btf_value_type_id == 0 {
        return Ok(Vec::new());
    }
    let bytes = map
        .btf
        .as_deref()
        .ok_or_else(|| unsupported(0, "map BTF bytes"))?;
    let table = Table::read(bytes)?;
    if table.size(map.btf_value_type_id, 0)? != map.value_size {
        return Err(reject(0, "map BTF value size"));
    }
    let fields =
        aggregate_fields(&table, map.btf_value_type_id, 0, &mut 4096, false)?;
    // Linux discards the whole managed-field record when its fixed capacity
    // is exceeded. The loaded map remains an ordinary byte region.
    if fields.len() > 11 {
        return Ok(Vec::new());
    }
    field_layout(fields, map.value_size.to_usize())
}

fn field_layout(
    mut fields: Vec<MapField>,
    size: usize,
) -> Result<Vec<MapField>, Box<Decision>> {
    fields.sort_by_key(|field| field.offset);
    let mut end = 0;
    for field in &fields {
        if field.offset < end {
            return Err(reject(0, "overlapping map BTF fields"));
        }
        end = field
            .offset
            .checked_add(field.size())
            .ok_or_else(|| reject(0, "map BTF field extent"))?;
        if end > size {
            return Err(reject(0, "map BTF field bounds"));
        }
    }
    let spin = fields.iter().any(|field| field.lock);
    let resource = fields
        .iter()
        .any(|field| field.opaque == Some(Opaque::ResourceLock));
    if spin && resource {
        return Err(reject(0, "mixed object lock kinds"));
    }
    if fields.iter().any(|field| {
        matches!(field.opaque, Some(Opaque::ListHead | Opaque::TreeRoot))
    }) && !spin
        && !resource
    {
        return Err(reject(0, "graph root lock field"));
    }
    if fields
        .iter()
        .any(|field| field.opaque == Some(Opaque::ListNode))
        && fields
            .iter()
            .any(|field| field.opaque == Some(Opaque::TreeNode))
        && !fields
            .iter()
            .any(|field| field.opaque == Some(Opaque::Refcount))
    {
        return Err(reject(0, "multiple graph node kinds require refcount"));
    }
    Ok(fields)
}

fn aggregate_fields(
    table: &Table<'_>,
    id: u32,
    depth: usize,
    remaining: &mut usize,
    allocated: bool,
) -> Result<Vec<MapField>, Box<Decision>> {
    if depth == 32 || *remaining == 0 {
        return Err(unsupported(0, "map BTF field complexity"));
    }
    *remaining -= 1;
    if table.plain(id, 0, &mut 4096, allocated)? {
        return Ok(Vec::new());
    }
    let root = table.get(id)?;
    let root_kind = table.kind(root)?;
    if !matches!(root_kind, 4 | 5 | 15) || table.managed(root, allocated)? {
        return Err(unsupported(0, "managed map BTF root kind"));
    }
    let value_size = (table.size(id, 0)?).to_usize();
    let mut fields = Vec::new();
    let mut unique = 0u32;
    let count = ((word(table.types, root + 4)?).low_half()).to_usize();
    let bitfields = root_kind != 15 && word(table.types, root + 4)? >> 31 != 0;
    for index in 0..count {
        let member = root + 12 + index * 12;
        let (member_id, raw_offset) = if root_kind == 15 {
            let variable = table.get(word(table.types, member)?)?;
            if table.kind(variable)? != 14 {
                return Err(reject(0, "map data section variable type"));
            }
            let member_id = word(table.types, variable + 8)?;
            if table.size(member_id, 0)? != word(table.types, member + 8)? {
                return Err(unsupported(0, "map data section variable extent"));
            }
            (
                member_id,
                word(table.types, member + 4)?
                    .checked_mul(8)
                    .ok_or_else(|| reject(0, "map data section offset"))?,
            )
        } else {
            (
                word(table.types, member + 4)?,
                word(table.types, member + 8)?,
            )
        };
        let bit_offset = if bitfields {
            raw_offset & 0xffffff
        } else {
            raw_offset
        };
        let mut at = table.get(member_id)?;
        if table.plain(member_id, 0, &mut 4096, allocated)? {
            continue;
        }
        let offset = bit_offset.to_usize() / 8;
        if bit_offset % 8 != 0 || bitfields && raw_offset >> 24 != 0 {
            return Err(reject(0, "managed map BTF bit field"));
        }
        let mut element_id = member_id;
        let mut elements = 1usize;
        let mut dimensions = 0;
        while table.kind(at)? == 3 {
            if dimensions == 32 {
                return Err(unsupported(0, "map BTF array dimensions"));
            }
            dimensions += 1;
            elements = elements
                .checked_mul((word(table.types, at + 20)?).to_usize())
                .ok_or_else(|| reject(0, "map BTF array count"))?;
            element_id = word(table.types, at + 12)?;
            at = table.get(element_id)?;
        }
        if elements == 0 {
            continue;
        }
        if matches!(table.kind(at)?, 4 | 5) && !table.managed(at, allocated)? {
            let nested = aggregate_fields(
                table,
                element_id,
                depth + 1,
                remaining,
                allocated,
            )?;
            append_fields(
                &mut fields,
                &nested,
                offset,
                elements,
                (table.size(element_id, 0)?).to_usize(),
                value_size,
                remaining,
            )?;
            continue;
        }
        // Linux recognizes volatile on the pointer itself.
        if table.kind(at)? == 9 {
            at = table.get(word(table.types, at + 8)?)?;
        }
        if table.kind(at)? == 4 && table.name(at)? == b"bpf_spin_lock" {
            if bit_offset % 32 != 0
                || bitfields && raw_offset >> 24 != 0
                || word(table.types, at + 8)? != 4
                || offset.checked_add(4).is_none_or(|end| end > value_size)
                || unique & 1 != 0
                || elements != 1
            {
                return Err(reject(0, "map spin lock BTF layout"));
            }
            unique |= 1;
            fields.push(MapField {
                offset,
                lock: true,
                timer: false,
                opaque: None,
                graph: None,
                referenced: false,
                restricted: true,
                pinned: false,
                target: 0,
            });
            continue;
        }
        if !allocated && table.kind(at)? == 4 && table.name(at)? == b"bpf_timer"
        {
            if bit_offset % 64 != 0
                || bitfields && raw_offset >> 24 != 0
                || word(table.types, at + 8)? != 16
                || offset.checked_add(16).is_none_or(|end| end > value_size)
                || unique & 2 != 0
                || elements != 1
            {
                return Err(reject(0, "map timer BTF layout"));
            }
            unique |= 2;
            fields.push(MapField {
                offset,
                lock: false,
                timer: true,
                opaque: None,
                graph: None,
                referenced: false,
                restricted: true,
                pinned: false,
                target: 0,
            });
            continue;
        }
        if table.kind(at)? == 4 {
            let opaque = match table.name(at)? {
                b"bpf_wq" if !allocated => Some(Opaque::WorkQueue),
                b"bpf_task_work" if !allocated => Some(Opaque::TaskWork),
                b"bpf_res_spin_lock" => Some(Opaque::ResourceLock),
                b"bpf_list_head" => Some(Opaque::ListHead),
                b"bpf_rb_root" => Some(Opaque::TreeRoot),
                b"bpf_list_node" if allocated => Some(Opaque::ListNode),
                b"bpf_rb_node" if allocated => Some(Opaque::TreeNode),
                b"bpf_list_node" | b"bpf_rb_node" => continue,
                b"bpf_refcount" => Some(Opaque::Refcount),
                _ => None,
            };
            if let Some(opaque) = opaque {
                let flag = match opaque {
                    Opaque::WorkQueue => 4,
                    Opaque::TaskWork => 8,
                    Opaque::ResourceLock => 16,
                    _ => 0,
                };
                let alignment = opaque.alignment() * 8;
                if !bit_offset.to_usize().is_multiple_of(alignment)
                    || bitfields && raw_offset >> 24 != 0
                    || (word(table.types, at + 8)?).to_usize() != opaque.size()
                    || offset
                        .checked_add(opaque.size())
                        .is_none_or(|end| end > value_size)
                    || unique & flag != 0
                    || elements != 1
                        && !matches!(
                            opaque,
                            Opaque::ListHead | Opaque::TreeRoot
                        )
                {
                    return Err(reject(0, "opaque map field layout"));
                }
                unique |= flag;
                let graph =
                    if matches!(opaque, Opaque::ListHead | Opaque::TreeRoot) {
                        let (owner, component) = if root_kind == 15 {
                            (word(table.types, member)?, u32::MAX)
                        } else {
                            (id, index.to_u64().low_half())
                        };
                        Some(graph_target(table, owner, component, opaque)?)
                    } else {
                        None
                    };
                let field = MapField {
                    offset: 0,
                    lock: false,
                    timer: false,
                    opaque: Some(opaque),
                    graph,
                    referenced: false,
                    restricted: true,
                    pinned: false,
                    target: 0,
                };
                append_fields(
                    &mut fields,
                    &[field],
                    offset,
                    elements,
                    opaque.size(),
                    value_size,
                    remaining,
                )?;
                continue;
            }
        }
        match table.kind(at)? {
            1 | 6 | 16 | 19 => continue,
            2 => {}
            _ => return Err(unsupported(0, "nested or managed map BTF field")),
        }
        let target = word(table.types, at + 8)?;
        if target == 0 {
            continue;
        }
        let target = table.get(target)?;
        if table.kind(target)? != 18
            || word(table.types, target + 4)? >> 31 != 0
        {
            continue;
        }
        let (referenced, restricted, pinned) = match table.name(target)? {
            b"kptr_untrusted" => (false, false, false),
            b"kptr" => (true, false, false),
            b"percpu_kptr" => (true, true, false),
            b"uptr" => (true, true, true),
            _ => return Err(unsupported(0, "map pointer type tag")),
        };
        if allocated && pinned {
            continue;
        }
        if bit_offset % 64 != 0
            || bitfields && raw_offset >> 24 != 0
            || offset.checked_add(8).is_none_or(|end| end > value_size)
        {
            return Err(reject(0, "map pointer BTF layout"));
        }
        fields.push(MapField {
            offset,
            lock: false,
            timer: false,
            opaque: None,
            graph: None,
            referenced,
            restricted,
            pinned,
            target: word(table.types, target + 8)?,
        });
        if elements > 1 {
            let field = fields.pop().unwrap();
            append_fields(
                &mut fields,
                &[MapField { offset: 0, ..field }],
                offset,
                elements,
                8,
                value_size,
                remaining,
            )?;
        }
    }
    Ok(fields)
}

fn graph_target(
    table: &Table<'_>,
    owner: u32,
    component: u32,
    kind: Opaque,
) -> Result<GraphTarget, Box<Decision>> {
    let mut declaration = None;
    for &at in &table.offsets {
        if table.kind(at)? == 17
            && word(table.types, at + 8)? == owner
            && word(table.types, at + 12)? == component
            && let Some(value) = table.name(at)?.strip_prefix(b"contains:")
            && declaration.replace(value).is_some()
        {
            return Err(reject(0, "duplicate graph containment tag"));
        }
    }
    let declaration =
        declaration.ok_or_else(|| reject(0, "graph containment tag"))?;
    let separator = declaration
        .iter()
        .position(|&byte| byte == b':')
        .ok_or_else(|| reject(0, "graph containment syntax"))?;
    let (name, member_name) =
        (&declaration[..separator], &declaration[separator + 1..]);
    if name.is_empty() || member_name.is_empty() {
        return Err(reject(0, "graph containment name"));
    }
    let mut target = None;
    for (index, &at) in table.offsets.iter().enumerate() {
        if table.kind(at)? == 4
            && table.name(at)? == name
            && target
                .replace((index.to_u64().low_half() + 1, at))
                .is_some()
        {
            return Err(reject(0, "ambiguous graph node type"));
        }
    }
    let (type_id, at) = target.ok_or_else(|| reject(0, "graph node type"))?;
    let node_kind = if kind == Opaque::ListHead {
        Opaque::ListNode
    } else {
        Opaque::TreeNode
    };
    let node_name = if kind == Opaque::ListHead {
        &b"bpf_list_node"[..]
    } else {
        &b"bpf_rb_node"[..]
    };
    let info = word(table.types, at + 4)?;
    let size = (word(table.types, at + 8)?).to_usize();
    let mut found = None;
    for member in 0..info.low_half().to_usize() {
        let field = at + 12 + member * 12;
        if table.name(field)? != member_name {
            continue;
        }
        if found.is_some() {
            return Err(reject(0, "duplicate graph node member"));
        }
        let node = table.get(word(table.types, field + 4)?)?;
        let raw = word(table.types, field + 8)?;
        let bits = if info >> 31 != 0 { raw & 0xffffff } else { raw };
        if table.kind(node)? != 4
            || table.name(node)? != node_name
            || (word(table.types, node + 8)?).to_usize() != node_kind.size()
            || info >> 31 != 0 && raw >> 24 != 0
            || bits % 64 != 0
            || (bits.to_usize() / 8)
                .checked_add(node_kind.size())
                .is_none_or(|end| end > size)
        {
            return Err(reject(0, "graph node member layout"));
        }
        found = Some(bits / 8);
    }
    Ok(GraphTarget {
        type_id,
        node_offset: found.ok_or_else(|| reject(0, "graph node member"))?,
    })
}

fn append_fields(
    destination: &mut Vec<MapField>,
    fields: &[MapField],
    offset: usize,
    elements: usize,
    stride: usize,
    size: usize,
    remaining: &mut usize,
) -> Result<(), Box<Decision>> {
    if fields.is_empty() {
        return Ok(());
    }
    if elements > 1
        && fields.iter().any(|field| {
            field.lock
                || field.timer
                || field.opaque.is_some_and(|kind| {
                    !matches!(kind, Opaque::ListHead | Opaque::TreeRoot)
                })
        })
    {
        return Err(reject(0, "repeated unique map BTF field"));
    }
    let count = fields
        .len()
        .checked_mul(elements)
        .ok_or_else(|| reject(0, "map BTF field count"))?;
    if count > *remaining {
        return Err(unsupported(0, "map BTF field complexity"));
    }
    *remaining -= count;
    for element in 0..elements {
        let base = element
            .checked_mul(stride)
            .and_then(|n| n.checked_add(offset))
            .ok_or_else(|| reject(0, "map BTF array offset"))?;
        for field in fields {
            let offset = base
                .checked_add(field.offset)
                .ok_or_else(|| reject(0, "nested map BTF offset"))?;
            if offset
                .checked_add(field.size())
                .is_none_or(|end| end > size)
            {
                return Err(reject(0, "nested map BTF bounds"));
            }
            let alignment = if field.lock {
                4
            } else {
                field.opaque.map_or(8, Opaque::alignment)
            };
            if offset % alignment != 0 {
                return Err(reject(0, "nested map BTF alignment"));
            }
            destination.push(MapField { offset, ..*field });
        }
    }
    Ok(())
}

pub(super) fn timer_offset(
    map: &MapInfo,
) -> Result<Option<u64>, Box<Decision>> {
    Ok(map_fields(map)?
        .iter()
        .rev()
        .find(|field| field.timer)
        .map(|field| field.offset.to_u64()))
}

pub(super) fn opaque_offset(
    map: &MapInfo,
    kind: Opaque,
) -> Result<Option<u64>, Box<Decision>> {
    Ok(map_fields(map)?
        .iter()
        .rev()
        .find(|field| field.opaque == Some(kind))
        .map(|field| field.offset.to_u64()))
}

pub(super) fn map_access(
    pc: usize,
    map: &MapInfo,
    fixed: i64,
    offset: Number,
    width: usize,
    instruction: Option<(Instruction, Option<Value>)>,
) -> Result<Option<MapField>, Box<Decision>> {
    let fields = map_fields(map)?;
    let address = offset.displaced(fixed);
    let (lo, hi) = address.signed_bounds();
    for field in fields {
        if lo
            >= (field.offset
                + if field.lock {
                    4
                } else if field.timer {
                    16
                } else if let Some(opaque) = field.opaque {
                    opaque.size()
                } else {
                    8
                })
            .to_i64()
            || field.offset.to_i64() >= hi.saturating_add(width.to_i64())
        {
            continue;
        }
        if field.lock {
            return Err(reject(pc, "direct spin lock field access"));
        }
        if field.timer {
            return Err(reject(pc, "direct timer field access"));
        }
        if field.opaque.is_some() {
            return Err(reject(pc, "direct opaque map field access"));
        }
        let (instruction, stored) = instruction
            .ok_or_else(|| reject(pc, "indirect map pointer field access"))?;
        if offset.exact().is_none() {
            return Err(reject(pc, "variable map pointer field offset"));
        }
        if address.exact() != Some(field.offset.to_u64()) || width != 8 {
            return Err(reject(pc, "map pointer field access extent"));
        }
        if instruction.code & 0xe0 != 0x60 {
            return Err(reject(pc, "map pointer field instruction mode"));
        }
        if let Some(stored) = stored {
            if field.referenced {
                return Err(reject(pc, "direct store to owned map pointer"));
            }
            if stored == Value::Scalar(Some(0)) {
                return Ok(None);
            }
            if stored.scalar().is_some() {
                return Err(reject(pc, "nonzero scalar in map pointer field"));
            }
            if !matches!(stored, Value::Kernel(_)) {
                return Err(reject(pc, "map pointer store kind"));
            }
        }
        return Ok(Some(field));
    }
    Ok(None)
}

pub(super) fn type_error(pc: usize, error: TypeError) -> Box<Decision> {
    match error {
        TypeError::Rejected(reason) => reject(pc, reason),
        TypeError::Unsupported(reason) => unsupported(pc, reason),
    }
}

enum FieldTarget {
    Kernel(KernelType),
    Local(u32),
}

fn field_target(
    pc: usize,
    bytes: &[u8],
    types: &super::KernelTypes,
    field: MapField,
) -> Result<FieldTarget, Box<Decision>> {
    let table = Table::read(bytes)?;
    let mut id = field.target;
    for _ in 0..32 {
        let at = table.get(id)?;
        match table.kind(at)? {
            8..=11 => id = word(table.types, at + 8)?,
            4 => {
                if field.restricted && field.referenced && !field.pinned {
                    return Ok(FieldTarget::Local(id));
                }
                return Ok(
                    match types
                        .find_struct(table.name(at)?)
                        .map_err(|error| type_error(pc, error))?
                    {
                        Some(target) => FieldTarget::Kernel(target),
                        None => FieldTarget::Local(id),
                    },
                );
            }
            _ => return Err(unsupported(pc, "map pointer target kind")),
        }
    }
    Err(reject(pc, "map pointer target chain"))
}

fn local_btf<'a>(
    pc: usize,
    map: &MapInfo,
    program: Option<ProgramBtf<'a>>,
) -> Result<ProgramBtf<'a>, Box<Decision>> {
    let program =
        program.ok_or_else(|| unsupported(pc, "local pointer program BTF"))?;
    if map.btf.as_deref() != Some(program.bytes) {
        return Err(unsupported(pc, "local pointer cross-object BTF identity"));
    }
    Ok(program)
}

pub(super) fn map_pointer(
    state: &mut super::State,
    inputs: Inputs<'_>,
    map: usize,
    field: MapField,
    stored: Option<Value>,
    identity: usize,
    in_rcu: bool,
) -> Result<Option<Value>, Box<Decision>> {
    let Inputs {
        maps,
        btf: program_btf,
        kernel,
        ..
    } = inputs;
    let pc = state.pc;
    if field.pinned {
        if stored.is_some() {
            return Err(reject(pc, "pinned map pointer store"));
        }
        let bytes = maps[map]
            .btf
            .as_deref()
            .ok_or_else(|| unsupported(pc, "map BTF bytes"))?;
        let size = Table::read(bytes)?.size(field.target, 0)?;
        if size == 0 {
            return Err(reject(pc, "pinned map pointer size"));
        }
        return Ok(Some(Value::Memory(super::memory::Region {
            bounds: super::Allocation {
                identity,
                nullable: true,
                size,
                fixed: 0,
                offset: Number::constant(0),
            },
            read_only: false,
            untrusted: false,
            rcu: false,
            fixed_only: false,
            reference: None,
            dynptr: None,
            local_type: None,
        })));
    }
    let per_cpu = field.restricted && field.referenced;
    let owner = &maps[map];
    let target = match field_target(
        pc,
        owner
            .btf
            .as_deref()
            .ok_or_else(|| unsupported(pc, "map BTF bytes"))?,
        owner
            .kernel_types
            .as_ref()
            .ok_or_else(|| unsupported(pc, "kernel BTF catalog"))?,
        field,
    )? {
        FieldTarget::Kernel(target) => target,
        FieldTarget::Local(type_id) => {
            if stored.is_some() {
                if field.referenced {
                    return Err(reject(pc, "owning map pointer store"));
                }
                return Err(unsupported(pc, "local untrusted pointer store"));
            }
            let program = local_btf(pc, owner, program_btf)?;
            let Value::Memory(mut region) = super::object::result_region(
                state, program, type_id, 0, identity, true, false,
            )?
            else {
                unreachable!()
            };
            let rcu = field.referenced && in_rcu;
            let local = region.local_type.as_mut().unwrap();
            local.rcu = rcu;
            local.per_cpu = per_cpu && rcu;
            local.non_owning = rcu
                && state.object_layouts[&type_id].fields.iter().any(|field| {
                    matches!(
                        field.opaque,
                        Some(Opaque::ListNode | Opaque::TreeNode)
                    )
                });
            region.untrusted = !rcu;
            region.read_only = !rcu;
            return Ok(Some(Value::Memory(region)));
        }
    };
    if let Some(Value::Kernel(source)) = stored {
        let destination = owner
            .kernel_types
            .as_ref()
            .ok_or_else(|| unsupported(pc, "kernel BTF catalog"))?;
        let origin = source.owner.catalog(pc, maps, kernel)?;
        if !Arc::ptr_eq(origin, destination) {
            return Err(unsupported(pc, "cross-catalog kernel pointer"));
        }
        if source.variable.exact() != Some(0)
            || !origin
                .matches_at(source.target, source.offset, target, false)
                .map_err(|error| type_error(pc, error))?
        {
            return Err(reject(pc, "map pointer target identity"));
        }
        Ok(None)
    } else if stored.is_none() {
        let rcu = if field.referenced && in_rcu {
            kernel
                .and_then(|kernel| kernel.rcu_protected_types)
                .ok_or_else(|| unsupported(pc, "RCU object type registration"))?
                .contains(&target)
        } else {
            false
        };
        Ok(Some(Value::Kernel(KernelPointer {
            owner: KernelOwner::Map(map),
            target,
            offset: 0,
            variable: Number::constant(0),
            nullable: true,
            borrowed: field.referenced,
            trusted: Some(false),
            untrusted: !rcu,
            rcu,
            reference: None,
            null_releases: false,
            identity,
        })))
    } else {
        Err(reject(pc, "map pointer store kind"))
    }
}

pub(super) fn exchange(
    state: &mut super::State,
    maps: &[MapInfo],
    destination: Value,
    source: Value,
    identity: usize,
    kernel: Option<&KernelEnvironment<'_>>,
    program_btf: Option<ProgramBtf<'_>>,
) -> Result<Value, Box<Decision>> {
    let pc = state.pc;
    let (owner, bytes, fields, fixed, offset) =
        if let Some((map, fixed, offset)) = destination.map_address() {
            let bytes = maps[map]
                .btf
                .as_deref()
                .ok_or_else(|| unsupported(pc, "map BTF bytes"))?;
            (
                KernelOwner::Map(map),
                bytes,
                map_fields(&maps[map])?,
                fixed,
                offset,
            )
        } else if let Value::Memory(region) = destination {
            if region.untrusted || region.read_only {
                return Err(reject(pc, "pointer exchange object lifetime"));
            }
            let (_, _, _, fields) =
                super::object::location(state, destination, maps)?;
            let program = program_btf
                .ok_or_else(|| unsupported(pc, "allocated object BTF bytes"))?;
            (
                KernelOwner::Program,
                program.bytes,
                fields,
                region.bounds.fixed,
                region.bounds.offset,
            )
        } else {
            return Err(reject(pc, "pointer exchange destination kind"));
        };
    if offset.exact() != Some(0) || fixed < 0 || fixed % 8 != 0 {
        return Err(reject(pc, "pointer exchange map offset"));
    }
    let field = fields
        .iter()
        .find(|field| field.offset == fixed.to_usize())
        .ok_or_else(|| reject(pc, "pointer exchange map field"))?;
    if !field.referenced {
        return Err(reject(pc, "pointer exchange ownership"));
    }
    if field.pinned {
        return Err(reject(pc, "pinned map pointer exchange"));
    }
    let per_cpu = field.restricted;
    let catalog = owner.catalog(pc, maps, kernel)?;
    let target = match field_target(pc, bytes, catalog, *field)? {
        FieldTarget::Kernel(target) => target,
        FieldTarget::Local(type_id) => {
            let program = program_btf
                .ok_or_else(|| unsupported(pc, "local pointer program BTF"))?;
            if bytes != program.bytes {
                return Err(unsupported(
                    pc,
                    "local pointer cross-object BTF identity",
                ));
            }
            if source != Value::Scalar(Some(0)) {
                let Value::Memory(region) = source else {
                    return Err(reject(
                        pc,
                        "local pointer exchange source kind",
                    ));
                };
                if region.bounds.nullable
                    || region.untrusted
                    || region.bounds.fixed != 0
                    || region.bounds.offset.exact() != Some(0)
                    || region.local_type.map(|local| local.id) != Some(type_id)
                    || region.local_type.map(|local| local.per_cpu)
                        != Some(per_cpu)
                    || !region
                        .reference
                        .is_some_and(|id| state.references.contains(&id))
                {
                    return Err(reject(
                        pc,
                        "local pointer exchange owning source",
                    ));
                }
            }
            let Value::Memory(mut region) = super::object::result_region(
                state, program, type_id, 0, identity, true, true,
            )?
            else {
                unreachable!()
            };
            region.local_type.as_mut().unwrap().per_cpu = per_cpu;
            return Ok(Value::Memory(region));
        }
    };
    if source != Value::Scalar(Some(0)) {
        let Value::Kernel(pointer) = source else {
            return Err(reject(pc, "pointer exchange source kind"));
        };
        if pointer.nullable
            || pointer.reference.is_none()
            || pointer.offset != 0
            || pointer.variable.exact() != Some(0)
        {
            return Err(reject(pc, "pointer exchange owning source"));
        }
        let origin = pointer.owner.catalog(pc, maps, kernel)?;
        if !Arc::ptr_eq(origin, catalog) {
            return Err(unsupported(pc, "cross-catalog kernel pointer"));
        }
        if !origin
            .matches_at(pointer.target, pointer.offset, target, true)
            .map_err(|error| type_error(pc, error))?
        {
            return Err(reject(pc, "pointer exchange target identity"));
        }
    }
    Ok(Value::Kernel(KernelPointer {
        owner,
        target,
        offset: 0,
        variable: Number::constant(0),
        nullable: true,
        borrowed: false,
        trusted: Some(true),
        untrusted: false,
        rcu: false,
        reference: Some(identity),
        null_releases: true,
        identity,
    }))
}

pub(super) fn release(
    state: &mut super::State,
    reference: usize,
    privileged: bool,
) {
    let replace = |value: &mut Value| {
        if matches!(value, Value::Kernel(pointer) if pointer.reference == Some(reference))
            || matches!(value, Value::Memory(region) if region.reference == Some(reference))
            || matches!(value, Value::Socket { reference: Some(id), .. } if *id == reference)
        {
            *value = if privileged {
                Value::Scalar(None)
            } else {
                Value::Unset
            };
            true
        } else {
            false
        }
    };
    for value in &mut state.regs {
        replace(value);
    }
    for frame in &mut state.frames {
        for value in &mut frame.saved {
            replace(value);
        }
        if let Some(arguments) = &mut frame.callback {
            for value in arguments {
                replace(value);
            }
        }
        for (&at, value) in &mut frame.spills {
            if replace(value) {
                frame.stack[at..at + 8].fill(256);
                frame.zero_bytes[at..at + 8].fill(false);
                frame.scalar_slots.remove(&at);
            }
        }
    }
}
