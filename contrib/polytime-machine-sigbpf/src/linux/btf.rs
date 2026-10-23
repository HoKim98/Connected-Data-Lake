// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Arc, Decision, Instruction, KernelEnvironment, KernelOwner, KernelPointer,
    KernelType, MapInfo, Number, TypeError, Value, Vec, reject, unsupported,
};

/// Original program BTF bytes and BPF_PROG_LOAD function records. Empty
/// records describe a load without function information. The owner retains
/// the BTF object and supplies its complete bytes, independently of admission.
#[derive(Clone, Copy, Debug)]
pub struct ProgramBtf<'a> {
    pub bytes: &'a [u8],
    pub functions: &'a [u8],
    pub record_size: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Function {
    pub linkage: u32,
    pub exception_callback: bool,
    pub scalar_return: bool,
    pub argument_count: Option<usize>,
    pub context_arguments: u8,
    pub arena_arguments: u8,
    pub dynptr_arguments: u8,
    pub memory_arguments: [Option<(u32, bool, bool)>; 5],
    pub kernel_arguments: [Option<(KernelType, bool, bool)>; 5],
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, Decision> {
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
    fn read(bytes: &'a [u8]) -> Result<Self, Decision> {
        if bytes.get(..4) != Some(&[0x9f, 0xeb, 1, 0]) {
            return Err(reject(0, "BTF header encoding"));
        }
        let header = word(bytes, 4)? as usize;
        if header < 24 || header > bytes.len() {
            return Err(reject(0, "BTF header bounds"));
        }
        let section =
            |offset: usize, length: usize| -> Result<&[u8], Decision> {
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
        let types =
            section(word(bytes, 8)? as usize, word(bytes, 12)? as usize)?;
        let strings =
            section(word(bytes, 16)? as usize, word(bytes, 20)? as usize)?;
        if strings.first() != Some(&0) || strings.last() != Some(&0) {
            return Err(reject(0, "BTF string table"));
        }
        let mut offsets = Vec::new();
        let mut cursor = 0usize;
        while cursor < types.len() {
            let name = word(types, cursor)? as usize;
            if !strings.get(name..).is_some_and(|s| s.contains(&0)) {
                return Err(reject(0, "BTF type name bounds"));
            }
            let info = word(types, cursor + 4)?;
            let count = info as u16 as usize;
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

    fn get(&self, id: u32) -> Result<usize, Decision> {
        id.checked_sub(1)
            .and_then(|id| self.offsets.get(id as usize))
            .copied()
            .ok_or_else(|| reject(0, "BTF type reference"))
    }

    fn kind(&self, at: usize) -> Result<u32, Decision> {
        Ok((word(self.types, at + 4)? >> 24) & 31)
    }

    fn name(&self, at: usize) -> Result<&[u8], Decision> {
        let start = word(self.types, at)? as usize;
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

    fn resolved(&self, mut id: u32) -> Result<Option<usize>, Decision> {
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

    fn size(&self, id: u32, depth: usize) -> Result<u32, Decision> {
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

    fn managed(&self, at: usize) -> Result<bool, Decision> {
        Ok(matches!(
            self.name(at)?,
            b"bpf_spin_lock"
                | b"bpf_res_spin_lock"
                | b"bpf_timer"
                | b"bpf_wq"
                | b"bpf_task_work"
                | b"bpf_list_head"
                | b"bpf_list_node"
                | b"bpf_rb_root"
                | b"bpf_rb_node"
                | b"bpf_refcount"
        ))
    }

    fn plain(
        &self,
        id: u32,
        depth: usize,
        remaining: &mut usize,
    ) -> Result<bool, Decision> {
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
                        18 => return Ok(false),
                        8..=11 => target = word(self.types, target_at + 8)?,
                        _ => return Ok(true),
                    }
                }
                Err(reject(0, "map BTF pointer type chain"))
            }
            3 => self.plain(word(self.types, at + 12)?, depth + 1, remaining),
            4 | 5 | 15 => {
                let kind = self.kind(at)?;
                if kind != 15 && self.managed(at)? {
                    return Ok(false);
                }
                let count = word(self.types, at + 4)? as u16 as usize;
                for index in 0..count {
                    let member = at + 12 + index * 12;
                    let id = word(
                        self.types,
                        member + if kind == 15 { 0 } else { 4 },
                    )?;
                    if !self.plain(id, depth + 1, remaining)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            8..=11 | 14 | 18 => {
                self.plain(word(self.types, at + 8)?, depth + 1, remaining)
            }
            _ => Err(unsupported(0, "map BTF layout kind")),
        }
    }
}

impl ProgramBtf<'_> {
    pub(super) fn allocation_size(self, id: u32) -> Result<u32, Decision> {
        fn scalar_layout(
            table: &Table<'_>,
            id: u32,
            depth: usize,
            remaining: &mut usize,
        ) -> Result<bool, Decision> {
            if depth == 32 || *remaining == 0 {
                return Err(unsupported(0, "allocated BTF layout complexity"));
            }
            *remaining -= 1;
            let at = table.get(id)?;
            match table.kind(at)? {
                1 | 6 | 16 | 19 => Ok(true),
                3 => scalar_layout(
                    table,
                    word(table.types, at + 12)?,
                    depth + 1,
                    remaining,
                ),
                4 | 5 => {
                    if table.managed(at)? {
                        return Ok(false);
                    }
                    let count = word(table.types, at + 4)? as u16 as usize;
                    for member in 0..count {
                        if !scalar_layout(
                            table,
                            word(table.types, at + 16 + member * 12)?,
                            depth + 1,
                            remaining,
                        )? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                8..=11 => scalar_layout(
                    table,
                    word(table.types, at + 8)?,
                    depth + 1,
                    remaining,
                ),
                _ => Ok(false),
            }
        }
        let table = Table::read(self.bytes)?;
        let at = table.get(id)?;
        if !matches!(table.kind(at)?, 4 | 5) {
            return Err(reject(0, "allocated BTF structure kind"));
        }
        if !scalar_layout(&table, id, 0, &mut 4096)? {
            return Err(unsupported(
                0,
                "allocated BTF managed or pointer field",
            ));
        }
        table.size(id, 0)
    }

    pub(super) fn functions(
        self,
        starts: &[usize],
        program_type: u32,
        attach_type: u32,
        kernel: Option<&KernelEnvironment<'_>>,
    ) -> Result<Vec<Function>, Decision> {
        if self.functions.is_empty() {
            return Ok(Vec::new());
        }
        if !(8..=252).contains(&self.record_size)
            || self.record_size % 4 != 0
            || self.functions.len() % self.record_size != 0
            || self.functions.len() / self.record_size != starts.len()
        {
            return Err(reject(0, "BTF function record dimensions"));
        }
        let table = Table::read(self.bytes)?;
        let types = table.types;
        let get = |id| table.get(id);
        let main_id = word(self.functions, 4)?;
        let mut exception_name = None;
        for &tag in &table.offsets {
            if table.kind(tag)? == 17
                && word(types, tag + 8)? == main_id
                && word(types, tag + 12)? == u32::MAX
                && let Some(name) =
                    table.name(tag)?.strip_prefix(b"exception_callback:")
            {
                if exception_name.replace(name).is_some() {
                    return Err(reject(0, "multiple exception callback tags"));
                }
            }
        }
        let mut result = Vec::with_capacity(starts.len());
        for (index, record) in
            self.functions.chunks_exact(self.record_size).enumerate()
        {
            let entry = word(record, 0)? as usize;
            if entry != starts[index] || record[8..].iter().any(|&b| b != 0) {
                return Err(reject(entry, "BTF function layout"));
            }
            let function_id = word(record, 4)?;
            let function = get(function_id)?;
            let info = word(types, function + 4)?;
            if (info >> 24) & 31 != 12 || info as u16 > 2 {
                return Err(reject(entry, "BTF function type"));
            }
            let prototype = get(word(types, function + 8)?)?;
            if (word(types, prototype + 4)? >> 24) & 31 != 13 {
                return Err(reject(entry, "BTF function prototype"));
            }
            let linkage = info as u16 as u32;
            let exception_callback =
                exception_name == Some(table.name(function)?);
            if exception_callback && (entry == 0 || linkage != 1) {
                return Err(reject(entry, "exception callback linkage"));
            }
            let count = word(types, prototype + 4)? as u16 as usize;
            let mut argument_count = (count <= 5).then_some(count);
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
                            && word(types, tag + 12)? == argument as u32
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
                            && word(types, tag + 12)? == argument as u32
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
                                        && !canonical.is_empty()
                                        && name == canonical;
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
                            && target_id.is_some()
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
                                {
                                    if matches!(table.kind(target)?, 4 | 5) {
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
                                                kernel_arguments[argument] =
                                                    Some((
                                                        target,
                                                        tags == 10,
                                                        tags != 4,
                                                    ));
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
                                                return Err(type_error(
                                                    0, error,
                                                ));
                                            }
                                        }
                                    }
                                }
                            } else if matches!(tags, 0 | 1) {
                                if let Ok(size) =
                                    table.size(target_id.unwrap(), 0)
                                {
                                    if size < 1 << 29 {
                                        memory_arguments[argument] =
                                            Some((size, tags == 0, false));
                                        continue;
                                    }
                                }
                            }
                        }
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
            result.push(Function {
                linkage,
                exception_callback,
                scalar_return,
                argument_count,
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

#[derive(Clone, Copy)]
pub(super) struct MapField {
    offset: usize,
    lock: bool,
    timer: bool,
    opaque: Option<Opaque>,
    referenced: bool,
    restricted: bool,
    target: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Opaque {
    WorkQueue,
    TaskWork,
    ResourceLock,
}

impl Opaque {
    fn size(self) -> usize {
        match self {
            Self::WorkQueue => 16,
            Self::TaskWork => 8,
            Self::ResourceLock => 4,
        }
    }
}

/// The map owner supplies the loaded object's BTF, never an inferred field
/// layout or a result from another admission engine.
pub(super) fn map_fields(map: &MapInfo) -> Result<Vec<MapField>, Decision> {
    if map.btf_value_type_id == 0 {
        return Ok(Vec::new());
    }
    let bytes = map
        .btf
        .as_deref()
        .ok_or_else(|| unsupported(0, "map BTF bytes"))?;
    let table = Table::read(bytes)?;
    let root = table.get(map.btf_value_type_id)?;
    if table.size(map.btf_value_type_id, 0)? != map.value_size {
        return Err(reject(0, "map BTF value size"));
    }
    if table.plain(map.btf_value_type_id, 0, &mut 4096)? {
        return Ok(Vec::new());
    }
    let root_kind = table.kind(root)?;
    if !matches!(root_kind, 4 | 15) || table.managed(root)? {
        return Err(unsupported(0, "managed map BTF root kind"));
    }
    let mut fields = Vec::new();
    let count = word(table.types, root + 4)? as u16 as usize;
    let bitfields = root_kind == 4 && word(table.types, root + 4)? >> 31 != 0;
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
        if table.plain(member_id, 0, &mut 4096)? {
            continue;
        }
        // Linux recognizes volatile on the pointer itself.
        if table.kind(at)? == 9 {
            at = table.get(word(table.types, at + 8)?)?;
        }
        if table.kind(at)? == 4 && table.name(at)? == b"bpf_spin_lock" {
            let offset = bit_offset as usize / 8;
            if bit_offset % 32 != 0
                || bitfields && raw_offset >> 24 != 0
                || word(table.types, at + 8)? != 4
                || offset
                    .checked_add(4)
                    .is_none_or(|end| end > map.value_size as usize)
                || fields.iter().any(|field: &MapField| field.lock)
            {
                return Err(reject(0, "map spin lock BTF layout"));
            }
            fields.push(MapField {
                offset,
                lock: true,
                timer: false,
                opaque: None,
                referenced: false,
                restricted: true,
                target: 0,
            });
            continue;
        }
        if table.kind(at)? == 4 && table.name(at)? == b"bpf_timer" {
            let offset = bit_offset as usize / 8;
            if bit_offset % 64 != 0
                || bitfields && raw_offset >> 24 != 0
                || word(table.types, at + 8)? != 16
                || offset
                    .checked_add(16)
                    .is_none_or(|end| end > map.value_size as usize)
                || fields.iter().any(|field: &MapField| field.timer)
            {
                return Err(reject(0, "map timer BTF layout"));
            }
            fields.push(MapField {
                offset,
                lock: false,
                timer: true,
                opaque: None,
                referenced: false,
                restricted: true,
                target: 0,
            });
            continue;
        }
        if table.kind(at)? == 4 {
            let opaque = match table.name(at)? {
                b"bpf_wq" => Some(Opaque::WorkQueue),
                b"bpf_task_work" => Some(Opaque::TaskWork),
                b"bpf_res_spin_lock" => Some(Opaque::ResourceLock),
                _ => None,
            };
            if let Some(opaque) = opaque {
                let offset = bit_offset as usize / 8;
                let alignment = if opaque == Opaque::ResourceLock {
                    32
                } else {
                    64
                };
                if bit_offset % alignment != 0
                    || bitfields && raw_offset >> 24 != 0
                    || word(table.types, at + 8)? as usize != opaque.size()
                    || offset
                        .checked_add(opaque.size())
                        .is_none_or(|end| end > map.value_size as usize)
                    || fields.iter().any(|field| field.opaque == Some(opaque))
                {
                    return Err(reject(0, "opaque map field layout"));
                }
                fields.push(MapField {
                    offset,
                    lock: false,
                    timer: false,
                    opaque: Some(opaque),
                    referenced: false,
                    restricted: true,
                    target: 0,
                });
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
        let (referenced, restricted) = match table.name(target)? {
            b"kptr_untrusted" => (false, false),
            b"kptr" => (true, false),
            b"percpu_kptr" | b"uptr" => (true, true),
            _ => return Err(unsupported(0, "map pointer type tag")),
        };
        let offset = bit_offset as usize / 8;
        if bit_offset % 64 != 0
            || bitfields && raw_offset >> 24 != 0
            || offset
                .checked_add(8)
                .is_none_or(|end| end > map.value_size as usize)
        {
            return Err(reject(0, "map pointer BTF layout"));
        }
        fields.push(MapField {
            offset,
            lock: false,
            timer: false,
            opaque: None,
            referenced,
            restricted,
            target: word(table.types, target + 8)?,
        });
    }
    Ok(fields)
}

pub(super) fn spin_lock_offset(map: &MapInfo) -> Result<Option<u64>, Decision> {
    Ok(map_fields(map)?
        .iter()
        .find(|field| field.lock)
        .map(|field| field.offset as u64))
}

pub(super) fn timer_offset(map: &MapInfo) -> Result<Option<u64>, Decision> {
    Ok(map_fields(map)?
        .iter()
        .find(|field| field.timer)
        .map(|field| field.offset as u64))
}

pub(super) fn opaque_offset(
    map: &MapInfo,
    kind: Opaque,
) -> Result<Option<u64>, Decision> {
    Ok(map_fields(map)?
        .iter()
        .find(|field| field.opaque == Some(kind))
        .map(|field| field.offset as u64))
}

pub(super) fn map_access(
    pc: usize,
    map: &MapInfo,
    fixed: i64,
    offset: Number,
    width: usize,
    instruction: Option<(Instruction, Option<Value>)>,
) -> Result<Option<MapField>, Decision> {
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
                }) as i64
            || (field.offset as i64) >= hi.saturating_add(width as i64)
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
        if address.exact() != Some(field.offset as u64) || width != 8 {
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

pub(super) fn type_error(pc: usize, error: TypeError) -> Decision {
    match error {
        TypeError::Rejected(reason) => reject(pc, reason),
        TypeError::Unsupported(reason) => unsupported(pc, reason),
    }
}

fn field_target(
    pc: usize,
    map: &MapInfo,
    field: MapField,
) -> Result<KernelType, Decision> {
    let table = Table::read(
        map.btf
            .as_deref()
            .ok_or_else(|| unsupported(pc, "map BTF bytes"))?,
    )?;
    let mut id = field.target;
    for _ in 0..32 {
        let at = table.get(id)?;
        match table.kind(at)? {
            8..=11 => id = word(table.types, at + 8)?,
            4 => {
                let types = map
                    .kernel_types
                    .as_ref()
                    .ok_or_else(|| unsupported(pc, "kernel BTF catalog"))?;
                return types
                    .resolve_struct(table.name(at)?)
                    .map_err(|error| type_error(pc, error));
            }
            _ => return Err(unsupported(pc, "map pointer target kind")),
        }
    }
    Err(reject(pc, "map pointer target chain"))
}

pub(super) fn map_pointer(
    pc: usize,
    maps: &[MapInfo],
    map: usize,
    field: MapField,
    stored: Option<Value>,
    identity: usize,
    kernel: Option<&KernelEnvironment<'_>>,
) -> Result<Option<Value>, Decision> {
    if field.restricted {
        return Err(unsupported(pc, "user or per-CPU map pointer policy"));
    }
    let owner = &maps[map];
    let target = field_target(pc, owner, field)?;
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
        Ok(Some(Value::Kernel(KernelPointer {
            owner: KernelOwner::Map(map),
            target,
            offset: 0,
            variable: Number::constant(0),
            nullable: true,
            borrowed: field.referenced,
            trusted: if field.referenced { None } else { Some(false) },
            untrusted: !field.referenced,
            reference: None,
            null_releases: false,
            identity,
        })))
    } else {
        Err(reject(pc, "map pointer store kind"))
    }
}

pub(super) fn exchange(
    pc: usize,
    maps: &[MapInfo],
    map: usize,
    fixed: i64,
    offset: Number,
    source: Value,
    identity: usize,
    kernel: Option<&KernelEnvironment<'_>>,
) -> Result<KernelPointer, Decision> {
    if offset.exact() != Some(0) || fixed < 0 || fixed % 8 != 0 {
        return Err(reject(pc, "pointer exchange map offset"));
    }
    let fields = map_fields(&maps[map])?;
    let field = fields
        .iter()
        .find(|field| field.offset == fixed as usize)
        .ok_or_else(|| reject(pc, "pointer exchange map field"))?;
    if !field.referenced {
        return Err(reject(pc, "pointer exchange ownership"));
    }
    if field.restricted {
        return Err(unsupported(pc, "user or per-CPU pointer exchange"));
    }
    let target = field_target(pc, &maps[map], *field)?;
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
        let destination = maps[map]
            .kernel_types
            .as_ref()
            .ok_or_else(|| unsupported(pc, "kernel BTF catalog"))?;
        if !Arc::ptr_eq(origin, destination) {
            return Err(unsupported(pc, "cross-catalog kernel pointer"));
        }
        if !origin
            .matches_at(pointer.target, pointer.offset, target, true)
            .map_err(|error| type_error(pc, error))?
        {
            return Err(reject(pc, "pointer exchange target identity"));
        }
    }
    Ok(KernelPointer {
        owner: KernelOwner::Map(map),
        target,
        offset: 0,
        variable: Number::constant(0),
        nullable: true,
        borrowed: false,
        trusted: Some(true),
        untrusted: false,
        reference: Some(identity),
        null_releases: true,
        identity,
    })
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
