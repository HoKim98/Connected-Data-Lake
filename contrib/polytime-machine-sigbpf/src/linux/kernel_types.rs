// SPDX-License-Identifier: GPL-2.0-or-later

use alloc::{collections::BTreeMap, vec::Vec};
use core::ops::Range;

const MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;
const MAX_CATALOG_BYTES: usize = 256 * 1024 * 1024;
const MAX_TYPES: usize = 0x000f_ffff;
const MAX_DEPTH: usize = 32;
const MAX_WALK_STEPS: usize = 1_048_576;
const POINTER_BYTES: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KernelType {
    pub object: usize,
    pub id: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeError {
    Rejected(&'static str),
    Unsupported(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Scalar,
    Pointer {
        target: KernelType,
        stable_nonnull: bool,
        stable_nullable: bool,
    },
}

#[derive(Clone, Debug)]
pub struct Parameter {
    pub name: Vec<u8>,
    pub target: KernelType,
}

#[derive(Clone, Debug)]
pub struct Prototype {
    pub parameters: Vec<Parameter>,
    pub result: KernelType,
}

#[derive(Debug)]
pub struct KernelTypes {
    objects: Vec<Table>,
    base_count: u32,
    structs: BTreeMap<Vec<u8>, Option<KernelType>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

#[derive(Debug)]
struct Table {
    bytes: Vec<u8>,
    types: Range<usize>,
    strings: Range<usize>,
    offsets: Vec<usize>,
    endian: Endian,
}

#[derive(Clone, Copy)]
struct Record {
    at: usize,
    name: u32,
    kind: u32,
    count: usize,
    flag: bool,
    size: u32,
}

struct SizedType {
    element: KernelType,
    identity: KernelType,
    size: u32,
    elements: u32,
    array: bool,
}

enum Walk {
    Scalar,
    Pointer(KernelType, bool, usize, u32),
    OpaquePointer,
    Struct(KernelType),
}

impl Endian {
    fn word(self, bytes: &[u8], offset: usize) -> Result<u32, TypeError> {
        let end = offset
            .checked_add(4)
            .ok_or(TypeError::Rejected("kernel BTF word extent"))?;
        let raw = bytes
            .get(offset..end)
            .ok_or(TypeError::Rejected("kernel BTF word bounds"))?;
        let value = [raw[0], raw[1], raw[2], raw[3]];
        Ok(match self {
            Self::Little => u32::from_le_bytes(value),
            Self::Big => u32::from_be_bytes(value),
        })
    }
}

impl Table {
    fn read(bytes: Vec<u8>) -> Result<Self, TypeError> {
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(TypeError::Unsupported(
                "kernel BTF object resource bound",
            ));
        }
        let endian = match bytes.get(..4) {
            Some([0x9f, 0xeb, 1, 0]) => Endian::Little,
            Some([0xeb, 0x9f, 1, 0]) => Endian::Big,
            _ => return Err(TypeError::Rejected("kernel BTF header encoding")),
        };
        let header = endian.word(&bytes, 4)? as usize;
        if !(24..=bytes.len()).contains(&header) {
            return Err(TypeError::Rejected("kernel BTF header bounds"));
        }
        if bytes[24..header].iter().any(|&b| b != 0) {
            return Err(TypeError::Unsupported("kernel BTF extended header"));
        }
        let section = |at| -> Result<Range<usize>, TypeError> {
            let start =
                header
                    .checked_add(endian.word(&bytes, at)? as usize)
                    .ok_or(TypeError::Rejected("kernel BTF section offset"))?;
            let end = start
                .checked_add(endian.word(&bytes, at + 4)? as usize)
                .ok_or(TypeError::Rejected("kernel BTF section length"))?;
            if end > bytes.len() {
                return Err(TypeError::Rejected("kernel BTF section bounds"));
            }
            Ok(start..end)
        };
        let types = section(8)?;
        let strings = section(16)?;
        if types.start < strings.end && strings.start < types.end {
            return Err(TypeError::Rejected("kernel BTF overlapping sections"));
        }
        let names = &bytes[strings.clone()];
        if names.is_empty()
            || names.len() > 0x0100_0000
            || names.first() != Some(&0)
            || names.last() != Some(&0)
        {
            return Err(TypeError::Rejected("kernel BTF string table"));
        }
        let mut offsets = Vec::new();
        let mut at = types.start;
        while at < types.end {
            let info = endian.word(&bytes, at + 4)?;
            let kind = info >> 24 & 31;
            let count = info as u16 as usize;
            if info & 0x60ff_0000 != 0 {
                return Err(TypeError::Rejected("kernel BTF type information"));
            }
            let extra = match kind {
                1 | 14 | 17 => 4,
                2 | 7..=12 | 16 | 18 => 0,
                3 => 12,
                4 | 5 | 15 | 19 => count * 12,
                6 | 13 => count * 8,
                _ => {
                    return Err(TypeError::Unsupported("kernel BTF type kind"));
                }
            };
            let next = at
                .checked_add(12 + extra)
                .ok_or(TypeError::Rejected("kernel BTF type extent"))?;
            if next > types.end {
                return Err(TypeError::Rejected("kernel BTF type extent"));
            }
            if offsets.len() == MAX_TYPES {
                return Err(TypeError::Rejected("kernel BTF type count"));
            }
            offsets.push(at);
            at = next;
        }
        let result = Self {
            bytes,
            types,
            strings,
            offsets,
            endian,
        };
        for id in 1..=result.offsets.len() as u32 {
            let record = result.record(id)?;
            result.name(record.name)?;
            let reference = |id: u32| -> Result<(), TypeError> {
                if id as usize > result.offsets.len() {
                    Err(TypeError::Rejected("kernel BTF type reference"))
                } else {
                    Ok(())
                }
            };
            match record.kind {
                2 | 8..=14 | 17 | 18 => reference(record.size)?,
                _ => {}
            }
            match record.kind {
                3 => {
                    reference(result.word(record.at + 12)?)?;
                    reference(result.word(record.at + 16)?)?;
                }
                4 | 5 => {
                    for member in 0..record.count {
                        let at = record.at + 12 + member * 12;
                        result.name(result.word(at)?)?;
                        reference(result.word(at + 4)?)?;
                    }
                }
                6 | 13 | 19 => {
                    let stride = if record.kind == 19 { 12 } else { 8 };
                    for member in 0..record.count {
                        let at = record.at + 12 + member * stride;
                        result.name(result.word(at)?)?;
                        if record.kind == 13 {
                            reference(result.word(at + 4)?)?;
                        }
                    }
                }
                15 => {
                    for member in 0..record.count {
                        reference(result.word(record.at + 12 + member * 12)?)?;
                    }
                }
                _ => {}
            }
        }
        Ok(result)
    }

    fn word(&self, at: usize) -> Result<u32, TypeError> {
        self.endian.word(&self.bytes, at)
    }

    fn record(&self, id: u32) -> Result<Record, TypeError> {
        let at = id
            .checked_sub(1)
            .and_then(|index| self.offsets.get(index as usize))
            .copied()
            .ok_or(TypeError::Rejected("kernel BTF type reference"))?;
        let info = self.word(at + 4)?;
        Ok(Record {
            at,
            name: self.word(at)?,
            kind: info >> 24 & 31,
            count: info as u16 as usize,
            flag: info >> 31 != 0,
            size: self.word(at + 8)?,
        })
    }

    fn name(&self, offset: u32) -> Result<&[u8], TypeError> {
        let bytes = self.bytes[self.strings.clone()]
            .get(offset as usize..)
            .ok_or(TypeError::Rejected("kernel BTF name offset"))?;
        let length = bytes
            .iter()
            .position(|&b| b == 0)
            .ok_or(TypeError::Rejected("kernel BTF name bounds"))?;
        Ok(&bytes[..length])
    }
}

impl KernelTypes {
    pub fn named_types(
        &self,
        kind: u32,
    ) -> Result<Vec<(Vec<u8>, KernelType)>, TypeError> {
        let mut result = Vec::new();
        for (object, table) in self.objects.iter().enumerate() {
            let first = if object == 0 { 1 } else { self.base_count + 1 };
            for id in first..=table.offsets.len() as u32 {
                let record = table.record(id)?;
                if record.kind == kind {
                    result.push((
                        table.name(record.name)?.to_vec(),
                        KernelType { object, id },
                    ));
                }
            }
        }
        Ok(result)
    }

    pub fn enum_values(
        &self,
        name: &[u8],
    ) -> Result<Vec<(Vec<u8>, i64)>, TypeError> {
        let mut found = None;
        for table in &self.objects {
            for id in 1..=table.offsets.len() as u32 {
                let record = table.record(id)?;
                if !matches!(record.kind, 6 | 19)
                    || table.name(record.name)? != name
                {
                    continue;
                }
                let mut values = Vec::new();
                for index in 0..record.count {
                    let at = record.at
                        + 12
                        + index * if record.kind == 6 { 8 } else { 12 };
                    let value = if record.kind == 6 {
                        if record.flag {
                            table.word(at + 4)? as i32 as i64
                        } else {
                            table.word(at + 4)? as i64
                        }
                    } else {
                        (table.word(at + 4)? as u64
                            | ((table.word(at + 8)? as u64) << 32))
                            as i64
                    };
                    values.push((table.name(table.word(at)?)?.to_vec(), value));
                }
                if let Some(previous) = &found {
                    if previous != &values {
                        return Err(TypeError::Unsupported(
                            "ambiguous kernel enum",
                        ));
                    }
                } else {
                    found = Some(values);
                }
            }
        }
        found.ok_or(TypeError::Unsupported("kernel enum unavailable"))
    }

    pub fn prototype(
        &self,
        function: KernelType,
    ) -> Result<Prototype, TypeError> {
        let (_, record) = self.record(function)?;
        if record.kind != 12 {
            return Err(TypeError::Rejected("kernel function BTF kind"));
        }
        let prototype = KernelType {
            object: function.object,
            id: record.size,
        };
        self.read_prototype(prototype)
    }

    pub fn members(
        &self,
        target: KernelType,
    ) -> Result<Vec<(Vec<u8>, u32, KernelType)>, TypeError> {
        let target = self.strip(target)?;
        let (table, record) = self.record(target)?;
        if record.kind != 4 {
            return Err(TypeError::Rejected("kernel BTF structure kind"));
        }
        let mut members = Vec::with_capacity(record.count);
        for index in 0..record.count {
            let at = record.at + 12 + index * 12;
            let (bits, width) =
                Self::member_offset(record, table.word(at + 8)?);
            if bits % 8 != 0 || width != 0 {
                return Err(TypeError::Unsupported("kernel member bit extent"));
            }
            members.push((
                table.name(table.word(at)?)?.to_vec(),
                (bits / 8) as u32,
                KernelType {
                    object: target.object,
                    id: table.word(at + 4)?,
                },
            ));
        }
        Ok(members)
    }

    pub fn member_prototype(
        &self,
        target: KernelType,
        index: u32,
    ) -> Result<Prototype, TypeError> {
        let members = self.members(target)?;
        let (_, _, member) = members
            .get(index as usize)
            .ok_or(TypeError::Rejected("operator member index"))?;
        let (member, kind, id) = self.kind(*member)?;
        if kind != 2 {
            return Err(TypeError::Rejected("operator member pointer kind"));
        }
        self.read_prototype(KernelType {
            object: member.object,
            id,
        })
    }

    pub fn tracepoint_prototype(
        &self,
        target: KernelType,
        template: Option<KernelType>,
    ) -> Result<Prototype, TypeError> {
        let (table, record) = self.record(target)?;
        if record.kind != 8
            || !table.name(record.name)?.starts_with(b"btf_trace_")
        {
            return Err(TypeError::Rejected("tracepoint BTF typedef"));
        }
        let pointer = KernelType {
            object: target.object,
            id: record.size,
        };
        let (_, record) = self.record(pointer)?;
        if record.kind != 2 {
            return Err(TypeError::Rejected("tracepoint BTF pointer"));
        }
        let mut prototype = self.read_prototype(KernelType {
            object: target.object,
            id: record.size,
        })?;
        if let Some(template) = template {
            prototype = self.prototype(template)?;
        }
        if prototype.parameters.is_empty() {
            return Err(TypeError::Rejected("tracepoint data argument"));
        }
        prototype.parameters.remove(0);
        Ok(prototype)
    }

    fn read_prototype(
        &self,
        prototype: KernelType,
    ) -> Result<Prototype, TypeError> {
        let (table, record) = self.record(prototype)?;
        if record.kind != 13 || record.count > 12 {
            return Err(TypeError::Unsupported(
                "kernel function argument shape",
            ));
        }
        let mut parameters = Vec::new();
        for index in 0..record.count {
            let at = record.at + 12 + index * 8;
            parameters.push(Parameter {
                name: table.name(table.word(at)?)?.to_vec(),
                target: KernelType {
                    object: prototype.object,
                    id: table.word(at + 4)?,
                },
            });
        }
        Ok(Prototype {
            parameters,
            result: KernelType {
                object: prototype.object,
                id: record.size,
            },
        })
    }

    pub fn kind(
        &self,
        target: KernelType,
    ) -> Result<(KernelType, u32, u32), TypeError> {
        if target.id == 0 {
            return Ok((target, 0, 0));
        }
        let mut target = self.canonical(target)?;
        for _ in 0..MAX_DEPTH {
            let (_, record) = self.record(target)?;
            if matches!(record.kind, 8..=11) {
                if record.size == 0 {
                    return Ok((
                        KernelType {
                            object: target.object,
                            id: 0,
                        },
                        0,
                        0,
                    ));
                }
                target = self.canonical(KernelType {
                    object: target.object,
                    id: record.size,
                })?;
            } else {
                return Ok((target, record.kind, record.size));
            }
        }
        Err(TypeError::Rejected("kernel BTF modifier chain"))
    }

    pub fn type_name(&self, target: KernelType) -> Result<&[u8], TypeError> {
        let (target, _, _) = self.kind(target)?;
        let (table, record) = self.record(target)?;
        table.name(record.name)
    }

    pub fn declared_name(
        &self,
        target: KernelType,
    ) -> Result<&[u8], TypeError> {
        let (table, record) = self.record(target)?;
        table.name(record.name)
    }

    pub fn field(
        &self,
        target: KernelType,
        name: &[u8],
    ) -> Result<(u32, KernelType), TypeError> {
        let (target, kind, _) = self.kind(target)?;
        let (table, record) = self.record(target)?;
        if kind != 4 {
            return Err(TypeError::Rejected("kernel field aggregate kind"));
        }
        for index in 0..record.count {
            let at = record.at + 12 + index * 12;
            if table.name(table.word(at)?)? != name {
                continue;
            }
            let bits = table.word(at + 8)?;
            if record.flag && bits >> 24 != 0 || bits % 8 != 0 {
                return Err(TypeError::Unsupported("kernel field bit extent"));
            }
            return Ok((
                bits / 8,
                KernelType {
                    object: target.object,
                    id: table.word(at + 4)?,
                },
            ));
        }
        Err(TypeError::Rejected("kernel field name"))
    }

    pub fn scalar_size(
        &self,
        target: KernelType,
    ) -> Result<Option<u32>, TypeError> {
        self.scalar_size_at(target, 0)
    }

    pub fn context_type(&self, program: u32) -> Result<KernelType, TypeError> {
        let mut name = self
            .enum_values(b"bpf_prog_type")?
            .into_iter()
            .find(|(_, value)| *value == program as i64)
            .map(|(name, _)| name)
            .ok_or(TypeError::Rejected("kernel context program kind"))?;
        name.extend_from_slice(b"_kern");
        let conversion = self.resolve_struct(b"bpf_ctx_convert")?;
        let (_, target) = self.field(conversion, &name)?;
        self.kind(target).map(|(target, _, _)| target)
    }

    pub fn has_pointer_trust_rules(
        &self,
        target: KernelType,
    ) -> Result<bool, TypeError> {
        let name = self.type_name(target)?;
        for suffix in [
            b"__safe_rcu".as_slice(),
            b"__safe_rcu_or_null",
            b"__safe_trusted",
            b"__safe_trusted_or_null",
        ] {
            if name.len() + suffix.len() >= 64 {
                continue;
            }
            let mut full = name.to_vec();
            full.extend_from_slice(suffix);
            if self.structs.contains_key(&full) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn stable_pointer_field(
        &self,
        owner: KernelType,
        pointee: KernelType,
        field_object: usize,
        field_name: u32,
        suffix: &[u8],
    ) -> Result<bool, TypeError> {
        let name = self.type_name(owner)?;
        if name.len() + suffix.len() >= 64 {
            return Ok(false);
        }
        let mut full = name.to_vec();
        full.extend_from_slice(suffix);
        let Some(target) = self.structs.get(&full) else {
            return Ok(false);
        };
        let target = target
            .ok_or(TypeError::Unsupported("ambiguous pointer field rule"))?;
        let (table, record) = self.record(target)?;
        let field = self.objects[field_object].name(field_name)?;
        for index in 0..record.count {
            let at = record.at + 12 + index * 12;
            if table.name(table.word(at)?)? != field {
                continue;
            }
            let member = KernelType {
                object: target.object,
                id: table.word(at + 4)?,
            };
            let (_, pointer) = self.record(member)?;
            if pointer.kind != 2 || pointer.size == 0 {
                continue;
            }
            if self.strip(KernelType {
                object: member.object,
                id: pointer.size,
            })? == self.canonical(pointee)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn scalar_size_at(
        &self,
        target: KernelType,
        depth: usize,
    ) -> Result<Option<u32>, TypeError> {
        let (target, kind, size) = self.kind(target)?;
        if matches!(kind, 1 | 6 | 19) {
            return Ok(Some(size));
        }
        if kind != 4 {
            return Ok(None);
        }
        let (table, record) = self.record(target)?;
        for index in 0..record.count {
            let member = KernelType {
                object: target.object,
                id: table.word(record.at + 16 + index * 12)?,
            };
            let (member, kind, _) = self.kind(member)?;
            match kind {
                4 => {
                    if depth >= 3
                        || self.scalar_size_at(member, depth + 1)?.is_none()
                    {
                        return Ok(None);
                    }
                }
                3 => {
                    let (table, array) = self.record(member)?;
                    let element = KernelType {
                        object: member.object,
                        id: table.word(array.at + 12)?,
                    };
                    if table.word(array.at + 20)? == 0
                        || !matches!(self.kind(element)?.1, 1 | 6 | 19)
                    {
                        return Ok(None);
                    }
                }
                1 | 6 | 19 => {}
                _ => return Ok(None),
            }
        }
        Ok(Some(size))
    }

    pub fn new(objects: Vec<Vec<u8>>) -> Result<Self, TypeError> {
        if objects.is_empty() {
            return Err(TypeError::Unsupported("vmlinux BTF object"));
        }
        if objects.len() > 4096 {
            return Err(TypeError::Unsupported(
                "kernel BTF object count bound",
            ));
        }
        let total = objects
            .iter()
            .try_fold(0usize, |total, bytes| total.checked_add(bytes.len()));
        if total.is_none_or(|total| total > MAX_CATALOG_BYTES) {
            return Err(TypeError::Unsupported(
                "kernel BTF catalog resource bound",
            ));
        }
        let mut tables: Vec<Table> = Vec::with_capacity(objects.len());
        for bytes in objects {
            let table = Table::read(bytes)?;
            if let Some(base) = tables.first() {
                if table.endian != base.endian
                    || !table.bytes[table.types.clone()]
                        .starts_with(&base.bytes[base.types.clone()])
                    || !table.bytes[table.strings.clone()]
                        .starts_with(&base.bytes[base.strings.clone()])
                {
                    return Err(TypeError::Rejected(
                        "kernel BTF module base prefix",
                    ));
                }
            }
            tables.push(table);
        }
        let base_count = tables[0].offsets.len() as u32;
        let mut structs = BTreeMap::new();
        for (object, table) in tables.iter().enumerate() {
            let first = if object == 0 { 1 } else { base_count + 1 };
            for id in first..=table.offsets.len() as u32 {
                let record = table.record(id)?;
                if record.kind != 4 || record.size == 0 || record.count == 0 {
                    continue;
                }
                let name = table.name(record.name)?;
                if name.is_empty() {
                    continue;
                }
                let target = KernelType { object, id };
                structs
                    .entry(name.to_vec())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(target));
            }
        }
        Ok(Self {
            objects: tables,
            base_count,
            structs,
        })
    }

    pub fn resolve_struct(&self, name: &[u8]) -> Result<KernelType, TypeError> {
        if name.is_empty() || name.contains(&0) {
            return Err(TypeError::Rejected("kernel struct name"));
        }
        match self.structs.get(name) {
            Some(Some(target)) => Ok(*target),
            Some(None) => {
                Err(TypeError::Unsupported("ambiguous kernel struct name"))
            }
            None => {
                Err(TypeError::Unsupported("kernel struct name unavailable"))
            }
        }
    }

    pub fn access(
        &self,
        target: KernelType,
        offset: i64,
        width: usize,
    ) -> Result<Access, TypeError> {
        let owner = target;
        let mut target = self.canonical(target)?;
        let mut offset = Self::offset(offset, width)?;
        let mut untrusted = false;
        let mut steps = MAX_WALK_STEPS;
        for _ in 0..MAX_DEPTH {
            match self.walk(
                target,
                offset,
                width as u64,
                &mut untrusted,
                &mut steps,
            )? {
                Walk::Scalar => return Ok(Access::Scalar),
                Walk::Pointer(target, tagged, field_object, field_name) => {
                    if tagged || untrusted {
                        return Err(TypeError::Unsupported(
                            "kernel pointer field flags",
                        ));
                    }
                    return Ok(Access::Pointer {
                        target,
                        stable_nonnull: self.stable_pointer_field(
                            owner,
                            target,
                            field_object,
                            field_name,
                            b"__safe_trusted",
                        )?,
                        stable_nullable: self.stable_pointer_field(
                            owner,
                            target,
                            field_object,
                            field_name,
                            b"__safe_trusted_or_null",
                        )?,
                    });
                }
                Walk::OpaquePointer => {
                    return Err(TypeError::Unsupported(
                        "kernel pointer to memory field",
                    ));
                }
                Walk::Struct(inner) => {
                    target = inner;
                    offset = 0;
                }
            }
        }
        Err(TypeError::Unsupported("kernel BTF aggregate depth bound"))
    }

    pub fn matches_at(
        &self,
        source: KernelType,
        offset: i64,
        target: KernelType,
        strict: bool,
    ) -> Result<bool, TypeError> {
        let mut source = self.canonical(source)?;
        let target = self.canonical(target)?;
        if offset == 0 && source == target {
            return Ok(true);
        }
        if strict || offset < 0 || offset > i32::MAX as i64 {
            return Ok(false);
        }
        let mut offset = offset as u64;
        let mut untrusted = false;
        let mut steps = MAX_WALK_STEPS;
        for _ in 0..MAX_DEPTH {
            match self.walk(source, offset, 1, &mut untrusted, &mut steps) {
                Ok(Walk::Struct(inner)) => {
                    if inner == target {
                        return Ok(true);
                    }
                    source = inner;
                    offset = 0;
                }
                Ok(_) | Err(TypeError::Rejected(_)) => return Ok(false),
                Err(error) => return Err(error),
            }
        }
        Err(TypeError::Unsupported("kernel BTF aggregate depth bound"))
    }

    fn canonical(&self, target: KernelType) -> Result<KernelType, TypeError> {
        let table = self
            .objects
            .get(target.object)
            .ok_or(TypeError::Rejected("kernel BTF object reference"))?;
        table.record(target.id)?;
        Ok(KernelType {
            object: if target.id <= self.base_count {
                0
            } else {
                target.object
            },
            id: target.id,
        })
    }

    fn record(
        &self,
        target: KernelType,
    ) -> Result<(&Table, Record), TypeError> {
        let target = self.canonical(target)?;
        let table = &self.objects[target.object];
        Ok((table, table.record(target.id)?))
    }

    fn strip(&self, mut target: KernelType) -> Result<KernelType, TypeError> {
        for _ in 0..MAX_DEPTH {
            if target.id == 0 {
                return Ok(KernelType { object: 0, id: 0 });
            }
            target = self.canonical(target)?;
            let (_, record) = self.record(target)?;
            if !matches!(record.kind, 8..=11 | 18) {
                return Ok(target);
            }
            target.id = record.size;
        }
        Err(TypeError::Unsupported("kernel BTF modifier depth bound"))
    }

    fn sized(&self, mut target: KernelType) -> Result<SizedType, TypeError> {
        let mut elements = 1u32;
        let mut array = false;
        let mut array_element = None;
        for _ in 0..MAX_DEPTH {
            target = self.canonical(target)?;
            let (table, record) = self.record(target)?;
            let size = match record.kind {
                1 | 4..=6 | 16 | 19 => record.size,
                2 => POINTER_BYTES,
                8..=11 | 18 => {
                    target.id = record.size;
                    continue;
                }
                3 => {
                    elements = elements
                        .checked_mul(table.word(record.at + 20)?)
                        .ok_or(TypeError::Rejected(
                            "kernel BTF array element count",
                        ))?;
                    target.id = table.word(record.at + 12)?;
                    array_element = Some(self.canonical(target)?);
                    array = true;
                    continue;
                }
                _ => {
                    return Err(TypeError::Rejected(
                        "kernel BTF field has no size",
                    ));
                }
            };
            return Ok(SizedType {
                element: target,
                identity: array_element.unwrap_or(target),
                size: size
                    .checked_mul(elements)
                    .ok_or(TypeError::Rejected("kernel BTF array byte size"))?,
                elements,
                array,
            });
        }
        Err(TypeError::Unsupported("kernel BTF size depth bound"))
    }

    fn offset(offset: i64, width: usize) -> Result<u64, TypeError> {
        if offset < 0 || offset > i32::MAX as i64 || width == 0 {
            return Err(TypeError::Rejected("kernel BTF access dimensions"));
        }
        if width > i32::MAX as usize
            || offset as u64 + width as u64 > i32::MAX as u64
        {
            return Err(TypeError::Unsupported("kernel BTF access extent"));
        }
        Ok(offset as u64)
    }

    fn step(remaining: &mut usize) -> Result<(), TypeError> {
        *remaining = remaining
            .checked_sub(1)
            .ok_or(TypeError::Unsupported("kernel BTF walk resource bound"))?;
        Ok(())
    }

    fn member_offset(record: Record, raw: u32) -> (u64, u64) {
        if record.flag {
            (u64::from(raw & 0x00ff_ffff), u64::from(raw >> 24))
        } else {
            (u64::from(raw), 0)
        }
    }

    fn walk(
        &self,
        mut target: KernelType,
        mut offset: u64,
        width: u64,
        untrusted: &mut bool,
        steps: &mut usize,
    ) -> Result<Walk, TypeError> {
        'aggregate: for _ in 0..MAX_DEPTH {
            Self::step(steps)?;
            target = self.strip(target)?;
            let (table, record) = self.record(target)?;
            if !matches!(record.kind, 4 | 5) {
                return Err(TypeError::Rejected("kernel BTF aggregate access"));
            }
            if record.kind == 5 && record.count != 1 {
                *untrusted = true;
            }
            let end = offset
                .checked_add(width)
                .ok_or(TypeError::Rejected("kernel BTF access overflow"))?;
            if end > u64::from(record.size) {
                if record.count == 0 {
                    return Err(TypeError::Rejected(
                        "kernel BTF aggregate extent",
                    ));
                }
                let member = record.at + 12 + (record.count - 1) * 12;
                let tail = self.strip(KernelType {
                    object: target.object,
                    id: table.word(member + 4)?,
                })?;
                let (tail_table, tail_record) = self.record(tail)?;
                let (bits, _) =
                    Self::member_offset(record, table.word(member + 8)?);
                let start = bits / 8;
                if tail_record.kind != 3
                    || tail_table.word(tail_record.at + 20)? != 0
                    || offset < start
                {
                    return Err(TypeError::Rejected(
                        "kernel BTF aggregate extent",
                    ));
                }
                let element = self.strip(KernelType {
                    object: tail.object,
                    id: tail_table.word(tail_record.at + 12)?,
                })?;
                let (_, element_record) = self.record(element)?;
                if element_record.kind == 1 {
                    return Ok(Walk::Scalar);
                }
                if !matches!(element_record.kind, 4 | 5)
                    || element_record.size == 0
                {
                    return Err(TypeError::Rejected(
                        "kernel BTF flexible array element",
                    ));
                }
                offset = (offset - start) % u64::from(element_record.size);
                target = element;
                continue;
            }
            for index in 0..record.count {
                Self::step(steps)?;
                let member = record.at + 12 + index * 12;
                let (bit_offset, bit_width) =
                    Self::member_offset(record, table.word(member + 8)?);
                let mut start = bit_offset / 8;
                if end <= start {
                    break;
                }
                if bit_width != 0 {
                    if offset <= start
                        && (bit_offset + bit_width).div_ceil(8) <= end
                    {
                        return Ok(Walk::Scalar);
                    }
                    continue;
                }
                if offset < start {
                    break;
                }
                let sized = self.sized(KernelType {
                    object: target.object,
                    id: table.word(member + 4)?,
                })?;
                let member_end = start + u64::from(sized.size);
                if offset >= member_end {
                    continue;
                }
                let mut size = u64::from(sized.size);
                if sized.array {
                    if sized.elements == 0 {
                        continue;
                    }
                    size /= u64::from(sized.elements);
                    if size == 0 {
                        return Err(TypeError::Rejected(
                            "kernel BTF zero array stride",
                        ));
                    }
                    start += (offset - start) / size * size;
                }
                let (_, element) = self.record(sized.element)?;
                if matches!(element.kind, 4 | 5) {
                    if offset == start {
                        return Ok(Walk::Struct(sized.identity));
                    }
                    offset -= start;
                    target = sized.element;
                    continue 'aggregate;
                }
                if element.kind == 2 {
                    if size != width || offset != start {
                        return Err(TypeError::Rejected(
                            "kernel BTF pointer access dimensions",
                        ));
                    }
                    if element.size == 0 {
                        return Ok(Walk::OpaquePointer);
                    }
                    let pointee = KernelType {
                        object: sized.element.object,
                        id: element.size,
                    };
                    let (pointee_table, pointee_record) =
                        self.record(pointee)?;
                    let tagged = pointee_record.kind == 18
                        && !pointee_record.flag
                        && matches!(
                            pointee_table.name(pointee_record.name)?,
                            b"user" | b"percpu" | b"rcu"
                        );
                    let pointee = self.strip(pointee)?;
                    if pointee.id == 0 {
                        return Ok(Walk::OpaquePointer);
                    }
                    let (_, pointee_record) = self.record(pointee)?;
                    if matches!(pointee_record.kind, 4 | 5) {
                        return Ok(Walk::Pointer(
                            pointee,
                            tagged,
                            target.object,
                            table.word(member)?,
                        ));
                    }
                    return Ok(Walk::OpaquePointer);
                }
                if end > member_end && !*untrusted {
                    return Err(TypeError::Rejected(
                        "kernel BTF scalar field extent",
                    ));
                }
                return Ok(Walk::Scalar);
            }
            return Err(TypeError::Rejected("kernel BTF member offset"));
        }
        Err(TypeError::Unsupported("kernel BTF aggregate depth bound"))
    }
}
