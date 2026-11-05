//! `POBJ` codec orchestration and interchange record encoding.

mod domain;
mod io;
mod work;

use alloc::{
    borrow::ToOwned, collections::BTreeMap, format, string::String, vec::Vec,
};
use polyasm_format::{
    executable::{
        AbiParam, CallingConvention, Extension, Linkage, NO_STRUCT_SIZE,
        Purpose, RelocationKind, ScalarType,
    },
    ir::Request,
};

use self::{
    domain::{decode_domain, encode_domain},
    io::{Reader, Writer},
    work::{decode_work, encode_work},
};
use super::{
    Data, Function, InterchangeFragment, Object, OffloadRoot, Relocation,
    RelocationTarget,
};
use crate::{
    consts::object::{
        FUNCTION_CALLABLE_FLAGS, FUNCTION_FLAG_CALLABLE_CLOSURE,
        FUNCTION_FLAG_CALLABLE_FUNCTION, FUNCTION_FLAG_COMPILER_INSTANCE,
        FUNCTION_FLAGS, MAGIC, OLDEST_VERSION, VERSION,
    },
    object::callable::CallableKind,
};

impl Object {
    /// Writes this object.
    ///
    /// # Errors
    ///
    /// Answers `Err` where a table or a blob outgrows its wire field.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let mut writer = Writer::default();
        writer.bytes(&MAGIC);
        writer.u16(VERSION);
        writer.u16(0);
        writer.string(&self.crate_name)?;
        writer.optional_string(self.entry.as_deref())?;

        writer.count(self.offload_roots.len())?;
        for root in &self.offload_roots {
            writer.string(&root.name)?;
            let [claims, architecture] = root.request.to_requested_bytes();
            writer.byte(claims);
            writer.byte(architecture);
        }

        writer.count(self.syscall_aliases.len())?;
        for (symbol, syscall) in &self.syscall_aliases {
            writer.string(symbol)?;
            writer.string(syscall)?;
        }

        writer.count(self.interchange.functions.len())?;
        for function in &self.interchange.functions {
            encode_interchange_function(&mut writer, function)?;
        }
        writer.count(self.interchange.data.len())?;
        for data in &self.interchange.data {
            encode_interchange_data(&mut writer, data)?;
        }
        encode_domain(&mut writer, &self.domain)?;
        encode_work(&mut writer, self.work.as_ref())?;
        Ok(writer.0)
    }

    /// Reads one object that spans `bytes` exactly.
    ///
    /// # Errors
    ///
    /// Answers `Err` where `bytes` hold anything other than one well-formed
    /// object.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(bytes);
        let object = Self::read(&mut reader)?;
        if !reader.is_empty() {
            return Err(
                "trailing bytes in compiler-private PolyASM object".to_owned()
            );
        }
        Ok(object)
    }

    /// Reads a run of objects written back to back, the local one first.
    ///
    /// Every object states its own extent, so a run needs zero indices: this is
    /// the interchange source the frontend translates.
    ///
    /// # Errors
    ///
    /// Answers `Err` where any object of the run is malformed.
    pub fn decode_run(bytes: &[u8]) -> Result<Vec<Self>, String> {
        let mut reader = Reader::new(bytes);
        let mut objects = Vec::new();
        while !reader.is_empty() {
            objects.push(Self::read(&mut reader)?);
        }
        Ok(objects)
    }

    /// Reads one object from where `reader` stands.
    fn read(reader: &mut Reader<'_>) -> Result<Self, String> {
        if reader.bytes(MAGIC.len())? != MAGIC {
            return Err(
                "the bytes lack the compiler-private PolyASM object magic"
                    .to_owned(),
            );
        }
        let version = reader.u16()?;
        if !(OLDEST_VERSION..=VERSION).contains(&version) || reader.u16()? != 0
        {
            return Err("unsupported compiler-private PolyASM object version"
                .to_owned());
        }
        let crate_name = reader.string()?;
        let entry = reader.optional_string()?;
        let mut offload_roots = Vec::new();
        for _ in 0..reader.count()? {
            let name = reader.string()?;
            let request =
                Request::from_requested_bytes([reader.byte()?, reader.byte()?])
                    .ok_or_else(|| {
                        format!("invalid offload request for `{name}`")
                    })?;
            offload_roots.push(OffloadRoot { name, request });
        }
        let mut syscall_aliases = BTreeMap::new();
        for _ in 0..reader.count()? {
            let symbol = reader.string()?;
            let syscall = reader.string()?;
            if let Some(previous) =
                syscall_aliases.insert(symbol.clone(), syscall.clone())
                && previous != syscall
            {
                return Err(format!("duplicate syscall alias `{symbol}`"));
            }
        }
        let mut functions = Vec::new();
        for _ in 0..reader.count()? {
            functions.push(decode_interchange_function(reader)?);
        }
        let mut data = Vec::new();
        for _ in 0..reader.count()? {
            data.push(decode_interchange_data(reader)?);
        }
        let domain = decode_domain(reader, version)?;
        let work = decode_work(reader)?;
        Ok(Self {
            crate_name,
            domain,
            entry,
            offload_roots,
            interchange: InterchangeFragment { data, functions },
            syscall_aliases,
            work,
        })
    }
}

fn encode_interchange_function(
    writer: &mut Writer,
    function: &Function,
) -> Result<(), String> {
    writer.string(&function.name)?;
    writer.byte(function.linkage.to_byte());
    writer.byte(function.call_conv.to_byte());
    let callable = match function.callable_kind {
        CallableKind::Unknown => 0,
        CallableKind::Function => FUNCTION_FLAG_CALLABLE_FUNCTION,
        CallableKind::Closure => FUNCTION_FLAG_CALLABLE_CLOSURE,
    };
    writer.u16(
        (u16::from(function.compiler_instance)
            * FUNCTION_FLAG_COMPILER_INSTANCE)
            | callable,
    );
    writer.u32(function.alignment);
    encode_abi(writer, &function.params)?;
    encode_abi(writer, &function.returns)?;
    writer.optional_blob(function.code.as_deref())?;
    encode_relocations(writer, &function.relocations)
}

fn decode_interchange_function(
    reader: &mut Reader<'_>,
) -> Result<Function, String> {
    let name = reader.string()?;
    let linkage = Linkage::from_byte(reader.byte()?)
        .ok_or_else(|| format!("invalid linkage for function `{name}`"))?;
    let call_conv =
        CallingConvention::from_byte(reader.byte()?).ok_or_else(|| {
            format!("invalid calling convention for function `{name}`")
        })?;
    let flags = reader.u16()?;
    if flags & !FUNCTION_FLAGS != 0 {
        return Err(format!(
            "unknown compiler-private function flags for `{name}`"
        ));
    }
    let compiler_instance = flags & FUNCTION_FLAG_COMPILER_INSTANCE != 0;
    // An object that left both callable bits clear is an untrusted
    // declaration,
    // and a concrete definition refines it before a semantic fallback root is
    // published.
    let callable_kind = match flags & FUNCTION_CALLABLE_FLAGS {
        0 => CallableKind::Unknown,
        FUNCTION_FLAG_CALLABLE_FUNCTION => CallableKind::Function,
        FUNCTION_FLAG_CALLABLE_CLOSURE => CallableKind::Closure,
        _ => {
            return Err(format!(
                "conflicting callable-kind flags for `{name}`"
            ));
        }
    };
    let alignment = reader.u32()?;
    let params = decode_abi(reader)?;
    let returns = decode_abi(reader)?;
    let code = reader.optional_blob()?;
    let relocations = decode_relocations(reader)?;
    Ok(Function {
        alignment,
        call_conv,
        callable_kind,
        code,
        compiler_instance,
        linkage,
        name,
        params,
        relocations,
        returns,
    })
}

fn encode_interchange_data(
    writer: &mut Writer,
    data: &Data,
) -> Result<(), String> {
    writer.string(&data.name)?;
    writer.byte(data.linkage.to_byte());
    writer.byte(u8::from(data.writable));
    writer.byte(u8::from(data.tls));
    writer.byte(0);
    writer.u32(data.alignment);
    writer.optional_blob(data.bytes.as_deref())?;
    encode_relocations(writer, &data.relocations)
}

fn decode_interchange_data(reader: &mut Reader<'_>) -> Result<Data, String> {
    let name = reader.string()?;
    let linkage = Linkage::from_byte(reader.byte()?)
        .ok_or_else(|| format!("invalid linkage for data `{name}`"))?;
    let writable = reader.boolean()?;
    let tls = reader.boolean()?;
    if reader.byte()? != 0 {
        return Err(format!("nonzero reserved data field for `{name}`"));
    }
    let alignment = reader.u32()?;
    let bytes = reader.optional_blob()?;
    let relocations = decode_relocations(reader)?;
    Ok(Data {
        alignment,
        bytes,
        linkage,
        name,
        relocations,
        tls,
        writable,
    })
}

fn encode_abi(writer: &mut Writer, params: &[AbiParam]) -> Result<(), String> {
    writer.count(params.len())?;
    for &param in params {
        writer.byte(param.ty.to_byte());
        writer.byte(param.extension.to_byte());
        writer.byte(param.purpose.to_byte());
        writer.byte(0);
        writer.u32(param.struct_size.unwrap_or(NO_STRUCT_SIZE));
    }
    Ok(())
}

fn decode_abi(reader: &mut Reader<'_>) -> Result<Vec<AbiParam>, String> {
    let mut params = Vec::new();
    for _ in 0..reader.count()? {
        let ty = ScalarType::from_byte(reader.byte()?)
            .ok_or_else(|| "invalid interchange ABI type".to_owned())?;
        let extension = Extension::from_byte(reader.byte()?)
            .ok_or_else(|| "invalid interchange ABI extension".to_owned())?;
        let purpose = Purpose::from_byte(reader.byte()?)
            .ok_or_else(|| "invalid interchange ABI purpose".to_owned())?;
        if reader.byte()? != 0 {
            return Err("nonzero reserved ABI field".to_owned());
        }
        let struct_size = reader.u32()?;
        params.push(AbiParam {
            extension,
            purpose,
            struct_size: (struct_size != NO_STRUCT_SIZE).then_some(struct_size),
            ty,
        });
    }
    Ok(params)
}

/// Answers the wire tag of one relocation target and the operand it carries.
fn target_tag(target: &RelocationTarget) -> (u8, Operand<'_>) {
    match target {
        RelocationTarget::Function(name) => (0, Operand::Name(name)),
        RelocationTarget::Data(name) => (1, Operand::Name(name)),
        RelocationTarget::SelfFunctionOffset(offset) => {
            (2, Operand::Unsigned(*offset))
        }
        RelocationTarget::Unresolved(name) => (3, Operand::Name(name)),
        RelocationTarget::MemoryCompare => (4, Operand::None),
        RelocationTarget::MemoryCopy => (5, Operand::None),
        RelocationTarget::MemoryMove => (6, Operand::None),
        RelocationTarget::MemorySet => (7, Operand::None),
        RelocationTarget::MemoryCopy8 => (8, Operand::None),
        RelocationTarget::MemoryCopy64 => (9, Operand::None),
        RelocationTarget::PacketDataLoad8Abs { displacement } => {
            (10, Operand::Displacement(*displacement))
        }
        RelocationTarget::PacketDataLoad8Ind => (11, Operand::None),
        RelocationTarget::PacketDataLoad16BeAbs { displacement } => {
            (12, Operand::Displacement(*displacement))
        }
        RelocationTarget::PacketDataLoad16BeInd => (13, Operand::None),
        RelocationTarget::PacketDataLoad32BeAbs { displacement } => {
            (14, Operand::Displacement(*displacement))
        }
        RelocationTarget::PacketDataLoad32BeInd => (15, Operand::None),
        RelocationTarget::PacketMacLoad8Abs { displacement } => {
            (16, Operand::Displacement(*displacement))
        }
        RelocationTarget::PacketMacLoad8Ind => (17, Operand::None),
        RelocationTarget::PacketMacLoad16BeAbs { displacement } => {
            (18, Operand::Displacement(*displacement))
        }
        RelocationTarget::PacketMacLoad16BeInd => (19, Operand::None),
        RelocationTarget::PacketMacLoad32BeAbs { displacement } => {
            (20, Operand::Displacement(*displacement))
        }
        RelocationTarget::PacketMacLoad32BeInd => (21, Operand::None),
        RelocationTarget::PacketNetworkLoad8Abs { displacement } => {
            (22, Operand::Displacement(*displacement))
        }
        RelocationTarget::PacketNetworkLoad8Ind => (23, Operand::None),
        RelocationTarget::PacketNetworkLoad16BeAbs { displacement } => {
            (24, Operand::Displacement(*displacement))
        }
        RelocationTarget::PacketNetworkLoad16BeInd => (25, Operand::None),
        RelocationTarget::PacketNetworkLoad32BeAbs { displacement } => {
            (26, Operand::Displacement(*displacement))
        }
        RelocationTarget::PacketNetworkLoad32BeInd => (27, Operand::None),
        RelocationTarget::PacketDataStart => (28, Operand::None),
        RelocationTarget::PacketDataEnd => (29, Operand::None),
        RelocationTarget::PacketDataRange { length } => {
            (30, Operand::Unsigned(*length))
        }
    }
}

/// What follows a relocation target's tag on the wire.
enum Operand<'a> {
    /// A packet displacement, widened to an `i64`.
    Displacement(i32),
    /// A symbol.
    Name(&'a str),
    /// The empty operand.
    None,
    /// An unsigned 32-bit operand.
    Unsigned(u32),
}

fn encode_relocations(
    writer: &mut Writer,
    relocations: &[Relocation],
) -> Result<(), String> {
    writer.count(relocations.len())?;
    for relocation in relocations {
        writer.u32(relocation.offset);
        writer.byte(relocation.kind.to_byte());
        let (tag, operand) = target_tag(&relocation.target);
        writer.byte(tag);
        writer.u16(0);
        match operand {
            Operand::Displacement(displacement) => {
                writer.i64(i64::from(displacement));
            }
            Operand::Name(name) => writer.string(name)?,
            Operand::None => {}
            Operand::Unsigned(value) => writer.u32(value),
        }
        writer.i64(relocation.addend);
    }
    Ok(())
}

fn decode_relocations(
    reader: &mut Reader<'_>,
) -> Result<Vec<Relocation>, String> {
    let mut relocations = Vec::new();
    for _ in 0..reader.count()? {
        let offset = reader.u32()?;
        let kind = RelocationKind::from_byte(reader.byte()?)
            .ok_or_else(|| "invalid interchange relocation kind".to_owned())?;
        let tag = reader.byte()?;
        if reader.u16()? != 0 {
            return Err("nonzero reserved relocation field".to_owned());
        }
        let target = match tag {
            0 => RelocationTarget::Function(reader.string()?),
            1 => RelocationTarget::Data(reader.string()?),
            2 => RelocationTarget::SelfFunctionOffset(reader.u32()?),
            3 => RelocationTarget::Unresolved(reader.string()?),
            4 => RelocationTarget::MemoryCompare,
            5 => RelocationTarget::MemoryCopy,
            6 => RelocationTarget::MemoryMove,
            7 => RelocationTarget::MemorySet,
            8 => RelocationTarget::MemoryCopy8,
            9 => RelocationTarget::MemoryCopy64,
            10 => RelocationTarget::PacketDataLoad8Abs {
                displacement: displacement(reader)?,
            },
            11 => RelocationTarget::PacketDataLoad8Ind,
            12 => RelocationTarget::PacketDataLoad16BeAbs {
                displacement: displacement(reader)?,
            },
            13 => RelocationTarget::PacketDataLoad16BeInd,
            14 => RelocationTarget::PacketDataLoad32BeAbs {
                displacement: displacement(reader)?,
            },
            15 => RelocationTarget::PacketDataLoad32BeInd,
            16 => RelocationTarget::PacketMacLoad8Abs {
                displacement: displacement(reader)?,
            },
            17 => RelocationTarget::PacketMacLoad8Ind,
            18 => RelocationTarget::PacketMacLoad16BeAbs {
                displacement: displacement(reader)?,
            },
            19 => RelocationTarget::PacketMacLoad16BeInd,
            20 => RelocationTarget::PacketMacLoad32BeAbs {
                displacement: displacement(reader)?,
            },
            21 => RelocationTarget::PacketMacLoad32BeInd,
            22 => RelocationTarget::PacketNetworkLoad8Abs {
                displacement: displacement(reader)?,
            },
            23 => RelocationTarget::PacketNetworkLoad8Ind,
            24 => RelocationTarget::PacketNetworkLoad16BeAbs {
                displacement: displacement(reader)?,
            },
            25 => RelocationTarget::PacketNetworkLoad16BeInd,
            26 => RelocationTarget::PacketNetworkLoad32BeAbs {
                displacement: displacement(reader)?,
            },
            27 => RelocationTarget::PacketNetworkLoad32BeInd,
            28 => RelocationTarget::PacketDataStart,
            29 => RelocationTarget::PacketDataEnd,
            30 => RelocationTarget::PacketDataRange {
                length: reader.u32()?,
            },
            _ => {
                return Err("invalid symbolic relocation target".to_owned());
            }
        };
        relocations.push(Relocation {
            addend: reader.i64()?,
            kind,
            offset,
            target,
        });
    }
    Ok(relocations)
}

/// Reads one packet displacement, which the wire widens to an `i64`.
fn displacement(reader: &mut Reader<'_>) -> Result<i32, String> {
    i32::try_from(reader.i64()?)
        .map_err(|_| "packet displacement lies outside i32".to_owned())
}
