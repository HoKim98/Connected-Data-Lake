//! The image one codegen unit lowers into, its merge across codegen units and
//! its lowering into the object's wire records.
//!
//! A codegen unit's module names everything by Cranelift id; finishing it
//! answers this image, which names everything by symbol, so the units of one
//! crate merge by name. The merged image then lowers into the
//! [`InterchangeFragment`] the compiler writes into its object: every
//! linkage, calling convention, ABI parameter and relocation in the
//! executable's own vocabulary.

use ::alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use ::cranelift_codegen_rustc::{
    binemit::Reloc,
    ir::{
        AbiParam as ClifAbiParam, ArgumentExtension, ArgumentPurpose, LibCall,
        Signature, types,
    },
    isa::CallConv,
};
use ::cranelift_module_rustc::Linkage as ClifLinkage;
use ::polyasm::object::{
    self, CallableKind, InterchangeFragment, RelocationTarget as Target, merge,
};
use ::polyasm_format::executable::{
    AbiParam, CallingConvention, Extension, Linkage, Purpose, RelocationKind,
    ScalarType,
};
use ::wasm_direct_core::primitive::Primitive;

use crate::consts::interchange::module::{
    MEMORY_COPY8_INTRINSIC, MEMORY_COPY64_INTRINSIC, PACKET_SYMBOL_PREFIX,
};

/// What one relocation of a codegen unit names, by symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RelocationTarget {
    /// The readable-prefix predicate over a constant length.
    PacketDataRange { length: u32 },
    /// A function, by symbol.
    Function(String),
    /// A data object, by symbol.
    Data(String),
    /// A Cranelift library call.
    LibCall(LibCall),
    /// A symbol Cranelift knows by itself.
    KnownSymbol(String),
    /// An offset into the record that holds the relocation.
    SelfFunctionOffset(u32),
}

/// One relocation of a codegen unit, in Cranelift's vocabulary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Relocation {
    /// The byte the fixup is written at.
    pub(crate) offset: u32,
    /// How Cranelift writes the fixup.
    pub(crate) kind: Reloc,
    /// What the fixup names.
    pub(crate) target: RelocationTarget,
    /// The value added to the target's address.
    pub(crate) addend: i64,
}

/// One function of a codegen unit, by symbol.
#[derive(Clone, Debug)]
pub(crate) struct PortableFunction {
    /// What the function was in the source.
    pub(crate) callable_kind: CallableKind,
    /// The symbol the function is linked under.
    pub(crate) name: String,
    /// Its Cranelift linkage.
    pub(crate) linkage: ClifLinkage,
    /// Its Cranelift signature.
    pub(crate) signature: Signature,
    /// The alignment the body asks for.
    pub(crate) alignment: u32,
    /// The Pulley bytes of the body, and an empty value for a declaration.
    pub(crate) code: Option<Vec<u8>>,
    /// Whether the compiler instantiated this body for one item.
    pub(crate) compiler_instance: bool,
    /// The fixups the body carries.
    pub(crate) relocs: Vec<Relocation>,
    /// Every relocation offset a MIR call site owns, by MIR block.
    pub(crate) source_call_offsets: Vec<(u32, u32)>,
}

/// One data object of a codegen unit, by symbol.
#[derive(Clone, Debug)]
pub(crate) struct PortableData {
    /// The symbol the object is linked under.
    pub(crate) name: String,
    /// Its Cranelift linkage.
    pub(crate) linkage: ClifLinkage,
    /// Whether a body writes the object.
    pub(crate) writable: bool,
    /// Whether the object is thread-local.
    pub(crate) tls: bool,
    /// The alignment the object asks for.
    pub(crate) alignment: u32,
    /// The initial bytes, and an empty value for a declaration.
    pub(crate) bytes: Option<Vec<u8>>,
    /// The fixups the initializer carries.
    pub(crate) relocs: Vec<Relocation>,
}

/// Every function and data object of one or more codegen units, by symbol.
#[derive(Clone, Debug, Default)]
pub(crate) struct PortableImage {
    /// The functions.
    pub(crate) functions: Vec<PortableFunction>,
    /// The data objects.
    pub(crate) data: Vec<PortableData>,
}

impl PortableImage {
    /// Merges another codegen unit's image into this one.
    ///
    /// # Errors
    ///
    /// Answers the message where two units disagree about one symbol.
    pub(crate) fn extend(&mut self, next: Self) -> Result<(), String> {
        for function in next.functions {
            let Some(existing) = self
                .functions
                .iter_mut()
                .find(|item| item.name == function.name)
            else {
                self.functions.push(function);
                continue;
            };
            let Some(callable_kind) =
                existing.callable_kind.merge(function.callable_kind)
            else {
                return Err(format!(
                    "conflicting callable kinds for `{}` across codegen units",
                    function.name
                ));
            };
            if existing.signature != function.signature {
                return Err(format!(
                    "conflicting interchange function signatures `{}`: {:?} vs {:?}",
                    function.name, existing.signature, function.signature
                ));
            }
            let retained_compiler_instance = merge::retained_compiler_instance(
                existing.code.is_some(),
                existing.compiler_instance,
                function.code.is_some(),
                function.compiler_instance,
            );
            match (&existing.code, &function.code) {
                (Some(_), Some(_)) => {
                    let linkage =
                        merged_linkage(existing.linkage, function.linkage);
                    let same_definition = existing.alignment
                        == function.alignment
                        && existing.code == function.code
                        && existing.relocs == function.relocs;
                    let same_compiler_instance = existing.compiler_instance
                        && function.compiler_instance;
                    if !merge::definitions_may_coalesce(
                        wire_linkage(existing.linkage),
                        wire_linkage(function.linkage),
                        same_definition,
                        same_compiler_instance,
                    ) {
                        if !same_definition {
                            return Err(format!(
                                "conflicting interchange function definitions `{}` across codegen units ({:?} + {:?} -> {:?}); unrelated local symbols keep their own binding",
                                function.name,
                                existing.linkage,
                                function.linkage,
                                linkage
                            ));
                        }
                        return Err(format!(
                            "duplicate strong interchange function definition `{}` across codegen units; the merge coalesces compiler-identical local/hidden instances, identical private definitions and exact definitions involving preemptible linkage alone",
                            function.name
                        ));
                    }
                    existing.linkage = linkage;
                }
                (None, Some(_)) => {
                    let linkage =
                        merged_linkage(existing.linkage, function.linkage);
                    *existing = function;
                    existing.linkage = linkage;
                }
                (Some(_) | None, None) => {
                    existing.linkage =
                        merged_linkage(existing.linkage, function.linkage);
                }
            }
            existing.callable_kind = callable_kind;
            existing.compiler_instance = retained_compiler_instance;
        }
        for data in next.data {
            let Some(existing) =
                self.data.iter_mut().find(|item| item.name == data.name)
            else {
                self.data.push(data);
                continue;
            };
            // A declaration reserves a bare name, so its mutability and
            // thread-locality come from the definition. Two real definitions
            // alone disagree about those; otherwise the definition decides
            // and the declaration adopts it.
            let defined = existing.bytes.is_some() && data.bytes.is_some();
            if defined
                && (existing.writable != data.writable
                    || existing.tls != data.tls)
            {
                return Err(format!(
                    "conflicting interchange data declarations `{}`",
                    data.name
                ));
            }
            if existing.bytes.is_none() && data.bytes.is_some() {
                existing.writable = data.writable;
                existing.tls = data.tls;
            }
            match (&existing.bytes, &data.bytes) {
                (Some(_), Some(_)) => {
                    if existing.alignment != data.alignment
                        || existing.bytes != data.bytes
                        || existing.relocs != data.relocs
                    {
                        return Err(format!(
                            "conflicting interchange data definitions `{}`",
                            data.name
                        ));
                    }
                    if !merge::definitions_may_coalesce(
                        wire_linkage(existing.linkage),
                        wire_linkage(data.linkage),
                        true,
                        false,
                    ) {
                        return Err(format!(
                            "duplicate strong interchange data definition `{}` across codegen units; the merge coalesces identical local/hidden definitions and definitions involving preemptible linkage alone",
                            data.name
                        ));
                    }
                    existing.linkage =
                        merged_linkage(existing.linkage, data.linkage);
                }
                (None, Some(_)) => {
                    let linkage =
                        merged_linkage(existing.linkage, data.linkage);
                    *existing = data;
                    existing.linkage = linkage;
                }
                (Some(_) | None, None) => {
                    existing.linkage =
                        merged_linkage(existing.linkage, data.linkage);
                }
            }
        }
        Ok(())
    }

    /// Orders every record by symbol, the order the object's indexes read.
    ///
    /// # Errors
    ///
    /// Answers the message where the image outgrows the record index space.
    pub(crate) fn canonicalize(&mut self) -> Result<(), String> {
        self.functions
            .sort_by(|left, right| left.name.cmp(&right.name));
        self.data.sort_by(|left, right| left.name.cmp(&right.name));
        if u32::try_from_usize(self.functions.len()).is_none()
            || u32::try_from_usize(self.data.len()).is_none()
        {
            return Err(String::from(
                "PolyASM image exceeds the u32 record index space",
            ));
        }
        Ok(())
    }

    /// Answers the one native relocation each MIR direct call owns, keyed by
    /// caller, callee and MIR block.
    ///
    /// A call whose block holds more than one such relocation, or zero, is
    /// left out: it lacks one executable address.
    pub(crate) fn direct_calls(&self) -> BTreeMap<(String, String, u32), u32> {
        let mut found = BTreeMap::<(String, String, u32), (u32, usize)>::new();
        for function in &self.functions {
            for &(block, offset) in &function.source_call_offsets {
                let mut callees = function
                    .relocs
                    .iter()
                    .filter(|reloc| {
                        reloc.offset == offset
                            && reloc.kind == Reloc::PulleyPcRel
                    })
                    .filter_map(|reloc| match &reloc.target {
                        RelocationTarget::Function(callee) => Some(callee),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                callees.sort();
                callees.dedup();
                for callee in callees {
                    let entry = found
                        .entry((function.name.clone(), callee.clone(), block))
                        .or_insert((offset, 0));
                    entry.1 += 1;
                }
            }
        }
        found
            .into_iter()
            .filter_map(|(key, (offset, count))| {
                (count == 1).then_some((key, offset))
            })
            .collect()
    }

    /// Lowers every record into the object's wire vocabulary.
    ///
    /// # Errors
    ///
    /// Answers the message for a convention, a value type or a relocation an
    /// interchange image holds zero spellings of.
    pub(crate) fn relocatable(&self) -> Result<InterchangeFragment, String> {
        let mut functions = Vec::with_capacity(self.functions.len());
        for function in &self.functions {
            functions.push(object::Function {
                alignment: function.alignment,
                call_conv: call_conv(function.signature.call_conv)?,
                callable_kind: function.callable_kind,
                code: function.code.clone(),
                compiler_instance: function.compiler_instance,
                linkage: wire_linkage(function.linkage),
                name: function.name.clone(),
                params: abi_params(&function.signature.params)?,
                relocations: function
                    .relocs
                    .iter()
                    .map(object_relocation)
                    .collect::<Result<_, _>>()?,
                returns: abi_params(&function.signature.returns)?,
            });
        }
        let mut data = Vec::with_capacity(self.data.len());
        for object in &self.data {
            data.push(object::Data {
                alignment: object.alignment,
                bytes: object.bytes.clone(),
                linkage: wire_linkage(object.linkage),
                name: object.name.clone(),
                relocations: object
                    .relocs
                    .iter()
                    .map(object_relocation)
                    .collect::<Result<_, _>>()?,
                tls: object.tls,
                writable: object.writable,
            });
        }
        Ok(InterchangeFragment { data, functions })
    }
}

/// Answers the linkage two declarations of one symbol merge into.
const fn merged_linkage(left: ClifLinkage, right: ClifLinkage) -> ClifLinkage {
    use ClifLinkage::{Export, Hidden, Import, Local, Preemptible};
    match (left, right) {
        (Export, _) | (Hidden | Preemptible | Local, Export) => Export,
        (Hidden, Preemptible) | (Preemptible, _) | (Local, Preemptible) => {
            Preemptible
        }
        (Hidden, _) | (Local, Hidden) => Hidden,
        (Local, Local | Import) => Local,
        (Import, right) => right,
    }
}

/// Answers the wire linkage of one Cranelift linkage.
const fn wire_linkage(linkage: ClifLinkage) -> Linkage {
    match linkage {
        ClifLinkage::Import => Linkage::Import,
        ClifLinkage::Local => Linkage::Local,
        ClifLinkage::Hidden => Linkage::Hidden,
        ClifLinkage::Preemptible => Linkage::Preemptible,
        ClifLinkage::Export => Linkage::Export,
    }
}

/// Answers the wire calling convention of one Cranelift calling convention.
fn call_conv(call_conv: CallConv) -> Result<CallingConvention, String> {
    match call_conv {
        CallConv::Fast | CallConv::PreserveAll => Ok(CallingConvention::Fast),
        CallConv::Tail => Ok(CallingConvention::Tail),
        CallConv::SystemV => Ok(CallingConvention::SystemV),
        other => Err(format!(
            "Cranelift calling convention {other:?} has zero spellings in an interchange image"
        )),
    }
}

/// Answers the wire ABI parameter of one Cranelift ABI parameter.
fn abi_param(parameter: &ClifAbiParam) -> Result<AbiParam, String> {
    let ty = match parameter.value_type {
        types::I8 => ScalarType::I8,
        types::I16 => ScalarType::I16,
        types::I32 => ScalarType::I32,
        types::I64 => ScalarType::I64,
        types::I128 => ScalarType::I128,
        types::F16 => ScalarType::F16,
        types::F32 => ScalarType::F32,
        types::F64 => ScalarType::F64,
        types::F128 => ScalarType::F128,
        other => {
            return Err(format!(
                "Cranelift ABI type {other} has zero scalars in an interchange image"
            ));
        }
    };
    let extension = match parameter.extension {
        ArgumentExtension::None => Extension::None,
        ArgumentExtension::Uext => Extension::Unsigned,
        ArgumentExtension::Sext => Extension::Signed,
    };
    // A struct argument alone carries a size; every other purpose leaves it
    // out, which the executable ABI spells as absence in place of zero.
    let (purpose, struct_size) = match parameter.purpose {
        ArgumentPurpose::Normal => (Purpose::Normal, None),
        ArgumentPurpose::StructArgument(size) => {
            (Purpose::StructArgument, Some(size))
        }
        ArgumentPurpose::StructReturn => (Purpose::StructReturn, None),
        ArgumentPurpose::VMContext => (Purpose::VmContext, None),
    };
    Ok(AbiParam {
        extension,
        purpose,
        struct_size,
        ty,
    })
}

/// Answers the wire ABI parameters of one run of Cranelift ABI parameters,
/// in order.
fn abi_params(parameters: &[ClifAbiParam]) -> Result<Vec<AbiParam>, String> {
    parameters.iter().map(abi_param).collect()
}

/// Answers the wire relocation kind of one Cranelift relocation.
fn relocation_kind(reloc: Reloc) -> Result<RelocationKind, String> {
    match reloc {
        Reloc::Abs4 => Ok(RelocationKind::Absolute32),
        Reloc::Abs8 => Ok(RelocationKind::Absolute64),
        Reloc::PulleyPcRel => Ok(RelocationKind::PcRelative32),
        Reloc::PulleyCallIndirectHost => Ok(RelocationKind::HostCall8),
        other => Err(format!(
            "Cranelift relocation {other:?} has zero kinds in an interchange image"
        )),
    }
}

/// Lowers one relocation into the object's record.
fn object_relocation(
    relocation: &Relocation,
) -> Result<object::Relocation, String> {
    let kind = relocation_kind(relocation.kind)?;
    let target = match &relocation.target {
        RelocationTarget::PacketDataRange { length } => {
            Target::PacketDataRange { length: *length }
        }
        RelocationTarget::Function(name) if name == MEMORY_COPY8_INTRINSIC => {
            Target::MemoryCopy8
        }
        RelocationTarget::Function(name) if name == MEMORY_COPY64_INTRINSIC => {
            Target::MemoryCopy64
        }
        RelocationTarget::Function(name) => match packet_target(name) {
            Some(target) => target?,
            None => Target::Function(name.clone()),
        },
        RelocationTarget::Data(name) => Target::Data(name.clone()),
        RelocationTarget::SelfFunctionOffset(offset) => {
            Target::SelfFunctionOffset(*offset)
        }
        RelocationTarget::LibCall(LibCall::Memcmp) => Target::MemoryCompare,
        RelocationTarget::LibCall(LibCall::Memcpy) => Target::MemoryCopy,
        RelocationTarget::LibCall(LibCall::Memmove) => Target::MemoryMove,
        RelocationTarget::LibCall(LibCall::Memset) => Target::MemorySet,
        RelocationTarget::LibCall(libcall) => {
            Target::Unresolved(format!("Cranelift libcall `{libcall}`"))
        }
        RelocationTarget::KnownSymbol(name) => {
            Target::Unresolved(format!("Cranelift known symbol `{name}`"))
        }
    };
    Ok(object::Relocation {
        addend: relocation.addend,
        kind,
        offset: relocation.offset,
        target,
    })
}

/// Answers the dedicated packet row one compiler packet callee names, and
/// `None` for a callee outside the packet namespace.
///
/// An absolute access carries its displacement after a `.`, and an indexed
/// access or a window boundary carries none.
fn packet_target(name: &str) -> Option<Result<Target, String>> {
    let rest = name.strip_prefix(PACKET_SYMBOL_PREFIX)?;
    let (stem, displacement) = match rest.split_once('.') {
        Some((stem, displacement)) => (stem, Some(displacement)),
        None => (rest, None),
    };
    let absolute = |make: fn(i32) -> Target| -> Option<Result<Target, String>> {
        let displacement = displacement?;
        Some(
            displacement
                .parse::<i32>()
                .map(make)
                .map_err(|_| format!("invalid packet `{stem}` displacement")),
        )
    };
    let indexed = |target: Target| displacement.is_none().then_some(Ok(target));
    match stem {
        "data_load8_abs" => {
            absolute(|displacement| Target::PacketDataLoad8Abs { displacement })
        }
        "data_load8_ind" => indexed(Target::PacketDataLoad8Ind),
        "data_load16be_abs" => absolute(|displacement| {
            Target::PacketDataLoad16BeAbs { displacement }
        }),
        "data_load16be_ind" => indexed(Target::PacketDataLoad16BeInd),
        "data_load32be_abs" => absolute(|displacement| {
            Target::PacketDataLoad32BeAbs { displacement }
        }),
        "data_load32be_ind" => indexed(Target::PacketDataLoad32BeInd),
        "mac_load8_abs" => {
            absolute(|displacement| Target::PacketMacLoad8Abs { displacement })
        }
        "mac_load8_ind" => indexed(Target::PacketMacLoad8Ind),
        "mac_load16be_abs" => absolute(|displacement| {
            Target::PacketMacLoad16BeAbs { displacement }
        }),
        "mac_load16be_ind" => indexed(Target::PacketMacLoad16BeInd),
        "mac_load32be_abs" => absolute(|displacement| {
            Target::PacketMacLoad32BeAbs { displacement }
        }),
        "mac_load32be_ind" => indexed(Target::PacketMacLoad32BeInd),
        "network_load8_abs" => absolute(|displacement| {
            Target::PacketNetworkLoad8Abs { displacement }
        }),
        "network_load8_ind" => indexed(Target::PacketNetworkLoad8Ind),
        "network_load16be_abs" => absolute(|displacement| {
            Target::PacketNetworkLoad16BeAbs { displacement }
        }),
        "network_load16be_ind" => indexed(Target::PacketNetworkLoad16BeInd),
        "network_load32be_abs" => absolute(|displacement| {
            Target::PacketNetworkLoad32BeAbs { displacement }
        }),
        "network_load32be_ind" => indexed(Target::PacketNetworkLoad32BeInd),
        "data_start" => indexed(Target::PacketDataStart),
        "data_end" => indexed(Target::PacketDataEnd),
        _ => None,
    }
}
