//! Closed conversion from the compiler's Cranelift ABI and relocation
//! vocabulary to the public PolyASM wire vocabulary.
//!
//! Each answer names the one wire value its Cranelift spelling is, and a
//! spelling the executable holds zero values for answers the message the
//! compiler reports.

use ::alloc::{format, string::String, vec::Vec};
use ::cranelift_codegen_rustc::{
    binemit::Reloc,
    ir::{AbiParam as ClifAbiParam, ArgumentExtension, ArgumentPurpose, types},
    isa::CallConv,
};
use ::cranelift_module_rustc::Linkage as ClifLinkage;
use ::polyasm_format::executable::{
    AbiParam, CallingConvention, Extension, Linkage, Purpose, RelocationKind,
    ScalarType,
};

/// Answers the wire linkage of one Cranelift linkage.
#[inline]
pub const fn linkage(linkage: ClifLinkage) -> Linkage {
    match linkage {
        ClifLinkage::Import => Linkage::Import,
        ClifLinkage::Local => Linkage::Local,
        ClifLinkage::Hidden => Linkage::Hidden,
        ClifLinkage::Preemptible => Linkage::Preemptible,
        ClifLinkage::Export => Linkage::Export,
    }
}

/// Answers the wire calling convention of one Cranelift calling convention.
///
/// # Errors
///
/// Answers `Err` for a convention an interchange image holds zero spellings
/// of.
pub fn call_conv(call_conv: CallConv) -> Result<CallingConvention, String> {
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
///
/// # Errors
///
/// Answers `Err` for a value type an interchange image holds zero scalars
/// for.
pub fn abi_param(parameter: &ClifAbiParam) -> Result<AbiParam, String> {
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
///
/// # Errors
///
/// Answers `Err` at the first value type an interchange image holds zero
/// scalars for.
pub fn abi_params(
    parameters: &[ClifAbiParam],
) -> Result<Vec<AbiParam>, String> {
    parameters.iter().map(abi_param).collect()
}

/// Answers the wire relocation kind of one Cranelift relocation.
///
/// # Errors
///
/// Answers `Err` for a relocation an interchange image holds zero kinds of.
pub fn relocation_kind(reloc: Reloc) -> Result<RelocationKind, String> {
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
