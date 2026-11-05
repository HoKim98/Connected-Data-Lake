//! Rust packet intrinsic declarations become native instructions, zero calls.

use inkwell::{
    attributes::{Attribute, AttributeLoc},
    module::Module,
    targets::TargetData,
    types::BasicTypeEnum,
    values::{
        AnyValueEnum, BasicValue, BasicValueEnum, CallSiteValue,
        InstructionValue,
    },
};
use polyasm_format::executable::OperandLayout;
use polytime_core::Result;
use polytime_machine_polyasm::PacketRow;
use wasm_direct_core::error::bail;

use super::{BasicOperand, Lowering};

pub(super) struct Call<'name, 'ctx> {
    pub(crate) instruction: InstructionValue<'ctx>,
    pub(crate) name: &'name str,
    pub(crate) order: usize,
}

/// Whether one callee names a packet intrinsic, read off `polyasm-format`'s
/// one table of packet symbols.
pub(crate) fn recognizes(name: &str) -> bool {
    ::polyasm_format::packet::by_symbol(name).is_some()
}

/// Checks the declarations before LLVM runs: a declaration with removable or
/// non-exiting effects lets LLVM drop the access or the memory preceding it.
pub(crate) fn check_declarations(
    module: &Module<'_>,
    layout: &TargetData,
) -> Result<()> {
    let declared_layout = TargetData::create(
        module.get_data_layout().as_str().to_string_lossy().as_ref(),
    );
    for function in module.get_functions() {
        let name = function.get_name().to_string_lossy();
        if !name.starts_with(::polyasm_format::packet::SYMBOL_PREFIX) {
            continue;
        }
        if !recognizes(&name) {
            bail!(Unsupported, "{name} names zero packet instruction");
        }
        if function.count_basic_blocks() != 0 {
            bail!(InvalidData, "{name} must be an intrinsic declaration");
        }
        let mut usage = function
            .as_global_value()
            .as_pointer_value()
            .get_first_use();
        while let Some(current) = usage {
            let instruction = match current.get_user() {
                AnyValueEnum::InstructionValue(instruction) => {
                    Some(instruction)
                }
                user => BasicValueEnum::try_from(user)
                    .ok()
                    .and_then(|value| value.as_instruction_value()),
            };
            let Some(instruction) = instruction else {
                bail!(
                    InvalidData,
                    "{name} escapes as a function pointer, and a packet \
                     intrinsic stays a direct callee"
                );
            };
            let Ok(call) = CallSiteValue::try_from(instruction) else {
                bail!(
                    InvalidData,
                    "{name} must be used by a direct intrinsic call"
                );
            };
            let callee = instruction.get_num_operands().saturating_sub(1);
            if call.get_called_fn_value() != Some(function)
                || instruction.get_operand_use(callee) != Some(current)
            {
                bail!(
                    InvalidData,
                    "{name} must be used as the callee with its exact signature"
                );
            }
            usage = current.get_next_use();
        }
        if layout.get_pointer_byte_size(None) != 8
            || declared_layout.get_pointer_byte_size(None) != 8
        {
            bail!(
                Unsupported,
                "packet context instructions require 64-bit pointers"
            );
        }
        let signature = function.get_type();
        let boundary = matches!(
            name.as_ref(),
            "__polyasm_packet_data_start" | "__polyasm_packet_data_end"
        );
        let range = name == "__polyasm_packet_data_range";
        let parameters = signature.get_param_types();
        let context = parameters
            .first()
            .and_then(|parameter| BasicTypeEnum::try_from(*parameter).ok());
        if signature.is_var_arg()
            || parameters.len()
                != if boundary {
                    1
                } else if range {
                    3
                } else {
                    2
                }
            || !matches!(context, Some(BasicTypeEnum::PointerType(pointer)) if pointer.get_address_space() == inkwell::AddressSpace::default())
        {
            bail!(
                InvalidData,
                "{name} has an invalid packet context signature"
            );
        }
        match (boundary, signature.get_return_type()) {
            (true, Some(BasicTypeEnum::PointerType(pointer)))
                if pointer.get_address_space()
                    == inkwell::AddressSpace::default() => {}
            (false, Some(BasicTypeEnum::IntType(integer)))
                if range && integer.get_bit_width() == 1 => {}
            (false, Some(BasicTypeEnum::IntType(integer)))
                if !range && integer.get_bit_width() == 64 => {}
            _ => bail!(InvalidData, "{name} has an invalid packet result type"),
        }
        if range {
            let end = BasicTypeEnum::try_from(parameters[1]).ok();
            let length = BasicTypeEnum::try_from(parameters[2]).ok();
            if !matches!(end, Some(BasicTypeEnum::PointerType(pointer)) if pointer.get_address_space() == inkwell::AddressSpace::default())
                || !matches!(length, Some(BasicTypeEnum::IntType(integer)) if integer.get_bit_width() == 32)
            {
                bail!(
                    InvalidData,
                    "{name} requires a pointer end and i32 length"
                );
            }
        } else if !boundary {
            let offset = BasicTypeEnum::try_from(parameters[1]).ok();
            let bits = if name.ends_with("_abs") { 32 } else { 64 };
            if !matches!(offset, Some(BasicTypeEnum::IntType(integer)) if integer.get_bit_width() == bits)
            {
                bail!(InvalidData, "{name} requires an i{bits} packet offset");
            }
        }
        for attribute in [
            "memory",
            "readnone",
            "readonly",
            "noreturn",
            "nounwind",
            "willreturn",
            "speculatable",
        ] {
            if range && attribute == "nounwind" {
                continue;
            }
            let kind = Attribute::get_named_enum_kind_id(attribute);
            if kind != 0
                && function
                    .get_enum_attribute(AttributeLoc::Function, kind)
                    .is_some()
            {
                bail!(
                    InvalidData,
                    "{name} promises {attribute}, and the packet operation's \
                     effect must be preserved"
                );
            }
        }
    }
    let mut exiting = std::collections::HashSet::new();
    let mut effectful = std::collections::HashSet::new();
    for function in module.get_functions() {
        let name = function.get_name().to_string_lossy().into_owned();
        if recognizes(&name) {
            effectful.insert(name.clone());
        }
        if recognizes(&name) && name != "__polyasm_packet_data_range" {
            exiting.insert(name);
        }
    }
    let aliases = crate::resolve_aliases(module);
    loop {
        let mut changed = false;
        for (alias, target) in &aliases {
            if effectful.contains(target) {
                changed |= effectful.insert(alias.clone());
            }
            if exiting.contains(target) {
                changed |= exiting.insert(alias.clone());
            }
        }
        for function in module.get_functions() {
            for block in function.get_basic_blocks() {
                for instruction in block.get_instructions() {
                    let Ok(call) = CallSiteValue::try_from(instruction) else {
                        continue;
                    };
                    let arity =
                        instruction.get_num_operands().saturating_sub(1);
                    let Some(BasicValueEnum::PointerValue(pointer)) =
                        instruction
                            .basic_operand(arity)
                            .and_then(|operand| operand.value())
                    else {
                        continue;
                    };
                    let name = pointer.get_name().to_string_lossy();
                    if recognizes(&name) {
                        let Some(declaration) = module.get_function(&name)
                        else {
                            bail!(
                                InvalidData,
                                "a packet call names zero declaration"
                            );
                        };
                        if call.get_called_fn_type() != declaration.get_type() {
                            bail!(
                                InvalidData,
                                "{name} is called through an incompatible signature"
                            );
                        }
                        if name.ends_with("_abs") {
                            let displacement = instruction
                                .basic_operand(1)
                                .and_then(|operand| operand.value());
                            if !matches!(displacement, Some(BasicValueEnum::IntValue(integer)) if integer.get_sign_extended_constant().is_some())
                            {
                                bail!(
                                    InvalidData,
                                    "{name} requires a constant signed displacement"
                                );
                            }
                        }
                        if name == "__polyasm_packet_data_range" {
                            let length = instruction
                                .basic_operand(2)
                                .and_then(|operand| operand.value());
                            if !matches!(length, Some(BasicValueEnum::IntValue(integer)) if integer.get_zero_extended_constant().is_some())
                            {
                                bail!(
                                    InvalidData,
                                    "{name} requires a constant unsigned length"
                                );
                            }
                        }
                        for attribute in [
                            "memory",
                            "readnone",
                            "readonly",
                            "noreturn",
                            "nounwind",
                            "willreturn",
                            "speculatable",
                        ] {
                            if name == "__polyasm_packet_data_range"
                                && attribute == "nounwind"
                            {
                                continue;
                            }
                            let kind =
                                Attribute::get_named_enum_kind_id(attribute);
                            if kind != 0
                                && call
                                    .get_enum_attribute(
                                        AttributeLoc::Function,
                                        kind,
                                    )
                                    .is_some()
                            {
                                bail!(
                                    InvalidData,
                                    "a call to {name} promises {attribute}, \
                                     which a packet call keeps clear of"
                                );
                            }
                        }
                    }
                    if effectful.contains(name.as_ref()) {
                        for attribute in
                            ["memory", "readnone", "readonly", "speculatable"]
                        {
                            let kind =
                                Attribute::get_named_enum_kind_id(attribute);
                            if kind != 0
                                && (function
                                    .get_enum_attribute(
                                        AttributeLoc::Function,
                                        kind,
                                    )
                                    .is_some()
                                    || call
                                        .get_enum_attribute(
                                            AttributeLoc::Function,
                                            kind,
                                        )
                                        .is_some())
                            {
                                bail!(
                                    InvalidData,
                                    "a packet-capable call graph promises \
                                     {attribute}, which it keeps clear of"
                                );
                            }
                        }
                        changed |= effectful.insert(
                            function.get_name().to_string_lossy().into_owned(),
                        );
                    }
                    if !exiting.contains(name.as_ref()) {
                        continue;
                    }
                    let nounwind =
                        Attribute::get_named_enum_kind_id("nounwind");
                    if call
                        .get_enum_attribute(AttributeLoc::Function, nounwind)
                        .is_some()
                        || function
                            .get_enum_attribute(
                                AttributeLoc::Function,
                                nounwind,
                            )
                            .is_some()
                    {
                        bail!(
                            InvalidData,
                            "a packet-capable call graph promises nounwind, \
                             which it keeps clear of"
                        );
                    }
                    changed |= exiting.insert(
                        function.get_name().to_string_lossy().into_owned(),
                    );
                }
            }
        }
        if !changed {
            break;
        }
    }
    Ok(())
}

impl<'ctx> Lowering<'_, 'ctx> {
    /// Lowers one packet intrinsic call into its one dedicated row.
    ///
    /// The row is `polytime-machine-polyasm`'s [`PacketRow`], the packet row
    /// every frontend spells. The declaration has unknown memory effects. The
    /// range predicate continues on either answer; the load instructions
    /// leave every guest frame on an invalid range. The lowering adds zero
    /// calls, cleanup edges and LLVM attributes.
    #[inline]
    pub(super) fn packet(&mut self, call: Call<'_, 'ctx>) -> Result<()> {
        let Call {
            instruction,
            order,
            name,
        } = call;
        let Some(opcode) = ::polyasm_format::packet::by_symbol(name) else {
            bail!(
                InvalidData,
                "the packet lowering received the unknown intrinsic {name}"
            );
        };
        let mut temporary = Vec::new();
        let context = self.operand(instruction, 0, &mut temporary)?;
        let context_held = self.holding(&[context]);
        let (operand, constant) = match opcode.operand_layout() {
            OperandLayout::PacketAbsolute => {
                (None, Some(displacement(instruction)?.cast_unsigned()))
            }
            OperandLayout::PacketIndirect => {
                (Some(self.operand(instruction, 1, &mut temporary)?), None)
            }
            OperandLayout::PacketRange => {
                let end = self.operand(instruction, 1, &mut temporary)?;
                (Some(end), Some(length(instruction)?))
            }
            _ => (None, None),
        };
        let held = match operand {
            Some(operand) => self.holding(&[context, operand]),
            None => self.holding(&[context]),
        };
        let answer = self.define(instruction, order)?;
        self.unhold(held);
        self.body.packet(PacketRow {
            answer,
            constant,
            context,
            opcode,
            operand,
        })?;
        self.unhold(context_held);
        self.discard(temporary);
        Ok(())
    }
}

/// Answers the constant `i32` displacement an absolute packet access carries
/// as its second operand.
fn displacement(instruction: InstructionValue<'_>) -> Result<i32> {
    let Some(BasicValueEnum::IntValue(displacement)) = instruction
        .basic_operand(1)
        .and_then(|operand| operand.value())
    else {
        bail!(
            InvalidData,
            "a packet absolute access requires a constant i32 displacement"
        );
    };
    let Some(displacement) = displacement
        .get_sign_extended_constant()
        .and_then(|value| i32::try_from(value).ok())
    else {
        bail!(
            InvalidData,
            "a packet absolute access requires a constant i32 displacement"
        );
    };
    Ok(displacement)
}

/// Answers the constant unsigned `i32` length a packet range carries as its
/// third operand.
fn length(instruction: InstructionValue<'_>) -> Result<u32> {
    let Some(BasicValueEnum::IntValue(length)) = instruction
        .basic_operand(2)
        .and_then(|operand| operand.value())
    else {
        bail!(
            InvalidData,
            "a packet range requires a constant unsigned i32 length"
        );
    };
    let Some(length) = length
        .get_zero_extended_constant()
        .and_then(|value| u32::try_from(value).ok())
    else {
        bail!(
            InvalidData,
            "a packet range requires a constant unsigned i32 length"
        );
    };
    Ok(length)
}
