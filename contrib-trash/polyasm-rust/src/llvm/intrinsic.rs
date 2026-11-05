use std::cmp::Ordering;
use rustc_abi::{Align, BackendRepr, HasDataLayout, Primitive, Size};
use rustc_codegen_llvm::builder::Builder;
use rustc_codegen_llvm::llvm::{self, Type, Value};
use rustc_codegen_llvm::type_of::LayoutLlvmExt;
use rustc_codegen_ssa::common::IntPredicate;
use rustc_codegen_ssa::diagnostics::InvalidMonomorphization;
use rustc_codegen_ssa::mir::IntrinsicResult;
use rustc_codegen_ssa::mir::operand::{OperandRef, OperandValue};
use rustc_codegen_ssa::mir::place::{PlaceRef, PlaceValue};
use rustc_codegen_ssa::traits::*;
use rustc_middle::ty::layout::HasTyCtxt;
use rustc_middle::ty::{self, GenericArgsRef, Ty};
use rustc_span::{ErrorGuaranteed, Span, Symbol, bug, span_bug};
use crate::prelude::*;
use crate::sym;

pub fn intrinsic<'a, 'll, 'tcx>(
    bx: &mut Builder<'a, 'll, 'tcx>, instance: ty::Instance<'tcx>,
    args: &[OperandRef<'tcx, &'ll Value>], result_layout: ty::layout::TyAndLayout<'tcx>,
    result_place: Option<PlaceValue<&'ll Value>>, span: Span,
) -> Option<IntrinsicResult<'tcx, &'ll Value>> {
    let tcx = bx.tcx;
    let name = tcx.item_name(instance.def_id());
    let fn_args = instance.args;
    let black_box = bx.sess().is_polyasm_target() && name == sym::black_box && match (args[0].layout.backend_repr, args[0].val) {
        (BackendRepr::Scalar(s), OperandValue::Immediate(_)) => !matches!(s.primitive(), Primitive::Float(_)),
        (BackendRepr::ScalarPair { a, b, .. }, OperandValue::Pair(..)) => !matches!(a.primitive(), Primitive::Float(_)) && !matches!(b.primitive(), Primitive::Float(_)),
        _ => false,
    };
    if !black_box && !name.as_str().starts_with("packet_")
        && !matches!(name, sym::simd_load_unaligned | sym::simd_store_unaligned | sym::simd_shl_scalar | sym::simd_shr_scalar | sym::simd_swizzle_dyn)
        && !(bx.sess().is_polyasm_target() && crate::codegen::instruction(tcx, instance.def_id()))
    {
        return None;
    }
    Some((|| {
        let llval = match name {
            sym::packet_data_load8_abs => {
                let context = args[0].immediate();
                let displacement = bx.const_i32(fn_args.const_at(0).to_leaf().to_i32());
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i32()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_data_load8_abs",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, displacement],
                    None,
                    None,
                )
            }
            sym::packet_data_load8_ind => {
                let operands = args[0].immediate_or_packed_pair(bx);
                let context = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(0) != Size::ZERO),
                );
                let offset = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(1) != Size::ZERO),
                );
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i64()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_data_load8_ind",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, offset],
                    None,
                    None,
                )
            }
            sym::packet_data_load16be_abs => {
                let context = args[0].immediate();
                let displacement = bx.const_i32(fn_args.const_at(0).to_leaf().to_i32());
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i32()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_data_load16be_abs",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, displacement],
                    None,
                    None,
                )
            }
            sym::packet_data_load16be_ind => {
                let operands = args[0].immediate_or_packed_pair(bx);
                let context = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(0) != Size::ZERO),
                );
                let offset = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(1) != Size::ZERO),
                );
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i64()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_data_load16be_ind",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, offset],
                    None,
                    None,
                )
            }
            sym::packet_data_load32be_abs => {
                let context = args[0].immediate();
                let displacement = bx.const_i32(fn_args.const_at(0).to_leaf().to_i32());
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i32()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_data_load32be_abs",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, displacement],
                    None,
                    None,
                )
            }
            sym::packet_data_load32be_ind => {
                let operands = args[0].immediate_or_packed_pair(bx);
                let context = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(0) != Size::ZERO),
                );
                let offset = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(1) != Size::ZERO),
                );
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i64()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_data_load32be_ind",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, offset],
                    None,
                    None,
                )
            }
            sym::packet_mac_load8_abs => {
                let context = args[0].immediate();
                let displacement = bx.const_i32(fn_args.const_at(0).to_leaf().to_i32());
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i32()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_mac_load8_abs",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, displacement],
                    None,
                    None,
                )
            }
            sym::packet_mac_load8_ind => {
                let operands = args[0].immediate_or_packed_pair(bx);
                let context = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(0) != Size::ZERO),
                );
                let offset = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(1) != Size::ZERO),
                );
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i64()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_mac_load8_ind",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, offset],
                    None,
                    None,
                )
            }
            sym::packet_mac_load16be_abs => {
                let context = args[0].immediate();
                let displacement = bx.const_i32(fn_args.const_at(0).to_leaf().to_i32());
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i32()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_mac_load16be_abs",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, displacement],
                    None,
                    None,
                )
            }
            sym::packet_mac_load16be_ind => {
                let operands = args[0].immediate_or_packed_pair(bx);
                let context = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(0) != Size::ZERO),
                );
                let offset = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(1) != Size::ZERO),
                );
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i64()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_mac_load16be_ind",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, offset],
                    None,
                    None,
                )
            }
            sym::packet_mac_load32be_abs => {
                let context = args[0].immediate();
                let displacement = bx.const_i32(fn_args.const_at(0).to_leaf().to_i32());
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i32()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_mac_load32be_abs",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, displacement],
                    None,
                    None,
                )
            }
            sym::packet_mac_load32be_ind => {
                let operands = args[0].immediate_or_packed_pair(bx);
                let context = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(0) != Size::ZERO),
                );
                let offset = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(1) != Size::ZERO),
                );
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i64()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_mac_load32be_ind",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, offset],
                    None,
                    None,
                )
            }
            sym::packet_network_load8_abs => {
                let context = args[0].immediate();
                let displacement = bx.const_i32(fn_args.const_at(0).to_leaf().to_i32());
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i32()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_network_load8_abs",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, displacement],
                    None,
                    None,
                )
            }
            sym::packet_network_load8_ind => {
                let operands = args[0].immediate_or_packed_pair(bx);
                let context = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(0) != Size::ZERO),
                );
                let offset = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(1) != Size::ZERO),
                );
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i64()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_network_load8_ind",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, offset],
                    None,
                    None,
                )
            }
            sym::packet_network_load16be_abs => {
                let context = args[0].immediate();
                let displacement = bx.const_i32(fn_args.const_at(0).to_leaf().to_i32());
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i32()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_network_load16be_abs",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, displacement],
                    None,
                    None,
                )
            }
            sym::packet_network_load16be_ind => {
                let operands = args[0].immediate_or_packed_pair(bx);
                let context = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(0) != Size::ZERO),
                );
                let offset = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(1) != Size::ZERO),
                );
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i64()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_network_load16be_ind",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, offset],
                    None,
                    None,
                )
            }
            sym::packet_network_load32be_abs => {
                let context = args[0].immediate();
                let displacement = bx.const_i32(fn_args.const_at(0).to_leaf().to_i32());
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i32()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_network_load32be_abs",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, displacement],
                    None,
                    None,
                )
            }
            sym::packet_network_load32be_ind => {
                let operands = args[0].immediate_or_packed_pair(bx);
                let context = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(0) != Size::ZERO),
                );
                let offset = bx.extract_value(
                    operands,
                    u64::from(args[0].layout.fields.offset(1) != Size::ZERO),
                );
                let signature =
                    bx.type_func(&[bx.type_ptr(), bx.type_i64()], bx.type_i64());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_network_load32be_ind",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context, offset],
                    None,
                    None,
                )
            }
            sym::packet_data_range => {
                let named_field = |layout: ty::layout::TyAndLayout<'tcx>, name: &str| {
                    let ty::Adt(definition, _) = layout.ty.kind() else {
                        span_bug!(span, "PolyASM packet operands are not a named struct");
                    };
                    definition
                        .non_enum_variant()
                        .fields
                        .iter_enumerated()
                        .find(|(_, field)| field.name.as_str() == name)
                        .map(|(index, _)| index.as_usize())
                        .unwrap_or_else(|| {
                            span_bug!(span, "PolyASM packet operands have no `{name}` field")
                        })
                };
                // Keep the named Rust fields apart from scalar-pair ABI order
                // and project them through the evaluated layout, including
                // when `-Zrandomize-layout` swaps the two packet pointers.
                // LLVM's ordinary mem2reg pass forwards the temporary and keeps
                // either pointer's provenance.
                let operands = PlaceRef::alloca(bx, args[0].layout);
                args[0].store_with_annotation(bx, operands);
                let window = operands.project_field(bx, named_field(args[0].layout, "window"));
                let start_place = window.project_field(bx, named_field(window.layout, "start"));
                let end_place = window.project_field(bx, named_field(window.layout, "end"));
                let start = bx.load_operand(start_place).immediate();
                let end = bx.load_operand(end_place).immediate();
                let length = fn_args
                    .const_at(0)
                    .try_to_target_usize(bx.tcx)
                    .expect("expected monomorphic packet range length in codegen");
                let Ok(length) = u32::try_from(length) else {
                    bx.tcx.dcx().span_fatal(
                        span,
                        "packet range length exceeds the instruction's u32 immediate",
                    );
                };
                let length = bx.const_uint(bx.type_i32(), u64::from(length));
                let signature = bx.type_func(
                    &[bx.type_ptr(), bx.type_ptr(), bx.type_i32()],
                    bx.type_i1(),
                );
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_data_range",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[start, end, length],
                    None,
                    None,
                )
            }
            sym::packet_data_start => {
                let context = args[0].immediate();
                let signature = bx.type_func(&[bx.type_ptr()], bx.type_ptr());
                let intrinsic = bx.declare_cfn(
                    "__polyasm_packet_data_start",
                    llvm::UnnamedAddr::No,
                    signature,
                );
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context],
                    None,
                    None,
                )
            }
            sym::packet_data_end => {
                let context = args[0].immediate();
                let signature = bx.type_func(&[bx.type_ptr()], bx.type_ptr());
                let intrinsic =
                    bx.declare_cfn("__polyasm_packet_data_end", llvm::UnnamedAddr::No, signature);
                bx.call(
                    signature,
                    None,
                    None,
                    intrinsic,
                    ReturnSlot::Direct,
                    &[context],
                    None,
                    None,
                )
            }
            sym::black_box => {
                // This `unwrap` is justified by `intrinsic_call_expects_place_always` declaring
                // this intrinsic as always needing a return place.
                let result = PlaceRef { val: result_place.unwrap(), layout: result_layout };
                if bx.sess().is_polyasm_target() {
                    match (args[0].layout.backend_repr, args[0].val) {
                        (BackendRepr::Scalar(scalar), OperandValue::Immediate(input))
                            if !matches!(scalar.primitive(), Primitive::Float(_)) =>
                        {
                            let output_type = bx.val_ty(input);
                            let output = rustc_codegen_llvm::asm::inline_asm_call(
                                bx,
                                "",
                                "=r,0,~{memory}",
                                &[input],
                                output_type,
                                &[],
                                true,
                                false,
                                llvm::AsmDialect::Att,
                                &[span],
                                false,
                                None,
                                None,
                            )
                            .unwrap_or_else(|| {
                                bug!("failed to generate inline asm call for `black_box`")
                            });
                            OperandValue::Immediate(output).store(bx, result);
                            return IntrinsicResult::WroteIntoPlace;
                        }
                        (
                            BackendRepr::ScalarPair { a: first, b: second, b_offset: _ },
                            OperandValue::Pair(first_input, second_input),
                        ) if !matches!(first.primitive(), Primitive::Float(_))
                            && !matches!(second.primitive(), Primitive::Float(_)) =>
                        {
                            let first_output_type = bx.val_ty(first_input);
                            let first_output = rustc_codegen_llvm::asm::inline_asm_call(
                                bx,
                                "",
                                "=r,0,~{memory}",
                                &[first_input],
                                first_output_type,
                                &[],
                                true,
                                false,
                                llvm::AsmDialect::Att,
                                &[span],
                                false,
                                None,
                                None,
                            )
                            .unwrap_or_else(|| {
                                bug!("failed to generate inline asm call for `black_box`")
                            });
                            let second_output_type = bx.val_ty(second_input);
                            let second_output = rustc_codegen_llvm::asm::inline_asm_call(
                                bx,
                                "",
                                "=r,0,~{memory}",
                                &[second_input],
                                second_output_type,
                                &[],
                                true,
                                false,
                                llvm::AsmDialect::Att,
                                &[span],
                                false,
                                None,
                                None,
                            )
                            .unwrap_or_else(|| {
                                bug!("failed to generate inline asm call for `black_box`")
                            });
                            OperandValue::Pair(first_output, second_output).store(bx, result);
                            return IntrinsicResult::WroteIntoPlace;
                        }
                        _ => {}
                    }
                }
                unreachable!()
            }
            sym::simd_load_unaligned | sym::simd_store_unaligned | sym::simd_shl_scalar | sym::simd_shr_scalar | sym::simd_swizzle_dyn => {
                let mut loaded_args = Vec::new();
                for arg in args {
                    loaded_args.push(
                        // #[repr(packed, simd)] vectors are passed like arrays (as references,
                        // with reduced alignment and no padding) rather than as immediates.
                        // We can use a vector load to fix the layout and turn the argument
                        // into an immediate.
                        if arg.layout.ty.is_simd()
                            && let OperandValue::Ref(place) = arg.val
                        {
                            let (size, elem_ty) = arg.layout.ty.simd_size_and_type(bx.tcx());
                            let elem_ll_ty = match elem_ty.kind() {
                                ty::Float(f) => bx.type_float_from_ty(*f),
                                ty::Int(i) => bx.type_int_from_ty(*i),
                                ty::Uint(u) => bx.type_uint_from_ty(*u),
                                ty::RawPtr(_, _) => bx.type_ptr(),
                                _ => unreachable!(),
                            };
                            let loaded =
                                bx.load_from_place(bx.type_vector(elem_ll_ty, size), place);
                            OperandRef::from_immediate_or_packed_pair(bx, loaded, arg.layout)
                        } else {
                            *arg
                        },
                    );
                }

                let llret_ty = if result_layout.ty.is_simd()
                    && let BackendRepr::Memory { .. } = result_layout.backend_repr
                {
                    let (size, elem_ty) = result_layout.ty.simd_size_and_type(bx.tcx());
                    let elem_ll_ty = match elem_ty.kind() {
                        ty::Float(f) => bx.type_float_from_ty(*f),
                        ty::Int(i) => bx.type_int_from_ty(*i),
                        ty::Uint(u) => bx.type_uint_from_ty(*u),
                        ty::RawPtr(_, _) => bx.type_ptr(),
                        _ => unreachable!(),
                    };
                    bx.type_vector(elem_ll_ty, size)
                } else {
                    result_layout.llvm_type(bx)
                };

                match simd(
                    bx,
                    name,
                    fn_args,
                    &loaded_args,
                    result_layout.ty,
                    llret_ty,
                    span,
                ) {
                    Ok(llval) => llval,
                    // If there was an error, just skip this invocation... we'll abort compilation
                    // anyway, but we can keep codegen'ing to find more errors.
                    Err(err) => return IntrinsicResult::Err(err),
                }
            }
            sym::memory_move if bx.sess().is_polyasm_target() => {
                bx.memmove(
                    args[0].immediate(),
                    Align::ONE,
                    args[1].immediate(),
                    Align::ONE,
                    args[2].immediate(),
                    rustc_codegen_ssa::MemFlags::empty(),
                );
                return IntrinsicResult::Operand(OperandValue::ZeroSized);
            }
            sym::memory_set if bx.sess().is_polyasm_target() => {
                bx.memset(
                    args[0].immediate(),
                    args[1].immediate(),
                    args[2].immediate(),
                    Align::ONE,
                    rustc_codegen_ssa::MemFlags::empty(),
                );
                return IntrinsicResult::Operand(OperandValue::ZeroSized);
            }
            sym::memory_compare if bx.sess().is_polyasm_target() => {
                let cmp = bx.call_intrinsic(
                    "memcmp",
                    &[],
                    &[args[0].immediate(), args[1].immediate(), args[2].immediate()],
                );
                bx.sext(cmp, bx.type_ix(32))
            }
            // Every other PolyASM instruction is one call of the symbol its
            // name spells, over exactly the operands it declares. An
            // instruction whose intrinsic carries a body passes that body as
            // its last operand: the row's record, the portable answer a
            // machine enters where it carries the row elsewhere. The PolyASM
            // frontend reads the call as the row.
            _ if bx.sess().is_polyasm_target()
                && crate::codegen::instruction(tcx, instance.def_id()) =>
            {
                let definition = tcx.intrinsic(instance.def_id()).unwrap();
                let mut types = Vec::with_capacity(args.len() + 1);
                let mut values = Vec::with_capacity(args.len() + 1);
                for argument in args {
                    types.push(argument.layout.immediate_llvm_type(bx.cx));
                    values.push(argument.immediate());
                }
                if !definition.must_be_overridden {
                    let fallback = ty::Instance::new_raw(instance.def_id(), instance.args);
                    types.push(bx.type_ptr());
                    values.push(bx.cx.get_fn_addr(fallback, None));
                }
                let answer = if result_layout.is_zst() {
                    bx.type_void()
                } else {
                    result_layout.immediate_llvm_type(bx.cx)
                };
                let signature = bx.type_func(&types, answer);
                let callee = bx.declare_cfn(
                    &crate::codegen::instruction_symbol(tcx, instance.def_id()),
                    llvm::UnnamedAddr::No,
                    signature,
                );
                let call = bx.call(
                    signature,
                    None,
                    None,
                    callee,
                    ReturnSlot::Direct,
                    &values,
                    None,
                    None,
                );
                if result_layout.is_zst() {
                    return IntrinsicResult::Operand(OperandValue::ZeroSized);
                }
                call
            }
            _ => unreachable!(),
        };
        if let BackendRepr::Memory { .. } = result_layout.backend_repr {
            // We have an llvm immediate, but that's not what cg_ssa expects,
            // so write it into the place (that always exists for memory)
            if !result_layout.is_zst() {
                bx.store_to_place(llval, result_place.unwrap());
            }
            IntrinsicResult::WroteIntoPlace
        } else {
            IntrinsicResult::Operand(
                OperandRef::from_immediate_or_packed_pair(bx, llval, result_layout).val,
            )
        }
    })())
}

const SWIZZLE_BLOCK_LANES: u64 = 16;
const SHIFT_AMOUNT_BITS: u64 = 32;

fn simd<'ll, 'tcx>(
    bx: &mut Builder<'_, 'll, 'tcx>, name: Symbol, _fn_args: GenericArgsRef<'tcx>,
    args: &[OperandRef<'tcx, &'ll Value>], ret_ty: Ty<'tcx>, llret_ty: &'ll Type, span: Span,
) -> Result<&'ll Value, ErrorGuaranteed> {
    macro_rules! return_error {
        ($diag: expr) => {{
            let err = bx.sess().dcx().emit_err($diag);
            return Err(err);
        }};
    }

    macro_rules! require {
        ($cond: expr, $diag: expr) => {
            if !$cond {
                return_error!($diag);
            }
        };
    }

    macro_rules! require_simd {
        ($ty: expr, $variant:ident) => {{
            require!($ty.is_simd(), InvalidMonomorphization::$variant { span, name, ty: $ty });
            $ty.simd_size_and_type(bx.tcx())
        }};
    }

    macro_rules! require_simd_or_scalable {
        ($ty: expr, $variant:ident) => {{
            require!(
                $ty.is_simd() || $ty.is_scalable_vector(),
                InvalidMonomorphization::$variant { span, name, ty: $ty }
            );
            if $ty.is_simd() {
                let (len, ty) = $ty.simd_size_and_type(bx.tcx());
                (len, ty, None)
            } else {
                let (count, ty, num_vecs) =
                    $ty.scalable_vector_parts(bx.tcx()).expect("`is_scalable_vector` was wrong");
                (count as u64, ty, Some(num_vecs))
            }
        }};
    }

    /// Returns the bitwidth of the `$ty` argument if it is an `Int` or `Uint` type.
    macro_rules! require_int_or_uint_ty {
        ($ty: expr, $diag: expr) => {
            match $ty {
                ty::Int(i) => {
                    i.bit_width().unwrap_or_else(|| bx.data_layout().pointer_size().bits())
                }
                ty::Uint(i) => {
                    i.bit_width().unwrap_or_else(|| bx.data_layout().pointer_size().bits())
                }
                _ => {
                    return_error!($diag);
                }
            }
        };
    }

    if name == sym::simd_load_unaligned {
        // `simd_load_unaligned(pointer) -> vector` names the pointer first, so
        // it is answered here rather than below, where every remaining
        // intrinsic is required to take a vector in `args[0]`. The element
        // type the pointer names stays apart from the vector's lanes -- a
        // byte pointer is what the callers hand over -- so the return type is
        // the only one examined, and the whole vector is one unaligned read.
        let _ = require_simd!(ret_ty, SimdReturn);

        return Ok(bx.load(llret_ty, args[0].immediate(), Align::ONE));
    }

    if name == sym::simd_store_unaligned {
        // The mirror of the load: the pointer stands first and the vector
        // second, and the whole vector is one unaligned write. The intrinsic
        // answers unit, and the store instruction is what the other storing
        // intrinsics here hand back for that.
        let _ = require_simd!(args[1].layout.ty, SimdArgument);

        return Ok(bx.store(args[1].immediate(), args[0].immediate(), Align::ONE));
    }

    let (in_len, in_elem, _) = require_simd_or_scalable!(args[0].layout.ty, SimdInput);
    let in_ty = args[0].layout.ty;
    if name == sym::simd_shl_scalar || name == sym::simd_shr_scalar {
        // One amount shifts every lane. It arrives as a `u32` because that is
        // what a caller holds, so it is brought to the lane's own width and
        // splatted: naming the shift once over the whole vector is what lets a
        // backend pick its vector shift rather than read an amount out of
        // every lane. A signed element shifts arithmetically to the right,
        // which is the only place the two directions part.
        let elem_bitwidth = require_int_or_uint_ty!(
            in_elem.kind(),
            InvalidMonomorphization::UnsupportedOperation { span, name, in_ty, in_elem }
        );

        let elem_ty = bx.type_ix(elem_bitwidth);
        let amount = args[1].immediate();
        let amount = match elem_bitwidth.cmp(&SHIFT_AMOUNT_BITS) {
            Ordering::Less => bx.trunc(amount, elem_ty),
            Ordering::Equal => amount,
            Ordering::Greater => bx.zext(amount, elem_ty),
        };

        let poison = bx.const_poison(llret_ty);
        let first = bx.insert_element(poison, amount, bx.const_i32(0));
        let mask_ty = bx.type_vector(bx.type_i32(), in_len);
        let amounts = bx.shuffle_vector(first, poison, bx.const_null(mask_ty));

        let value = args[0].immediate();
        return Ok(match (name, in_elem.kind()) {
            (sym::simd_shl_scalar, _) => bx.shl(value, amounts),
            (_, ty::Uint(_)) => bx.lshr(value, amounts),
            (_, _) => bx.ashr(value, amounts),
        });
    }

    if name == sym::simd_swizzle_dyn {
        // Every output lane takes the table lane its index names, counted
        // inside that lane's own block of sixteen, and answers zero when the
        // index leaves the block. That is what a byte-shuffle unit does, and
        // spelling it lane by lane is what keeps the meaning the same on a
        // machine that lacks such a unit; where one stands, this folds back into it.
        let (out_len, out_elem) = require_simd!(ret_ty, SimdReturn);
        require!(
            in_len == out_len,
            InvalidMonomorphization::ReturnLengthInputType {
                span,
                name,
                in_len,
                in_ty,
                ret_ty,
                out_len
            }
        );
        require!(
            in_elem == out_elem,
            InvalidMonomorphization::ReturnElement {
                span,
                name,
                in_elem,
                in_ty,
                ret_ty,
                out_ty: out_elem
            }
        );
        let (index_len, _) = require_simd!(args[1].layout.ty, SimdSecond);
        require!(
            in_len == index_len,
            InvalidMonomorphization::SecondArgumentLength {
                span,
                name,
                in_len,
                in_ty,
                arg_ty: args[1].layout.ty,
                out_len: index_len
            }
        );
        let elem_bitwidth = require_int_or_uint_ty!(
            in_elem.kind(),
            InvalidMonomorphization::UnsupportedOperation { span, name, in_ty, in_elem }
        );

        let table = args[0].immediate();
        let indices = args[1].immediate();
        let elem_ty = bx.type_ix(elem_bitwidth);
        let lane_ty = bx.type_i32();
        let block = in_len.min(SWIZZLE_BLOCK_LANES);
        let zero = bx.cx.const_null(elem_ty);
        let limit = bx.cx.const_uint(elem_ty, SWIZZLE_BLOCK_LANES);
        let inside = bx.cx.const_uint(elem_ty, SWIZZLE_BLOCK_LANES - 1);
        let mut swizzled = bx.const_poison(llret_ty);
        for lane in 0..in_len {
            let base = bx.cx.const_uint(lane_ty, lane / block * block);
            let place = bx.cx.const_uint(lane_ty, lane);
            let index = bx.extract_element(indices, place);
            let outside = bx.icmp(IntPredicate::IntUGE, index, limit);
            let selected = bx.and(index, inside);
            let selected = match elem_bitwidth.cmp(&SHIFT_AMOUNT_BITS) {
                Ordering::Less => bx.zext(selected, lane_ty),
                Ordering::Equal => selected,
                Ordering::Greater => bx.trunc(selected, lane_ty),
            };
            let position = bx.add(selected, base);
            let taken = bx.extract_element(table, position);
            let taken = bx.select(outside, zero, taken);
            swizzled = bx.insert_element(swizzled, taken, place);
        }
        return Ok(swizzled);
    }

    unreachable!()
}
