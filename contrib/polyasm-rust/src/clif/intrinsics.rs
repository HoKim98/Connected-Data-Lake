use crate::clif::prelude::*;
use super::prelude::*;
use rustc_span::{Spanned, Symbol};
use crate::sym;

pub fn codegen<'tcx>(fx: &mut FunctionCx<'_, '_, 'tcx>, instance: Instance<'tcx>, args: &[Spanned<Operand<'tcx>>], destination: CPlace<'tcx>, target: Option<BasicBlock>, source_info: SourceInfo) -> Option<Result<(), Instance<'tcx>>> {
    let intrinsic = fx.tcx.item_name(instance.def_id());
    let polyasm = fx.tcx.sess.is_polyasm_target();
    if super::packet::codegen(super::packet::Call { fx, instance, intrinsic, args, destination }) {
    } else if polyasm && crate::codegen::instruction(fx.tcx, instance.def_id()) {
        polyasm_instruction(fx, instance, intrinsic, args, destination);
    } else if super::simd::codegen(fx, instance, args, destination, target, source_info.span) {
        return Some(Ok(()));
    } else if polyasm && matches!(intrinsic, sym::copysignf32 | sym::copysignf64)
        && !fx.tcx.intrinsic(instance.def_id()).unwrap().must_be_overridden
    {
        return Some(Err(Instance::new_raw(instance.def_id(), instance.args)));
    } else if intrinsic == sym::volatile_copy_nonoverlapping_memory {
        intrinsic_args!(fx, args => (dst, src, count); intrinsic);
        let dst = dst.load_scalar(fx);
        let src = src.load_scalar(fx);
        let count = count.load_scalar(fx);
        let size = fx.layout_of(instance.args.type_at(0)).size.bytes();
        let bytes = if size != 1 { fx.bcx.ins().imul_imm_u(count, size as i64) } else { count };
        super::lowering::memory_copy(fx, dst, src, bytes, false);
    } else if polyasm && matches!(intrinsic, sym::cttz | sym::cttz_nonzero) && instance.args.type_at(0).is_integral()
        && fx.layout_of(instance.args.type_at(0)).size.bytes() == 16
    {
        intrinsic_args!(fx, args => (arg); intrinsic);
        let value = arg.load_scalar(fx);
        let (low, high) = fx.bcx.ins().isplit(value);
        let low_count = fx.bcx.ins().ctz(low);
        let high_count = fx.bcx.ins().ctz(high);
        let high_count = fx.bcx.ins().iadd_imm_u(high_count, 64);
        let low_empty = fx.bcx.ins().icmp_imm_u(IntCC::Equal, low, 0);
        let result = fx.bcx.ins().select(low_empty, high_count, low_count);
        let result = clif_intcast(fx, result, types::I32, false);
        destination.write_cvalue(fx, CValue::by_val(result, destination.layout()));
    } else if polyasm && matches!(intrinsic, sym::fma | sym::fmuladd) && matches!(instance.args.type_at(0).kind(), ty::Float(FloatTy::F32 | FloatTy::F64)) {
        intrinsic_args!(fx, args => (x, y, z); intrinsic);
        let x = x.load_scalar(fx);
        let y = y.load_scalar(fx);
        let z = z.load_scalar(fx);
        let kind = fx.bcx.func.dfg.value_type(x);
        let name = if kind == types::F32 { "fmaf" } else { "fma" };
        let value = fx.lib_call(name, vec![AbiParam::new(kind); 3], vec![AbiParam::new(kind)], &[x,y,z])[0];
        destination.write_cvalue(fx, CValue::by_val(value, destination.layout()));
    } else { return None; }
    let ret = fx.get_block(target.expect("target for extension intrinsic"));
    fx.bcx.ins().jump(ret, &[]);
    Some(Ok(()))
}

fn polyasm_instruction<'tcx>(
    fx: &mut FunctionCx<'_, '_, 'tcx>,
    instance: Instance<'tcx>,
    intrinsic: Symbol,
    args: &[Spanned<mir::Operand<'tcx>>],
    destination: CPlace<'tcx>,
) {
    match intrinsic {
        sym::memory_move => {
            intrinsic_args!(fx, args => (into, from, bytes); intrinsic);
            let into = into.load_scalar(fx);
            let from = from.load_scalar(fx);
            let bytes = bytes.load_scalar(fx);
            fx.bcx.call_memmove(fx.target_config, into, from, bytes);
        }
        sym::memory_set => {
            intrinsic_args!(fx, args => (into, fill, bytes); intrinsic);
            let into = into.load_scalar(fx);
            let fill = fill.load_scalar(fx);
            let bytes = bytes.load_scalar(fx);
            fx.bcx.call_memset(fx.target_config, into, fill, bytes);
        }
        sym::memory_compare => {
            intrinsic_args!(fx, args => (left, right, bytes); intrinsic);
            let left = left.load_scalar(fx);
            let right = right.load_scalar(fx);
            let bytes = bytes.load_scalar(fx);
            let params = vec![AbiParam::new(fx.pointer_type); 3];
            let returns = vec![AbiParam::new(types::I32)];
            let answer = fx.lib_call("memcmp", params, returns, &[left, right, bytes])[0];
            destination.write_cvalue(fx, CValue::by_val(answer, destination.layout()));
        }
        _ => {
            let narrow = |param: AbiParam| {
                if matches!(param.value_type, types::I8 | types::I16) {
                    param.uext()
                } else {
                    param
                }
            };
            let mut params = Vec::with_capacity(args.len());
            let mut values = Vec::with_capacity(args.len());
            for argument in args {
                let value = rustc_codegen_cranelift::base::codegen_operand(fx, &argument.node).load_scalar(fx);
                params.push(narrow(AbiParam::new(fx.bcx.func.dfg.value_type(value))));
                values.push(value);
            }
            let returns = if destination.layout().is_zst() {
                Vec::new()
            } else {
                vec![narrow(AbiParam::new(
                    fx.clif_type(destination.layout().ty).expect("PolyASM instruction answer"),
                ))]
            };
            let mut name =
                crate::codegen::instruction_symbol(fx.tcx, instance.def_id());
            if !fx.tcx.intrinsic(instance.def_id()).unwrap().must_be_overridden {
                let fallback = Instance::new_raw(instance.def_id(), instance.args);
                name.push('.');
                name.push_str(fx.tcx.symbol_name(fallback).name);
            }
            let answers = fx.lib_call(&name, params, returns, &values).into_owned();
            if let Some(&answer) = answers.first() {
                destination.write_cvalue(fx, CValue::by_val(answer, destination.layout()));
            }
        }
    }
}

