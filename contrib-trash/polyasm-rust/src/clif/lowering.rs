use crate::clif::prelude::*;
use super::prelude::*;
use cranelift_codegen::ir::{InstructionData, Opcode, ValueDef};
use cranelift_codegen::isa::CallConv;
use rustc_middle::mir::interpret::{alloc_range, Scalar};
use rustc_middle::ty::layout::HasTypingEnv as _;

pub fn constant<'tcx>(fx: &mut FunctionCx<'_, '_, 'tcx>, value: ConstValue, ty: Ty<'tcx>) -> Option<CValue<'tcx>> {
    let ConstValue::Indirect { alloc_id, offset } = value else { return None; };
    let layout = fx.layout_of(ty);
            let alloc = fx.tcx.global_alloc(alloc_id).unwrap_memory();
            if let BackendRepr::ScalarPair { a, b, b_offset } = layout.backend_repr
                && matches!(a.primitive(), rustc_abi::Primitive::Pointer(_))
                && matches!(b.primitive(), rustc_abi::Primitive::Int(..))
                && b.size(fx).bytes() <= 8
                && offset
                    .bytes()
                    .checked_add(a.size(fx).bytes())
                    .is_some_and(|end| end <= alloc.0.len() as u64)
                && offset
                    .bytes()
                    .checked_add(b_offset.bytes())
                    .and_then(|start| start.checked_add(b.size(fx).bytes()))
                    .is_some_and(|end| end <= alloc.0.len() as u64)
            {
                let pointer = alloc.0.read_scalar(fx, alloc_range(offset, a.size(fx)), true);
                let metadata =
                    alloc.0.read_scalar(fx, alloc_range(offset + b_offset, b.size(fx)), false);
                if let (Ok(pointer @ Scalar::Ptr(..)), Ok(Scalar::Int(metadata))) =
                    (pointer, metadata)
                {
                    let pointer =
                        rustc_codegen_cranelift::constant::codegen_const_value(fx, ConstValue::Scalar(pointer), ty).load_scalar(fx);
                    let raw_metadata = metadata.size().truncate(metadata.to_bits(metadata.size()));
                    let metadata =
                        fx.bcx.ins().iconst(scalar_to_clif_type(fx.tcx, b), raw_metadata as i64);
                    return Some(CValue::by_val_pair(pointer, metadata, layout));
                }
            }
    None
}

pub fn known_integer(fx: &FunctionCx<'_, '_, '_>, value: Value) -> Option<u64> {
    let ValueDef::Result(inst, 0) = fx.bcx.func.dfg.value_def(value) else { return None; };
    match fx.bcx.func.dfg.insts[inst] {
        InstructionData::UnaryImm { opcode: Opcode::Iconst, imm } => u64::try_from(imm.bits()).ok(),
        _ => None,
    }
}

pub fn memory_copy(fx: &mut FunctionCx<'_, '_, '_>, dst: Value, src: Value, bytes: Value, native_small: bool) {
    let known = known_integer(fx, bytes);
    if fx.tcx.sess.is_polyasm_target() && matches!(known, Some(8 | 64)) {
        let name = if known == Some(8) { super::driver::MEMORY_COPY8_INTRINSIC } else { super::driver::MEMORY_COPY64_INTRINSIC };
        let signature = Signature {
            params: vec![AbiParam::new(fx.pointer_type); 2], returns: vec![], call_conv: CallConv::PreserveAll,
        };
        let function = fx.module.declare_function(name, Linkage::Import, &signature).unwrap();
        let callee = fx.module.declare_func_in_func(function, fx.bcx.func);
        fx.bcx.ins().call(callee, &[dst, src]);
    } else if !fx.tcx.sess.is_polyasm_target() && native_small && let Some(bytes) = known {
        fx.bcx.emit_small_memory_copy(fx.target_config, dst, src, bytes, 1, 1, true, MemFlagsData::new());
    } else {
        fx.bcx.call_memcpy(fx.target_config, dst, src, bytes);
    }
}

pub fn statement<'tcx>(fx: &mut FunctionCx<'_, '_, 'tcx>, statement: &Statement<'tcx>) -> bool {
    match &statement.kind {
        StatementKind::Assign(assignment) => {
            let (destination, Rvalue::Repeat(element, count)) = &**assignment else { return false; };
            let ty = fx.monomorphize(element.ty(&fx.mir.local_decls, fx.tcx));
            let layout = fx.layout_of(ty);
            let times = fx.monomorphize(*count).try_to_target_usize(fx.tcx).unwrap();
            if layout.size.bytes() != 0 && fx.clif_type(ty) == Some(types::I8) {
                let operand = codegen_operand(fx, element);
                let place = codegen_place(fx, *destination);
                let addr = place.to_ptr().get_addr(fx);
                let val = operand.load_scalar(fx);
                if times > 0 && times <= 64 {
                    let wide = fx.bcx.ins().uextend(types::I64, val);
                    let spread = fx.bcx.ins().imul_imm_u(wide, 0x0101_0101_0101_0101_u64 as i64);
                    let mut written = 0;
                    while times - written >= 8 {
                        fx.bcx.ins().store(MemFlagsData::new(), spread, addr, written as i32);
                        written += 8;
                    }
                    while written < times {
                        fx.bcx.ins().store(MemFlagsData::new(), val, addr, written as i32);
                        written += 1;
                    }
                } else {
                    let length = fx.bcx.ins().iconst(fx.pointer_type, times as i64);
                    fx.bcx.call_memset(fx.target_config, addr, val, length);
                }
                true
            } else if let Some((byte, length)) = filled_repeat(fx, element, layout.size, times) {
                let place = codegen_place(fx, *destination);
                let addr = place.to_ptr().get_addr(fx);
                let byte = fx.bcx.ins().iconst(types::I8, i64::from(byte));
                let length = fx.bcx.ins().iconst(fx.pointer_type, length);
                fx.bcx.call_memset(fx.target_config, addr, byte, length);
                true
            } else { false }
        }
        StatementKind::Intrinsic(intrinsic) => {
            let NonDivergingIntrinsic::CopyNonOverlapping(mir::CopyNonOverlapping { src, dst, count }) = &**intrinsic else { return false; };
            let dst = codegen_operand(fx, dst);
            let &ty::RawPtr(pointee, _) = dst.layout().ty.kind() else { bug!("expected pointer") };
            let size = fx.layout_of(pointee).size.bytes();
            let dst = dst.load_scalar(fx);
            let src = codegen_operand(fx, src).load_scalar(fx);
            let count = codegen_operand(fx, count).load_scalar(fx);
            let bytes = if size != 1 { fx.bcx.ins().imul_imm_u(count, size as i64) } else { count };
            memory_copy(fx, dst, src, bytes, true);
            true
        }
        _ => false,
    }
}

const REPEAT_FILL_FLOOR: u64 = 64;
fn filled_repeat<'tcx>(
    fx: &FunctionCx<'_, '_, 'tcx>,
    element: &Operand<'tcx>,
    size: Size,
    times: u64,
) -> Option<(u8, i64)> {
    // PolyASM emits repeat stores through the element-copy path. That path
    // handles wide and indirect constants directly and leaves `read_scalar`
    // to scalars, in place of packing an aggregate into a u128.
    if fx.tcx.sess.is_polyasm_target() {
        return None;
    }
    let length = times.checked_mul(size.bytes())?;
    if length <= REPEAT_FILL_FLOOR {
        return None;
    }
    // `Scalar::Int` and `read_target_uint` hold at most 128 bits. A repeated
    // aggregate wider than that must use the ordinary element-copy loop below;
    // asking `read_scalar` for its full allocation panics in the compiler.
    if size.bytes() > 16 {
        return None;
    }
    let constant = element.constant()?;
    let (value, _) = rustc_codegen_cranelift::constant::eval_mir_constant(fx, constant);
    let held = match value {
        ConstValue::Scalar(rustc_middle::mir::interpret::Scalar::Int(int)) => int,
        ConstValue::Indirect { alloc_id, offset } => {
            let allocation = fx.tcx.global_alloc(alloc_id).unwrap_memory();
            // A range carrying provenance or an uninitialised byte answers
            // something other than `Int`, and this path takes `Int` alone: a
            // byte pattern holds plain bytes, while a pointer carries
            // provenance and every run leaves a padding byte unobserved.
            match allocation.0.read_scalar(fx, alloc_range(offset, size), false) {
                Ok(rustc_middle::mir::interpret::Scalar::Int(int)) => int,
                _ => return None,
            }
        }
        _ => return None,
    };
    if held.size() != size {
        return None;
    }
    let width = usize::try_from(size.bytes()).ok()?;
    let spelled = held.to_bits(size).to_le_bytes();
    let carried = spelled.get(..width)?;
    let first = *carried.first()?;
    if carried.iter().any(|byte| *byte != first) {
        return None;
    }
    Some((first, i64::try_from(length).ok()?))
}

