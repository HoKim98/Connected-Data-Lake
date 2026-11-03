use crate::clif::prelude::*;
use super::prelude::*;
use super::byte_vector as polyasm_byte_vector;
use rustc_span::{Spanned, Symbol};
use crate::sym;
use cranelift_codegen::ir::ConstantData;
use cranelift_codegen::ir::immediates::Offset32;
use rustc_codegen_cranelift::intrinsics::simd_for_each_lane;

const POLYASM_SHUFFLE: bool = true;
fn report_simd_type_validation_error(
    fx: &mut FunctionCx<'_, '_, '_>,
    intrinsic: Symbol,
    span: Span,
    ty: Ty<'_>,
) {
    fx.tcx.dcx().span_err(span, format!("invalid monomorphization of `{}` intrinsic: expected SIMD input type, found non-SIMD `{}`", intrinsic, ty));
    // Prevent verifier error
    fx.bcx.ins().trap(TrapCode::user(1 /* unreachable */).unwrap());
}

fn polyasm_shuffle<'tcx, I>(
    fx: &mut FunctionCx<'_, '_, 'tcx>,
    x: CValue<'tcx>,
    y: CValue<'tcx>,
    ret: CPlace<'tcx>,
    target: BasicBlock,
    indexes: &[I],
) -> bool
where
    I: Copy + Into<u64>,
{
    // Only a sixteen-lane byte vector has a PolyASM shuffle to name. Every
    // other width keeps the lane-by-lane form, which is what the shared
    // targets already emit.
    if !POLYASM_SHUFFLE
        || !polyasm_byte_vector(fx.tcx, x.layout().ty)
        || !polyasm_byte_vector(fx.tcx, ret.layout().ty)
        || indexes.len() != 16
    {
        return false;
    }
    let mask = indexes.iter().map(|index| (*index).into() as u8).collect::<Vec<u8>>();
    let mask = fx.bcx.func.dfg.immediates.push(ConstantData::from(&mask[..]));
    let left = x.load_scalar(fx);
    let right = y.load_scalar(fx);
    let lanes = fx.bcx.ins().shuffle(left, right, mask);
    ret.write_cvalue(fx, CValue::by_val(lanes, ret.layout()));
    let ret_block = fx.get_block(target);
    fx.bcx.ins().jump(ret_block, &[]);
    true
}

pub fn codegen<'tcx>(fx: &mut FunctionCx<'_, '_, 'tcx>, instance: Instance<'tcx>, args: &[Spanned<Operand<'tcx>>], ret: CPlace<'tcx>, target: Option<BasicBlock>, span: Span) -> bool {
    let intrinsic = fx.tcx.item_name(instance.def_id());
    let generic_args = instance.args;
    let custom = matches!(intrinsic, sym::simd_swizzle_dyn | sym::simd_shl_scalar | sym::simd_shr_scalar | sym::simd_load_unaligned | sym::simd_store_unaligned);
    let vector = args.first().is_some_and(|operand| polyasm_byte_vector(fx.tcx, fx.monomorphize(operand.node.ty(&fx.mir.local_decls, fx.tcx))));
    if !custom && !(vector && matches!(intrinsic, sym::simd_eq | sym::simd_and | sym::simd_or | sym::simd_shuffle | sym::simd_shuffle_const_generic | sym::simd_bitmask)) { return false; }
    if !custom && intrinsic != sym::simd_bitmask && !polyasm_byte_vector(fx.tcx, ret.layout().ty) { return false; }
    let target = target.expect("target for SIMD intrinsic");
    match intrinsic {
        sym::simd_eq | sym::simd_and | sym::simd_or => {
            intrinsic_args!(fx, args => (x, y); intrinsic);
            let left = x.load_scalar(fx);
            let right = y.load_scalar(fx);
            let value = match intrinsic {
                sym::simd_eq => fx.bcx.ins().icmp(IntCC::Equal, left, right),
                sym::simd_and => fx.bcx.ins().band(left, right),
                _ => fx.bcx.ins().bor(left, right),
            };
            ret.write_cvalue(fx, CValue::by_val(value, ret.layout()));
        }
        sym::simd_bitmask => {
            if fx.tcx.data_layout.endian != rustc_abi::Endian::Little { return false; }
            intrinsic_args!(fx, args => (a); intrinsic);
            match ret.layout().ty.kind() {
                ty::Uint(UintTy::U16) => {}
                ty::Array(element, length) if *element == fx.tcx.types.u8 && length.try_to_target_usize(fx.tcx) == Some(2) => {}
                _ => { fx.tcx.dcx().span_fatal(span, "simd_bitmask requires u16 or [u8; 2] for sixteen lanes"); }
            }
            let value = a.load_scalar(fx);
            let bits = fx.bcx.ins().vhigh_bits(types::I32, value);
            let bits = clif_intcast(fx, bits, types::I16, false);
            ret.write_cvalue(fx, CValue::by_val(bits, ret.layout()));
        }
        sym::simd_swizzle_dyn => {
            intrinsic_args!(fx, args => (table, indices); intrinsic);

            if !table.layout().ty.is_simd() {
                report_simd_type_validation_error(fx, intrinsic, span, table.layout().ty);
                return true;
            }

            if polyasm_byte_vector(fx.tcx, table.layout().ty)
                && polyasm_byte_vector(fx.tcx, ret.layout().ty)
            {
                let left = table.load_scalar(fx);
                let right = indices.load_scalar(fx);
                let lanes = fx.bcx.ins().swizzle(left, right);
                ret.write_cvalue(fx, CValue::by_val(lanes, ret.layout()));
                let ret_block = fx.get_block(target);
                fx.bcx.ins().jump(ret_block, &[]);
                return true;
            }

            let (lane_count, lane_ty) = table.layout().ty.simd_size_and_type(fx.tcx);
            let lane_layout = fx.layout_of(lane_ty);
            let lane_clif_ty = fx.clif_type(lane_ty).unwrap();
            let block = lane_count.min(16);
            let zero = fx.bcx.ins().iconst(lane_clif_ty, 0);
            for lane in 0..lane_count {
                let base = i64::try_from(lane / block * block).unwrap();
                let index = indices.value_lane(fx, lane).load_scalar(fx);
                let outside = fx.bcx.ins().icmp_imm_u(IntCC::UnsignedGreaterThanOrEqual, index, 16);
                let selected = fx.bcx.ins().band_imm_u(index, 0xf);
                let selected = fx.bcx.ins().uextend(fx.pointer_type, selected);
                let selected = fx.bcx.ins().iadd_imm_u(selected, base);
                let value = table.value_lane_dyn(fx, selected).load_scalar(fx);
                let value = fx.bcx.ins().select(outside, zero, value);
                ret.place_lane(fx, lane).write_cvalue(fx, CValue::by_val(value, lane_layout));
            }
        }

        sym::simd_shl_scalar | sym::simd_shr_scalar => {
            intrinsic_args!(fx, args => (x, bits); intrinsic);

            if !x.layout().ty.is_simd() {
                report_simd_type_validation_error(fx, intrinsic, span, x.layout().ty);
                return true;
            }

            let amount = bits.load_scalar(fx);

            // The amount is one scalar, so the whole vector is one Cranelift
            // shift. That lets the Pulley backend name `vshli8x16` and
            // `vshri8x16_{u,s}`: a splatted amount vector stays unrecognized
            // as a splat and falls back to sixteen scalar shifts.
            if polyasm_byte_vector(fx.tcx, x.layout().ty)
                && polyasm_byte_vector(fx.tcx, ret.layout().ty)
            {
                let value = x.load_scalar(fx);
                let (_, lane_ty) = x.layout().ty.simd_size_and_type(fx.tcx);
                let lanes = match (lane_ty.kind(), intrinsic) {
                    (_, sym::simd_shl_scalar) => fx.bcx.ins().ishl(value, amount),
                    (ty::Uint(_), _) => fx.bcx.ins().ushr(value, amount),
                    _ => fx.bcx.ins().sshr(value, amount),
                };
                ret.write_cvalue(fx, CValue::by_val(lanes, ret.layout()));
                let ret_block = fx.get_block(target);
                fx.bcx.ins().jump(ret_block, &[]);
                return true;
            }

            simd_for_each_lane(fx, x, ret, &|fx, lane_ty, _ret_lane_ty, lane| match (
                lane_ty.kind(),
                intrinsic,
            ) {
                (_, sym::simd_shl_scalar) => fx.bcx.ins().ishl(lane, amount),
                (ty::Uint(_), _) => fx.bcx.ins().ushr(lane, amount),
                _ => fx.bcx.ins().sshr(lane, amount),
            });
        }

        sym::simd_load_unaligned => {
            intrinsic_args!(fx, args => (pointer); intrinsic);

            if !ret.layout().ty.is_simd() {
                report_simd_type_validation_error(fx, intrinsic, span, ret.layout().ty);
                return true;
            }

            let address = pointer.load_scalar(fx);
            let flags = MemFlagsData::new().with_notrap();
            let (lane_count, lane_ty) = ret.layout().ty.simd_size_and_type(fx.tcx);
            let lane_clif_ty = fx.clif_type(lane_ty).unwrap();

            if polyasm_byte_vector(fx.tcx, ret.layout().ty) {
                let vector_clif_ty = lane_clif_ty.by(u32::try_from(lane_count).unwrap()).unwrap();
                let value = fx.bcx.ins().load(vector_clif_ty, flags, address, Offset32::new(0));
                ret.write_cvalue(fx, CValue::by_val(value, ret.layout()));
                let ret_block = fx.get_block(target);
                fx.bcx.ins().jump(ret_block, &[]);
                return true;
            }

            let lane_layout = fx.layout_of(lane_ty);
            for lane_idx in 0..lane_count {
                let offset = lane_idx as i32 * lane_clif_ty.bytes() as i32;
                let lane = fx.bcx.ins().load(lane_clif_ty, flags, address, Offset32::new(offset));
                ret.place_lane(fx, lane_idx).write_cvalue(fx, CValue::by_val(lane, lane_layout));
            }
        }

        sym::simd_store_unaligned => {
            intrinsic_args!(fx, args => (pointer, value); intrinsic);

            if !value.layout().ty.is_simd() {
                report_simd_type_validation_error(fx, intrinsic, span, value.layout().ty);
                return true;
            }

            let address = pointer.load_scalar(fx);
            let flags = MemFlagsData::new().with_notrap();
            let (lane_count, lane_ty) = value.layout().ty.simd_size_and_type(fx.tcx);
            let lane_clif_ty = fx.clif_type(lane_ty).unwrap();

            if polyasm_byte_vector(fx.tcx, value.layout().ty) {
                let lanes = value.load_scalar(fx);
                fx.bcx.ins().store(flags, lanes, address, Offset32::new(0));
                let ret_block = fx.get_block(target);
                fx.bcx.ins().jump(ret_block, &[]);
                return true;
            }

            for lane_idx in 0..lane_count {
                let offset = lane_idx as i32 * lane_clif_ty.bytes() as i32;
                let lane = value.value_lane(fx, lane_idx).load_scalar(fx);
                fx.bcx.ins().store(flags, lane, address, Offset32::new(offset));
            }
        }

        sym::simd_shuffle_const_generic => {
            let [x, y] = args else {
                bug!("wrong number of args for intrinsic {intrinsic}");
            };
            let x = codegen_operand(fx, &x.node);
            let y = codegen_operand(fx, &y.node);

            if !x.layout().ty.is_simd() {
                report_simd_type_validation_error(fx, intrinsic, span, x.layout().ty);
                return true;
            }

            let idx = generic_args[2].expect_const().to_branch();

            assert_eq!(x.layout(), y.layout());
            let layout = x.layout();

            let (lane_count, lane_ty) = layout.ty.simd_size_and_type(fx.tcx);
            let (ret_lane_count, ret_lane_ty) = ret.layout().ty.simd_size_and_type(fx.tcx);

            assert_eq!(lane_ty, ret_lane_ty);
            assert_eq!(idx.len() as u64, ret_lane_count);

            let total_len = lane_count * 2;

            let indexes = idx.iter().map(|idx| idx.to_leaf().to_u32()).collect::<Vec<u32>>();

            for &idx in &indexes {
                assert!(u64::from(idx) < total_len, "idx {} out of range 0..{}", idx, total_len);
            }

            return polyasm_shuffle(fx, x, y, ret, target, &indexes);
        }
        sym::simd_shuffle => {
            let (x, y, idx) = match args {
                [x, y, idx] => (x, y, idx),
                _ => {
                    bug!("wrong number of args for intrinsic {intrinsic}");
                }
            };
            let x = codegen_operand(fx, &x.node);
            let y = codegen_operand(fx, &y.node);

            if !x.layout().ty.is_simd() {
                report_simd_type_validation_error(fx, intrinsic, span, x.layout().ty);
                return true;
            }

            // Make sure this is actually a SIMD vector.
            let idx_ty = fx.monomorphize(idx.node.ty(fx.mir, fx.tcx));
            if !idx_ty.is_simd()
                || !matches!(idx_ty.simd_size_and_type(fx.tcx).1.kind(), ty::Uint(ty::UintTy::U32))
            {
                fx.tcx.dcx().span_err(
                    span,
                    format!("simd_shuffle index must be a SIMD vector of `u32`, got `{}`", idx_ty),
                );
                // Prevent verifier error
                fx.bcx.ins().trap(TrapCode::user(1 /* unreachable */).unwrap());
                return true;
            };
            let n: u16 = idx_ty.simd_size_and_type(fx.tcx).0.try_into().unwrap();

            assert_eq!(x.layout(), y.layout());
            let layout = x.layout();

            let (lane_count, lane_ty) = layout.ty.simd_size_and_type(fx.tcx);
            let (ret_lane_count, ret_lane_ty) = ret.layout().ty.simd_size_and_type(fx.tcx);

            assert_eq!(lane_ty, ret_lane_ty);
            assert_eq!(u64::from(n), ret_lane_count);

            let total_len = lane_count * 2;

            // FIXME: this is a terrible abstraction-breaking hack.
            // Find a way to reuse `immediate_const_vector` from `codegen_ssa` instead.
            let indexes = {
                use rustc_middle::mir::interpret::*;
                let idx_const = if let Some(const_) = idx.node.constant() {
                    rustc_codegen_cranelift::constant::eval_mir_constant(fx, const_).0
                } else {
                    unreachable!("{idx:?}")
                };

                let idx_bytes = match idx_const {
                    ConstValue::Indirect { alloc_id, offset } => {
                        let alloc = fx.tcx.global_alloc(alloc_id).unwrap_memory();
                        let size = Size::from_bytes(
                            4 * ret_lane_count, /* size_of([u32; ret_lane_count]) */
                        );
                        alloc
                            .inner()
                            .get_bytes_strip_provenance(fx, alloc_range(offset, size))
                            .unwrap()
                    }
                    _ => unreachable!("{:?}", idx_const),
                };

                (0..ret_lane_count)
                    .map(|i| {
                        let i = usize::try_from(i).unwrap();
                        let idx = rustc_middle::mir::interpret::read_target_uint(
                            fx.tcx.data_layout.endian,
                            &idx_bytes[4 * i..4 * i + 4],
                        )
                        .expect("read_target_uint");
                        u16::try_from(idx).expect("try_from u32")
                    })
                    .collect::<Vec<u16>>()
            };

            for &idx in &indexes {
                assert!(u64::from(idx) < total_len, "idx {} out of range 0..{}", idx, total_len);
            }

            return polyasm_shuffle(fx, x, y, ret, target, &indexes);
        }
        _ => return false,
    }
    let ret_block = fx.get_block(target);
    fx.bcx.ins().jump(ret_block, &[]);
    true
}
