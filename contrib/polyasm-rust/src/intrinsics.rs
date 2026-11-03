use rustc_hir::def_id::LocalDefId;
use rustc_hir::Safety;
use rustc_middle::ty::{self, Const, Ty, TyCtxt};
use crate::prelude::*;
use crate::sym;

pub fn signature<'tcx>(tcx: TyCtxt<'tcx>, intrinsic_id: LocalDefId) -> Option<(usize, usize, usize, ty::PolyFnSig<'tcx>)> {
    let span = tcx.def_span(intrinsic_id);
    let intrinsic_name = tcx.item_name(intrinsic_id);
    let generics = tcx.generics_of(intrinsic_id);
    let param = |n| {
        if let &ty::GenericParamDef { name, kind: ty::GenericParamDefKind::Type { .. }, .. } =
            generics.param_at(n as usize, tcx)
        {
            Ty::new_param(tcx, n, name)
        } else {
            Ty::new_error_with_message(tcx, span, "expected param")
        }
    };

    let bound_vars = tcx.mk_bound_variable_kinds(&[
        ty::BoundVariableKind::Region(ty::BoundRegionKind::Anon),
        ty::BoundVariableKind::Region(ty::BoundRegionKind::Anon),
        ty::BoundVariableKind::Region(ty::BoundRegionKind::ClosureEnv),
    ]);
    let packet_operands = |name, immediate| {
        let Some(operand_id) = tcx.get_diagnostic_item(name) else {
            return Ty::new_error(
                tcx,
                tcx.dcx().span_err(span, "missing PolyASM packet operand type"),
            );
        };
        let region = ty::Region::new_bound(
            tcx,
            ty::INNERMOST,
            ty::BoundRegion { var: ty::BoundVar::ZERO, kind: ty::BoundRegionKind::Anon },
        );
        let mut args = vec![region.into()];
        if immediate {
            let Some(constant) = generics.own_params.first() else {
                return Ty::new_error(
                    tcx,
                    tcx.dcx().span_err(span, "missing packet instruction constant"),
                );
            };
            if !matches!(constant.kind, ty::GenericParamDefKind::Const { .. }) {
                return Ty::new_error(
                    tcx,
                    tcx.dcx().span_err(span, "packet instruction immediate must be a constant"),
                );
            }
            let value = Const::new_param(tcx, ty::ParamConst::new(0, constant.name));
            args.push(value.into());
        }
        Ty::new_adt(tcx, tcx.adt_def(operand_id), tcx.mk_args(&args))
    };

    if tcx.is_diagnostic_item(sym::polyasm_intrinsics, tcx.parent(intrinsic_id.to_def_id())) {
        let counts = generics.own_counts();
        return Some((counts.types, counts.lifetimes, counts.consts, tcx.fn_sig(intrinsic_id).skip_binder()));
    }
    let (n_tps, n_cts, inputs, output) = match intrinsic_name {
        sym::packet_data_end => (
            0,
            0,
            vec![packet_operands(sym::polyasm_packet_data_end_operands, false)],
            Ty::new_imm_ptr(tcx, tcx.types.u8),
        ),
        sym::packet_data_load16be_abs => (
            0,
            1,
            vec![packet_operands(sym::polyasm_packet_data_load16be_abs_operands, true)],
            tcx.types.u64,
        ),
        sym::packet_data_load16be_ind => (
            0,
            0,
            vec![packet_operands(sym::polyasm_packet_data_load16be_ind_operands, false)],
            tcx.types.u64,
        ),
        sym::packet_data_load32be_abs => (
            0,
            1,
            vec![packet_operands(sym::polyasm_packet_data_load32be_abs_operands, true)],
            tcx.types.u64,
        ),
        sym::packet_data_load32be_ind => (
            0,
            0,
            vec![packet_operands(sym::polyasm_packet_data_load32be_ind_operands, false)],
            tcx.types.u64,
        ),
        sym::packet_data_load8_abs => (
            0,
            1,
            vec![packet_operands(sym::polyasm_packet_data_load8_abs_operands, true)],
            tcx.types.u64,
        ),
        sym::packet_data_load8_ind => (
            0,
            0,
            vec![packet_operands(sym::polyasm_packet_data_load8_ind_operands, false)],
            tcx.types.u64,
        ),
        sym::packet_data_range => (
            0,
            1,
            vec![packet_operands(sym::polyasm_packet_data_range_operands, true)],
            tcx.types.bool,
        ),
        sym::packet_data_start => (
            0,
            0,
            vec![packet_operands(sym::polyasm_packet_data_start_operands, false)],
            Ty::new_imm_ptr(tcx, tcx.types.u8),
        ),
        sym::packet_mac_load16be_abs => (
            0,
            1,
            vec![packet_operands(sym::polyasm_packet_mac_load16be_abs_operands, true)],
            tcx.types.u64,
        ),
        sym::packet_mac_load16be_ind => (
            0,
            0,
            vec![packet_operands(sym::polyasm_packet_mac_load16be_ind_operands, false)],
            tcx.types.u64,
        ),
        sym::packet_mac_load32be_abs => (
            0,
            1,
            vec![packet_operands(sym::polyasm_packet_mac_load32be_abs_operands, true)],
            tcx.types.u64,
        ),
        sym::packet_mac_load32be_ind => (
            0,
            0,
            vec![packet_operands(sym::polyasm_packet_mac_load32be_ind_operands, false)],
            tcx.types.u64,
        ),
        sym::packet_mac_load8_abs => (
            0,
            1,
            vec![packet_operands(sym::polyasm_packet_mac_load8_abs_operands, true)],
            tcx.types.u64,
        ),
        sym::packet_mac_load8_ind => (
            0,
            0,
            vec![packet_operands(sym::polyasm_packet_mac_load8_ind_operands, false)],
            tcx.types.u64,
        ),
        sym::packet_network_load16be_abs => (
            0,
            1,
            vec![packet_operands(sym::polyasm_packet_network_load16be_abs_operands, true)],
            tcx.types.u64,
        ),
        sym::packet_network_load16be_ind => (
            0,
            0,
            vec![packet_operands(sym::polyasm_packet_network_load16be_ind_operands, false)],
            tcx.types.u64,
        ),
        sym::packet_network_load32be_abs => (
            0,
            1,
            vec![packet_operands(sym::polyasm_packet_network_load32be_abs_operands, true)],
            tcx.types.u64,
        ),
        sym::packet_network_load32be_ind => (
            0,
            0,
            vec![packet_operands(sym::polyasm_packet_network_load32be_ind_operands, false)],
            tcx.types.u64,
        ),
        sym::packet_network_load8_abs => (
            0,
            1,
            vec![packet_operands(sym::polyasm_packet_network_load8_abs_operands, true)],
            tcx.types.u64,
        ),
        sym::packet_network_load8_ind => (
            0,
            0,
            vec![packet_operands(sym::polyasm_packet_network_load8_ind_operands, false)],
            tcx.types.u64,
        ),
        sym::simd_swizzle_dyn => (1, 0, vec![param(0), param(0)], param(0)),
        sym::simd_shl_scalar | sym::simd_shr_scalar => {
            (1, 0, vec![param(0), tcx.types.u32], param(0))
        }
        sym::simd_load_unaligned => (2, 0, vec![Ty::new_imm_ptr(tcx, param(0))], param(1)),
        sym::simd_store_unaligned => {
            (2, 0, vec![Ty::new_mut_ptr(tcx, param(0)), param(1)], tcx.types.unit)
        }
        _ => return None,
    };
    let safety = if intrinsic_name.as_str().starts_with("packet_") { Safety::Safe } else { Safety::Unsafe };
    let sig = tcx.mk_fn_sig_rust_abi(inputs, output, safety);
    Some((n_tps, 0, n_cts, ty::Binder::bind_with_vars(sig, bound_vars)))
}
