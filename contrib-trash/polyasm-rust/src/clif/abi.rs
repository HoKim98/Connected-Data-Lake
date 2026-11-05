use rustc_middle::middle::codegen_fn_attrs::CodegenFnAttrFlags;
use crate::clif::prelude::*;
use crate::clif::prelude::*;
use rustc_span::Spanned;
use crate::sym;
use rustc_data_structures::fx::FxHashSet;
use rustc_hir::def::DefKind;
use rustc_middle::ty::layout::{FnAbiOf, HasTypingEnv as _};
use rustc_middle::ty::TypeVisitableExt;
use smallvec::{SmallVec, smallvec};
use crate::codegen::{polyasm_static_clock_hz};
use crate::mono::resolve_polyasm_callable;

fn polyasm_u64_const<'tcx>(tcx: TyCtxt<'tcx>, constant: ty::Const<'tcx>) -> Option<u64> {
    let value = constant.try_to_value()?;
    if value.ty != tcx.types.u64 {
        return None;
    }
    value.try_to_bits(tcx, ty::TypingEnv::fully_monomorphized())?.try_into().ok()
}

fn codegen_polyasm_static_bind<'tcx>(
    fx: &mut FunctionCx<'_, '_, 'tcx>,
    source_info: mir::SourceInfo,
    func: &Operand<'tcx>,
    args: &[Spanned<Operand<'tcx>>],
    destination: Place<'tcx>,
    target: Option<BasicBlock>,
) -> bool {
    let Some((def_id, generic_args)) = func.const_fn_def() else {
        return false;
    };
    if !fx.tcx.is_diagnostic_item(sym::polyasm_bind_static_clock, def_id) {
        return false;
    }
    let [argument] = args else {
        fx.tcx
            .dcx()
            .span_err(source_info.span, "PolyASM static-clock binding marker has an invalid ABI");
        fx.bcx.ins().trap(TrapCode::user(2).unwrap());
        return true;
    };
    let generic_args = fx.monomorphize(generic_args);
    let callable_ty = generic_args.type_at(1);
    let argument_ty = fx.monomorphize(argument.node.ty(&fx.mir.local_decls, fx.tcx));
    let closed = match *callable_ty.kind() {
        ty::FnDef(..) => true,
        ty::Closure(_, args) => args.as_closure().tupled_upvars_ty().is_unit(),
        _ => false,
    };
    let Some(callable) = (argument_ty == callable_ty && closed)
        .then(|| resolve_polyasm_callable(fx.tcx, callable_ty, source_info.span))
        .flatten()
    else {
        fx.tcx.dcx().span_err(
            source_info.span,
            "PolyASM static-clock binding lost its closed callable identity",
        );
        fx.bcx.ins().trap(TrapCode::user(2).unwrap());
        return true;
    };
    let requested_cycles = polyasm_u64_const(fx.tcx, generic_args.const_at(2));
    let architecture = generic_args.type_at(0);
    let clock_hz = polyasm_static_clock_hz(fx.tcx, architecture);
    let (Some(requested_cycles), Some(clock_hz)) = (requested_cycles, clock_hz) else {
        fx.tcx.dcx().span_err(
            source_info.span,
            "PolyASM static-clock binding does not have a concrete registered schedule",
        );
        fx.bcx.ins().trap(TrapCode::user(2).unwrap());
        return true;
    };
    let destination_ty = fx.monomorphize(destination.ty(fx.mir, fx.tcx).ty);
    let destination_layout = fx.layout_of(destination_ty);
    if fx.layout_of(callable_ty).size.bytes() != 0 || destination_layout.fields.count() != 3 {
        fx.tcx.dcx().span_err(
            source_info.span,
            "PolyASM static-clock binding cannot retain a runtime callable environment",
        );
        fx.bcx.ins().trap(TrapCode::user(2).unwrap());
        return true;
    }
    let callable_layout = destination_layout.field(&*fx, 0);
    let warrant_layout = destination_layout.field(&*fx, 1);
    let architecture_layout = destination_layout.field(&*fx, 2);
    if callable_layout.ty != callable_ty
        || callable_layout.size.bytes() != 0
        || architecture_layout.size.bytes() != 0
        || warrant_layout.fields.count() != 2
    {
        fx.tcx.dcx().span_err(
            source_info.span,
            "PolyASM static-clock binding has an incompatible witness layout",
        );
        fx.bcx.ins().trap(TrapCode::user(2).unwrap());
        return true;
    }
    let property_layout = warrant_layout.field(&*fx, 0);
    let schedule_layout = warrant_layout.field(&*fx, 1);
    if property_layout.size.bytes() != 0 || schedule_layout.fields.count() != 2 {
        fx.tcx.dcx().span_err(
            source_info.span,
            "PolyASM static-clock binding has an incompatible warrant layout",
        );
        fx.bcx.ins().trap(TrapCode::user(2).unwrap());
        return true;
    }
    let clock_layout = schedule_layout.field(&*fx, 0);
    let cycles_layout = schedule_layout.field(&*fx, 1);
    let clock_offset = destination_layout.fields.offset(1).bytes()
        + warrant_layout.fields.offset(1).bytes()
        + schedule_layout.fields.offset(0).bytes();
    let cycles_offset = destination_layout.fields.offset(1).bytes()
        + warrant_layout.fields.offset(1).bytes()
        + schedule_layout.fields.offset(1).bytes();
    let BackendRepr::ScalarPair { a, b, b_offset } = destination_layout.backend_repr else {
        fx.tcx.dcx().span_err(
            source_info.span,
            "PolyASM static-clock binding has a non-scalar schedule representation",
        );
        fx.bcx.ins().trap(TrapCode::user(2).unwrap());
        return true;
    };
    let b_offset = b_offset.bytes();
    let cycles_first = (cycles_offset, clock_offset) == (0, b_offset);
    let clock_first = (clock_offset, cycles_offset) == (0, b_offset);
    if cycles_layout.ty != fx.tcx.types.u64
        || clock_layout.size.bytes() != 8
        || !matches!(clock_layout.backend_repr, BackendRepr::Scalar(_))
        || scalar_to_clif_type(fx.tcx, a) != types::I64
        || scalar_to_clif_type(fx.tcx, b) != types::I64
        || (!cycles_first && !clock_first)
    {
        fx.tcx.dcx().span_err(
            source_info.span,
            "PolyASM static-clock binding cannot materialize its exact schedule payload",
        );
        fx.bcx.ins().trap(TrapCode::user(2).unwrap());
        return true;
    }
    let cycles = fx.bcx.ins().iconst(types::I64, requested_cycles as i64);
    let clock_hz = fx.bcx.ins().iconst(types::I64, clock_hz as i64);
    let (first, second) = if cycles_first { (cycles, clock_hz) } else { (clock_hz, cycles) };
    codegen_place(fx, destination)
        .write_cvalue(fx, CValue::by_val_pair(first, second, destination_layout));
    if let Some(target) = target {
        let target = fx.get_block(target);
        fx.bcx.ins().jump(target, &[]);
    } else {
        fx.bcx.ins().trap(TrapCode::user(2).unwrap());
    }
    true
}

pub fn call<'tcx>(
    fx: &mut FunctionCx<'_, '_, 'tcx>,
    source_info: mir::SourceInfo,
    func: &Operand<'tcx>,
    args: &[Spanned<Operand<'tcx>>],
    destination: Place<'tcx>,
    target: Option<BasicBlock>,
    unwind: UnwindAction,
) -> bool {
    if fx.tcx.sess.is_polyasm_target()
        && codegen_polyasm_static_bind(fx, source_info, func, args, destination, target)
    {
        return true;
    }
    if fx.tcx.sess.is_polyasm_target()
        && func.const_fn_def().is_some_and(|(def_id, _)| {
            fx.tcx.is_diagnostic_item(sym::polyasm_require_always, def_id)
                || fx.tcx.is_diagnostic_item(sym::polyasm_require_not_always, def_id)
        })
    {
        let [_argument] = args else {
            fx.tcx
                .dcx()
                .span_err(source_info.span, "PolyASM callable warrant marker has an invalid ABI");
            fx.bcx.ins().trap(TrapCode::user(2).unwrap());
            return true;
        };
        if let Some(target) = target {
            let target = fx.get_block(target);
            fx.bcx.ins().jump(target, &[]);
        } else {
            fx.bcx.ins().trap(TrapCode::user(2).unwrap());
        }
        return true;
    }

    // An offload request answers its own argument back, exactly as a
    // statement marker does, so both close here by writing that argument
    // into the destination in place of emitting a call.
    if fx.tcx.sess.is_polyasm_target()
        && func.const_fn_def().is_some_and(|(def_id, _)| {
            fx.tcx.is_diagnostic_item(sym::polyasm_require_statement, def_id)
                || fx.tcx.is_diagnostic_item(sym::polyasm_offload, def_id)
                || fx.tcx.is_diagnostic_item(sym::polyasm_request_offload, def_id)
        })
    {
        let [argument] = args else {
            fx.tcx
                .dcx()
                .span_err(source_info.span, "PolyASM value-answering marker has an invalid ABI");
            fx.bcx.ins().trap(TrapCode::user(2).unwrap());
            return true;
        };
        let value = codegen_operand(fx, &argument.node);
        let destination = codegen_place(fx, destination);
        destination.write_cvalue(fx, value);
        if let Some(target) = target {
            let target = fx.get_block(target);
            fx.bcx.ins().jump(target, &[]);
        } else {
            fx.bcx.ins().trap(TrapCode::user(2).unwrap());
        }
        return true;
    }

    if fx.tcx.sess.is_polyasm_target()
        && func
            .const_fn_def()
            .and_then(|(def_id, args)| {
                ty::Instance::try_resolve(
                    fx.tcx,
                    ty::TypingEnv::fully_monomorphized(),
                    def_id,
                    fx.monomorphize(args),
                )
                .ok()
                .flatten()
            })
            .is_some_and(|instance| fx.tcx.polyasm_witness_only_wrapper(instance))
    {
        if let Some(target) = target {
            let target = fx.get_block(target);
            fx.bcx.ins().jump(target, &[]);
        } else {
            fx.bcx.ins().trap(TrapCode::user(2).unwrap());
        }
        return true;
    }

    false
}
pub fn glue_leaves_the_program_unchanged<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>) -> bool {
    let mut answered = FxHashSet::default();
    drop_glue_body_leaves_the_program_unchanged(tcx, instance, &mut answered)
}

fn drop_glue_body_leaves_the_program_unchanged<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    answered: &mut FxHashSet<Instance<'tcx>>,
) -> bool {
    match instance.def {
        ty::InstanceKind::Shim(ty::ShimKind::DropGlue(_, None)) => return true,
        ty::InstanceKind::Shim(ty::ShimKind::DropGlue(_, Some(_))) => {}
        _ => return false,
    }
    if !answered.insert(instance) {
        return false;
    }
    let typing_env = ty::TypingEnv::fully_monomorphized();
    let body = tcx.instance_mir(instance.def);
    body.basic_blocks.iter().all(|block| {
        block.statements.iter().all(|statement| match &statement.kind {
            mir::StatementKind::StorageLive(_)
            | mir::StatementKind::StorageDead(_)
            | mir::StatementKind::FakeRead(_)
            | mir::StatementKind::PlaceMention(_)
            | mir::StatementKind::AscribeUserType(_, _)
            | mir::StatementKind::ConstEvalCounter
            | mir::StatementKind::Nop => true,
            mir::StatementKind::Assign(assignment) => assignment.0.projection.is_empty(),
            _ => false,
        }) && match &block.terminator().kind {
            mir::TerminatorKind::Return
            | mir::TerminatorKind::Goto { .. }
            | mir::TerminatorKind::SwitchInt { .. }
            | mir::TerminatorKind::Unreachable => true,
            mir::TerminatorKind::Drop { place, drop: None, .. } => {
                let dropped = instance.instantiate_mir_and_normalize_erasing_regions(
                    tcx,
                    typing_env,
                    ty::EarlyBinder::bind(tcx, place.ty(&body.local_decls, tcx).ty),
                );
                !dropped.is_trait()
                    && drop_glue_body_leaves_the_program_unchanged(
                        tcx,
                        Instance::resolve_drop_glue(tcx, dropped),
                        answered,
                    )
            }
            mir::TerminatorKind::Call { func, target: Some(_), .. } => {
                let called = instance.instantiate_mir_and_normalize_erasing_regions(
                    tcx,
                    typing_env,
                    ty::EarlyBinder::bind(tcx, func.ty(&body.local_decls, tcx)),
                );
                let ty::FnDef(def_id, bound_args) = *called.kind() else {
                    return false;
                };
                let Some(args) = bound_args.no_bound_vars() else {
                    return false;
                };
                let Ok(Some(callee)) = Instance::try_resolve(tcx, typing_env, def_id, args) else {
                    return false;
                };
                drop_glue_body_leaves_the_program_unchanged(tcx, callee, answered)
            }
            _ => false,
        }
    })
}

