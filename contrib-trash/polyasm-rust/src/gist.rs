use crate::prelude::*;
use rustc_hir::def::DefKind;
use rustc_middle::mir::{StatementKind, TerminatorKind};
use crate::mono::{is_polyasm_entry, is_polyasm_gist_relation, polyasm_gist_memory, polyasm_gist_purpose};
use rustc_middle::ty::{self, Instance, InstanceKind, Ty, TyCtxt};
use rustc_span::def_id::DefId;
use rustc_structures::CrateType;
use crate::analysis::normalized_polyasm_signal_error;

mod channel;

pub(crate) fn check_source(tcx: TyCtxt<'_>) {
    if !tcx.sess.polyasm_gist() {
        return;
    }
    if !tcx.crate_types().iter().any(|kind| {
        matches!(kind, CrateType::Executable | CrateType::Cdylib)
    }) {
        tcx.dcx().fatal("GIST source tasks require an executable or cdylib image");
    }
    for local in tcx.hir_crate_items(()).definitions() {
        let def_id = local.to_def_id();
        let span = tcx.def_span(def_id);
        match tcx.def_kind(def_id) {
            DefKind::Fn | DefKind::AssocFn => {
                if tcx.lang_items().panic_impl() == Some(def_id) {
                    continue;
                }
                if tcx.generics_of(def_id).requires_monomorphization(tcx) {
                    tcx.dcx().span_err(span, "GIST requires a concrete body for every source task");
                }
                if !is_polyasm_entry(tcx, def_id) && owner(tcx, def_id).is_none() {
                    tcx.dcx().span_err(span, "GIST requires each task body to belong to a local struct");
                }
                if is_polyasm_gist_relation(tcx, def_id) {
                    if is_polyasm_entry(tcx, def_id)
                        || tcx.fn_sig(def_id).instantiate_identity().skip_binder().output() != tcx.types.u64
                    {
                        tcx.dcx().span_err(span, "GIST relations return the scalar satisfaction value");
                    }
                } else if polyasm_gist_purpose(tcx, def_id).is_none() {
                    tcx.dcx().span_err(span, "GIST requires a gist::purpose result relation on every task");
                }
                if polyasm_gist_memory(tcx, def_id).is_none() {
                    tcx.dcx().span_err(span,
                        "GIST tasks own u64 state arrays and return a u64 result or an owned result array");
                }
            }
            DefKind::Struct => {
                let ty = tcx.type_of(def_id).instantiate_identity().skip_norm_wip();
                if !closed(tcx, ty, 0) {
                    tcx.dcx().span_err(span, "GIST task state requires owned scalar and aggregate fields");
                }
                if tcx.adt_def(def_id).all_fields().any(|field| field.vis.is_public()) {
                    tcx.dcx().span_err(span, "GIST task state requires private fields");
                }
            }
            DefKind::Static { .. } | DefKind::GlobalAsm | DefKind::ForeignMod
            | DefKind::Union | DefKind::Closure | DefKind::SyntheticCoroutineBody => {
                tcx.dcx().span_err(span, "GIST represents state and actions through closed tasks");
            }
            _ => {}
        }
    }
    channel::check(tcx);
}

pub(crate) fn check_body<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>) {
    if !tcx.sess.polyasm_gist()
        || !instance.def_id().is_local()
        || !matches!(instance.def, InstanceKind::Item(_))
    {
        return;
    }
    let def_id = instance.def_id();
    if tcx.lang_items().panic_impl() == Some(def_id) {
        let body = tcx.instance_mir(instance.def);
        if body.basic_blocks.iter().any(|block| {
            block.statements.iter().any(|statement| {
                !matches!(statement.kind,
                    StatementKind::StorageLive(_) | StatementKind::StorageDead(_) | StatementKind::Nop)
            }) || !matches!(block.terminator().kind, TerminatorKind::Goto { .. })
        }) {
            tcx.dcx().span_err(tcx.def_span(def_id), "GIST panic termination requires an effect-free terminal loop");
        }
        return;
    }
    if let Some((span, reason)) = normalized_polyasm_signal_error(tcx, instance) {
        tcx.dcx().struct_span_err(tcx.def_span(def_id),
            "GIST requires both signal execution properties for every task body")
            .with_span_note(span, reason).emit();
    }
}

fn owner(tcx: TyCtxt<'_>, def_id: DefId) -> Option<DefId> {
    if tcx.def_kind(def_id) != DefKind::AssocFn {
        return None;
    }
    let parent = tcx.parent(def_id);
    if !matches!(tcx.def_kind(parent), DefKind::Impl { .. }) {
        return None;
    }
    match tcx.type_of(parent).instantiate_identity().skip_norm_wip().kind() {
        ty::Adt(definition, _) if definition.is_struct() && definition.did().is_local() => {
            Some(definition.did())
        }
        _ => None,
    }
}

fn closed<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>, depth: usize) -> bool {
    if depth >= 64 {
        return false;
    }
    match ty.kind() {
        ty::Bool | ty::Char | ty::Int(_) | ty::Uint(_) => true,
        ty::Array(element, _) => closed(tcx, *element, depth + 1),
        ty::Tuple(elements) => elements.iter().all(|element| closed(tcx, element, depth + 1)),
        ty::Adt(definition, arguments) if definition.did().is_local()
            && !definition.is_union() && !definition.has_dtor(tcx) => {
            definition.all_fields().all(|field| {
                closed(tcx, field.ty(tcx, arguments).skip_norm_wip(), depth + 1)
            })
        }
        _ => false,
    }
}
