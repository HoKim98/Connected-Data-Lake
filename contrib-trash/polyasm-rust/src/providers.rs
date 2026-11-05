use rustc_abi::ExternAbi;
use rustc_ast::attr::AttributeExt;
use rustc_data_structures::fx::FxHashSet;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::mono::{MonoItem, Visibility};
use rustc_middle::ty::{self, Instance, InstanceKind, TyCtxt, TypeVisitableExt};
use rustc_middle::util::Providers;
use rustc_session::Session;
use rustc_span::{ErrorGuaranteed, Span};

use crate::analysis::{self, WitnessDecision};
use crate::prelude::*;
use crate::{markers, mono, session, sym};

pub fn configure(sess: &Session, providers: &mut Providers) {
    let settings = session::settings(sess);
    settings.original.set(*providers).ok().unwrap();
    if sess.is_polyasm_target() {
        providers.queries.all_rust_target_features = |tcx, _| {
            let mut target = tcx.sess.target.clone();
            target.arch = rustc_target::spec::Arch::Wasm32;
            target.rust_target_features().iter()
                .map(|(name, stability, _)| (name.to_string(), *stability)).collect()
        };
        providers.queries.implied_target_features = |tcx, feature| {
            let mut target = tcx.sess.target.clone();
            target.arch = rustc_target::spec::Arch::Wasm32;
            let map = target.rust_target_features_map();
            let mut features: Vec<_> = target.implied_target_features(feature.as_str(), &map)
                .into_iter().collect();
            features.sort_unstable();
            features.into_iter().map(rustc_span::Symbol::intern).collect()
        };
    }
    providers.hooks.prepare_external_shim = crate::mir::prepare_shim;
    providers.hooks.retain_external_goal = |_, predicate, span, body, retained| retained.insert((predicate, span, body));
    providers.queries.mir_shims = |tcx, shim| {
        let body = (session::settings(tcx.sess).original.get().unwrap().queries.mir_shims)(tcx, shim);
        if !matches!(shim, ty::ShimKind::DropGlue(..)) { return body; }
        let mut body = body.clone();
        body.phase = rustc_middle::mir::MirPhase::Runtime(rustc_middle::mir::RuntimePhase::PostCleanup);
        rustc_mir_transform::run_optimization_passes(tcx, &mut body);
        tcx.arena.alloc(body)
    };
    providers.queries.codegen_fn_attrs = |tcx, def_id| {
        let attrs = (session::settings(tcx.sess).original.get().unwrap().queries.codegen_fn_attrs)(tcx, def_id);
        use rustc_middle::middle::codegen_fn_attrs::CodegenFnAttrFlags as Flags;
        if tcx.sess.is_polyasm_target() && attrs.flags.intersects(Flags::ALLOCATOR | Flags::DEALLOCATOR | Flags::REALLOCATOR | Flags::ALLOCATOR_ZEROED) {
            let mut attrs = attrs.clone();
            attrs.inline = rustc_attr_ir::InlineAttr::Never;
            attrs
        } else { attrs }
    };
    providers.hooks.external_trait_decision = trait_decision;
    providers.hooks.is_external_builtin_trait = |tcx, def_id| markers::marker(tcx, def_id).is_some();
    providers.hooks.external_trait_rejection = |tcx, trait_ref, span| {
        analysis::explain_rejection(tcx, trait_ref, span).map(|failure| {
            (failure.span, format!("PolyASM compiler warrant rejected this callable: {}", failure.message))
        })
    };
    providers.hooks.external_trait_impl = trait_impl;
    providers.hooks.check_external_instance = |tcx, instance| {
        if !instance.args.has_non_region_param() {
            crate::checks::check_callable_predicates(tcx, instance);
        }
    };
    providers.hooks.external_inline_policy = inline_policy;
    providers.hooks.external_mono_roots = mono_roots;
    providers.hooks.external_instance_uses = |tcx, instance, span| {
        analysis::polyasm_offload_roots(tcx, instance.def_id(), instance.args, span)
            .into_iter().flatten()
            .filter_map(|callable| mono::resolve_polyasm_callable(tcx, callable, span))
            .collect()
    };
    providers.hooks.allow_instance_reification = allow_reification;
    providers.hooks.skip_mono_item_body = |tcx, instance| {
        tcx.sess.is_polyasm_target() && mono::is_polyasm_witness_marker(tcx, instance.def_id())
    };
    providers.hooks.external_mono_linkage = |tcx, item| {
        let MonoItem::Fn(instance) = item else { return None };
        if tcx.sess.polyasm_gist() && instance.def_id().is_local() {
            Some((rustc_attr_ir::Linkage::External, Visibility::Default))
        } else if mono::is_polyasm_entry_instance(tcx, instance) {
            Some((rustc_attr_ir::Linkage::External, Visibility::Hidden))
        } else {
            None
        }
    };
    providers.hooks.adjust_external_abi = |tcx, cx, abi, convention| {
        if tcx.sess.is_polyasm_target() && !convention.is_rustic_abi() {
            crate::abi::compute_abi_info(cx, abi);
            true
        } else {
            false
        }
    };
    providers.hooks.external_const_type = |_, ty| match ty.kind() {
        ty::Pat(base, ..) => *base,
        _ => ty,
    };
    providers.hooks.external_intrinsic_signature = crate::intrinsics::signature;
    providers.queries.check_mono_item = |tcx, instance| {
        (session::settings(tcx.sess).original.get().unwrap().queries.check_mono_item)(tcx, instance);
        crate::checks::check_always_predicates(tcx, instance);
        crate::gist::check_body(tcx, instance);
    };
}

fn trait_decision<'tcx>(tcx: TyCtxt<'tcx>, trait_ref: ty::TraitRef<'tcx>) -> Option<Result<bool, ()>> {
    match analysis::decide(tcx, trait_ref) {
        WitnessDecision::OtherTrait => None,
        WitnessDecision::Proven => Some(Ok(true)),
        WitnessDecision::Rejected => Some(Ok(false)),
        WitnessDecision::Ambiguous => Some(Err(())),
    }
}

fn trait_impl(tcx: TyCtxt<'_>, impl_id: LocalDefId, trait_id: DefId) -> Result<(), ErrorGuaranteed> {
    if !trait_id.is_local() && markers::marker(tcx, trait_id).is_some() {
        return Err(tcx.dcx().span_err(
            tcx.def_span(impl_id),
            "explicit downstream impls for the compiler-derived PolyASM witness traits are not permitted",
        ));
    }
    Ok(())
}

fn inline_policy(tcx: TyCtxt<'_>, caller: DefId, callee: DefId, forced: bool) -> Result<(), &'static str> {
    if !caller.is_local() && callee.is_local() {
        return Err("cycle detection has no answer for a caller from another crate");
    }
    if tcx.sess.is_polyasm_target() {
        if tcx.polyasm_witness_def_ids(()).contains(&callee) {
            return Err("a PolyASM witness callable must remain an independent offload boundary");
        }
        if mono::is_polyasm_witness_marker(tcx, callee) {
            return Err("PolyASM compiler witness marker");
        }
        if tcx.is_polyasm_explicit_endian_helper(callee) {
            return Err("a PolyASM byte-order helper is a trusted warrant boundary");
        }
    }
    let _ = forced;
    Ok(())
}

fn mono_roots(tcx: TyCtxt<'_>) -> Vec<MonoItem<'_>> {
    crate::gist::check_source(tcx);
    tcx.hir_crate_items(()).definitions().filter_map(|local| {
        let def_id = local.to_def_id();
        if (mono::is_polyasm_entry(tcx, def_id)
            || (tcx.sess.polyasm_gist() && matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn)))
            && !tcx.generics_of(def_id).requires_monomorphization(tcx)
        {
            Some(MonoItem::Fn(Instance::mono(tcx, def_id)))
        } else {
            None
        }
    }).collect()
}

fn allow_reification(tcx: TyCtxt<'_>, instance: Instance<'_>, source: Span) -> bool {
    if !tcx.sess.is_polyasm_target() || !mono::is_polyasm_witness_marker(tcx, instance.def_id()) {
        return true;
    }
    let marker = tcx.def_path_str(instance.def_id());
    tcx.dcx().struct_span_err(source, format!(
        "PolyASM compiler-witness marker `{marker}` names a warrant and owns no runtime operation, so it has no address and cannot be used as a value"
    )).with_span_label(source, "this use reifies the marker as a function pointer")
        .with_note("call the marker directly so PolyASM checks and erases the warrant operation during monomorphization")
        .emit();
    false
}
