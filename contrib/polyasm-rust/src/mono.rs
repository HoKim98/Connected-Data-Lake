use rustc_ast::attr::AttributeExt;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{CRATE_DEF_ID, DefId};
use rustc_middle::ty::{self, Instance, InstanceKind, Ty, TyCtxt};
use rustc_span::Span;
use crate::sym;
use crate::prelude::*;

/// Returns whether `def_id` is the compiler-selected crate-root entry for a
/// PolyASM final image.  The source item is intentionally a normal Rust
/// function, and the function itself is the whole requirement.
pub fn is_polyasm_entry(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.sess.is_polyasm_target()
        && def_id.is_local()
        && tcx.def_kind(def_id) == DefKind::Fn
        && tcx.parent(def_id) == CRATE_DEF_ID.to_def_id()
        && tcx.opt_item_name(def_id).is_some_and(|item| item.as_str() == "polyasm_entry")
}

pub fn polyasm_gist_purpose(tcx: TyCtxt<'_>, def_id: DefId) -> Option<Vec<String>> {
    let local = def_id.as_local()?;
    let mut rules = Vec::new();
    for attr in tcx.hir_attrs(tcx.local_def_id_to_hir_id(local)) {
        if let rustc_attr_ir::Attribute::Unparsed(item) = attr
            && let [tool, name] = item.path.segments.as_ref()
            && tool.as_str() == "gist"
            && name.as_str() == "purpose"
        {
            let value = attr.value_str()?;
            rules.extend(value.as_str().split_ascii_whitespace().map(str::to_owned));
        }
    }
    (!rules.is_empty()).then_some(rules)
}

pub fn is_polyasm_gist_relation(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    let Some(local) = def_id.as_local() else { return false };
    tcx.hir_attrs(tcx.local_def_id_to_hir_id(local)).iter().any(|attr| {
        matches!(attr, rustc_attr_ir::Attribute::Unparsed(item)
            if matches!(item.path.segments.as_ref(), [tool, name]
                if tool.as_str() == "gist" && name.as_str() == "relation"))
    })
}

pub fn polyasm_gist_memory(tcx: TyCtxt<'_>, def_id: DefId) -> Option<(u32, u32)> {
    let signature = tcx.fn_sig(def_id).instantiate_identity().skip_binder();
    let inputs = signature.inputs();
    if signature.output() == tcx.types.u64
        && inputs.len() == 5 && inputs.iter().all(|input| *input == tcx.types.u64) {
        return Some((0, 0));
    }
    if let [input] = inputs {
        let inputs = polyasm_gist_words(tcx, *input)?;
        let outputs = if signature.output() == tcx.types.u64 { 0 }
            else { polyasm_gist_words(tcx, signature.output())? };
        return Some((inputs, outputs));
    }
    None
}

fn polyasm_gist_words<'tcx>(tcx: TyCtxt<'tcx>, mut state: Ty<'tcx>) -> Option<u32> {
        for _ in 0..64 {
            match state.kind() {
                ty::Array(element, length) if *element == tcx.types.u64 => {
                    let words = u32::try_from(length.try_to_target_usize(tcx)?).ok()?;
                    return (1..=2048).contains(&words).then_some(words);
                }
                ty::Adt(definition, arguments) if definition.is_struct()
                    && definition.did().is_local() && definition.repr().transparent()
                    && !definition.has_dtor(tcx)
                    && definition.non_enum_variant().fields.len() == 1 => {
                        state = definition.non_enum_variant().fields.iter().next().unwrap()
                            .ty(tcx, arguments).skip_norm_wip();
                    }
                _ => return None,
            }
        }
    None
}

/// Restricts entry authority to the source item. Compiler-generated shims share
/// its `DefId` at times, while the source item alone is a selectable entry.
pub fn is_polyasm_entry_instance(tcx: TyCtxt<'_>, instance: Instance<'_>) -> bool {
    matches!(instance.def, InstanceKind::Item(def_id) if is_polyasm_entry(tcx, def_id))
}

/// Returns whether `def_id` is a PolyASM compiler marker.
///
/// A marker carries a compile-time property alone. Code generation replaces its
/// call with the compiler's own decision and leaves its body unlowered, so
/// everything that body names stays unreachable from the artifact.
pub fn is_polyasm_witness_marker(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    [
        sym::polyasm_bind_static_clock,
        sym::polyasm_invoke_static_faster,
        sym::polyasm_invoke_static_faster_exact,
        sym::polyasm_invoke_static_faster_on,
        sym::polyasm_offload,
        sym::polyasm_request_offload,
        sym::polyasm_require_always,
        sym::polyasm_require_not_always,
        sym::polyasm_require_statement,
    ]
    .into_iter()
    .any(|marker| tcx.is_diagnostic_item(marker, def_id))
}

/// Returns every concrete callable named by a PolyASM compiler marker. These
/// are the subjects of the marker: their normalized MIR is what the analyzer
/// reads. Being a subject and running are separate, so `polyasm_offload_roots`
/// chooses the roots handed to code generation.
pub fn polyasm_witness_callables<'tcx>(
    tcx: TyCtxt<'tcx>,
    def_id: DefId,
    args: ty::GenericArgsRef<'tcx>,
) -> [Option<Ty<'tcx>>; 2] {
    let type_at = |index: usize| args.get(index).and_then(|arg| arg.as_type());
    if tcx.is_diagnostic_item(sym::polyasm_offload, def_id)
        || tcx.is_diagnostic_item(sym::polyasm_request_offload, def_id)
        || tcx.is_diagnostic_item(sym::polyasm_require_always, def_id)
        || tcx.is_diagnostic_item(sym::polyasm_require_not_always, def_id)
    {
        [type_at(2), None]
    } else if tcx.is_diagnostic_item(sym::polyasm_bind_static_clock, def_id) {
        [type_at(1), None]
    } else if tcx.is_diagnostic_item(sym::polyasm_invoke_static_faster, def_id)
        || tcx.is_diagnostic_item(sym::polyasm_invoke_static_faster_exact, def_id)
        || tcx.is_diagnostic_item(sym::polyasm_invoke_static_faster_on, def_id)
    {
        [type_at(0), type_at(1)]
    } else {
        [None, None]
    }
}

/// Resolves a callable exactly as a direct use in monomorphized MIR. Collection
/// and code generation share this so associated function resolution and the
/// closure's actual call kind stay identical between analysis and use.
pub fn resolve_polyasm_callable<'tcx>(
    tcx: TyCtxt<'tcx>,
    callable: Ty<'tcx>,
    span: Span,
) -> Option<Instance<'tcx>> {
    match *callable.kind() {
        ty::FnDef(def_id, args) => args.no_bound_vars().map(|args| {
            Instance::expect_resolve(tcx, ty::TypingEnv::fully_monomorphized(), def_id, args, span)
        }),
        ty::Closure(def_id, args) => {
            Some(Instance::resolve_closure(tcx, def_id, args, args.as_closure().kind()))
        }
        _ => None,
    }
}

