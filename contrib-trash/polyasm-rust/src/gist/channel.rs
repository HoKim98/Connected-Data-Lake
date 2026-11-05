use crate::prelude::*;
use rustc_ast::attr::AttributeExt;
use rustc_data_structures::fx::{FxHashSet, FxIndexMap, FxIndexSet};
use rustc_hir::def::{DefKind, Res};
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{Body, Expr, ExprKind, PatKind};
use crate::mono::is_polyasm_entry;
use rustc_middle::ty::{self, Ty, TyCtxt, TypeckResults};
use rustc_span::def_id::DefId;
use rustc_span::Span;

struct Channel {
    senders: Vec<DefId>,
    receivers: Vec<DefId>,
}

pub(super) fn check(tcx: TyCtxt<'_>) {
    let mut channels = FxIndexMap::default();
    for local in tcx.hir_crate_items(()).definitions() {
        let id = local.to_def_id();
        let mut modes = Vec::new();
        for attr in tcx.hir_attrs(tcx.local_def_id_to_hir_id(local)) {
            if let rustc_attr_ir::Attribute::Unparsed(item) = attr
                && let [tool, name] = item.path.segments.as_ref()
                && tool.as_str() == "gist" && name.as_str() == "channel"
            {
                modes.push(attr.value_str());
            }
        }
        if modes.is_empty() {
            continue;
        }
        let channel = match modes.as_slice() {
            [Some(mode)] if tcx.def_kind(id) == DefKind::Struct => {
                declaration(tcx, id, mode.as_str())
            }
            _ => None,
        };
        if let Some(channel) = channel {
            channels.insert(id, channel);
        } else {
            tcx.dcx().span_err(tcx.def_span(id),
                "GIST channels require spsc, spmc, mpsc, or mpmc and typed senders and receivers");
        }
    }
    for (&id, channel) in &channels {
        if channel.senders.iter().chain(&channel.receivers).any(|id| channels.contains_key(id)) {
            tcx.dcx().span_err(tcx.def_span(id), "GIST channel endpoints require process structs");
        }
    }
    let mut edges = FxHashSet::default();
    let mut roots = FxIndexSet::default();
    for local in tcx.hir_crate_items(()).definitions() {
        let id = local.to_def_id();
        if !matches!(tcx.def_kind(id), DefKind::Fn | DefKind::AssocFn)
            || tcx.lang_items().panic_impl() == Some(id)
        {
            continue;
        }
        let Some(body) = tcx.hir_maybe_body_owned_by(local) else { continue };
        let types = tcx.typeck(local);
        let source = super::owner(tcx, id);
        if let Some(channel) = source.and_then(|id| channels.get(&id))
            && !forwarded(tcx, types, body, body.value, channel)
        {
            tcx.dcx().span_err(tcx.def_span(id),
                "GIST channel methods forward their complete input directly to a receiver");
        }
        let mut calls = Calls { types, found: Vec::new() };
        calls.visit_expr(body.value);
        for (target, span) in calls.found {
            let Some(target) = target else {
                tcx.dcx().span_err(span, "GIST communication requires a statically selected task");
                continue;
            };
            if !target.is_local() || matches!(tcx.def_kind(target), DefKind::Ctor(..)) {
                continue;
            }
            let destination = super::owner(tcx, target);
            if is_polyasm_entry(tcx, id) && let Some(destination) = destination {
                roots.insert(destination);
                continue;
            }
            let (Some(source), Some(destination)) = (source, destination) else {
                tcx.dcx().span_err(span, "GIST communication requires typed process endpoints");
                continue;
            };
            if source == destination && !channels.contains_key(&source) {
                continue;
            }
            let allowed = channels.get(&source)
                .is_some_and(|channel| channel.receivers.contains(&destination))
                || channels.get(&destination)
                    .is_some_and(|channel| channel.senders.contains(&source));
            if allowed {
                edges.insert((source, destination));
            } else {
                tcx.dcx().span_err(span, "GIST process communication requires its declared channel");
            }
        }
    }
    if roots.len() != 1 || roots.iter().any(|root| channels.contains_key(root)) {
        tcx.dcx().err("GIST image entry selects one process struct");
    }
    for (&id, channel) in &channels {
        if channel.senders.iter().any(|sender| !edges.contains(&(*sender, id)))
            || channel.receivers.iter().any(|receiver| !edges.contains(&(id, *receiver)))
        {
            tcx.dcx().span_err(tcx.def_span(id),
                "GIST channel declarations require each endpoint in the source call graph");
        }
    }
}

fn declaration(tcx: TyCtxt<'_>, id: DefId, mode: &str) -> Option<Channel> {
    let ty = tcx.type_of(id).instantiate_identity().skip_norm_wip();
    let ty::Adt(definition, arguments) = ty.kind() else { return None };
    if definition.all_fields().count() != 2 {
        return None;
    }
    let endpoint = |name| {
        let field = definition.all_fields().find(|field| field.name.as_str() == name)?;
        let mut selected = Vec::new();
        endpoints(field.ty(tcx, arguments).skip_norm_wip(), &mut selected)?;
        (!selected.is_empty()).then_some(selected)
    };
    let senders = endpoint("senders")?;
    let receivers = endpoint("receivers")?;
    match mode {
        "spsc" if senders.len() == 1 && receivers.len() == 1 => {}
        "spmc" if senders.len() == 1 => {}
        "mpsc" if receivers.len() == 1 => {}
        "mpmc" => {}
        _ => return None,
    }
    Some(Channel { senders, receivers })
}

fn endpoints(ty: Ty<'_>, selected: &mut Vec<DefId>) -> Option<()> {
    match ty.kind() {
        ty::Tuple(elements) => {
            for element in elements.iter() { endpoints(element, selected)?; }
        }
        ty::Adt(definition, _) if definition.is_struct() && definition.did().is_local() => {
            if selected.contains(&definition.did()) { return None; }
            selected.push(definition.did());
        }
        _ => return None,
    }
    Some(())
}

fn forwarded<'tcx>(tcx: TyCtxt<'tcx>, types: &TypeckResults<'tcx>, body: &Body<'tcx>,
    expr: &Expr<'tcx>, channel: &Channel) -> bool {
    match expr.kind {
        ExprKind::Block(block, _) if block.stmts.is_empty() => {
            block.expr.is_some_and(|expr| forwarded(tcx, types, body, expr, channel))
        }
        ExprKind::Ret(Some(expr)) | ExprKind::DropTemps(expr) => {
            forwarded(tcx, types, body, expr, channel)
        }
        ExprKind::Call(callee, arguments) => {
            let ty::FnDef(target, _) = types.expr_ty(callee).kind() else { return false };
            super::owner(tcx, *target).is_some_and(|owner| channel.receivers.contains(&owner))
                && arguments.len() == body.params.len()
                && arguments.iter().zip(body.params).all(|(argument, parameter)| {
                    let PatKind::Binding(_, binding, _, None) = parameter.pat.kind else { return false };
                    let ExprKind::Path(ref path) = argument.kind else { return false };
                    types.qpath_res(path, argument.hir_id) == Res::Local(binding)
                })
        }
        _ => false,
    }
}

struct Calls<'a, 'tcx> {
    types: &'a TypeckResults<'tcx>,
    found: Vec<(Option<DefId>, Span)>,
}

impl<'tcx> Visitor<'tcx> for Calls<'_, 'tcx> {
    fn visit_expr(&mut self, expr: &'tcx Expr<'tcx>) {
        let target = match expr.kind {
            ExprKind::Call(callee, _) => Some(match self.types.expr_ty(callee).kind() {
                ty::FnDef(id, _) => Some(*id),
                _ => None,
            }),
            ExprKind::MethodCall(..) => Some(self.types.type_dependent_def_id(expr.hir_id)),
            _ => None,
        };
        if let Some(target) = target {
            self.found.push((target, expr.span));
        }
        intravisit::walk_expr(self, expr);
    }
}
