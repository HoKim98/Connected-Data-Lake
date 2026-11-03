use rustc_hir::def::DefKind;
use rustc_middle::ty::{self, TyCtxt};
use crate::prelude::*;

#[derive(Default)]
pub struct Image {
    pub entry: Option<String>,
    pub gist: Vec<(String, Vec<String>, u32, u32)>,
}

pub fn collect(tcx: TyCtxt<'_>) -> Image {
    let mut info = Image::default();
        if tcx.sess.is_polyasm_target() {
            for local in tcx.hir_crate_items(()).definitions() {
                let def_id = local.to_def_id();
                if !matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn)
                    || tcx.generics_of(def_id).requires_monomorphization(tcx)
                {
                    continue;
                }
                let instance = ty::Instance::mono(tcx, def_id);
                if crate::mono::is_polyasm_entry(tcx, def_id) {
                    info.entry = Some(tcx.symbol_name(instance).name.to_owned());
                }
                if tcx.sess.polyasm_gist()
                    && tcx.lang_items().panic_impl() != Some(def_id)
                    && !crate::mono::is_polyasm_gist_relation(tcx, def_id)
                {
                    let mut rules = crate::mono::polyasm_gist_purpose(tcx, def_id)
                        .unwrap_or_else(|| tcx.dcx().fatal("GIST requires every task's result relation"));
                    let (inputs, outputs) = crate::mono::polyasm_gist_memory(tcx, def_id)
                        .unwrap_or_else(|| tcx.dcx().fatal("GIST requires every task's signal shape"));
                    if rules.len() == 1 && let Some(name) = rules[0].strip_prefix('@') {
                        let suffix = format!("::{name}");
                        let mut candidates = tcx.hir_crate_items(()).definitions().filter_map(|local| {
                            let id = local.to_def_id();
                            if !matches!(tcx.def_kind(id), DefKind::Fn | DefKind::AssocFn)
                                || !crate::mono::is_polyasm_gist_relation(tcx, id) {
                                return None;
                            }
                            let path = if tcx.def_kind(id) == DefKind::AssocFn
                                && matches!(tcx.def_kind(tcx.parent(id)), DefKind::Impl { .. })
                                && let ty::Adt(owner, _) = tcx.type_of(tcx.parent(id))
                                    .instantiate_identity().skip_norm_wip().kind()
                            {
                                format!("{}::{}", tcx.def_path(owner.did()).to_string_no_crate_verbose(), tcx.item_name(id))
                            } else { tcx.def_path(id).to_string_no_crate_verbose() };
                            (path == name || path.ends_with(&suffix)).then_some(id)
                        });
                        let relation = candidates.next().filter(|_| candidates.next().is_none())
                            .unwrap_or_else(|| tcx.dcx().fatal(format!("GIST relation {name} selects one local relation body")));
                        let width = if inputs == 0 { 5 } else { inputs } + outputs.max(1);
                        if crate::mono::polyasm_gist_memory(tcx, relation) != Some((width, 0)) {
                            tcx.dcx().fatal(format!("GIST relation {name} receives {width} original-input and result words"));
                        }
                        rules[0] = format!("@{}", tcx.symbol_name(ty::Instance::mono(tcx, relation)).name);
                    }
                    info.gist.push((tcx.symbol_name(instance).name.to_owned(), rules, inputs, outputs));
                }
            }
        }
    info
}
