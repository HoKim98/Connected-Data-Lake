use rustc_attr_ir::lang_items::LangItem;
use rustc_hir::def_id::{CrateNum, DefId, LOCAL_CRATE};
use rustc_middle::ty::TyCtxt;
use rustc_span::Symbol;
use crate::sym;
use crate::prelude::*;

fn canonical_path(path: &std::path::Path) -> Option<std::path::PathBuf> {
    std::fs::canonicalize(path).ok()
}

pub trait TyCtxtExt<'tcx> {
    fn is_polyasm_sysroot_crate(self, krate: CrateNum) -> bool;
    fn is_polyasm_explicit_endian_name(self, name: Symbol) -> bool;
    fn is_polyasm_explicit_endian_helper(self, def_id: DefId) -> bool;
    fn is_polyasm_sysroot_definition(self, krate: CrateNum) -> bool;
    fn has_polyasm_sysroot_provenance(self, krate: CrateNum, name: Symbol) -> bool;
    fn polyasm_witness_def_ids(self, unit: ()) -> std::sync::Arc<[DefId]>;
    fn polyasm_witness_only_wrapper(self, instance: rustc_middle::ty::Instance<'tcx>) -> bool;
}

impl<'tcx> TyCtxtExt<'tcx> for TyCtxt<'tcx> {
    fn polyasm_witness_def_ids(self, _: ()) -> std::sync::Arc<[DefId]> {
        struct Definitions;
        let key = std::any::TypeId::of::<Definitions>();
        if let Some(value) = self.caches.extension_values.lock().get(&key) {
            return value.downcast_ref::<std::sync::Arc<[DefId]>>().unwrap().clone();
        }
        let value: std::sync::Arc<[DefId]> = crate::mir::polyasm_witness_def_ids(self, ()).into();
        self.caches.extension_values.lock().insert(key, rustc_data_structures::sync::IntoDynSyncSend(Box::new(value.clone())));
        value
    }

    fn polyasm_witness_only_wrapper(self, instance: rustc_middle::ty::Instance<'tcx>) -> bool {
        struct Wrapper;
        let key = (std::any::TypeId::of::<Wrapper>(), instance);
        if let Some(value) = self.caches.extension_instances.lock().get(&key) {
            return *value.downcast_ref::<bool>().unwrap();
        }
        let value = crate::mir::polyasm_witness_only_wrapper(self, instance);
        self.caches.extension_instances.lock().insert(key, rustc_data_structures::sync::IntoDynSyncSend(Box::new(value)));
        value
    }

    /// Whether `krate` is a compiler-identified crate in the PolyASM sysroot.
    ///
    /// Names, staged API attributes, lang items, and compiler-builtins
    /// attributes are all user-selectable on nightly, so each is an authority
    /// boundary only together with the source. First require the crate source to be the canonical
    /// source or artifact selected from this session's sysroot, then use the
    /// compiler-recognized marker to distinguish the three permitted crates.
    fn is_polyasm_sysroot_crate(self, krate: CrateNum) -> bool {
        self.is_polyasm_sysroot_definition(krate)
            && self.has_polyasm_sysroot_provenance(krate, self.crate_name(krate))
    }

    /// Whether `name` is one of the six explicitly ordered byte conversions.
    ///
    /// LANG rule 27 admits a byte reinterpretation only when the program names
    /// little or big endian, so these six are the entire trusted vocabulary:
    /// the four byte-array conversions of the integers and floats, and
    /// `core::polyasm`'s two ordered reinterpretations of one value as another.
    fn is_polyasm_explicit_endian_name(self, name: Symbol) -> bool {
        matches!(
            name.as_str(),
            "from_be_bytes"
                | "from_le_bytes"
                | "to_be_bytes"
                | "to_le_bytes"
                | "little_endian_transmute"
                | "big_endian_transmute"
        )
    }

    /// Whether `def_id` is the sysroot's explicitly ordered byte conversion.
    ///
    /// The `Always` marker relies on this call boundary in place of the
    /// native-endian transmute inside the helper, so MIR inlining keeps the
    /// call and one body answers the same on every optimization profile.
    fn is_polyasm_explicit_endian_helper(self, def_id: DefId) -> bool {
        self.is_polyasm_sysroot_crate(def_id.krate)
            && self
                .opt_item_name(def_id)
                .is_some_and(|name| self.is_polyasm_explicit_endian_name(name))
    }

    /// Recognizes a sysroot crate by the lang items only it defines.
    ///
    /// Bootstrap compiles `alloc` against a `core` that stays outside the
    /// target library directory at that point, so its artifact path stays
    /// open there; `Sized`, `Box` and the compiler builtins stay with the
    /// sysroot, out of every guest crate's reach.
    fn is_polyasm_sysroot_definition(self, krate: CrateNum) -> bool {
        if !self.sess.is_polyasm_target() {
            return false;
        }
        match self.crate_name(krate) {
            sym::alloc => self.lang_items().owned_box().is_some_and(|item| item.krate == krate),
            sym::core => self.lang_items().sized_trait().is_some_and(|item| item.krate == krate),
            sym::compiler_builtins => self.is_compiler_builtins(krate),
            _ => false,
        }
    }

    fn has_polyasm_sysroot_provenance(self, krate: CrateNum, name: Symbol) -> bool {
        if krate == LOCAL_CRATE {
            let relative_source = match name {
                sym::alloc => "library/alloc/src/lib.rs",
                sym::compiler_builtins => "library/compiler-builtins/compiler-builtins/src/lib.rs",
                sym::core => "library/core/src/lib.rs",
                _ => return false,
            };
            let Some(actual_source) = self.sess.local_crate_source_file() else {
                return false;
            };
            let Some(actual_source) = actual_source.local_path() else {
                return false;
            };
            let source_base = self
                .sess
                .opts
                .real_rust_source_base_dir
                .clone()
                .unwrap_or_else(|| self.sess.opts.sysroot.path().join("lib/rustlib/src/rust"));
            let expected_source = source_base.join(relative_source);
            if actual_source == expected_source {
                return true;
            }
            return canonical_path(actual_source)
                .zip(canonical_path(&expected_source))
                .is_some_and(|(actual, expected)| actual == expected);
        }

        let target_lib = rustc_session::filesearch::make_target_lib_path(
            self.sess.opts.sysroot.path(),
            self.sess.opts.target_triple.tuple(),
        );
        let Some(target_lib) = canonical_path(&target_lib) else {
            return false;
        };
        let source = self.used_crate_source(krate);
        let mut paths = source.paths();
        let Some(first) = paths.next() else {
            return false;
        };
        std::iter::once(first).chain(paths).all(|path| {
            canonical_path(path).is_some_and(|path| path.parent() == Some(target_lib.as_path()))
        })
    }

}
