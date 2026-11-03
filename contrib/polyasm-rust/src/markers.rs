use rustc_hir::def_id::DefId;
use rustc_middle::ty::TyCtxt;

use crate::sym;

pub const NAMES: &[&str] = &[
    "polyasm_always",
    "polyasm_compiler_certificate",
    "polyasm_compiler_counterexample",
    "polyasm_compiler_static_clock_certificate",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    PolyasmAlways,
    PolyasmCompilerCertificate,
    PolyasmCompilerCounterexample,
    PolyasmCompilerStaticClockCertificate,
}

pub fn marker(tcx: TyCtxt<'_>, def_id: DefId) -> Option<Marker> {
    [
        (sym::polyasm_always, Marker::PolyasmAlways),
        (sym::polyasm_compiler_certificate, Marker::PolyasmCompilerCertificate),
        (sym::polyasm_compiler_counterexample, Marker::PolyasmCompilerCounterexample),
        (sym::polyasm_compiler_static_clock_certificate, Marker::PolyasmCompilerStaticClockCertificate),
    ]
    .into_iter()
    .find_map(|(name, marker)| tcx.is_diagnostic_item(name, def_id).then_some(marker))
}
