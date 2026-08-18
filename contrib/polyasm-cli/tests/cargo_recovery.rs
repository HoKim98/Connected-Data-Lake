#[path = "cargo_recovery/actual_target.rs"]
mod actual_target;
#[path = "cargo_recovery/endian_diagnostics.rs"]
mod endian_diagnostics;
#[path = "cargo_recovery/entry_linking.rs"]
mod entry_linking;
#[path = "cargo_recovery/mixed_artifact.rs"]
mod mixed_artifact;
#[path = "cargo_recovery/test_support.rs"]
mod test_support;

macro_rules! root_tests {
    ($module:ident: $($name:ident),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                $module::$name();
            }
        )+
    };
}

root_tests! {
    actual_target:
    vendored_rust_toolchain_builds_one_mixed_module_and_runs_it_once,
    actual_target_preserves_exact_bom_crlf_and_erases_release_source,
    actual_target_recovers_multiple_debug_sources_as_one_executable_rust_file,
    actual_release_fallback_recovers_and_executes_the_exact_poly_artifact,
    actual_release_mixed_entry_plans_every_lane_and_runs_once,
    actual_release_raw_pointer_executes_on_both_ebpf_lanes_without_fallback,
    current_static_selection_erases_the_marker_and_unselected_edges,
    release_retains_private_evidence_roots_and_prunes_unused_private_code,
    release_preserves_cross_crate_generic_evidence_call_boundary,
}

root_tests! {
    entry_linking:
    final_entry_is_owned_only_by_the_root_crate,
    polyasm_target_keeps_allocator_shim_out_of_mixed_rlib_dependencies,
    a_nested_polyasm_entry_cannot_replace_the_crate_root_entry,
    a_track_caller_reify_shim_cannot_replace_the_crate_root_entry,
    identical_no_mangle_strong_functions_are_rejected_across_crates,
    identical_no_mangle_strong_data_are_rejected_across_crates,
    polyasm_build_scripts_observe_real_target_identity,
    host_proc_macro_expands_for_a_polyasm_no_std_consumer,
}

root_tests! {
    endian_diagnostics:
    target_json_cannot_claim_polyasm_abi,
    polyasm_target_accepts_explicit_byte_orders,
    polyasm_target_accepts_core_native_endian_internals,
    polyasm_target_accepts_ordinary_raw_pointers,
    polyasm_target_accepts_endian_neutral_byte_storage_casts,
    polyasm_target_rejects_every_native_or_unspecified_byte_conversion,
    polyasm_target_rejects_native_endian_even_when_lints_are_capped,
    polyasm_target_rejects_forged_builtin_cfgs,
    polyasm_final_images_reject_dynamic_dependency_preference,
    polyasm_target_rejects_non_cranelift_codegen_backends,
    staged_api_cannot_bypass_polyasm_endian_rule,
    linked_rustc_preserves_vt_color_for_polyasm_target_diagnostics,
    polyasm_target_rejects_native_endian_in_dependencies,
    polyasm_target_rejects_unspecified_byte_casts_in_dependencies,
    polyasm_target_reports_dedicated_always_diagnostic,
    polyasm_target_reports_unsound_negative_always_diagnostic,
    polyasm_target_reports_dedicated_inconclusive_always_diagnostics,
}
