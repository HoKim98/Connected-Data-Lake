#![allow(non_upper_case_globals)]
pub use rustc_span::sym::*;
use rustc_span::Symbol;

pub const NAMES: &[&str] = &[
    "custom",
    "getrandom_backend",
    "memory_compare",
    "memory_move",
    "memory_set",
    "packet_data_end",
    "packet_data_load16be_abs",
    "packet_data_load16be_ind",
    "packet_data_load32be_abs",
    "packet_data_load32be_ind",
    "packet_data_load8_abs",
    "packet_data_load8_ind",
    "packet_data_range",
    "packet_data_start",
    "packet_mac_load16be_abs",
    "packet_mac_load16be_ind",
    "packet_mac_load32be_abs",
    "packet_mac_load32be_ind",
    "packet_mac_load8_abs",
    "packet_mac_load8_ind",
    "packet_network_load16be_abs",
    "packet_network_load16be_ind",
    "packet_network_load32be_abs",
    "packet_network_load32be_ind",
    "packet_network_load8_abs",
    "packet_network_load8_ind",
    "polyasm",
    "polyasm_always",
    "polyasm_arch_aarch64",
    "polyasm_arch_cxl",
    "polyasm_arch_dpu",
    "polyasm_arch_ebpf",
    "polyasm_arch_fpga",
    "polyasm_arch_gpu",
    "polyasm_arch_host",
    "polyasm_arch_npu",
    "polyasm_arch_polyasm",
    "polyasm_arch_riscv64",
    "polyasm_arch_wasm32",
    "polyasm_arch_x86_64",
    "polyasm_arch_xdp",
    "polyasm_bind_static_clock",
    "polyasm_compiler_certificate",
    "polyasm_compiler_counterexample",
    "polyasm_compiler_static_clock_certificate",
    "polyasm_intrinsics",
    "polyasm_invoke_static_faster",
    "polyasm_invoke_static_faster_exact",
    "polyasm_invoke_static_faster_on",
    "polyasm_offload",
    "polyasm_request_offload",
    "polyasm_packet_context",
    "polyasm_packet_data_end_operands",
    "polyasm_packet_data_load16be_abs_operands",
    "polyasm_packet_data_load16be_ind_operands",
    "polyasm_packet_data_load32be_abs_operands",
    "polyasm_packet_data_load32be_ind_operands",
    "polyasm_packet_data_load8_abs_operands",
    "polyasm_packet_data_load8_ind_operands",
    "polyasm_packet_data_range_operands",
    "polyasm_packet_data_start_operands",
    "polyasm_packet_mac_load16be_abs_operands",
    "polyasm_packet_mac_load16be_ind_operands",
    "polyasm_packet_mac_load32be_abs_operands",
    "polyasm_packet_mac_load32be_ind_operands",
    "polyasm_packet_mac_load8_abs_operands",
    "polyasm_packet_mac_load8_ind_operands",
    "polyasm_packet_network_load16be_abs_operands",
    "polyasm_packet_network_load16be_ind_operands",
    "polyasm_packet_network_load32be_abs_operands",
    "polyasm_packet_network_load32be_ind_operands",
    "polyasm_packet_network_load8_abs_operands",
    "polyasm_packet_network_load8_ind_operands",
    "polyasm_packet_window",
    "polyasm_property_accelerator",
    "polyasm_property_cuda",
    "polyasm_property_dpa",
    "polyasm_property_ebpf",
    "polyasm_property_linux_safe",
    "polyasm_property_llvm_bridge",
    "polyasm_property_native",
    "polyasm_property_p4",
    "polyasm_property_ptx",
    "polyasm_property_rust",
    "polyasm_property_static_clock",
    "polyasm_property_static_memory",
    "polyasm_property_static_memory_upper",
    "polyasm_property_verilog",
    "polyasm_property_wasm",
    "polyasm_property_xdp",
    "polyasm_require_always",
    "polyasm_require_not_always",
    "polyasm_require_statement",
    "polyasm_static_callable",
    "ptr_read_volatile",
    "simd_load_unaligned",
    "simd_shl_scalar",
    "simd_shr_scalar",
    "simd_store_unaligned",
    "simd_swizzle_dyn",
];

pub const custom: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 0);
pub const getrandom_backend: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 1);
pub const memory_compare: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 2);
pub const memory_move: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 3);
pub const memory_set: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 4);
pub const packet_data_end: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 5);
pub const packet_data_load16be_abs: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 6);
pub const packet_data_load16be_ind: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 7);
pub const packet_data_load32be_abs: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 8);
pub const packet_data_load32be_ind: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 9);
pub const packet_data_load8_abs: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 10);
pub const packet_data_load8_ind: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 11);
pub const packet_data_range: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 12);
pub const packet_data_start: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 13);
pub const packet_mac_load16be_abs: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 14);
pub const packet_mac_load16be_ind: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 15);
pub const packet_mac_load32be_abs: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 16);
pub const packet_mac_load32be_ind: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 17);
pub const packet_mac_load8_abs: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 18);
pub const packet_mac_load8_ind: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 19);
pub const packet_network_load16be_abs: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 20);
pub const packet_network_load16be_ind: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 21);
pub const packet_network_load32be_abs: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 22);
pub const packet_network_load32be_ind: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 23);
pub const packet_network_load8_abs: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 24);
pub const packet_network_load8_ind: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 25);
pub const polyasm: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 26);
pub const polyasm_always: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 27);
pub const polyasm_arch_aarch64: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 28);
pub const polyasm_arch_cxl: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 29);
pub const polyasm_arch_dpu: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 30);
pub const polyasm_arch_ebpf: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 31);
pub const polyasm_arch_fpga: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 32);
pub const polyasm_arch_gpu: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 33);
pub const polyasm_arch_host: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 34);
pub const polyasm_arch_npu: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 35);
pub const polyasm_arch_polyasm: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 36);
pub const polyasm_arch_riscv64: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 37);
pub const polyasm_arch_wasm32: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 38);
pub const polyasm_arch_x86_64: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 39);
pub const polyasm_arch_xdp: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 40);
pub const polyasm_bind_static_clock: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 41);
pub const polyasm_compiler_certificate: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 42);
pub const polyasm_compiler_counterexample: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 43);
pub const polyasm_compiler_static_clock_certificate: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 44);
pub const polyasm_intrinsics: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 45);
pub const polyasm_invoke_static_faster: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 46);
pub const polyasm_invoke_static_faster_exact: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 47);
pub const polyasm_invoke_static_faster_on: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 48);
pub const polyasm_offload: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 49);
pub const polyasm_request_offload: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 50);
pub const polyasm_packet_context: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 51);
pub const polyasm_packet_data_end_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 52);
pub const polyasm_packet_data_load16be_abs_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 53);
pub const polyasm_packet_data_load16be_ind_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 54);
pub const polyasm_packet_data_load32be_abs_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 55);
pub const polyasm_packet_data_load32be_ind_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 56);
pub const polyasm_packet_data_load8_abs_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 57);
pub const polyasm_packet_data_load8_ind_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 58);
pub const polyasm_packet_data_range_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 59);
pub const polyasm_packet_data_start_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 60);
pub const polyasm_packet_mac_load16be_abs_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 61);
pub const polyasm_packet_mac_load16be_ind_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 62);
pub const polyasm_packet_mac_load32be_abs_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 63);
pub const polyasm_packet_mac_load32be_ind_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 64);
pub const polyasm_packet_mac_load8_abs_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 65);
pub const polyasm_packet_mac_load8_ind_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 66);
pub const polyasm_packet_network_load16be_abs_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 67);
pub const polyasm_packet_network_load16be_ind_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 68);
pub const polyasm_packet_network_load32be_abs_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 69);
pub const polyasm_packet_network_load32be_ind_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 70);
pub const polyasm_packet_network_load8_abs_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 71);
pub const polyasm_packet_network_load8_ind_operands: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 72);
pub const polyasm_packet_window: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 73);
pub const polyasm_property_accelerator: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 74);
pub const polyasm_property_cuda: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 75);
pub const polyasm_property_dpa: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 76);
pub const polyasm_property_ebpf: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 77);
pub const polyasm_property_linux_safe: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 78);
pub const polyasm_property_llvm_bridge: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 79);
pub const polyasm_property_native: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 80);
pub const polyasm_property_p4: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 81);
pub const polyasm_property_ptx: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 82);
pub const polyasm_property_rust: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 83);
pub const polyasm_property_static_clock: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 84);
pub const polyasm_property_static_memory: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 85);
pub const polyasm_property_static_memory_upper: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 86);
pub const polyasm_property_verilog: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 87);
pub const polyasm_property_wasm: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 88);
pub const polyasm_property_xdp: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 89);
pub const polyasm_require_always: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 90);
pub const polyasm_require_not_always: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 91);
pub const polyasm_require_statement: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 92);
pub const polyasm_static_callable: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 93);
pub const ptr_read_volatile: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 94);
pub const simd_load_unaligned: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 95);
pub const simd_shl_scalar: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 96);
pub const simd_shr_scalar: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 97);
pub const simd_store_unaligned: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 98);
pub const simd_swizzle_dyn: Symbol = Symbol::new(rustc_span::symbol::PREDEFINED_SYMBOLS_COUNT + 99);
