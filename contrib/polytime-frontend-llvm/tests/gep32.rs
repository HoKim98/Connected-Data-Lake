//! A 32-bit GEP preserves LLVM's modular pointer-index arithmetic.

#![feature(const_trait_impl)]

use polyasm_format::executable::{Opcode, REGISTER_SET_WIDTH};
use polytime_backend_interpret::{Calling, Environment, InterpretOptions};
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

struct Lent {
    registers: [u64; REGISTER_SET_WIDTH],
    memory: Vec<u8>,
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: 8192,
                stack_base: 4096,
                stack_bytes: 4096,
                max_access_bytes: 8,
                read_only_bytes: 0,
            },
            ..Default::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn call(&mut self, _: Calling<'_>) -> Result<usize> {
        panic!("no external call")
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        panic!("the interpreter owns calls")
    }
}

fn lower(source: &str, level: u8) -> Bodies {
    let image = LlvmFrontend::new(LlvmFrontendOptions {
        entry: String::new(),
        opt_level: level,
        stub_unlowerable: false,
        ..Default::default()
    })
    .image(source.as_bytes())
    .expect("GEP fixture lowers");
    Bodies::open(&image).expect("canonical image opens")
}

fn execute(bodies: &Bodies, args: &[u64]) -> Lent {
    let body = bodies
        .bodies()
        .iter()
        .find(|body| bodies.name(body) == b"compute")
        .unwrap();
    let mut lent = Lent {
        registers: [0xa5a5_a5a5_a5a5_a5a5; REGISTER_SET_WIDTH],
        memory: vec![0xa5; 8192],
    };
    lent.registers[..args.len()].copy_from_slice(args);
    polytime_backend_interpret::run(
        bodies,
        body.record,
        &mut lent,
        &InterpretOptions::default(),
        &(),
    )
    .expect("GEP fixture runs");
    lent
}

const PREFIX: &str = "target datalayout = \"e-p:32:32-i64:64-n32-S128\"\ntarget triple = \"wasm32-unknown-unknown\"\n";

#[test]
fn moving_indices_scale_and_add_modulo_the_pointer_index_width() {
    let bases = [0, 1, 64, 0x7fff_fff0, 0xffff_fff0, 0x1234_5678_0000_0040];
    let indices = [
        0,
        1,
        127,
        128,
        255,
        0x7fff,
        0x8000,
        0xffff,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        u64::MAX,
        0x1234_5678_0000_0001,
    ];
    for level in [0, 3] {
        for bits in [8, 16, 32, 64] {
            for stride in [
                1_u64,
                2,
                4,
                8,
                12,
                0x8000_0000,
                0x1_0000_0000,
                0x1_0000_0001,
            ] {
                let index = if bits == 64 {
                    "%index = add i64 %input, 0".to_owned()
                } else {
                    format!("%index = trunc i64 %input to i{bits}")
                };
                let source = format!(
                    "{PREFIX}\ndefine i64 @compute(i64 %basebits, i64 %input) {{\n\
                    %base = inttoptr i64 %basebits to ptr\n{index}\n\
                    %at = getelementptr [{stride} x i8], ptr %base, i{bits} %index\n\
                    %raw = ptrtoint ptr %at to i32\n%answer = zext i32 %raw to i64\nret i64 %answer\n}}"
                );
                let original = lower(&source, level);
                for options in [ShapeOptions::inert(), ShapeOptions::default()]
                {
                    let bodies =
                        shape_ir(&original, &options, &mut Metrics::default())
                            .unwrap();
                    for base in bases {
                        for index in indices {
                            let index32 = match bits {
                                8 => index as i8 as i32 as u32,
                                16 => index as i16 as i32 as u32,
                                _ => index as u32,
                            };
                            let expected = (base as u32).wrapping_add(
                                index32.wrapping_mul(stride as u32),
                            );
                            assert_eq!(
                                execute(&bodies, &[base, index]).registers[0],
                                u64::from(expected),
                                "level={level}, bits={bits}, stride={stride}, base={base:x}, index={index:x}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn constant_products_and_struct_offsets_keep_wrapping_low_bits() {
    for level in [0, 3] {
        for index in [0_i64, 1, -1, i64::MAX, i64::MIN] {
            // The packed structure is eleven bytes; field2 begins at5 and
            // its last selected i16 begins at7. Huge first-index products
            // exceed i64 and must retain their low bits instead of saturating.
            let source = format!(
                "{PREFIX}\n%S = type <{{ i8, i32, [3 x i16] }}>\n\
                define i64 @compute(i64 %basebits) {{\n%base = inttoptr i64 %basebits to ptr\n\
                %at = getelementptr %S, ptr %base, i64 {index}, i32 2, i32 1\n\
                %raw = ptrtoint ptr %at to i32\n%answer = zext i32 %raw to i64\nret i64 %answer\n}}"
            );
            let original = lower(&source, level);
            for options in [ShapeOptions::inert(), ShapeOptions::default()] {
                let bodies =
                    shape_ir(&original, &options, &mut Metrics::default())
                        .unwrap();
                for base in [0_u64, 64, 0xffff_fffc, 0x1234_5678_0000_0040] {
                    let expected = (base as u32)
                        .wrapping_add((index as u32).wrapping_mul(11))
                        .wrapping_add(7);
                    assert_eq!(
                        execute(&bodies, &[base]).registers[0],
                        u64::from(expected),
                        "level={level}, index={index}, base={base:x}"
                    );
                }
            }
        }
    }
}

#[test]
fn shared_indices_stores_and_pointer_values_keep_their_identity() {
    for level in [0, 3] {
        for folded_offset in [false, true] {
            let gep = if folded_offset {
                "getelementptr [4 x i32], ptr %base, i32 %index, i32 2"
            } else {
                "getelementptr i32, ptr %base, i32 %index"
            };
            let source = format!(
                "{PREFIX}\ndefine i64 @compute(ptr %base, i32 %index, ptr %slot, i32 %value) {{\n\
                %at = {gep}\nstore volatile i32 %value, ptr %at, align 1\n\
                store volatile ptr %at, ptr %slot, align 4\n%cached = load volatile ptr, ptr %slot, align 4\n\
                %other = getelementptr i8, ptr %base, i32 %index\n%raw = ptrtoint ptr %other to i32\n\
                %same = icmp eq ptr %cached, %at\n%loaded = load volatile i32, ptr %cached, align 1\n\
                %mixed = xor i32 %loaded, %index\n%combined = xor i32 %mixed, %raw\n\
                %valid = select i1 %same, i32 %combined, i32 0\n%answer = zext i32 %valid to i64\nret i64 %answer\n}}"
            );
            let original = lower(&source, level);
            for options in [ShapeOptions::inert(), ShapeOptions::default()] {
                let bodies =
                    shape_ir(&original, &options, &mut Metrics::default())
                        .unwrap();
                for index in [-8_i32, -1, 0, 1, 8] {
                    for value in [0_u32, 0x8000_0000, 0xdead_beef, u32::MAX] {
                        let base = 256_u32;
                        let address = base
                            .wrapping_add((index as u32).wrapping_mul(
                                if folded_offset { 16 } else { 4 },
                            ))
                            .wrapping_add(if folded_offset { 8 } else { 0 });
                        let other = base.wrapping_add(index as u32);
                        let result = execute(
                            &bodies,
                            &[
                                u64::from(base),
                                index as i64 as u64,
                                1024,
                                u64::from(value),
                            ],
                        );
                        assert_eq!(
                            result.registers[0],
                            u64::from(value ^ index as u32 ^ other)
                        );
                        let mut expected = vec![0xa5_u8; 4096];
                        expected[address as usize..address as usize + 4]
                            .copy_from_slice(&value.to_le_bytes());
                        expected[1024..1028]
                            .copy_from_slice(&address.to_le_bytes());
                        assert_eq!(
                            result.memory[..4096],
                            expected,
                            "level={level}, folded_offset={folded_offset}, index={index}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn address_and_index_layout_widths_both_gate_the_narrow_path() {
    for (layout, pointer, narrow) in [
        (
            "e-p:64:64-p1:32:32-i64:64-n32:64-S128",
            "ptr addrspace(1)",
            true,
        ),
        ("e-p:64:64-i64:64-n32:64-S128", "ptr", false),
        ("e-p:64:64:64:32-i64:64-n32:64-S128", "ptr", false),
        ("e-p:32:32:32:16-i64:64-n32-S128", "ptr", false),
    ] {
        let source = format!(
            "target datalayout = \"{layout}\"\ntarget triple = \"wasm64-unknown-unknown\"\n\
            define i64 @compute({pointer} %base, i32 %index) {{\n\
            %at = getelementptr i8, {pointer} %base, i32 %index\n%raw = ptrtoint {pointer} %at to i64\nret i64 %raw\n}}"
        );
        let original = lower(&source, 0);
        let bodies = shape_ir(
            &original,
            &ShapeOptions::inert(),
            &mut Metrics::default(),
        )
        .unwrap();
        let body = bodies
            .bodies()
            .iter()
            .find(|body| bodies.name(body) == b"compute")
            .unwrap();
        assert_eq!(
            bodies
                .window(body)
                .iter()
                .any(|step| step.opcode == Opcode::Xadd32),
            narrow,
            "layout={layout}, pointer={pointer}"
        );
        let base = if pointer.contains("addrspace") || layout.contains("p:32") {
            64
        } else {
            0x1234_5678_0000_0040
        };
        assert_eq!(execute(&bodies, &[base, 3]).registers[0], base + 3);
    }
}
