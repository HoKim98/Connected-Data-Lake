//! Short constant fills preserve every byte outside their exact extent.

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
                linear_bytes: 1024,
                stack_base: 512,
                stack_bytes: 512,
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
        panic!("no host call")
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        panic!("no external record")
    }
}

fn lowered(source: &str) -> Bodies {
    let bytes = LlvmFrontend::new(LlvmFrontendOptions {
        entry: String::new(),
        opt_level: 0,
        stub_unlowerable: false,
        ..Default::default()
    })
    .image(source.as_bytes())
    .unwrap();
    let bodies = Bodies::open(&bytes).unwrap();
    shape_ir(&bodies, &ShapeOptions::inert(), &mut Metrics::default()).unwrap()
}

fn source(
    width: u32,
    count: u64,
    fill: i32,
    library: bool,
    volatile: bool,
) -> String {
    let (declaration, call, result) = if library {
        (
            format!("declare ptr @memset(ptr, i32, i{width})"),
            format!(
                "%result = call ptr @memset(ptr %base, i32 {fill}, i{width} {count})"
            ),
            "%result",
        )
    } else {
        (
            format!(
                "declare void @llvm.memset.p0.i{width}(ptr, i8, i{width}, i1 immarg)"
            ),
            format!(
                "call void @llvm.memset.p0.i{width}(ptr align 1 %base, i8 {}, i{width} {count}, i1 {volatile})",
                fill as u8
            ),
            "%base",
        )
    };
    format!(
        "target datalayout = \"e-p:{width}:{width}-i64:64-n8:16:32:64-S128\"\n\
        {declaration}\ndefine i64 @fill(ptr %base) {{\n{call}\n\
        %answer = ptrtoint ptr {result} to i64\nret i64 %answer\n}}"
    )
}

#[test]
fn every_short_extent_fills_unaligned_words_and_tails_exactly() {
    for width in [32, 64] {
        for library in [false, true] {
            for fill in [0_i32, 1, 128, 255, 0x1234, -1] {
                for count in 0_u64..=64 {
                    let bodies =
                        lowered(&source(width, count, fill, library, false));
                    let body = bodies
                        .bodies()
                        .iter()
                        .find(|body| bodies.name(body) == b"fill")
                        .unwrap();
                    let steps = bodies.window(body);
                    assert!(
                        !steps
                            .iter()
                            .any(|step| step.opcode == Opcode::MemorySet)
                    );
                    if count == 64 {
                        assert_eq!(
                            steps
                                .iter()
                                .filter(|step| matches!(
                                    step.opcode,
                                    Opcode::XStore64LeO32
                                        | Opcode::XStore64LeO64
                                ))
                                .count(),
                            8
                        );
                    }
                    for base in (128_usize..136).chain([512 - count as usize]) {
                        let mut lent = Lent {
                            registers: [0xa5a5_a5a5_a5a5_a5a5;
                                REGISTER_SET_WIDTH],
                            memory: vec![0x6b; 1024],
                        };
                        lent.registers[0] = base as u64;
                        let mut expected = lent.memory.clone();
                        expected[base..base + count as usize].fill(fill as u8);
                        polytime_backend_interpret::run(
                            &bodies,
                            body.record,
                            &mut lent,
                            &InterpretOptions::default(),
                            &(),
                        )
                        .unwrap();
                        assert_eq!(
                            lent.registers[0], base as u64,
                            "width={width}, library={library}, count={count}"
                        );
                        assert_eq!(
                            lent.memory, expected,
                            "width={width}, library={library}, count={count}, fill={fill}, base={base}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn dynamic_large_and_volatile_fills_retain_the_memory_row() {
    for width in [32, 64] {
        for (count, library, volatile) in [
            (65, false, false),
            (65, true, false),
            (64, false, true),
            (u32::MAX as u64, false, false),
        ] {
            let bodies = lowered(&source(width, count, 0, library, volatile));
            let body = bodies
                .bodies()
                .iter()
                .find(|body| bodies.name(body) == b"fill")
                .unwrap();
            assert_eq!(
                bodies
                    .window(body)
                    .iter()
                    .filter(|step| step.opcode == Opcode::MemorySet)
                    .count(),
                1
            );
        }
        for (fill, count) in [("%byte", "64"), ("0", "%count")] {
            let source = format!(
                "target datalayout = \"e-p:{width}:{width}\"\n\
                declare void @llvm.memset.p0.i{width}(ptr, i8, i{width}, i1 immarg)\n\
                define void @fill(ptr %base, i8 %byte, i{width} %count) {{\n\
                call void @llvm.memset.p0.i{width}(ptr %base, i8 {fill}, i{width} {count}, i1 false)\nret void\n}}"
            );
            let bodies = lowered(&source);
            let body = bodies
                .bodies()
                .iter()
                .find(|body| bodies.name(body) == b"fill")
                .unwrap();
            assert_eq!(
                bodies
                    .window(body)
                    .iter()
                    .filter(|step| step.opcode == Opcode::MemorySet)
                    .count(),
                1
            );
        }
    }
}

#[test]
fn zero_length_accepts_null_and_preserves_the_return_pointer() {
    for width in [32, 64] {
        for library in [false, true] {
            let bodies = lowered(&source(width, 0, 0, library, false));
            let body = bodies
                .bodies()
                .iter()
                .find(|body| bodies.name(body) == b"fill")
                .unwrap();
            let mut lent = Lent {
                registers: [0; REGISTER_SET_WIDTH],
                memory: vec![0x93; 1024],
            };
            polytime_backend_interpret::run(
                &bodies,
                body.record,
                &mut lent,
                &InterpretOptions::default(),
                &(),
            )
            .unwrap();
            assert_eq!(lent.registers[0], 0);
            assert_eq!(lent.memory, vec![0x93; 1024]);
        }
    }
}
