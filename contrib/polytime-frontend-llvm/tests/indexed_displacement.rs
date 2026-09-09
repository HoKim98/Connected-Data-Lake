//! Disjoint indices fold into displacements without changing values or
//! lifetimes.

#![feature(const_trait_impl)]

use polyasm_format::executable::{Opcode, REGISTER_SET_WIDTH};
use polytime_backend_interpret::{Calling, Environment, InterpretOptions};
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    environment::Ranged,
};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

const STACK: u64 = 8192;
const PAGE: usize = 4096;

struct Lent {
    integers: [u64; REGISTER_SET_WIDTH],
    floats: [u64; REGISTER_SET_WIDTH],
    stack: [u8; PAGE],
    regions: Vec<(u64, Vec<u8>)>,
    accessed: Vec<u64>,
}

impl Lent {
    fn new(regions: Vec<(u64, Vec<u8>)>) -> Self {
        Self {
            integers: [0xa5a5_7171_8899_aabb; REGISTER_SET_WIDTH],
            floats: [u64::MAX; REGISTER_SET_WIDTH],
            stack: [0; PAGE],
            regions,
            accessed: Vec::new(),
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: u64::MAX,
                stack_base: STACK,
                stack_bytes: PAGE as u64,
                max_access_bytes: 8,
                read_only_bytes: 0,
            },
            ..Default::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.stack
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.integers
    }

    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        if (STACK..STACK + PAGE as u64).contains(&ranged.at) {
            let at = (ranged.at - STACK) as usize;
            return self.stack.get(at..at.checked_add(ranged.len)?);
        }
        self.accessed.push(ranged.at);
        self.regions.iter().find_map(|(base, bytes)| {
            let at = usize::try_from(ranged.at.checked_sub(*base)?).ok()?;
            bytes.get(at..at.checked_add(ranged.len)?)
        })
    }

    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        let at = usize::try_from(ranged.at.checked_sub(STACK)?).ok()?;
        self.stack.get_mut(at..at.checked_add(ranged.len)?)
    }

    fn call(&mut self, _: Calling<'_>) -> Result<usize> {
        panic!("no host call")
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        panic!("no external entry")
    }
}

fn lower(source: &str, registers: u8) -> Bodies {
    let bytes = LlvmFrontend::new(LlvmFrontendOptions {
        entry: String::new(),
        opt_level: 0,
        registers,
        stub_unlowerable: false,
        ..Default::default()
    })
    .image(source.as_bytes())
    .expect("the original indexed fixture lowers");
    let opened = Bodies::open(&bytes).unwrap();
    shape_ir(&opened, &ShapeOptions::inert(), &mut Metrics::default()).unwrap()
}

fn indexed(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::XLoad16LeU32X32
            | Opcode::XLoad32LeX32
            | Opcode::XLoad64LeX32
            | Opcode::XLoad16LeU32X64
            | Opcode::XLoad32LeX64
            | Opcode::XLoad64LeX64
    )
}

fn pair_source(
    pointer: u32,
    index: u32,
    pointer_index: u32,
    stride: u32,
    constant: u64,
    disjoint: bool,
    keep: bool,
    floating: bool,
) -> String {
    let width = stride * 8;
    let ty = if floating {
        if width == 32 {
            "float".into()
        } else {
            "double".into()
        }
    } else {
        format!("i{width}")
    };
    let mut conversion = String::new();
    for name in ["first", "second"] {
        let value = if floating {
            conversion +=
                &format!("%{name}.bits = bitcast {ty} %{name} to i{width}\n");
            format!("%{name}.bits")
        } else {
            format!("%{name}")
        };
        if width < 64 {
            conversion +=
                &format!("%{name}.wide = zext i{width} {value} to i64\n");
        }
    }
    let value = |name| {
        if width < 64 {
            format!("%{name}.wide")
        } else if floating {
            format!("%{name}.bits")
        } else {
            format!("%{name}")
        }
    };
    let tail = if keep {
        let cast = if index < 64 {
            format!("%wide.index = zext i{index} %offset to i64\n")
        } else {
            String::new()
        };
        let index_value = if index < 64 { "%wide.index" } else { "%offset" };
        format!("{cast}%answer = xor i64 %sum, {index_value}\nret i64 %answer")
    } else {
        "ret i64 %sum".into()
    };
    format!(
        r#"target datalayout = "e-p:{pointer}:{pointer}:{pointer}:{pointer_index}-i64:64-n32:64-S128"
        define i64 @pair(ptr %base, ptr %beside, i{index} %index) {{
            %offset = or {flag} i{index} %index, {constant}
            %a = getelementptr inbounds nuw {ty}, ptr %base, i{index} %offset
            %first = load volatile {ty}, ptr %a, align 1
            %b = getelementptr inbounds nuw {ty}, ptr %beside, i{index} %offset
            %second = load volatile {ty}, ptr %b, align 1
            {conversion}
            %sum = xor i64 {first}, {second}
            {tail}
        }}"#,
        flag = if disjoint { "disjoint" } else { "" },
        first = value("first"),
        second = value("second")
    )
}

#[test]
fn shared_disjoint_indices_keep_exact_addresses_bits_and_other_readers() {
    let mut executions = 0;
    for width in [32, 64] {
        for stride in [2, 4, 8] {
            for constant in [1_u64, 3] {
                for keep in [false, true] {
                    for floating in [false, true]
                        .into_iter()
                        .filter(|floating| !floating || stride >= 4)
                    {
                        let source = pair_source(
                            width, width, width, stride, constant, true, keep,
                            floating,
                        );
                        let bodies = lower(&source, 32);
                        let body = bodies
                            .bodies()
                            .iter()
                            .find(|body| bodies.name(body) == b"pair")
                            .unwrap();
                        let steps = bodies.window(body);
                        let loads: Vec<_> = steps
                            .iter()
                            .filter(|step| indexed(step.opcode))
                            .collect();
                        assert_eq!(loads.len(), 2, "{source}\n{steps:?}");
                        assert!(
                            loads.iter().all(|step| step.immediate
                                == (constant * u64::from(stride)) as i64),
                            "{source}\n{steps:?}"
                        );
                        assert_eq!(
                            loads[0].regs[2], loads[1].regs[2],
                            "both loads reuse the original common index"
                        );
                        let or_rows = steps
                            .iter()
                            .filter(|step| {
                                format!("{:?}", step.opcode)
                                    .to_lowercase()
                                    .starts_with("xbor")
                            })
                            .count();
                        assert_eq!(
                            or_rows != 0,
                            keep,
                            "the original OR stays exactly when another reader needs its value: {source}\n{steps:?}"
                        );
                        for index in [0_u64, 4, 16, 60] {
                            for upper in [false, true] {
                                let offset =
                                    (index | constant) * u64::from(stride);
                                let limit = if width == 32 {
                                    u64::from(u32::MAX)
                                } else {
                                    u64::MAX
                                };
                                let base = if upper {
                                    limit - offset - u64::from(stride) - 16
                                } else {
                                    128
                                };
                                let beside = base - 32;
                                let first = 0x7ff0_0000_7f80_0042_u64;
                                let second = 0xfedc_ba98_8000_abcd_u64;
                                let mut lent = Lent::new(vec![
                                    (
                                        base + offset,
                                        first.to_le_bytes()[..stride as usize]
                                            .to_vec(),
                                    ),
                                    (
                                        beside + offset,
                                        second.to_le_bytes()[..stride as usize]
                                            .to_vec(),
                                    ),
                                ]);
                                let high = if width == 32 {
                                    0x4567_89ab_0000_0000
                                } else {
                                    0
                                };
                                lent.integers[0] = high | base;
                                lent.integers[1] = high | beside;
                                lent.integers[2] = high | index;
                                polytime_backend_interpret::run(
                                    &bodies,
                                    body.record,
                                    &mut lent,
                                    &InterpretOptions::default(),
                                    &(),
                                )
                                .unwrap();
                                let mask = u64::MAX >> (64 - stride * 8);
                                let expected = ((first ^ second) & mask)
                                    ^ if keep { index | constant } else { 0 };
                                assert_eq!(
                                    lent.integers[0], expected,
                                    "width={width},stride={stride},keep={keep},upper={upper},index={index},floating={floating}"
                                );
                                assert_eq!(
                                    lent.accessed,
                                    [base + offset, beside + offset]
                                );
                                executions += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(executions, 320);
}

#[test]
fn unsupported_or_shapes_keep_the_original_index_arithmetic() {
    for (pointer, index, pointer_index, constant, disjoint) in [
        (32, 32, 32, 1, false),
        (64, 64, 64, 1, false),
        (32, 16, 32, 1, true),
        (64, 64, 32, 1, true),
        (32, 32, 32, 1_u64 << 28, true),
        (64, 64, 64, 1_u64 << 28, true),
    ] {
        let source = pair_source(
            pointer,
            index,
            pointer_index,
            8,
            constant,
            disjoint,
            false,
            false,
        );
        let bodies = lower(&source, 32);
        let body = bodies
            .bodies()
            .iter()
            .find(|body| bodies.name(body) == b"pair")
            .unwrap();
        let steps = bodies.window(body);
        assert!(
            steps
                .iter()
                .filter(|step| indexed(step.opcode))
                .all(|step| step.immediate == 0),
            "{source}\n{steps:?}"
        );
        if index != pointer_index || pointer != pointer_index {
            assert!(
                !steps.iter().any(|step| indexed(step.opcode)),
                "the original width mismatch must remain unfused: {source}\n{steps:?}"
            );
        }
        for input in if disjoint { [0, 4] } else { [1, 3] } {
            let offset = (input | constant) * 8;
            let mut lent = Lent::new(vec![
                (128 + offset, 7_u64.to_le_bytes().to_vec()),
                (96 + offset, 35_u64.to_le_bytes().to_vec()),
            ]);
            lent.integers[..3].copy_from_slice(&[128, 96, input]);
            polytime_backend_interpret::run(
                &bodies,
                body.record,
                &mut lent,
                &InterpretOptions::default(),
                &(),
            )
            .unwrap();
            assert_eq!(lent.integers[0], 7 ^ 35, "{source},input={input}");
            assert_eq!(lent.accessed, [128 + offset, 96 + offset]);
        }
    }
}

#[test]
fn increment_before_a_folded_load_keeps_the_original_loop_index_alive() {
    let source = r#"target datalayout = "e-p:32:32-i64:64-n32:64-S128"
        define i64 @sum(ptr %base, i32 %length) noinline optnone {
        entry:
            %bound = and i32 %length, -4
            %main = icmp ne i32 %bound, 0
            br i1 %main, label %loop, label %tail.entry
        loop:
            %i = phi i32 [0, %entry], [%next, %loop]
            %carry = phi i64 [0, %entry], [%s3, %loop]
            %p0 = getelementptr inbounds nuw i64, ptr %base, i32 %i
            %v0 = load volatile i64, ptr %p0, align 1
            %s0 = add i64 %carry, %v0
            %o1 = or disjoint i32 %i, 1
            %p1 = getelementptr inbounds nuw i64, ptr %base, i32 %o1
            %v1 = load volatile i64, ptr %p1, align 1
            %s1 = add i64 %s0, %v1
            %o2 = or disjoint i32 %i, 2
            %p2 = getelementptr inbounds nuw i64, ptr %base, i32 %o2
            %v2 = load volatile i64, ptr %p2, align 1
            %s2 = add i64 %s1, %v2
            %o3 = or disjoint i32 %i, 3
            %next = add nuw i32 %i, 4
            %p3 = getelementptr inbounds nuw i64, ptr %base, i32 %o3
            %v3 = load volatile i64, ptr %p3, align 1
            %s3 = add i64 %s2, %v3
            %again = icmp ne i32 %next, %bound
            br i1 %again, label %loop, label %tail.entry
        tail.entry:
            %start = phi i32 [0, %entry], [%next, %loop]
            %total = phi i64 [0, %entry], [%s3, %loop]
            %has.tail = icmp ult i32 %start, %length
            br i1 %has.tail, label %tail, label %exit
        tail:
            %j = phi i32 [%start, %tail.entry], [%following, %tail]
            %left = phi i64 [%total, %tail.entry], [%sum, %tail]
            %pointer = getelementptr inbounds nuw i64, ptr %base, i32 %j
            %value = load volatile i64, ptr %pointer, align 1
            %sum = add i64 %left, %value
            %following = add nuw i32 %j, 1
            %more = icmp ult i32 %following, %length
            br i1 %more, label %tail, label %exit
        exit:
            %answer = phi i64 [%total, %tail.entry], [%sum, %tail]
            ret i64 %answer
        }"#;
    for registers in [19, 24, 32] {
        let bodies = lower(source, registers);
        let body = bodies
            .bodies()
            .iter()
            .find(|body| bodies.name(body) == b"sum")
            .unwrap();
        let displacements: Vec<_> = bodies
            .window(body)
            .iter()
            .filter(|step| indexed(step.opcode) && step.immediate != 0)
            .map(|step| step.immediate)
            .collect();
        assert_eq!(
            displacements,
            [8, 16, 24],
            "registers={registers}: {:?}",
            bodies.window(body)
        );
        for length in 0..=37 {
            let values: Vec<u64> = (0..40)
                .map(|i| {
                    0xfedc_ba98_7654_3210_u64
                        .wrapping_add(i * 0x0101_0101_0101_0101)
                })
                .collect();
            let bytes: Vec<_> = values
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect();
            let mut lent = Lent::new(vec![(128, bytes)]);
            lent.integers[..2].copy_from_slice(&[128, length]);
            polytime_backend_interpret::run(
                &bodies,
                body.record,
                &mut lent,
                &InterpretOptions::default(),
                &(),
            )
            .unwrap();
            let expected = values[..length as usize]
                .iter()
                .fold(0_u64, |sum, value| sum.wrapping_add(*value));
            assert_eq!(
                lent.integers[0], expected,
                "registers={registers}, length={length}"
            );
            assert_eq!(
                lent.accessed,
                (0..length).map(|i| 128 + 8 * i).collect::<Vec<_>>(),
                "all elements and tails are read once in order"
            );
        }
    }
}
