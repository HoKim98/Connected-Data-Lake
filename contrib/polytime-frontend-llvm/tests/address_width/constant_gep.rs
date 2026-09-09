use super::*;

fn lower(source: &str, fold: bool) -> Bodies {
    let bytes = LlvmFrontend::new(LlvmFrontendOptions {
        entry: String::new(),
        opt_level: 0,
        fold_addresses: fold,
        stub_unlowerable: false,
        ..Default::default()
    })
    .image(source.as_bytes())
    .unwrap();
    let original = Bodies::open(&bytes).unwrap();
    shape_ir(&original, &ShapeOptions::inert(), &mut Metrics::default())
        .unwrap()
}

fn lent() -> Lent {
    Lent {
        registers: [0xa5a5_a5a5_7171_7171; executable::REGISTER_SET_WIDTH],
        floats: [0x7ff8_dead_beef_cafe; executable::REGISTER_SET_WIDTH],
        low: [0; PAGE],
        high: [0; PAGE],
        stack: [0; PAGE],
        accessed: Vec::new(),
    }
}

#[test]
fn typed_load_readers_fold_constant_addresses_and_keep_exact_bits() {
    let mut executions = 0;
    for pointer in [32, 64] {
        for (ty, width, floating) in [
            ("i8", 8, false),
            ("i16", 16, false),
            ("i32", 32, false),
            ("i64", 64, false),
            ("ptr", pointer, false),
            ("float", 32, true),
            ("double", 64, true),
        ] {
            for (first, second) in [(0, 7), (10, -3), (-10, 3)] {
                let conversion = if floating {
                    format!("%bits = bitcast {ty} %value to i{width}")
                } else if ty == "ptr" {
                    format!("%bits = ptrtoint ptr %value to i{width}")
                } else {
                    format!("%bits = or i{width} %value, 0")
                };
                let returned = if width < 64 {
                    format!("%wide = zext i{width} %bits to i64\nret i64 %wide")
                } else {
                    "ret i64 %bits".into()
                };
                let source = format!(
                    "target datalayout = \"e-p:{pointer}:{pointer}-i64:64-n32:64-S128\"\n\
                    define i64 @constant(ptr %base) {{\n\
                    %first = getelementptr inbounds i8, ptr %base, i32 {first}\n\
                    %second = getelementptr inbounds i8, ptr %first, i32 {second}\n\
                    %value = load volatile {ty}, ptr %second, align 1\n\
                    {conversion}\n{returned}\n}}"
                );
                for fold in [false, true] {
                    let bodies = lower(&source, fold);
                    let body = bodies
                        .bodies()
                        .iter()
                        .find(|body| bodies.name(body) == b"constant")
                        .unwrap();
                    let loads: Vec<_> = bodies
                        .window(body)
                        .iter()
                        .filter(|step| access(step.opcode).is_some())
                        .collect();
                    assert_eq!(loads.len(), 1, "{source}");
                    assert_eq!(
                        loads[0].immediate,
                        if fold { first + second } else { 0 },
                        "{source}"
                    );
                    for input in [
                        0_u64,
                        u64::MAX,
                        0x8000_0000_0000_0000,
                        0x7ff0_0000_7f80_0042,
                    ] {
                        let mut lent = lent();
                        // Existing nonindexed floating rows use 32-bit
                        // addresses. Integer and pointer rows also exercise
                        // the high half of a true 64-bit address here.
                        let high = pointer == 64 && !floating;
                        let base = if high { HIGH + 128 } else { 128 };
                        let at = (128_i64 + first + second) as usize;
                        let memory =
                            if high { &mut lent.high } else { &mut lent.low };
                        memory[at..at + width / 8]
                            .copy_from_slice(&input.to_le_bytes()[..width / 8]);
                        lent.registers[0] =
                            if pointer == 32 { HIGH | base } else { base };
                        polytime_backend_interpret::run(
                            &bodies,
                            body.record,
                            &mut lent,
                            &InterpretOptions::default(),
                            &(),
                        )
                        .unwrap();
                        assert_eq!(
                            lent.registers[0],
                            input & (u64::MAX >> (64 - width)),
                            "{source}, fold={fold}, input={input:x}"
                        );
                        assert_eq!(
                            lent.accessed,
                            [if high { HIGH } else { 0 } + at as u64]
                        );
                        executions += 1;
                    }
                }
            }
        }
    }
    assert_eq!(executions, 336);
}

#[test]
fn moving_children_and_observable_pointer_values_keep_parent_offsets() {
    for width in [32, 64] {
        for keep in [false, true] {
            let extra = if keep {
                "%raw = ptrtoint ptr %first to i64\n%answer = xor i64 %wide, %raw\nret i64 %answer"
            } else {
                "ret i64 %wide"
            };
            let source = format!(
                "target datalayout = \"e-p:{width}:{width}-i64:64-n32:64-S128\"\n\
                 define i64 @constant(ptr %base, i32 %index) {{\n\
                 %first = getelementptr inbounds i8, ptr %base, i32 100\n\
                 %second = getelementptr inbounds i8, ptr %first, i32 %index\n\
                 %value = load volatile i32, ptr %second, align 1\n\
                 %wide = zext i32 %value to i64\n{extra}\n}}"
            );
            let bodies = lower(&source, true);
            let body = bodies
                .bodies()
                .iter()
                .find(|body| bodies.name(body) == b"constant")
                .unwrap();
            for base in [0, 1, 64] {
                for index in [-100_i32, -99, -50, -1, 0, 1, 100] {
                    let mut lent = lent();
                    let at = (base + 100 + i64::from(index)) as usize;
                    let value = 0xdead_beef_u32 ^ index as u32;
                    lent.low[at..at + 4].copy_from_slice(&value.to_le_bytes());
                    lent.registers[..2]
                        .copy_from_slice(&[base as u64, index as i64 as u64]);
                    polytime_backend_interpret::run(
                        &bodies,
                        body.record,
                        &mut lent,
                        &InterpretOptions::default(),
                        &(),
                    )
                    .unwrap();
                    assert_eq!(
                        lent.registers[0],
                        u64::from(value)
                            ^ if keep { base as u64 + 100 } else { 0 },
                        "width={width},keep={keep},base={base},index={index}"
                    );
                    assert_eq!(lent.accessed, [at as u64]);
                }
            }
        }
    }
}

#[test]
fn plain_geps_and_narrow_pointer_indices_keep_their_original_arithmetic() {
    for (width, index_width, flags, base, offset, at) in [
        (32, 32, "", 0xffff_fffc_u64, 8, 4),
        (32, 32, "", 4, -8, 0xffff_fffc),
        (64, 32, "inbounds", HIGH + 64, 4, HIGH + 68),
    ] {
        let source = format!(
            "target datalayout = \"e-p:{width}:{width}:{width}:{index_width}-i64:64-n32:64-S128\"\n\
             define i64 @constant(ptr %base) {{\n\
             %at = getelementptr {flags} i8, ptr %base, i32 {offset}\n\
             %value = load volatile i8, ptr %at, align 1\n%wide = zext i8 %value to i64\nret i64 %wide\n}}"
        );
        let bodies = lower(&source, true);
        let body = bodies
            .bodies()
            .iter()
            .find(|body| bodies.name(body) == b"constant")
            .unwrap();
        assert!(
            bodies
                .window(body)
                .iter()
                .filter(|step| access(step.opcode).is_some())
                .all(|step| step.immediate == 0),
            "{source}"
        );
        if at == 0xffff_fffc {
            // Shape rejects an underflowing fold; this harness owns only
            // the low and HIGH pages, so there is no window at u32::MAX.
            continue;
        }
        let mut lent = lent();
        if at >= HIGH {
            lent.high[(at - HIGH) as usize] = 73;
        } else {
            lent.low[at as usize] = 73;
        }
        lent.registers[0] = base;
        polytime_backend_interpret::run(
            &bodies,
            body.record,
            &mut lent,
            &InterpretOptions::default(),
            &(),
        )
        .unwrap();
        assert_eq!(lent.registers[0], 73);
        assert_eq!(lent.accessed, [at]);
    }
}
