use super::*;

#[test]
fn floating_constants_keep_their_original_payload_bits() {
    for (ty, width, patterns) in [
        (
            "float",
            32,
            [0, 0x8000_0000, 0x7f80_0000, 0x7fc0_beef, 0xff80_beef],
        ),
        (
            "double",
            64,
            [
                0,
                0x8000_0000_0000_0000,
                0x7ff0_0000_0000_0000,
                0x7ff8_dead_beef_cafe,
                0xfff0_dead_beef_cafe,
            ],
        ),
    ] {
        for pattern in patterns {
            let source = format!(
                "define {ty} @floating_constant() {{ ret {ty} bitcast (i{width} {pattern} to {ty}) }}\n"
            );
            let bytes = LlvmFrontend::new(LlvmFrontendOptions {
                entry: String::new(),
                opt_level: 0,
                stub_unlowerable: false,
                ..Default::default()
            })
            .image(source.as_bytes())
            .unwrap();
            let bodies = Bodies::open(&bytes).unwrap();
            let shaped = shape_ir(
                &bodies,
                &ShapeOptions::inert(),
                &mut Metrics::default(),
            )
            .unwrap();
            let body = shaped
                .bodies()
                .iter()
                .find(|body| shaped.name(body) == b"floating_constant")
                .unwrap();
            let mut lent = Lent {
                registers: [0xa5a5_a5a5_a5a5_a5a5;
                    executable::REGISTER_SET_WIDTH],
                floats: [0x5a5a_5a5a_5a5a_5a5a; executable::REGISTER_SET_WIDTH],
                low: [0; PAGE],
                high: [0; PAGE],
                stack: [0; PAGE],
                accessed: Vec::new(),
            };
            polytime_backend_interpret::run(
                &shaped,
                body.record,
                &mut lent,
                &InterpretOptions::default(),
                &(),
            )
            .unwrap();
            assert_eq!(lent.floats[0], pattern, "{ty}, {pattern:#x}");
        }
    }
}

#[test]
fn indexed_scalar_loads_preserve_float_bits_and_require_unsigned_indices() {
    for pointer_bits in [32, 64] {
        for (ty, width, float) in [
            ("i8", 8, false),
            ("i16", 16, false),
            ("i32", 32, false),
            ("i64", 64, false),
            ("float", 32, true),
            ("double", 64, true),
        ] {
            for mode in ["zext", "nuw", "unproved"] {
                let index = if mode == "zext" {
                    format!(
                        "%byte = trunc i64 %raw to i8\n\
                         %index = zext i8 %byte to i{pointer_bits}"
                    )
                } else if pointer_bits == 32 {
                    "%index = trunc i64 %raw to i32".to_owned()
                } else {
                    "%index = add i64 %raw, 0".to_owned()
                };
                let flags = if mode == "nuw" {
                    "inbounds nuw"
                } else {
                    "inbounds"
                };
                let cast = if float {
                    format!("%bits = bitcast {ty} %loaded to i{width}\n")
                } else {
                    String::new()
                };
                let value = if float { "bits" } else { "loaded" };
                let wide = if width == 64 {
                    format!("ret i64 %{value}")
                } else {
                    format!(
                        "%wide = zext i{width} %{value} to i64\nret i64 %wide"
                    )
                };
                let source = format!(
                    "target datalayout = \"e-p:{pointer_bits}:{pointer_bits}-i64:64-n32:64-S128\"\n\
                     define i64 @scalar_indexed(ptr %base, i64 %raw) {{\n\
                     {index}\n\
                     %at = getelementptr {flags} {ty}, ptr %base, i{pointer_bits} %index\n\
                     %loaded = load volatile {ty}, ptr %at, align 1\n\
                     {cast}{wide}\n}}\n"
                );
                let bytes = LlvmFrontend::new(LlvmFrontendOptions {
                    entry: String::new(),
                    opt_level: 0,
                    stub_unlowerable: false,
                    ..Default::default()
                })
                .image(source.as_bytes())
                .unwrap();
                let bodies = Bodies::open(&bytes).unwrap();
                let folded = mode == "zext" || (mode == "nuw" && width > 8);
                for options in [ShapeOptions::inert(), ShapeOptions::default()]
                {
                    let shaped =
                        shape_ir(&bodies, &options, &mut Metrics::default())
                            .unwrap();
                    let body = shaped
                        .bodies()
                        .iter()
                        .find(|body| shaped.name(body) == b"scalar_indexed")
                        .unwrap();
                    let indexed = shaped
                        .window(body)
                        .iter()
                        .filter_map(|step| access(step.opcode))
                        .filter(|access| {
                            matches!(
                                access.family,
                                polyasm_format::access::AddressFamily::Indexed
                            )
                        })
                        .count();
                    assert_eq!(
                        indexed,
                        usize::from(folded),
                        "{ty}, {pointer_bits}, {mode}"
                    );
                    for (raw, pattern) in [
                        (0, 0_u64),
                        (
                            1,
                            if width == 64 {
                                0x8000_0000_0000_0000
                            } else {
                                0x8000_0000
                            },
                        ),
                        (
                            127,
                            if width == 64 {
                                0x7ff0_0000_0000_0000
                            } else {
                                0x7f80_0000
                            },
                        ),
                        (255, 0x7ff8_dead_7fc0_beef),
                        (
                            if mode == "unproved" { u64::MAX } else { 31 },
                            0xfff0_dead_ff80_beef,
                        ),
                    ] {
                        let high = pointer_bits == 64 && folded;
                        let base = if high { HIGH + 128 } else { 128 };
                        let offset = if raw == u64::MAX {
                            128 - width / 8
                        } else {
                            128 + raw as usize * width / 8
                        };
                        let mut lent = Lent {
                            registers: [0xa5a5_a5a5_a5a5_a5a5;
                                executable::REGISTER_SET_WIDTH],
                            floats: [0x5a5a_5a5a_5a5a_5a5a;
                                executable::REGISTER_SET_WIDTH],
                            low: [0; PAGE],
                            high: [0; PAGE],
                            stack: [0; PAGE],
                            accessed: Vec::new(),
                        };
                        lent.low[offset..offset + width / 8].copy_from_slice(
                            &pattern.to_le_bytes()[..width / 8],
                        );
                        lent.high.copy_from_slice(&lent.low);
                        lent.registers[0] = base;
                        lent.registers[1] = raw;
                        polytime_backend_interpret::run(
                            &shaped,
                            body.record,
                            &mut lent,
                            &InterpretOptions::default(),
                            &(),
                        )
                        .unwrap();
                        let mask = u64::MAX >> (64 - width);
                        assert_eq!(
                            lent.registers[0],
                            pattern & mask,
                            "{ty}, {pointer_bits}, {mode}, {raw:#x}"
                        );
                        assert!(lent.accessed.contains(
                            &(offset as u64 + if high { HIGH } else { 0 })
                        ));
                    }
                }
            }
        }
    }
}

#[test]
fn indexed_loads_reject_narrow_gep_index_types_and_pointer_index_widths() {
    for (layout, index, flags) in [
        ("e-p:64:64", "i8", "inbounds nuw"),
        ("e-p:64:64:64:32", "i64", "inbounds nuw"),
        ("e-p:64:64:64:32", "i64", "inbounds"),
    ] {
        let conversion = if index == "i8" {
            "%index = trunc i64 %raw to i8".to_owned()
        } else {
            "%byte = trunc i64 %raw to i8\n%index = zext i8 %byte to i64"
                .to_owned()
        };
        let source = format!(
            "target datalayout = \"{layout}\"\n\
             define i64 @unfolded(ptr %base, i64 %raw) {{\n\
             {conversion}\n\
             %at = getelementptr {flags} i64, ptr %base, {index} %index\n\
             %loaded = load volatile i64, ptr %at, align 1\n\
             ret i64 %loaded\n}}\n"
        );
        let bytes = LlvmFrontend::new(LlvmFrontendOptions {
            entry: String::new(),
            opt_level: 0,
            stub_unlowerable: false,
            ..Default::default()
        })
        .image(source.as_bytes())
        .unwrap();
        let bodies = Bodies::open(&bytes).unwrap();
        let shaped =
            shape_ir(&bodies, &ShapeOptions::inert(), &mut Metrics::default())
                .unwrap();
        let body = shaped
            .bodies()
            .iter()
            .find(|body| shaped.name(body) == b"unfolded")
            .unwrap();
        assert!(
            !shaped
                .window(body)
                .iter()
                .filter_map(|step| access(step.opcode))
                .any(|access| matches!(
                    access.family,
                    polyasm_format::access::AddressFamily::Indexed
                ))
        );
    }
}

#[test]
fn indexed_float_loads_share_an_induction_index_without_spilling_it() {
    for pointer_bits in [32, 64] {
        let source = format!(
            "target datalayout = \"e-p:{pointer_bits}:{pointer_bits}-i64:64-n32:64-S128\"\n\
             define double @indexed_dot(ptr %a, ptr %b) {{\n\
             br label %loop\nloop:\n\
             %i = phi i{pointer_bits} [0, %0], [%next, %loop]\n\
             %sum = phi double [0.0, %0], [%added, %loop]\n\
             %ap = getelementptr inbounds nuw double, ptr %a, i{pointer_bits} %i\n\
             %bp = getelementptr inbounds nuw double, ptr %b, i{pointer_bits} %i\n\
             %av = load double, ptr %ap, align 8\n\
             %bv = load double, ptr %bp, align 8\n\
             %product = fmul double %av, %bv\n\
             %added = fadd double %sum, %product\n\
             %next = add nuw nsw i{pointer_bits} %i, 1\n\
             %done = icmp eq i{pointer_bits} %next, 32\n\
             br i1 %done, label %exit, label %loop\nexit:\nret double %added\n}}\n"
        );
        let bytes = LlvmFrontend::new(LlvmFrontendOptions {
            entry: String::new(),
            opt_level: 0,
            stub_unlowerable: false,
            ..Default::default()
        })
        .image(source.as_bytes())
        .unwrap();
        let bodies = Bodies::open(&bytes).unwrap();
        for options in [ShapeOptions::inert(), ShapeOptions::default()] {
            let shaped =
                shape_ir(&bodies, &options, &mut Metrics::default()).unwrap();
            let body = shaped
                .bodies()
                .iter()
                .find(|body| shaped.name(body) == b"indexed_dot")
                .unwrap();
            assert_eq!(
                shaped
                    .window(body)
                    .iter()
                    .filter_map(|step| access(step.opcode))
                    .filter(|access| matches!(
                        access.family,
                        polyasm_format::access::AddressFamily::Indexed
                    ))
                    .count(),
                2
            );
            let mut lent = Lent {
                registers: [0xa5a5_a5a5_a5a5_a5a5;
                    executable::REGISTER_SET_WIDTH],
                floats: [0x5a5a_5a5a_5a5a_5a5a; executable::REGISTER_SET_WIDTH],
                low: [0; PAGE],
                high: [0; PAGE],
                stack: [0; PAGE],
                accessed: Vec::new(),
            };
            let mut expected = 0.0_f64;
            for i in 0..32 {
                let a = i as f64 + 0.25;
                let b = i as f64 - 0.5;
                lent.low[128 + i * 8..136 + i * 8]
                    .copy_from_slice(&a.to_bits().to_le_bytes());
                lent.low[512 + i * 8..520 + i * 8]
                    .copy_from_slice(&b.to_bits().to_le_bytes());
                expected += a * b;
            }
            lent.high.copy_from_slice(&lent.low);
            let base = if pointer_bits == 64 { HIGH } else { 0 };
            lent.registers[0] = base + 128;
            lent.registers[1] = base + 512;
            polytime_backend_interpret::run(
                &shaped,
                body.record,
                &mut lent,
                &InterpretOptions::default(),
                &(),
            )
            .unwrap();
            assert_eq!(f64::from_bits(lent.floats[0]), expected);
            assert!(lent.accessed.iter().all(|at| *at < STACK));
        }
    }
}
