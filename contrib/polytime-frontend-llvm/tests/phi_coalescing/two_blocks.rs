use super::*;

#[test]
fn two_block_updates_share_header_seats_but_keep_old_exit_values() {
    for width in [32, 64] {
        for old_after_update in [false, true] {
            let mut preparation = String::new();
            for (name, from) in [
                ("initial", "seed"),
                ("increment", "by"),
                ("limit", "rounds"),
                ("cut", "early"),
            ] {
                preparation.push_str(&if width == 32 {
                    format!("%{name} = trunc i64 %{from} to i32\n")
                } else {
                    format!("%{name} = add i64 %{from}, 0\n")
                });
            }
            let widen = |name: &str| {
                if width == 32 {
                    format!(
                        "%w_{name} = zext i32 %{name} to i64\nret i64 %w_{name}"
                    )
                } else {
                    format!("ret i64 %{name}")
                }
            };
            let branch = if old_after_update {
                "%odd = and i64 %by, 1\n%old = icmp ne i64 %odd, 0\n%kind = select i1 %old, i32 2, i32 1\n%selector = select i1 %done, i32 %kind, i32 0\nswitch i32 %selector, label %head [i32 1, label %new_exit i32 2, label %old_exit]"
            } else {
                "br i1 %done, label %new_exit, label %head"
            };
            let old_exit = if old_after_update {
                format!(
                    "old_exit:\n%previous = phi i{width} [%state, %body]\n{}\n",
                    widen("previous")
                )
            } else {
                String::new()
            };
            let source = format!(
                "define i64 @carry(i64 %seed, i64 %by, i64 %rounds, i64 %early) {{\nentry:\n\
                {preparation}br label %head\nhead:\n\
                %state = phi i{width} [%initial, %entry], [%updated, %body]\n\
                %i = phi i{width} [0, %entry], [%next, %body]\n\
                %within = icmp ult i{width} %i, %limit\n%before = icmp ult i{width} %i, %cut\n\
                %go = and i1 %within, %before\nbr i1 %go, label %body, label %header_exit\nbody:\n\
                %updated = add i{width} %state, %increment\n%next = add i{width} %i, 1\n\
                %done = icmp eq i{width} %next, %limit\n{branch}\nnew_exit:\n\
                %left = phi i{width} [%updated, %body]\n%right = phi i{width} [%updated, %body]\n\
                %twice = shl i{width} %left, 1\n%total = add i{width} %twice, %right\n{}\n\
                header_exit:\n%stopped = phi i{width} [%state, %head]\n{}\n{old_exit}}}",
                widen("total"),
                widen("stopped")
            );
            let bodies = lowered(&source);
            let body = bodies
                .bodies()
                .iter()
                .find(|body| bodies.name(body) == b"carry")
                .unwrap();
            let opcode = if width == 32 {
                Opcode::Xadd32
            } else {
                Opcode::Xadd64
            };
            let update = bodies
                .window(body)
                .iter()
                .find(|step| step.opcode == opcode)
                .unwrap();
            assert_eq!(
                update.regs[0] == update.regs[1],
                !old_after_update,
                "width={width}, old_after_update={old_after_update}"
            );
            let mask = u64::MAX >> (64 - width);
            for seed in [0_u64, 9, u64::MAX] {
                for by in [2_u64, 7, u64::MAX - 1] {
                    for rounds in [0_u64, 1, 2, 5, 17] {
                        for cut in [0_u64, 1, 3, 31] {
                            let from_header = rounds == 0 || cut < rounds;
                            let old =
                                old_after_update && by & 1 != 0 && !from_header;
                            let updates = rounds.min(cut) - u64::from(old);
                            let value =
                                seed.wrapping_add(by.wrapping_mul(updates));
                            let expected = if from_header || old {
                                value
                            } else {
                                value.wrapping_mul(3)
                            } & mask;
                            assert_eq!(
                                answer(&bodies, &[seed, by, rounds, cut]),
                                expected,
                                "width={width}, old_after_update={old_after_update}, seed={seed:#x}, by={by:#x}, rounds={rounds}, cut={cut}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn repeating_the_body_without_refreshing_the_header_does_not_share() {
    let source = "define i64 @carry(i64 %seed, i64 %by, i64 %rounds) {\nentry:\nbr label %head\nhead:\n\
        %state = phi i64 [%seed, %entry], [%updated, %body]\n\
        %i = phi i64 [0, %entry], [%next, %body]\nbr label %body\nbody:\n\
        %j = phi i32 [0, %head], [%jnext, %body]\n\
        %updated = add i64 %state, %by\n%next = add i64 %i, 1\n\
        %jnext = add i32 %j, 1\n%repeat = icmp ult i32 %jnext, 2\n\
        %done = icmp eq i64 %next, %rounds\n%out = select i1 %done, i32 2, i32 1\n\
        %selector = select i1 %repeat, i32 0, i32 %out\n\
        switch i32 %selector, label %body [i32 1, label %head i32 2, label %exit]\nexit:\n\
        %answer = phi i64 [%updated, %body]\nret i64 %answer\n}";
    let bodies = lowered(source);
    let body = bodies
        .bodies()
        .iter()
        .find(|body| bodies.name(body) == b"carry")
        .unwrap();
    let update = bodies
        .window(body)
        .iter()
        .find(|step| step.opcode == Opcode::Xadd64)
        .unwrap();
    assert_ne!(update.regs[0], update.regs[1]);
    for seed in [0_u64, 11, u64::MAX] {
        for by in [3_u64, u64::MAX - 1] {
            for rounds in [1_u64, 2, 7] {
                assert_eq!(
                    answer(&bodies, &[seed, by, rounds]),
                    seed.wrapping_add(by.wrapping_mul(rounds))
                );
            }
        }
    }
}

#[test]
fn checked_gather_keeps_pointer_and_sum_carries_in_place() {
    let source = "target datalayout = \"e-p:32:32-i64:64-n8:16:32:64-S128\"\n\
        target triple = \"wasm32-unknown-unknown\"\n\
        define i64 @carry(ptr %indices, ptr %values, i32 %length, i32 %capacity) {\nentry:\n\
        %empty = icmp eq i32 %length, 0\nbr i1 %empty, label %empty_exit, label %prepare\nprepare:\n\
        %end = getelementptr i32, ptr %indices, i32 %length\nbr label %head\nhead:\n\
        %cursor = phi ptr [%indices, %prepare], [%advanced, %body]\n\
        %sum = phi i32 [0, %prepare], [%updated, %body]\n\
        %index = load i32, ptr %cursor, align 1\n%valid = icmp ult i32 %index, %capacity\n\
        br i1 %valid, label %body, label %bounds_exit\nbody:\n\
        %at = getelementptr inbounds nuw i32, ptr %values, i32 %index\n\
        %value = load i32, ptr %at, align 1\n%updated = add i32 %sum, %value\n\
        %advanced = getelementptr i32, ptr %cursor, i32 1\n\
        %done = icmp eq ptr %advanced, %end\nbr i1 %done, label %complete, label %head\ncomplete:\n\
        %result = phi i32 [%updated, %body]\n%wide = zext i32 %result to i64\nret i64 %wide\n\
        bounds_exit:\n%prior = phi i32 [%sum, %head]\n%old = zext i32 %prior to i64\nret i64 %old\n\
        empty_exit:\nret i64 0\n}";
    let bodies = lowered(source);
    let body = bodies
        .bodies()
        .iter()
        .find(|body| bodies.name(body) == b"carry")
        .unwrap();
    let steps = bodies.window(body);
    let add = steps
        .iter()
        .rev()
        .find(|step| step.opcode == Opcode::Xadd32)
        .unwrap();
    assert_eq!(add.regs[0], add.regs[1]);
    let pointer = steps
        .iter()
        .find(|step| step.opcode == Opcode::Xadd32U8 && step.immediate == 4)
        .unwrap();
    assert_eq!(pointer.regs[0], pointer.regs[1]);
    let values = [1_u32, 0xffff_ffff, 7, 0x8000_0000, 31, 0x1234_5678, 99, 3];
    for length in 0..=12_usize {
        for invalid_at in 0..=12 {
            let mut lent = Lent {
                registers: [0xa5a5_a5a5_a5a5_a5a5; REGISTER_SET_WIDTH],
                floats: [0; REGISTER_SET_WIDTH],
                memory: vec![0; 8192],
            };
            let mut expected = 0_u32;
            for index in 0..12 {
                let picked = if index == invalid_at {
                    8
                } else {
                    (index * 5 + 3) % 8
                };
                lent.memory[256 + index * 4..260 + index * 4]
                    .copy_from_slice(&(picked as u32).to_le_bytes());
                if index < length && index < invalid_at {
                    expected = expected.wrapping_add(values[picked]);
                }
            }
            for (index, value) in values.iter().enumerate() {
                lent.memory[512 + index * 4..516 + index * 4]
                    .copy_from_slice(&value.to_le_bytes());
            }
            lent.registers[..4].copy_from_slice(&[256, 512, length as u64, 8]);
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
                u64::from(expected),
                "length={length}, invalid_at={invalid_at}"
            );
        }
    }
}
