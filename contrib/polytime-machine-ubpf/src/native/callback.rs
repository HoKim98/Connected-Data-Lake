// SPDX-License-Identifier: MIT

use super::*;

// A callback frame uses the ordinary six return words followed by its index,
// limit, context and image-local function token. Nested callbacks therefore
// share the invocation's existing frame, stack, and instruction limits.
pub(super) fn emit(
    b: &mut FunctionBuilder<'_>,
    env: Value,
    regs: &[Variable; 11],
    depth: Variable,
    pc: usize,
    image_words: usize,
    entries: &[usize],
    blocks: &[Block],
    options: &NativeOptions,
    failures: &[Block; 5],
    returns: &mut Switch,
) -> Result<(), String> {
    let next = *blocks.get(pc + 1).ok_or("callback continuation")?;
    let resume = b.create_block();
    let invoke = b.create_block();
    let complete = b.create_block();
    let flags_error = b.create_block();
    let count_error = b.create_block();
    let ready = b.create_block();
    let begin = b.create_block();
    let count_checked = b.create_block();
    let flags = b.use_var(regs[4]);
    let flags = b.ins().icmp_imm(IntCC::NotEqual, flags, 0);
    b.ins().brif(flags, flags_error, &[], count_checked, &[]);

    b.switch_to_block(count_checked);
    let count = b.use_var(regs[1]);
    let inlined = options.linux_loop_inline.contains(&pc);
    let count = if inlined {
        count
    } else {
        let count = b.ins().ireduce(types::I32, count);
        b.ins().uextend(types::I64, count)
    };
    let excess =
        b.ins()
            .icmp_imm(IntCC::UnsignedGreaterThan, count, 8 * 1024 * 1024);
    b.ins().brif(excess, count_error, &[], ready, &[]);
    b.switch_to_block(ready);
    let zero = b.ins().iconst(types::I64, 0);
    b.def_var(regs[0], zero);
    let empty = b.ins().icmp_imm(IntCC::Equal, count, 0);
    b.ins().brif(empty, complete, &[], begin, &[]);

    let function = entries[entries.partition_point(|&entry| entry <= pc) - 1];
    let bytes = options
        .frames
        .iter()
        .find(|&&(at, _)| at == function)
        .map_or(options.frame_bytes, |&(_, bytes)| bytes);
    let tag = image_words + pc;
    returns.set_entry(tag as u128, resume);

    b.switch_to_block(begin);
    let n = b.use_var(depth);
    let full = b.ins().icmp_imm(
        IntCC::UnsignedGreaterThanOrEqual,
        n,
        options.call_depth as i64,
    );
    guarded(b, full, failures[1]);
    let offset = b.ins().imul_imm(n, 80);
    let frame = b.ins().iadd(env, offset);
    let fp = b.use_var(regs[10]);
    let low = load(b, env, offset_of!(Invocation, stack));
    let available = b.ins().isub(fp, low);
    let short =
        b.ins()
            .icmp_imm(IntCC::UnsignedLessThan, available, bytes as i64);
    guarded(b, short, failures[2]);
    let token = b.use_var(regs[2]);
    let context = b.use_var(regs[3]);
    let ret = b.ins().iconst(types::I64, tag as i64);
    for (index, value) in [
        (0, ret),
        (1, fp),
        (6, zero),
        (7, count),
        (8, context),
        (9, token),
    ] {
        b.ins().store(
            MemFlags::trusted(),
            value,
            frame,
            (offset_of!(Invocation, frames) + index * 8) as i32,
        );
    }
    for r in 6..10 {
        let value = b.use_var(regs[r]);
        b.ins().store(
            MemFlags::trusted(),
            value,
            frame,
            (offset_of!(Invocation, frames) + (r - 4) * 8) as i32,
        );
    }
    b.ins().jump(invoke, &[]);

    b.switch_to_block(resume);
    let n = b.use_var(depth);
    let offset = b.ins().imul_imm(n, 80);
    let frame = b.ins().iadd(env, offset);
    let previous = load(b, frame, offset_of!(Invocation, frames) + 48);
    let index = b.ins().iadd_imm(previous, 1);
    let limit = load(b, frame, offset_of!(Invocation, frames) + 56);
    let answer = b.use_var(regs[0]);
    let stop = b.ins().icmp_imm(IntCC::NotEqual, answer, 0);
    let full = b
        .ins()
        .icmp(IntCC::UnsignedGreaterThanOrEqual, index, limit);
    let stop = b.ins().bor(stop, full);
    b.def_var(regs[0], index);
    b.ins().store(
        MemFlags::trusted(),
        index,
        frame,
        (offset_of!(Invocation, frames) + 48) as i32,
    );
    b.ins().brif(stop, complete, &[], invoke, &[]);

    b.switch_to_block(invoke);
    let n = b.use_var(depth);
    let offset = b.ins().imul_imm(n, 80);
    let frame = b.ins().iadd(env, offset);
    let fp = load(b, frame, offset_of!(Invocation, frames) + 8);
    let fp = b.ins().iadd_imm(fp, -(bytes as i64));
    let index = load(b, frame, offset_of!(Invocation, frames) + 48);
    let context = load(b, frame, offset_of!(Invocation, frames) + 64);
    let token = load(b, frame, offset_of!(Invocation, frames) + 72);
    let zero = b.ins().iconst(types::I64, 0);
    for r in 0..10 {
        b.def_var(regs[r], zero);
    }
    b.def_var(regs[1], index);
    b.def_var(regs[2], context);
    b.def_var(regs[10], fp);
    let n = b.ins().iadd_imm(n, 1);
    b.def_var(depth, n);
    let mut dispatch = Switch::new();
    for &entry in entries {
        dispatch.set_entry((entry + 1) as u128, blocks[entry]);
    }
    dispatch.emit(b, token, failures[3]);

    for (block, error) in [(flags_error, -22), (count_error, -7)] {
        b.switch_to_block(block);
        let answer = b.ins().iconst(
            types::I64,
            if inlined { error as u32 as i64 } else { error },
        );
        b.def_var(regs[0], answer);
        b.ins().jump(complete, &[]);
    }
    b.switch_to_block(complete);
    let zero = b.ins().iconst(types::I64, 0);
    for r in 1..6 {
        b.def_var(regs[r], zero);
    }
    b.ins().jump(next, &[]);
    Ok(())
}
