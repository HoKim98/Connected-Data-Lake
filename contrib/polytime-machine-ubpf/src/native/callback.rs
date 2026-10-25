// SPDX-License-Identifier: MIT

use super::*;

/// What a callback call site reads from the image lowering around it: the
/// invocation pointer, the register variables, the call depth, the image
/// extent with its entry and instruction blocks, the options and the failure
/// blocks.
#[derive(Copy, Clone)]
pub(super) struct Site<'a> {
    pub env: Value,
    pub regs: &'a [Variable; 11],
    pub depth: Variable,
    pub image_words: usize,
    pub entries: &'a [usize],
    pub blocks: &'a [Block],
    pub options: &'a NativeOptions,
    pub failures: &'a [Block; 5],
}

pub(super) fn emit_map(
    b: &mut FunctionBuilder<'_>,
    site: Site<'_>,
    pc: usize,
    returns: &mut Switch,
    signature: cranelift_codegen::ir::SigRef,
    helper_failed: Block,
) -> Result<(), String> {
    let Site {
        env,
        regs,
        depth,
        image_words,
        entries,
        blocks,
        options,
        failures,
    } = site;
    let next = *blocks.get(pc + 1).ok_or("map callback continuation")?;
    let begin = b.create_block();
    let prepare = b.create_block();
    let invoke = b.create_block();
    let resume = b.create_block();
    let exhausted = b.create_block();
    let complete = b.create_block();
    let invalid = b.create_block();
    let flags = b.use_var(regs[4]);
    let invalid_flags = b.ins().icmp_imm(IntCC::NotEqual, flags, 0);
    b.ins().brif(invalid_flags, invalid, &[], begin, &[]);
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
    let fp = b.use_var(regs[10]);
    let low = load(b, env, offset_of!(Invocation, stack));
    let available = b.ins().isub(fp, low);
    let short =
        b.ins()
            .icmp_imm(IntCC::UnsignedLessThan, available, bytes as i64);
    guarded(b, short, failures[2]);
    let offset = b.ins().imul_imm(n, 80);
    let frame = b.ins().iadd(env, offset);
    let zero = b.ins().iconst(types::I64, 0);
    let ret = b.ins().iconst(types::I64, tag as i64);
    let map = b.use_var(regs[1]);
    let token = b.use_var(regs[2]);
    let context = b.use_var(regs[3]);
    for (index, value) in [
        (0, ret),
        (1, fp),
        (6, zero),
        (7, map),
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
    for (r, &register) in regs.iter().enumerate().take(10).skip(6) {
        let value = b.use_var(register);
        b.ins().store(
            MemFlags::trusted(),
            value,
            frame,
            (offset_of!(Invocation, frames) + (r - 4) * 8) as i32,
        );
    }
    b.ins().jump(prepare, &[]);

    b.switch_to_block(resume);
    let n = b.use_var(depth);
    let offset = b.ins().imul_imm(n, 80);
    let frame = b.ins().iadd(env, offset);
    let previous = load(b, frame, offset_of!(Invocation, frames) + 48);
    let index = b.ins().iadd_imm(previous, 1);
    let answer = b.use_var(regs[0]);
    let stop = b.ins().icmp_imm(IntCC::NotEqual, answer, 0);
    b.def_var(regs[0], index);
    b.ins().store(
        MemFlags::trusted(),
        index,
        frame,
        (offset_of!(Invocation, frames) + 48) as i32,
    );
    b.ins().brif(stop, complete, &[], prepare, &[]);

    b.switch_to_block(prepare);
    let n = b.use_var(depth);
    let offset = b.ins().imul_imm(n, 80);
    let frame = b.ins().iadd(env, offset);
    let index = load(b, frame, offset_of!(Invocation, frames) + 48);
    let map = load(b, frame, offset_of!(Invocation, frames) + 56);
    let key = map_access(
        b,
        env,
        [map, index, n],
        maps::ITERATION_KEY,
        signature,
        helper_failed,
        failures[3],
    );
    let empty = b.ins().icmp_imm(IntCC::Equal, key, 0);
    b.ins().brif(empty, exhausted, &[], invoke, &[]);
    b.switch_to_block(exhausted);
    b.def_var(regs[0], index);
    b.ins().jump(complete, &[]);

    b.switch_to_block(invoke);
    let value = map_access(
        b,
        env,
        [map, index, n],
        maps::ITERATION_VALUE,
        signature,
        helper_failed,
        failures[3],
    );
    let missing = b.ins().icmp_imm(IntCC::Equal, value, 0);
    guarded(b, missing, failures[3]);
    let fp = load(b, frame, offset_of!(Invocation, frames) + 8);
    let fp = b.ins().iadd_imm(fp, -(bytes as i64));
    let context = load(b, frame, offset_of!(Invocation, frames) + 64);
    let token = load(b, frame, offset_of!(Invocation, frames) + 72);
    let zero = b.ins().iconst(types::I64, 0);
    for &register in &regs[0..10] {
        b.def_var(register, zero);
    }
    b.def_var(regs[1], map);
    b.def_var(regs[2], key);
    b.def_var(regs[3], value);
    b.def_var(regs[4], context);
    b.def_var(regs[10], fp);
    let n = b.ins().iadd_imm(n, 1);
    b.def_var(depth, n);
    let mut dispatch = Switch::new();
    for &entry in entries {
        dispatch.set_entry((entry + 1) as u128, blocks[entry]);
    }
    dispatch.emit(b, token, failures[3]);

    b.switch_to_block(invalid);
    let answer = b.ins().iconst(types::I64, -22);
    b.def_var(regs[0], answer);
    b.ins().jump(complete, &[]);
    b.switch_to_block(complete);
    let zero = b.ins().iconst(types::I64, 0);
    for &register in &regs[1..6] {
        b.def_var(register, zero);
    }
    b.ins().jump(next, &[]);
    Ok(())
}

pub(super) fn emit_tree(
    b: &mut FunctionBuilder<'_>,
    site: Site<'_>,
    pc: usize,
    returns: &mut Switch,
    signature: cranelift_codegen::ir::SigRef,
    helper_failed: Block,
    break_count: Variable,
) -> Result<(), String> {
    let Site {
        env,
        regs,
        depth,
        image_words,
        entries,
        blocks,
        options,
        failures,
    } = site;
    let next = *blocks.get(pc + 1).ok_or("tree callback continuation")?;
    let resume = b.create_block();
    let ready = b.create_block();
    let invoke = b.create_block();
    let complete = b.create_block();
    let candidate = b.declare_var(types::I64);
    let function = entries[entries.partition_point(|&entry| entry <= pc) - 1];
    let bytes = options
        .frames
        .iter()
        .find(|&&(at, _)| at == function)
        .map_or(options.frame_bytes, |&(_, bytes)| bytes);
    returns.set_entry((image_words + pc) as u128, resume);
    let n = b.use_var(depth);
    let full = b.ins().icmp_imm(
        IntCC::UnsignedGreaterThanOrEqual,
        n,
        options.call_depth as i64,
    );
    guarded(b, full, failures[1]);
    let fp = b.use_var(regs[10]);
    let low = load(b, env, offset_of!(Invocation, stack));
    let available = b.ins().isub(fp, low);
    let short =
        b.ins()
            .icmp_imm(IntCC::UnsignedLessThan, available, bytes as i64);
    guarded(b, short, failures[2]);
    let offset = b.ins().imul_imm(n, 80);
    let frame = b.ins().iadd(env, offset);
    let root = b.use_var(regs[1]);
    let node = b.use_var(regs[2]);
    let token = b.use_var(regs[3]);
    let ret = b.ins().iconst(types::I64, (image_words + pc) as i64);
    let saved_break_count = b.use_var(break_count);
    for (index, value) in [
        (0, ret),
        (1, fp),
        (6, saved_break_count),
        (7, node),
        (9, token),
    ] {
        b.ins().store(
            MemFlags::trusted(),
            value,
            frame,
            (offset_of!(Invocation, frames) + index * 8) as i32,
        );
    }
    for (r, &register) in regs.iter().enumerate().take(10).skip(6) {
        let value = b.use_var(register);
        b.ins().store(
            MemFlags::trusted(),
            value,
            frame,
            (offset_of!(Invocation, frames) + (r - 4) * 8) as i32,
        );
    }
    let zero = b.ins().iconst(types::I64, 0);
    let answer = map_access(
        b,
        env,
        [root, node, zero],
        objects::TREE_ADD,
        signature,
        helper_failed,
        failures[3],
    );
    b.def_var(candidate, answer);
    b.ins().jump(ready, &[]);

    b.switch_to_block(resume);
    let n = b.use_var(depth);
    let offset = b.ins().imul_imm(n, 80);
    let frame = b.ins().iadd(env, offset);
    let node = load(b, frame, offset_of!(Invocation, frames) + 56);
    let answer = b.use_var(regs[0]);
    let zero = b.ins().iconst(types::I64, 0);
    let answer = map_access(
        b,
        env,
        [node, answer, zero],
        objects::TREE_STEP,
        signature,
        helper_failed,
        failures[3],
    );
    b.def_var(candidate, answer);
    b.ins().jump(ready, &[]);

    b.switch_to_block(ready);
    let answer = b.use_var(candidate);
    let done = b.ins().icmp_imm(IntCC::SignedLessThanOrEqual, answer, 0);
    b.ins().brif(done, complete, &[], invoke, &[]);

    b.switch_to_block(invoke);
    let n = b.use_var(depth);
    let offset = b.ins().imul_imm(n, 80);
    let frame = b.ins().iadd(env, offset);
    let fp = load(b, frame, offset_of!(Invocation, frames) + 8);
    let fp = b.ins().iadd_imm(fp, -(bytes as i64));
    let node = load(b, frame, offset_of!(Invocation, frames) + 56);
    let token = load(b, frame, offset_of!(Invocation, frames) + 72);
    let other = b.use_var(candidate);
    let callback_break_count = b.ins().iconst(types::I64, 8 * 1024 * 1024);
    b.def_var(break_count, callback_break_count);
    let zero = b.ins().iconst(types::I64, 0);
    for &register in &regs[0..10] {
        b.def_var(register, zero);
    }
    b.def_var(regs[1], node);
    b.def_var(regs[2], other);
    b.def_var(regs[10], fp);
    let n = b.ins().iadd_imm(n, 1);
    b.def_var(depth, n);
    let mut dispatch = Switch::new();
    for &entry in entries {
        dispatch.set_entry((entry + 1) as u128, blocks[entry]);
    }
    dispatch.emit(b, token, failures[3]);

    b.switch_to_block(complete);
    let result = b.use_var(candidate);
    let result = b.ins().ireduce(types::I32, result);
    let result = b.ins().uextend(types::I64, result);
    b.def_var(regs[0], result);
    let zero = b.ins().iconst(types::I64, 0);
    for &register in &regs[1..6] {
        b.def_var(register, zero);
    }
    b.ins().jump(next, &[]);
    Ok(())
}

pub(super) fn emit_timer(
    b: &mut FunctionBuilder<'_>,
    site: Site<'_>,
    pc: usize,
    returns: &mut Switch,
    signature: cranelift_codegen::ir::SigRef,
    helper_failed: Block,
    break_count: Variable,
) -> Result<(), String> {
    let Site {
        env,
        regs,
        depth,
        image_words,
        entries,
        blocks,
        options,
        failures,
    } = site;
    let next = *blocks
        .get(pc + 1)
        .ok_or("timer interruption continuation")?;
    let poll = b.create_block();
    let begin = b.create_block();
    let resume = b.create_block();
    let tag = 2 * image_words + pc;
    returns.set_entry(tag as u128, resume);
    let function = entries[entries.partition_point(|&entry| entry <= pc) - 1];
    let bytes = options
        .frames
        .iter()
        .find(|&&(at, _)| at == function)
        .map_or(options.frame_bytes, |&(_, bytes)| bytes);
    b.ins().jump(poll, &[]);
    b.switch_to_block(poll);
    let zero = b.ins().iconst(types::I64, 0);
    let token = map_access(
        b,
        env,
        [zero; 3],
        objects::TIMER_INTERRUPT,
        signature,
        helper_failed,
        failures[3],
    );
    let empty = b.ins().icmp_imm(IntCC::Equal, token, 0);
    b.ins().brif(empty, next, &[], begin, &[]);

    b.switch_to_block(begin);
    let n = b.use_var(depth);
    let full = b.ins().icmp_imm(
        IntCC::UnsignedGreaterThanOrEqual,
        n,
        options.call_depth as i64,
    );
    guarded(b, full, failures[1]);
    let fp = b.use_var(regs[10]);
    let low = load(b, env, offset_of!(Invocation, stack));
    let available = b.ins().isub(fp, low);
    let short =
        b.ins()
            .icmp_imm(IntCC::UnsignedLessThan, available, bytes as i64);
    guarded(b, short, failures[2]);
    // Timer callbacks use a separate BPF frame. The interrupted helper's
    // return value and caller-saved registers survive the asynchronous call.
    for (index, &register) in regs.iter().enumerate().take(6) {
        let value = b.use_var(register);
        b.ins().store(
            MemFlags::trusted(),
            value,
            env,
            (offset_of!(Invocation, interrupt) + index * 8) as i32,
        );
    }
    let offset = b.ins().imul_imm(n, 80);
    let frame = b.ins().iadd(env, offset);
    let ret = b.ins().iconst(types::I64, tag as i64);
    let count = b.use_var(break_count);
    for (index, value) in [(0, ret), (1, fp), (6, count)] {
        b.ins().store(
            MemFlags::trusted(),
            value,
            frame,
            (offset_of!(Invocation, frames) + index * 8) as i32,
        );
    }
    for (r, &register) in regs.iter().enumerate().take(10).skip(6) {
        let value = b.use_var(register);
        b.ins().store(
            MemFlags::trusted(),
            value,
            frame,
            (offset_of!(Invocation, frames) + (r - 4) * 8) as i32,
        );
    }
    let map = map_access(
        b,
        env,
        [zero; 3],
        objects::TIMER_ARGUMENT,
        signature,
        helper_failed,
        failures[3],
    );
    let two = b.ins().iconst(types::I64, 2);
    let value = map_access(
        b,
        env,
        [two, zero, zero],
        objects::TIMER_ARGUMENT,
        signature,
        helper_failed,
        failures[3],
    );
    let key = map_access(
        b,
        env,
        [map, value, n],
        objects::TIMER_KEY,
        signature,
        helper_failed,
        failures[3],
    );
    for &register in &regs[..10] {
        b.def_var(register, zero);
    }
    b.def_var(regs[1], map);
    b.def_var(regs[2], key);
    b.def_var(regs[3], value);
    let fp = b.ins().iadd_imm(fp, -(bytes as i64));
    b.def_var(regs[10], fp);
    let count = b.ins().iconst(types::I64, 8 * 1024 * 1024);
    b.def_var(break_count, count);
    let n = b.ins().iadd_imm(n, 1);
    b.def_var(depth, n);
    let mut dispatch = Switch::new();
    for &entry in entries {
        dispatch.set_entry((entry + 1) as u128, blocks[entry]);
    }
    dispatch.emit(b, token, failures[3]);

    b.switch_to_block(resume);
    let zero = b.ins().iconst(types::I64, 0);
    map_access(
        b,
        env,
        [zero; 3],
        objects::TIMER_RETURN,
        signature,
        helper_failed,
        failures[3],
    );
    for (index, &register) in regs.iter().enumerate().take(6) {
        let value = load(b, env, offset_of!(Invocation, interrupt) + index * 8);
        b.def_var(register, value);
    }
    b.ins().jump(poll, &[]);
    Ok(())
}

fn map_access(
    b: &mut FunctionBuilder<'_>,
    env: Value,
    arguments: [Value; 3],
    ordinal: u32,
    signature: cranelift_codegen::ir::SigRef,
    helper_failed: Block,
    unsupported: Block,
) -> Value {
    let function = load(b, env, offset_of!(Invocation, helper));
    let missing = b.ins().icmp_imm(IntCC::Equal, function, 0);
    guarded(b, missing, unsupported);
    let [map, index, depth] = arguments;
    let zero = b.ins().iconst(types::I64, 0);
    for (i, value) in [map, index, depth, zero, zero].into_iter().enumerate() {
        b.ins().store(
            MemFlags::trusted(),
            value,
            env,
            (offset_of!(Invocation, arguments) + i * 8) as i32,
        );
    }
    let owner = load(b, env, offset_of!(Invocation, owner));
    let args = b
        .ins()
        .iadd_imm(env, offset_of!(Invocation, arguments) as i64);
    let status = b.ins().iadd_imm(env, offset_of!(Invocation, status) as i64);
    let ordinal = b.ins().iconst(types::I32, i64::from(ordinal));
    let call = b.ins().call_indirect(
        signature,
        function,
        &[owner, ordinal, args, status],
    );
    let answer = b.inst_results(call)[0];
    let status = b.ins().load(
        types::I32,
        MemFlags::trusted(),
        env,
        offset_of!(Invocation, status) as i32,
    );
    let failed = b.ins().icmp_imm(IntCC::NotEqual, status, 0);
    guarded(b, failed, helper_failed);
    answer
}

// A callback frame uses the ordinary six return words followed by its index,
// limit, context and image-local function token. Nested callbacks therefore
// share the invocation's existing frame, stack, and instruction limits.
pub(super) fn emit(
    b: &mut FunctionBuilder<'_>,
    site: Site<'_>,
    pc: usize,
    returns: &mut Switch,
) -> Result<(), String> {
    let Site {
        env,
        regs,
        depth,
        image_words,
        entries,
        blocks,
        options,
        failures,
    } = site;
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
    for (r, &register) in regs.iter().enumerate().take(10).skip(6) {
        let value = b.use_var(register);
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
    for &register in &regs[0..10] {
        b.def_var(register, zero);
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
    for &register in &regs[1..6] {
        b.def_var(register, zero);
    }
    b.ins().jump(next, &[]);
    Ok(())
}
