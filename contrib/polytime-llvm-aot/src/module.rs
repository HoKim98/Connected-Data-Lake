//! 이미지 전체를 LLVM IR 모듈 한 개의 문장으로 쓴다.
//!
//! 레코드 함수는 모두 `internal fastcc` 이다. 공유 객체 바깥에 보이는 것은
//! 작업 역할 진입점, 매니페스트 읽기 함수, 힙 진입점 두 개뿐이다. 진입점은
//! 스레드 지역 선형 메모리 기준을 읽고, 게스트 스택 포인터를 스택 꼭대기로
//! 두고, 레코드 함수를 부르고, 상태를 작업 ABI 의 답으로 바꾼다.

use ::std::{
    collections::BTreeMap,
    fmt::Write as _,
    format,
    string::String,
    thread,
    vec::Vec,
};

use ::polyasm_format::{
    syscall::PointerWidth,
    work::{MANIFEST_LENGTH_KIND, MANIFEST_POINTER_KIND, NO_FUNCTION, Role, Work, work_label},
};
use ::polytime_machine_host::library::{
    EPIPE_RUN_HOST_SYMBOL, HOST_CALL_SYMBOL_PREFIX, LINEAR_MEMORY_BASE_SYMBOL,
    RUNTIME_WORK_ABORT_SYMBOL, RUNTIME_WORK_READ_SYMBOL, RUNTIME_WORK_WAKE_CURRENT_SYMBOL,
    RUNTIME_WORK_WAKE_SYMBOL,
};
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    flow::{self, Event, Flow, Plan},
    image::Image,
    lower::{Lowering, answer_part, answer_return, answer_type, bits, quoted, record_symbol},
};

/// 트랩 자리에서 바로 멈추는지.
///
/// 기본값은 멈춤이다: 트랩 자리는 자리 이름을 표준 오류에 적고 `ud2` 로
/// 멈춘다. machine-host 방출기의 트랩 행도 `ud2` 로 멈추므로 두 레인의 결과가
/// 같다. 이 방식에서 레코드 함수는 언제나 상태 0 으로 돌아오므로 반환 타입이
/// 답만 담는다 ([`crate::lower::answer_type`]): 호출 뒤 상태 검사가 사라지고,
/// 답 하나짜리 레코드는 `i64` 하나를 돌려준다.
/// 조율 기록의 `trap` 이 `status` 면 `{ i32 상태, i64 답... }` 반환으로 트랩
/// 상태 1 을 진입점까지 돌려보내는 길을 고른다.
pub(crate) fn stops() -> bool {
    crate::tune::knob("trap").is_none_or(|mode| mode != "status")
}

/// 상태 값: 방출된 코드가 정상 반환과 트랩을 알리는 수.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Statuses {
    pub(crate) returned: u32,
    pub(crate) trapped: u32,
}

/// 방출 결과.
pub(crate) struct Built {
    pub(crate) text: String,
    pub(crate) records: usize,
    pub(crate) works: usize,
    /// 프레임을 `alloca` 로 옮긴 인스턴스 수.
    pub(crate) promoted: usize,
    /// 호출자 프레임을 받는 특수화 인스턴스 수.
    pub(crate) specials: usize,
}

/// 모듈 문장 전체를 만든다.
pub(crate) fn build(
    image: &Image,
    statuses: Statuses,
    threads: usize,
    tuning: &crate::tune::Tuning,
    offloads: &[crate::OffloadBinding],
) -> Result<Built> {
    let bodies = image.bodies.bodies();
    for binding in offloads {
        let caller = bodies.iter().find(|body| body.record == binding.caller_record);
        let target = bodies.iter().find(|body| body.record == binding.callee_record);
        // A direct call of the callee, or an indirect call: the bound site
        // enters the callee where the call names its entry.
        let admitted = caller.zip(target).is_some_and(|(caller, target)| {
            image.bodies.steps()[::polytime_backend_jit::analysis::Bodies::range(caller)]
                .iter().any(|step| step.pc == binding.call_pc && (step.target == Some(target.first)
                    || step.opcode == ::polyasm_format::executable::Opcode::CallIndirect))
        });
        if !admitted {
            let found = caller.map(|caller| image.bodies.steps()[::polytime_backend_jit::analysis::Bodies::range(caller)]
                .iter().find(|step| step.pc == binding.call_pc).map(|step| step.opcode));
            bail!(InvalidData, "resident binding {}:{} -> {} requires its original source call site (caller body {}, \
                callee body {}, step {found:?})", binding.caller_record, binding.call_pc, binding.callee_record,
                caller.is_some(), target.is_some())
        }
    }
    let mut flows = Vec::with_capacity(bodies.len());
    for body in bodies {
        flows.push(Flow::open(&image.bodies, body)?);
    }
    let host_call_width = ::polytime_machine_host::consts::HOST_CALL_WIDTH;
    let empty = Plan::empty(bodies.len());
    let recorded = {
        let none = BTreeMap::new();
        let lowering = Lowering {
            image,
            flows: &flows,
            frames: &none,
            stack_range: (0, 1),
            host_call_width,
            sharp: false,
            annotate: false,
            tuning,
            offloads,
            returned: statuses.returned,
            twins: &[],
            vectors: false,
        };
        let mut recorded = Vec::with_capacity(bodies.len());
        for own in 0..bodies.len() {
            recorded.push(lowering.lower(crate::frame::Instance::plain(own), &empty, true)?);
        }
        recorded
    };
    let mut vector_events = Vec::with_capacity(bodies.len());
    for (flow, lowered) in flows.iter_mut().zip(recorded) {
        flow.events = lowered.events;
        flow.offsets = lowered.offsets;
        vector_events.push(lowered.vectors);
    }
    let vectors = self::local_vectors(&flows, &vector_events);

    let mut by_pc = BTreeMap::new();
    for (index, body) in bodies.iter().enumerate() {
        by_pc.entry(body.pc).or_insert(index);
    }
    let mut addressed = Vec::new();
    for pc in &image.addressed {
        if let Some(index) = by_pc.get(pc) {
            addressed.push((*pc, *index));
        }
    }
    addressed.sort_unstable();
    addressed.dedup();
    let addressed_bodies: Vec<usize> =
        addressed.iter().map(|(_, index)| *index).collect();

    let mut seeds = Vec::new();
    let lifecycle = &image.lifecycle;
    for record in [lifecycle.heap_alloc, lifecycle.heap_dealloc] {
        seeds.extend(image.by_record.get(&record).copied());
    }
    for work in &lifecycle.works {
        for role in [Role::Alloc, Role::Start, Role::Poll] {
            seeds.extend(image.by_record.get(&work.function(role)).copied());
        }
    }
    flow::define(&mut flows, &image.declared_params, &image.declared_returns, &addressed_bodies);
    let plan = flow::solve(&flows, &addressed_bodies, &seeds);
    // 레코드 진입 스택 포인터는 이 실행의 스택 창 [스택 바닥, 스택 꼭대기] 안에 있다.
    // 프레임 분석은 `sp + t` 가 32 비트 안에 머무는 오프셋 범위 [-바닥, 2^32 - 1 - 꼭대기] 를 쓴다.
    let stack_base = ::polytime_core::geometry::stack_base_for(image.width).unwrap_or(0);
    let stack_room = (
        i64::try_from(stack_base).map_or(0, |base| -base),
        i64::try_from(0xffff_ffff_u64.saturating_sub(image.stack)).unwrap_or(0),
    );
    let frames = crate::frame::plan_frames(
        image, &flows, &plan, &addressed_bodies, tuning.taint, offloads, stack_room);
    let twins = crate::twin::plan(&image.bodies, &flows, threads.max(1));
    let promoted = frames.values().filter(|frame| frame.promoted).count();
    let specials = frames.keys().filter(|instance| instance.outer != 0).count();
    // 레코드 진입 스택 포인터는 이 실행의 스택 창 [스택 바닥, 스택 꼭대기] 안에 있다.
    // 창의 크기는 RLIMIT_STACK 이 정하므로 바닥을 geometry 에서 읽는다.
    let stack_range = (
        ::polytime_core::geometry::stack_base_for(image.width).unwrap_or(0),
        image.stack.saturating_add(1),
    );

    let lowering = Lowering {
        image,
        flows: &flows,
        frames: &frames,
        stack_range,
        host_call_width,
        sharp: self::stops(),
        annotate: crate::tune::knob("keep").is_some(),
        tuning,
        offloads,
        returned: statuses.returned,
        twins: &twins,
        vectors,
    };
    let instances: Vec<crate::frame::Instance> = frames.keys().copied().collect();
    let texts = self::lower_all(&lowering, &plan, &instances, threads.max(1))?;

    let mut text = String::with_capacity(texts.iter().map(String::len).sum::<usize>() + (1 << 20));
    self::header(&mut text);
    for piece in &texts {
        text.push_str(piece);
    }
    let mut variants: Vec<u64> = plan.site_answers.values().copied().collect();
    variants.push(plan.dispatch_answers);
    variants.sort_unstable();
    variants.dedup();
    for variant in variants {
        self::dispatch(&mut text, image, &plan, &addressed, variant);
    }
    text.push_str(&crate::slot_table(offloads));
    let works = self::entries(&mut text, image, &plan, statuses, offloads)?;
    Ok(Built {
        text,
        records: bodies.len(),
        works,
        promoted,
        specials,
    })
}

/// 벡터 레지스터를 함수마다 지역 `alloca` 로 둘 수 있는지.
///
/// 스레드 지역 뱅크의 벡터 레지스터는 함수 경계를 건너 값을 나를 수 있다. 몸체마다 진입과
/// 호출 뒤에서 시작하는 전방 자료 흐름으로, 모든 길이 쓴 벡터 레지스터 집합을 따라간다.
/// 모든 몸체의 모든 벡터 읽기가 그 집합 안의 레지스터를 읽으면 벡터 값은 한 함수의 진입과
/// 호출 사이에서 태어나고 끝난다. 그때 레지스터마다 함수 지역 `alloca` 를 두면 같은
/// 프로그램이고, LLVM 이 그 `alloca` 를 레지스터로 올려 단계마다 남던 뱅크 저장이 사라진다.
/// 한 몸체라도 집합 밖을 읽으면 모든 몸체가 뱅크를 쓴다.
pub(crate) fn local_vectors(flows: &[Flow], events: &[Vec<(u32, u8, bool)>]) -> bool {
    for (flow, recorded) in flows.iter().zip(events) {
        if recorded.is_empty() {
            continue;
        }
        let steps = flow.control.len();
        let blocks = flow.starts.len();
        let mut by_step: Vec<Vec<(u8, bool)>> = ::std::vec![Vec::new(); steps];
        for (step, register, write) in recorded {
            if let Some(held) = by_step.get_mut(*step as usize) {
                held.push((*register, *write));
            }
        }
        let calls = |step: usize| {
            let from = flow.offsets.get(step).copied().unwrap_or(0) as usize;
            let to = flow.offsets.get(step + 1).copied().unwrap_or(0) as usize;
            flow.events
                .get(from..to)
                .is_some_and(|held| held.iter().any(|event| matches!(event, Event::Call(_))))
        };
        let mut predecessors: Vec<Vec<usize>> = ::std::vec![Vec::new(); blocks];
        for (block, next) in flow.successors.iter().enumerate() {
            for to in next {
                if let Some(held) = predecessors.get_mut(*to as usize) {
                    held.push(block);
                }
            }
        }
        let mut out = ::std::vec![u32::MAX; blocks];
        let mut moved = true;
        while moved {
            moved = false;
            for block in 0..blocks {
                let mut written = if block == 0 {
                    0
                } else {
                    predecessors[block].iter().fold(u32::MAX, |held, from| held & out[*from])
                };
                let start = flow.starts.get(block).copied().unwrap_or(0) as usize;
                let end = flow.starts.get(block + 1).map_or(steps, |end| *end as usize);
                for step in start..end.min(steps) {
                    for (register, write) in &by_step[step] {
                        let bit = 1_u32 << (register & 31);
                        if *write {
                            written |= bit;
                        } else if written & bit == 0 {
                            return false;
                        }
                    }
                    if calls(step) {
                        written = 0;
                    }
                }
                if written != out[block] {
                    out[block] = written;
                    moved = true;
                }
            }
        }
    }
    true
}

/// 몸체들을 여러 스레드에 나눠 옮긴다.
fn lower_all(
    lowering: &Lowering<'_>,
    plan: &Plan,
    instances: &[crate::frame::Instance],
    threads: usize,
) -> Result<Vec<String>> {
    let count = instances.len();
    let chunk = count.div_ceil(threads).max(1);
    let results: Vec<Result<Vec<String>>> = thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut start = 0;
        while start < count {
            let end = (start + chunk).min(count);
            handles.push(scope.spawn(move || {
                let mut out = Vec::with_capacity(end - start);
                for instance in instances.get(start..end).unwrap_or_default() {
                    out.push(lowering.lower(*instance, plan, false)?.text);
                }
                Ok(out)
            }));
            start = end;
        }
        handles
            .into_iter()
            .map(|handle| match handle.join() {
                Ok(result) => result,
                Err(_) => Err(::wasm_direct_core::error::error!(
                    Other,
                    "a lowering thread stopped"
                )),
            })
            .collect()
    });
    let mut texts = Vec::with_capacity(count);
    for result in results {
        texts.extend(result?);
    }
    Ok(texts)
}

/// 선언, 메타데이터, 속성.
fn header(out: &mut String) {
    // 호스트 실행 파일이 이 스레드 지역 변수를 정의하므로 변수는 정적 TLS 블록에
    // 선다. 선언에 `initialexec` 모델을 붙인다: 진입점은 GOT 의 TLS 오프셋 한 칸과
    // `%fs` 기준 적재 한 번으로 기준을 읽는다.
    let base = quoted(LINEAR_MEMORY_BASE_SYMBOL);
    let _ = writeln!(
        out,
        "source_filename = \"polytime-llvm-aot\"\n\
         target triple = \"x86_64-unknown-linux-gnu\"\n\n\
         {base} = external thread_local(initialexec) global i64, align 8\n\n\
         @polytime.vectors = internal thread_local global [32 x i128] zeroinitializer, align 16\n\
         declare ptr @llvm.threadlocal.address.p0(ptr)\n\
         declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)\n\
         declare void @llvm.memmove.p0.p0.i64(ptr, ptr, i64, i1)\n\
         declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)\n\
         declare i32 @memcmp(ptr, ptr, i64)\n\
         declare void @llvm.ubsantrap(i8)\n\
         declare i64 @write(i32, ptr, i64)"
    );
    for ty in ["i16", "i32", "i64"] {
        let _ = writeln!(out, "declare {ty} @llvm.bswap.{ty}({ty})");
    }
    for (ty, suffix) in [("float", "f32"), ("double", "f64")] {
        for operation in ["sqrt", "trunc", "floor", "ceil", "roundeven"] {
            let _ = writeln!(out, "declare {ty} @llvm.{operation}.{suffix}({ty})");
        }
        for operation in ["maximum", "minimum"] {
            let _ = writeln!(out, "declare {ty} @llvm.{operation}.{suffix}({ty}, {ty})");
        }
    }
    for ty in ["i8", "i16", "i32", "i64"] {
        let _ = writeln!(
            out,
            "declare {ty} @llvm.ctlz.{ty}({ty}, i1)\n\
             declare {ty} @llvm.cttz.{ty}({ty}, i1)\n\
             declare {ty} @llvm.ctpop.{ty}({ty})\n\
             declare {ty} @llvm.abs.{ty}({ty}, i1)\n\
             declare {ty} @llvm.fshl.{ty}({ty}, {ty}, {ty})\n\
             declare {ty} @llvm.fshr.{ty}({ty}, {ty}, {ty})"
        );
    }
    for ty in ["i16", "i32", "i64"] {
        for (float, suffix) in [("float", "f32"), ("double", "f64")] {
            for kind in ["si", "ui"] {
                let _ = writeln!(
                    out,
                    "declare {ty} @llvm.fpto{kind}.sat.{ty}.{suffix}({float})"
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "declare i32 {}()\n\
         declare void {}(i32)\n\
         declare void {}(i32)\n\
         declare void {}()\n\
         declare i32 {}(ptr, ptr, i64)",
        quoted(RUNTIME_WORK_READ_SYMBOL),
        quoted(RUNTIME_WORK_ABORT_SYMBOL),
        quoted(RUNTIME_WORK_WAKE_SYMBOL),
        quoted(RUNTIME_WORK_WAKE_CURRENT_SYMBOL),
        quoted(EPIPE_RUN_HOST_SYMBOL),
    );
    for descriptor in ::polyasm_format::syscall::DESCRIPTORS {
        let named = descriptor.id().to_byte();
        let _ = writeln!(
            out,
            "declare i64 {}(ptr, ptr)",
            quoted(&format!("{HOST_CALL_SYMBOL_PREFIX}{named}"))
        );
    }
    for row in ::polyasm_format::operator::ROWS {
        let _ = writeln!(
            out,
            "declare i64 {}(i64, ptr) nounwind",
            quoted(&::polytime_machine_host::library::operator_symbol(row))
        );
    }
    for row in ::polytime_core::elementary::ROWS {
        let operands = match ::polytime_core::elementary::arity(row) {
            Some(::polytime_core::elementary::Arity::Binary) => "i64, i64",
            _ => "i64",
        };
        let _ = writeln!(
            out,
            "declare i64 {}({operands}) nounwind willreturn memory(none)",
            quoted(&::polytime_machine_host::library::elementary_symbol(row))
        );
    }
    let _ = writeln!(
        out,
        "\n!0 = !{{!\"branch_weights\", i32 1, i32 1048575}}\n\
         attributes #0 = {{ nounwind }}\n\
         attributes #1 = {{ nounwind }}\n\
         attributes #2 = {{ noinline }}\n\
         attributes #3 = {{ nounwind alwaysinline }}\n"
    );
}

/// 간접 호출 분배 함수: 대상 카운터마다 한 갈래.
fn dispatch(
    out: &mut String,
    image: &Image,
    plan: &Plan,
    addressed: &[(u32, usize)],
    variant: u64,
) {
    let sharp = self::stops();
    let answer = answer_type(variant, sharp);
    let _ = write!(
        out,
        "define internal fastcc {answer} @polytime.dispatch.{variant:x}(i32 %pc, ptr %m, i64 %sp"
    );
    for bit in bits(plan.dispatch_in) {
        let _ = write!(out, ", i64 %p{bit}");
    }
    let _ = write!(out, ") #0 {{\nentry:\n  switch i32 %pc, label %miss [");
    for (at, (pc, _)) in addressed.iter().enumerate() {
        let _ = write!(out, "\n    i32 {}, label %c{at}", *pc as i32);
    }
    let _ = writeln!(out, " ]");
    for (at, (_, index)) in addressed.iter().enumerate() {
        let live_in = plan.live_in.get(*index).copied().unwrap_or(0);
        let answers = plan.used_answers.get(*index).copied().unwrap_or(0);
        let target = answer_type(answers, sharp);
        let symbol = record_symbol(image, *index);
        let mut arguments = String::from("ptr %m, i64 %sp");
        for bit in bits(live_in) {
            let _ = write!(arguments, ", i64 %p{bit}");
        }
        if answers == variant {
            if sharp && answers == 0 {
                let _ = writeln!(out, "c{at}:\n  tail call fastcc void {symbol}({arguments}) #2\n  ret void");
            } else {
                let _ = writeln!(
                    out,
                    "c{at}:\n  %r{at} = tail call fastcc {target} {symbol}({arguments}) #2\n  ret {answer} %r{at}"
                );
            }
            continue;
        }
        let result = format!("%r{at}");
        if sharp && answers == 0 {
            let _ = writeln!(out, "c{at}:\n  call fastcc void {symbol}({arguments}) #2");
        } else {
            let _ = writeln!(out, "c{at}:\n  {result} = call fastcc {target} {symbol}({arguments}) #2");
        }
        if !sharp {
            let _ = writeln!(out, "  %s{at} = extractvalue {target} {result}, 0");
        }
        let own: Vec<u8> = bits(answers).collect();
        let mut values = Vec::new();
        for (k, bit) in bits(variant).enumerate() {
            let value = match own.iter().position(|held| *held == bit) {
                Some(from) => match answer_part(answers, sharp, &result, from) {
                    Some(part) => {
                        let _ = writeln!(out, "  %v{at}.{k} = {part}");
                        format!("%v{at}.{k}")
                    }
                    None => result.clone(),
                },
                None => String::from("0"),
            };
            values.push(value);
        }
        if sharp {
            answer_return(out, variant, sharp, &values, &format!("%a{at}"));
            continue;
        }
        let mut last = format!("%a{at}.0");
        let _ = writeln!(out, "  {last} = insertvalue {answer} poison, i32 %s{at}, 0");
        for (k, value) in values.iter().enumerate() {
            let _ = writeln!(
                out,
                "  %a{at}.{} = insertvalue {answer} {last}, i64 {value}, {}",
                k + 1,
                k + 1
            );
            last = format!("%a{at}.{}", k + 1);
        }
        let _ = writeln!(out, "  ret {answer} {last}");
    }
    if sharp {
        let _ = writeln!(out, "miss:\n  call void @llvm.ubsantrap(i8 8)\n  unreachable\n}}\n");
        return;
    }
    let _ = writeln!(
        out,
        "miss:\n  %mr = insertvalue {answer} poison, i32 1, 0\n  ret {answer} %mr\n}}\n"
    );
}

/// 진입 함수가 레코드 하나를 부르는 문장을 쓰고 (상태, x0) 식을 돌려준다.
///
/// 레코드의 답 집합이 x0 을 빼면 넘긴 x0 이 답이다. 몸체가 빈
/// 레코드는 트랩 상태 1 과 답 0 이다.
fn entry_call(
    out: &mut String,
    image: &Image,
    plan: &Plan,
    record: u32,
    stack: u64,
    arguments: &[(u8, &str)],
    name: &str,
) -> (String, String) {
    let Some(index) = image.by_record.get(&record).copied() else {
        return (String::from("1"), String::from("0"));
    };
    let sharp = self::stops();
    let live_in = plan.live_in.get(index).copied().unwrap_or(0);
    let answers = plan.used_answers.get(index).copied().unwrap_or(0);
    let answer = answer_type(answers, sharp);
    let symbol = record_symbol(image, index);
    let mut listed = String::new();
    for bit in bits(live_in) {
        let value = arguments
            .iter()
            .find(|(held, _)| *held == bit)
            .map_or("0", |(_, value)| *value);
        let _ = write!(listed, ", i64 {value}");
    }
    if sharp && answers == 0 {
        let _ = writeln!(out, "  call fastcc void {symbol}(ptr %m, i64 {stack}{listed})");
    } else {
        let _ = writeln!(out, "  %{name} = call fastcc {answer} {symbol}(ptr %m, i64 {stack}{listed})");
    }
    let status = if sharp {
        String::from("0")
    } else {
        let _ = writeln!(out, "  %{name}.s = extractvalue {answer} %{name}, 0");
        format!("%{name}.s")
    };
    let zero = if answers & 1 != 0 {
        match answer_part(answers, sharp, &format!("%{name}"), 0) {
            Some(part) => {
                let _ = writeln!(out, "  %{name}.x0 = {part}");
                format!("%{name}.x0")
            }
            None => format!("%{name}"),
        }
    } else {
        arguments
            .iter()
            .find(|(held, _)| *held == 0)
            .map_or_else(|| String::from("0"), |(_, value)| String::from(*value))
    };
    (status, zero)
}

/// 스레드 지역 기준 읽기.
fn prologue(out: &mut String) {
    let _ = writeln!(
        out,
        "entry:\n  %bp = call ptr @llvm.threadlocal.address.p0(ptr {})\n  %bi = load i64, ptr %bp, align 8\n  %m = inttoptr i64 %bi to ptr",
        quoted(LINEAR_MEMORY_BASE_SYMBOL)
    );
}

/// 역할 진입점, 매니페스트, 힙 진입점.
#[allow(clippy::too_many_lines)]
fn entries(out: &mut String, image: &Image, plan: &Plan, statuses: Statuses,
    offloads: &[crate::OffloadBinding]) -> Result<usize> {
    let lifecycle = &image.lifecycle;
    let stack = image.stack;
    let heap = lifecycle.heap_alloc;
    let field_bytes = ::polytime_core::consts::guest_layout_field_bytes(image.width);
    let layout_bytes = ::polytime_core::consts::guest_layout_bytes(image.width);
    let layout_align = ::polytime_core::consts::guest_layout_align(image.width);
    let fields = ::polytime_core::consts::GUEST_LAYOUT_FIELDS;
    let field_type = match image.width {
        PointerWidth::Bits32 => "i32",
        PointerWidth::Bits64 => "i64",
    };
    let mut published = 0;
    for (ordinal, work) in lifecycle.works.iter().enumerate() {
        let Some(label) = image.name_of(work.function(Role::Start)) else {
            bail!(
                InvalidData,
                "the record work {:#010x} begins at lacks a name",
                work.id
            )
        };
        let Some((namespace, name)) = work_label(&label, Role::Start) else {
            bail!(
                InvalidData,
                "the record work {:#010x} begins at lacks a namespace and name",
                work.id
            )
        };
        published += 1;
        let symbol_of = |kind: &str| quoted(&::wasm_direct_core::dylib::get_symbol(namespace, name, kind));

        let manifest = work.published_manifest();
        let mut literal = String::new();
        for byte in &manifest {
            if (0x20..0x7f).contains(byte) && *byte != b'"' && *byte != b'\\' {
                literal.push(char::from(*byte));
            } else {
                let _ = write!(literal, "\\{byte:02X}");
            }
        }
        let held = quoted(&format!(".guest.work.manifest.{ordinal}"));
        let _ = writeln!(
            out,
            "{held} = private unnamed_addr constant [{} x i8] c\"{literal}\", align 1\n\
             define ptr {}() #1 {{\nentry:\n  ret ptr {held}\n}}\n\
             define i64 {}() #1 {{\nentry:\n  ret i64 {}\n}}\n",
            manifest.len(),
            symbol_of(MANIFEST_POINTER_KIND),
            symbol_of(MANIFEST_LENGTH_KIND),
            manifest.len(),
        );

        for role in Work::roles() {
            let record = work.function(role);
            if record == NO_FUNCTION {
                bail!(
                    InvalidData,
                    "the work {namespace}::{name} lacks a record for its {} role",
                    Work::kind(role)
                )
            }
            let symbol = symbol_of(Work::kind(role));
            match role {
                Role::Alloc => {
                    let _ = writeln!(out, "define ptr {symbol}(ptr %layout) #1 {{");
                    self::prologue(out);
                    let lb = format!("{layout_bytes}");
                    let la = format!("{layout_align}");
                    let (heap_status, heap_zero) = self::entry_call(
                        out, image, plan, heap, stack, &[(0, &lb), (1, &la)], "h",
                    );
                    let _ = writeln!(
                        out,
                        "  %hok = icmp eq i32 {heap_status}, 0\n  br i1 %hok, label %go, label %fail\ngo:\n  %block = add i64 {heap_zero}, 0"
                    );
                    let (status, zero) = self::entry_call(
                        out, image, plan, record, stack, &[(0, "%block")], "r",
                    );
                    let _ = writeln!(
                        out,
                        "  %rok = icmp eq i32 {status}, 0\n  br i1 %rok, label %copy, label %fail\ncopy:\n  %state = add i64 {zero}, 0"
                    );
                    let _ = writeln!(out, "  %lb = getelementptr i8, ptr %m, i64 %block");
                    if let Some(at) = offloads.iter().position(|binding| binding.host_access_entry != 0) {
                        let _ = writeln!(out,
                            "  %ha = load ptr, ptr {}, align 8\n  %hc = load ptr, ptr {}, align 8\n  %hb = ptrtoint ptr %lb to i64\n  %hs = call i64 %ha(ptr %hc, i64 %hb, i64 {})\n  %hok2 = icmp eq i64 %hs, 0\n  br i1 %hok2, label %fields, label %fail\nfields:",
                            crate::slot_address(offloads, at, 2), crate::slot_address(offloads, at, 1), fields * field_bytes);
                    }
                    for field in 0..fields {
                        let _ = writeln!(
                            out,
                            "  %fp{field} = getelementptr i8, ptr %lb, i64 {}\n  %fv{field} = load {field_type}, ptr %fp{field}, align 1",
                            field * field_bytes
                        );
                        let wide = if field_type == "i64" {
                            format!("%fv{field}")
                        } else {
                            let _ = writeln!(out, "  %fw{field} = zext i32 %fv{field} to i64");
                            format!("%fw{field}")
                        };
                        let _ = writeln!(
                            out,
                            "  %dp{field} = getelementptr i8, ptr %layout, i64 {}\n  store i64 {wide}, ptr %dp{field}, align 8",
                            field * 8
                        );
                    }
                    let _ = writeln!(
                        out,
                        "  %zero = icmp eq i64 %state, 0\n  %sp = getelementptr i8, ptr %m, i64 %state\n  %res = select i1 %zero, ptr null, ptr %sp\n  ret ptr %res\nfail:\n  ret ptr null\n}}\n"
                    );
                }
                Role::Start | Role::Poll => {
                    let _ = writeln!(out, "define i8 {symbol}(ptr %p) #1 {{");
                    self::prologue(out);
                    let _ = writeln!(out, "  %pi = ptrtoint ptr %p to i64\n  %g = sub i64 %pi, %bi");
                    let (status, zero) = self::entry_call(
                        out, image, plan, record, stack, &[(0, "%g")], "r",
                    );
                    let _ = writeln!(
                        out,
                        "  %nz = icmp ne i64 {zero}, 0\n  %ready = zext i1 %nz to i8\n  %bad = icmp ne i32 {status}, 0\n  %res = select i1 %bad, i8 2, i8 %ready\n  ret i8 %res\n}}\n"
                    );
                }
                Role::Drop | Role::Dealloc => {
                    let _ = writeln!(out, "define void {symbol}(ptr %p) #1 {{");
                    self::prologue(out);
                    let _ = writeln!(out, "  %pi = ptrtoint ptr %p to i64\n  %g = sub i64 %pi, %bi");
                    let _ = self::entry_call(out, image, plan, record, stack, &[(0, "%g")], "r");
                    let _ = writeln!(out, "  ret void\n}}\n");
                }
            }
        }
    }

    for (label, record) in [
        ("polytime_heap_alloc", lifecycle.heap_alloc),
        ("polytime_heap_dealloc", lifecycle.heap_dealloc),
    ] {
        let _ = writeln!(out, "define i32 @{label}(ptr %w) #1 {{");
        self::prologue(out);
        let _ = writeln!(
            out,
            "  %w0 = load i64, ptr %w, align 8\n  %w1p = getelementptr i8, ptr %w, i64 8\n  %w1 = load i64, ptr %w1p, align 8\n  %w2p = getelementptr i8, ptr %w, i64 16\n  %w2 = load i64, ptr %w2p, align 8"
        );
        let (status, zero) = self::entry_call(
            out,
            image,
            plan,
            record,
            stack,
            &[(0, "%w0"), (1, "%w1"), (2, "%w2")],
            "r",
        );
        let _ = writeln!(
            out,
            "  store i64 {zero}, ptr %w, align 8\n  %ok = icmp eq i32 {status}, 0\n  %st = select i1 %ok, i32 {}, i32 {}\n  ret i32 %st\n}}\n",
            statuses.returned, statuses.trapped
        );
    }
    Ok(published)
}
