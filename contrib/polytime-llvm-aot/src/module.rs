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
    work::{NO_FUNCTION, Role, Work},
};
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    flow::{self, Flow, Plan},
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
/// `POLYTIME_LLVM_AOT_TRAP=status` 는 `{ i32 상태, i64 답... }` 반환으로 트랩
/// 상태 1 을 진입점까지 돌려보내는 길을 고른다.
pub(crate) fn stops() -> bool {
    ::std::env::var("POLYTIME_LLVM_AOT_TRAP").map_or(true, |mode| mode != "status")
}

/// 선형 메모리 기준을 담은 스레드 지역 변수.
const LINEAR_MEMORY_BASE: &str = "wasm-direct::polytime::linear-memory-base";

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
        let admitted = caller.zip(target).is_some_and(|(caller, target)| {
            image.bodies.steps()[::polytime_backend_jit::analysis::Bodies::range(caller)]
                .iter().any(|step| step.pc == binding.call_pc && step.target == Some(target.first))
        });
        if !admitted { bail!(InvalidData, "resident binding requires its original source call site") }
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
        };
        let mut recorded = Vec::with_capacity(bodies.len());
        for own in 0..bodies.len() {
            recorded.push(lowering.lower(crate::frame::Instance::plain(own), &empty, true)?);
        }
        recorded
    };
    for (flow, lowered) in flows.iter_mut().zip(recorded) {
        flow.events = lowered.events;
        flow.offsets = lowered.offsets;
    }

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
    let mut entry = image.declared_params.clone();
    for seed in &seeds {
        if let Some(slot) = entry.get_mut(*seed) {
            *slot |= 0b111;
        }
    }
    for work in &lifecycle.works {
        for role in [Role::Drop, Role::Dealloc] {
            if let Some(slot) = image
                .by_record
                .get(&work.function(role))
                .and_then(|index| entry.get_mut(*index))
            {
                *slot |= 0b1;
            }
        }
    }
    flow::define(&mut flows, &entry, &image.declared_returns, &addressed_bodies);
    let plan = flow::solve(&flows, &addressed_bodies, &seeds);
    let frames = crate::frame::plan_frames(
        image, &flows, &plan, &addressed_bodies, tuning.taint, offloads);
    let promoted = frames.values().filter(|frame| frame.promoted).count();
    let specials = frames.keys().filter(|instance| instance.outer != 0).count();
    let stack_range = (
        image.stack.saturating_sub(1 << 24),
        image.stack.saturating_add(1),
    );

    let lowering = Lowering {
        image,
        flows: &flows,
        frames: &frames,
        stack_range,
        host_call_width,
        sharp: self::stops(),
        annotate: ::std::env::var_os("POLYTIME_LLVM_AOT_KEEP_IR").is_some(),
        tuning,
        offloads,
        returned: statuses.returned,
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
    let works = self::entries(&mut text, image, &plan, statuses)?;
    Ok(Built {
        text,
        records: bodies.len(),
        works,
        promoted,
        specials,
    })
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
    let base = quoted(LINEAR_MEMORY_BASE);
    let _ = writeln!(
        out,
        "source_filename = \"polytime-llvm-aot\"\n\
         target triple = \"x86_64-unknown-linux-gnu\"\n\n\
         {base} = external thread_local global i64, align 8\n\n\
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
         declare void {}()",
        quoted("wasm-direct::runtime::current::id"),
        quoted("wasm-direct::runtime::abort"),
        quoted("wasm-direct::runtime::wake"),
        quoted("wasm-direct::runtime::current::wake"),
    );
    for descriptor in ::polyasm_format::syscall::DESCRIPTORS {
        let named = descriptor.id().to_byte();
        let _ = writeln!(
            out,
            "declare i64 {}(ptr, ptr)",
            quoted(&format!("wasm-direct::polytime::host-call::{named}"))
        );
    }
    // 코드 생성은 크기를 실행 때 정하는 `llvm.memcpy` 를 `memcpy` 호출로 낸다.
    // 이 공유 객체는 `-nostdlib` 로 링크하므로 그 호출은 판 이름이 빠진 참조가
    // 되고, 동적 링커는 가장 오래된 판 `memcpy@GLIBC_2.2.5` 에 잇는다. 그 판은
    // 모든 x86_64 CPU 에서 같은 SSE2 복사다. 공유 객체 안에 숨은 `memcpy` 를 두어
    // 호출을 `memmove` 로 넘긴다: `memmove` 는 판이 하나이고 CPU 에 맞는 복사를
    // 고르며, 서로 떨어진 두 영역의 복사에서 `memcpy` 와 같은 바이트를 쓴다. 몸체의
    // `no-builtins` 는 이 `memmove` 를 `memmove` 로 그대로 둔다.
    let _ = writeln!(
        out,
        "declare ptr @memmove(ptr, ptr, i64)\n\
         define hidden ptr @memcpy(ptr %d, ptr %s, i64 %n) #4 {{\n\
         entry:\n  %r = tail call ptr @memmove(ptr %d, ptr %s, i64 %n)\n  ret ptr %r\n}}"
    );
    let _ = writeln!(
        out,
        "\n!0 = !{{!\"branch_weights\", i32 1, i32 1048575}}\n\
         attributes #0 = {{ nounwind }}\n\
         attributes #1 = {{ nounwind }}\n\
         attributes #2 = {{ noinline }}\n\
         attributes #3 = {{ nounwind alwaysinline }}\n\
         attributes #4 = {{ nounwind \"no-builtins\" }}\n"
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
        quoted(LINEAR_MEMORY_BASE)
    );
}

/// 역할 진입점, 매니페스트, 힙 진입점.
#[allow(clippy::too_many_lines)]
fn entries(out: &mut String, image: &Image, plan: &Plan, statuses: Statuses) -> Result<usize> {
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
        let Some((namespace, name)) = self::work_label(&label, Role::Start) else {
            bail!(
                InvalidData,
                "the record work {:#010x} begins at lacks a namespace and name",
                work.id
            )
        };
        published += 1;
        let symbol_of = |kind: &str| quoted(&format!("wasm-direct::guest::{namespace}::{name}::{kind}"));

        let mut manifest = work.manifest.clone();
        if manifest.last() != Some(&0) {
            manifest.push(0);
        }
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
            symbol_of("manifest-ptr"),
            symbol_of("manifest-len"),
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

/// 레코드 이름 `wasm-direct::guest::<ns>::<name>::<role>` 에서 작업 이름을 읽는다.
fn work_label(record: &str, role: Role) -> Option<(&str, &str)> {
    let label = record.strip_prefix("wasm-direct::guest::")?;
    let (label, held) = label.rsplit_once("::")?;
    if held != Work::kind(role) {
        return None;
    }
    let (namespace, name) = label.split_once("::")?;
    if namespace.is_empty() || name.is_empty() {
        return None;
    }
    Some((namespace, name))
}
