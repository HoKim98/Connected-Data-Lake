//! 레코드 한 개를 LLVM IR 함수 한 개로 옮긴다.
//!
//! 게스트 레지스터는 함수 머리의 `alloca` 이고 LLVM 의 mem2reg 가 SSA 로
//! 올린다. 모든 `Ret` 단계는 함수 끝의 반환 블록 `ret` 하나로 가고, 그 블록이 답
//! 레지스터를 읽어 답을 만든다. 게스트 메모리 접근은 선형 메모리 기준 포인터 `%m` 에서
//! `zext32(base) + sext(disp)` 만큼 떨어진 곳을 1 바이트 정렬로 읽고 쓴다.
//! 같은 함수가 두 방식으로 돈다. 기록 방식은 단계마다 레지스터 사건만
//! 모으고, 방출 방식은 [`crate::flow::Plan`] 이 정한 서명으로 IR 을 쓴다.

use ::std::{
    fmt::Write as _,
    format,
    string::{String, ToString},
    vec::Vec,
};

use ::polyasm_format::{
    access::{AddressFamily, Direction, Value},
    bank::Bank,
    convert::{Conversion, OutOfRange},
    executable::{AtomicOperation, ByteOrder, Opcode, OperandLayout},
    frame::Frame as FrameMove,
    immediate::Immediate,
    width::Width,
};
use ::polytime_backend_jit::analysis::steps::{Body, Step};
use ::polytime_machine_host::library::{
    EPIPE_RUN_HOST_SYMBOL, HOST_CALL_SYMBOL_PREFIX, RUNTIME_WORK_ABORT_SYMBOL,
    RUNTIME_WORK_READ_SYMBOL, RUNTIME_WORK_WAKE_CURRENT_SYMBOL, RUNTIME_WORK_WAKE_SYMBOL,
};
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    flow::{ANSWER_MASK, Callee, Control, Event, Flow, Plan, STACK_REGISTER},
    frame::{Canon, Doomed, FramePlan, Instance, Redirect},
    image::Image,
    twin::{Bound, Guard, Twin},
};

/// 이 인스턴스에서 두 벌로 옮기는 반복 하나 ([`crate::twin`]).
#[derive(Clone, Debug)]
struct Active {
    /// 머리 블록의 첫 단계.
    header: u32,
    /// 블록마다 반복 안에 드는지.
    inside: Vec<bool>,
    /// 빠른 벌로 들어가기 전에 보는 조건.
    guards: Vec<Guard>,
    /// 덧셈 단계마다 (세는 값인지, 반복 내내 같은 항의 슬롯, 잇는 덧셈 단계).
    marks: ::std::collections::BTreeMap<u32, (bool, usize, Option<u32>)>,
    /// 다른 덧셈이 잇는 덧셈 단계: 빠른 벌이 합의 두 항을 `%c<단계>.b`, `%c<단계>.o` 에 둔다.
    sources: ::std::collections::BTreeSet<u32>,
    /// 세는 값 레지스터: 빠른 벌의 모든 자리에서 값이 `2^32` 보다 작다.
    counters: u64,
    /// 빠른 벌에서 늘 같은 쪽으로 가는 가지 단계마다 가지를 타는지.
    known: ::std::collections::BTreeMap<u32, bool>,
}

/// 함수 하나를 쓰는 동안의 상태.
pub(crate) struct Fx<'p> {
    text: String,
    side: String,
    count: u32,
    label: String,
    traps: Vec<(String, String)>,
    recording: bool,
    pub(crate) events: Vec<Event>,
    used: u64,
    splits: u32,
    host_file: bool,
    plan: &'p Plan,
    own: usize,
    frame: Option<&'p FramePlan>,
    /// 트랩 자리를 바로 멈추는 명령으로 쓸 때의 종류 번호.
    sharp: Option<u8>,
    /// 지금 옮기는 단계의 (레코드, 카운터).
    site: (u32, u32),
    /// 지금 옮기는 단계의 몸체 안 순번.
    step: u32,
    /// 함수 밖에 둘 전역 정의.
    globals: String,
    /// 지금 블록이 트랩으로만 끝나는지.
    doomed: bool,
    /// 인스턴스가 호출자 프레임 주소를 받는 인자 레지스터 집합.
    outer: u64,
    /// 인스턴스의 부르는 자리별 사본 번호.
    clone: u32,
    /// 반환 블록으로 가는 가지가 있는지.
    returns: bool,
    /// 두 벌로 옮기는 반복.
    twins: Vec<Active>,
    /// 지금 빠른 벌을 쓰는 반복의 순번.
    copy: Option<usize>,
    /// 빠른 벌에서 32 비트 안에 머무는 합을 든 레지스터와 두 항 (반복 내내 같은 항들의
    /// 합인 `i64` 값, 다른 항인 `i32` 값).
    pending: ::std::collections::BTreeMap<u8, (String, String)>,
    /// 빠른 벌이 합의 두 항을 담는 `alloca` 를 쓰는 덧셈 단계.
    chained: ::std::collections::BTreeSet<u32>,
    /// 빠른 벌에서 값이 `2^32` 보다 작은 레지스터: 낮은 32 비트의 0 확장이 값 그 자체다.
    narrow: u64,
    /// 옮긴 프레임 전체를 진입 때 0 으로 채우는지. 0 채우기 계획에 적힌 가지 밖에서
    /// 프레임을 게스트 스택에 적는 가지가 이 값을 켠다.
    whole: bool,
    /// 벡터 레지스터를 함수 지역 `alloca` 로 두는지 ([`Lowering::vectors`]).
    local_vectors: bool,
    /// 지역 `alloca` 로 둔 벡터 레지스터.
    vectors_used: u32,
    /// 기록할 때 벡터 레지스터 읽기와 쓰기: (단계, 레지스터, 쓰기인지), 방출 순서대로.
    vector_events: Vec<(u32, u8, bool)>,
}

impl<'p> Fx<'p> {
    fn new(plan: &'p Plan, recording: bool, own: usize, frame: Option<&'p FramePlan>) -> Self {
        Self {
            text: String::with_capacity(if recording { 0 } else { 1 << 14 }),
            side: String::new(),
            count: 0,
            label: String::from("entry"),
            traps: Vec::new(),
            recording,
            events: Vec::new(),
            used: 1 << STACK_REGISTER,
            splits: 0,
            host_file: false,
            plan,
            own,
            frame: frame.filter(|_| !recording),
            sharp: None,
            site: (0, 0),
            step: 0,
            globals: String::new(),
            doomed: false,
            outer: 0,
            clone: 0,
            returns: false,
            twins: Vec::new(),
            copy: None,
            pending: ::std::collections::BTreeMap::new(),
            chained: ::std::collections::BTreeSet::new(),
            narrow: 0,
            whole: false,
            local_vectors: false,
            vectors_used: 0,
            vector_events: Vec::new(),
        }
    }

    /// 빠른 벌에서 `register` 의 값이 `2^32` 보다 작은지.
    fn is_narrow(&self, register: u8) -> bool {
        self.copy.is_some() && register < 64 && self.narrow & (1_u64 << register) != 0
    }

    /// 빠른 벌에서 지금 단계에 붙은 덧셈 표시: (세는 값인지, 반복 내내 같은 항의 슬롯,
    /// 잇는 덧셈 단계).
    fn mark(&self) -> Option<(bool, usize, Option<u32>)> {
        let at = self.copy?;
        self.twins.get(at)?.marks.get(&self.step).copied()
    }

    /// 빠른 벌에서 다른 덧셈이 지금 덧셈 단계를 잇는지.
    fn is_source(&self) -> bool {
        self.copy
            .and_then(|at| self.twins.get(at))
            .is_some_and(|twin| twin.sources.contains(&self.step))
    }

    /// 빠른 벌에서 지금 가지 단계가 늘 가지를 타는지 (`Some(true)`), 늘 지나치는지.
    fn known(&self) -> Option<bool> {
        let at = self.copy?;
        self.twins.get(at)?.known.get(&self.step).copied()
    }

    /// 빠른 벌에서 `from` 의 합을 `into` 로 옮긴다 (복사와 `Zext32`).
    fn carry(&mut self, from: u8, into: u8) {
        if self.copy.is_none() {
            return;
        }
        if let Some(held) = self.pending.get(&from).cloned() {
            self.pending.insert(into, held);
        }
        if self.is_narrow(from) {
            self.narrow |= 1_u64 << into;
        }
    }

    /// 단계 하나의 주소 피연산자가 가는 곳.
    fn redirect(&self, index: u32, slot: usize) -> Redirect {
        self.frame
            .and_then(|frame| frame.redirects.get(index as usize))
            .and_then(|held| held.get(slot))
            .copied()
            .unwrap_or(Redirect::Guest)
    }

    /// 구역 하나의 `alloca` 이름과 시작 오프셋. 구역이 없으면 프레임 한 덩어리다.
    fn region(&self, region: Option<usize>) -> (String, i64) {
        let Some(frame) = self.frame else {
            return (String::from("%frame"), 0);
        };
        match region.and_then(|region| frame.regions.get(region).map(|held| (region, held.0))) {
            Some((region, start)) => (format!("%frame.{region}"), start),
            None => (String::from("%frame"), frame.low),
        }
    }

    /// 지금 단계의 주소 슬롯 하나가 닿는 구역.
    fn zone(&self, slot: u8) -> Option<usize> {
        self.frame.and_then(|frame| frame.zones.get(&(self.step, slot)).copied())
    }

    /// 프레임 안 고정 위치의 포인터.
    fn frame_at(&mut self, at: i64) -> String {
        let region = self.frame.and_then(|frame| frame.region_of(at));
        let (name, start) = self.region(region);
        self.op(format_args!(
            "getelementptr inbounds i8, ptr {name}, i64 {}",
            at - start
        ))
    }

    /// 게스트 주소 값 하나를 구역 `region` (없으면 한 덩어리) 의 포인터로 바꾼다.
    ///
    /// 구역 안 거리 `address - sp - start` 를 정수로 먼저 셈하고 `getelementptr inbounds`
    /// 하나로 더한다: 구역 `alloca` 안에 서는 접근만 이 길로 오므로 그 거리는
    /// `[0, 구역 크기)` 안에 선다. `address - sp` 는 음수여서 `alloca` 앞을 가리키므로,
    /// 거리를 한 번에 더하는 한 단계가 `inbounds` 의 조건을 지킨다.
    fn frame_dynamic(&mut self, address: &str, region: Option<usize>) -> String {
        let (name, start) = self.region(region);
        let relative = self.op(format_args!("sub i64 {address}, %sp"));
        let inside = if start == 0 {
            relative
        } else {
            self.op(format_args!("add i64 {relative}, {}", -start))
        };
        self.op(format_args!("getelementptr inbounds i8, ptr {name}, i64 {inside}"))
    }

    /// 게스트 주소 값 하나를 호출자 프레임 포인터로 바꾼다.
    fn outer_dynamic(&mut self, address: &str) -> String {
        let relative = self.op(format_args!("sub i64 {address}, %cb"));
        self.op(format_args!("getelementptr inbounds i8, ptr %cf, i64 {relative}"))
    }

    /// 받은 인자 레지스터 값에서 고정 거리만큼 떨어진 호출자 프레임 포인터.
    fn outer_at(&mut self, from: u8, at: i64) -> String {
        let address = self.op(format_args!("add i64 %p{from}, {at}"));
        self.outer_dynamic(&address)
    }

    /// 게스트 주소 값 하나를 행선지에 맞는 host 포인터로 바꾼다. `slot` 은 지금 단계의
    /// 주소 슬롯이다.
    fn mapped(&mut self, redirect: Redirect, address: &str, slot: u8) -> String {
        match redirect {
            Redirect::Outer => self.outer_dynamic(address),
            Redirect::OuterAt(from, at) => self.outer_at(from, at),
            Redirect::Dynamic => self.frame_dynamic(address, self.zone(slot)),
            Redirect::Direct(at) => {
                let region = self.frame.and_then(|frame| frame.region_of(at));
                self.frame_dynamic(address, region)
            }
            Redirect::Guest => {
                self.op(format_args!("getelementptr i8, ptr %m, i64 {address}"))
            }
        }
    }

    /// 대량 메모리 연산 주소 하나의 포인터.
    fn memory_pointer(&mut self, index: u32, slot: usize, address: &str) -> String {
        let redirect = self.redirect(index, slot);
        self.mapped(redirect, address, slot as u8)
    }

    fn fresh(&mut self) -> String {
        let at = self.count;
        self.count += 1;
        format!("%t{at}")
    }

    fn line(&mut self, words: ::core::fmt::Arguments<'_>) {
        if self.recording {
            return;
        }
        let _ = self.text.write_fmt(words);
        self.text.push('\n');
    }

    fn op(&mut self, words: ::core::fmt::Arguments<'_>) -> String {
        let value = self.fresh();
        if !self.recording {
            let _ = write!(self.text, "  {value} = ");
            let _ = self.text.write_fmt(words);
            self.text.push('\n');
        }
        value
    }

    fn read_bit(&mut self, bit: u8) -> String {
        if bit >= 32 {
            self.rf(bit - 32)
        } else {
            self.rx(bit)
        }
    }

    fn write_bit(&mut self, bit: u8, value: &str) {
        if bit >= 32 {
            self.wf(bit - 32, value);
        } else {
            self.wx(bit, value);
        }
    }

    fn rx(&mut self, register: u8) -> String {
        if self.recording {
            self.events.push(Event::Read(register));
        }
        self.used |= 1_u64 << register;
        self.op(format_args!("load i64, ptr %x{register}"))
    }

    fn wx(&mut self, register: u8, value: &str) {
        if self.recording {
            self.events.push(Event::Write(register));
        }
        self.pending.remove(&register);
        if register < 64 {
            self.narrow &= !(1_u64 << register);
        }
        self.used |= 1_u64 << register;
        self.line(format_args!("  store i64 {value}, ptr %x{register}"));
    }

    fn rf(&mut self, register: u8) -> String {
        if self.recording {
            self.events.push(Event::Read(register + 32));
        }
        self.used |= 1_u64 << (register + 32);
        self.op(format_args!("load i64, ptr %f{register}"))
    }

    fn wf(&mut self, register: u8, value: &str) {
        if self.recording {
            self.events.push(Event::Write(register + 32));
        }
        self.used |= 1_u64 << (register + 32);
        self.line(format_args!("  store i64 {value}, ptr %f{register}"));
    }

    fn vector_pointer(&mut self, register: u8) -> String {
        if self.local_vectors {
            self.vectors_used |= 1 << (register & 31);
            return format!("%v{register}");
        }
        let bank = self.op(format_args!("call ptr @llvm.threadlocal.address.p0(ptr @polytime.vectors)"));
        self.op(format_args!("getelementptr [32 x i128], ptr {bank}, i64 0, i64 {register}"))
    }

    fn rv(&mut self, register: u8) -> String {
        if self.recording {
            self.vector_events.push((self.step, register, false));
        }
        let pointer = self.vector_pointer(register);
        self.op(format_args!("load <16 x i8>, ptr {pointer}, align 16"))
    }

    fn wv(&mut self, register: u8, value: &str) {
        if self.recording {
            self.vector_events.push((self.step, register, true));
        }
        let pointer = self.vector_pointer(register);
        self.line(format_args!("  store <16 x i8> {value}, ptr {pointer}, align 16"));
    }

    /// 새 블록 이름을 만든다.
    fn split(&mut self) -> String {
        let at = self.splits;
        self.splits += 1;
        format!("k{at}")
    }

    /// 트랩 자리를 알리고 멈추는 문장.
    fn stop_text(&mut self, kind: u8) -> String {
        let (record, pc) = self.site;
        let words = format!("polytime-llvm-aot trap kind {kind} record {record} pc {pc}\n");
        let name = format!("@.stop.{record}.{:x}.{}.{pc}.{}", self.outer, self.clone, self.splits);
        let _ = writeln!(
            self.globals,
            "{name} = private unnamed_addr constant [{} x i8] c\"{}\\0A\", align 1",
            words.len(),
            words.trim_end()
        );
        format!(
            "  %w.{0} = call i64 @write(i32 2, ptr {name}, i64 {1})\n  call void @llvm.ubsantrap(i8 {kind})\n  unreachable",
            self.splits,
            words.len()
        )
    }

    /// 멈추는 명령의 종류 번호를 정한다.
    fn kind(&mut self, kind: u8) {
        if self.sharp.is_some() {
            self.sharp = Some(kind);
        }
    }

    /// 지금 블록에서 트랩 블록으로 무조건 간다.
    fn to_trap(&mut self, status: &str) {
        if let Some(kind) = self.sharp.filter(|_| status == "1") {
            self.splits += 1;
            let stop = self.stop_text(kind);
            self.line(format_args!("{stop}"));
            return;
        }
        let from = self.label.clone();
        self.traps.push((status.to_string(), from));
        self.line(format_args!("  br label %trap"));
    }

    /// 조건이 참이면 트랩 블록으로 가고, 거짓이면 새 블록에서 이어 간다.
    fn trap_if(&mut self, condition: &str, status: &str) {
        let next = self.split();
        if let Some(kind) = self.sharp.filter(|_| status == "1") {
            let side = self.split();
            if !self.recording {
                let stop = self.stop_text(kind);
                let _ = writeln!(self.side, "{side}:\n{stop}");
            }
            self.line(format_args!(
                "  br i1 {condition}, label %{side}, label %{next}, !prof !0"
            ));
        } else {
            let from = self.label.clone();
            self.traps.push((status.to_string(), from));
            self.line(format_args!(
                "  br i1 {condition}, label %trap, label %{next}, !prof !0"
            ));
        }
        self.line(format_args!("{next}:"));
        self.label = next;
    }

    /// 트랩으로만 가는 곁 블록을 만들고 이름을 돌려준다.
    fn trap_block(&mut self) -> String {
        let name = self.split();
        if let Some(kind) = self.sharp {
            if !self.recording {
                let stop = self.stop_text(kind);
                let _ = writeln!(self.side, "{name}:\n{stop}");
            }
            return name;
        }
        self.traps.push((String::from("1"), name.clone()));
        if !self.recording {
            let _ = writeln!(self.side, "{name}:\n  br label %trap");
        }
        name
    }
}

/// 레지스터 집합의 비트를 오름차순으로 돌려준다.
pub(crate) fn bits(mask: u64) -> impl Iterator<Item = u8> {
    (0_u8..64).filter(move |bit| mask & (1_u64 << bit) != 0)
}

/// 정수 레지스터 하나를 그 자신에게 옮기는 최적화 장벽 단계인지.
///
/// PolyASM 은 최적화 장벽을 원본과 대상이 같은 `Xmov` 로 쓴다.
/// polytime-frontend-llvm 은 `black_box` 의 빈 인라인 어셈블리를 이 단계로 옮기고,
/// 다른 모든 이동은 서로 다른 두 레지스터 사이에 쓴다. 이 방출기는 장벽을 빈
/// `asm sideeffect` 로 옮긴다: 레지스터를 입력으로 읽고, LLVM 에게 가린 같은 값으로
/// 다시 쓰고, `%m` 을 입력으로 받아 게스트 메모리 전체를 덮는다.
pub(crate) fn barrier(step: &Step) -> bool {
    step.opcode == Opcode::Xmov
        && matches!(
            (step.regs.first().copied().flatten(), step.regs.get(1).copied().flatten()),
            (Some(to), Some(from)) if to.number() == from.number()
        )
}

/// 답 타입을 쓴다.
///
/// 상태 방식은 `{ i32 상태, i64 답... }` 구조체다. 멈춤 방식에서는 모든
/// 레코드가 상태 0 으로만 돌아오므로 상태 칸을 뺀다: 답이 0 개면
/// `void`, 하나면 `i64`, 둘 이상이면 `{ i64... }` 다. 스칼라 답은 인라인 뒤에
/// 스칼라 phi 가 되어 점프 스레딩과 SROA 가 곧바로 다룬다.
pub(crate) fn answer_type(mask: u64, sharp: bool) -> String {
    let count = bits(mask).count();
    if sharp {
        return match count {
            0 => String::from("void"),
            1 => String::from("i64"),
            _ => {
                let mut out = String::from("{ i64");
                for _ in 1..count {
                    out.push_str(", i64");
                }
                out.push_str(" }");
                out
            }
        };
    }
    let mut out = String::from("{ i32");
    for _ in 0..count {
        out.push_str(", i64");
    }
    out.push_str(" }");
    out
}

/// 호출 결과 `result` 에서 `at` 번째 답을 꺼내는 식을 쓴다. 스칼라 답은 결과
/// 그 자체다.
pub(crate) fn answer_part(mask: u64, sharp: bool, result: &str, at: usize) -> Option<String> {
    let count = bits(mask).count();
    if sharp && count == 1 {
        return None;
    }
    let ty = answer_type(mask, sharp);
    let slot = if sharp { at } else { at + 1 };
    Some(format!("extractvalue {ty} {result}, {slot}"))
}

/// 답 값들로 반환 문장을 쓴다. 상태 방식은 상태 0 을 앞에 둔다.
pub(crate) fn answer_return(
    out: &mut String,
    mask: u64,
    sharp: bool,
    values: &[String],
    name: &str,
) {
    let ty = answer_type(mask, sharp);
    if sharp {
        match values {
            [] => {
                out.push_str("  ret void\n");
                return;
            }
            [one] => {
                let _ = writeln!(out, "  ret i64 {one}");
                return;
            }
            _ => {}
        }
    }
    let mut last = String::from("poison");
    let mut slot = 0;
    if !sharp {
        let _ = writeln!(out, "  {name}.0 = insertvalue {ty} poison, i32 0, 0");
        last = format!("{name}.0");
        slot = 1;
    }
    for value in values {
        let _ = writeln!(out, "  {name}.{} = insertvalue {ty} {last}, i64 {value}, {slot}", slot + 1);
        last = format!("{name}.{}", slot + 1);
        slot += 1;
    }
    let _ = writeln!(out, "  ret {ty} {last}");
}

/// 전역 이름을 IR 따옴표 이름으로 쓴다.
pub(crate) fn quoted(name: &str) -> String {
    let mut out = String::from("@\"");
    for byte in name.bytes() {
        if byte == b'"' || byte == b'\\' || !(0x20..0x7f).contains(&byte) {
            let _ = write!(out, "\\{byte:02X}");
        } else {
            out.push(char::from(byte));
        }
    }
    out.push('"');
    out
}

/// 인스턴스 하나의 IR 이름. 기본 인스턴스는 레코드 이름을 쓴다.
pub(crate) fn instance_symbol(image: &Image, instance: Instance) -> String {
    if instance.outer == 0 {
        return record_symbol(image, instance.body);
    }
    let Some(body) = image.bodies.bodies().get(instance.body) else {
        return quoted("polytime.missing");
    };
    let name = ::core::str::from_utf8(image.bodies.name(body)).unwrap_or("");
    if instance.site != 0 {
        return quoted(&format!("{name}.r{}.o{:x}.s{}", body.record, instance.outer, instance.site));
    }
    quoted(&format!("{name}.r{}.o{:x}", body.record, instance.outer))
}

/// 한 레코드 함수의 IR 이름.
pub(crate) fn record_symbol(image: &Image, index: usize) -> String {
    let Some(body) = image.bodies.bodies().get(index) else {
        return quoted("polytime.missing");
    };
    let name = ::core::str::from_utf8(image.bodies.name(body)).unwrap_or("");
    quoted(&format!("{name}.r{}", body.record))
}

/// 비교 종류.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Compare {
    Eq,
    Ne,
    Slt,
    Sle,
    Sgt,
    Sge,
    Ult,
    Ule,
    Ugt,
    Uge,
}

impl Compare {
    const fn predicate(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Slt => "slt",
            Self::Sle => "sle",
            Self::Sgt => "sgt",
            Self::Sge => "sge",
            Self::Ult => "ult",
            Self::Ule => "ule",
            Self::Ugt => "ugt",
            Self::Uge => "uge",
        }
    }
}

/// 조건 분기의 비교 종류.
pub(crate) const fn branch_compare(opcode: Opcode) -> Option<Compare> {
    Some(match opcode {
        Opcode::BrIfXeq32
        | Opcode::BrIfXeq64
        | Opcode::BrIfXeq32I8
        | Opcode::BrIfXeq32I32
        | Opcode::BrIfXeq64I8
        | Opcode::BrIfXeq64I32 => Compare::Eq,
        Opcode::BrIfXneq32
        | Opcode::BrIfXneq64
        | Opcode::BrIfXneq32I8
        | Opcode::BrIfXneq32I32
        | Opcode::BrIfXneq64I8
        | Opcode::BrIfXneq64I32 => Compare::Ne,
        Opcode::BrIfXslt32
        | Opcode::BrIfXslt64
        | Opcode::BrIfXslt32I8
        | Opcode::BrIfXslt32I32
        | Opcode::BrIfXslt64I8
        | Opcode::BrIfXslt64I32 => Compare::Slt,
        Opcode::BrIfXslteq32
        | Opcode::BrIfXslteq64
        | Opcode::BrIfXslteq32I8
        | Opcode::BrIfXslteq32I32
        | Opcode::BrIfXslteq64I8
        | Opcode::BrIfXslteq64I32 => Compare::Sle,
        Opcode::BrIfXsgt32
        | Opcode::BrIfXsgt64
        | Opcode::BrIfXsgt32I8
        | Opcode::BrIfXsgt32I32
        | Opcode::BrIfXsgt64I8
        | Opcode::BrIfXsgt64I32 => Compare::Sgt,
        Opcode::BrIfXsgteq32
        | Opcode::BrIfXsgteq64
        | Opcode::BrIfXsgteq32I8
        | Opcode::BrIfXsgteq32I32
        | Opcode::BrIfXsgteq64I8
        | Opcode::BrIfXsgteq64I32 => Compare::Sge,
        Opcode::BrIfXult32
        | Opcode::BrIfXult64
        | Opcode::BrIfXult32U8
        | Opcode::BrIfXult32U32
        | Opcode::BrIfXult64U8
        | Opcode::BrIfXult64U32 => Compare::Ult,
        Opcode::BrIfXulteq32
        | Opcode::BrIfXulteq64
        | Opcode::BrIfXulteq32U8
        | Opcode::BrIfXulteq32U32
        | Opcode::BrIfXulteq64U8
        | Opcode::BrIfXulteq64U32 => Compare::Ule,
        Opcode::BrIfXugt32
        | Opcode::BrIfXugt64
        | Opcode::BrIfXugt32U8
        | Opcode::BrIfXugt32U32
        | Opcode::BrIfXugt64U8
        | Opcode::BrIfXugt64U32 => Compare::Ugt,
        Opcode::BrIfXugteq32
        | Opcode::BrIfXugteq64
        | Opcode::BrIfXugteq32U8
        | Opcode::BrIfXugteq32U32
        | Opcode::BrIfXugteq64U8
        | Opcode::BrIfXugteq64U32 => Compare::Uge,
        _ => return None,
    })
}

/// 두 피연산자 정수 연산.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Binary {
    Plain(&'static str),
    Shift(&'static str),
    Rotate(&'static str),
    Divide { signed: bool, remainder: bool },
    Pick { signed: bool, greater: bool },
    Relation(Compare),
}

/// 두 피연산자 정수 연산과 폭(64 면 참).
const fn binary(opcode: Opcode) -> Option<(Binary, bool)> {
    use Binary::{Divide, Pick, Plain, Relation, Rotate, Shift};
    Some(match opcode {
        Opcode::Xadd32 | Opcode::Xadd32U8 | Opcode::Xadd32U32 => (Plain("add"), false),
        Opcode::Xadd64 | Opcode::Xadd64U8 | Opcode::Xadd64U32 => (Plain("add"), true),
        Opcode::Xsub32 | Opcode::Xsub32U8 | Opcode::Xsub32U32 => (Plain("sub"), false),
        Opcode::Xsub64 | Opcode::Xsub64U8 | Opcode::Xsub64U32 => (Plain("sub"), true),
        Opcode::XMul32 | Opcode::Xmul32S8 | Opcode::Xmul32S32 => (Plain("mul"), false),
        Opcode::XMul64 | Opcode::Xmul64S8 | Opcode::Xmul64S32 => (Plain("mul"), true),
        Opcode::XBand32 | Opcode::Xband32S8 | Opcode::Xband32S32 => (Plain("and"), false),
        Opcode::XBand64 | Opcode::Xband64S8 | Opcode::Xband64S32 => (Plain("and"), true),
        Opcode::XBor32 | Opcode::Xbor32S8 | Opcode::Xbor32S32 => (Plain("or"), false),
        Opcode::XBor64 | Opcode::Xbor64S8 | Opcode::Xbor64S32 => (Plain("or"), true),
        Opcode::XBxor32 | Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => (Plain("xor"), false),
        Opcode::XBxor64 | Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => (Plain("xor"), true),
        Opcode::Xshl32 | Opcode::Xshl32U6 => (Shift("shl"), false),
        Opcode::Xshl64 | Opcode::Xshl64U6 => (Shift("shl"), true),
        Opcode::Xshr32U | Opcode::Xshr32UU6 => (Shift("lshr"), false),
        Opcode::Xshr64U | Opcode::Xshr64UU6 => (Shift("lshr"), true),
        Opcode::Xshr32S | Opcode::Xshr32SU6 => (Shift("ashr"), false),
        Opcode::Xshr64S | Opcode::Xshr64SU6 => (Shift("ashr"), true),
        Opcode::Xrotl32 => (Rotate("fshl"), false),
        Opcode::Xrotl64 => (Rotate("fshl"), true),
        Opcode::Xrotr32 => (Rotate("fshr"), false),
        Opcode::Xrotr64 => (Rotate("fshr"), true),
        Opcode::XDiv32U => (Divide { signed: false, remainder: false }, false),
        Opcode::XDiv64U => (Divide { signed: false, remainder: false }, true),
        Opcode::XRem32U => (Divide { signed: false, remainder: true }, false),
        Opcode::XRem64U => (Divide { signed: false, remainder: true }, true),
        Opcode::XDiv32S => (Divide { signed: true, remainder: false }, false),
        Opcode::XDiv64S => (Divide { signed: true, remainder: false }, true),
        Opcode::XRem32S => (Divide { signed: true, remainder: true }, false),
        Opcode::XRem64S => (Divide { signed: true, remainder: true }, true),
        Opcode::Xmin32U => (Pick { signed: false, greater: false }, false),
        Opcode::Xmin64U => (Pick { signed: false, greater: false }, true),
        Opcode::Xmax32U => (Pick { signed: false, greater: true }, false),
        Opcode::Xmax64U => (Pick { signed: false, greater: true }, true),
        Opcode::Xmin32S => (Pick { signed: true, greater: false }, false),
        Opcode::Xmin64S => (Pick { signed: true, greater: false }, true),
        Opcode::Xmax32S => (Pick { signed: true, greater: true }, false),
        Opcode::Xmax64S => (Pick { signed: true, greater: true }, true),
        Opcode::Xeq32 => (Relation(Compare::Eq), false),
        Opcode::Xeq64 => (Relation(Compare::Eq), true),
        Opcode::Xneq32 => (Relation(Compare::Ne), false),
        Opcode::Xneq64 => (Relation(Compare::Ne), true),
        Opcode::Xult32 => (Relation(Compare::Ult), false),
        Opcode::Xult64 => (Relation(Compare::Ult), true),
        Opcode::Xulteq32 => (Relation(Compare::Ule), false),
        Opcode::Xulteq64 => (Relation(Compare::Ule), true),
        Opcode::Xslt32 => (Relation(Compare::Slt), false),
        Opcode::Xslt64 => (Relation(Compare::Slt), true),
        Opcode::Xslteq32 => (Relation(Compare::Sle), false),
        Opcode::Xslteq64 => (Relation(Compare::Sle), true),
        Opcode::Xugt32 => (Relation(Compare::Ugt), false),
        Opcode::Xugt64 => (Relation(Compare::Ugt), true),
        Opcode::Xugteq32 => (Relation(Compare::Uge), false),
        Opcode::Xugteq64 => (Relation(Compare::Uge), true),
        Opcode::Xsgt32 => (Relation(Compare::Sgt), false),
        Opcode::Xsgt64 => (Relation(Compare::Sgt), true),
        Opcode::Xsgteq32 => (Relation(Compare::Sge), false),
        Opcode::Xsgteq64 => (Relation(Compare::Sge), true),
        _ => return None,
    })
}

/// 레지스터-즉치 분기가 비교하는 즉치.
pub(crate) fn branch_immediate(step: &Step) -> i64 {
    match step.opcode.operand_layout() {
        OperandLayout::RegisterImmediate8Target => {
            let byte = (step.aux & 0xff) as u8;
            match step.opcode.immediate() {
                Some(Immediate::Signed) => i64::from(byte as i8),
                Some(Immediate::Unsigned) | None => i64::from(byte),
            }
        }
        OperandLayout::RegisterImmediate32Target => match step.opcode.immediate() {
            Some(Immediate::Signed) => i64::from(step.aux as i32),
            Some(Immediate::Unsigned) | None => i64::from(step.aux),
        },
        _ => ::polytime_backend_jit::walk::immediate_of(step),
    }
}

/// 폭 하나의 IR 정수 타입과 비트 수.
const fn width_type(width: Width) -> (&'static str, u32) {
    match width {
        Width::Sixteen => ("i16", 16),
        Width::Low => ("i32", 32),
        Width::Whole => ("i64", 64),
    }
}

/// 상수 하나를 폭에 맞춰 부호 있는 십진수로 쓴다.
fn constant(value: i64, bits: u32) -> String {
    match bits {
        8 => format!("{}", value as i8),
        16 => format!("{}", value as i16),
        32 => format!("{}", value as i32),
        _ => format!("{value}"),
    }
}

/// Symbol suffix of rustc's global allocator release, `__rust_dealloc(pointer,
/// bytes, align)`: Box, Vec and String release their heap bytes through it
/// whatever allocator the guest installs.
const RUST_HEAP_RELEASE: &str = "__rust_dealloc";

/// Width from which a bulk copy or fill asks the host access gate: a
/// narrower range meets the page protection of device-held bytes alone. The
/// C library copies and fills this wide with string instructions, which no
/// single step covers.
const BULK_GATE_BYTES: u64 = 2048;

/// How the host access gate reads one guest range.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// The guest reads or writes part of the range.
    Read,
    /// The guest writes the whole range before anything reads it.
    WholeWrite,
    /// The guest returns the allocation at the pointer to its allocator.
    Released,
    /// A host operation reads the whole guest memory.
    Whole,
    /// The bulk copy or fill the preceding gates opened its range for ended.
    Done,
}

/// 방출기 한 개. 이미지와 계획을 빌린다.
pub(crate) struct Lowering<'i> {
    pub(crate) offloads: &'i [crate::OffloadBinding],
    pub(crate) returned: u32,
    pub(crate) image: &'i Image,
    pub(crate) flows: &'i [Flow],
    pub(crate) frames: &'i ::std::collections::BTreeMap<Instance, FramePlan>,
    /// 레코드 진입 스택 포인터의 범위 (하한, 상한 제외).
    pub(crate) stack_range: (u64, u64),
    pub(crate) host_call_width: usize,
    /// 트랩 자리마다 멈추는 명령을 둔다 ([`crate::module::stops`]).
    pub(crate) sharp: bool,
    /// 단계마다 게스트 명령을 주석으로 남긴다.
    pub(crate) annotate: bool,
    /// 조율 선택지.
    pub(crate) tuning: &'i crate::tune::Tuning,
    /// 몸체마다 두 벌로 옮기는 반복 ([`crate::twin::plan`]).
    pub(crate) twins: &'i [Vec<Twin>],
    /// 벡터 레지스터마다 함수 지역 `alloca` 하나를 두는지. 거짓이면 스레드 지역 뱅크
    /// `@polytime.vectors` 를 쓴다 ([`crate::module::local_vectors`]).
    pub(crate) vectors: bool,
}

/// 몸체 하나를 옮긴 결과.
pub(crate) struct Lowered {
    pub(crate) text: String,
    pub(crate) events: Vec<Event>,
    pub(crate) offsets: Vec<u32>,
    /// 벡터 레지스터 읽기와 쓰기: (단계, 레지스터, 쓰기인지), 방출 순서대로.
    pub(crate) vectors: Vec<(u32, u8, bool)>,
}

impl Lowering<'_> {
    /// 한 단계로 가는 가지의 이름.
    ///
    /// 옮긴 프레임을 가진 함수가 트랩으로만 끝나는 블록으로 들어가면, 들어가기
    /// 전에 그 트랩 길이 닿는 `alloca` 의 바이트를 게스트 스택의 제자리에 적는 곁 블록을
    /// 거친다.
    fn edge(&self, fx: &mut Fx<'_>, flow: &Flow, target: u32) -> String {
        if !fx.twins.is_empty() {
            let into = flow.block_of.get(target as usize).copied();
            if let (Some(at), Some(into)) = (fx.copy, into)
                && fx
                    .twins
                    .get(at)
                    .is_some_and(|twin| twin.inside.get(into as usize).copied().unwrap_or(false))
            {
                return format!("v{target}");
            }
            let from = flow.block_of.get(fx.step as usize).copied();
            if fx.twins.iter().any(|twin| {
                twin.header == target
                    && from.is_none_or(|from| !twin.inside.get(from as usize).copied().unwrap_or(false))
            }) {
                return format!("g{target}");
            }
        }
        let doomed = flow
            .block_of
            .get(target as usize)
            .and_then(|block| flow.doomed.get(*block as usize))
            .copied()
            .unwrap_or(false);
        match fx.frame.filter(|frame| frame.promoted) {
            Some(frame) if doomed && !fx.doomed && !fx.recording => {
                // 멈춤 방식에서는 트랩 길이 닿는 바이트만 옮긴 프레임에서 읽힌다. 상태 방식은
                // 트랩 상태를 진입점까지 돌려보내므로 프레임 전체를 적는다.
                let planned = flow
                    .block_of
                    .get(target as usize)
                    .and_then(|block| frame.doomed_reach.get(*block as usize))
                    .cloned()
                    .unwrap_or(Doomed::Whole);
                let reach = if self.sharp { planned.clone() } else { Doomed::Whole };
                let copies = Self::copies(frame, &reach);
                if copies.is_empty() {
                    return format!("s{target}");
                }
                let name = fx.split();
                let _ = writeln!(fx.side, "{name}:");
                for (base, pointer, offset, bytes) in copies {
                    let guest = fx.fresh();
                    let align = if offset == 0 { 16 } else { 1_i64 << offset.trailing_zeros().min(4) };
                    let _ = writeln!(
                        fx.side,
                        "  {guest} = getelementptr i8, ptr %m, i64 {base}\n  {guest}.d = getelementptr i8, ptr {guest}, i64 {offset}\n  {guest}.s = getelementptr inbounds i8, ptr {pointer}, i64 {offset}\n  call void @llvm.memcpy.p0.p0.i64(ptr align 1 {guest}.d, ptr align {align} {guest}.s, i64 {bytes}, i1 false)"
                    );
                }
                // 이 가지 앞의 모든 길이 비워 둔 바이트는 게스트 스택에서 0 이다. 0 채우기
                // 계획은 트랩 길이 닿는 바이트를 덮는다: 그보다 넓게 적는 가지는 옮긴 프레임
                // 전체를 진입 때 0 으로 채운다.
                let from = flow.block_of.get(fx.step as usize).copied();
                let into = flow.block_of.get(target as usize).copied();
                match from.zip(into).and_then(|edge| frame.fill.doomed.get(&edge)) {
                    Some(blank) if planned == reach && self.tuning.zero => {
                        for (start, end) in blank {
                            let guest = fx.fresh();
                            let _ = writeln!(
                                fx.side,
                                "  {guest} = getelementptr i8, ptr %m, i64 %fb\n  {guest}.z = getelementptr i8, ptr {guest}, i64 {}\n  call void @llvm.memset.p0.i64(ptr align 1 {guest}.z, i8 0, i64 {}, i1 false)",
                                start - frame.low,
                                end - start
                            );
                        }
                    }
                    Some(_) if planned == reach => {}
                    _ => fx.whole = true,
                }
                let _ = writeln!(fx.side, "  br label %s{target}");
                name
            }
            _ => format!("s{target}"),
        }
    }

    /// 옮긴 프레임의 조각들: (게스트 주소 값 이름, `alloca` 이름, 바이트 수, 시작 오프셋).
    /// 한 덩어리가 먼저 오고, 떼어 낸 구역이 뒤에 온다: 게스트 스택에 적을 때 구역의 바이트가
    /// 한 덩어리의 같은 자리를 덮는다.
    fn pieces(frame: &FramePlan) -> Vec<(String, String, i64, i64)> {
        let mut out = ::std::vec![(String::from("%fb"), String::from("%frame"), -frame.low, frame.low)];
        for (at, (start, end)) in frame.regions.iter().enumerate() {
            out.push((format!("%fb.{at}"), format!("%frame.{at}"), end - start, *start));
        }
        out
    }

    /// 트랩 길로 가는 가지가 게스트 스택에 적는 조각들: (게스트 주소 값 이름, `alloca` 이름,
    /// 조각 안 오프셋, 바이트 수). 떼어 낸 구역 안의 바이트는 그 구역의 `alloca` 에서 오고,
    /// 옮긴 프레임 `[low, 0)` 밖의 바이트는 처음부터 게스트 스택에 산다.
    fn copies(frame: &FramePlan, reach: &Doomed) -> Vec<(String, String, i64, i64)> {
        let list = match reach {
            Doomed::Nothing => return Vec::new(),
            Doomed::Whole => {
                return Self::pieces(frame)
                    .into_iter()
                    .map(|(base, pointer, bytes, _)| (base, pointer, 0, bytes))
                    .collect();
            }
            Doomed::Bytes(list) => list,
        };
        let mut out = Vec::new();
        for (start, end) in list {
            let (start, end) = ((*start).max(frame.low), (*end).min(0));
            if start >= end {
                continue;
            }
            let mut rest = ::std::vec![(start, end)];
            for (at, (region_start, region_end)) in frame.regions.iter().enumerate() {
                let (low, high) = (start.max(*region_start), end.min(*region_end));
                if low < high {
                    out.push((format!("%fb.{at}"), format!("%frame.{at}"), low - region_start, high - low));
                }
                rest = rest
                    .into_iter()
                    .flat_map(|(low, high)| [(low, high.min(*region_start)), (low.max(*region_end), high)])
                    .filter(|(low, high)| low < high)
                    .collect();
            }
            for (low, high) in rest {
                out.push((String::from("%fb"), String::from("%frame"), low - frame.low, high - low));
            }
        }
        out
    }

    /// 조각 하나에서 진입 때 0 으로 채우는 범위 (진입 스택 포인터 기준). 떼어 낸 구역은
    /// 자기 범위를 받고, 한 덩어리(조각 0)는 구역 밖의 범위를 받는다: 구역 안 바이트의
    /// 읽기와 쓰기는 모두 구역의 `alloca` 로 간다.
    fn filled(frame: &FramePlan, entry: &[(i64, i64)], piece: usize, start: i64, size: i64) -> Vec<(i64, i64)> {
        let end = start + size;
        let mut out = Vec::new();
        for (low, high) in entry {
            let mut rest = ::std::vec![((*low).max(start), (*high).min(end))];
            if piece == 0 {
                for (region_start, region_end) in &frame.regions {
                    rest = rest
                        .into_iter()
                        .flat_map(|(low, high)| {
                            [(low, high.min(*region_start)), (low.max(*region_end), high)]
                        })
                        .collect();
                }
            }
            out.extend(rest.into_iter().filter(|(low, high)| low < high));
        }
        out
    }

    /// 프로그램 단계 번호가 첫 단계인 몸체 순번.
    fn body_entered_at(&self, target: Option<u32>) -> Option<usize> {
        let target = target?;
        let bodies = self.image.bodies.bodies();
        let after = bodies.partition_point(|body| body.first <= target);
        let index = after.checked_sub(1)?;
        let body = bodies.get(index)?;
        (body.first == target).then_some(index)
    }

    /// 몸체 하나를 옮긴다.
    pub(crate) fn lower(
        &self,
        instance: Instance,
        plan: &Plan,
        recording: bool,
    ) -> Result<Lowered> {
        let own = instance.body;
        let bodies = &self.image.bodies;
        let Some(body) = bodies.bodies().get(own) else {
            bail!(InvalidData, "a body index leaves the program")
        };
        let Some(flow) = self.flows.get(own) else {
            bail!(InvalidData, "a body lacks its flow")
        };
        let steps = bodies.window(body);
        let mut fx = Fx::new(plan, recording, own, self.frames.get(&instance));
        fx.local_vectors = self.vectors && !recording;
        fx.outer = instance.outer;
        fx.clone = instance.site;
        if self.sharp {
            fx.sharp = Some(1);
        }
        if !recording {
            fx.twins = self.active(&fx, own);
        }
        let mut offsets = Vec::with_capacity(steps.len() + 1);
        let mut open = false;
        for (index, step) in steps.iter().enumerate() {
            if flow.leader.get(index).copied().unwrap_or(false) {
                if open {
                    let edge = self.edge(&mut fx, flow, index as u32);
                    fx.line(format_args!("  br label %{edge}"));
                }
                fx.line(format_args!("s{index}:"));
                fx.label = format!("s{index}");
                fx.doomed = flow
                    .block_of
                    .get(index)
                    .and_then(|block| flow.doomed.get(*block as usize))
                    .copied()
                    .unwrap_or(false);
            } else if !open {
                let label = fx.split();
                fx.line(format_args!("{label}:"));
                fx.label = label;
            }
            offsets.push(fx.events.len() as u32);
            let closed = self.one(&mut fx, body, flow, index as u32, step)?;
            open = !closed;
        }
        offsets.push(fx.events.len() as u32);
        if open {
            fx.kind(5);
            fx.to_trap("1");
        }
        if recording {
            return Ok(Lowered {
                text: String::new(),
                events: fx.events,
                offsets,
                vectors: fx.vector_events,
            });
        }
        let twins = fx.twins.clone();
        for (at, twin) in twins.iter().enumerate() {
            Self::guard_block(&mut fx, twin);
            fx.copy = Some(at);
            for (block, start) in flow.starts.iter().enumerate() {
                if !twin.inside.get(block).copied().unwrap_or(false) {
                    continue;
                }
                let start = *start;
                let end = flow.starts.get(block + 1).copied().unwrap_or(body.count);
                fx.line(format_args!("v{start}:"));
                fx.label = format!("v{start}");
                fx.doomed = false;
                fx.pending.clear();
                fx.narrow = twin.counters;
                let mut open = true;
                for index in start..end {
                    let Some(step) = steps.get(index as usize) else {
                        break;
                    };
                    if !open {
                        let label = fx.split();
                        fx.line(format_args!("{label}:"));
                        fx.label = label;
                        fx.pending.clear();
                    }
                    let closed = self.one(&mut fx, body, flow, index, step)?;
                    open = !closed;
                }
                if open {
                    if end < body.count {
                        let edge = self.edge(&mut fx, flow, end);
                        fx.line(format_args!("  br label %{edge}"));
                    } else {
                        fx.kind(5);
                        fx.to_trap("1");
                    }
                }
            }
            fx.copy = None;
        }
        let text = self.assemble(instance, body, plan, fx);
        Ok(Lowered {
            text,
            events: Vec::new(),
            offsets: Vec::new(),
            vectors: Vec::new(),
        })
    }

    /// 단계 하나를 옮기고, 블록을 닫았는지 돌려준다. 프레임 주소 식 다시 쓰기를 붙인다.
    fn one(&self, fx: &mut Fx<'_>, body: &Body, flow: &Flow, index: u32, step: &Step) -> Result<bool> {
        fx.site = (body.record, step.pc);
        fx.step = index;
        if self.annotate {
            let regs: Vec<u8> = step.regs.iter().flatten().map(|register| register.number()).collect();
            fx.line(format_args!(
                "; {index} pc {} {:?} {regs:?} imm {} aux {} address {}",
                step.pc, step.opcode, step.immediate, step.aux, step.address
            ));
        }
        let control = flow.control.get(index as usize).cloned().unwrap_or(Control::Next);
        let closed = self.step(fx, body, index, step, &control)?;
        if let Some((register, canon)) = fx.frame.and_then(|frame| frame.values.get(&index)).copied() {
            let value = match canon {
                Canon::Frame(at) => Some(fx.op(format_args!("add i64 %sp, {at}"))),
                Canon::Outer(from, at) => Some(fx.op(format_args!("add i64 %p{from}, {at}"))),
                Canon::Indexed(..) => None,
            };
            if let Some(value) = value {
                fx.wx(register, &value);
            }
        }
        Ok(closed)
    }

    /// 이 인스턴스에서 두 벌로 옮길 반복: 게스트 메모리로 가는 접근이 쓰는 표시만 남긴다.
    fn active(&self, fx: &Fx<'_>, own: usize) -> Vec<Active> {
        let Some(twins) = self.twins.get(own) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for twin in twins {
            let mut guards = Vec::new();
            let mut marks = ::std::collections::BTreeMap::new();
            let mut counters = 0_u64;
            // 접근이 없는 표시는 늘 같은 쪽으로 가는 가지의 조건이 `nuw` 를 받치는 덧셈이다.
            for mark in &twin.marks {
                if mark.uses.is_empty() || mark.uses.iter().any(|at| fx.redirect(*at, 0) == Redirect::Guest) {
                    guards.push(mark.guard);
                    marks.insert(mark.step, (mark.counter, mark.base_slot, mark.chain));
                    if let Guard::Order { start, .. } = mark.guard {
                        counters |= 1_u64 << start;
                    }
                }
            }
            let mut known = ::std::collections::BTreeMap::new();
            for held in &twin.known {
                guards.push(held.guard);
                known.insert(held.step, held.taken);
            }
            if marks.is_empty() && known.is_empty() {
                continue;
            }
            // 잇는 덧셈이 이 인스턴스에 표시를 남긴 때만 잇는다.
            let present: ::std::collections::BTreeSet<u32> = marks.keys().copied().collect();
            let mut sources = ::std::collections::BTreeSet::new();
            for held in marks.values_mut() {
                match held.2 {
                    Some(source) if present.contains(&source) => {
                        sources.insert(source);
                    }
                    _ => held.2 = None,
                }
            }
            guards.sort_unstable();
            guards.dedup();
            out.push(Active {
                header: twin.header,
                inside: twin.inside.clone(),
                guards,
                marks,
                sources,
                counters,
                known,
            });
        }
        out
    }

    /// 머리로 들어가는 바깥 가지가 거치는 조건 블록: 모든 조건이 서면 빠른 벌로 간다.
    fn guard_block(fx: &mut Fx<'_>, twin: &Active) {
        let header = twin.header;
        fx.line(format_args!("g{header}:"));
        fx.label = format!("g{header}");
        let mut all: Option<String> = None;
        for guard in &twin.guards {
            let ok = match *guard {
                Guard::Room { base, most } => {
                    let value = fx.rx(base);
                    let low = fx.op(format_args!("and i64 {value}, 4294967295"));
                    fx.op(format_args!("icmp ule i64 {low}, {}", 0xffff_ffff_u64.saturating_sub(most)))
                }
                Guard::Span { base, limit, strict } => {
                    let value = fx.rx(base);
                    let low = fx.op(format_args!("and i64 {value}, 4294967295"));
                    let bound = fx.rx(limit);
                    let high = fx.op(format_args!("and i64 {bound}, 4294967295"));
                    let sum = fx.op(format_args!("add i64 {low}, {high}"));
                    let most: u64 = if strict { 1 << 32 } else { 0xffff_ffff };
                    fx.op(format_args!("icmp ule i64 {sum}, {most}"))
                }
                Guard::Order { start, end, leaving } => {
                    let value = fx.rx(start);
                    let end = match end {
                        Bound::Register(register) => {
                            let bound = fx.rx(register);
                            fx.op(format_args!("and i64 {bound}, 4294967295"))
                        }
                        Bound::Constant(value) => format!("{value}"),
                    };
                    let ordered = fx.op(format_args!("icmp ule i64 {value}, {end}"));
                    if leaving {
                        // 떠나는 바퀴의 걸음 `low32(E) + 1` 도 32 비트 안에 선다.
                        let room = fx.op(format_args!("icmp ult i64 {end}, 4294967295"));
                        fx.op(format_args!("and i1 {ordered}, {room}"))
                    } else {
                        ordered
                    }
                }
                Guard::Below { base, most, limit, strict } => {
                    let top = match base {
                        Some(base) => {
                            let value = fx.rx(base);
                            let low = fx.op(format_args!("and i64 {value}, 4294967295"));
                            fx.op(format_args!("add i64 {low}, {most}"))
                        }
                        None => format!("{most}"),
                    };
                    let bound = match limit {
                        Bound::Register(register) => {
                            let value = fx.rx(register);
                            fx.op(format_args!("and i64 {value}, 4294967295"))
                        }
                        Bound::Constant(value) => format!("{value}"),
                    };
                    let predicate = if strict { "ult" } else { "ule" };
                    fx.op(format_args!("icmp {predicate} i64 {top}, {bound}"))
                }
            };
            all = Some(match all {
                None => ok,
                Some(held) => fx.op(format_args!("and i1 {held}, {ok}")),
            });
        }
        let all = all.unwrap_or_else(|| String::from("true"));
        fx.line(format_args!("  br i1 {all}, label %v{header}, label %s{header}"));
    }

    /// 빠른 벌의 주소: 32 비트 안에 머무는 합 `base + other` 를 `(m + base) + zext other`
    /// 로 쓴다. `base` 는 반복 내내 같은 항들의 합인 `i64` 값이다. 두 식은 같은 바이트를
    /// 가리킨다.
    fn split_pointer(fx: &mut Fx<'_>, base: &str, other: &str, displacement: i64) -> String {
        let wide_other = fx.op(format_args!("zext i32 {other} to i64"));
        // `base + other < 2^32` 는 조건 블록이 보였다: 두 포인터는 게스트 주소 공간 예약
        // `[m, m + 2^32)` 안에 선다. 변위를 더한 주소는 예약 밖에 설 수 있으므로 그 덧셈은
        // 표시 없이 쓴다.
        let first = fx.op(format_args!("getelementptr inbounds i8, ptr %m, i64 {base}"));
        let at = fx.op(format_args!("getelementptr inbounds i8, ptr {first}, i64 {wide_other}"));
        if displacement == 0 {
            at
        } else {
            fx.op(format_args!("getelementptr i8, ptr {at}, i64 {displacement}"))
        }
    }

    /// 함수 머리, 몸, 곁 블록, 트랩 블록을 잇는다.
    fn assemble(&self, instance: Instance, body: &Body, plan: &Plan, fx: Fx<'_>) -> String {
        let own = instance.body;
        let live_in = plan.live_in.get(own).copied().unwrap_or(0);
        let answers = plan.used_answers.get(own).copied().unwrap_or(0);
        let answer = answer_type(answers, self.sharp);
        let symbol = instance_symbol(self.image, instance);
        let mut out = String::with_capacity(fx.text.len() + fx.side.len() + 4096);
        out.push_str(&fx.globals);
        let range = self.stack_range;
        let memory = if self.tuning.memory {
            format!("noalias nonnull align 4096 dereferenceable({})", self.image.stack)
        } else {
            String::from("noalias")
        };
        let _ = write!(
            out,
            "define internal fastcc {answer} {symbol}(ptr {memory} %m, i64 range(i64 {}, {}) %sp",
            range.0, range.1
        );
        if instance.outer != 0 {
            out.push_str(", ptr noalias %cf, i64 %cb");
        }
        for bit in bits(live_in) {
            let _ = write!(out, ", i64 %p{bit}");
        }
        let group = if self.tuning.always != 0 && body.count <= self.tuning.always { 3 } else { 0 };
        let _ = writeln!(out, ") #{group} {{\nentry:");
        let used = fx.used | live_in;
        for bit in bits(used) {
            if bit >= 32 {
                let _ = writeln!(out, "  %f{} = alloca i64, align 8", bit - 32);
            } else {
                let _ = writeln!(out, "  %x{bit} = alloca i64, align 8");
            }
        }
        for bit in bits(u64::from(fx.vectors_used)) {
            let _ = writeln!(
                out,
                "  %v{bit} = alloca <16 x i8>, align 16\n  store <16 x i8> zeroinitializer, ptr %v{bit}, align 16"
            );
        }
        let mut chained = fx.chained.clone();
        for twin in &fx.twins {
            chained.extend(twin.sources.iter().copied());
        }
        for step in &chained {
            let _ = writeln!(out, "  %c{step}.b = alloca i64, align 8\n  %c{step}.o = alloca i32, align 4");
        }
        if fx.host_file {
            let _ = writeln!(
                out,
                "  %hf = alloca [{} x i64], align 8",
                self.host_call_width
            );
        }
        if let Some(frame) = fx.frame.filter(|frame| frame.promoted) {
            let entry = if fx.whole { ::std::vec![(frame.low, 0)] } else { frame.fill.entry.clone() };
            for (piece, (base, pointer, size, start)) in Self::pieces(frame).into_iter().enumerate() {
                let _ = writeln!(out, "  {pointer} = alloca [{size} x i8], align 16");
                let filled = if self.tuning.zero { Self::filled(frame, &entry, piece, start, size) } else { Vec::new() };
                for (at, (low, high)) in filled.into_iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "  {pointer}.z{at} = getelementptr inbounds i8, ptr {pointer}, i64 {}\n  call void @llvm.memset.p0.i64(ptr align 1 {pointer}.z{at}, i8 0, i64 {}, i1 false)",
                        low - start,
                        high - low
                    );
                }
                let _ = writeln!(out, "  {base} = add i64 %sp, {start}");
            }
        }
        let _ = writeln!(out, "  store i64 %sp, ptr %x{STACK_REGISTER}");
        for bit in bits(used & !live_in & !(1_u64 << STACK_REGISTER)) {
            if bit >= 32 {
                let _ = writeln!(out, "  store i64 0, ptr %f{}", bit - 32);
            } else {
                let _ = writeln!(out, "  store i64 0, ptr %x{bit}");
            }
        }
        for bit in bits(live_in) {
            if bit >= 32 {
                let _ = writeln!(out, "  store i64 %p{bit}, ptr %f{}", bit - 32);
            } else {
                let _ = writeln!(out, "  store i64 %p{bit}, ptr %x{bit}");
            }
        }
        let first = if fx.twins.iter().any(|twin| twin.header == 0) { "g0" } else { "s0" };
        let _ = writeln!(out, "  br label %{first}");
        out.push_str(&fx.text);
        out.push_str(&fx.side);
        if fx.returns {
            out.push_str("ret:\n");
            let mut values = Vec::new();
            for bit in bits(answers) {
                let value = format!("%ret.{bit}");
                if bit >= 32 {
                    let _ = writeln!(out, "  {value} = load i64, ptr %f{}", bit - 32);
                } else {
                    let _ = writeln!(out, "  {value} = load i64, ptr %x{bit}");
                }
                values.push(value);
            }
            answer_return(&mut out, answers, self.sharp, &values, "%ret.answer");
        }
        if !fx.traps.is_empty() {
            let _ = write!(out, "trap:\n  %ts = phi i32 ");
            for (at, (status, from)) in fx.traps.iter().enumerate() {
                if at > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "[ {status}, %{from} ]");
            }
            let _ = writeln!(
                out,
                "\n  %tr = insertvalue {answer} poison, i32 %ts, 0\n  ret {answer} %tr"
            );
        }
        let _ = writeln!(out, "}}\n");
        out
    }

    /// 한 슬롯을 은행에 맞춰 읽는다.
    fn read_slot(fx: &mut Fx<'_>, step: &Step, slot: usize) -> Result<String> {
        let register = Self::register(step, slot)?;
        Ok(match Self::bank(step.opcode, slot) {
            Some(Bank::Float) => fx.rf(register),
            Some(Bank::Integer) | None => fx.rx(register),
            Some(_) => bail!(
                Unsupported,
                "the LLVM lane refuses the vector operand of {:?}",
                step.opcode
            ),
        })
    }

    /// 한 슬롯을 은행에 맞춰 쓴다.
    fn write_slot(
        fx: &mut Fx<'_>,
        step: &Step,
        slot: usize,
        value: &str,
    ) -> Result<()> {
        let register = Self::register(step, slot)?;
        match Self::bank(step.opcode, slot) {
            Some(Bank::Float) => fx.wf(register, value),
            Some(Bank::Integer) | None => fx.wx(register, value),
            Some(_) => bail!(
                Unsupported,
                "the LLVM lane refuses the vector operand of {:?}",
                step.opcode
            ),
        }
        Ok(())
    }

    fn bank(opcode: Opcode, slot: usize) -> Option<Bank> {
        opcode.banks().slots().get(slot).copied().flatten()
    }

    fn register(step: &Step, slot: usize) -> Result<u8> {
        match step.regs.get(slot).copied().flatten() {
            Some(register) => Ok(register.number()),
            None => bail!(
                InvalidData,
                "{:?} at pc {} leaves register slot {slot} empty",
                step.opcode,
                step.pc
            ),
        }
    }

    /// 게스트 주소를 host 포인터로 만든다. `narrow` 면 `base` 가 `2^32` 보다 작다.
    ///
    /// `m + zext32(base)` 는 게스트 주소 공간 예약 `[m, m + 2^32)` 안에 서므로 `inbounds`
    /// 를 단다. 64 비트 기준 값과 변위를 더한 주소는 예약 밖에 설 수 있으므로 표시 없이 쓴다.
    fn pointer(
        fx: &mut Fx<'_>,
        base: &str,
        address_bytes: u8,
        narrow: bool,
        displacement: i64,
    ) -> String {
        let offset = if address_bytes == 4 {
            let low = fx.op(format_args!("trunc i64 {base} to i32"));
            fx.op(format_args!("zext i32 {low} to i64"))
        } else {
            base.to_string()
        };
        let flag = if address_bytes == 4 || narrow { "inbounds " } else { "" };
        let at = fx.op(format_args!("getelementptr {flag}i8, ptr %m, i64 {offset}"));
        if displacement == 0 {
            at
        } else {
            fx.op(format_args!("getelementptr i8, ptr {at}, i64 {displacement}"))
        }
    }

    /// Whether body `index` returns the allocation at its first argument to
    /// the guest heap: the image's lifecycle release, or the global allocator
    /// release every Rust allocation of the guest passes through
    /// ([`RUST_HEAP_RELEASE`]).
    fn releases_heap(&self, index: usize) -> bool {
        let body = &self.image.bodies.bodies()[index];
        body.record == self.image.lifecycle.heap_dealloc
            || self.image.bodies.name(body).ends_with(RUST_HEAP_RELEASE.as_bytes())
    }

    /// 칸 표에서 묶음 `binding` 의 `field` 칸 값을 포인터로 읽는다 ([`crate::offload_slots`]).
    fn slot(&self, fx: &mut Fx<'_>, binding: usize, field: usize) -> String {
        fx.op(format_args!("load ptr, ptr {}, align 8", crate::slot_address(self.offloads, binding, field)))
    }

    /// The host access gate for `bytes` at `pointer`. Page protection of the
    /// device-held bytes answers every scalar, vector and narrow access with
    /// no emitted check (`GATEWAY_HOST_VISIBILITY.md`); the gate stays where
    /// one step names a whole range. A [`Gate::Read`] range of at least
    /// [`BULK_GATE_BYTES`] comes back in one transfer. A [`Gate::WholeWrite`]
    /// range of that width is written in full before anything reads it, so
    /// the gate passes `bytes` with bit 63 set and the runtime drops the
    /// device bytes it covers in place of bringing them back. A
    /// [`Gate::Released`] pointer is an allocation the guest returns to its
    /// allocator: when the page map counts a device tensor starting on its
    /// page, the gate passes bit 62 and the runtime drops that tensor's
    /// device bytes. [`Gate::Whole`] brings every device-held byte back. A
    /// bulk gate (bit 60) leaves its range open for the copy or fill, and the
    /// [`Gate::Done`] gate after it closes what still holds device bytes.
    fn observe_guest_range(&self, fx: &mut Fx<'_>, pointer: &str, bytes: &str, mode: Gate) {
        if self.offloads.first().is_none_or(|binding| binding.host_access_entry == 0) {
            return;
        }
        if fx.recording { return; }
        let bulk = matches!(mode, Gate::Read | Gate::WholeWrite | Gate::Done);
        let constant = bytes.parse::<u64>().ok();
        if bulk && constant.is_some_and(|width| width < BULK_GATE_BYTES) { return; }
        let address = fx.op(format_args!("ptrtoint ptr {pointer} to i64"));
        let pages_at = self.slot(fx, 0, 3);
        let pages = fx.op(format_args!("load atomic ptr, ptr {pages_at} acquire, align 8"));
        let mut available = fx.op(format_args!("icmp ne ptr {pages}, null"));
        if bulk && constant.is_none() {
            let wide = fx.op(format_args!("icmp uge i64 {bytes}, {BULK_GATE_BYTES}"));
            available = fx.op(format_args!("and i1 {available}, {wide}"));
        }
        let probe = fx.split();
        let call = fx.split();
        let done = fx.split();
        fx.line(format_args!("  br i1 {available}, label %{probe}, label %{done}"));
        fx.line(format_args!("{probe}:"));
        fx.label = probe;
        if mode == Gate::Released {
            // The released pointer's page counter decides.
            let base_at = self.slot(fx, 0, 4);
            let base = fx.op(format_args!("load atomic i64, ptr {base_at} acquire, align 8"));
            let count_at = self.slot(fx, 0, 5);
            let count = fx.op(format_args!("load atomic i64, ptr {count_at} acquire, align 8"));
            let relative = fx.op(format_args!("sub i64 {address}, {base}"));
            let page = fx.op(format_args!("lshr i64 {relative}, 12"));
            let above_base = fx.op(format_args!("icmp uge i64 {address}, {base}"));
            let within_pages = fx.op(format_args!("icmp ult i64 {page}, {count}"));
            let in_range = fx.op(format_args!("and i1 {above_base}, {within_pages}"));
            let safe = fx.op(format_args!("select i1 {in_range}, i64 {page}, i64 0"));
            let at = fx.op(format_args!("getelementptr i32, ptr {pages}, i64 {safe}"));
            let held = fx.op(format_args!("load atomic i32, ptr {at} unordered, align 4"));
            let some = fx.op(format_args!("icmp ne i32 {held}, 0"));
            let needed = fx.op(format_args!("and i1 {in_range}, {some}"));
            fx.line(format_args!("  br i1 {needed}, label %{call}, label %{done}"));
        } else {
            fx.line(format_args!("  br label %{call}"));
        }
        fx.line(format_args!("{call}:"));
        fx.label = call;
        let entry = self.slot(fx, 0, 2);
        let context = self.slot(fx, 0, 1);
        // Bit 60 keeps a bulk range open for the copy or fill that follows
        // until the done gate (bit 61) after it.
        let extent = match mode {
            Gate::Whole => bytes.to_string(),
            Gate::Read => fx.op(format_args!("or i64 {bytes}, 1152921504606846976")),
            Gate::WholeWrite => fx.op(format_args!("or i64 {bytes}, -8070450532247928832")),
            Gate::Released => fx.op(format_args!("or i64 {bytes}, 4611686018427387904")),
            Gate::Done => fx.op(format_args!("or i64 {bytes}, 2305843009213693952")),
        };
        let status = fx.op(format_args!("call i64 {entry}(ptr {context}, i64 {address}, i64 {extent})"));
        let failed = fx.op(format_args!("icmp ne i64 {status}, 0"));
        fx.kind(6);
        fx.trap_if(&failed, "1");
        fx.line(format_args!("  br label %{done}"));
        fx.line(format_args!("{done}:"));
        fx.label = done;
    }

    /// 한 단계를 옮기고, 블록을 닫았는지 돌려준다.
    #[allow(clippy::too_many_lines)]
    fn step(
        &self,
        fx: &mut Fx<'_>,
        body: &Body,
        index: u32,
        step: &Step,
        control: &Control,
    ) -> Result<bool> {
        let opcode = step.opcode;
        let flow = self.flows.get(fx.own);
        let next_label = |fx: &mut Fx<'_>| -> String {
            if index + 1 < body.count {
                match flow {
                    Some(flow) => self.edge(fx, flow, index + 1),
                    None => format!("s{}", index + 1),
                }
            } else {
                fx.kind(5);
                fx.trap_block()
            }
        };

        if opcode == Opcode::Vconst128 {
            let Some(value) = self.image.bodies.mask_of(step) else { return self.refuse(body, step); };
            let into = Self::register(step, 0)?;
            let vector = fx.op(format_args!("bitcast i128 {value} to <16 x i8>"));
            fx.wv(into, &vector);
            return Ok(false);
        }
        if opcode == Opcode::Vmov {
            let value = fx.rv(Self::register(step, 1)?);
            fx.wv(Self::register(step, 0)?, &value);
            return Ok(false);
        }
        let lane = match opcode {
            Opcode::XExtractV8x16 | Opcode::VInsertX8 => Some((8, 16)),
            Opcode::XExtractV16x8 | Opcode::VInsertX16 => Some((16, 8)),
            Opcode::XExtractV32x4 | Opcode::FExtractV32x4 | Opcode::VInsertX32 | Opcode::VInsertF32 => Some((32, 4)),
            Opcode::XExtractV64x2 | Opcode::FExtractV64x2 | Opcode::VInsertX64 | Opcode::VInsertF64 => Some((64, 2)),
            _ => None,
        };
        if let Some((width, lanes)) = lane {
            if step.aux >= lanes { return self.refuse(body, step); }
            let vector = fx.rv(Self::register(step, 1)?);
            let vector = fx.op(format_args!("bitcast <16 x i8> {vector} to <{lanes} x i{width}>"));
            if Self::bank(opcode, 0) == Some(Bank::Vector) {
                let value = Self::read_slot(fx, step, 2)?;
                let value = if width == 64 { value } else { fx.op(format_args!("trunc i64 {value} to i{width}")) };
                let inserted = fx.op(format_args!("insertelement <{lanes} x i{width}> {vector}, i{width} {value}, i32 {}", step.aux));
                let result = fx.op(format_args!("bitcast <{lanes} x i{width}> {inserted} to <16 x i8>"));
                fx.wv(Self::register(step, 0)?, &result);
            } else {
                let value = fx.op(format_args!("extractelement <{lanes} x i{width}> {vector}, i32 {}", step.aux));
                let value = if width == 64 { value } else { fx.op(format_args!("zext i{width} {value} to i64")) };
                Self::write_slot(fx, step, 0, &value)?;
            }
            return Ok(false);
        }
        if matches!(opcode, Opcode::VectorSplat8X128 | Opcode::VectorLoadX128
            | Opcode::VectorStoreX128 | Opcode::VectorCompareEq8X128
            | Opcode::VectorAndX128 | Opcode::VectorOrX128 | Opcode::VectorXorX128 | Opcode::VectorBitmask8X128
            | Opcode::VectorSwizzle8X128 | Opcode::VectorShiftLeft8X128
            | Opcode::VectorShiftRightUnsigned8X128 | Opcode::VectorShiftRightSigned8X128
            | Opcode::VectorShuffle8X128 | Opcode::VShuffle | Opcode::VectorCompareSlt8X128
            | Opcode::VectorCompareSlteq8X128 | Opcode::VectorCompareUlt8X128
            | Opcode::VectorCompareUlteq8X128)
        {
            let into = Self::register(step, 0)?;
            let from = Self::register(step, 1)?;
            let value = match opcode {
                Opcode::VectorSplat8X128 => {
                    let scalar = fx.rx(from);
                    let byte = fx.op(format_args!("trunc i64 {scalar} to i8"));
                    let seed = fx.op(format_args!("insertelement <16 x i8> poison, i8 {byte}, i32 0"));
                    fx.op(format_args!("shufflevector <16 x i8> {seed}, <16 x i8> poison, <16 x i32> zeroinitializer"))
                }
                Opcode::VectorLoadX128 | Opcode::VectorStoreX128 => {
                    let base = fx.rx(from);
                    let low = fx.op(format_args!("and i64 {base}, 4294967295"));
                    let address = fx.op(format_args!("add i64 {low}, {}", step.immediate));
                    let pointer = fx.mapped(fx.redirect(index, 0), &address, 0);
                    if opcode == Opcode::VectorStoreX128 {
                        let value = fx.rv(into);
                        fx.line(format_args!("  store <16 x i8> {value}, ptr {pointer}, align 1"));
                        return Ok(false);
                    }
                    fx.op(format_args!("load <16 x i8>, ptr {pointer}, align 1"))
                }
                Opcode::VectorBitmask8X128 => {
                    let vector = fx.rv(from);
                    let signs = fx.op(format_args!("icmp slt <16 x i8> {vector}, zeroinitializer"));
                    let packed = fx.op(format_args!("bitcast <16 x i1> {signs} to i16"));
                    let value = fx.op(format_args!("zext i16 {packed} to i64"));
                    fx.wx(into, &value);
                    return Ok(false);
                }
                _ => {
                    let left = fx.rv(from);
                    let rhs = Self::register(step, 2)?;
                    if matches!(opcode, Opcode::VectorShiftLeft8X128 | Opcode::VectorShiftRightUnsigned8X128 | Opcode::VectorShiftRightSigned8X128) {
                        let amount = fx.rx(rhs);
                        let wide = fx.op(format_args!("icmp uge i64 {amount}, 8"));
                        let amount = fx.op(format_args!("select i1 {wide}, i64 7, i64 {amount}"));
                        let byte = fx.op(format_args!("trunc i64 {amount} to i8"));
                        let seed = fx.op(format_args!("insertelement <16 x i8> poison, i8 {byte}, i32 0"));
                        let right = fx.op(format_args!("shufflevector <16 x i8> {seed}, <16 x i8> poison, <16 x i32> zeroinitializer"));
                        let op = match opcode { Opcode::VectorShiftLeft8X128 => "shl", Opcode::VectorShiftRightUnsigned8X128 => "lshr", _ => "ashr" };
                        let shifted = fx.op(format_args!("{op} <16 x i8> {left}, {right}"));
                        if opcode == Opcode::VectorShiftRightSigned8X128 { shifted }
                        else { fx.op(format_args!("select i1 {wide}, <16 x i8> zeroinitializer, <16 x i8> {shifted}")) }
                    } else {
                        let right = fx.rv(rhs);
                        match opcode {
                            Opcode::VectorAndX128 | Opcode::VectorOrX128 | Opcode::VectorXorX128 => {
                                let op = match opcode { Opcode::VectorAndX128 => "and", Opcode::VectorOrX128 => "or", _ => "xor" };
                                fx.op(format_args!("{op} <16 x i8> {left}, {right}"))
                            }
                            Opcode::VectorShuffle8X128 | Opcode::VShuffle => {
                                let Some(mask) = self.image.bodies.mask_of(step) else { return self.refuse(body, step); };
                                if mask.to_le_bytes().iter().any(|byte| *byte >= 32) { return self.refuse(body, step); }
                                let mask = mask.to_le_bytes().iter().map(|byte| format!("i32 {byte}")).collect::<Vec<_>>().join(", ");
                                fx.op(format_args!("shufflevector <16 x i8> {left}, <16 x i8> {right}, <16 x i32> <{mask}>"))
                            }
                            Opcode::VectorSwizzle8X128 => {
                                let mut vector = String::from("poison");
                                for lane in 0..16 {
                                    let idx = fx.op(format_args!("extractelement <16 x i8> {right}, i32 {lane}"));
                                    let good = fx.op(format_args!("icmp ult i8 {idx}, 16"));
                                    let safe = fx.op(format_args!("and i8 {idx}, 15"));
                                    let byte = fx.op(format_args!("extractelement <16 x i8> {left}, i8 {safe}"));
                                    let byte = fx.op(format_args!("select i1 {good}, i8 {byte}, i8 0"));
                                    vector = fx.op(format_args!("insertelement <16 x i8> {vector}, i8 {byte}, i32 {lane}"));
                                }
                                vector
                            }
                            _ => {
                                let pred = match opcode { Opcode::VectorCompareEq8X128 => "eq", Opcode::VectorCompareSlt8X128 => "slt", Opcode::VectorCompareSlteq8X128 => "sle", Opcode::VectorCompareUlt8X128 => "ult", _ => "ule" };
                                let mask = fx.op(format_args!("icmp {pred} <16 x i8> {left}, {right}"));
                                fx.op(format_args!("sext <16 x i1> {mask} to <16 x i8>"))
                            }
                        }
                    }
                }
            };
            fx.wv(into, &value);
            return Ok(false);
        }

        if let Some(access) = opcode.access() {
            if !matches!(
                    access.family,
                    AddressFamily::Offset | AddressFamily::Zero | AddressFamily::Indexed
                )
                || matches!(access.order, Some(ByteOrder::Big))
                || !matches!(access.value, Value::Integer { .. } | Value::Float)
                || access.atomic.is_none() && matches!(access.direction, Direction::ReadModifyWrite)
            {
                return self.refuse(body, step);
            }
            let bytes = u32::from(access.width.bytes());
            let ty = match bytes {
                1 => "i8",
                2 => "i16",
                4 => "i32",
                8 => "i64",
                _ => return self.refuse(body, step),
            };
            let base = Self::read_slot(fx, step, 1)?;
            let redirect = fx.redirect(index, 0);
            let pointer = if let Redirect::Direct(at) = redirect {
                fx.frame_at(at)
            } else if let Redirect::OuterAt(from, at) = redirect {
                fx.outer_at(from, at)
            } else if matches!(access.family, AddressFamily::Indexed) {
                let index_value = Self::read_slot(fx, step, 2)?;
                let (base_offset, index_offset) = if access.address_bytes == 4 {
                    let low = fx.op(format_args!("trunc i64 {base} to i32"));
                    let wide = fx.op(format_args!("zext i32 {low} to i64"));
                    let low_index =
                        fx.op(format_args!("trunc i64 {index_value} to i32"));
                    let wide_index =
                        fx.op(format_args!("zext i32 {low_index} to i64"));
                    (wide, wide_index)
                } else {
                    (base, index_value)
                };
                let scaled = if step.aux == 0 {
                    index_offset
                } else {
                    fx.op(format_args!("shl i64 {index_offset}, {}", step.aux & 63))
                };
                let sum = fx.op(format_args!("add i64 {base_offset}, {scaled}"));
                if matches!(redirect, Redirect::Dynamic | Redirect::Outer) {
                    let address = fx.op(format_args!("add i64 {sum}, {}", step.immediate));
                    fx.mapped(redirect, &address, 0)
                } else {
                    Self::pointer(fx, &sum, 8, false, step.immediate)
                }
            } else if matches!(redirect, Redirect::Dynamic | Redirect::Outer) {
                // 구역이 정해진 가변 위치 접근의 기준 값은 프레임 분석이 범위를 보인
                // `sp + t` 이고 윗 32 비트가 0 이므로 0 확장한 낮은 32 비트와 같다.
                let exact = redirect == Redirect::Dynamic && fx.zone(0).is_some();
                let wide = if access.address_bytes == 4 && !exact {
                    let low = fx.op(format_args!("trunc i64 {base} to i32"));
                    fx.op(format_args!("zext i32 {low} to i64"))
                } else {
                    base
                };
                let address = fx.op(format_args!("add i64 {wide}, {}", step.immediate));
                fx.mapped(redirect, &address, 0)
            } else {
                if matches!(access.family, AddressFamily::Zero) {
                    let (low_type, low) = if access.address_bytes == 4 {
                        ("i32", fx.op(format_args!("trunc i64 {base} to i32")))
                    } else {
                        ("i64", base.clone())
                    };
                    let null = fx.op(format_args!("icmp eq {low_type} {low}, 0"));
                    fx.kind(3);
                    fx.trap_if(&null, "1");
                }
                let held = if fx.copy.is_some() && access.address_bytes == 4 {
                    Self::register(step, 1).ok().and_then(|register| fx.pending.get(&register).cloned())
                } else {
                    None
                };
                let narrow = access.address_bytes == 4
                    && Self::register(step, 1).is_ok_and(|register| fx.is_narrow(register));
                match held {
                    Some((first, other)) => Self::split_pointer(fx, &first, &other, step.immediate),
                    None if narrow => Self::pointer(fx, &base, 8, true, step.immediate),
                    None => Self::pointer(fx, &base, access.address_bytes, false, step.immediate),
                }
            };
            if let Some(operation) = access.atomic {
                if bytes > 1 {
                    let address = fx.op(format_args!("ptrtoint ptr {pointer} to i64"));
                    let low = fx.op(format_args!("and i64 {address}, {}", bytes - 1));
                    let unaligned = fx.op(format_args!("icmp ne i64 {low}, 0"));
                    fx.kind(3);
                    fx.trap_if(&unaligned, "1");
                }
                let old = if operation == AtomicOperation::Load {
                    fx.op(format_args!("load atomic {ty}, ptr {pointer} seq_cst, align {bytes}"))
                } else {
                    let value = Self::read_slot(fx, step, 2)?;
                    let value = if bytes == 8 { value }
                        else { fx.op(format_args!("trunc i64 {value} to {ty}")) };
                    if operation == AtomicOperation::Store {
                        fx.line(format_args!("  store atomic {ty} {value}, ptr {pointer} seq_cst, align {bytes}"));
                        return Ok(false);
                    }
                    if operation == AtomicOperation::CompareAndSwap {
                        let expected = Self::read_slot(fx, step, 0)?;
                        let expected = if bytes == 8 { expected }
                            else { fx.op(format_args!("trunc i64 {expected} to {ty}")) };
                        let pair = fx.op(format_args!("cmpxchg ptr {pointer}, {ty} {expected}, {ty} {value} seq_cst seq_cst, align {bytes}"));
                        fx.op(format_args!("extractvalue {{ {ty}, i1 }} {pair}, 0"))
                    } else {
                        let instruction = match operation {
                            AtomicOperation::Add => "add", AtomicOperation::Sub => "sub",
                            AtomicOperation::And => "and", AtomicOperation::Nand => "nand",
                            AtomicOperation::Or => "or", AtomicOperation::Xor => "xor",
                            AtomicOperation::Exchange => "xchg", AtomicOperation::SignedMin => "min",
                            AtomicOperation::SignedMax => "max", AtomicOperation::UnsignedMin => "umin",
                            AtomicOperation::UnsignedMax => "umax", _ => return self.refuse(body, step),
                        };
                        fx.op(format_args!("atomicrmw {instruction} ptr {pointer}, {ty} {value} seq_cst, align {bytes}"))
                    }
                };
                let value = if bytes == 8 { old }
                    else { fx.op(format_args!("zext {ty} {old} to i64")) };
                Self::write_slot(fx, step, 0, &value)?;
                return Ok(false);
            }
            match access.direction {
                Direction::Read => {
                    let loaded =
                        fx.op(format_args!("load {ty}, ptr {pointer}, align 1"));
                    let value = match (access.value, bytes) {
                        (_, 8) => loaded,
                        (Value::Integer { signed: true }, 4) => {
                            fx.op(format_args!("sext i32 {loaded} to i64"))
                        }
                        (Value::Integer { signed: true }, _) => {
                            let wide = fx.op(format_args!("sext {ty} {loaded} to i32"));
                            fx.op(format_args!("zext i32 {wide} to i64"))
                        }
                        _ => fx.op(format_args!("zext {ty} {loaded} to i64")),
                    };
                    Self::write_slot(fx, step, 0, &value)?;
                }
                Direction::Write => {
                    let value = Self::read_slot(fx, step, 0)?;
                    let narrow = if bytes == 8 {
                        value
                    } else {
                        fx.op(format_args!("trunc i64 {value} to {ty}"))
                    };
                    fx.line(format_args!("  store {ty} {narrow}, ptr {pointer}, align 1"));
                }
                Direction::ReadModifyWrite => return self.refuse(body, step),
            }
            return Ok(false);
        }

        if ::polyasm_format::transfer::branches(opcode) {
            let Control::Branch(target) = control else {
                bail!(InvalidData, "a branch at pc {} lacks its landing", step.pc)
            };
            let left = fx.rx(Self::register(step, 0)?);
            let condition = match opcode {
                Opcode::BrIf => fx.op(format_args!("icmp ne i64 {left}, 0")),
                Opcode::BrIfNot => fx.op(format_args!("icmp eq i64 {left}, 0")),
                _ => {
                    let Some(compare) = branch_compare(opcode) else {
                        return self.refuse(body, step);
                    };
                    let Some(width) = ::polyasm_format::width::width(opcode) else {
                        return self.refuse(body, step);
                    };
                    let (ty, bits) = width_type(width);
                    let right = match opcode.operand_layout() {
                        OperandLayout::TwoRegistersTarget => {
                            let value = fx.rx(Self::register(step, 1)?);
                            if bits == 64 {
                                value
                            } else {
                                fx.op(format_args!("trunc i64 {value} to {ty}"))
                            }
                        }
                        OperandLayout::RegisterImmediate8Target
                        | OperandLayout::RegisterImmediate32Target => {
                            constant(branch_immediate(step), bits)
                        }
                        _ => return self.refuse(body, step),
                    };
                    let narrow = if bits == 64 {
                        left
                    } else {
                        fx.op(format_args!("trunc i64 {left} to {ty}"))
                    };
                    fx.op(format_args!(
                        "icmp {} {ty} {narrow}, {right}",
                        compare.predicate()
                    ))
                }
            };
            // 빠른 벌의 조건 블록이 이 비교의 답을 반복 앞에서 정했다.
            let condition = match fx.known() {
                Some(true) => String::from("true"),
                Some(false) => String::from("false"),
                None => condition,
            };
            let fall = next_label(fx);
            let taken = match flow {
                Some(flow) => self.edge(fx, flow, *target),
                None => format!("s{target}"),
            };
            fx.line(format_args!(
                "  br i1 {condition}, label %{taken}, label %{fall}"
            ));
            return Ok(true);
        }

        match opcode {
            Opcode::Nop | Opcode::PushFrame | Opcode::PopFrame => Ok(false),
            Opcode::Jump => {
                let Control::Jump(target) = control else {
                    bail!(InvalidData, "a jump at pc {} lacks its landing", step.pc)
                };
                let taken = match flow {
                    Some(flow) => self.edge(fx, flow, *target),
                    None => format!("s{target}"),
                };
                fx.line(format_args!("  br label %{taken}"));
                Ok(true)
            }
            Opcode::BrTable32 => {
                let Control::Table(arms) = control else {
                    bail!(InvalidData, "a table at pc {} lacks its arms", step.pc)
                };
                let value = fx.rx(Self::register(step, 0)?);
                let low = fx.op(format_args!("trunc i64 {value} to i32"));
                let mut labels = Vec::with_capacity(arms.len());
                let mut hole: Option<String> = None;
                for arm in arms {
                    labels.push(match arm {
                        Some(arm) => match flow {
                            Some(flow) => self.edge(fx, flow, *arm),
                            None => format!("s{arm}"),
                        },
                        None => match &hole {
                            Some(hole) => hole.clone(),
                            None => {
                                fx.kind(4);
                                let made = fx.trap_block();
                                hole = Some(made.clone());
                                made
                            }
                        },
                    });
                }
                let Some((last, named)) = labels.split_last() else {
                    bail!(InvalidData, "a table at pc {} holds zero arms", step.pc)
                };
                let mut cases = String::new();
                for (at, label) in named.iter().enumerate() {
                    if *label == *last {
                        continue;
                    }
                    let _ = write!(cases, " i32 {at}, label %{label}");
                }
                fx.line(format_args!("  switch i32 {low}, label %{last} [{cases} ]"));
                Ok(true)
            }
            Opcode::Ret => {
                if fx.recording {
                    fx.events.push(Event::Return);
                    return Ok(true);
                }
                // 모든 반환은 함수 끝의 반환 블록 하나로 간다. 그 블록이 답 레지스터를 한
                // 번 읽어 답을 만들므로, mem2reg 는 답마다 스칼라 phi 를 두고 인라인 뒤에
                // 호출자의 분기가 답 값을 곧바로 본다.
                let answers = fx.plan.used_answers.get(fx.own).copied().unwrap_or(0);
                fx.used |= answers;
                fx.returns = true;
                fx.line(format_args!("  br label %ret"));
                Ok(true)
            }
            Opcode::Trap => {
                fx.kind(1);
                fx.to_trap("1");
                Ok(true)
            }
            // An operator row enters its host entry over the descriptor
            // address and the guest memory base: the host answers the
            // operator over guest memory and returns the status `x0` holds
            // after the call the row is, the word the portable body answers.
            // Handing the base over is what tells LLVM the entry reads and
            // writes guest memory.
            opcode if ::polyasm_format::operator::is_operator(opcode) => {
                let descriptor = fx.rx(Self::register(step, 0)?);
                let symbol =
                    quoted(&::polytime_machine_host::library::operator_symbol(opcode));
                let status = fx.op(format_args!("call i64 {symbol}(i64 {descriptor}, ptr %m)"));
                fx.wx(0, &status);
                Ok(false)
            }
            Opcode::Call | Opcode::Call1 | Opcode::Call2 | Opcode::Call3 | Opcode::Call4 => {
                let named = match opcode {
                    Opcode::Call1 => 1,
                    Opcode::Call2 => 2,
                    Opcode::Call3 => 3,
                    Opcode::Call4 => 4,
                    _ => 0,
                };
                let mut moved = Vec::with_capacity(named);
                for slot in 0..named {
                    moved.push(fx.rx(Self::register(step, slot)?));
                }
                for (register, value) in moved.iter().enumerate() {
                    fx.wx(register as u8, value);
                }
                let callee = match self.body_entered_at(step.target) {
                    Some(index) => Callee::Body(index),
                    None => Callee::Refused,
                };
                self.call(fx, callee, None);
                Ok(false)
            }
            Opcode::CallIndirect => {
                let value = fx.rx(Self::register(step, 0)?);
                let low = fx.op(format_args!("trunc i64 {value} to i32"));
                self.call(fx, Callee::Dispatch, Some(low));
                Ok(false)
            }
            Opcode::CallIndirectHost => {
                let Ok(named) = u8::try_from(step.aux) else {
                    bail!(InvalidData, "host call {} lies outside the closed table", step.aux)
                };
                let Some(arity) = ::polyasm_format::syscall::arity(named) else {
                    bail!(InvalidData, "host call {named} lies outside the closed table")
                };
                if arity > self.host_call_width {
                    bail!(
                        InvalidData,
                        "host call {named} reads {arity} registers past the file"
                    )
                }
                // The host dispatch gates the guest ranges this operation
                // names before it serves the operation.
                fx.host_file = true;
                for slot in 0..arity {
                    let value = fx.rx(slot as u8);
                    let at = fx.op(format_args!(
                        "getelementptr inbounds [{} x i64], ptr %hf, i64 0, i64 {slot}",
                        self.host_call_width
                    ));
                    fx.line(format_args!("  store i64 {value}, ptr {at}, align 8"));
                }
                let symbol = quoted(&format!("{HOST_CALL_SYMBOL_PREFIX}{named}"));
                let _ = fx.op(format_args!("call i64 {symbol}(ptr %hf, ptr %m)"));
                let answer = fx.op(format_args!("load i64, ptr %hf, align 8"));
                fx.wx(0, &answer);
                Ok(false)
            }
            // The official eDMA builtin
            // `wasm-direct::interface::e-pipe::run-host-raw`, which
            // `wasm-direct-core` declares in `src/builtins/epipe.rs`, serves
            // through `EPipeModule::__run_host_raw`, and starts with
            // `EDMABuilder::boot`. The sanctuary crates `wasm-direct-core` and
            // `wasm-direct-http` stay exactly as written and are the sole
            // authority for every host operation: a dedicated instruction lives
            // exactly as long as its operation stands there, and an operation
            // the sanctuary lacks was removed on purpose together with every
            // instruction, lowering and symbol built on it.
            // This arm enters that builtin through its C ABI
            // `fn(*mut Return, *const u8, u64) -> WorkId`, the same entry the
            // machine-host emitter binds.
            Opcode::EpipeRunHost => {
                self.observe_guest_range(fx, "null", "18446744073709551615", Gate::Whole);
                let slot = fx.rx(Self::register(step, 1)?);
                let command = fx.rx(Self::register(step, 2)?);
                let length = fx.rx(Self::register(step, 3)?);
                let slot = fx.op(format_args!("getelementptr i8, ptr %m, i64 {slot}"));
                let command = fx.op(format_args!("getelementptr i8, ptr %m, i64 {command}"));
                let symbol = quoted(EPIPE_RUN_HOST_SYMBOL);
                let id = fx.op(format_args!(
                    "call i32 {symbol}(ptr {slot}, ptr {command}, i64 {length})"
                ));
                let wide = fx.op(format_args!("zext i32 {id} to i64"));
                fx.wx(Self::register(step, 0)?, &wide);
                Ok(false)
            }
            Opcode::RuntimeWorkRead => {
                let symbol = quoted(RUNTIME_WORK_READ_SYMBOL);
                let id = fx.op(format_args!("call i32 {symbol}()"));
                let wide = fx.op(format_args!("zext i32 {id} to i64"));
                fx.wx(Self::register(step, 0)?, &wide);
                Ok(false)
            }
            Opcode::RuntimeWorkAbort | Opcode::RuntimeWorkWake => {
                let value = fx.rx(Self::register(step, 0)?);
                let low = fx.op(format_args!("trunc i64 {value} to i32"));
                let symbol = quoted(if opcode == Opcode::RuntimeWorkAbort {
                    RUNTIME_WORK_ABORT_SYMBOL
                } else {
                    RUNTIME_WORK_WAKE_SYMBOL
                });
                fx.line(format_args!("  call void {symbol}(i32 {low})"));
                Ok(false)
            }
            Opcode::RuntimeWorkWakeCurrent => {
                let symbol = quoted(RUNTIME_WORK_WAKE_CURRENT_SYMBOL);
                fx.line(format_args!("  call void {symbol}()"));
                Ok(false)
            }
            Opcode::StackAlloc32
            | Opcode::StackFree32
            | Opcode::PushFrameSave
            | Opcode::PopFrameRestore => {
                let Some(moves) = ::polytime_backend_jit::walk::framed(step)? else {
                    return self.refuse(body, step);
                };
                let bytes = u64::from(moves.framed.bytes);
                if bytes != 0 {
                    let stack = fx.rx(STACK_REGISTER);
                    let moved = match moves.direction {
                        FrameMove::Reserve => fx.op(format_args!("sub i64 {stack}, {bytes}")),
                        FrameMove::Release => fx.op(format_args!("add i64 {stack}, {bytes}")),
                    };
                    fx.wx(STACK_REGISTER, &moved);
                }
                Ok(false)
            }
            Opcode::XmovFp => {
                let stack = fx.rx(STACK_REGISTER);
                fx.wx(Self::register(step, 0)?, &stack);
                Ok(false)
            }
            Opcode::DataAddress | Opcode::Xpcadd | Opcode::FunctionAddress => {
                if !step.address_resolved {
                    bail!(InvalidData, "an address at pc {} lacks its placement", step.pc)
                }
                fx.wx(Self::register(step, 0)?, &format!("{}", step.address));
                Ok(false)
            }
            Opcode::Xzero => {
                fx.wx(Self::register(step, 0)?, "0");
                Ok(false)
            }
            Opcode::Xone => {
                fx.wx(Self::register(step, 0)?, "1");
                Ok(false)
            }
            Opcode::Xconst8 | Opcode::Xconst16 | Opcode::Xconst32 | Opcode::Xconst64 => {
                fx.wx(Self::register(step, 0)?, &format!("{}", step.immediate));
                Ok(false)
            }
            Opcode::Xmov if self::barrier(step) => {
                let register = Self::register(step, 0)?;
                let value = fx.rx(register);
                let opaque = fx.op(format_args!(
                    "call i64 asm sideeffect \"\", \"=r,0,r,~{{memory}}\"(i64 {value}, ptr %m)"
                ));
                fx.wx(register, &opaque);
                Ok(false)
            }
            Opcode::Xmov => {
                let from = Self::register(step, 1)?;
                let value = fx.rx(from);
                let into = Self::register(step, 0)?;
                fx.wx(into, &value);
                fx.carry(from, into);
                Ok(false)
            }
            Opcode::XSelect32 | Opcode::XSelect64 => {
                let (Some(held), Some(gauge)) = (
                    ::polyasm_format::width::width(opcode),
                    ::polyasm_format::width::condition(opcode),
                ) else {
                    return self.refuse(body, step);
                };
                let condition = fx.rx(Self::register(step, 1)?);
                let when_true = fx.rx(Self::register(step, 2)?);
                let when_false = fx.rx(Self::register(step, 3)?);
                let truth = Self::truth(fx, &condition, gauge);
                let chosen = fx.op(format_args!(
                    "select i1 {truth}, i64 {when_true}, i64 {when_false}"
                ));
                let answer = Self::narrowed(fx, &chosen, held);
                fx.wx(Self::register(step, 0)?, &answer);
                Ok(false)
            }
            Opcode::Xmadd32 | Opcode::Xmadd64 => {
                let left = fx.rx(Self::register(step, 1)?);
                let right = fx.rx(Self::register(step, 2)?);
                let addend = fx.rx(Self::register(step, 3)?);
                let answer = if opcode == Opcode::Xmadd32 {
                    let a = fx.op(format_args!("trunc i64 {left} to i32"));
                    let b = fx.op(format_args!("trunc i64 {right} to i32"));
                    let c = fx.op(format_args!("trunc i64 {addend} to i32"));
                    let product = fx.op(format_args!("mul i32 {a}, {b}"));
                    let sum = fx.op(format_args!("add i32 {product}, {c}"));
                    fx.op(format_args!("zext i32 {sum} to i64"))
                } else {
                    let product = fx.op(format_args!("mul i64 {left}, {right}"));
                    fx.op(format_args!("add i64 {product}, {addend}"))
                };
                fx.wx(Self::register(step, 0)?, &answer);
                Ok(false)
            }
            Opcode::XMulHi64S | Opcode::XMulHi64U => {
                let left = fx.rx(Self::register(step, 1)?);
                let right = fx.rx(Self::register(step, 2)?);
                let extend = if opcode == Opcode::XMulHi64S { "sext" } else { "zext" };
                let a = fx.op(format_args!("{extend} i64 {left} to i128"));
                let b = fx.op(format_args!("{extend} i64 {right} to i128"));
                let product = fx.op(format_args!("mul i128 {a}, {b}"));
                let high = fx.op(format_args!("lshr i128 {product}, 64"));
                let answer = fx.op(format_args!("trunc i128 {high} to i64"));
                fx.wx(Self::register(step, 0)?, &answer);
                Ok(false)
            }
            Opcode::Xwidemul64U | Opcode::Xwidemul64S => {
                let left = fx.rx(Self::register(step, 2)?);
                let right = fx.rx(Self::register(step, 3)?);
                let extend = if opcode == Opcode::Xwidemul64S { "sext" } else { "zext" };
                let a = fx.op(format_args!("{extend} i64 {left} to i128"));
                let b = fx.op(format_args!("{extend} i64 {right} to i128"));
                let product = fx.op(format_args!("mul i128 {a}, {b}"));
                Self::halves(fx, step, &product)?;
                Ok(false)
            }
            Opcode::Xadd128 | Opcode::Xsub128 => {
                let mut parts = Vec::with_capacity(4);
                for slot in 2..6 {
                    parts.push(fx.rx(Self::register(step, slot)?));
                }
                let joined_left = Self::joined(fx, &parts[0], &parts[1]);
                let joined_right = Self::joined(fx, &parts[2], &parts[3]);
                let operation = if opcode == Opcode::Xadd128 { "add" } else { "sub" };
                let answer =
                    fx.op(format_args!("{operation} i128 {joined_left}, {joined_right}"));
                Self::halves(fx, step, &answer)?;
                Ok(false)
            }
            Opcode::MemoryCopy | Opcode::MemoryMove => {
                let destination = fx.rx(Self::register(step, 0)?);
                let source = fx.rx(Self::register(step, 1)?);
                let count = fx.rx(Self::register(step, 2)?);
                let to = fx.memory_pointer(index, 0, &destination);
                let from = fx.memory_pointer(index, 1, &source);
                // The source comes back first: a move may read bytes the
                // destination write then replaces.
                if fx.redirect(index, 1) == Redirect::Guest {
                    self.observe_guest_range(fx, &from, &count, Gate::Read);
                }
                if fx.redirect(index, 0) == Redirect::Guest {
                    self.observe_guest_range(fx, &to, &count, Gate::WholeWrite);
                }
                let intrinsic = if opcode == Opcode::MemoryCopy {
                    "llvm.memcpy.p0.p0.i64"
                } else {
                    "llvm.memmove.p0.p0.i64"
                };
                fx.line(format_args!(
                    "  call void @{intrinsic}(ptr align 1 {to}, ptr align 1 {from}, i64 {count}, i1 false)"
                ));
                if fx.redirect(index, 0) == Redirect::Guest || fx.redirect(index, 1) == Redirect::Guest {
                    self.observe_guest_range(fx, &to, &count, Gate::Done);
                }
                Ok(false)
            }
            Opcode::MemoryCopy8 | Opcode::MemoryCopy64 => {
                let destination = fx.rx(Self::register(step, 0)?);
                let source = fx.rx(Self::register(step, 1)?);
                let to = fx.memory_pointer(index, 0, &destination);
                let from = fx.memory_pointer(index, 1, &source);
                let count = if opcode == Opcode::MemoryCopy8 { 8 } else { 64 };
                fx.line(format_args!(
                    "  call void @llvm.memmove.p0.p0.i64(ptr align 1 {to}, ptr align 1 {from}, i64 {count}, i1 false)"
                ));
                Ok(false)
            }
            Opcode::MemorySet => {
                let destination = fx.rx(Self::register(step, 0)?);
                let fill = fx.rx(Self::register(step, 1)?);
                let count = fx.rx(Self::register(step, 2)?);
                let to = fx.memory_pointer(index, 0, &destination);
                if fx.redirect(index, 0) == Redirect::Guest {
                    self.observe_guest_range(fx, &to, &count, Gate::WholeWrite);
                }
                let byte = fx.op(format_args!("trunc i64 {fill} to i8"));
                fx.line(format_args!(
                    "  call void @llvm.memset.p0.i64(ptr align 1 {to}, i8 {byte}, i64 {count}, i1 false)"
                ));
                if fx.redirect(index, 0) == Redirect::Guest {
                    self.observe_guest_range(fx, &to, &count, Gate::Done);
                }
                Ok(false)
            }
            Opcode::MemoryCompare => {
                let left = fx.rx(Self::register(step, 1)?);
                let right = fx.rx(Self::register(step, 2)?);
                let count = fx.rx(Self::register(step, 3)?);
                let a = fx.memory_pointer(index, 0, &left);
                let b = fx.memory_pointer(index, 1, &right);
                let order = fx.op(format_args!("call i32 @memcmp(ptr {a}, ptr {b}, i64 {count})"));
                let below = fx.op(format_args!("icmp slt i32 {order}, 0"));
                let above = fx.op(format_args!("icmp sgt i32 {order}, 0"));
                let one = fx.op(format_args!("select i1 {above}, i64 1, i64 0"));
                let answer = fx.op(format_args!("select i1 {below}, i64 -1, i64 {one}"));
                fx.wx(Self::register(step, 0)?, &answer);
                Ok(false)
            }
            Opcode::AtomicFence => {
                fx.line(format_args!("  fence seq_cst"));
                Ok(false)
            }
            _ => self.rest(fx, body, step),
        }
    }

    /// 산술, 확장, 부동소수점 단계.
    #[allow(clippy::too_many_lines)]
    fn rest(&self, fx: &mut Fx<'_>, body: &Body, step: &Step) -> Result<bool> {
        let opcode = step.opcode;
        if let Some(answered) = self.float(fx, step)? {
            return Ok(answered);
        }
        if let Some((true, _, _)) = fx.mark()
            && matches!(opcode, Opcode::Xadd32U8 | Opcode::Xadd32U32)
        {
            // 세는 값의 한 걸음: 빠른 벌에서 걸음의 답은 조건 블록이 본 `2^32` 아래에 서므로
            // 64 비트 덧셈 결과가 32 비트로 감싼 결과와 같다 ([`crate::twin`]).
            let left = fx.rx(Self::register(step, 1)?);
            let amount = ::polytime_backend_jit::walk::immediate_of(step);
            let answer = fx.op(format_args!("add nuw nsw i64 {left}, {amount}"));
            let into = Self::register(step, 0)?;
            fx.wx(into, &answer);
            fx.narrow |= 1_u64 << into;
            return Ok(false);
        }
        if let Some((operation, wide)) = binary(opcode) {
            let left = fx.rx(Self::register(step, 1)?);
            let (ty, bits) = if wide { ("i64", 64) } else { ("i32", 32) };
            let right = match opcode.operand_layout() {
                OperandLayout::TwoRegistersU8
                | OperandLayout::TwoRegistersU32
                | OperandLayout::TwoRegistersI8 => {
                    constant(::polytime_backend_jit::walk::immediate_of(step), bits)
                }
                OperandLayout::PackedU6 => constant(i64::from(step.aux), bits),
                OperandLayout::PackedRegisters | OperandLayout::ThreeRegisters => {
                    let value = fx.rx(Self::register(step, 2)?);
                    if wide {
                        value
                    } else {
                        fx.op(format_args!("trunc i64 {value} to i32"))
                    }
                }
                _ => return self.refuse(body, step),
            };
            let a = if wide {
                left
            } else {
                fx.op(format_args!("trunc i64 {left} to i32"))
            };
            if !wide
                && operation == Binary::Plain("add")
                && let Some((_, Canon::Indexed(at, slot))) =
                    fx.frame.and_then(|frame| frame.values.get(&fx.step)).copied()
            {
                // 프레임 분석이 32 비트 안에 머묾을 보인 합: `%sp + at + zext32(값)`.
                let value = if slot == 1 { a.clone() } else { right.clone() };
                let wide_value = fx.op(format_args!("zext i32 {value} to i64"));
                let base = fx.op(format_args!("add i64 %sp, {at}"));
                let answer = fx.op(format_args!("add i64 {base}, {wide_value}"));
                fx.wx(Self::register(step, 0)?, &answer);
                if fx.is_source() {
                    let step = fx.step;
                    fx.line(format_args!("  store i64 {base}, ptr %c{step}.b"));
                    fx.line(format_args!("  store i32 {value}, ptr %c{step}.o"));
                    fx.chained.insert(step);
                }
                return Ok(false);
            }
            let mark = if wide || operation != Binary::Plain("add") { None } else { fx.mark() };
            let result = match operation {
                Binary::Plain(_) if mark.is_some() => fx.op(format_args!("add nuw i32 {a}, {right}")),
                Binary::Plain(name) => fx.op(format_args!("{name} {ty} {a}, {right}")),
                Binary::Shift(name) => {
                    let amount = fx.op(format_args!("and {ty} {right}, {}", bits - 1));
                    fx.op(format_args!("{name} {ty} {a}, {amount}"))
                }
                Binary::Rotate(name) => fx.op(format_args!(
                    "call {ty} @llvm.{name}.{ty}({ty} {a}, {ty} {a}, {ty} {right})"
                )),
                Binary::Divide { signed, remainder } => {
                    let zero = fx.op(format_args!("icmp eq {ty} {right}, 0"));
                    fx.kind(2);
                    fx.trap_if(&zero, "1");
                    if signed {
                        let minus = fx.op(format_args!("icmp eq {ty} {right}, -1"));
                        let safe = fx.op(format_args!("select i1 {minus}, {ty} 1, {ty} {right}"));
                        if remainder {
                            let rest = fx.op(format_args!("srem {ty} {a}, {safe}"));
                            fx.op(format_args!("select i1 {minus}, {ty} 0, {ty} {rest}"))
                        } else {
                            let quotient = fx.op(format_args!("sdiv {ty} {a}, {safe}"));
                            let negated = fx.op(format_args!("sub {ty} 0, {a}"));
                            fx.op(format_args!(
                                "select i1 {minus}, {ty} {negated}, {ty} {quotient}"
                            ))
                        }
                    } else if remainder {
                        fx.op(format_args!("urem {ty} {a}, {right}"))
                    } else {
                        fx.op(format_args!("udiv {ty} {a}, {right}"))
                    }
                }
                Binary::Pick { signed, greater } => {
                    let predicate = match (signed, greater) {
                        (false, false) => "ult",
                        (false, true) => "ugt",
                        (true, false) => "slt",
                        (true, true) => "sgt",
                    };
                    let keep = fx.op(format_args!("icmp {predicate} {ty} {a}, {right}"));
                    fx.op(format_args!("select i1 {keep}, {ty} {a}, {ty} {right}"))
                }
                Binary::Relation(compare) => {
                    let truth = fx.op(format_args!(
                        "icmp {} {ty} {a}, {right}",
                        compare.predicate()
                    ));
                    let answer = fx.op(format_args!("zext i1 {truth} to i64"));
                    fx.wx(Self::register(step, 0)?, &answer);
                    return Ok(false);
                }
            };
            let answer = if wide {
                result
            } else {
                fx.op(format_args!("zext i32 {result} to i64"))
            };
            let into = Self::register(step, 0)?;
            fx.wx(into, &answer);
            if let Some((false, base_slot, chain)) = mark {
                let (base, other) = if base_slot == 1 { (a, right) } else { (right, a) };
                let wide = fx.op(format_args!("zext i32 {base} to i64"));
                // 다른 항이 잇는 덧셈의 합이면 그 합의 두 항을 읽어 같은 항끼리 더한다: 두
                // 덧셈 모두 32 비트 안에 머무르므로 합은 `2^32` 보다 작다.
                let (sum, other) = match chain {
                    Some(source) => {
                        let held = fx.op(format_args!("load i64, ptr %c{source}.b"));
                        let rest = fx.op(format_args!("load i32, ptr %c{source}.o"));
                        let sum = fx.op(format_args!("add nuw nsw i64 {wide}, {held}"));
                        (sum, rest)
                    }
                    None => (wide, other),
                };
                if fx.is_source() {
                    let step = fx.step;
                    fx.line(format_args!("  store i64 {sum}, ptr %c{step}.b"));
                    fx.line(format_args!("  store i32 {other}, ptr %c{step}.o"));
                    fx.chained.insert(step);
                }
                fx.pending.insert(into, (sum, other));
            }
            return Ok(false);
        }
        let unary: Option<(&str, &str)> = match opcode {
            Opcode::Zext8 => Some(("and64", "255")),
            Opcode::Zext16 => Some(("and64", "65535")),
            Opcode::Zext32 => Some(("and64", "4294967295")),
            Opcode::Sext8 => Some(("sext", "i8")),
            Opcode::Sext16 => Some(("sext", "i16")),
            Opcode::Sext32 => Some(("sext", "i32")),
            Opcode::XBnot32 => Some(("invert", "i32")),
            Opcode::XBnot64 => Some(("invert", "i64")),
            Opcode::Xneg32 => Some(("neg", "i32")),
            Opcode::Xneg64 => Some(("neg", "i64")),
            Opcode::XAbs32 => Some(("abs", "i32")),
            Opcode::XAbs64 => Some(("abs", "i64")),
            Opcode::Xclz32 => Some(("ctlz", "i32")),
            Opcode::Xclz64 => Some(("ctlz", "i64")),
            Opcode::Xctz32 => Some(("cttz", "i32")),
            Opcode::Xctz64 => Some(("cttz", "i64")),
            Opcode::Xpopcnt32 => Some(("ctpop", "i32")),
            Opcode::Xpopcnt64 => Some(("ctpop", "i64")),
            Opcode::Bswap16 => Some(("bswap", "i16")),
            Opcode::Bswap32 => Some(("bswap", "i32")),
            Opcode::Bswap64 => Some(("bswap", "i64")),
            _ => None,
        };
        let Some((kind, ty)) = unary else {
            return self.refuse(body, step);
        };
        let from = Self::register(step, 1)?;
        let source = fx.rx(from);
        let answer = if opcode == Opcode::Zext32 && fx.is_narrow(from) {
            source
        } else if kind == "and64" {
            fx.op(format_args!("and i64 {source}, {ty}"))
        } else {
            let narrow = if ty == "i64" {
                source
            } else {
                fx.op(format_args!("trunc i64 {source} to {ty}"))
            };
            let result = match kind {
                "sext" => fx.op(format_args!("sext {ty} {narrow} to i64")),
                "invert" => fx.op(format_args!("xor {ty} {narrow}, -1")),
                "neg" => fx.op(format_args!("sub {ty} 0, {narrow}")),
                "abs" => fx.op(format_args!("call {ty} @llvm.abs.{ty}({ty} {narrow}, i1 false)")),
                "ctlz" | "cttz" => fx.op(format_args!(
                    "call {ty} @llvm.{kind}.{ty}({ty} {narrow}, i1 false)"
                )),
                _ => fx.op(format_args!("call {ty} @llvm.{kind}.{ty}({ty} {narrow})")),
            };
            if kind == "sext" || ty == "i64" {
                result
            } else {
                fx.op(format_args!("zext {ty} {result} to i64"))
            }
        };
        let into = Self::register(step, 0)?;
        fx.wx(into, &answer);
        if opcode == Opcode::Zext32 {
            fx.carry(from, into);
        }
        Ok(false)
    }

    /// 부동소수점 단계. 다른 가족이면 `None`.
    #[allow(clippy::too_many_lines)]
    fn float(&self, fx: &mut Fx<'_>, step: &Step) -> Result<Option<bool>> {
        let opcode = step.opcode;
        match opcode {
            Opcode::FConst32 => {
                Self::write_slot(fx, step, 0, &format!("{}", step.aux))?;
                return Ok(Some(false));
            }
            Opcode::FConst64 => {
                Self::write_slot(fx, step, 0, &format!("{}", step.immediate))?;
                return Ok(Some(false));
            }
            Opcode::Fmov => {
                let value = Self::read_slot(fx, step, 1)?;
                Self::write_slot(fx, step, 0, &value)?;
                return Ok(Some(false));
            }
            _ => {}
        }
        // An elementary row enters the host entry every lane answers it
        // with, over the operand words exactly as the registers hold them.
        if let Some(arity) = ::polytime_core::elementary::arity(opcode) {
            let symbol =
                quoted(&::polytime_machine_host::library::elementary_symbol(opcode));
            let left = Self::read_slot(fx, step, 1)?;
            let answer = match arity {
                ::polytime_core::elementary::Arity::Unary => {
                    fx.op(format_args!("call i64 {symbol}(i64 {left})"))
                }
                ::polytime_core::elementary::Arity::Binary => {
                    let right = Self::read_slot(fx, step, 2)?;
                    fx.op(format_args!("call i64 {symbol}(i64 {left}, i64 {right})"))
                }
            };
            Self::write_slot(fx, step, 0, &answer)?;
            return Ok(Some(false));
        }
        if let Some(conversion) = ::polyasm_format::convert::converted(opcode) {
            match conversion {
                Conversion::ToInteger {
                    source,
                    destination,
                    signed,
                    out_of_range,
                } => {
                    let held = Self::read_slot(fx, step, 1)?;
                    let (float, value) = Self::as_float(fx, &held, source);
                    let (ty, bits) = width_type(destination);
                    let kind = if signed { "si" } else { "ui" };
                    let whole = match out_of_range {
                        OutOfRange::Clamps => {
                            let suffix = if float == "float" { "f32" } else { "f64" };
                            fx.op(format_args!(
                                "call {ty} @llvm.fpto{kind}.sat.{ty}.{suffix}({float} {value})"
                            ))
                        }
                        OutOfRange::Refuses => {
                            let wide = if float == "float" {
                                fx.op(format_args!("fpext float {value} to double"))
                            } else {
                                value.clone()
                            };
                            let (low, high) = Self::bounds(bits, signed);
                            let above = fx.op(format_args!(
                                "fcmp {} double {wide}, 0x{:016X}",
                                if signed && bits == 64 { "oge" } else { "ogt" },
                                low.to_bits()
                            ));
                            let below =
                                fx.op(format_args!("fcmp olt double {wide}, 0x{:016X}", high.to_bits()));
                            let inside = fx.op(format_args!("and i1 {above}, {below}"));
                            let outside = fx.op(format_args!("xor i1 {inside}, true"));
                            fx.kind(7);
                            fx.trap_if(&outside, "1");
                            fx.op(format_args!("fpto{kind} double {wide} to {ty}"))
                        }
                    };
                    let answer = if bits == 64 {
                        whole
                    } else {
                        fx.op(format_args!("zext {ty} {whole} to i64"))
                    };
                    Self::write_slot(fx, step, 0, &answer)?;
                    return Ok(Some(false));
                }
                Conversion::ToFloat {
                    source,
                    signed,
                    destination,
                } => {
                    let held = Self::read_slot(fx, step, 1)?;
                    let (ty, bits) = width_type(source);
                    let narrow = if bits == 64 {
                        held
                    } else {
                        fx.op(format_args!("trunc i64 {held} to {ty}"))
                    };
                    let kind = if signed { "si" } else { "ui" };
                    let float = if matches!(destination, Width::Whole) { "double" } else { "float" };
                    let converted = fx.op(format_args!("{kind}tofp {ty} {narrow} to {float}"));
                    let answer = Self::from_float(fx, &converted, float);
                    Self::write_slot(fx, step, 0, &answer)?;
                    return Ok(Some(false));
                }
            }
        }
        match opcode {
            Opcode::Fsqrt32 | Opcode::Fsqrt64 | Opcode::Ftrunc32 | Opcode::Ftrunc64
            | Opcode::Ffloor32 | Opcode::Ffloor64 | Opcode::Fceil32 | Opcode::Fceil64
            | Opcode::Fnearest32 | Opcode::Fnearest64 | Opcode::Fmaximum32
            | Opcode::Fmaximum64 | Opcode::Fminimum32 | Opcode::Fminimum64 => {
                let narrow = matches!(opcode, Opcode::Fsqrt32 | Opcode::Ftrunc32
                    | Opcode::Ffloor32 | Opcode::Fceil32 | Opcode::Fnearest32
                    | Opcode::Fmaximum32 | Opcode::Fminimum32);
                let width = if narrow { Width::Low } else { Width::Whole };
                let suffix = if narrow { "f32" } else { "f64" };
                let held = Self::read_slot(fx, step, 1)?;
                let (ty, value) = Self::as_float(fx, &held, width);
                let op = match opcode {
                    Opcode::Fsqrt32 | Opcode::Fsqrt64 => "sqrt",
                    Opcode::Ftrunc32 | Opcode::Ftrunc64 => "trunc",
                    Opcode::Ffloor32 | Opcode::Ffloor64 => "floor",
                    Opcode::Fceil32 | Opcode::Fceil64 => "ceil",
                    Opcode::Fnearest32 | Opcode::Fnearest64 => "roundeven",
                    Opcode::Fmaximum32 | Opcode::Fmaximum64 => "maximum", _ => "minimum",
                };
                let answer = if op == "maximum" || op == "minimum" {
                    let held = Self::read_slot(fx, step, 2)?;
                    let (_, right) = Self::as_float(fx, &held, width);
                    fx.op(format_args!("call {ty} @llvm.{op}.{suffix}({ty} {value}, {ty} {right})"))
                } else { fx.op(format_args!("call {ty} @llvm.{op}.{suffix}({ty} {value})")) };
                let answer = Self::from_float(fx, &answer, ty);
                Self::write_slot(fx, step, 0, &answer)?;
                Ok(Some(false))
            }
            Opcode::Fexp32 => {
                use ::wasm_direct_core::math::consts::{ELEMENTARY_EXP_LOWER,
                    ELEMENTARY_EXP_UPPER, ELEMENTARY_EXP_TERMS, ELEMENTARY_LOG2_E,
                    ELEMENTARY_LN_2, ELEMENTARY_F64_BIAS, ELEMENTARY_F64_SHIFT};
                let held = Self::read_slot(fx, step, 1)?;
                let (_, input) = Self::as_float(fx, &held, Width::Low);
                let input = fx.op(format_args!("fpext float {input} to double"));
                let nan = fx.op(format_args!("fcmp uno double {input}, {input}"));
                let high = fx.op(format_args!("fcmp ogt double {input}, 0x{:016X}", ELEMENTARY_EXP_UPPER.to_bits()));
                let low = fx.op(format_args!("fcmp olt double {input}, 0x{:016X}", ELEMENTARY_EXP_LOWER.to_bits()));
                let outside = fx.op(format_args!("or i1 {high}, {low}"));
                let outside = fx.op(format_args!("or i1 {outside}, {nan}"));
                let safe = fx.op(format_args!("select i1 {outside}, double 0.0, double {input}"));
                let scale = fx.op(format_args!("fmul double {safe}, 0x{:016X}", ELEMENTARY_LOG2_E.to_bits()));
                let negative = fx.op(format_args!("fcmp olt double {scale}, 0.0"));
                let half = fx.op(format_args!("select i1 {negative}, double -0.5, double 0.5"));
                let rounded = fx.op(format_args!("fadd double {scale}, {half}"));
                let exponent = fx.op(format_args!("fptosi double {rounded} to i32"));
                let whole = fx.op(format_args!("sitofp i32 {exponent} to double"));
                let whole = fx.op(format_args!("fmul double {whole}, 0x{:016X}", ELEMENTARY_LN_2.to_bits()));
                let remainder = fx.op(format_args!("fsub double {safe}, {whole}"));
                let mut term = String::from("1.0");
                let mut sum = String::from("1.0");
                for divisor in 1..=ELEMENTARY_EXP_TERMS {
                    let part = fx.op(format_args!("fdiv double {remainder}, 0x{:016X}", (divisor as f64).to_bits()));
                    term = fx.op(format_args!("fmul double {term}, {part}"));
                    sum = fx.op(format_args!("fadd double {sum}, {term}"));
                }
                let biased = fx.op(format_args!("add i32 {exponent}, {ELEMENTARY_F64_BIAS}"));
                let biased = fx.op(format_args!("zext i32 {biased} to i64"));
                let bits = fx.op(format_args!("shl i64 {biased}, {ELEMENTARY_F64_SHIFT}"));
                let power = fx.op(format_args!("bitcast i64 {bits} to double"));
                let answer = fx.op(format_args!("fmul double {sum}, {power}"));
                let answer = fx.op(format_args!("select i1 {high}, double 0x7FF0000000000000, double {answer}"));
                let answer = fx.op(format_args!("select i1 {low}, double 0.0, double {answer}"));
                let answer = fx.op(format_args!("select i1 {nan}, double {input}, double {answer}"));
                let answer = fx.op(format_args!("fptrunc double {answer} to float"));
                let answer = Self::from_float(fx, &answer, "float");
                Self::write_slot(fx, step, 0, &answer)?;
                Ok(Some(false))
            }
            Opcode::F32FromF64 => {
                let held = Self::read_slot(fx, step, 1)?;
                let (_, value) = Self::as_float(fx, &held, Width::Whole);
                let narrow = fx.op(format_args!("fptrunc double {value} to float"));
                let answer = Self::from_float(fx, &narrow, "float");
                Self::write_slot(fx, step, 0, &answer)?;
                Ok(Some(false))
            }
            Opcode::F64FromF32 => {
                let held = Self::read_slot(fx, step, 1)?;
                let (_, value) = Self::as_float(fx, &held, Width::Low);
                let wide = fx.op(format_args!("fpext float {value} to double"));
                let answer = Self::from_float(fx, &wide, "double");
                Self::write_slot(fx, step, 0, &answer)?;
                Ok(Some(false))
            }
            Opcode::BitcastIntFromFloat32 | Opcode::BitcastFloatFromInt32 => {
                let held = Self::read_slot(fx, step, 1)?;
                let answer = fx.op(format_args!("and i64 {held}, 4294967295"));
                Self::write_slot(fx, step, 0, &answer)?;
                Ok(Some(false))
            }
            Opcode::BitcastIntFromFloat64 | Opcode::BitcastFloatFromInt64 => {
                let held = Self::read_slot(fx, step, 1)?;
                Self::write_slot(fx, step, 0, &held)?;
                Ok(Some(false))
            }
            Opcode::Fneg32 | Opcode::Fabs32 | Opcode::Fneg64 | Opcode::Fabs64 => {
                let held = Self::read_slot(fx, step, 1)?;
                let answer = match opcode {
                    Opcode::Fneg32 => {
                        let low = fx.op(format_args!("and i64 {held}, 4294967295"));
                        fx.op(format_args!("xor i64 {low}, 2147483648"))
                    }
                    Opcode::Fabs32 => fx.op(format_args!("and i64 {held}, 2147483647")),
                    Opcode::Fneg64 => fx.op(format_args!("xor i64 {held}, -9223372036854775808")),
                    _ => fx.op(format_args!("and i64 {held}, 9223372036854775807")),
                };
                Self::write_slot(fx, step, 0, &answer)?;
                Ok(Some(false))
            }
            Opcode::FCopySign32 | Opcode::FCopySign64 => {
                let left = Self::read_slot(fx, step, 1)?;
                let right = Self::read_slot(fx, step, 2)?;
                let (magnitude_mask, sign_mask) = if opcode == Opcode::FCopySign32 {
                    ("2147483647", "2147483648")
                } else {
                    ("9223372036854775807", "-9223372036854775808")
                };
                let magnitude = fx.op(format_args!("and i64 {left}, {magnitude_mask}"));
                let sign = fx.op(format_args!("and i64 {right}, {sign_mask}"));
                let answer = fx.op(format_args!("or i64 {magnitude}, {sign}"));
                Self::write_slot(fx, step, 0, &answer)?;
                Ok(Some(false))
            }
            Opcode::Fadd32
            | Opcode::Fsub32
            | Opcode::Fmul32
            | Opcode::Fdiv32
            | Opcode::Fadd64
            | Opcode::Fsub64
            | Opcode::Fmul64
            | Opcode::Fdiv64 => {
                let narrow = matches!(
                    opcode,
                    Opcode::Fadd32 | Opcode::Fsub32 | Opcode::Fmul32 | Opcode::Fdiv32
                );
                let width = if narrow { Width::Low } else { Width::Whole };
                let name = match opcode {
                    Opcode::Fadd32 | Opcode::Fadd64 => "fadd",
                    Opcode::Fsub32 | Opcode::Fsub64 => "fsub",
                    Opcode::Fmul32 | Opcode::Fmul64 => "fmul",
                    _ => "fdiv",
                };
                let left = Self::read_slot(fx, step, 1)?;
                let right = Self::read_slot(fx, step, 2)?;
                let (float, a) = Self::as_float(fx, &left, width);
                let (_, b) = Self::as_float(fx, &right, width);
                let result = fx.op(format_args!("{name} {float} {a}, {b}"));
                let answer = Self::from_float(fx, &result, float);
                Self::write_slot(fx, step, 0, &answer)?;
                Ok(Some(false))
            }
            Opcode::Feq32
            | Opcode::Fneq32
            | Opcode::Flt32
            | Opcode::Flteq32
            | Opcode::Feq64
            | Opcode::Fneq64
            | Opcode::Flt64
            | Opcode::Flteq64 => {
                let narrow = matches!(
                    opcode,
                    Opcode::Feq32 | Opcode::Fneq32 | Opcode::Flt32 | Opcode::Flteq32
                );
                let width = if narrow { Width::Low } else { Width::Whole };
                let predicate = match opcode {
                    Opcode::Feq32 | Opcode::Feq64 => "oeq",
                    Opcode::Fneq32 | Opcode::Fneq64 => "une",
                    Opcode::Flt32 | Opcode::Flt64 => "olt",
                    _ => "ole",
                };
                let left = Self::read_slot(fx, step, 1)?;
                let right = Self::read_slot(fx, step, 2)?;
                let (float, a) = Self::as_float(fx, &left, width);
                let (_, b) = Self::as_float(fx, &right, width);
                let truth = fx.op(format_args!("fcmp {predicate} {float} {a}, {b}"));
                let answer = fx.op(format_args!("zext i1 {truth} to i64"));
                Self::write_slot(fx, step, 0, &answer)?;
                Ok(Some(false))
            }
            Opcode::FSelect32 | Opcode::FSelect64 => {
                let Some(gauge) = ::polyasm_format::width::condition(opcode) else {
                    return Ok(None);
                };
                let condition = Self::read_slot(fx, step, 1)?;
                let when_true = Self::read_slot(fx, step, 2)?;
                let when_false = Self::read_slot(fx, step, 3)?;
                let truth = Self::truth(fx, &condition, gauge);
                let chosen = fx.op(format_args!(
                    "select i1 {truth}, i64 {when_true}, i64 {when_false}"
                ));
                let answer = if opcode == Opcode::FSelect32 {
                    fx.op(format_args!("and i64 {chosen}, 4294967295"))
                } else {
                    chosen
                };
                Self::write_slot(fx, step, 0, &answer)?;
                Ok(Some(false))
            }
            _ => Ok(None),
        }
    }

    /// 범위 검사 경계 (배타적), double 로.
    fn bounds(bits: u32, signed: bool) -> (f64, f64) {
        match (bits, signed) {
            (16, true) => (-32769.0, 32768.0),
            (16, false) => (-1.0, 65536.0),
            (32, true) => (-2_147_483_649.0, 2_147_483_648.0),
            (32, false) => (-1.0, 4_294_967_296.0),
            (_, true) => (-9_223_372_036_854_775_808.0, 9_223_372_036_854_775_808.0),
            (_, false) => (-1.0, 18_446_744_073_709_551_616.0),
        }
    }

    /// 레지스터 비트를 float 또는 double 값으로 읽는다.
    fn as_float(fx: &mut Fx<'_>, held: &str, width: Width) -> (&'static str, String) {
        if matches!(width, Width::Whole) {
            ("double", fx.op(format_args!("bitcast i64 {held} to double")))
        } else {
            let low = fx.op(format_args!("trunc i64 {held} to i32"));
            ("float", fx.op(format_args!("bitcast i32 {low} to float")))
        }
    }

    /// float 또는 double 값을 레지스터 비트로 되돌린다.
    fn from_float(fx: &mut Fx<'_>, value: &str, float: &str) -> String {
        if float == "double" {
            fx.op(format_args!("bitcast double {value} to i64"))
        } else {
            let bits = fx.op(format_args!("bitcast float {value} to i32"));
            fx.op(format_args!("zext i32 {bits} to i64"))
        }
    }

    /// 조건 폭에서 0 이 아닌지.
    fn truth(fx: &mut Fx<'_>, condition: &str, width: Width) -> String {
        match width {
            Width::Whole => fx.op(format_args!("icmp ne i64 {condition}, 0")),
            Width::Low => {
                let low = fx.op(format_args!("trunc i64 {condition} to i32"));
                fx.op(format_args!("icmp ne i32 {low}, 0"))
            }
            Width::Sixteen => {
                let low = fx.op(format_args!("trunc i64 {condition} to i16"));
                fx.op(format_args!("icmp ne i16 {low}, 0"))
            }
        }
    }

    /// 폭으로 좁히고 0 으로 넓힌다.
    fn narrowed(fx: &mut Fx<'_>, value: &str, width: Width) -> String {
        match width {
            Width::Whole => value.to_string(),
            Width::Low => fx.op(format_args!("and i64 {value}, 4294967295")),
            Width::Sixteen => fx.op(format_args!("and i64 {value}, 65535")),
        }
    }

    fn joined(fx: &mut Fx<'_>, low: &str, high: &str) -> String {
        let a = fx.op(format_args!("zext i64 {low} to i128"));
        let b = fx.op(format_args!("zext i64 {high} to i128"));
        let shifted = fx.op(format_args!("shl i128 {b}, 64"));
        fx.op(format_args!("or i128 {a}, {shifted}"))
    }

    fn halves(fx: &mut Fx<'_>, step: &Step, value: &str) -> Result<()> {
        let low = fx.op(format_args!("trunc i128 {value} to i64"));
        let shifted = fx.op(format_args!("lshr i128 {value}, 64"));
        let high = fx.op(format_args!("trunc i128 {shifted} to i64"));
        fx.wx(Self::register(step, 0)?, &low);
        fx.wx(Self::register(step, 1)?, &high);
        Ok(())
    }

    /// 호출 한 개. `pc` 는 간접 호출의 대상 카운터다.
    fn call(&self, fx: &mut Fx<'_>, callee: Callee, pc: Option<String>) {
        // A call of a heap release entry returns the allocation at x0 to the
        // guest allocator: the gate drops the device bytes held for it. The
        // pointer names the allocation; an optimizer keeps only the
        // arguments the release body reads, so the gate passes the pointer.
        if let Callee::Body(index) = callee
            && !fx.recording
            && self.offloads.first().is_some_and(|binding| binding.host_access_entry != 0)
            && self.releases_heap(index)
        {
            let address = fx.rx(0);
            let pointer = Self::pointer(fx, &address, self.image.width.bytes() as u8, false, 0);
            self.observe_guest_range(fx, &pointer, "1", Gate::Released);
        }
        // A resident entry answers the call, or declines it and the site
        // enters the callee as an ordinary call: both paths join below, and
        // the flow analysis reads the site as the ordinary call it may be.
        let mut joined = None;
        if let Callee::Body(index) = callee
            && !fx.recording
            && let Some(at) = self.offloads.iter().position(|binding|
                (binding.caller_record, binding.call_pc) == fx.site
                    && binding.callee_record == self.image.bodies.bodies()[index].record)
        {
            let binding = &self.offloads[at];
            let linear = binding.linear.then(|| fx.rx(STACK_REGISTER));
            let status = match &linear {
                // Linear protocol: every argument register the callee reads,
                // and the guest stack pointer its frames grow below.
                Some(stack) => {
                    fx.host_file = true;
                    let live_in = fx.plan.live_in.get(index).copied().unwrap_or(0) | 1;
                    for slot in bits(live_in).filter(|&bit| usize::from(bit) < self.host_call_width.min(32)) {
                        let value = fx.rx(slot);
                        let at = fx.op(format_args!("getelementptr inbounds [{} x i64], ptr %hf, i64 0, i64 {slot}",
                            self.host_call_width));
                        fx.line(format_args!("  store i64 {value}, ptr {at}, align 8"));
                    }
                    let entry = self.slot(fx, at, 0);
                    let context = self.slot(fx, at, 1);
                    fx.op(format_args!("call i64 {entry}(ptr %hf, ptr %m, ptr {context}, i64 {stack})"))
                }
                None => {
                    let argument = fx.rx(0);
                    fx.host_file = true;
                    fx.line(format_args!("  store i64 {argument}, ptr %hf, align 8"));
                    let entry = self.slot(fx, at, 0);
                    let context = self.slot(fx, at, 1);
                    fx.op(format_args!("call i64 {entry}(ptr %hf, ptr %m, ptr {context})"))
                }
            };
            let declined = fx.op(format_args!("icmp eq i64 {status}, {}",
                ::polytime_machine_host::library::OFFLOAD_DECLINED));
            let (source, resident, join) = (fx.split(), fx.split(), fx.split());
            fx.line(format_args!("  br i1 {declined}, label %{source}, label %{resident}"));
            fx.line(format_args!("{resident}:"));
            fx.label = resident;
            let failed = fx.op(format_args!("icmp ne i64 {status}, {}", self.returned));
            let status = fx.op(format_args!("trunc i64 {status} to i32"));
            fx.kind(6);
            fx.trap_if(&failed, if self.sharp { "1" } else { &status });
            let answer = fx.op(format_args!("load i64, ptr %hf, align 8"));
            fx.wx(0, &answer);
            fx.line(format_args!("  br label %{join}"));
            fx.line(format_args!("{source}:"));
            fx.label = source;
            joined = Some(join);
        }
        // An indirect site whose target names a bound callee's entry enters
        // the resident entry of that binding; a declined call and every other
        // target take the ordinary dispatch.
        if let Callee::Dispatch = callee
            && !fx.recording
            && let Some(target) = &pc
        {
            let bound = self.offloads.iter().enumerate().filter(|(_, binding)|
                (binding.caller_record, binding.call_pc) == fx.site).filter_map(|(at, binding)|
                self.image.bodies.bodies().iter().position(|body| body.record == binding.callee_record)
                    .map(|index| (at, index, self.image.bodies.bodies()[index].pc))).collect::<Vec<_>>();
            if !bound.is_empty() {
                let join = fx.split();
                for (at, index, entry_pc) in bound {
                    let hit = fx.op(format_args!("icmp eq i32 {target}, {}", entry_pc as i32));
                    let (enter, next) = (fx.split(), fx.split());
                    fx.line(format_args!("  br i1 {hit}, label %{enter}, label %{next}"));
                    fx.line(format_args!("{enter}:"));
                    fx.label = enter;
                    fx.host_file = true;
                    let entry = self.slot(fx, at, 0);
                    let context = self.slot(fx, at, 1);
                    let status = if self.offloads[at].linear {
                        // Linear protocol: every argument register the
                        // callee reads, and the guest stack pointer.
                        let stack = fx.rx(STACK_REGISTER);
                        let live_in = fx.plan.live_in.get(index).copied().unwrap_or(0) | 1;
                        for slot in bits(live_in).filter(|&bit| usize::from(bit) < self.host_call_width.min(32)) {
                            let value = fx.rx(slot);
                            let place = fx.op(format_args!("getelementptr inbounds [{} x i64], ptr %hf, i64 0, i64 {slot}",
                                self.host_call_width));
                            fx.line(format_args!("  store i64 {value}, ptr {place}, align 8"));
                        }
                        fx.op(format_args!("call i64 {entry}(ptr %hf, ptr %m, ptr {context}, i64 {stack})"))
                    } else {
                        let argument = fx.rx(0);
                        fx.line(format_args!("  store i64 {argument}, ptr %hf, align 8"));
                        fx.op(format_args!("call i64 {entry}(ptr %hf, ptr %m, ptr {context})"))
                    };
                    let declined = fx.op(format_args!("icmp eq i64 {status}, {}",
                        ::polytime_machine_host::library::OFFLOAD_DECLINED));
                    let resident = fx.split();
                    fx.line(format_args!("  br i1 {declined}, label %{next}, label %{resident}"));
                    fx.line(format_args!("{resident}:"));
                    fx.label = resident;
                    let failed = fx.op(format_args!("icmp ne i64 {status}, {}", self.returned));
                    let status = fx.op(format_args!("trunc i64 {status} to i32"));
                    fx.kind(6);
                    fx.trap_if(&failed, if self.sharp { "1" } else { &status });
                    let answer = fx.op(format_args!("load i64, ptr %hf, align 8"));
                    fx.wx(0, &answer);
                    fx.line(format_args!("  br label %{join}"));
                    fx.line(format_args!("{next}:"));
                    fx.label = next;
                }
                self.ordinary_call(fx, callee, pc);
                fx.line(format_args!("  br label %{join}"));
                fx.line(format_args!("{join}:"));
                fx.label = join;
                return;
            }
        }
        self.ordinary_call(fx, callee, pc);
        if let Some(join) = joined {
            fx.line(format_args!("  br label %{join}"));
            fx.line(format_args!("{join}:"));
            fx.label = join;
        }
    }

    fn ordinary_call(&self, fx: &mut Fx<'_>, callee: Callee, pc: Option<String>) {
        if fx.recording {
            fx.events.push(Event::Call(callee));
            return;
        }
        let plan = fx.plan;
        let special = fx.frame.and_then(|frame| frame.calls.get(&fx.step)).copied();
        let (symbol, live_in, answers) = match callee {
            Callee::Refused => {
                fx.kind(6);
                fx.to_trap("1");
                let next = fx.split();
                fx.line(format_args!("{next}:"));
                fx.label = next;
                return;
            }
            Callee::Body(index) => (
                match special {
                    Some(special) => instance_symbol(self.image, special.instance),
                    None => record_symbol(self.image, index),
                },
                plan.live_in.get(index).copied().unwrap_or(0),
                plan.used_answers.get(index).copied().unwrap_or(0),
            ),
            Callee::Dispatch => {
                let answers = plan
                    .site_answers
                    .get(&(fx.own, fx.step))
                    .copied()
                    .unwrap_or(plan.dispatch_answers);
                (format!("@polytime.dispatch.{answers:x}"), plan.dispatch_in, answers)
            }
        };
        let answer = answer_type(answers, self.sharp);
        let stack = fx.rx(STACK_REGISTER);
        let mut arguments = String::new();
        if let Some(pc) = &pc {
            let _ = write!(arguments, "i32 {pc}, ");
        }
        let _ = write!(arguments, "ptr %m, i64 {stack}");
        if let (Callee::Body(_), Some(special)) = (callee, special) {
            if special.own {
                match fx.zone(0) {
                    Some(region) => {
                        let _ = write!(arguments, ", ptr %frame.{region}, i64 %fb.{region}");
                    }
                    None => arguments.push_str(", ptr %frame, i64 %fb"),
                }
            } else {
                arguments.push_str(", ptr %cf, i64 %cb");
            }
        }
        for bit in bits(live_in) {
            let value = fx.read_bit(bit);
            let _ = write!(arguments, ", i64 {value}");
        }
        if self.sharp && answers == 0 {
            fx.line(format_args!("  call fastcc void {symbol}({arguments})"));
            return;
        }
        let result = fx.op(format_args!("call fastcc {answer} {symbol}({arguments})"));
        if !self.sharp {
            let status = fx.op(format_args!("extractvalue {answer} {result}, 0"));
            let failed = fx.op(format_args!("icmp ne i32 {status}, 0"));
            fx.trap_if(&failed, &status);
        }
        for (at, bit) in bits(answers).enumerate() {
            if (1_u64 << bit) & ANSWER_MASK == 0 {
                continue;
            }
            let value = match answer_part(answers, self.sharp, &result, at) {
                Some(part) => fx.op(format_args!("{part}")),
                None => result.clone(),
            };
            fx.write_bit(bit, &value);
        }
    }

    fn refuse(&self, body: &Body, step: &Step) -> Result<bool> {
        bail!(
            Unsupported,
            "the LLVM lane refuses the step spelled {:?} (record {}, pc {})",
            step.opcode,
            body.record,
            step.pc
        )
    }
}
