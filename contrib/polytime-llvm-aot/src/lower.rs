//! 레코드 한 개를 LLVM IR 함수 한 개로 옮긴다.
//!
//! 게스트 레지스터는 함수 머리의 `alloca` 이고 LLVM 의 mem2reg 가 SSA 로
//! 올린다. 게스트 메모리 접근은 선형 메모리 기준 포인터 `%m` 에서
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
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    flow::{ANSWER_MASK, Callee, Control, Event, Flow, Plan, STACK_REGISTER},
    frame::{Canon, FramePlan, Instance, Redirect},
    image::Image,
};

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
    /// 같은 레지스터 즉치 걸음에서 그림자를 잇는지.
    chain: bool,
    /// 그림자 레지스터 `%y{r}` 를 두는 정수 레지스터 집합.
    ///
    /// 그림자 값 `W` 는 언제나 `W mod 2^32 = x_r` 이다. 32 비트 덧셈은 두
    /// 피연산자를 0 으로 넓힌 64 비트 합(`< 2^33`)을 그림자에 두고, 같은
    /// 레지스터 작은 즉치 걸음은 그림자에 즉치를 더해 잇는다 ([`STEP_LIMIT`]).
    /// 그 밖의 쓰기는 `zext32(x_r)` 를 둔다. 4 바이트 주소 접근은 `zext32(x_r)`
    /// 대신 `W` 를 쓴다. 덧셈이 32 비트 안에 머물면 두 값은 같은 주소이고,
    /// 32 비트를 넘으면 `W` 는 `2^32` 이상이라 창 위 보호 구역에 닿아 그 접근이
    /// 멈춘다.
    shadowed: u64,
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
            chain: false,
            shadowed: 0,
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

    /// 프레임 안 고정 위치의 포인터.
    fn frame_at(&mut self, at: i64) -> String {
        let low = self.frame.map_or(0, |frame| frame.low);
        self.op(format_args!(
            "getelementptr inbounds i8, ptr %frame, i64 {}",
            at - low
        ))
    }

    /// 게스트 주소 값 하나를 프레임 포인터로 바꾼다.
    fn frame_dynamic(&mut self, address: &str) -> String {
        let low = self.frame.map_or(0, |frame| frame.low);
        let relative = self.op(format_args!("sub i64 {address}, %sp"));
        let at = self.op(format_args!("getelementptr inbounds i8, ptr %frame, i64 {relative}"));
        self.op(format_args!("getelementptr inbounds i8, ptr {at}, i64 {}", -low))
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

    /// 게스트 주소 값 하나를 행선지에 맞는 host 포인터로 바꾼다.
    fn mapped(&mut self, redirect: Redirect, address: &str) -> String {
        match redirect {
            Redirect::Outer => self.outer_dynamic(address),
            Redirect::OuterAt(from, at) => self.outer_at(from, at),
            Redirect::Dynamic | Redirect::Direct(_) => self.frame_dynamic(address),
            Redirect::Guest => {
                self.op(format_args!("getelementptr i8, ptr %m, i64 {address}"))
            }
        }
    }

    /// 대량 메모리 연산 주소 하나의 포인터.
    fn memory_pointer(&mut self, index: u32, slot: usize, address: &str) -> String {
        let redirect = self.redirect(index, slot);
        self.mapped(redirect, address)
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
        self.used |= 1_u64 << register;
        self.line(format_args!("  store i64 {value}, ptr %x{register}"));
        if self.shadowed & (1_u64 << register) != 0 {
            let low = self.op(format_args!("and i64 {value}, 4294967295"));
            self.line(format_args!("  store i64 {low}, ptr %y{register}"));
        }
    }

    /// 레지스터와 그 그림자를 함께 쓴다. `wide` 는 `wide mod 2^32 = value mod
    /// 2^32` 이고 `2^33` 보다 작은 값이다.
    fn wx_wide(&mut self, register: u8, value: &str, wide: &str) {
        if self.recording {
            self.events.push(Event::Write(register));
        }
        self.used |= 1_u64 << register;
        self.line(format_args!("  store i64 {value}, ptr %x{register}"));
        if self.shadowed & (1_u64 << register) != 0 {
            self.line(format_args!("  store i64 {wide}, ptr %y{register}"));
        }
    }

    /// 그림자를 가진 레지스터면 그림자 값을 읽는다.
    fn ry(&mut self, register: u8) -> Option<String> {
        if self.recording || self.shadowed & (1_u64 << register) == 0 {
            return None;
        }
        Some(self.op(format_args!("load i64, ptr %y{register}")))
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
        let bank = self.op(format_args!("call ptr @llvm.threadlocal.address.p0(ptr @polytime.vectors)"));
        self.op(format_args!("getelementptr [32 x i128], ptr {bank}, i64 0, i64 {register}"))
    }

    fn rv(&mut self, register: u8) -> String {
        let pointer = self.vector_pointer(register);
        self.op(format_args!("load <16 x i8>, ptr {pointer}, align 16"))
    }

    fn wv(&mut self, register: u8, value: &str) {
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
        let name = format!("@.stop.{record}.{:x}.{pc}.{}", self.outer, self.splits);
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

/// 그림자를 잇는 즉치 걸음의 상한 (배타적).
///
/// 이어진 그림자 `W` 와 레지스터 `x` 의 차이는 `x` 가 `2^32` 를 넘어 감긴 횟수
/// `k` 의 `2^32` 배다. 이어진 그림자는 그 레지스터를 기준으로 하는 접근에만
/// 쓰이고(다른 레지스터와의 덧셈은 언제나 `zext32` 끼리 더한다), `k >= 1` 인
/// `W` 에 변위를 더한 주소는 창 위 보호 구역 (`[창 끝, 2^36)`,
/// polytime-machine-host 의 `GUARDED_SPAN`)에 닿아 멈춘다. `W` 가 `2^36 - 2^31`
/// 을 넘으려면 `x` 가 첫 감김 뒤 그 레지스터로 닿는 접근 하나를 만나기 전에
/// 주소 공간을 열네 바퀴 더 돌아야 하고, 걸음이 `2^16` 보다 작으므로 그런 걸음은
/// `14 * 2^16` 번을 넘는다. 그 밖의 모든 실행에서 결과는 32 비트로 감긴 주소의 결과와 같거나,
/// 감긴 첫 접근에서 멈춘다.
const STEP_LIMIT: u64 = 1 << 16;

/// 레지스터 집합의 비트를 오름차순으로 돌려준다.
pub(crate) fn bits(mask: u64) -> impl Iterator<Item = u8> {
    (0_u8..64).filter(move |bit| mask & (1_u64 << bit) != 0)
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
enum Compare {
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
const fn branch_compare(opcode: Opcode) -> Option<Compare> {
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
fn branch_immediate(step: &Step) -> i64 {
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
}

/// 몸체 하나를 옮긴 결과.
pub(crate) struct Lowered {
    pub(crate) text: String,
    pub(crate) events: Vec<Event>,
    pub(crate) offsets: Vec<u32>,
}

impl Lowering<'_> {
    /// 한 단계로 가는 가지의 이름.
    ///
    /// 옮긴 프레임을 가진 함수가 트랩으로만 끝나는 블록으로 들어가면, 들어가기
    /// 전에 `alloca` 의 바이트를 게스트 스택의 제자리에 적는 곁 블록을 거친다.
    fn edge(&self, fx: &mut Fx<'_>, flow: &Flow, target: u32) -> String {
        let doomed = flow
            .block_of
            .get(target as usize)
            .and_then(|block| flow.doomed.get(*block as usize))
            .copied()
            .unwrap_or(false);
        let frame = fx.frame.filter(|frame| frame.promoted);
        match frame {
            Some(frame) if doomed && !fx.doomed && !fx.recording => {
                let name = fx.split();
                let pointer = fx.fresh();
                let _ = writeln!(
                    fx.side,
                    "{name}:\n  {pointer} = getelementptr i8, ptr %m, i64 %fb\n  call void @llvm.memcpy.p0.p0.i64(ptr align 1 {pointer}, ptr align 16 %frame, i64 {}, i1 false)\n  br label %s{target}",
                    -frame.low
                );
                name
            }
            _ => format!("s{target}"),
        }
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
        fx.outer = instance.outer;
        if self.tuning.wide && !recording {
            fx.shadowed = Self::shadow_set(steps);
            fx.chain = self.tuning.chain;
        }
        if self.sharp {
            fx.sharp = Some(1);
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
            fx.site = (body.record, step.pc);
            fx.step = index as u32;
            if self.annotate {
                let regs: Vec<u8> = step.regs.iter().flatten().map(|register| register.number()).collect();
                fx.line(format_args!(
                    "; {index} pc {} {:?} {regs:?} imm {} aux {} address {}",
                    step.pc, step.opcode, step.immediate, step.aux, step.address
                ));
            }
            let control =
                flow.control.get(index).cloned().unwrap_or(Control::Next);
            let closed = self.step(&mut fx, body, index as u32, step, &control)?;
            if let Some((register, canon)) = fx
                .frame
                .and_then(|frame| frame.values.get(&(index as u32)))
                .copied()
            {
                let value = match canon {
                    Canon::Frame(at) => fx.op(format_args!("add i64 %sp, {at}")),
                    Canon::Outer(from, at) => fx.op(format_args!("add i64 %p{from}, {at}")),
                };
                fx.wx(register, &value);
            }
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
            });
        }
        let text = self.assemble(instance, body, plan, fx);
        Ok(Lowered {
            text,
            events: Vec::new(),
            offsets: Vec::new(),
        })
    }

    /// 그림자를 둘 정수 레지스터 집합.
    ///
    /// 4 바이트 주소로 선형 메모리에 닿는 접근의 기준 레지스터에서 시작해,
    /// 그 레지스터에 값을 옮기는 `Xmov`, `Zext32` 의 원본을 더한다.
    fn shadow_set(steps: &[Step]) -> u64 {
        let mut set = 0_u64;
        for step in steps {
            if let Some(access) = step.opcode.access()
                && access.address_bytes == 4
                && matches!(access.family, AddressFamily::Offset | AddressFamily::Zero)
                && let Some(Some(base)) = step.regs.get(1)
                && base.number() < 32
            {
                set |= 1_u64 << base.number();
            }
        }
        loop {
            let before = set;
            for step in steps {
                if matches!(step.opcode, Opcode::Xmov | Opcode::Zext32)
                    && let (Some(Some(to)), Some(Some(from))) = (step.regs.first(), step.regs.get(1))
                    && to.number() < 32
                    && from.number() < 32
                    && set & (1_u64 << to.number()) != 0
                {
                    set |= 1_u64 << from.number();
                }
            }
            if set == before {
                return set & !(1_u64 << STACK_REGISTER);
            }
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
        for bit in bits(fx.shadowed) {
            let _ = writeln!(out, "  %y{bit} = alloca i64, align 8");
        }
        if fx.host_file {
            let _ = writeln!(
                out,
                "  %hf = alloca [{} x i64], align 8",
                self.host_call_width
            );
        }
        if let Some(frame) = fx.frame.filter(|frame| frame.promoted) {
            let size = -frame.low;
            let _ = writeln!(out, "  %frame = alloca [{size} x i8], align 16");
            if self.tuning.zero {
                let _ = writeln!(
                    out,
                    "  call void @llvm.memset.p0.i64(ptr align 16 %frame, i8 0, i64 {size}, i1 false)"
                );
            }
            let _ = writeln!(out, "  %fb = add i64 %sp, {}", frame.low);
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
        for bit in bits(fx.shadowed) {
            if live_in & (1_u64 << bit) != 0 {
                let _ = writeln!(
                    out,
                    "  %y{bit}.in = and i64 %p{bit}, 4294967295\n  store i64 %y{bit}.in, ptr %y{bit}"
                );
            } else {
                let _ = writeln!(out, "  store i64 0, ptr %y{bit}");
            }
        }
        let _ = writeln!(out, "  br label %s0");
        out.push_str(&fx.text);
        out.push_str(&fx.side);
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

    /// 32 비트 게스트 주소를 host 포인터로 만든다.
    fn pointer(
        fx: &mut Fx<'_>,
        base: &str,
        address_bytes: u8,
        displacement: i64,
    ) -> String {
        let offset = if address_bytes == 4 {
            let low = fx.op(format_args!("trunc i64 {base} to i32"));
            fx.op(format_args!("zext i32 {low} to i64"))
        } else {
            base.to_string()
        };
        let at = fx.op(format_args!("getelementptr inbounds i8, ptr %m, i64 {offset}"));
        if displacement == 0 {
            at
        } else {
            fx.op(format_args!(
                "getelementptr inbounds i8, ptr {at}, i64 {displacement}"
            ))
        }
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
                    let pointer = fx.mapped(fx.redirect(index, 0), &address);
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
                    fx.mapped(redirect, &address)
                } else {
                    Self::pointer(fx, &sum, 8, step.immediate)
                }
            } else if matches!(redirect, Redirect::Dynamic | Redirect::Outer) {
                let wide = if access.address_bytes == 4 {
                    let low = fx.op(format_args!("trunc i64 {base} to i32"));
                    fx.op(format_args!("zext i32 {low} to i64"))
                } else {
                    base
                };
                let address = fx.op(format_args!("add i64 {wide}, {}", step.immediate));
                fx.mapped(redirect, &address)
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
                let wide = if access.address_bytes == 4 {
                    fx.ry(Self::register(step, 1)?)
                } else {
                    None
                };
                match wide {
                    Some(wide) => Self::pointer(fx, &wide, 8, step.immediate),
                    None => Self::pointer(fx, &base, access.address_bytes, step.immediate),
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
                let answers = fx.plan.used_answers.get(fx.own).copied().unwrap_or(0);
                let mut values = Vec::new();
                for bit in bits(answers) {
                    values.push(fx.read_bit(bit));
                }
                let name = fx.fresh();
                let mut text = String::new();
                answer_return(&mut text, answers, self.sharp, &values, &name);
                fx.line(format_args!("{}", text.trim_end()));
                Ok(true)
            }
            Opcode::Trap => {
                fx.kind(1);
                fx.to_trap("1");
                Ok(true)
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
                fx.host_file = true;
                for slot in 0..arity {
                    let value = fx.rx(slot as u8);
                    let at = fx.op(format_args!(
                        "getelementptr inbounds [{} x i64], ptr %hf, i64 0, i64 {slot}",
                        self.host_call_width
                    ));
                    fx.line(format_args!("  store i64 {value}, ptr {at}, align 8"));
                }
                let symbol = quoted(&format!(
                    "wasm-direct::polytime::host-call::{named}"
                ));
                let _ = fx.op(format_args!("call i64 {symbol}(ptr %hf, ptr %m)"));
                let answer = fx.op(format_args!("load i64, ptr %hf, align 8"));
                fx.wx(0, &answer);
                Ok(false)
            }
            Opcode::RuntimeWorkRead => {
                let symbol = quoted("wasm-direct::runtime::current::id");
                let id = fx.op(format_args!("call i32 {symbol}()"));
                let wide = fx.op(format_args!("zext i32 {id} to i64"));
                fx.wx(Self::register(step, 0)?, &wide);
                Ok(false)
            }
            Opcode::RuntimeWorkAbort | Opcode::RuntimeWorkWake => {
                let value = fx.rx(Self::register(step, 0)?);
                let low = fx.op(format_args!("trunc i64 {value} to i32"));
                let symbol = quoted(if opcode == Opcode::RuntimeWorkAbort {
                    "wasm-direct::runtime::abort"
                } else {
                    "wasm-direct::runtime::wake"
                });
                fx.line(format_args!("  call void {symbol}(i32 {low})"));
                Ok(false)
            }
            Opcode::RuntimeWorkWakeCurrent => {
                let symbol = quoted("wasm-direct::runtime::current::wake");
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
            Opcode::Xmov => {
                let from = Self::register(step, 1)?;
                let value = fx.rx(from);
                let to = Self::register(step, 0)?;
                let wide = if fx.shadowed & (1_u64 << to) != 0 { fx.ry(from) } else { None };
                match wide {
                    Some(wide) => fx.wx_wide(to, &value, &wide),
                    None => fx.wx(to, &value),
                }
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
                let intrinsic = if opcode == Opcode::MemoryCopy {
                    "llvm.memcpy.p0.p0.i64"
                } else {
                    "llvm.memmove.p0.p0.i64"
                };
                fx.line(format_args!(
                    "  call void @{intrinsic}(ptr align 1 {to}, ptr align 1 {from}, i64 {count}, i1 false)"
                ));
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
                let byte = fx.op(format_args!("trunc i64 {fill} to i8"));
                fx.line(format_args!(
                    "  call void @llvm.memset.p0.i64(ptr align 1 {to}, i8 {byte}, i64 {count}, i1 false)"
                ));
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
        if let Some(answered) = Self::widened(fx, step)? {
            return Ok(answered);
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
            let result = match operation {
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
            fx.wx(Self::register(step, 0)?, &answer);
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
        let source = fx.rx(Self::register(step, 1)?);
        let answer = if kind == "and64" {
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
        fx.wx(Self::register(step, 0)?, &answer);
        Ok(false)
    }

    /// 그림자를 가진 레지스터에 쓰는 32 비트 덧셈과 `Zext32`. 다른 단계면 `None`.
    ///
    /// 레지스터 값은 언제나 32 비트로 감긴 합이다. 그림자는 두 피연산자를 0 으로
    /// 넓힌 64 비트 합이다. 즉치 덧셈은 즉치가 `2^31` 보다 작을 때만 그림자를
    /// 넓힌다: 그보다 큰 즉치는 뺄셈을 32 비트 덧셈으로 쓴 것이므로 그림자에
    /// `zext32` 값을 둔다.
    fn widened(fx: &mut Fx<'_>, step: &Step) -> Result<Option<bool>> {
        let opcode = step.opcode;
        if fx.shadowed == 0
            || !matches!(opcode, Opcode::Xadd32 | Opcode::Xadd32U8 | Opcode::Xadd32U32 | Opcode::Zext32)
        {
            return Ok(None);
        }
        let to = Self::register(step, 0)?;
        if fx.shadowed & (1_u64 << to) == 0 {
            return Ok(None);
        }
        let from = Self::register(step, 1)?;
        let left = fx.rx(from);
        if opcode == Opcode::Zext32 {
            let answer = fx.op(format_args!("and i64 {left}, 4294967295"));
            match fx.ry(from) {
                Some(wide) => fx.wx_wide(to, &answer, &wide),
                None => fx.wx(to, &answer),
            }
            return Ok(Some(false));
        }
        let a = fx.op(format_args!("trunc i64 {left} to i32"));
        let (right, wide_right) = match opcode.operand_layout() {
            OperandLayout::PackedRegisters | OperandLayout::ThreeRegisters => {
                let value = fx.rx(Self::register(step, 2)?);
                let narrow = fx.op(format_args!("trunc i64 {value} to i32"));
                let wide = fx.op(format_args!("and i64 {value}, 4294967295"));
                (narrow, Some(wide))
            }
            OperandLayout::TwoRegistersU8 | OperandLayout::TwoRegistersU32 | OperandLayout::TwoRegistersI8 => {
                let value = ::polytime_backend_jit::walk::immediate_of(step) & 0xffff_ffff;
                let wide = (value < 0x8000_0000).then(|| format!("{value}"));
                (constant(value, 32), wide)
            }
            _ => return Ok(None),
        };
        let sum = fx.op(format_args!("add i32 {a}, {right}"));
        let answer = fx.op(format_args!("zext i32 {sum} to i64"));
        let Some(wide_right) = wide_right else {
            fx.wx(to, &answer);
            return Ok(Some(false));
        };
        // 같은 레지스터에 작은 즉치를 더하는 걸음(`x += k`, `k < 2^16`)은 그림자에
        // 즉치를 더해 64 비트 유도 변수로 잇는다 ([`STEP_LIMIT`]).
        let chained = to == from
            && fx.chain
            && wide_right.parse::<u64>().is_ok_and(|value| value < STEP_LIMIT);
        let wide_left = match fx.ry(from).filter(|_| chained) {
            Some(shadow) => shadow,
            None => fx.op(format_args!("and i64 {left}, 4294967295")),
        };
        let wide = fx.op(format_args!("add nuw nsw i64 {wide_left}, {wide_right}"));
        fx.wx_wide(to, &answer, &wide);
        Ok(Some(false))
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
        if let Callee::Body(index) = callee
            && let Some(binding) = self.offloads.iter().find(|binding|
                (binding.caller_record, binding.call_pc) == fx.site
                    && binding.callee_record == self.image.bodies.bodies()[index].record)
        {
            let argument = fx.rx(0);
            if fx.recording { fx.wx(0, "0"); return; }
            fx.host_file = true;
            fx.line(format_args!("  store i64 {argument}, ptr %hf, align 8"));
            let entry = fx.op(format_args!("inttoptr i64 {} to ptr", binding.entry));
            let context = fx.op(format_args!("inttoptr i64 {} to ptr", binding.context));
            let status = fx.op(format_args!("call i64 {entry}(ptr %hf, ptr %m, ptr {context})"));
            let failed = fx.op(format_args!("icmp ne i64 {status}, {}", self.returned));
            let status = fx.op(format_args!("trunc i64 {status} to i32"));
            fx.kind(6);
            fx.trap_if(&failed, if self.sharp { "1" } else { &status });
            let answer = fx.op(format_args!("load i64, ptr %hf, align 8"));
            fx.wx(0, &answer);
            return;
        }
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
                arguments.push_str(", ptr %frame, i64 %fb");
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
