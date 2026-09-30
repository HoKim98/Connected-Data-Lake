//! 레코드의 스택 프레임을 게스트 메모리에서 LLVM `alloca` 로 옮긴다.
//!
//! 게스트 코드의 지역 변수는 x30 아래 게스트 스택에 산다. 그대로 두면 모든
//! 지역 변수 접근이 선형 메모리 접근이 되고, 선형 메모리에 쓰는 모든 저장과
//! 호출이 지역 변수를 덮는다고 LLVM 이 가정한다. 프레임 주소가 함수 안에만
//! 머무는 레코드라면 그 프레임의 바이트를 함수 전용 `alloca` 에
//! 두어도 같은 프로그램이다. 그러면 LLVM 이 지역 변수를 레지스터로 올린다.
//!
//! 분석은 레지스터마다 값의 종류를 따라가는 전방 자료 흐름이다.
//! - `Frame(o)`: 진입 스택 포인터에서 `o` 바이트 떨어진 자기 프레임 주소.
//! - `Inside`: 자기 프레임 안 어딘가를 가리키는 주소.
//! - `Outer`: 호출자의 프레임 안 어딘가를 가리키는 주소 (특수화 인스턴스).
//! - `Const(c)`: 알려진 상수.
//! - `Maybe`: 경로에 따라 프레임 주소일 수도 있는 값.
//! - `Loaded(r, o, w)`: 특수화 인스턴스가 인자 레지스터 `r` 의 호출자 프레임
//!   주소에서 `o` 바이트 떨어진 `w` 바이트를 읽은 값. 호출자가 자기 프레임 칸에
//!   적어 둔 프레임 주소도 이 종류로 온다. 위치를 모르는 읽기는 `LoadedAny` 다.
//! - `Top`: 프레임과 무관한 값.
//!
//! 프레임 주소가 메모리에 저장되거나, host 호출 인자나 답으로 나가거나,
//! 추적 범위 밖의 연산에 들어가면 그 프레임은 새어 나간 것이고 게스트 메모리에
//! 그대로 둔다.
//!
//! 담기 선택지([`crate::tune::Tuning::taint`])가 켜지면 예외 하나를 둔다: 프레임
//! 주소를 자기 프레임의 고정 칸에 4 또는 8 바이트로 적는 저장은 그 칸을 "담긴
//! 칸" 목록에 올리고, 새어 나감은 아래 세 조건으로 가린다. 이 저장이 안전한
//! 조건은 셋이다.
//! 1. 자기 쪽에서 담긴 칸과 겹치는 읽기와 위치를 모르는 자기 프레임 읽기는
//!    `Maybe` 를 낸다. `Maybe` 는 주소, 저장, 인자로 쓰이는 순간 두 프레임을
//!    모두 새어 나가게 한다.
//! 2. 자기 프레임을 받는 특수화 호출 대상은 담긴 칸에서 읽은 값(`Loaded`)을
//!    버리거나 비교에만 쓴다. 주소, 저장, 인자, 답, 복사 원본으로 쓰는 읽기는
//!    새어 나감이다. 그 대상이 받은 주소를 다시 넘기는 호출 대상도 같다. 호출 대상마다 새어 나가는 읽기의 위치
//!    `(레지스터, 오프셋, 폭)` 을 모으고, 넘긴 주소의 오프셋으로 옮겨 담긴 칸과
//!    겹치는지 본다.
//! 3. 담긴 값이 호출자 프레임 주소면 자기 프레임이 `alloca` 로 옮겨진다. 자기
//!    프레임이 게스트 메모리에 남으면 그 주소도 게스트 메모리에 남으므로 호출자
//!    프레임이 새어 나간 것으로 둔다.
//! 셋 중 하나라도 어기면 그 인스턴스를 담기를 끈 채로 다시 분석한다: 담긴 값의
//! 프레임은 새어 나간 것으로 돌아간다. 프레임 주소를 인자로 받는 몸체가 그 주소를 접근의 기준으로만
//! 쓰면, 호출자는 그 몸체의 특수화 인스턴스를 부른다. 특수화 인스턴스는
//! 호출자 프레임의 host 포인터와 그 포인터가 가리키는 게스트 주소를 추가
//! 인자로 받아, 받은 주소에서 나온 접근을 호출자의 `alloca` 로 보낸다.
//!
//! 진입 스택 포인터 위쪽을 읽는 레코드(호출자 프레임에 닿는 레코드)와 그
//! 레코드를 부르는 쪽은 프레임을 게스트 메모리에 둔다.

use ::std::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

use ::polyasm_format::{
    access::{AddressFamily, Direction},
    bank::Bank,
    executable::Opcode,
    frame::Frame as FrameMove,
};
use ::polytime_backend_jit::analysis::steps::Step;

use crate::{
    flow::{Callee, Event, Flow, Plan, STACK_REGISTER},
    image::Image,
    lower::bits,
};

/// 옮기는 프레임의 가장 큰 바이트 수.
const FRAME_LIMIT: i64 = 4096;

/// 레지스터 값의 종류.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Class {
    Unset,
    Top,
    Const(i64),
    Frame(i64),
    Inside,
    /// 특수화 인스턴스가 받은 인자 레지스터 값에서 알려진 거리만큼 떨어진 주소.
    OuterAt(u8, i64),
    Outer,
    Maybe,
    /// 인자 레지스터의 호출자 프레임 주소에서 (오프셋, 폭) 자리를 읽은 값.
    Loaded(u8, i64, i64),
    /// 호출자 프레임의 모르는 자리에서 읽은 값.
    LoadedAny,
}

/// 호출 자리에서 특수화 인스턴스의 인자 레지스터 하나가 받는 주소.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Passed {
    register: u8,
    /// 자기 프레임이면 [`OWN`], 받은 호출자 프레임이면 그 인자 레지스터.
    from: u8,
    /// `from` 기준 오프셋. 모르면 `None`.
    at: Option<i64>,
}

/// [`Passed::from`] 이 자기 프레임임을 나타내는 값.
const OWN: u8 = u8::MAX;

/// 호출자 프레임에서 읽은 값이 새어 나가는 자리.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Leaks {
    /// (인자 레지스터, 오프셋, 폭).
    at: BTreeSet<(u8, i64, i64)>,
    /// 자리를 모르는 새어 나감이 있는지.
    any: bool,
}

impl Leaks {
    /// 모으는 자리 수의 상한. 넘으면 자리를 모르는 것으로 둔다.
    const LIMIT: usize = 64;

    fn add(&mut self, entry: (u8, i64, i64)) -> bool {
        if self.any || self.at.contains(&entry) {
            return false;
        }
        if self.at.len() >= Self::LIMIT || entry.1.unsigned_abs() > (1 << 20) {
            self.any = true;
            return true;
        }
        self.at.insert(entry);
        true
    }
}

impl Class {
    const fn pointer(self) -> bool {
        matches!(
            self,
            Self::Frame(_) | Self::Inside | Self::OuterAt(..) | Self::Outer | Self::Maybe
        )
    }

    const fn outer(self) -> bool {
        matches!(self, Self::OuterAt(..) | Self::Outer)
    }

    const fn plain(self) -> bool {
        matches!(self, Self::Top | Self::Const(_) | Self::Unset)
    }

    const fn loaded(self) -> bool {
        matches!(self, Self::Loaded(..) | Self::LoadedAny)
    }

    fn join(self, other: Self) -> Self {
        use Class::{Const, Frame, Inside, Maybe, Top, Unset};
        match (self, other) {
            (Unset, held) | (held, Unset) => held,
            (left, right) if left == right => left,
            (Maybe, _) | (_, Maybe) => Maybe,
            (left, right) if left.loaded() && right.plain() => left,
            (left, right) if right.loaded() && left.plain() => right,
            (left, right) if left.loaded() && right.loaded() => Class::LoadedAny,
            (Const(_), Const(_)) | (Const(_), Top) | (Top, Const(_)) => Top,
            (Frame(_) | Inside, Frame(_) | Inside) => Inside,
            (Class::OuterAt(..) | Class::Outer, Class::OuterAt(..) | Class::Outer) => Class::Outer,
            _ => Maybe,
        }
    }
}

/// 레지스터 값을 진입 값에서 다시 쓰는 식.
///
/// 프레임 주소는 32 비트 연산으로 만들어져도 32 비트 안에 머무르므로, 진입
/// 스택 포인터나 받은 인자에 상수를 더한 값과 같다. 이 식으로 다시 쓰면 LLVM
/// 이 인라인 뒤에 프레임 안 거리를 상수로 접는다.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Canon {
    /// `%sp + o`.
    Frame(i64),
    /// `%p{r} + k`.
    Outer(u8, i64),
}

/// 한 접근이 가는 곳.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Redirect {
    /// 게스트 선형 메모리.
    #[default]
    Guest,
    /// 자기 프레임 안 고정 위치 (진입 스택 포인터 기준 오프셋).
    Direct(i64),
    /// 자기 프레임 안 가변 위치.
    Dynamic,
    /// 호출자 프레임 안 가변 위치.
    Outer,
    /// 받은 인자 레지스터 값에서 고정 거리만큼 떨어진 호출자 프레임 위치.
    OuterAt(u8, i64),
}

/// 몸체 하나와 호출자 프레임 주소를 받는 인자 레지스터 집합.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Instance {
    pub(crate) body: usize,
    pub(crate) outer: u64,
}

impl Instance {
    pub(crate) const fn plain(body: usize) -> Self {
        Self { body, outer: 0 }
    }
}

/// 호출 자리 하나가 부르는 특수화 인스턴스.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Special {
    pub(crate) instance: Instance,
    /// 참이면 자기 프레임을, 거짓이면 받은 호출자 프레임을 넘긴다.
    pub(crate) own: bool,
}

/// 인스턴스 하나의 프레임 계획.
#[derive(Clone, Debug, Default)]
pub(crate) struct FramePlan {
    /// 자기 프레임을 `alloca` 로 옮기는지.
    pub(crate) promoted: bool,
    /// 자기 프레임 영역의 가장 낮은 오프셋 (음수).
    pub(crate) low: i64,
    /// 단계마다 주소 피연산자 두 개의 행선지.
    pub(crate) redirects: Vec<[Redirect; 2]>,
    /// 호출 단계마다 부르는 특수화 인스턴스.
    pub(crate) calls: BTreeMap<u32, Special>,
    /// 단계마다 다시 쓰는 결과 레지스터와 그 식.
    pub(crate) values: BTreeMap<u32, (u8, Canon)>,
}

/// 인스턴스 하나를 분석한 결과.
struct Analysis {
    explain: bool,
    own_escaped: bool,
    outer_escaped: bool,
    /// 호출자 프레임에서 읽은 값이 주소, 저장, 인자, 답으로 쓰인 자리.
    leaks: Leaks,
    /// 요구 사항마다 특수화 인자 레지스터가 받는 주소.
    passed: Vec<Vec<Passed>>,
    /// 프레임 주소가 담긴 자기 프레임 칸: (오프셋, 폭, 담긴 값의 종류).
    tainted: Vec<(i64, i64, Class)>,
    /// 이 분석을 시작할 때 미리 받은 담긴 칸 수.
    seeded: usize,
    touches_incoming: bool,
    low: i64,
    redirects: Vec<[Redirect; 2]>,
    callees: Vec<Callee>,
    requirements: Vec<(u32, Special)>,
    values: BTreeMap<u32, (u8, Canon)>,
}

struct Walk<'a> {
    offloads: &'a [crate::OffloadBinding],
    image: &'a Image,
    flow: &'a Flow,
    plan: &'a Plan,
    own: usize,
    recording: bool,
    own_escaped: bool,
    outer_escaped: bool,
    leaks: Leaks,
    passed: Vec<Vec<Passed>>,
    tainted: Vec<(i64, i64, Class)>,
    /// 자기 프레임 칸에 프레임 주소를 담는 저장을 받아들이는지.
    taint_enabled: bool,
    /// 호출자 프레임에서 읽은 값을 `Loaded` 로 따라가는지 (담기 선택지).
    tracking: bool,
    touches_incoming: bool,
    low: i64,
    redirects: Vec<[Redirect; 2]>,
    callees: Vec<Callee>,
    requirements: Vec<(u32, Special)>,
    values: BTreeMap<u32, (u8, Canon)>,
    /// 지금 지나는 블록이 트랩으로만 끝나는지.
    doomed: bool,
    /// 새어 나가는 첫 자리를 표준 오류에 적는지.
    explain: bool,
    at: usize,
}

type State = [Class; 32];

impl Walk<'_> {
    fn escape_own(&mut self) {
        if self.recording && !self.doomed {
            if self.explain && !self.own_escaped {
                self.tell("own");
            }
            self.own_escaped = true;
        }
    }

    fn escape_outer(&mut self) {
        if self.recording {
            if self.explain && !self.outer_escaped {
                self.tell("outer");
            }
            self.outer_escaped = true;
        }
    }

    /// 호출자 프레임에서 읽은 값 하나가 새어 나간다.
    fn escape_loaded(&mut self, class: Class) {
        if !self.recording {
            return;
        }
        let added = match class {
            Class::Loaded(from, at, width) => self.leaks.add((from, at, width)),
            _ => !::core::mem::replace(&mut self.leaks.any, true),
        };
        if added && self.explain {
            self.tell("loaded");
        }
    }

    /// 자기 프레임 고정 칸 하나에 프레임 주소가 담겼다고 적는다.
    fn taint(&mut self, at: i64, width: i64, class: Class) {
        let class = match class {
            Class::Frame(_) | Class::Inside => Class::Inside,
            _ => Class::Outer,
        };
        if !self.tainted.contains(&(at, width, class)) {
            self.tainted.push((at, width, class));
        }
    }

    /// 자기 프레임 읽기 한 개가 담긴 칸에 닿는지. 칸과 겹치거나 위치를 모르는
    /// 읽기는 닿는 것으로 본다.
    fn reads_tainted(&self, redirect: Redirect, width: i64) -> bool {
        match redirect {
            Redirect::Direct(at) => self
                .tainted
                .iter()
                .any(|(start, bytes, _)| at < start.saturating_add(*bytes) && *start < at.saturating_add(width)),
            Redirect::Dynamic => !self.tainted.is_empty(),
            _ => false,
        }
    }

    /// 담긴 칸의 값이 자기 프레임 밖으로 옮겨질 때, 담긴 값의 프레임을 새어 나간
    /// 것으로 둔다.
    fn escape_tainted(&mut self) {
        let classes: Vec<Class> = self.tainted.iter().map(|(_, _, class)| *class).collect();
        for class in classes {
            self.escape_class(class);
        }
    }

    fn tell(&self, kind: &str) {
        let body = self.image.bodies.bodies().get(self.own);
        let step = body.and_then(|body| self.image.bodies.window(body).get(self.at));
        ::std::eprintln!(
            "polytime-llvm-aot: {kind} frame of record {} leaves at step {} {:?}",
            body.map_or(0, |body| body.record),
            self.at,
            step.map(|step| (step.opcode, step.regs, step.immediate, step.aux))
        );
    }

    /// 값 하나가 새어 나갈 때, 그 값의 종류에 맞는 프레임을 새어 나간 것으로 둔다.
    fn escape_class(&mut self, class: Class) {
        match class {
            Class::Frame(_) | Class::Inside => self.escape_own(),
            Class::Outer | Class::OuterAt(..) => self.escape_outer(),
            Class::Maybe => {
                self.escape_own();
                self.escape_outer();
                self.escape_loaded(Class::LoadedAny);
            }
            Class::Loaded(..) | Class::LoadedAny => self.escape_loaded(class),
            _ => {}
        }
    }

    /// 결과 레지스터가 프레임 주소면 그 식을 적어 둔다.
    fn canon(&mut self, index: usize, register: Option<usize>, class: Class) {
        if !self.recording {
            return;
        }
        let Some(register) = register.and_then(|register| u8::try_from(register).ok()) else {
            return;
        };
        let canon = match class {
            Class::Frame(at) => Canon::Frame(at),
            Class::OuterAt(from, at) => Canon::Outer(from, at),
            _ => return,
        };
        self.values.insert(index as u32, (register, canon));
    }

    fn direct(&mut self, at: i64, width: i64) {
        if !self.recording || self.doomed {
            return;
        }
        self.low = self.low.min(at);
        if at.saturating_add(width) > 0 {
            self.touches_incoming = true;
        }
    }

    fn register(step: &Step, slot: usize) -> Option<usize> {
        step.regs
            .get(slot)
            .copied()
            .flatten()
            .map(|register| usize::from(register.number()))
    }

    fn integer_slot(opcode: Opcode, slot: usize) -> bool {
        matches!(
            opcode.banks().slots().get(slot).copied().flatten(),
            Some(Bank::Integer) | None
        )
    }

    fn class(state: &State, register: Option<usize>) -> Class {
        register
            .and_then(|register| state.get(register).copied())
            .unwrap_or(Class::Top)
    }

    fn set(state: &mut State, register: Option<usize>, class: Class) {
        if let Some(slot) = register.and_then(|register| state.get_mut(register)) {
            *slot = class;
        }
    }

    fn check(&mut self, state: &State, register: Option<usize>) {
        let class = Self::class(state, register);
        self.escape_class(class);
    }

    fn redirect(&mut self, index: usize, slot: usize, redirect: Redirect) {
        if !self.recording {
            return;
        }
        if self.doomed && matches!(redirect, Redirect::Direct(_) | Redirect::Dynamic) {
            return;
        }
        if let Some(held) = self.redirects.get_mut(index).and_then(|held| held.get_mut(slot)) {
            *held = redirect;
        }
    }

    /// 주소 피연산자 하나의 행선지를 정한다.
    fn address(&mut self, class: Class) -> Redirect {
        match class {
            Class::Frame(_) | Class::Inside => Redirect::Dynamic,
            Class::OuterAt(from, at) => Redirect::OuterAt(from, at),
            Class::Outer => Redirect::Outer,
            Class::Maybe | Class::Loaded(..) | Class::LoadedAny => {
                self.escape_class(class);
                Redirect::Guest
            }
            _ => Redirect::Guest,
        }
    }

    const fn offset(class: Class, delta: i64, wide: bool) -> Class {
        let delta = if wide { delta } else { delta as u32 as i32 as i64 };
        match class {
            Class::Frame(at) => Class::Frame(at.wrapping_add(delta)),
            Class::OuterAt(from, at) => Class::OuterAt(from, at.wrapping_add(delta)),
            Class::Const(value) => {
                let sum = value.wrapping_add(delta);
                Class::Const(if wide { sum } else { sum & 0xffff_ffff })
            }
            held => held,
        }
    }

    fn add(&mut self, left: Class, right: Class, wide: bool) -> Class {
        use Class::{Const, Frame, Inside, Maybe, Outer, Top};
        match (left, right) {
            (Frame(_) | Class::OuterAt(..), Const(value)) => Self::offset(left, value, wide),
            (Const(value), Frame(_) | Class::OuterAt(..)) => Self::offset(right, value, wide),
            (Const(a), Const(b)) => Self::offset(Const(a), b, wide),
            (left, right) if left.loaded() && right.plain() => left,
            (left, right) if right.loaded() && left.plain() => right,
            (left, right) if left.loaded() && right.loaded() => Class::LoadedAny,
            (Frame(_) | Inside, other) | (other, Frame(_) | Inside)
                if other.plain() || other.loaded() =>
            {
                self.escape_class(other);
                Inside
            }
            (Outer | Class::OuterAt(..), other) | (other, Outer | Class::OuterAt(..))
                if other.plain() || other.loaded() =>
            {
                self.escape_class(other);
                Outer
            }
            (Maybe, _) | (_, Maybe) => Maybe,
            (left, right) if left.pointer() || right.pointer() => {
                self.escape_class(left);
                self.escape_class(right);
                Top
            }
            _ => Top,
        }
    }

    fn subtract(&mut self, left: Class, right: Class, wide: bool) -> Class {
        use Class::{Const, Frame, Inside, Maybe, Outer, Top};
        match (left, right) {
            (Frame(_) | Class::OuterAt(..), Const(value)) => {
                Self::offset(left, value.wrapping_neg(), wide)
            }
            (Const(a), Const(b)) => Self::offset(Const(a), b.wrapping_neg(), wide),
            (left, right) if left.loaded() && right.plain() => left,
            (left, right) if right.loaded() && left.plain() => right,
            (left, right) if left.loaded() && right.loaded() => Class::LoadedAny,
            (Frame(_) | Inside, other) if other.plain() || other.loaded() => {
                self.escape_class(other);
                Inside
            }
            (Outer | Class::OuterAt(..), other) if other.plain() || other.loaded() => {
                self.escape_class(other);
                Outer
            }
            (Frame(_) | Inside, Frame(_) | Inside) => Top,
            (left, right) if left.outer() && right.outer() => Top,
            (Maybe, other) if other.plain() => Maybe,
            (left, right) if left.pointer() || right.pointer() => {
                self.escape_class(left);
                self.escape_class(right);
                Top
            }
            _ => Top,
        }
    }

    fn body_entered_at(&self, target: Option<u32>) -> Option<usize> {
        let target = target?;
        let bodies = self.image.bodies.bodies();
        let after = bodies.partition_point(|body| body.first <= target);
        let index = after.checked_sub(1)?;
        let body = bodies.get(index)?;
        (body.first == target).then_some(index)
    }

    /// 한 단계를 상태에 적용한다.
    #[allow(clippy::too_many_lines)]
    fn step(&mut self, state: &mut State, index: usize, step: &Step) {
        let opcode = step.opcode;
        let reg = |slot: usize| Self::register(step, slot);
        if let Some(access) = opcode.access() {
            let base = Self::class(state, reg(1));
            let width = i64::from(access.width.bytes());
            let redirect = match access.family {
                AddressFamily::Offset | AddressFamily::Zero => match base {
                    Class::Frame(at) => {
                        let at = at.wrapping_add(step.immediate);
                        self.direct(at, width);
                        Redirect::Direct(at)
                    }
                    Class::OuterAt(from, at) => Redirect::OuterAt(from, at.wrapping_add(step.immediate)),
                    held => self.address(held),
                },
                AddressFamily::Indexed => {
                    let offset = Self::class(state, reg(2));
                    match (base, offset) {
                        (Class::Frame(_) | Class::Inside, other)
                        | (other, Class::Frame(_) | Class::Inside)
                            if other.plain() || other.loaded() =>
                        {
                            self.escape_class(other);
                            Redirect::Dynamic
                        }
                        (left, right)
                            if (left.outer() && (right.plain() || right.loaded()))
                                || ((left.plain() || left.loaded()) && right.outer()) =>
                        {
                            self.escape_class(left);
                            self.escape_class(right);
                            Redirect::Outer
                        }
                        (left, right) if left.pointer() || right.pointer() => {
                            self.escape_class(left);
                            self.escape_class(right);
                            Redirect::Guest
                        }
                        (left, right) => {
                            self.escape_class(left);
                            self.escape_class(right);
                            Redirect::Guest
                        }
                    }
                }
                _ => {
                    self.escape_class(base);
                    Redirect::Guest
                }
            };
            if access.atomic.is_some() && redirect != Redirect::Guest {
                self.escape_class(base);
            }
            self.redirect(index, 0, redirect);
            match access.direction {
                Direction::Write => {
                    if Self::integer_slot(opcode, 0) {
                        let value = Self::class(state, reg(0));
                        match redirect {
                            Redirect::Direct(at)
                                if self.taint_enabled
                                    && !self.doomed
                                    && matches!(width, 4 | 8)
                                    && matches!(
                                        value,
                                        Class::Frame(_) | Class::Inside | Class::OuterAt(..) | Class::Outer
                                    ) =>
                            {
                                self.taint(at, width, value);
                            }
                            _ => self.escape_class(value),
                        }
                    }
                }
                Direction::Read => {
                    if Self::integer_slot(opcode, 0) {
                        let loaded = match redirect {
                            Redirect::OuterAt(from, at) if self.tracking => Class::Loaded(from, at, width),
                            Redirect::Outer if self.tracking => Class::LoadedAny,
                            _ if self.reads_tainted(redirect, width) => Class::Maybe,
                            _ => Class::Top,
                        };
                        Self::set(state, reg(0), loaded);
                    }
                }
                Direction::ReadModifyWrite => {
                    for slot in 0..3 {
                        if Self::integer_slot(opcode, slot) && slot != 1 {
                            self.check(state, reg(slot));
                        }
                    }
                    Self::set(state, reg(0), Class::Top);
                }
            }
            return;
        }
        match opcode {
            Opcode::Xmov => {
                let held = Self::class(state, reg(1));
                self.canon(index, reg(0), held);
                Self::set(state, reg(0), held);
            }
            Opcode::XmovFp => {
                let held = Self::class(state, Some(usize::from(STACK_REGISTER)));
                self.canon(index, reg(0), held);
                Self::set(state, reg(0), held);
            }
            Opcode::Zext32 => {
                let held = match Self::class(state, reg(1)) {
                    Class::Const(value) => Class::Const(value & 0xffff_ffff),
                    held => held,
                };
                self.canon(index, reg(0), held);
                Self::set(state, reg(0), held);
            }
            Opcode::Xzero => Self::set(state, reg(0), Class::Const(0)),
            Opcode::Xone => Self::set(state, reg(0), Class::Const(1)),
            Opcode::Xconst8 | Opcode::Xconst16 | Opcode::Xconst32 | Opcode::Xconst64 => {
                Self::set(state, reg(0), Class::Const(step.immediate));
            }
            Opcode::Xadd32U8
            | Opcode::Xadd32U32
            | Opcode::Xadd64U8
            | Opcode::Xadd64U32
            | Opcode::Xsub32U8
            | Opcode::Xsub32U32
            | Opcode::Xsub64U8
            | Opcode::Xsub64U32 => {
                let wide = matches!(
                    opcode,
                    Opcode::Xadd64U8 | Opcode::Xadd64U32 | Opcode::Xsub64U8 | Opcode::Xsub64U32
                );
                let negative = matches!(
                    opcode,
                    Opcode::Xsub32U8 | Opcode::Xsub32U32 | Opcode::Xsub64U8 | Opcode::Xsub64U32
                );
                let value = ::polytime_backend_jit::walk::immediate_of(step);
                let delta = if negative { value.wrapping_neg() } else { value };
                let held = Self::offset(Self::class(state, reg(1)), delta, wide);
                self.canon(index, reg(0), held);
                Self::set(state, reg(0), held);
            }
            Opcode::Xadd32 | Opcode::Xadd64 => {
                let wide = opcode == Opcode::Xadd64;
                let held = self.add(Self::class(state, reg(1)), Self::class(state, reg(2)), wide);
                self.canon(index, reg(0), held);
                Self::set(state, reg(0), held);
            }
            Opcode::Xsub32 | Opcode::Xsub64 => {
                let wide = opcode == Opcode::Xsub64;
                let held =
                    self.subtract(Self::class(state, reg(1)), Self::class(state, reg(2)), wide);
                self.canon(index, reg(0), held);
                Self::set(state, reg(0), held);
            }
            Opcode::PushFrame | Opcode::PopFrame | Opcode::Nop => {}
            Opcode::PushFrameSave
            | Opcode::PopFrameRestore
            | Opcode::StackAlloc32
            | Opcode::StackFree32 => {
                let moves = ::polytime_backend_jit::walk::framed(step).ok().flatten();
                let stack = usize::from(STACK_REGISTER);
                match (moves, Self::class(state, Some(stack))) {
                    (Some(moves), Class::Frame(at)) => {
                        let bytes = i64::from(moves.framed.bytes);
                        let moved = match moves.direction {
                            FrameMove::Reserve => at.wrapping_sub(bytes),
                            FrameMove::Release => at.wrapping_add(bytes),
                        };
                        Self::set(state, Some(stack), Class::Frame(moved));
                    }
                    _ => {
                        self.escape_own();
                        Self::set(state, Some(stack), Class::Top);
                    }
                }
            }
            Opcode::Call | Opcode::Call1 | Opcode::Call2 | Opcode::Call3 | Opcode::Call4 => {
                let named = match opcode {
                    Opcode::Call1 => 1,
                    Opcode::Call2 => 2,
                    Opcode::Call3 => 3,
                    Opcode::Call4 => 4,
                    _ => 0,
                };
                let moved: Vec<Class> =
                    (0..named).map(|slot| Self::class(state, reg(slot))).collect();
                for (register, class) in moved.into_iter().enumerate() {
                    Self::set(state, Some(register), class);
                }
                let caller = self.image.bodies.bodies()[self.own].record;
                if self.offloads.iter().any(|binding|
                    binding.caller_record == caller && binding.call_pc == step.pc)
                {
                    self.escape_own();
                    self.escape_outer();
                    self.escape_loaded(Class::LoadedAny);
                    self.escape_tainted();
                    Self::set(state, Some(0), Class::Top);
                    return;
                }
                let callee = match self.body_entered_at(step.target) {
                    Some(index) => Callee::Body(index),
                    None => Callee::Refused,
                };
                self.enter(state, callee, index);
            }
            Opcode::CallIndirect => {
                self.check(state, reg(0));
                self.enter(state, Callee::Dispatch, index);
            }
            Opcode::CallIndirectHost => {
                let arity = u8::try_from(step.aux)
                    .ok()
                    .and_then(::polyasm_format::syscall::arity)
                    .unwrap_or(32);
                for register in 0..arity.min(32) {
                    self.check(state, Some(register));
                }
                Self::set(state, Some(0), Class::Top);
            }
            Opcode::Ret => {
                let answers = self.plan.used_answers.get(self.own).copied().unwrap_or(0);
                for bit in bits(answers) {
                    if bit < 32 {
                        self.check(state, Some(usize::from(bit)));
                    }
                }
            }
            Opcode::MemoryCopy | Opcode::MemoryMove | Opcode::MemoryCopy8 | Opcode::MemoryCopy64 => {
                for slot in 0..2 {
                    let redirect = self.address(Self::class(state, reg(slot)));
                    self.redirect(index, slot, redirect);
                    if slot == 1 {
                        match redirect {
                            Redirect::Direct(_) | Redirect::Dynamic => self.escape_tainted(),
                            Redirect::Outer | Redirect::OuterAt(..) => self.escape_loaded(Class::LoadedAny),
                            Redirect::Guest => {}
                        }
                    }
                }
                if matches!(opcode, Opcode::MemoryCopy | Opcode::MemoryMove) {
                    self.check(state, reg(2));
                }
            }
            Opcode::MemorySet => {
                let redirect = self.address(Self::class(state, reg(0)));
                self.redirect(index, 0, redirect);
                self.check(state, reg(1));
                self.check(state, reg(2));
            }
            Opcode::MemoryCompare => {
                for slot in 0..2 {
                    let redirect = self.address(Self::class(state, reg(slot + 1)));
                    self.redirect(index, slot, redirect);
                }
                self.check(state, reg(3));
                Self::set(state, reg(0), Class::Top);
            }
            _ => self.generic(state, index, step),
        }
    }

    /// 호출 한 개: 인자로 나가는 프레임 주소를 보고, 답 레지스터를 지운다.
    fn enter(&mut self, state: &mut State, callee: Callee, index: usize) {
        let (live_in, returned, _) = self.plan.callee(callee);
        let mut own_arguments = 0_u64;
        let mut outer_arguments = 0_u64;
        let mut passed = Vec::new();
        for bit in bits(live_in) {
            if bit >= 32 {
                continue;
            }
            let class = Self::class(state, Some(usize::from(bit)));
            match class {
                Class::Frame(at) => {
                    own_arguments |= 1_u64 << bit;
                    passed.push(Passed { register: bit, from: OWN, at: Some(at) });
                }
                Class::Inside => {
                    own_arguments |= 1_u64 << bit;
                    passed.push(Passed { register: bit, from: OWN, at: None });
                }
                Class::OuterAt(from, at) => {
                    outer_arguments |= 1_u64 << bit;
                    passed.push(Passed { register: bit, from, at: Some(at) });
                }
                Class::Outer => {
                    outer_arguments |= 1_u64 << bit;
                    passed.push(Passed { register: bit, from: OWN, at: None });
                }
                Class::Maybe => {
                    self.escape_own();
                    self.escape_outer();
                    self.escape_loaded(Class::LoadedAny);
                }
                Class::Loaded(..) | Class::LoadedAny => self.escape_class(class),
                _ => {}
            }
        }
        match (callee, own_arguments != 0, outer_arguments != 0) {
            (_, true, true) => {
                self.escape_own();
                self.escape_outer();
            }
            (Callee::Body(body), true, false) => {
                if self.recording && !self.doomed {
                    self.requirements.push((
                        index as u32,
                        Special {
                            instance: Instance { body, outer: own_arguments },
                            own: true,
                        },
                    ));
                    self.passed.push(passed);
                }
            }
            (Callee::Body(body), false, true) => {
                if self.recording {
                    self.requirements.push((
                        index as u32,
                        Special {
                            instance: Instance { body, outer: outer_arguments },
                            own: false,
                        },
                    ));
                    self.passed.push(passed);
                }
            }
            (_, true, false) => self.escape_own(),
            (_, false, true) => self.escape_outer(),
            (_, false, false) => {}
        }
        if self.recording {
            self.callees.push(callee);
        }
        for bit in bits(returned) {
            if bit < 32 {
                Self::set(state, Some(usize::from(bit)), Class::Top);
            }
        }
    }

    /// 나머지 단계: 읽는 레지스터가 프레임 주소면 새어 나간 것으로 본다.
    /// 비교와 분기는 값을 읽기만 하므로 프레임 주소가 안에 머문다.
    fn generic(&mut self, state: &mut State, index: usize, step: &Step) {
        let compares = ::polyasm_format::transfer::branches(step.opcode)
            || matches!(
                step.opcode,
                Opcode::BrTable32
                    | Opcode::Xeq32
                    | Opcode::Xeq64
                    | Opcode::Xneq32
                    | Opcode::Xneq64
                    | Opcode::Xult32
                    | Opcode::Xult64
                    | Opcode::Xulteq32
                    | Opcode::Xulteq64
                    | Opcode::Xslt32
                    | Opcode::Xslt64
                    | Opcode::Xslteq32
                    | Opcode::Xslteq64
                    | Opcode::Xugt32
                    | Opcode::Xugt64
                    | Opcode::Xugteq32
                    | Opcode::Xugteq64
                    | Opcode::Xsgt32
                    | Opcode::Xsgt64
                    | Opcode::Xsgteq32
                    | Opcode::Xsgteq64
            );
        let from = self.flow.offsets.get(index).copied().unwrap_or(0) as usize;
        let to = self.flow.offsets.get(index + 1).copied().unwrap_or(0) as usize;
        let events: Vec<Event> =
            self.flow.events.get(from..to).map(<[Event]>::to_vec).unwrap_or_default();
        for event in events {
            match event {
                Event::Read(register) if register < 32 => {
                    if !compares {
                        self.check(state, Some(usize::from(register)));
                    }
                }
                Event::Write(register) if register < 32 => {
                    Self::set(state, Some(usize::from(register)), Class::Top);
                }
                _ => {}
            }
        }
    }

    /// 블록 하나를 지난다.
    fn block(&mut self, state: &mut State, block: usize) {
        let start = self.flow.starts.get(block).copied().unwrap_or(0) as usize;
        let end = self
            .flow
            .starts
            .get(block + 1)
            .copied()
            .map_or(self.flow.control.len(), |end| end as usize);
        let Some(body) = self.image.bodies.bodies().get(self.own) else {
            return;
        };
        self.doomed = self.flow.doomed.get(block).copied().unwrap_or(false);
        let steps = self.image.bodies.window(body);
        for index in start..end {
            let Some(step) = steps.get(index) else {
                break;
            };
            self.at = index;
            self.step(state, index, step);
            match state.get(usize::from(STACK_REGISTER)).copied() {
                Some(Class::Frame(at)) => {
                    if self.recording && !self.doomed {
                        self.low = self.low.min(at);
                    }
                }
                _ => self.escape_own(),
            }
        }
    }
}

/// 인스턴스 하나를 분석한다. 담긴 칸 목록이 그대로 머물 때까지 다시 돈다:
/// 담긴 칸이 늘면 앞선 걸음에서 그 칸을 읽은 값의 종류가 바뀌기 때문이다.
fn analyse(
    image: &Image,
    flow: &Flow,
    plan: &Plan,
    instance: Instance,
    taint: bool,
    tracking: bool,
    offloads: &[crate::OffloadBinding],
) -> Analysis {
    let mut seed = Vec::new();
    loop {
        let analysis = self::analyse_once(image, flow, plan, instance, seed, taint, tracking, offloads);
        if analysis.tainted.len() == seed_len(&analysis) {
            return analysis;
        }
        seed = analysis.tainted.clone();
    }
}

fn seed_len(analysis: &Analysis) -> usize {
    analysis.seeded
}

fn analyse_once(
    image: &Image,
    flow: &Flow,
    plan: &Plan,
    instance: Instance,
    seed: Vec<(i64, i64, Class)>,
    taint: bool,
    tracking: bool,
    offloads: &[crate::OffloadBinding],
) -> Analysis {
    let seeded = seed.len();
    let count = flow.control.len();
    let blocks = flow.starts.len();
    let mut walk = Walk {
        offloads,
        image,
        flow,
        plan,
        own: instance.body,
        recording: false,
        own_escaped: false,
        outer_escaped: false,
        leaks: Leaks::default(),
        passed: Vec::new(),
        tainted: seed,
        taint_enabled: taint,
        tracking,
        touches_incoming: false,
        low: 0,
        redirects: ::std::vec![[Redirect::Guest; 2]; count],
        callees: Vec::new(),
        requirements: Vec::new(),
        values: BTreeMap::new(),
        doomed: false,
        explain: ::std::env::var("POLYTIME_LLVM_AOT_EXPLAIN").is_ok_and(|named| {
            image.bodies.bodies().get(instance.body).is_some_and(|body| {
                image
                    .bodies
                    .name(body)
                    .windows(named.len())
                    .any(|window| window == named.as_bytes())
            })
        }),
        at: 0,
    };
    if blocks == 0 {
        return Analysis {
            explain: false,
            own_escaped: true,
            outer_escaped: true,
            leaks: Leaks { at: BTreeSet::new(), any: true },
            passed: Vec::new(),
            tainted: Vec::new(),
            seeded: 0,
            touches_incoming: false,
            low: 0,
            redirects: walk.redirects,
            callees: Vec::new(),
            requirements: Vec::new(),
            values: BTreeMap::new(),
        };
    }
    let mut heads: Vec<State> = ::std::vec![[Class::Unset; 32]; blocks];
    let mut reached = ::std::vec![false; blocks];
    let mut entry = [Class::Top; 32];
    for bit in bits(instance.outer) {
        if let Some(slot) = entry.get_mut(usize::from(bit)) {
            *slot = Class::OuterAt(bit, 0);
        }
    }
    if let Some(slot) = entry.get_mut(usize::from(STACK_REGISTER)) {
        *slot = Class::Frame(0);
    }
    heads[0] = entry;
    reached[0] = true;
    let mut pending = ::std::vec![0_usize];
    let mut queued = ::std::vec![false; blocks];
    queued[0] = true;
    while let Some(block) = pending.pop() {
        queued[block] = false;
        let mut state = heads[block];
        walk.block(&mut state, block);
        let next = flow.successors.get(block).cloned().unwrap_or_default();
        for to in next {
            let to = to as usize;
            let Some(head) = heads.get_mut(to) else {
                continue;
            };
            let mut moved = !reached[to];
            for (held, incoming) in head.iter_mut().zip(state.iter()) {
                let joined = held.join(*incoming);
                if joined != *held {
                    *held = joined;
                    moved = true;
                }
            }
            reached[to] = true;
            if moved && !queued[to] {
                queued[to] = true;
                pending.push(to);
            }
        }
    }
    walk.recording = true;
    for block in 0..blocks {
        if !reached[block] {
            continue;
        }
        let mut state = heads[block];
        walk.block(&mut state, block);
    }
    Analysis {
        explain: walk.explain,
        own_escaped: walk.own_escaped,
        outer_escaped: walk.outer_escaped,
        leaks: walk.leaks,
        passed: walk.passed,
        tainted: walk.tainted,
        seeded,
        touches_incoming: walk.touches_incoming,
        low: walk.low,
        redirects: walk.redirects,
        callees: walk.callees,
        requirements: walk.requirements,
        values: walk.values,
    }
}

/// 인스턴스마다 호출자 프레임에서 읽은 값이 새어 나가는 자리를 모은다.
///
/// 자기 읽기의 새어 나감에, 받은 주소를 다시 넘기는 특수화 호출 대상의 새어
/// 나감을 넘긴 오프셋만큼 옮겨 더한다. 자리 집합은 커지기만 하고 [`Leaks::LIMIT`]
/// 에서 자리를 모르는 것으로 닫히므로 반복은 끝난다.
fn leaks(analyses: &BTreeMap<Instance, Analysis>) -> BTreeMap<Instance, Leaks> {
    let mut held: BTreeMap<Instance, Leaks> = analyses
        .iter()
        .map(|(instance, analysis)| (*instance, analysis.leaks.clone()))
        .collect();
    loop {
        let mut moved = false;
        for (instance, analysis) in analyses {
            let mut grown = held.get(instance).cloned().unwrap_or_default();
            for ((_, special), passed) in analysis.requirements.iter().zip(&analysis.passed) {
                if special.own {
                    continue;
                }
                let Some(callee) = held.get(&special.instance) else {
                    grown.any = true;
                    continue;
                };
                if callee.any {
                    grown.any = true;
                }
                for (register, at, width) in &callee.at {
                    match passed.iter().find(|held| held.register == *register) {
                        Some(Passed { from, at: Some(offset), .. }) if *from != OWN => {
                            grown.add((*from, offset.saturating_add(*at), *width));
                        }
                        _ => grown.any = true,
                    }
                }
            }
            if held.get(instance) != Some(&grown) {
                held.insert(*instance, grown);
                moved = true;
            }
        }
        if !moved {
            return held;
        }
    }
}

/// 자기 프레임을 받는 호출 대상이 인스턴스 하나의 담긴 칸을 지키는지.
fn kept(analysis: &Analysis, leaks: &BTreeMap<Instance, Leaks>) -> bool {
    analysis.requirements.iter().zip(&analysis.passed).all(|((_, special), passed)| {
        if !special.own {
            return true;
        }
        let Some(callee) = leaks.get(&special.instance) else {
            return false;
        };
        if callee.any {
            return false;
        }
        callee.at.iter().all(|(register, at, width)| {
            match passed.iter().find(|held| held.register == *register) {
                Some(Passed { at: Some(frame), .. }) => {
                    let start = frame.saturating_add(*at);
                    let end = start.saturating_add(*width);
                    !analysis.tainted.iter().any(|(slot, bytes, _)| {
                        start < slot.saturating_add(*bytes) && *slot < end
                    })
                }
                _ => false,
            }
        })
    })
}

/// 방출할 모든 인스턴스의 프레임 계획을 만든다.
///
/// 몸체마다 기본 인스턴스가 하나 있고, 옮긴 프레임의 주소를 넘기는 호출
/// 자리가 특수화 인스턴스를 더한다.
pub(crate) fn plan_frames(
    image: &Image,
    flows: &[Flow],
    plan: &Plan,
    addressed: &[usize],
    taint: bool,
    offloads: &[crate::OffloadBinding],
) -> BTreeMap<Instance, FramePlan> {
    let count = flows.len();
    if ::std::env::var_os("POLYTIME_LLVM_AOT_GUEST_FRAMES").is_some() {
        return (0..count)
            .map(|body| (Instance::plain(body), FramePlan::default()))
            .collect();
    }
    let mut analyses: BTreeMap<Instance, Analysis> = BTreeMap::new();
    let mut pending: Vec<Instance> = (0..count).rev().map(Instance::plain).collect();
    // 담긴 칸을 어긴 인스턴스: 담기를 끈 채로 다시 분석한다.
    let mut untainted: BTreeSet<Instance> = BTreeSet::new();
    let leaks = loop {
        while let Some(instance) = pending.pop() {
            if analyses.contains_key(&instance) {
                continue;
            }
            let Some(flow) = flows.get(instance.body) else {
                continue;
            };
            let analysis = self::analyse(
                image,
                flow,
                plan,
                instance,
                taint && !untainted.contains(&instance),
                taint,
                offloads,
            );
            for (_, special) in &analysis.requirements {
                if !analyses.contains_key(&special.instance) {
                    pending.push(special.instance);
                }
            }
            analyses.insert(instance, analysis);
        }
        let leaks = self::leaks(&analyses);
        let broken: Vec<Instance> = analyses
            .iter()
            .filter(|(_, analysis)| {
                !analysis.tainted.is_empty() && !self::kept(analysis, &leaks)
            })
            .map(|(instance, _)| *instance)
            .collect();
        if broken.is_empty() {
            break leaks;
        }
        for instance in broken {
            untainted.insert(instance);
            analyses.remove(&instance);
            pending.push(instance);
        }
    };

    let touches: Vec<bool> = (0..count)
        .map(|body| {
            analyses
                .get(&Instance::plain(body))
                .is_some_and(|held| held.touches_incoming)
        })
        .collect();
    let dispatch_touches = addressed
        .iter()
        .any(|index| touches.get(*index).copied().unwrap_or(false));

    // 남은 담긴 칸은 모두 지켜진다 (어긴 인스턴스는 담기를 끈 채로 다시 분석했다).
    let mut own_escaped: BTreeMap<Instance, bool> = BTreeMap::new();
    let mut outer_escaped: BTreeMap<Instance, bool> = BTreeMap::new();
    let mut outer_taint: BTreeMap<Instance, bool> = BTreeMap::new();
    for (instance, analysis) in &analyses {
        let outer_held = analysis.tainted.iter().any(|(_, _, class)| *class == Class::Outer);
        own_escaped.insert(*instance, analysis.own_escaped);
        outer_escaped.insert(*instance, analysis.outer_escaped);
        outer_taint.insert(*instance, outer_held);
        if analysis.explain {
            ::std::eprintln!(
                "polytime-llvm-aot: instance {instance:?} tainted {:?} leaks {:?} untainted {}",
                analysis.tainted,
                leaks.get(instance),
                untainted.contains(instance)
            );
        }
    }
    let callee_touches = |analysis: &Analysis| {
        analysis.callees.iter().any(|callee| match callee {
            Callee::Body(index) => touches.get(*index).copied().unwrap_or(false),
            Callee::Dispatch => dispatch_touches,
            Callee::Refused => false,
        })
    };
    let promotable = |instance: &Instance, analysis: &Analysis| {
        !own_escaped.get(instance).copied().unwrap_or(true)
            && !analysis.touches_incoming
            && !callee_touches(analysis)
            && analysis.low < 0
            && analysis.low >= -FRAME_LIMIT
    };

    // 특수화 인스턴스는 받은 호출자 프레임 주소가 인스턴스 안에 머물고, 그 주소를
    // 넘겨받는 인스턴스도 모두 유효할 때 유효하다. 호출자 프레임 주소를 자기
    // 프레임 칸에 담는 인스턴스는 자기 프레임도 옮겨야 유효하다.
    let mut valid: BTreeMap<Instance, bool> = analyses
        .keys()
        .map(|instance| {
            (
                *instance,
                instance.outer != 0 && !outer_escaped.get(instance).copied().unwrap_or(true),
            )
        })
        .collect();
    loop {
        let mut moved = false;
        for (instance, analysis) in &analyses {
            if !valid.get(instance).copied().unwrap_or(false) {
                continue;
            }
            let broken = analysis.requirements.iter().any(|(_, special)| {
                !special.own && !valid.get(&special.instance).copied().unwrap_or(false)
            });
            let unmoved = outer_taint.get(instance).copied().unwrap_or(false)
                && !(promotable(instance, analysis)
                    && analysis.requirements.iter().all(|(_, special)| {
                        !special.own || valid.get(&special.instance).copied().unwrap_or(false)
                    }));
            if broken || unmoved {
                valid.insert(*instance, false);
                moved = true;
            }
        }
        if !moved {
            break;
        }
    }

    let mut plans: BTreeMap<Instance, FramePlan> = BTreeMap::new();
    for (instance, analysis) in analyses {
        let callee_touches = callee_touches(&analysis);
        let own_ready = analysis.requirements.iter().all(|(_, special)| {
            !special.own || valid.get(&special.instance).copied().unwrap_or(false)
        });
        let promoted = promotable(&instance, &analysis) && own_ready;
        let outer_valid = valid.get(&instance).copied().unwrap_or(false);
        if analysis.explain {
            ::std::eprintln!(
                "polytime-llvm-aot: instance {instance:?} promoted {promoted} own_escaped {} touches {} callee_touches {callee_touches} own_ready {own_ready} low {} outer_valid {outer_valid} requirements {:?}",
                own_escaped.get(&instance).copied().unwrap_or(true),
                analysis.touches_incoming,
                analysis.low,
                analysis
                    .requirements
                    .iter()
                    .map(|(step, special)| (*step, special.instance, special.own, valid.get(&special.instance).copied()))
                    .collect::<Vec<_>>()
            );
        }
        let mut redirects = analysis.redirects;
        for held in &mut redirects {
            for redirect in held.iter_mut() {
                let keep = match redirect {
                    Redirect::Guest => true,
                    Redirect::Direct(_) | Redirect::Dynamic => promoted,
                    Redirect::Outer | Redirect::OuterAt(..) => outer_valid,
                };
                if !keep {
                    *redirect = Redirect::Guest;
                }
            }
        }
        let mut calls = BTreeMap::new();
        for (step, special) in analysis.requirements {
            let keep = if special.own { promoted } else { outer_valid };
            if keep {
                calls.insert(step, special);
            }
        }
        plans.insert(
            instance,
            FramePlan {
                promoted,
                low: if promoted { analysis.low } else { 0 },
                redirects,
                calls,
                values: analysis.values,
            },
        );
    }

    // 기본 인스턴스에서 닿는 인스턴스만 남긴다.
    let mut used = BTreeSet::new();
    let mut stack: Vec<Instance> = (0..count).map(Instance::plain).collect();
    while let Some(instance) = stack.pop() {
        if !used.insert(instance) {
            continue;
        }
        if let Some(plan) = plans.get(&instance) {
            for special in plan.calls.values() {
                stack.push(special.instance);
            }
        }
    }
    plans.retain(|instance, _| used.contains(instance));
    plans
}
