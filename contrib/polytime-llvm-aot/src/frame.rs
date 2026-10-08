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
//! - `Bounded(l)`: 낮은 32 비트가 `l` 이하인 값. 무부호 비교 가지가 한 쪽 가지 위에 남긴
//!   사실, 8/16 비트 무부호 적재, `Zext8`, `Zext16`, 마스크, 오른쪽 자리 옮김에서 온다.
//! - `Derived(r, d)`: 레지스터 `r` 의 지금 값에 `d` 를 더한 합의 낮은 32 비트. 비교가 이
//!   합을 좁히면 `r` 에 `Offset(d, l)` (`low32(r + d) <= l`) 이 남는다. `r` 에 새 값이
//!   들면 두 사실은 사라진다.
//! - `Span(lo, hi)`: 자기 프레임 주소 `sp + t`, `t` 는 `[lo, hi]` 안. 자기 프레임 주소와
//!   `Bounded` 값의 32 비트 합이 32 비트 안에 머물 때 선다 (스택 창이 `sp + t` 의 범위를
//!   정한다). 그 합을 만든 단계는 `%sp + o + zext32(값)` 으로 다시 쓴다 ([`Canon::Indexed`]).
//!
//! 옮긴 프레임은 구역으로 나뉜다. 모든 접근의 범위가 알려지면 (고정 위치 접근, `Span`
//! 기준의 가변 위치 접근, 바이트 수가 상수인 대량 연산, 특수화 호출 대상이 받은 주소에서
//! 닿는 범위), 가변 위치 접근과 호출 대상이 닿는 바이트 묶음마다 `alloca` 하나가 서고
//! 나머지 바이트는 한 덩어리에 남는다. 한 덩어리는 고정 위치 접근만 받으므로 LLVM 이
//! 칸마다 레지스터로 올린다.
//!
//! 트랩으로만 끝나는 길의 자기 프레임 접근은 게스트 스택에 남는다. 그 길로 들어가는 가지는
//! 그 길이 닿는 옮긴 프레임 바이트만 게스트 스택에 적는다 ([`FramePlan::doomed_reach`]):
//! 고정 위치 접근과 `Span` 기준 접근은 그 범위를, 범위를 모르는 접근과 프레임 주소를
//! 내보내는 단계는 프레임 전체를 적게 한다.
//!
//! 여러 자리가 부르는 작은 특수화 인스턴스는 부르는 자리마다 사본 하나를 둔다
//! ([`Instance::site`]): 사본마다 호출자가 하나이므로 LLVM 이 호출자 안에 넣는다.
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
    executable::{Opcode, OperandLayout},
    frame::Frame as FrameMove,
    width::Width,
};
use ::polytime_backend_jit::analysis::steps::Step;

mod zero;

pub(crate) use self::zero::Fill;

use crate::{
    flow::{Callee, Control, Event, Flow, Plan, STACK_REGISTER},
    image::Image,
    lower::{Compare, bits, branch_compare, branch_immediate},
};

/// 옮기는 프레임의 가장 큰 바이트 수.
const FRAME_LIMIT: i64 = 4096;

/// 32 비트 값의 가장 큰 값.
const LOW: u64 = 0xffff_ffff;

/// 레지스터 값의 종류.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Class {
    Unset,
    Top,
    Const(i64),
    /// 프레임과 무관한 값. 낮은 32 비트가 이 수 이하다.
    Bounded(u64),
    /// 프레임과 무관한 값: 레지스터 `r` 의 지금 값에 `d` 를 더한 합의 낮은 32 비트와 낮은
    /// 32 비트가 같다. `d` 는 `[0, 2^32)` 로 둔다.
    Derived(u8, i64),
    /// 프레임과 무관한 값: 이 값에 `d` 를 더한 합의 낮은 32 비트가 `l` 이하다.
    Offset(i64, u64),
    Frame(i64),
    /// 자기 프레임 주소 `진입 스택 포인터 + t`, `t` 는 `[lo, hi]` 안의 정수다. 값의 윗
    /// 32 비트는 0 이다.
    Span(i64, i64),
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
            Self::Frame(_)
                | Self::Span(..)
                | Self::Inside
                | Self::OuterAt(..)
                | Self::Outer
                | Self::Maybe
        )
    }

    const fn outer(self) -> bool {
        matches!(self, Self::OuterAt(..) | Self::Outer)
    }

    const fn plain(self) -> bool {
        matches!(
            self,
            Self::Top
                | Self::Const(_)
                | Self::Bounded(_)
                | Self::Derived(..)
                | Self::Offset(..)
                | Self::Unset
        )
    }

    const fn loaded(self) -> bool {
        matches!(self, Self::Loaded(..) | Self::LoadedAny)
    }

    /// 자기 프레임 주소가 드는 `[lo, hi]` 범위.
    const fn own_span(self) -> Option<(i64, i64)> {
        match self {
            Self::Frame(at) => Some((at, at)),
            Self::Span(lo, hi) => Some((lo, hi)),
            _ => None,
        }
    }

    /// 프레임과 무관한 값의 낮은 32 비트 위 경계.
    const fn most(self) -> Option<u64> {
        match self {
            Self::Const(value) => Some(value as u64 & LOW),
            Self::Bounded(most) => Some(most),
            _ => None,
        }
    }

    fn join(self, other: Self) -> Self {
        use Class::{Bounded, Frame, Inside, Maybe, Span, Top, Unset};
        match (self, other) {
            (Unset, held) | (held, Unset) => held,
            (left, right) if left == right => left,
            (Maybe, _) | (_, Maybe) => Maybe,
            (left, right) if left.loaded() && right.plain() => left,
            (left, right) if right.loaded() && left.plain() => right,
            (left, right) if left.loaded() && right.loaded() => Class::LoadedAny,
            (Class::Offset(d, a), Class::Offset(e, b)) if d == e => Class::Offset(d, a.max(b)),
            (left, right) if left.plain() && right.plain() => match (left.most(), right.most()) {
                (Some(a), Some(b)) => Bounded(a.max(b)),
                _ => Top,
            },
            (Frame(_) | Span(..), Frame(_) | Span(..)) => match (self.own_span(), other.own_span()) {
                (Some((a, b)), Some((c, d))) => Span(a.min(c), b.max(d)),
                _ => Inside,
            },
            (Frame(_) | Span(..) | Inside, Frame(_) | Span(..) | Inside) => Inside,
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
    /// `%sp + o + zext32(슬롯 s 피연산자)`: 이미지의 비교 가지나 값을 만든 단계가 합을
    /// 32 비트 안에 묶는 덧셈.
    Indexed(i64, u8),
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
    /// 같은 특수화의 부르는 자리별 사본 번호. 0 은 공유 인스턴스다.
    pub(crate) site: u32,
}

impl Instance {
    pub(crate) const fn plain(body: usize) -> Self {
        Self { body, outer: 0, site: 0 }
    }
}

/// 부르는 자리마다 사본을 두는 특수화 인스턴스의 단계 수 상한.
const CLONE_STEPS: u32 = 400;

/// 사본을 두는 특수화 인스턴스의 부르는 자리 수 상한.
const CLONE_SITES: usize = 8;

/// 여러 자리가 부르는 작은 특수화 인스턴스를 부르는 자리마다 한 벌씩 둔다.
///
/// 특수화 인스턴스는 호출자 프레임을 받는 함수 사본이다. 여러 호출자가 한 사본을 함께
/// 부르면 LLVM 은 그 사본을 여러 호출자의 공유 함수로 보고 호출로 남긴다.
/// 자리마다 사본을 두면 각 사본의 호출자는 하나다. 사본의 프레임 계획은 원본과 같다.
fn clone_sites(plans: &mut BTreeMap<Instance, FramePlan>, image: &Image) {
    for _ in 0..4 {
        let mut sites: BTreeMap<Instance, Vec<(Instance, u32)>> = BTreeMap::new();
        for (caller, plan) in plans.iter() {
            for (step, special) in &plan.calls {
                sites.entry(special.instance).or_default().push((*caller, *step));
            }
        }
        let mut moved = false;
        for (instance, list) in sites {
            if instance.outer == 0 || list.len() < 2 || list.len() > CLONE_SITES {
                continue;
            }
            let small = image
                .bodies
                .bodies()
                .get(instance.body)
                .is_some_and(|body| body.count <= CLONE_STEPS);
            let Some(template) = plans.get(&instance).cloned().filter(|_| small) else {
                continue;
            };
            let mut next = plans
                .keys()
                .filter(|held| held.body == instance.body && held.outer == instance.outer)
                .map(|held| held.site)
                .max()
                .unwrap_or(0);
            for (caller, step) in list.iter().skip(1) {
                next += 1;
                let copy = Instance { site: next, ..instance };
                plans.insert(copy, template.clone());
                if let Some(held) = plans.get_mut(caller).and_then(|plan| plan.calls.get_mut(step)) {
                    held.instance = copy;
                }
                moved = true;
            }
        }
        if !moved {
            return;
        }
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
    /// 가변 위치 접근이나 호출 대상이 닿는 구역 `[시작, 끝)` (진입 스택 포인터 기준).
    /// 구역마다 따로 `alloca` 하나가 서고, 나머지 바이트는 `[low, 0)` 한 덩어리에 남는다.
    /// 가변 위치 접근과 호출 인자의 범위를 따로 떼어 내면 남는 한 덩어리의 고정 위치
    /// 칸을 LLVM 이 레지스터로 올린다.
    pub(crate) regions: Vec<(i64, i64)>,
    /// 가변 위치 접근과 자기 프레임을 넘기는 호출의 구역: (단계, 슬롯) -> 구역 순번.
    pub(crate) zones: BTreeMap<(u32, u8), usize>,
    /// 블록마다 그 블록에서 시작하는 트랩 길이 닿는 옮긴 프레임 바이트. 그 길의 자기
    /// 프레임 접근이 닿는 바이트만 읽힌다: 호출 대상은 자기 진입 스택 포인터 아래만 읽고
    /// (위를 읽는 호출 대상을 둔 프레임은 게스트 메모리에 남는다), 프레임에 닿는 코드는
    /// 언제나 프레임 주소를 거친다.
    pub(crate) doomed_reach: Vec<Doomed>,
    /// 옮긴 프레임을 0 으로 채우는 범위 ([`zero`]).
    pub(crate) fill: Fill,
}

impl FramePlan {
    /// 고정 위치 `at` 을 담은 구역.
    pub(crate) fn region_of(&self, at: i64) -> Option<usize> {
        self.regions.iter().position(|(start, end)| *start <= at && at < *end)
    }
}

/// 트랩으로만 끝나는 길이 옮긴 프레임에서 닿는 바이트.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Doomed {
    /// 옮긴 프레임에 닿지 않는다.
    #[default]
    Nothing,
    /// 진입 스택 포인터 기준 `[시작, 끝)` 범위들에만 닿는다. 범위는 오름차순이고 서로
    /// 떨어져 있다.
    Bytes(Vec<(i64, i64)>),
    /// 범위를 모르는 곳에 닿거나 프레임 주소를 길 밖으로 내보낸다.
    Whole,
}

impl Doomed {
    /// 범위 `[start, end)` 하나를 더한다.
    fn add(&mut self, start: i64, end: i64) {
        if start >= end {
            return;
        }
        match self {
            Self::Whole => {}
            Self::Nothing => *self = Self::Bytes(::std::vec![(start, end)]),
            Self::Bytes(list) => {
                list.push((start, end));
                list.sort_unstable();
                let mut merged: Vec<(i64, i64)> = Vec::with_capacity(list.len());
                for (low, high) in list.drain(..) {
                    match merged.last_mut() {
                        Some(last) if low <= last.1 => last.1 = last.1.max(high),
                        _ => merged.push((low, high)),
                    }
                }
                *list = merged;
            }
        }
    }

    /// 다른 길이 닿는 바이트를 더한다.
    fn join(&mut self, other: &Self) {
        match other {
            Self::Nothing => {}
            Self::Whole => *self = Self::Whole,
            Self::Bytes(list) => {
                for (start, end) in list {
                    self.add(*start, *end);
                }
            }
        }
    }
}

/// 받은 인자 레지스터마다 특수화 인스턴스가 닿는 호출자 프레임 범위.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Reach {
    /// 인자 레지스터 -> 받은 주소 기준 `[시작, 끝)` 을 모두 덮는 범위.
    hull: BTreeMap<u8, (i64, i64)>,
    /// 범위를 모르는 접근이 있는지.
    unknown: bool,
}

impl Reach {
    fn add(&mut self, register: u8, start: i64, end: i64) {
        let held = self.hull.entry(register).or_insert((start, end));
        held.0 = held.0.min(start);
        held.1 = held.1.max(end);
    }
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
    /// 자기 프레임 접근의 범위 `[시작, 끝)`.
    spans: Vec<(i64, i64)>,
    /// 가변 위치 접근: (단계, 슬롯, 시작, 끝).
    zones: Vec<(u32, u8, i64, i64)>,
    /// 알려진 범위 전체를 쓰는 대량 메모리 연산 슬롯: (단계, 슬롯).
    exact: Vec<(u32, u8)>,
    /// 범위를 모르는 자기 프레임 접근이 있는지.
    unbounded: bool,
    /// 받은 호출자 프레임 주소에서 닿는 범위 (호출 대상 몫을 뺀 자기 몫).
    reach: Reach,
    /// 블록마다 그 블록에서 시작하는 트랩 길이 닿는 옮긴 프레임 바이트 (`Nothing` 밖의
    /// 블록은 모두 트랩으로만 끝나는 블록이다).
    doomed_frame: Vec<Doomed>,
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
    spans: Vec<(i64, i64)>,
    zones: Vec<(u32, u8, i64, i64)>,
    /// 알려진 범위 전체를 쓰는 대량 메모리 연산 슬롯: (단계, 슬롯).
    exact: Vec<(u32, u8)>,
    unbounded: bool,
    reach: Reach,
    doomed_frame: bool,
    /// 트랩으로만 끝나는 블록마다 그 블록의 자기 프레임 접근이 닿는 바이트.
    doomed_marks: Vec<Doomed>,
    /// 지금 지나는 블록.
    block: usize,
    /// 진입 스택 포인터가 가장 클 때 32 비트 끝까지 남는 바이트 수. 자기 프레임 오프셋
    /// `t <= slack` 인 주소 `sp + t` 는 32 비트 덧셈의 결과와 같다.
    slack: i64,
    /// 진입 스택 포인터가 가장 작을 때의 음수. 오프셋 `t >= floor` 인 `sp + t` 는 0 이상이다.
    floor: i64,
    /// 지금 지나는 블록이 트랩으로만 끝나는지.
    doomed: bool,
    /// 새어 나가는 첫 자리를 표준 오류에 적는지.
    explain: bool,
    at: usize,
}

type State = [Class; 32];

impl Walk<'_> {
    /// 트랩으로만 끝나는 블록 안에서 자기 프레임 주소가 범위를 모르는 곳에 닿는다.
    fn doomed_use(&mut self) {
        if self.recording && self.doomed {
            if self.explain && !self.doomed_frame {
                self.tell("doomed-use");
            }
            self.doomed_frame = true;
            if let Some(mark) = self.doomed_marks.get_mut(self.block) {
                *mark = Doomed::Whole;
            }
        }
    }

    /// 트랩으로만 끝나는 블록 안의 자기 프레임 접근 하나가 `[start, end)` 에 닿는다.
    fn doomed_bytes(&mut self, start: i64, end: i64) {
        if self.recording
            && self.doomed
            && let Some(mark) = self.doomed_marks.get_mut(self.block)
        {
            mark.add(start, end);
        }
    }

    fn escape_own(&mut self) {
        self.doomed_use();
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
        self.above(class);
        let class = match class {
            Class::Frame(_) | Class::Span(..) | Class::Inside => Class::Inside,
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
            Class::Frame(_) | Class::Span(..) | Class::Inside => self.escape_own(),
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
        // `%sp + at` 는 `at` 이 `[floor, slack]` 안일 때 32 비트 연산의 답과 같다: 진입 스택
        // 포인터가 스택 창 안이면 `sp + at` 이 `[0, 2^32)` 안에 선다. 받은 호출자 프레임
        // 주소 `p` 는 `[스택 바닥 - FRAME_LIMIT, 스택 꼭대기]` 안이므로 `%p + at` 은 `at` 이
        // `[floor + FRAME_LIMIT, slack]` 안일 때 같다. 창 밖 오프셋의 값은 단계가 셈한 그대로
        // 둔다.
        let canon = match class {
            Class::Frame(at) if self.floor <= at && at <= self.slack => Canon::Frame(at),
            Class::OuterAt(from, at)
                if self.floor.saturating_add(FRAME_LIMIT) <= at && at <= self.slack =>
            {
                Canon::Outer(from, at)
            }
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

    /// 진입 스택 포인터 위쪽(`Frame(o >= 0)`, 호출자가 둔 인자 칸)을 가리키는 주소가
    /// 위치를 모르는 접근의 기준이나 인자로 쓰인다. 그 접근은 `%frame` 밖에 닿으므로
    /// 이 레코드는 호출자 프레임에 닿는 레코드다.
    fn above(&mut self, class: Class) {
        if let Class::Frame(at) = class
            && at >= 0
            && self.recording
            && !self.doomed
        {
            self.touches_incoming = true;
        }
    }

    /// 자기 프레임 접근 하나의 범위 `[start, end)` 를 적는다. `slot` 은 가변 위치 접근의
    /// 주소 슬롯이고, 고정 위치 접근은 `None` 이다.
    fn own_footprint(&mut self, index: usize, slot: Option<u8>, start: i64, end: i64) {
        if !self.recording {
            return;
        }
        if self.doomed {
            self.doomed_bytes(start, end);
            return;
        }
        let Some(slot) = slot else {
            self.spans.push((start, end));
            return;
        };
        // 가변 위치 접근의 알려진 범위가 프레임 창 `[-FRAME_LIMIT, 0]` 밖에 닿으면 그 바이트는
        // 이 프레임 밖의 게스트 스택이다: 프레임을 게스트 메모리에 둔다. 창 아래는 `low` 가
        // 창을 넘게 하고, 진입 스택 포인터 위는 고정 위치 접근처럼 호출자 프레임에 닿는
        // 레코드로 둔다.
        if start < -FRAME_LIMIT || end > 0 {
            self.low = self.low.min(start);
            if end > 0 {
                self.touches_incoming = true;
            }
            self.own_unknown();
            return;
        }
        self.low = self.low.min(start);
        self.spans.push((start, end));
        self.zones.push((index as u32, slot, start, end));
    }

    /// 범위를 모르는 자기 프레임 접근.
    fn own_unknown(&mut self) {
        self.doomed_use();
        if self.recording && !self.doomed {
            if self.explain && !self.unbounded {
                self.tell("unbounded");
            }
            self.unbounded = true;
        }
    }

    /// 호출자 프레임 접근 하나의 범위. `class` 는 주소 값의 종류다.
    fn outer_footprint(&mut self, class: Class, start: i64, end: Option<i64>) {
        if !self.recording {
            return;
        }
        match (class, end) {
            (Class::OuterAt(from, at), Some(end)) => {
                self.reach.add(from, at.saturating_add(start), at.saturating_add(end));
            }
            (Class::OuterAt(..) | Class::Outer, _) => self.reach.unknown = true,
            _ => {}
        }
    }

    /// 대량 메모리 연산 주소 하나의 범위를 적는다. `count` 는 바이트 수의 종류다.
    fn bulk_footprint(&mut self, index: usize, slot: u8, class: Class, count: Option<i64>) {
        let count = count.filter(|count| (0..=FRAME_LIMIT).contains(count));
        if let Some((low, high)) = class.own_span() {
            match count {
                Some(count) => {
                    if low == high && self.recording && !self.doomed {
                        self.exact.push((index as u32, slot));
                    }
                    self.own_footprint(index, Some(slot), low, high.saturating_add(count));
                }
                None => self.own_unknown(),
            }
        } else if class == Class::Inside {
            self.own_unknown();
        } else if class.outer() {
            self.outer_footprint(class, 0, count);
        }
    }

    /// 대량 메모리 연산의 바이트 수 레지스터가 든 상수.
    fn count_of(state: &State, register: Option<usize>) -> Option<i64> {
        match Self::class(state, register) {
            Class::Const(value) => Some(value),
            _ => None,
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
        let Some(register) = register.filter(|register| *register < state.len()) else {
            return;
        };
        // 이 레지스터의 옛 값에 기대는 종류는 뜻을 잃는다.
        for held in state.iter_mut() {
            if let Class::Derived(source, _) = *held
                && usize::from(source) == register
            {
                *held = Class::Top;
            }
        }
        state[register] = match class {
            Class::Derived(source, _) if usize::from(source) == register => Class::Top,
            held => held,
        };
    }

    fn check(&mut self, state: &State, register: Option<usize>) {
        let class = Self::class(state, register);
        self.escape_class(class);
    }

    fn redirect(&mut self, index: usize, slot: usize, redirect: Redirect) {
        if !self.recording {
            return;
        }
        // 트랩으로만 끝나는 블록의 자기 프레임 접근은 게스트 스택에 남는다. 그 접근이 닿는
        // 범위는 `own_footprint` 와 `own_unknown` 이 이미 적었다.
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
            Class::Frame(_) | Class::Span(..) | Class::Inside => {
                self.above(class);
                Redirect::Dynamic
            }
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
        // 낮은 32 비트 합: 경계 있는 값 `v <= l` 에 `e = low32(delta)` 를 더한 합은 `l + e`
        // 가 32 비트 안이면 `[e, l + e]` 안에 머문다.
        let low = delta as u64 & LOW;
        let delta = if wide { delta } else { delta as u32 as i32 as i64 };
        match class {
            Class::Bounded(most) => {
                if most + low <= LOW { Class::Bounded(most + low) } else { Class::Top }
            }
            Class::Offset(shift, most) => {
                let rest = low.wrapping_sub(shift as u64) & LOW;
                if most + rest <= LOW { Class::Bounded(most + rest) } else { Class::Top }
            }
            Class::Derived(source, shift) => {
                Class::Derived(source, ((shift as u64).wrapping_add(low) & LOW) as i64)
            }
            Class::Frame(at) => Class::Frame(at.wrapping_add(delta)),
            Class::Span(low, high) => Class::Span(low.wrapping_add(delta), high.wrapping_add(delta)),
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
            (Frame(_) | Class::Span(..) | Class::OuterAt(..), Const(value)) => {
                Self::offset(left, value, wide)
            }
            (Const(value), Frame(_) | Class::Span(..) | Class::OuterAt(..)) => {
                Self::offset(right, value, wide)
            }
            (Const(a), Const(b)) => Self::offset(Const(a), b, wide),
            (Frame(_) | Class::Span(..), Class::Bounded(most))
            | (Class::Bounded(most), Frame(_) | Class::Span(..))
                if !wide =>
            {
                self.above(left);
                self.above(right);
                let (low, high) = left.own_span().or(right.own_span()).unwrap_or((0, 0));
                match i64::try_from(most).ok().and_then(|most| high.checked_add(most)) {
                    Some(top) if top <= self.slack && low >= self.floor => Class::Span(low, top),
                    _ => {
                        self.above(left);
                        self.above(right);
                        Inside
                    }
                }
            }
            (left, right) if left.loaded() && right.plain() => left,
            (left, right) if right.loaded() && left.plain() => right,
            (left, right) if left.loaded() && right.loaded() => Class::LoadedAny,
            (Frame(_) | Class::Span(..) | Inside, other) | (other, Frame(_) | Class::Span(..) | Inside)
                if other.plain() || other.loaded() =>
            {
                self.above(left);
                self.above(right);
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
            (Frame(_) | Class::Span(..) | Class::OuterAt(..), Const(value)) => {
                Self::offset(left, value.wrapping_neg(), wide)
            }
            (Const(a), Const(b)) => Self::offset(Const(a), b.wrapping_neg(), wide),
            (left, right) if left.loaded() && right.plain() => left,
            (left, right) if right.loaded() && left.plain() => right,
            (left, right) if left.loaded() && right.loaded() => Class::LoadedAny,
            (Frame(_) | Class::Span(..) | Inside, other) if other.plain() || other.loaded() => {
                self.above(left);
                self.escape_class(other);
                Inside
            }
            (Outer | Class::OuterAt(..), other) if other.plain() || other.loaded() => {
                self.escape_class(other);
                Outer
            }
            (Frame(_) | Class::Span(..) | Inside, Frame(_) | Class::Span(..) | Inside) => Top,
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
                        self.own_footprint(index, None, at, at.saturating_add(width));
                        Redirect::Direct(at)
                    }
                    Class::Span(low, high) => {
                        let start = low.saturating_add(step.immediate);
                        let end = high.saturating_add(step.immediate).saturating_add(width);
                        self.own_footprint(index, Some(0), start, end);
                        Redirect::Dynamic
                    }
                    Class::OuterAt(from, at) => {
                        self.outer_footprint(base, step.immediate, Some(step.immediate.saturating_add(width)));
                        Redirect::OuterAt(from, at.wrapping_add(step.immediate))
                    }
                    held => {
                        let redirect = self.address(held);
                        match redirect {
                            Redirect::Dynamic => self.own_unknown(),
                            Redirect::Outer => self.outer_footprint(held, 0, None),
                            _ => {}
                        }
                        redirect
                    }
                },
                AddressFamily::Indexed => {
                    let offset = Self::class(state, reg(2));
                    match (base, offset) {
                        (Class::Frame(_) | Class::Span(..) | Class::Inside, other)
                        | (other, Class::Frame(_) | Class::Span(..) | Class::Inside)
                            if other.plain() || other.loaded() =>
                        {
                            self.above(base);
                            self.above(offset);
                            self.escape_class(other);
                            self.own_unknown();
                            Redirect::Dynamic
                        }
                        (left, right)
                            if (left.outer() && (right.plain() || right.loaded()))
                                || ((left.plain() || left.loaded()) && right.outer()) =>
                        {
                            self.escape_class(left);
                            self.escape_class(right);
                            self.outer_footprint(Class::Outer, 0, None);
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
                                        Class::Frame(_)
                                            | Class::Span(..)
                                            | Class::Inside
                                            | Class::OuterAt(..)
                                            | Class::Outer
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
                            _ => match (access.value, width, access.atomic) {
                                (::polyasm_format::access::Value::Integer { signed: false }, 1, None) => {
                                    Class::Bounded(0xff)
                                }
                                (::polyasm_format::access::Value::Integer { signed: false }, 2, None) => {
                                    Class::Bounded(0xffff)
                                }
                                _ => Class::Top,
                            },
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
            // 장벽은 입력 값을 어셈블리로 내보내고 LLVM 에게 가린 값을 돌려준다. 입력이
            // 프레임 주소면 그 프레임은 새어 나간다.
            Opcode::Xmov if crate::lower::barrier(step) => {
                let held = Self::class(state, reg(1));
                self.above(held);
                self.escape_class(held);
                Self::set(state, reg(0), Class::Top);
            }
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
                let source = Self::class(state, reg(1));
                let held = match (source, reg(1).and_then(|register| u8::try_from(register).ok())) {
                    // 값을 모르는 레지스터에서 나온 합은 그 레지스터와의 관계를 들고 간다: 뒤의
                    // 비교가 합을 좁히면 원래 레지스터도 좁혀진다.
                    (Class::Top, Some(register)) => Class::Derived(register, (delta as u64 & LOW) as i64),
                    _ => Self::offset(source, delta, wide),
                };
                self.canon(index, reg(0), held);
                Self::set(state, reg(0), held);
            }
            Opcode::Xadd32 | Opcode::Xadd64 => {
                let wide = opcode == Opcode::Xadd64;
                let (left, right) = (Self::class(state, reg(1)), Self::class(state, reg(2)));
                let held = self.add(left, right, wide);
                // 자기 프레임 주소와 경계 있는 값의 32 비트 합이 32 비트 안에 머물면 결과는
                // `%sp + o + zext32(값)` 그 자체다.
                let indexed = match (held, left, right) {
                    (Class::Span(..), Class::Frame(at), Class::Bounded(_)) => Some((at, 2)),
                    (Class::Span(..), Class::Bounded(_), Class::Frame(at)) => Some((at, 1)),
                    _ => None,
                }
                .filter(|(at, _)| *at >= self.floor);
                match (indexed, reg(0).and_then(|register| u8::try_from(register).ok())) {
                    (Some((at, slot)), Some(register)) if self.recording => {
                        self.values.insert(index as u32, (register, Canon::Indexed(at, slot)));
                    }
                    _ => self.canon(index, reg(0), held),
                }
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
            // The host entry reads the descriptor and every operand it names
            // straight out of guest memory and answers the status in `x0`, so
            // the frame stays in guest memory.
            opcode if ::polyasm_format::operator::is_operator(opcode) => {
                self.check(state, reg(0));
                self.escape_own();
                self.escape_outer();
                self.escape_loaded(Class::LoadedAny);
                self.escape_tainted();
                Self::set(state, reg(0), Class::Top);
            }
            // host 가 명령 바이트와 그 안의 주소를 게스트 메모리에서 직접 읽고
            // 반환 칸에 쓴다. 프레임을 게스트 메모리에 둔다.
            Opcode::EpipeRunHost => {
                self.escape_own();
                self.escape_outer();
                self.escape_loaded(Class::LoadedAny);
                self.escape_tainted();
                Self::set(state, reg(0), Class::Top);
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
                let count = match opcode {
                    Opcode::MemoryCopy8 => Some(8),
                    Opcode::MemoryCopy64 => Some(64),
                    _ => Self::count_of(state, reg(2)),
                };
                for slot in 0..2 {
                    let class = Self::class(state, reg(slot));
                    self.bulk_footprint(index, slot as u8, class, count);
                    let redirect = self.address(class);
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
                let class = Self::class(state, reg(0));
                self.bulk_footprint(index, 0, class, Self::count_of(state, reg(2)));
                let redirect = self.address(class);
                self.redirect(index, 0, redirect);
                self.check(state, reg(1));
                self.check(state, reg(2));
            }
            Opcode::MemoryCompare => {
                let count = Self::count_of(state, reg(3));
                for slot in 0..2 {
                    let class = Self::class(state, reg(slot + 1));
                    self.bulk_footprint(index, slot as u8, class, count);
                    let redirect = self.address(class);
                    self.redirect(index, slot, redirect);
                }
                self.check(state, reg(3));
                Self::set(state, reg(0), Class::Top);
            }
            // 값의 범위를 좁히는 단계: 결과는 프레임과 무관하고 낮은 32 비트에 위 경계가 있다.
            Opcode::Zext8
            | Opcode::Zext16
            | Opcode::XBand32
            | Opcode::Xband32S8
            | Opcode::Xband32S32
            | Opcode::Xshr32UU6 => {
                let left = Self::class(state, reg(1)).most().unwrap_or(LOW);
                let most = match opcode {
                    Opcode::Zext8 => 0xff,
                    Opcode::Zext16 => 0xffff,
                    Opcode::XBand32 => left.min(Self::class(state, reg(2)).most().unwrap_or(LOW)),
                    Opcode::Xband32S8 | Opcode::Xband32S32 => {
                        left.min(::polytime_backend_jit::walk::immediate_of(step) as u64 & LOW)
                    }
                    _ => left >> (step.aux & 31),
                };
                self.generic(state, index, step);
                if most < LOW {
                    Self::set(state, reg(0), Class::Bounded(most));
                }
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
                    self.above(class);
                    own_arguments |= 1_u64 << bit;
                    passed.push(Passed { register: bit, from: OWN, at: Some(at) });
                }
                Class::Span(..) | Class::Inside => {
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
                self.doomed_use();
                if self.recording && !self.doomed {
                    self.requirements.push((
                        index as u32,
                        Special {
                            instance: Instance { body, outer: own_arguments, site: 0 },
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
                            instance: Instance { body, outer: outer_arguments, site: 0 },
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

    /// 블록 끝의 무부호 비교 가지가 `to` 로 가는 길에서 참인 사실로 비교한 레지스터의
    /// 낮은 32 비트 위 경계를 좁힌다.
    fn refined(&self, block: usize, to: usize, state: &State) -> State {
        let mut out = *state;
        let start = self.flow.starts.get(block).copied().unwrap_or(0) as usize;
        let end = self
            .flow
            .starts
            .get(block + 1)
            .copied()
            .map_or(self.flow.control.len(), |end| end as usize);
        if end <= start {
            return out;
        }
        let last = end - 1;
        let Some(Control::Branch(target)) = self.flow.control.get(last) else {
            return out;
        };
        let Some(step) = self
            .image
            .bodies
            .bodies()
            .get(self.own)
            .and_then(|body| self.image.bodies.window(body).get(last))
        else {
            return out;
        };
        let (Some(compare), Some(width)) =
            (branch_compare(step.opcode), ::polyasm_format::width::width(step.opcode))
        else {
            return out;
        };
        let target_block = self.flow.block_of.get(*target as usize).copied();
        let fall_block = self.flow.block_of.get(end).copied();
        if target_block == fall_block {
            return out;
        }
        let taken = target_block == Some(to as u32);
        let mask = if width == Width::Whole { u64::MAX } else { LOW };
        let constant = |class: Class| match class {
            Class::Const(value) => Some(value as u64 & mask),
            _ => None,
        };
        let left = Self::register(step, 0);
        let (right, right_value) = match step.opcode.operand_layout() {
            OperandLayout::TwoRegistersTarget => {
                let right = Self::register(step, 1);
                (right, constant(Self::class(state, right)))
            }
            OperandLayout::RegisterImmediate8Target | OperandLayout::RegisterImmediate32Target => {
                (None, Some(branch_immediate(step) as u64 & mask))
            }
            _ => return out,
        };
        let left_value = constant(Self::class(state, left));
        // (좁히는 레지스터, 포함 위 경계)
        let fact = match (compare, taken) {
            (Compare::Ult, true) | (Compare::Uge, false) => {
                right_value.and_then(|limit| limit.checked_sub(1)).map(|limit| (left, limit))
            }
            (Compare::Ule, true) | (Compare::Ugt, false) => right_value.map(|limit| (left, limit)),
            (Compare::Ugt, true) | (Compare::Ule, false) => {
                left_value.and_then(|limit| limit.checked_sub(1)).map(|limit| (right, limit))
            }
            (Compare::Uge, true) | (Compare::Ult, false) => left_value.map(|limit| (right, limit)),
            _ => None,
        };
        let Some((Some(register), limit)) = fact else {
            return out;
        };
        // 64 비트 비교의 경계가 32 비트 안이면 값 전체가, 따라서 낮은 32 비트도 그 아래다.
        if limit > LOW {
            return out;
        }
        let Some(held) = out.get(register).copied() else {
            return out;
        };
        let narrowed = match held {
            Class::Top | Class::Derived(..) | Class::Offset(..) => Class::Bounded(limit),
            Class::Bounded(most) => Class::Bounded(most.min(limit)),
            held => held,
        };
        out[register] = narrowed;
        // 합 `low32(r + d) <= limit` 은 `r` 에도 사실 하나를 남긴다.
        if let Class::Derived(source, shift) = held
            && let Some(slot) = out.get_mut(usize::from(source))
        {
            *slot = match *slot {
                Class::Top => Class::Offset(shift, limit),
                Class::Offset(same, most) if same == shift => Class::Offset(shift, most.min(limit)),
                other => other,
            };
        }
        out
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
        self.block = block;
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
    stack: (i64, i64),
) -> Analysis {
    let mut seed = Vec::new();
    loop {
        let analysis =
            self::analyse_once(image, flow, plan, instance, seed, taint, tracking, offloads, stack);
        if analysis.tainted.len() == seed_len(&analysis) {
            return analysis;
        }
        seed = analysis.tainted.clone();
    }
}

fn seed_len(analysis: &Analysis) -> usize {
    analysis.seeded
}

/// 합류 한 곳에서 한 레지스터의 범위가 이만큼 넓어지면 범위를 버린다.
const WIDEN: u8 = 6;

#[allow(clippy::too_many_arguments)]
fn analyse_once(
    image: &Image,
    flow: &Flow,
    plan: &Plan,
    instance: Instance,
    seed: Vec<(i64, i64, Class)>,
    taint: bool,
    tracking: bool,
    offloads: &[crate::OffloadBinding],
    stack: (i64, i64),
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
        spans: Vec::new(),
        zones: Vec::new(),
        exact: Vec::new(),
        unbounded: false,
        reach: Reach::default(),
        doomed_frame: false,
        doomed_marks: ::std::vec![Doomed::Nothing; blocks],
        block: 0,
        slack: stack.1,
        floor: stack.0,
        doomed: false,
        explain: crate::tune::knob("explain").is_some_and(|named| {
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
            spans: Vec::new(),
            zones: Vec::new(),
            exact: Vec::new(),
            unbounded: true,
            reach: Reach { hull: BTreeMap::new(), unknown: true },
            doomed_frame: Vec::new(),
        };
    }
    let mut grown: Vec<[u8; 32]> = ::std::vec![[0; 32]; blocks];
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
    // 진입 스택 포인터 위쪽 주소(`Frame(o >= 0)`)가 합류에서 `Inside` 가 되면 그
    // 값의 접근은 `%frame` 밖에 닿을 수 있으므로 호출자 프레임에 닿는 레코드로 둔다.
    let mut joined_above = false;
    while let Some(block) = pending.pop() {
        queued[block] = false;
        let mut state = heads[block];
        walk.block(&mut state, block);
        let next = flow.successors.get(block).cloned().unwrap_or_default();
        for to in next {
            let to = to as usize;
            let edge = walk.refined(block, to, &state);
            let Some(head) = heads.get_mut(to) else {
                continue;
            };
            let mut moved = !reached[to];
            for (register, (held, incoming)) in head.iter_mut().zip(edge.iter()).enumerate() {
                let mut joined = held.join(*incoming);
                if joined != *held
                    && reached[to]
                    && matches!(joined, Class::Span(..) | Class::Bounded(_))
                    && let Some(count) = grown.get_mut(to).and_then(|held| held.get_mut(register))
                {
                    *count = count.saturating_add(1);
                    if *count > WIDEN {
                        joined = if matches!(joined, Class::Span(..)) { Class::Inside } else { Class::Top };
                    }
                }
                if matches!(joined, Class::Inside | Class::Span(..))
                    && [*held, *incoming]
                        .iter()
                        .any(|class| matches!(class, Class::Frame(at) if *at >= 0))
                {
                    joined_above = true;
                }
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
    walk.touches_incoming |= joined_above;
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
        spans: walk.spans,
        zones: walk.zones,
        exact: walk.exact,
        unbounded: walk.unbounded,
        reach: walk.reach,
        doomed_frame: self::doomed_paths(flow, walk.doomed_marks),
    }
}

/// 트랩 길마다 닿는 옮긴 프레임 바이트: 트랩으로만 끝나는 블록 `b` 의 몫은 `b` 가 닿는
/// 바이트와 `b` 에서 이어지는 트랩 블록의 몫을 합친 것이다.
fn doomed_paths(flow: &Flow, mut marks: Vec<Doomed>) -> Vec<Doomed> {
    loop {
        let mut moved = false;
        for block in 0..marks.len() {
            if !flow.doomed.get(block).copied().unwrap_or(false) {
                continue;
            }
            let mut held = marks[block].clone();
            for to in flow.successors.get(block).map(Vec::as_slice).unwrap_or_default() {
                if let Some(next) = marks.get(*to as usize) {
                    held.join(next);
                }
            }
            if held != marks[block] {
                marks[block] = held;
                moved = true;
            }
        }
        if !moved {
            return marks;
        }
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

/// 인스턴스마다 받은 호출자 프레임 주소에서 닿는 범위를 모은다: 자기 접근에, 받은 주소를
/// 다시 넘기는 특수화 호출 대상의 범위를 넘긴 오프셋만큼 옮겨 더한다. 범위는 넓어지기만
/// 하고, [`REACH_ROUNDS`] 바퀴 뒤에도 넓어지는 인스턴스는 범위를 모르는 것으로 닫는다.
fn reaches(analyses: &BTreeMap<Instance, Analysis>) -> BTreeMap<Instance, Reach> {
    let mut held: BTreeMap<Instance, Reach> = analyses
        .iter()
        .map(|(instance, analysis)| (*instance, analysis.reach.clone()))
        .collect();
    let mut round = 0;
    loop {
        round += 1;
        let mut moved = false;
        for (instance, analysis) in analyses {
            let mut grown = held.get(instance).cloned().unwrap_or_default();
            if grown.unknown {
                continue;
            }
            for ((_, special), passed) in analysis.requirements.iter().zip(&analysis.passed) {
                if special.own {
                    continue;
                }
                let Some(callee) = held.get(&special.instance) else {
                    grown.unknown = true;
                    continue;
                };
                if callee.unknown {
                    grown.unknown = true;
                }
                for (register, (start, end)) in &callee.hull {
                    match passed.iter().find(|held| held.register == *register) {
                        Some(Passed { from, at: Some(offset), .. }) if *from != OWN => {
                            grown.add(*from, offset.saturating_add(*start), offset.saturating_add(*end));
                        }
                        _ => grown.unknown = true,
                    }
                }
            }
            if grown.hull.values().any(|(start, end)| start.unsigned_abs() > (1 << 20) || end.unsigned_abs() > (1 << 20)) {
                grown.unknown = true;
            }
            if held.get(instance) != Some(&grown) {
                if round > REACH_ROUNDS {
                    grown.unknown = true;
                }
                held.insert(*instance, grown);
                moved = true;
            }
        }
        if !moved {
            return held;
        }
    }
}

/// [`reaches`] 가 범위를 넓히는 바퀴 수 상한.
const REACH_ROUNDS: usize = 64;

/// 옮긴 프레임을 겹치는 접근 범위끼리 묶은 구역으로 나눈다. 범위를 모르는 접근이 있으면
/// 한 덩어리로 둔다 (빈 목록).
fn regions(
    analysis: &Analysis,
    reaches: &BTreeMap<Instance, Reach>,
) -> (Vec<(i64, i64)>, BTreeMap<(u32, u8), usize>) {
    let legacy = (Vec::new(), BTreeMap::new());
    if analysis.unbounded {
        return legacy;
    }
    let mut spans = analysis.spans.clone();
    let mut calls: Vec<(u32, Option<(i64, i64)>)> = Vec::new();
    for ((step, special), passed) in analysis.requirements.iter().zip(&analysis.passed) {
        if !special.own {
            continue;
        }
        let Some(callee) = reaches.get(&special.instance).filter(|callee| !callee.unknown) else {
            return legacy;
        };
        let mut hull: Option<(i64, i64)> = None;
        for held in passed.iter().filter(|held| held.from == OWN) {
            let Some(at) = held.at else {
                return legacy;
            };
            if let Some((start, end)) = callee.hull.get(&held.register) {
                let span = (at.saturating_add(*start), at.saturating_add(*end));
                spans.push(span);
                hull = Some(match hull {
                    None => span,
                    Some((low, high)) => (low.min(span.0), high.max(span.1)),
                });
            }
        }
        // 호출 하나가 받는 프레임 포인터는 하나다: 넘긴 주소들이 닿는 곳을 한 구역에 묶는다.
        if let Some(span) = hull {
            spans.push(span);
        }
        calls.push((*step, hull));
    }
    if spans.iter().any(|(start, end)| *start < analysis.low || *end > 0 || start > end) {
        return legacy;
    }
    spans.sort_unstable();
    let mut merged: Vec<(i64, i64)> = Vec::new();
    for (start, end) in spans {
        match merged.last_mut() {
            Some(last) if start < last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let find = |list: &[(i64, i64)], start: i64, end: i64| {
        list.iter().position(|(low, high)| *low <= start && end <= *high && start < *high)
    };
    // 가변 위치 접근이 닿는 묶음과 호출 대상에 넘기는 묶음을 따로 떼어 낸다. 남는 한
    // 덩어리는 고정 위치 접근만 받고 함수 안에 머무르므로 LLVM 이 칸마다 나눈다.
    let mut regions: Vec<(i64, i64)> = Vec::new();
    let reached = analysis
        .zones
        .iter()
        .map(|(_, _, start, end)| (*start, *end))
        .chain(calls.iter().filter_map(|(_, hull)| *hull));
    for (start, end) in reached {
        let Some(at) = find(&merged, start, end) else {
            return legacy;
        };
        let group = merged[at];
        if !regions.contains(&group) {
            regions.push(group);
        }
    }
    if regions.is_empty() {
        return legacy;
    }
    regions.sort_unstable();
    let mut zones = BTreeMap::new();
    for (step, slot, start, end) in &analysis.zones {
        let Some(region) = find(&regions, *start, *end) else {
            return legacy;
        };
        zones.insert((*step, *slot), region);
    }
    for (step, hull) in calls {
        if let Some((start, end)) = hull
            && let Some(region) = find(&regions, start, end)
        {
            zones.insert((step, 0), region);
        }
    }
    (regions, zones)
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
    stack: (i64, i64),
) -> BTreeMap<Instance, FramePlan> {
    let count = flows.len();
    if crate::tune::knob("guest_frames").is_some() {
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
                stack,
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

    // 자기 프레임을 받는 특수화 호출 대상이 넘긴 주소에서 닿는 알려진 범위가 호출자 프레임
    // `[low, 0)` 밖에 닿으면 그 바이트는 호출자 프레임 밖의 게스트 스택이다. 호출자 프레임을
    // 게스트 메모리에 두고, 진입 스택 포인터 위에 닿으면 호출자 프레임에 닿는 레코드로 둔다.
    let reaches = self::reaches(&analyses);
    for analysis in analyses.values_mut() {
        let (mut below, mut above) = (false, false);
        for ((_, special), passed) in analysis.requirements.iter().zip(&analysis.passed) {
            if !special.own {
                continue;
            }
            let Some(callee) = reaches.get(&special.instance).filter(|callee| !callee.unknown) else {
                continue;
            };
            for held in passed.iter().filter(|held| held.from == OWN) {
                if let (Some(at), Some((start, end))) = (held.at, callee.hull.get(&held.register)) {
                    below |= at.saturating_add(*start) < analysis.low;
                    above |= at.saturating_add(*end) > 0;
                }
            }
        }
        if below {
            analysis.low = analysis.low.min(-FRAME_LIMIT - 1);
        }
        if above {
            analysis.touches_incoming = true;
        }
    }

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
        let (regions, zones) = if promoted {
            self::regions(&analysis, &reaches)
        } else {
            (Vec::new(), BTreeMap::new())
        };
        let fill = match flows.get(instance.body) {
            Some(flow) if promoted => self::zero::fill(image, flow, instance, &analysis, &reaches),
            _ => Fill::default(),
        };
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
        if analysis.explain {
            ::std::eprintln!("polytime-llvm-aot: instance {instance:?} regions {regions:?} unbounded {}", analysis.unbounded);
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
                regions,
                zones,
                doomed_reach: analysis.doomed_frame,
                fill,
            },
        );
    }

    self::clone_sites(&mut plans, image);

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
