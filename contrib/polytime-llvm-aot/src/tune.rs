//! 방출 선택지를 환경 변수에서 읽는다.
//!
//! - `POLYTIME_LLVM_AOT_INLINE`: LLVM 인라인 문턱. 기본값은 [`INLINE`] 이고
//!   `off` 면 LLVM 기본값(225)을 쓴다. `POLYTIME_LLVM_AOT_OPTIONS` 에
//!   `-inline-threshold` 가 있으면 그 값을 쓴다.
//! - `POLYTIME_LLVM_AOT_ALWAYS`: 단계 수가 이 값 이하인 레코드 함수에
//!   `alwaysinline` 을 붙인다. 기본값 0 은 이 속성을 끈다.
//! - `POLYTIME_LLVM_AOT_MEMORY`: `1` 이면 선형 메모리 기준 인자에
//!   `nonnull align 4096 dereferenceable(<스택 꼭대기>)` 를 더한다.
//! - `POLYTIME_LLVM_AOT_ZERO`: `off` 면 옮긴 프레임을 0 으로 채우는 일을 건너뛴다.
//! - `POLYTIME_LLVM_AOT_WIDE`: 32 비트 덧셈이 만든 주소를 64 비트 합으로 접근에
//!   넘긴다 ([`crate::lower`] 의 그림자 레지스터). 기본값은 켬, `0` 이나 `off` 면 끈다.
//! - `POLYTIME_LLVM_AOT_CHAIN`: 같은 레지스터에 작은 즉치를 더하는 걸음이 그림자를
//!   64 비트 유도 변수로 잇는다. 기본값은 켬, `0` 이나 `off` 면 끈다.
//! - `POLYTIME_LLVM_AOT_TAINT`: `1` 이면 프레임 주소를 자기 프레임 고정 칸에 담는
//!   저장을 받아들여 더 많은 프레임을 옮긴다 ([`crate::frame`]).

use ::std::{format, string::String};

/// 기본 인라인 문턱.
///
/// 게스트 몸체는 작은 레코드가 많고, 반복자 `next` 같은 레코드가 호출자
/// 안으로 들어가야 반복문이 한 덩어리가 된다. 1000 에서 W1, W2 가 가장 빠르고
/// 방출 시간은 LLVM 기본값보다 약 20 초 길다.
pub(crate) const INLINE: u32 = 1000;

/// 방출 선택지 묶음.
#[derive(Clone, Debug)]
pub(crate) struct Tuning {
    /// LLVM 인라인 문턱. `None` 이면 LLVM 기본값이다.
    pub(crate) inline: Option<u32>,
    /// `alwaysinline` 을 붙이는 단계 수 상한. 0 은 이 속성을 끈다.
    pub(crate) always: u32,
    /// 선형 메모리 기준 인자에 크기와 정렬 속성을 더하는지.
    pub(crate) memory: bool,
    /// 옮긴 프레임을 진입 때 0 으로 채우는지.
    pub(crate) zero: bool,
    /// 32 비트 덧셈 주소를 64 비트 합으로 접근에 넘기는지.
    pub(crate) wide: bool,
    /// 같은 레지스터 즉치 걸음에서 그림자를 잇는지.
    pub(crate) chain: bool,
    /// 프레임 주소를 자기 프레임 칸에 담는 저장을 받아들이는지.
    pub(crate) taint: bool,
}

fn var(name: &str) -> Option<String> {
    ::std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// 환경 변수에서 선택지를 읽는다.
pub(crate) fn read() -> Tuning {
    let inline = match self::var("POLYTIME_LLVM_AOT_INLINE") {
        Some(value) if value == "off" => None,
        Some(value) => value.parse().ok().or(Some(INLINE)),
        None => Some(INLINE),
    };
    Tuning {
        inline,
        always: self::var("POLYTIME_LLVM_AOT_ALWAYS")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0),
        memory: self::var("POLYTIME_LLVM_AOT_MEMORY").is_some_and(|value| value == "1"),
        zero: self::var("POLYTIME_LLVM_AOT_ZERO").is_none_or(|value| value != "off"),
        wide: self::var("POLYTIME_LLVM_AOT_WIDE").is_none_or(|value| value != "0" && value != "off"),
        chain: self::var("POLYTIME_LLVM_AOT_CHAIN").is_none_or(|value| value != "0" && value != "off"),
        taint: self::var("POLYTIME_LLVM_AOT_TAINT").is_some_and(|value| value == "1"),
    }
}

impl Tuning {
    /// 캐시 열쇠에 넣는 문장.
    pub(crate) fn describe(&self) -> String {
        format!(
            "inline={:?}|always={}|memory={}|zero={}|wide={}|chain={}|taint={}",
            self.inline, self.always, self.memory, self.zero, self.wide, self.chain, self.taint
        )
    }
}
