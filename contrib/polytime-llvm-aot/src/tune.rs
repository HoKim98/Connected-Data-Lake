//! 방출 선택지를 조율 기록에서 읽는다.
//!
//! 조율 기록은 붙은 wasm-direct-fs 뿌리의 `tuning/llvm-aot.json` 하나다: 선택지
//! 이름에서 값으로 가는 JSON 객체이고, 비용 모형이 채우고 방출기가 프로세스마다
//! 한 번 읽는다 ([`knob`]). 기록이 값을 담은 선택지만 기본값을 바꾼다.
//!
//! - `inline`: LLVM 인라인 문턱. 기본값은 [`INLINE`] 이고 `off` 면 LLVM
//!   기본값(225)을 쓴다. `options` 에 `-inline-threshold` 가 있으면 그 값을 쓴다.
//! - `always`: 단계 수가 이 값 이하인 레코드 함수에 `alwaysinline` 을 붙인다.
//!   기본값 0 은 이 속성을 끈다.
//! - `memory`: `1` 이면 선형 메모리 기준 인자에
//!   `nonnull align 4096 dereferenceable(<스택 꼭대기>)` 를 더한다.
//! - `zero`: `off` 면 옮긴 프레임을 0 으로 채우는 일을 건너뛴다.
//! - `taint`: 프레임 주소를 자기 프레임 고정 칸에 담는 저장을 받아들여 더 많은
//!   프레임을 옮긴다 ([`crate::frame`]). 기본값은 켬이고 `0` 이면 끈다.
//! - `cpu`, `features`, `level`, `flat`, `flat_codegen`, `options`, `trap`,
//!   `guest_frames`, `split`, `explain`, `keep`, `from_ir`: 크레이트 문서가 적는
//!   코드 생성 선택지.

use ::std::{collections::BTreeMap, format, string::String, sync::OnceLock};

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
    /// 프레임 주소를 자기 프레임 칸에 담는 저장을 받아들이는지.
    pub(crate) taint: bool,
}

/// 조율 기록의 이름.
const RECORD: &str = "tuning/llvm-aot.json";

/// 조율 기록 하나의 선택지 값. 기록이 글자를 담은 이름이면 `Some` 이다.
pub(crate) fn knob(name: &str) -> Option<String> {
    static HELD: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    HELD.get_or_init(|| {
        let Some(store) = ::wasm_direct_fs::store::attached() else {
            return BTreeMap::new();
        };
        let Ok(bytes) = store.read(RECORD) else {
            return BTreeMap::new();
        };
        let Ok(::serde_json::Value::Object(fields)) = ::serde_json::from_slice::<::serde_json::Value>(&bytes) else {
            return BTreeMap::new();
        };
        fields
            .into_iter()
            .map(|(key, value)| {
                let value = match value {
                    ::serde_json::Value::String(text) => text,
                    other => other.to_string(),
                };
                (key, value)
            })
            .collect()
    })
    .get(name)
    .filter(|value| !value.is_empty())
    .cloned()
}

fn var(name: &str) -> Option<String> {
    self::knob(name)
}

/// 조율 기록에서 선택지를 읽는다.
pub(crate) fn read() -> Tuning {
    let inline = match self::var("inline") {
        Some(value) if value == "off" => None,
        Some(value) => value.parse().ok().or(Some(INLINE)),
        None => Some(INLINE),
    };
    Tuning {
        inline,
        always: self::var("always")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0),
        memory: self::var("memory").is_some_and(|value| value == "1"),
        zero: self::var("zero").is_none_or(|value| value != "off"),
        taint: self::var("taint").is_none_or(|value| value != "0"),
    }
}

impl Tuning {
    /// 캐시 열쇠에 넣는 문장.
    pub(crate) fn describe(&self) -> String {
        format!(
            "inline={:?}|always={}|memory={}|zero={}|taint={}",
            self.inline, self.always, self.memory, self.zero, self.taint
        )
    }
}
