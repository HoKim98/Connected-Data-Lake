//! 컨테이너 한 개를 방출기가 읽는 형태로 연다.
//!
//! 링크는 두 번 일어난다. [`Bodies::open`] 이 단계 배열을 만들며 한 번,
//! 작업 표와 간접 호출 대상 집합을 얻으려고 여기서 한 번 더 링크한다. 두
//! 링크는 같은 힙 경계를 받으므로 같은 배치를 낸다.

use ::std::{collections::BTreeMap, string::String, vec::Vec};

use ::polyasm_format::{
    SectionKind, executable, syscall::PointerWidth, work::Table,
};
use ::polytime_backend_jit::analysis::Bodies;
use ::polytime_core::portable::{container, link};
use ::wasm_direct_core::{error::bail, error::error, result::Result};

/// 방출에 필요한 이미지의 모든 사실.
pub(crate) struct Image {
    /// 링크하고 해독한 모든 레코드의 단계.
    pub(crate) bodies: Bodies,
    /// 작업 수명 주기 표.
    pub(crate) lifecycle: Table,
    /// 게스트 주소 폭.
    pub(crate) width: PointerWidth,
    /// 진입마다 게스트 스택 포인터가 시작하는 주소.
    pub(crate) stack: u64,
    /// 간접 호출이 닿는 함수 시작 프로그램 카운터.
    pub(crate) addressed: Vec<u32>,
    /// 레코드 번호에서 몸체 순번으로 가는 표.
    pub(crate) by_record: BTreeMap<u32, usize>,
    /// 몸체마다 선언한 인자가 차지하는 레지스터 비트.
    pub(crate) declared_params: Vec<u64>,
    /// 몸체마다 선언한 답이 차지하는 레지스터 비트.
    pub(crate) declared_returns: Vec<u64>,
}

/// 선언된 ABI 값 목록이 차지하는 레지스터 비트.
///
/// 각 값은 공통 슬롯 번호를 소비하고 형식에 따라 x 또는 f 뱅크를 고른다.
/// 128 비트 정수는 연속한 정수 슬롯 두 개를 쓴다.
fn declared_mask(values: &[::polyasm_format::executable::AbiParam]) -> u64 {
    use ::polyasm_format::executable::{Purpose, ScalarType};
    let mut mask = 0_u64;
    let mut slot = 0_u32;
    for value in values {
        if matches!(value.purpose, Purpose::StructArgument) {
            continue;
        }
        let (width, bank) = match value.ty {
            ScalarType::I128 => (2, 0),
            ScalarType::F16 | ScalarType::F32 | ScalarType::F64 | ScalarType::F128 => (1, 32),
            _ => (1, 0),
        };
        for _ in 0..width {
            if slot < 16 {
                mask |= 1_u64 << (bank + slot);
            }
            slot += 1;
        }
    }
    mask
}

impl Image {
    /// 레코드 한 개의 이름을 돌려준다.
    pub(crate) fn name_of(&self, record: u32) -> Option<String> {
        let index = *self.by_record.get(&record)?;
        let body = self.bodies.bodies().get(index)?;
        ::core::str::from_utf8(self.bodies.name(body))
            .ok()
            .map(String::from)
    }
}

/// 컨테이너 바이트를 연다.
pub(crate) fn open(bytes: &[u8]) -> Result<Image> {
    let width = self::pointer_width(bytes)?;
    let container::ExecutableContainer { header, sections } =
        container::decode(bytes)
            .map_err(|failure| error!(InvalidData, "PolyASM container: {failure}"))?;
    let heap_end = ::polytime_core::geometry::stack_base_for(width);
    let linked = link::link(link::Linkable {
        sections: &sections,
        header,
        heap_end,
    })
    .map_err(|failure| error!(InvalidData, "PolyASM link: {failure}"))?;
    let Some(lifecycle) = linked.lifecycle else {
        bail!(
            InvalidData,
            "the image lacks a work table, and the role entries require one"
        )
    };
    if lifecycle.heap_alloc == ::polyasm_format::work::NO_FUNCTION {
        bail!(
            InvalidData,
            "the image lacks a guest heap allocator, and the role entries require one"
        )
    }
    let Some(stack) = ::polytime_core::geometry::stack_top_for(width) else {
        bail!(InvalidData, "this host lacks a private guest stack window")
    };
    let bodies = Bodies::open(bytes)?;
    let mut by_record = BTreeMap::new();
    for (index, body) in bodies.bodies().iter().enumerate() {
        by_record.entry(body.record).or_insert(index);
    }
    // 간접 호출이 닿는 함수: 데이터에 적힌 함수 주소와 코드가 값으로 만드는
    // 함수 주소. 직접 호출의 재배치는 호출 대상만 정하므로 이 집합 밖에 둔다.
    let mut starts = ::std::collections::BTreeSet::new();
    for body in bodies.bodies() {
        starts.insert(body.pc);
    }
    let mut addressed: Vec<u32> = linked.pointers.iter().map(|(_, start)| *start).collect();
    for step in bodies.steps() {
        let value = match step.opcode {
            ::polyasm_format::executable::Opcode::Xpcadd
            | ::polyasm_format::executable::Opcode::FunctionAddress => Some(step.address),
            ::polyasm_format::executable::Opcode::Xconst32
            | ::polyasm_format::executable::Opcode::Xconst64 => u32::try_from(step.immediate).ok(),
            _ => None,
        };
        if let Some(value) = value
            && starts.contains(&value)
        {
            addressed.push(value);
        }
    }
    addressed.sort_unstable();
    addressed.dedup();
    let mut declared_params = ::std::vec![0_u64; bodies.bodies().len()];
    let mut declared_returns = ::std::vec![0_u64; bodies.bodies().len()];
    for function in &linked.functions {
        if let Some(index) = by_record.get(&function.record) {
            declared_params[*index] = self::declared_mask(&function.params);
            declared_returns[*index] = self::declared_mask(&function.returns);
        }
    }
    Ok(Image {
        bodies,
        lifecycle,
        width,
        stack,
        addressed,
        by_record,
        declared_params,
        declared_returns,
    })
}

/// 실행 구획이 적은 게스트 주소 폭을 읽는다.
fn pointer_width(bytes: &[u8]) -> Result<PointerWidth> {
    let opened = container::decode(bytes)
        .map_err(|failure| error!(InvalidData, "PolyASM container: {failure}"))?;
    let mut sections = opened.sections.iter().filter(|section| {
        section.standardized_kind() == SectionKind::PolytimeExecutable
    });
    let Some(section) = sections.next() else {
        bail!(InvalidData, "PolyASM requires an executable section")
    };
    if sections.next().is_some() {
        bail!(InvalidData, "PolyASM requires one executable section")
    }
    let image = executable::decode(section)
        .or_else(|_| executable::decode_compiler_image(section))
        .map_err(|failure| error!(InvalidData, "PolyASM executable: {failure}"))?;
    image
        .pointer_width()
        .ok_or_else(|| error!(InvalidData, "PolyASM requires a pointer width"))
}
