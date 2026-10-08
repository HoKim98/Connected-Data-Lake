//! PolyASM 이미지를 LLVM 21 로 미리 컴파일해 AOT 레인이 여는 공유 객체로 만든다.
//!
//! 레코드 하나가 `internal fastcc` 함수 하나가 되고, 게스트 레지스터는 SSA
//! 값이 된다. 함수의 인자와 반환값은 [`flow`] 가 프로그램 전체에서 푼
//! 레지스터 흐름으로 정한다. 기본 트랩 방식에서 반환값은 답 레지스터만 담는다:
//! 답 0 개는 `void`, 1 개는 `i64`, 여럿은 `{ i64... }` 다. 인라인 문턱 기본값은
//! [`tune::INLINE`] 이다. 공유 객체는 machine-host 방출기와 같은 외부
//! 계약을 따른다: 작업 역할 진입점, 매니페스트 읽기 함수, 힙 진입점 두 개,
//! 스레드 지역 선형 메모리 기준, 번호별 host 호출 기호.
//!
//! 컴파일은 여러 스레드가 나눠 한다:
//! 1. 이미지를 해독하고 모듈 문장 한 개로 옮긴다 ([`module`]). 32 비트 주소 덧셈이나 답이
//!    반복 내내 같은 무부호 비교 가지를 담은 반복은 반복 앞 조건으로 고르는 두 벌로
//!    옮긴다 ([`twin`]). 프레임은 [`frame`] 이
//!    정한 구역마다 `alloca` 로 옮기고, 함수마다 반환 블록 하나가 답을 만든다.
//! 2. [`split`] 이 호출 그래프로 모듈을 조각 여럿으로 나눈다. 호출자 하나에 붙는
//!    함수는 호출자와 같은 조각에 들고, 여러 곳이 부르는 작은 함수는 부르는 조각마다
//!    지역 사본으로 들어간다. 뜨거운 반복의 인라인 결정은 한 모듈일 때와 같다.
//! 3. [`codegen`] 이 조각마다 LLVM 문맥 하나를 만들어 스레드마다 읽고, `default<O3>` 와
//!    인라인 문턱으로 최적화하고, 객체를 낸다. 되돌이 가지가 없는 큰 초기화 함수는
//!    `default<O1>` 과 빠른 명령 선택으로 낸다.
//! 4. 객체들을 한 번에 링크한다.
//!
//! 저장소는 붙은 wasm-direct-fs 뿌리의 `artifacts/aot/` 이고 두 층이다 ([`cache`]):
//! 입력 이미지의 객체 열쇠와 선택지 지문으로 찾는 공유 객체, 그리고 조각 문장의
//! 지문으로 찾는 조각 객체 (`artifacts/aot/parts/`). 방출기를 다시 빌드하거나 함수
//! 하나를 고치면 문장이 바뀐 조각만 다시 컴파일한다. 쓸 수 있는 스레드가 넷보다
//! 적으면 모듈 한 개로 컴파일하고, 공유 객체 열쇠는 요청한 나누기 선택지를 쓴다.
//! 그래서 한 코어에 묶인 실행도 여러 스레드가 만든 공유 객체를 연다.
//!
//! 상주 호출 묶음이 있는 이미지도 같은 저장소를 쓴다. 방출한 코드는 묶음의 진입점,
//! 문맥, 접근 관문 주소를 칸 표 ([`OFFLOAD_SLOTS_SYMBOL`]) 에서 읽고, 런타임이 공유
//! 객체를 연 직후 그 표를 채운다. 공유 객체 열쇠에는 묶음의 모양 (호출 자리, 대상,
//! 호출 방식, 접근 관문 여부) 이 든다.
//!
//! 방출 선택지는 같은 뿌리의 조율 기록 `tuning/llvm-aot.json` 에서 읽는다
//! ([`tune::knob`]):
//! - `cpu`, `features`: 코드 생성 대상. 기본값은 이 호스트의 CPU 와 기능이다.
//! - `level`: 패스 파이프라인. 기본값은 `default<O3>`.
//! - `keep`: 있으면 방출한 IR (`module.ll`), 조각 문장 (`parts/p<번호>.ll`), 최적화한
//!   IR (`opt.<번호>.ll`) 을 공유 객체 디렉터리에 둔다.
//! - `split`: 조각 나누기 선택지 ([`split::Settings`]).
//! - `flat`, `flat_codegen`: 되돌이 가지가 없는 큰 함수 조각의 패스 파이프라인(기본
//!   `default<O1>`)과 코드 생성 수준(기본 0).
//! - `explain`: 조각마다 크기와 단계 시간을 표준 오류에 적는다. `2` 면 큰 단위 목록도
//!   적는다.
//! - `from_ir`: 이미지 대신 이 fs 파일의 IR 을 입력으로 쓴다. 같은 IR 로 나누기
//!   선택지와 파이프라인을 견줄 때 쓴다.
//! - `trap`: `status` 면 트랩 상태를 진입점까지 돌려보낸다. 기본값은 트랩 자리에서
//!   `ud2` 로 멈추는 것이다.
//! - `options`: LLVM 명령줄 선택지 (예: `-unroll-runtime`).
//! - `guest_frames`: 있으면 모든 프레임을 게스트 메모리에 둔다.
//! - `inline`, `always`, `memory`, `zero`, `taint`: [`tune`] 이 읽는 조율 선택지.

mod cache;
mod codegen;
mod flow;
mod frame;
mod image;
mod lower;
mod module;
mod split;
mod tune;
mod twin;

use ::std::{fs, path::Path, time::Instant};

use ::wasm_direct_core::result::Result;

/// 조각 나누기를 쓰는 최소 스레드 수.
const MIN_SPLIT_THREADS: usize = 4;

pub use ::polytime_machine_host::library::OffloadBinding;

/// 상주 호출 묶음이 있는 공유 객체가 내보내는 진입점. 부르면 칸 표의 주소를 돌려준다.
/// 표는 묶음마다 [`SLOT_FIELDS`] 칸을 차지하고, 런타임이 공유 객체를 연 직후
/// [`offload_slots`] 값을 써 넣는다. 방출한 코드는 진입점, 문맥, 접근 관문 주소를 모두
/// 이 표에서 읽으므로 코드는 실행마다 같고, 공유 객체 캐시가 그 코드를 다시 쓴다.
pub const OFFLOAD_SLOTS_SYMBOL: &str = "polytime_offload_slots";

/// 묶음 하나가 칸 표에서 차지하는 칸 수.
pub const SLOT_FIELDS: usize = 6;

/// 칸 표 전역의 이름.
pub(crate) const SLOTS: &str = "@polytime.offload.slots";

/// 칸 표에 넣을 값. 묶음 `i` 는 `i * SLOT_FIELDS` 부터 진입점, 문맥, 접근 관문 진입점,
/// 쪽 표 포인터 칸 주소, 쪽 표 기준 칸 주소, 쪽 수 칸 주소를 차례로 둔다.
#[must_use]
pub fn offload_slots(offloads: &[OffloadBinding]) -> ::std::vec::Vec<u64> {
    offloads
        .iter()
        .flat_map(|binding| {
            [
                binding.entry,
                binding.context,
                binding.host_access_entry,
                binding.host_access_pages,
                binding.host_access_base,
                binding.host_access_page_count,
            ]
        })
        .collect()
}

/// 칸 표 전역과 그 주소를 돌려주는 진입점의 모듈 문장.
pub(crate) fn slot_table(offloads: &[OffloadBinding]) -> ::std::string::String {
    if offloads.is_empty() {
        return ::std::string::String::new();
    }
    ::std::format!(
        "{SLOTS} = internal global [{} x i64] zeroinitializer, align 8\n\
         define ptr @{OFFLOAD_SLOTS_SYMBOL}() #1 {{\nentry:\n  ret ptr {SLOTS}\n}}\n\n",
        offloads.len() * SLOT_FIELDS
    )
}

/// 칸 표에서 묶음 `binding` 의 `field` 칸을 가리키는 상수 주소 식.
pub(crate) fn slot_address(offloads: &[OffloadBinding], binding: usize, field: usize) -> ::std::string::String {
    ::std::format!(
        "getelementptr inbounds ([{} x i64], ptr {SLOTS}, i64 0, i64 {})",
        offloads.len() * SLOT_FIELDS,
        binding * SLOT_FIELDS + field
    )
}

/// 공유 객체 캐시 열쇠에 드는 묶음의 모양: 호출 자리, 대상, 호출 방식, 접근 관문 여부.
/// 주소 값은 칸 표로 가므로 열쇠에 들지 않는다.
fn binding_shape(offloads: &[OffloadBinding]) -> ::std::string::String {
    let mut shape = ::std::string::String::new();
    for binding in offloads {
        shape.push_str(&::std::format!(
            "{}:{}:{}:{}:{};",
            binding.caller_record,
            binding.call_pc,
            binding.callee_record,
            binding.linear,
            binding.host_access_entry != 0
        ));
    }
    shape
}

/// 가벼운 파이프라인의 코드 생성 수준. 기본값 0 은 빠른 명령 선택을 쓴다: 되돌이
/// 가지가 없는 큰 함수는 한 번 지나가므로 코드 품질보다 코드 생성 시간이 크다.
fn flat_codegen() -> ::inkwell::OptimizationLevel {
    match tune::knob("flat_codegen").as_deref() {
        Some("1") => ::inkwell::OptimizationLevel::Less,
        Some("2") => ::inkwell::OptimizationLevel::Default,
        Some("3") => ::inkwell::OptimizationLevel::Aggressive,
        _ => ::inkwell::OptimizationLevel::None,
    }
}

/// 컨테이너 한 개를 공유 객체 한 개로 컴파일한다.
///
/// 세 번째 인자는 machine-host 방출기가 몸체에 거는 패스 정책이다. 이
/// 방출기는 해독한 단계를 그대로 옮기고 최적화를 LLVM 에 맡기므로, 이 인자는
/// 서명을 machine-host 방출기와 맞추는 자리다.
#[allow(clippy::too_many_lines)]
pub fn compile_shared_object(
    poly: &Path,
    out: &Path,
    _shape: &::polytime_backend_jit::analysis::ShapeOptions,
) -> Result<()> {
    compile_with_offloads(poly, out, _shape, &[])
}

pub fn compile_with_offloads(
    poly: &Path,
    out: &Path,
    _shape: &::polytime_backend_jit::analysis::ShapeOptions,
    offloads: &[OffloadBinding],
) -> Result<()> {
    let started = Instant::now();
    let native = ::polytime_machine_host::options::NativeMachineOptions::default();
    let statuses = module::Statuses {
        returned: native.status_returned,
        trapped: native.status_trapped,
    };
    codegen::initialize();
    let cpu = codegen::Cpu::chosen();
    let tuning = tune::read();
    let mut split = split::Settings::read();
    let level = tune::knob("level").unwrap_or_else(|| ::std::string::String::from("default<O3>"));
    let hot = codegen::Pipeline {
        passes: level.clone(),
        inline: tuning.inline,
        codegen: ::inkwell::OptimizationLevel::Aggressive,
    };
    let flat = codegen::Pipeline {
        passes: tune::knob("flat").unwrap_or_else(|| ::std::string::String::from("default<O1>")),
        inline: None,
        codegen: self::flat_codegen(),
    };
    let options = tune::knob("options");
    let available = ::std::thread::available_parallelism().map_or(1, usize::from);
    let choices = ::std::format!(
        "{}|{}|{}|{}|{}|{}|{}|{:?}|{:?}|{:?}|{:?}|{:?}|{}|{}|{}|{:?}",
        codegen::REVISION,
        cpu.name,
        cpu.features,
        hot.describe(),
        flat.describe(),
        statuses.returned,
        statuses.trapped,
        ::polytime_core::geometry::stack_top_for(::polyasm_format::syscall::PointerWidth::Bits32),
        ::polytime_core::geometry::stack_top_for(::polyasm_format::syscall::PointerWidth::Bits64),
        (
            ::polytime_core::geometry::stack_base_for(::polyasm_format::syscall::PointerWidth::Bits32),
            ::polytime_core::geometry::stack_base_for(::polyasm_format::syscall::PointerWidth::Bits64),
            tune::knob("trap"),
        ),
        options,
        tune::knob("guest_frames"),
        tuning.describe(),
        split.describe(),
        level,
        tune::knob("from_ir").map(|name| {
            let key = cache::store().and_then(|store| store.stat(&name).ok()).map(|stat| stat.object);
            (name, key)
        }),
    ) + &self::binding_shape(offloads);
    // 열쇠는 요청한 나누기 선택지로 만든다: 한 코어에 묶인 실행(`taskset`)도 여러 스레드가
    // 조각으로 컴파일해 둔 공유 객체를 그대로 연다. 두 방식의 결과는 같은 프로그램이다.
    // 스레드가 적으면 사본이 늘리는 일이 나눠 얻는 시간보다 크다: 모듈 한 개로 컴파일한다.
    if available < MIN_SPLIT_THREADS {
        split.enabled = false;
    }
    let root = cache::store();
    let directory = root.map(|root| cache::directory(root, poly, &choices));
    if let (Some(root), Some(directory)) = (root, &directory)
        && cache::reuse(root, directory, out)
    {
        ::std::eprintln!(
            "polytime-llvm-aot: reused {directory}/module.so ({:.3}s)",
            started.elapsed().as_secs_f64()
        );
        return Ok(());
    }

    // 조율 기록의 `from_ir` 는 방출한 IR 의 fs 파일을 그대로 입력으로 쓴다. 조각
    // 나누기와 파이프라인을 같은 IR 로 견줄 때 쓴다.
    let from_ir = if offloads.is_empty() { tune::knob("from_ir") } else { None };
    // (레코드 수, 옮긴 프레임 수, 특수화 수, 작업 수)
    let (text, counts, decoded, lowered) = if let Some(name) = &from_ir {
        let bytes = root.ok_or_else(|| ::wasm_direct_core::error::error!(NotFound, "no wasm-direct-fs root holds {name}"))?
            .read(name)?;
        let text = ::std::string::String::from_utf8(bytes)
            .map_err(|_| ::wasm_direct_core::error::error!(InvalidData, "{name} holds no UTF-8 IR"))?;
        let read = started.elapsed();
        (text, (0, 0, 0, 0), read, read)
    } else {
        let bytes = fs::read(poly)?;
        let opened = image::open(&bytes)?;
        let decoded = started.elapsed();
        let built = module::build(&opened, statuses, available.min(16), &tuning, offloads)?;
        let counts = (built.records, built.promoted, built.specials, built.works);
        (built.text, counts, decoded, started.elapsed())
    };
    let keep = tune::knob("keep").and(directory.clone());
    if let (Some(root), Some(directory)) = (root, &keep) {
        let _ = root.write(&::std::format!("{directory}/module.ll"), text.clone().into_bytes());
    }
    // 차가운 인라인 문턱을 뜨거운 문턱과 같게 둔다: `-inline-threshold` 를 명령줄로
    // 주던 때와 같은 인라인 결정을 낸다.
    codegen::command_line(tuning.inline, options.as_deref());
    let layout = split::plan(&text, &split, available);
    let planned = started.elapsed();
    // 조각 객체 열쇠에는 코드 생성에 닿는 선택지만 넣는다. 나머지는 조각 문장에
    // 모두 드러나므로, 입력 이미지나 방출기가 바뀌어도 문장이 같은 조각은 다시 쓴다.
    let part_choices = ::std::format!(
        "{}|{}|{:?}|{}",
        cpu.name,
        cpu.features,
        options,
        codegen::REVISION
    );
    let store = codegen::Store { root, scratch: cache::scratch(out), choices: part_choices, keep };
    let (objects, summary) = codegen::compile_parts(&layout, &cpu, &hot, &flat, available, &store)?;
    let linked = codegen::link(&objects, out)?;
    match (root, &directory) {
        (Some(root), Some(directory)) => {
            cache::prune(root);
            cache::keep(root, directory, out);
        }
        _ => {
            let _ = fs::remove_dir_all(&store.scratch);
        }
    }
    let flat_parts = layout.parts.iter().filter(|part| part.flat).count();
    ::std::eprintln!(
        "polytime-llvm-aot: {} records ({} frames promoted, {} specialized), {} works, cpu {}, decode {:.2}s, lower {:.2}s, split {:.2}s ({} parts, {} flat, {} functions kept, {} dropped, {} of {} lines imported), compile {:.2}s on {} threads ({} parts reused; sums: render {:.2}s, parse {:.2}s, optimize {:.2}s, codegen {:.2}s; longest part {} {:.2}s), link {:.2}s, total {:.2}s",
        counts.0,
        counts.1,
        counts.2,
        counts.3,
        cpu.name,
        decoded.as_secs_f64(),
        (lowered - decoded).as_secs_f64(),
        (planned - lowered).as_secs_f64(),
        summary.parts,
        flat_parts,
        layout.kept,
        layout.dropped,
        layout.imported,
        layout.lines,
        summary.wall.as_secs_f64(),
        summary.threads,
        summary.reused,
        summary.render.as_secs_f64(),
        summary.sum.parse.as_secs_f64(),
        summary.sum.optimize.as_secs_f64(),
        summary.sum.codegen.as_secs_f64(),
        summary.longest.1,
        summary.longest.0.as_secs_f64(),
        linked.as_secs_f64(),
        started.elapsed().as_secs_f64(),
    );
    Ok(())
}
