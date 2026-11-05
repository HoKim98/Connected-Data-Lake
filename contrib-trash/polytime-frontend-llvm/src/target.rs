//! PolyASM IR 을 LLVM 23 으로 대상 기계 코드까지 옮긴다: 이 frontend 가
//! 맡은 `source -> PolyASM IR -> target` 의 target 방향. LLVM IR 은 이 crate
//! 안의 한 단계이고, 답은 대상 기계 코드다.
//!
//! 레코드 하나가 `internal` 함수 하나가 되고 (호출 규약은 조율 값이
//! 정한다), 게스트 레지스터는 SSA 값이 된다. 함수의 인자와 반환값은 [`flow`] 가
//! 프로그램 전체에서 푼 레지스터 흐름으로 정한다. 기본 트랩 방식에서 반환값은
//! 답 레지스터만 담는다: 답 0 개는 `void`, 1 개는 `i64`, 여럿은 `{ i64... }`
//! 다. 대상 코드는 host machine 의 외부 약속을 따른다: 작업 역할 진입점,
//! 매니페스트 읽기 함수, 힙 진입점 두 개, 스레드 지역 선형 메모리 기준, 번호별
//! host 호출 기호.
//!
//! 번역은 여러 스레드가 나눠 한다:
//! 1. 이미지를 해독하고 모듈 문장 한 개로 옮긴다 ([`module`]). 32 비트 주소
//!    덧셈이나 답이 반복 내내 같은 무부호 비교 가지를 담은 반복은 반복 앞
//!    조건으로 고르는 두 벌로 옮긴다 ([`twin`]). 프레임은 [`frame`] 이 정한
//!    구역마다 `alloca` 로 옮기고, 함수마다 반환 블록 하나가 답을 만든다.
//! 2. [`split`] 이 호출 그래프로 모듈을 조각 여럿으로 나눈다. 호출자 하나에
//!    붙는 함수는 호출자와 같은 조각에 들고, 여러 곳이 부르는 작은 함수는
//!    부르는 조각마다 지역 사본으로 들어간다. 뜨거운 반복의 인라인 결정은 한
//!    모듈일 때와 같다.
//! 3. [`codegen`] 이 조각마다 LLVM 문맥 하나를 만들어 스레드마다 읽고,
//!    `default<O3>` 와 인라인 문턱으로 최적화하고, 객체를 낸다. 되돌이 가지가 0
//!    개인 큰 초기화 함수는 `default<O1>` 과 빠른 명령 선택으로 낸다.
//!
//! 조각 객체는 이미지의 대상 절(`Native*` 절) 하나씩이 된다. 모든 레코드를
//! 진입 전에 객체 하나로 잇고 그 객체를 두는 일은 ahead-of-time backend 의
//! 형태다.
//!
//! 설정 필드의 조각 디렉터리는 두 층을 둔다 ([`cache`]): 이미지 바이트와
//! 선택지의 지문으로 찾는 조각 객체 묶음, 그리고 조각 문장의 지문으로 찾는 조각
//! 객체. 쓸 스레드가 넷보다 적으면 모듈 한 개로 컴파일한다.

mod cache;
mod codegen;
mod flow;
mod frame;
mod image;
mod lower;
mod module;
mod split;
pub(crate) mod tune;
mod twin;

use ::std::{fs, path::Path, string::String, time::Instant, vec::Vec};

use ::polytime_machine_host::library::OffloadBinding;
use ::wasm_direct_core::{error::error, result::Result};

use crate::consts::target::root::{
    IMAGES, MIN_SPLIT_THREADS, PART_COUNT, PARTS, SLOT_FIELDS, SLOTS,
    SLOTS_SYMBOL,
};

/// 칸 표에 넣을 값. 묶음 `i` 는 `i * SLOT_FIELDS` 부터 진입점, 문맥, 접근 관문
/// 진입점, 쪽 표 포인터 칸 주소, 쪽 표 기준 칸 주소, 쪽 수 칸 주소를 차례로
/// 둔다.
pub(crate) fn offload_slots(offloads: &[OffloadBinding]) -> Vec<u64> {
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

/// 칸 표 전역과 그 주소를 돌려주는 진입점의 모듈 문장. 표의 초기값이
/// [`offload_slots`] 값이다: 번역하는 프로세스가 묶음을 연 프로세스이고, 그
/// 프로세스가 객체를 연다.
pub(crate) fn slot_table(offloads: &[OffloadBinding]) -> String {
    if offloads.is_empty() {
        return String::new();
    }
    let words = self::offload_slots(offloads)
        .into_iter()
        .map(|word| ::std::format!("i64 {}", word.cast_signed()))
        .collect::<Vec<_>>()
        .join(", ");
    ::std::format!(
        "{SLOTS} = internal global [{} x i64] [{words}], align 8\n\
         define ptr @{SLOTS_SYMBOL}() #1 {{\nentry:\n  ret ptr {SLOTS}\n}}\n\n",
        offloads.len() * SLOT_FIELDS
    )
}

/// 칸 표에서 묶음 `binding` 의 `field` 칸을 가리키는 상수 주소 식.
pub(crate) fn slot_address(
    offloads: &[OffloadBinding],
    binding: usize,
    field: usize,
) -> String {
    ::std::format!(
        "getelementptr inbounds ([{} x i64], ptr {SLOTS}, i64 0, i64 {})",
        offloads.len() * SLOT_FIELDS,
        binding * SLOT_FIELDS + field
    )
}

/// 이미지 하나의 번역이 받는 것.
pub(crate) struct Translating<'a> {
    /// 고정 폭 `.poly` 컨테이너.
    pub(crate) container: &'a [u8],
    /// 조율 값.
    pub(crate) tuning: &'a tune::Tuning,
    /// 상주 실행이 받는 호출 자리 묶음.
    pub(crate) offloads: &'a [OffloadBinding],
}

/// 컨테이너 한 개를 대상 객체 여럿으로 옮긴다. 조각마다 객체 하나다.
#[allow(clippy::too_many_lines)]
pub(crate) fn translate(translating: &Translating<'_>) -> Result<Vec<Vec<u8>>> {
    let &Translating {
        container,
        tuning,
        offloads,
    } = translating;
    let started = Instant::now();
    let native = ::polytime_machine_host::NativeMachine::default();
    let statuses = module::Statuses {
        returned: native.status_returned,
        trapped: native.status_trapped,
        declined: native.status_declined,
        stops: tuning.stops,
    };
    codegen::initialize();
    let cpu = &tuning.cpu;
    let mut split = tuning.split.clone();
    let hot = codegen::Pipeline {
        passes: tuning.level.clone(),
        inline: tuning.inline,
        codegen: ::inkwell::OptimizationLevel::Aggressive,
    };
    let flat = codegen::Pipeline {
        passes: tuning.flat.clone(),
        inline: None,
        codegen: tuning.flat_codegen,
    };
    let options = tuning.options.clone();
    let available =
        ::std::thread::available_parallelism().map_or(1, usize::from);
    // 열쇠는 요청한 나누기 선택지로 만든다: 한 코어에 묶인 실행(`taskset`)도
    // 여러 스레드가 조각으로 컴파일해 둔 객체를 그대로 연다. 두 방식의 결과는
    // 같은 프로그램이다. 스레드가 적으면 사본이 늘리는 일이 나눠 얻는 시간보다
    // 크다: 모듈 한 개로 컴파일한다.
    // 묶음의 값은 칸 표의 초기값이므로 열쇠에 모두 든다.
    let choices = ::std::format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{:?}|{:?}|{:?}|{:?}|{:?}|{}|{}|{:?}|{:?}",
        codegen::REVISION,
        tuning.triple,
        cpu.name,
        cpu.features,
        hot.describe(),
        flat.describe(),
        statuses.returned,
        statuses.trapped,
        statuses.declined,
        ::polytime_core::geometry::stack_top_for(
            ::polyasm_format::syscall::PointerWidth::Bits32
        ),
        ::polytime_core::geometry::stack_top_for(
            ::polyasm_format::syscall::PointerWidth::Bits64
        ),
        (
            ::polytime_core::geometry::stack_base_for(
                ::polyasm_format::syscall::PointerWidth::Bits32
            ),
            ::polytime_core::geometry::stack_base_for(
                ::polyasm_format::syscall::PointerWidth::Bits64
            ),
        ),
        options,
        tuning.from_ir,
        tuning.describe(),
        split.describe(),
        tuning.explain.is_some(),
        offloads,
    );
    if available < MIN_SPLIT_THREADS {
        split.enabled = false;
    }
    let images = tuning.cache.as_ref().map(|cache| {
        cache.join(IMAGES).join(cache::part_stamp(
            "",
            &choices,
            &self::image_text(container),
        ))
    });
    if let Some(held) = images.as_deref().and_then(self::reused) {
        ::wasm_direct_core::tracing::info!(
            "polytime-frontend-llvm: reused {} parts ({:.3}s)",
            held.len(),
            started.elapsed().as_secs_f64()
        );
        return Ok(held);
    }

    // 설정 필드의 `from_ir` 는 방출한 IR 파일을 그대로 입력으로 쓴다. 상주
    // 호출 묶음이 있는 이미지는 언제나 이미지에서 옮긴다.
    let from_ir = if offloads.is_empty() {
        tuning.from_ir.as_ref()
    } else {
        None
    };
    // (레코드 수, 옮긴 프레임 수, 특수화 수, 작업 수)
    let (text, counts, decoded, lowered) = if let Some(path) = from_ir {
        let text = fs::read_to_string(path).map_err(|failure| {
            error!(
                InvalidData,
                "{} reads as UTF-8 IR with {failure}",
                path.display()
            )
        })?;
        let read = started.elapsed();
        (text, (0, 0, 0, 0), read, read)
    } else {
        let opened = image::open(container)?;
        let decoded = started.elapsed();
        let built = module::build(
            &opened,
            statuses,
            available.min(16),
            tuning,
            offloads,
        )?;
        let counts =
            (built.records, built.promoted, built.specials, built.works);
        (built.text, counts, decoded, started.elapsed())
    };
    if let Some(keep) = &tuning.keep {
        let _ = fs::create_dir_all(keep);
        let _ = fs::write(keep.join("module.ll"), text.as_bytes());
    }
    // 차가운 인라인 문턱을 뜨거운 문턱과 같게 둔다: `-inline-threshold` 를
    // 명령줄로 주던 때와 같은 인라인 결정을 낸다.
    codegen::command_line(tuning.inline, options.as_deref());
    let layout = split::plan(&text, &split, available, tuning.explains_units());
    let planned = started.elapsed();
    // 조각 객체 열쇠에는 코드 생성에 닿는 선택지만 넣는다. 나머지는 조각 문장에
    // 모두 드러나므로, 입력 이미지나 번역 규칙이 바뀌어도 문장이 같은 조각은
    // 다시 쓴다.
    let part_choices = ::std::format!(
        "{}|{}|{}|{:?}|{}",
        tuning.triple,
        cpu.name,
        cpu.features,
        options,
        codegen::REVISION
    );
    let parts = tuning.cache.as_ref().map(|cache| cache.join(PARTS));
    let store = codegen::Store {
        cache: parts.as_deref(),
        choices: part_choices,
        keep: tuning.keep.as_deref(),
    };
    let (objects, summary) = codegen::compile_parts(&codegen::Compiling {
        layout: &layout,
        target: codegen::Targeted {
            triple: &tuning.triple,
            cpu,
        },
        hot: &hot,
        flat: &flat,
        threads: available,
        store: &store,
        explain: tuning.explains(),
    })?;
    if let Some(parts) = &parts {
        cache::prune(parts);
    }
    if let Some(images) = &images {
        self::kept(images, &objects);
    }
    let flat_parts = layout.parts.iter().filter(|part| part.flat).count();
    ::wasm_direct_core::tracing::info!(
        "polytime-frontend-llvm: {} records ({} frames promoted, {} specialized), {} works, cpu {}, decode {:.2}s, lower {:.2}s, split {:.2}s ({} parts, {} flat, {} functions kept, {} dropped, {} of {} lines imported), compile {:.2}s on {} threads ({} parts reused; sums: render {:.2}s, parse {:.2}s, optimize {:.2}s, codegen {:.2}s; longest part {} {:.2}s), total {:.2}s",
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
        started.elapsed().as_secs_f64(),
    );
    Ok(objects)
}

/// 이미지 바이트를 지문에 넣는 문장으로 읽는다: 길이와 두 접기.
fn image_text(container: &[u8]) -> String {
    let mut first = 0xcbf2_9ce4_8422_2325_u64;
    let mut second = 0x9e37_79b9_7f4a_7c15_u64;
    for byte in container {
        first ^= u64::from(*byte);
        first = first.wrapping_mul(0x0000_0100_0000_01b3);
        second =
            (second ^ u64::from(*byte)).wrapping_mul(0xff51_afd7_ed55_8ccd);
        second ^= second >> 29;
    }
    ::std::format!("{first:016x}{second:016x}-{:x}", container.len())
}

/// 이미지 지문 디렉터리에 둔 조각 객체 묶음을 읽는다.
fn reused(directory: &Path) -> Option<Vec<Vec<u8>>> {
    let count: usize = fs::read_to_string(directory.join(PART_COUNT))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    (0..count)
        .map(|number| {
            fs::read(directory.join(::std::format!("{number}.o"))).ok()
        })
        .collect()
}

/// 조각 객체 묶음을 이미지 지문 디렉터리에 둔다. 두는 일이 멈춰도 번역
/// 결과는 그대로다.
fn kept(directory: &Path, objects: &[Vec<u8>]) {
    if fs::create_dir_all(directory).is_err() {
        return;
    }
    for (number, object) in objects.iter().enumerate() {
        if fs::write(directory.join(::std::format!("{number}.o")), object)
            .is_err()
        {
            return;
        }
    }
    let _ = fs::write(
        directory.join(PART_COUNT),
        ::std::format!("{}", objects.len()),
    );
}
