//! IR 문장을 LLVM 21 로 최적화하고 x86_64 객체로 낸 뒤 공유 객체로 링크한다.
//!
//! 나눈 조각([`crate::split`])은 스레드마다 LLVM 문맥 하나를 만들어 따로 읽고,
//! 최적화하고, 객체를 낸다. 큰 조각부터 일을 가져가므로 가장 긴 조각이 일찍
//! 시작한다. 캐시 디렉터리가 있으면 조각 객체를 조각 문장의 지문으로 찾아 다시 쓴다.

use ::std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::Command,
    string::String,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
    vec::Vec,
};

use ::inkwell::{
    OptimizationLevel,
    context::Context,
    memory_buffer::MemoryBuffer,
    passes::PassBuilderOptions,
    targets::{
        CodeModel, FileType, InitializationConfig, RelocMode, Target,
        TargetMachine, TargetTriple,
    },
};
use ::polytime_machine_host::library::{LINKER_ARGUMENTS, LINKER_ENVIRONMENT, LINKER_PROGRAM};
use ::wasm_direct_core::{error::bail, error::error, result::Result};

use crate::split::Layout;

/// 대상 삼중항.
const TRIPLE: &str = "x86_64-unknown-linux-gnu";

/// 조각 객체 열쇠에 넣는 코드 생성 규칙 판. 링크한 LLVM, 명령줄 기본값, 객체를
/// 만드는 방식이 바뀌면 이 문장을 바꾼다.
pub(crate) const REVISION: &str =
    "llvm-21.1|parts-1|align-all-functions=6|x86-innermost-loop-align=6|inlinecold=inline|pic|two-entry-phi-fold=2";

/// 두 갈래가 만나는 phi 를 `select` 로 접는 SimplifyCFG 비용 상한 (LLVM 기본값 4).
///
/// 프레임 칸이 레지스터로 올라가면 반복자 상태의 "다 썼음" 표시 같은 값이 반복을
/// 건너는 phi 가 된다. 기본 상한은 그 갈래를 `select`, `and`, `or` 사슬로 접어 반복마다
/// 도는 의존 사슬을 만들고, 가지 예측으로 끝나던 반복이 사슬의 지연만큼 느려진다.
/// 상한 2 는 작은 갈래만 접는다.
const TWO_ENTRY_PHI_FOLDING: &str = "-two-entry-phi-node-folding-threshold";

/// 가장 안쪽 반복의 머리 정렬(2 의 거듭제곱 지수)을 정하는 LLVM X86 명령줄 선택지.
const INNERMOST_LOOP_ALIGNMENT: &str = "-x86-experimental-pref-innermost-loop-alignment";

/// 객체 뒤에 링크하는 실행 시간 라이브러리.
///
/// LLVM 코드 생성은 몸체의 연산 일부를 라이브러리 호출로 낸다. `-lc` 는 크기를
/// 실행 때 정하는 `memcpy`, `memmove`, `memcmp` 와 트랩 자리의 `write` 를 C
/// 라이브러리의 기본 기호 판에 묶는다. `-lgcc` 는 128 비트 정수와 부동소수점
/// 변환 같은 컴파일러 도움 함수를 정적으로 넣는다. 둘 다 `cc` 가 링크하는 모든
/// 호스트에 있다.
const RUNTIME_LIBRARIES: &[&str] = &["-lc", "-lgcc"];

/// 코드 생성 대상 CPU.
#[derive(Clone, Debug)]
pub(crate) struct Cpu {
    pub(crate) name: String,
    pub(crate) features: String,
}

impl Cpu {
    /// 조율 기록의 `cpu` 가 정한 이름을 쓰고, 기록이 이름을 정하기 전에는 이 호스트의
    /// CPU 와 기능을 쓴다. 공유 객체는 실행하는 호스트에서 바로 만들어지므로 호스트
    /// 기능을 기본으로 둔다.
    pub(crate) fn chosen() -> Self {
        match crate::tune::knob("cpu") {
            Some(name) if name != "native" => Self {
                name,
                features: crate::tune::knob("features").unwrap_or_default(),
            },
            _ => Self {
                name: TargetMachine::get_host_cpu_name().to_string(),
                features: TargetMachine::get_host_cpu_features().to_string(),
            },
        }
    }
}

/// 조각 하나에 거는 파이프라인.
#[derive(Clone, Debug)]
pub(crate) struct Pipeline {
    /// 패스 파이프라인 문장.
    pub(crate) passes: String,
    /// 인라인 문턱. `None` 이면 LLVM 명령줄 선택지나 수준 기본값을 쓴다.
    pub(crate) inline: Option<u32>,
    /// 코드 생성 최적화 수준.
    pub(crate) codegen: OptimizationLevel,
}

impl Pipeline {
    /// 캐시 열쇠에 넣는 문장.
    pub(crate) fn describe(&self) -> String {
        ::std::format!("{}|{:?}|{:?}", self.passes, self.inline, self.codegen)
    }
}

/// 단계별 소요 시간. 조각을 여럿 돌리면 합이다.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Timings {
    pub(crate) parse: Duration,
    pub(crate) optimize: Duration,
    pub(crate) codegen: Duration,
}

impl Timings {
    fn add(&mut self, other: Self) {
        self.parse += other.parse;
        self.optimize += other.optimize;
        self.codegen += other.codegen;
    }

    fn total(self) -> Duration {
        self.parse + self.optimize + self.codegen
    }
}

/// 조각 컴파일 요약.
#[derive(Clone, Debug, Default)]
pub(crate) struct Summary {
    /// 모든 조각의 단계별 합.
    pub(crate) sum: Timings,
    /// 조각 문장을 만든 시간의 합.
    pub(crate) render: Duration,
    /// 가장 오래 걸린 조각의 시간과 번호.
    pub(crate) longest: (Duration, usize),
    /// 조각 컴파일 전체의 벽시계 시간.
    pub(crate) wall: Duration,
    /// 조각 수.
    pub(crate) parts: usize,
    /// 캐시에서 다시 쓴 조각 수.
    pub(crate) reused: usize,
    /// 쓴 스레드 수.
    pub(crate) threads: usize,
}

/// 조율 기록의 `options` 가 담은 LLVM 명령줄 선택지를 한 번만 넘긴다.
///
/// 함수 시작을 64 바이트에 맞춘다 (`-align-all-functions=6`). 조각을 어떻게
/// 나누든 함수 안 반복의 캐시 줄 위치가 같아서, 같은 코드는 같은 속도를 낸다.
/// 선택지에 `-align-all-functions` 가 있으면 그 값을 쓴다.
///
/// 가장 안쪽 반복의 머리도 64 바이트에 맞춘다
/// (`-x86-experimental-pref-innermost-loop-alignment=6`). 64 바이트 이하의 뜨거운
/// 반복은 64 바이트 창 하나에 들어가므로, 주변 코드 크기가 바뀌어도 같은 속도를
/// 낸다. LLVM 기본값인 16 바이트 정렬은 반복 머리를 창의 네 자리에 고루 흩고, 48
/// 바이트 자리에 놓인 반복은 창 경계를 넘어 반복마다 0.2~0.4 주기를 더 쓴다. 정적으로
/// 링크한 LLVM 에서 반복 정렬을 정하는 선택지는 이 X86 선택지다. 선택지에 같은
/// 이름이 있으면 그 값을 쓴다.
///
/// 인라인 문턱은 조각마다 [`Pipeline::inline`] 으로 건다. 명령줄
/// `-inline-threshold` 는 모든 조각의 문턱을 덮으므로 쓰지 않고, 대신
/// `-inlinecold-threshold` 를 뜨거운 문턱과 같게 둔다. 명령줄로 문턱을 주면 차가운
/// 피호출자 문턱이 사라지는데, 이 값이 그 동작을 그대로 옮긴다. 선택지에
/// `-inline-threshold` 가 있으면 그 값이 모든 조각의 문턱이다.
pub(crate) fn command_line(inline: Option<u32>, options: Option<&str>) {
    static ONCE: ::std::sync::Once = ::std::sync::Once::new();
    ONCE.call_once(|| {
        let mut listed: Vec<String> = options.unwrap_or("").split_whitespace().map(String::from).collect();
        if let Some(threshold) = inline
            && !listed
                .iter()
                .any(|word| word.starts_with("-inline-threshold") || word.starts_with("-inlinecold-threshold"))
        {
            listed.insert(0, ::std::format!("-inlinecold-threshold={threshold}"));
        }
        if !listed.iter().any(|word| word.starts_with("-align-all-functions")) {
            listed.insert(0, String::from("-align-all-functions=6"));
        }
        if !listed.iter().any(|word| word.starts_with(INNERMOST_LOOP_ALIGNMENT)) {
            listed.insert(0, ::std::format!("{INNERMOST_LOOP_ALIGNMENT}=6"));
        }
        if !listed.iter().any(|word| word.starts_with(TWO_ENTRY_PHI_FOLDING)) {
            listed.insert(0, ::std::format!("{TWO_ENTRY_PHI_FOLDING}=2"));
        }
        if listed.is_empty() {
            return;
        }
        let mut owned: Vec<::std::ffi::CString> = Vec::new();
        owned.push(::std::ffi::CString::from(c"polytime-llvm-aot"));
        for word in &listed {
            if let Ok(word) = ::std::ffi::CString::new(word.as_str()) {
                owned.push(word);
            }
        }
        let pointers: Vec<*const ::core::ffi::c_char> = owned.iter().map(|word| word.as_ptr()).collect();
        let Ok(count) = i32::try_from(pointers.len()) else {
            return;
        };
        // SAFETY: every pointer names a NUL-terminated string that outlives the
        // call, and LLVM copies what it keeps.
        unsafe {
            ::llvm_sys::support::LLVMParseCommandLineOptions(count, pointers.as_ptr(), c"".as_ptr());
        }
    });
}

/// IR 문장 하나를 객체 바이트로 만든다.
pub(crate) fn object(
    text: &str,
    name: &str,
    cpu: &Cpu,
    pipeline: &Pipeline,
    keep: bool,
) -> Result<(Vec<u8>, Timings, Option<String>)> {
    let mut timings = Timings::default();
    let started = Instant::now();
    let context = Context::create();
    let buffer = MemoryBuffer::create_from_memory_range_copy(text.as_bytes(), name);
    let module = context
        .create_module_from_ir(buffer)
        .map_err(|failure| error!(InvalidData, "LLVM refuses the module {name}: {}", failure.to_string()))?;
    timings.parse = started.elapsed();
    let triple = TargetTriple::create(TRIPLE);
    let target = Target::from_triple(&triple)
        .map_err(|failure| error!(Unsupported, "LLVM target: {}", failure.to_string()))?;
    let Some(machine) = target.create_target_machine(
        &triple,
        &cpu.name,
        &cpu.features,
        pipeline.codegen,
        RelocMode::PIC,
        CodeModel::Default,
    ) else {
        bail!(Unsupported, "LLVM refuses a target machine for {}", cpu.name)
    };
    module.set_triple(&triple);
    module.set_data_layout(&machine.get_target_data().get_data_layout());
    let started = Instant::now();
    let options = PassBuilderOptions::create();
    if let Some(threshold) = pipeline.inline
        && let Ok(threshold) = i32::try_from(threshold)
    {
        // SAFETY: the options object is alive and owned by `options`.
        unsafe {
            ::llvm_sys::transforms::pass_builder::LLVMPassBuilderOptionsSetInlinerThreshold(
                options.as_mut_ptr(),
                threshold,
            );
        }
    }
    module
        .run_passes(&pipeline.passes, &machine, options)
        .map_err(|failure| error!(InvalidData, "LLVM passes: {}", failure.to_string()))?;
    timings.optimize = started.elapsed();
    let kept = keep.then(|| module.print_to_string().to_string());
    let started = Instant::now();
    let buffer = machine
        .write_to_memory_buffer(&module, FileType::Object)
        .map_err(|failure| error!(InvalidData, "LLVM object: {}", failure.to_string()))?;
    let bytes = buffer.as_slice().to_vec();
    timings.codegen = started.elapsed();
    Ok((bytes, timings, kept))
}

/// 파일을 임시 이름으로 쓰고 제자리로 옮긴다.
fn put(path: &Path, bytes: &[u8]) -> Result<()> {
    let part = path.with_extension(::std::format!("part{}", ::std::process::id()));
    fs::write(&part, bytes)?;
    if fs::rename(&part, path).is_err() {
        let _ = fs::remove_file(&part);
        fs::write(path, bytes)?;
    }
    Ok(())
}

/// 조각 객체를 둘 곳.
pub(crate) struct Store {
    /// 붙은 뿌리. 있으면 조각 객체를 그 뿌리의 `artifacts/aot/parts/` 에 두고 다시 쓴다.
    pub(crate) root: Option<&'static ::wasm_direct_fs::store::Store>,
    /// 저장소 밖에서 컴파일하는 프로세스가 조각 객체를 두는 임시 디렉터리. 링크 뒤에 지운다.
    pub(crate) scratch: PathBuf,
    /// 파이프라인 밖의 선택지 (CPU, LLVM 선택지, 판).
    pub(crate) choices: String,
    /// 조율 기록에 `keep` 이 있을 때 조각 문장과 최적화한 IR 을 두는 fs 디렉터리.
    pub(crate) keep: Option<String>,
}

/// 조각을 스레드 여럿으로 컴파일해 객체 파일 경로들을 돌려준다.
pub(crate) fn compile_parts(
    layout: &Layout<'_>,
    cpu: &Cpu,
    hot: &Pipeline,
    flat: &Pipeline,
    threads: usize,
    store: &Store,
) -> Result<(Vec<PathBuf>, Summary)> {
    let started = Instant::now();
    if store.root.is_none() {
        fs::create_dir_all(&store.scratch)?;
    }
    let count = layout.parts.len();
    let mut order: Vec<usize> = (0..count).collect();
    order.sort_by_key(|number| ::core::cmp::Reverse(layout.parts.get(*number).map_or(0, |part| part.cost)));
    let next = AtomicUsize::new(0);
    let threads = threads.clamp(1, count.max(1));
    let explain = crate::tune::knob("explain").is_some();
    let keep = |name: String, text: &str| {
        if let (Some(root), Some(directory)) = (store.root, &store.keep) {
            let _ = root.write(&::std::format!("{directory}/{name}"), text.as_bytes().to_vec());
        }
    };
    let slots: Mutex<Vec<Option<PathBuf>>> = Mutex::new(::std::vec![None; count]);
    let summary = Mutex::new(Summary::default());
    let failure: Mutex<Option<::wasm_direct_core::error::Error>> = Mutex::new(None);
    thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut local = Summary::default();
                loop {
                    let ticket = next.fetch_add(1, Ordering::Relaxed);
                    let Some(number) = order.get(ticket).copied() else {
                        break;
                    };
                    if failure.lock().map(|held| held.is_some()).unwrap_or(true) {
                        break;
                    }
                    let begun = Instant::now();
                    let text = layout.render(number);
                    local.render += begun.elapsed();
                    keep(::std::format!("parts/p{number}.ll"), &text);
                    let flat_part = layout.parts.get(number).is_some_and(|part| part.flat);
                    let pipeline = if flat_part { flat } else { hot };
                    let name = store.root.map(|_| crate::cache::part_name(
                        &crate::cache::part_stamp(&text, &store.choices, &pipeline.describe())));
                    let held = store.root.zip(name.as_ref()).and_then(|(root, name)| root.file_path(name));
                    let path = if let Some(held) = held {
                        local.reused += 1;
                        Some(PathBuf::from(held))
                    } else {
                        match self::object(&text, &::std::format!("guest.p{number}"), cpu, pipeline, store.keep.is_some())
                            .and_then(|(bytes, timings, kept)| {
                                if let Some(kept) = kept {
                                    keep(::std::format!("opt.{number}.ll"), &kept);
                                }
                                let path = match (store.root, &name) {
                                    (Some(root), Some(name)) => {
                                        let key = root.write(name, bytes)?;
                                        root.object_path(&key).map(PathBuf::from)
                                            .ok_or_else(|| error!(NotFound, "part object {key} stands in no file"))?
                                    }
                                    _ => {
                                        let path = store.scratch.join(::std::format!("p{number}.o"));
                                        self::put(&path, &bytes)?;
                                        path
                                    }
                                };
                                Ok((path, timings))
                            })
                        {
                            Ok((path, timings)) => {
                                local.sum.add(timings);
                                let spent = timings.total();
                                if spent > local.longest.0 {
                                    local.longest = (spent, number);
                                }
                                if explain {
                                    let (members, imports, declared, own, imported, largest) = layout.outline(number);
                                    ::std::eprintln!(
                                        "polytime-llvm-aot: part {number} cost {} own {own} imported {imported} largest {largest} members {members} imports {imports} declared {declared} flat {flat_part} start {:.2}s parse {:.2}s optimize {:.2}s codegen {:.2}s first {}",
                                        layout.parts.get(number).map_or(0, |part| part.cost),
                                        (begun - started).as_secs_f64(),
                                        timings.parse.as_secs_f64(),
                                        timings.optimize.as_secs_f64(),
                                        timings.codegen.as_secs_f64(),
                                        layout.first_name(number),
                                    );
                                }
                                Some(path)
                            }
                            Err(problem) => {
                                if let Ok(mut held) = failure.lock() {
                                    held.get_or_insert(problem);
                                }
                                break;
                            }
                        }
                    };
                    if let Ok(mut slots) = slots.lock()
                        && let Some(slot) = slots.get_mut(number)
                    {
                        *slot = path;
                    }
                }
                if let Ok(mut summary) = summary.lock() {
                    summary.sum.add(local.sum);
                    summary.render += local.render;
                    summary.reused += local.reused;
                    if local.longest.0 > summary.longest.0 {
                        summary.longest = local.longest;
                    }
                }
            });
        }
    });
    if let Some(problem) = failure.into_inner().ok().flatten() {
        return Err(problem);
    }
    let mut summary = summary.into_inner().unwrap_or_default();
    summary.parts = count;
    summary.threads = threads;
    summary.wall = started.elapsed();
    let objects: Vec<PathBuf> = slots.into_inner().unwrap_or_default().into_iter().flatten().collect();
    if objects.len() != count {
        bail!(Other, "polytime-llvm-aot compiled {} of {count} parts", objects.len())
    }
    Ok((objects, summary))
}

/// 객체들을 공유 객체로 링크한다.
pub(crate) fn link(objects: &[PathBuf], out: &Path) -> Result<Duration> {
    let started = Instant::now();
    let linker: OsString = ::std::env::var_os(LINKER_ENVIRONMENT)
        .unwrap_or_else(|| OsString::from(LINKER_PROGRAM));
    let status = Command::new(&linker)
        .args(LINKER_ARGUMENTS)
        .arg("-o")
        .arg(out)
        .args(objects)
        .args(RUNTIME_LIBRARIES)
        .status()?;
    if !status.success() {
        bail!(
            InvalidData,
            "{} refused {} objects for {}: {status}",
            linker.to_string_lossy(),
            objects.len(),
            out.display()
        )
    }
    Ok(started.elapsed())
}

/// 타깃 초기화.
pub(crate) fn initialize() {
    Target::initialize_x86(&InitializationConfig::default());
}
