//! 모듈 문장 한 개를 여러 조각 모듈로 나눈다.
//!
//! 조각마다 LLVM 문맥 하나가 스레드 하나에서 따로 최적화하고 코드를 낸다.
//! 나누는 규칙:
//! - 외부에 보이는 함수(진입점)와 외부에 보이는 전역에서 닿는 함수만 남긴다.
//! - 쓰는 함수가 하나뿐이고 그 쓰임이 모두 인라인 가능한 호출인 지역 함수는 쓰는
//!   쪽 함수와 같은 단위에 든다. 크기가 [`Settings::single`] 을 넘으면 따로 선다.
//!   이렇게 하면 LLVM 이 "마지막 호출" 덤으로 안에 넣던 함수가 언제나 호출자와 같은
//!   조각에 있고 지역 연결을 지킨다.
//! - 단위 줄기가 [`Settings::cap`] 을 넘으면 아이 줄기를 떼어 새 단위로 세운다.
//!   부모의 반복 밖에서 불리는 아이를 먼저, 큰 아이부터 뗀다. 반복 안의 호출은
//!   그대로 남아 뜨거운 반복의 인라인 결정이 한 모듈일 때와 같다.
//! - 단위 하나는 조각 하나에 통째로 든다. 제 줄 수가 [`Settings::big`] 이상인
//!   단위는 새 조각을 연다. 나머지는 큰 단위부터, 새로 늘어나는 줄 수가 가장 적은
//!   조각에 담는다. 같은 작은 함수를 부르는 단위가 한 조각에 모여 사본이 준다.
//! - 여러 함수가 부르는 작은 지역 함수는 부르는 조각마다 지역 사본으로 들어간다.
//!   사본은 그 함수의 단위 줄기를 통째로 데려온다. 줄기 크기 상한은
//!   [`Settings::import`] 다. 지역 사본은 정확한 정의이므로 LLVM 이 속성을 추론하고,
//!   한 모듈일 때와 같은 인라인 결정을 낸다 (`available_externally` 사본은 뜨거운
//!   함수에 호출을 더 남겼다).
//! - 다른 조각이 선언으로 부르는 함수는 `hidden` 외부 연결로 바꾼다. 이 함수는
//!   언제나 쓰는 함수가 여럿이므로 원래 모듈에서도 "마지막 호출" 덤을 받지 않았다.
//! - 되돌이 가지가 없고 [`Settings::flat`] 줄 이상인 단위 뿌리 함수(큰 초기화
//!   함수)는 가벼운 파이프라인 조각에 혼자 든다.

use ::std::{
    collections::BTreeMap,
    format,
    string::String,
    thread,
    vec,
    vec::Vec,
};

/// 인라인할 수 있는 호출로 쓰였다.
const INLINE_CALL: u8 = 1;
/// 호출 밖의 쓰임(주소, `noinline` 호출)으로 쓰였다.
const OTHER: u8 = 2;
/// 반복 안의 인라인 가능 호출로 쓰였다.
const LOOP_CALL: u8 = 4;
/// 부모가 없다.
const NONE: u32 = u32::MAX;

/// 나누기 선택지. 크기 단위는 IR 명령 줄 수다.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    /// 나누기를 켜는지. 끄면 모듈 한 개를 그대로 쓴다.
    pub(crate) enabled: bool,
    /// 쓰는 함수 하나에 붙는 지역 함수의 크기 상한.
    pub(crate) single: u64,
    /// 사본으로 가져오는 줄기의 크기 상한.
    pub(crate) import: u64,

    /// 제 줄 수가 이 값 이상인 단위는 새 조각을 연다.
    pub(crate) big: u64,
    /// 작은 단위를 담는 통 하나의 목표 비용.
    pub(crate) target: u64,
    /// 단위 하나의 크기 상한. 넘으면 큰 아이 줄기부터 떼어 새 단위로 세운다.
    pub(crate) cap: u64,
    /// 이 크기 이상이고 되돌이 가지가 없는 단위 뿌리 함수는 가벼운 파이프라인을 쓴다.
    /// 0 은 모든 조각에 같은 파이프라인을 쓴다.
    pub(crate) flat: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true,
            single: 6000,
            import: 1200,

            big: 16000,
            target: 16000,
            cap: 20000,
            flat: 20000,
        }
    }
}

impl Settings {
    /// `POLYTIME_LLVM_AOT_SPLIT` 를 읽는다. `off` 는 나누기를 끄고,
    /// `single=6000,import=1200,big=16000,target=16000,cap=20000,flat=20000` 꼴은 값을
    /// 바꾼다.
    pub(crate) fn read() -> Self {
        let mut settings = Self::default();
        let Ok(words) = ::std::env::var("POLYTIME_LLVM_AOT_SPLIT") else {
            return settings;
        };
        for word in words.split(',').map(str::trim).filter(|word| !word.is_empty()) {
            if word == "off" || word == "0" {
                settings.enabled = false;
                continue;
            }
            let Some((key, value)) = word.split_once('=') else {
                continue;
            };
            let Ok(value) = value.trim().parse::<u64>() else {
                continue;
            };
            match key.trim() {
                "single" => settings.single = value,
                "import" => settings.import = value,

                "big" => settings.big = value.max(1),
                "target" => settings.target = value.max(1),
                "flat" => settings.flat = value,
                "cap" => settings.cap = value.max(1),
                _ => {}
            }
        }
        settings
    }

    /// 캐시 열쇠에 넣는 문장.
    pub(crate) fn describe(&self) -> String {
        format!(
            "split={}|single={}|import={}|big={}|target={}|cap={}|flat={}",
            self.enabled, self.single, self.import, self.big, self.target, self.cap, self.flat
        )
    }
}

/// 이름이 가리키는 정의.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    Function(u32),
    Global(u32),
}

/// 함수 정의 하나.
struct Function<'a> {
    /// 따옴표를 벗긴 이름.
    name: &'a str,
    /// `define` 줄. 줄바꿈은 빠진다.
    head: &'a str,
    /// 다음 줄부터 닫는 `}` 줄까지.
    body: &'a str,
    /// 명령 줄 수.
    size: u64,
    /// `internal` 이나 `private` 연결인지.
    local: bool,
    /// 되돌이 가지가 있는지.
    loops: bool,
    /// 쓰는 정의와 쓰임 종류.
    refs: Vec<(Target, u8)>,
}

/// 전역 정의 하나.
struct Global<'a> {
    name: &'a str,
    line: &'a str,
    local: bool,
    /// 쓰는 조각마다 사본을 두어도 되는 지역 `unnamed_addr` 상수인지.
    copied: bool,
    refs: Vec<(Target, u8)>,
}

/// 줄 단위로 읽은 모듈.
struct Module<'a> {
    /// 조각마다 그대로 넣는 줄: 선언, 속성, 메타데이터, 외부 전역.
    preamble: Vec<&'a str>,
    functions: Vec<Function<'a>>,
    globals: Vec<Global<'a>>,
}

/// 조각 하나의 구성.
pub(crate) struct Part {
    /// 이 조각이 정의를 내는 함수 (문장 순서).
    members: Vec<u32>,
    /// 지역 사본으로 가져온 함수.
    imports: Vec<u32>,
    /// 선언만 두는 함수.
    declared: Vec<u32>,
    /// 쓰는 전역.
    globals: Vec<u32>,
    /// 추정 비용 (명령 줄 수).
    pub(crate) cost: u64,
    /// 가벼운 파이프라인을 쓰는지.
    pub(crate) flat: bool,
}

/// 나눈 결과. 조각 문장은 [`Layout::render`] 가 스레드마다 만든다.
pub(crate) struct Layout<'a> {
    module: Module<'a>,
    pub(crate) parts: Vec<Part>,
    exported: Vec<bool>,
    global_owner: Vec<u32>,
    global_exported: Vec<bool>,
    /// 남은 함수 수.
    pub(crate) kept: usize,
    /// 버린(닿지 않는) 함수 수.
    pub(crate) dropped: usize,
    /// 사본으로 들어간 함수 줄 수의 합.
    pub(crate) imported: u64,
    /// 남은 함수 줄 수의 합.
    pub(crate) lines: u64,
}

/// 이름 글자.
const fn name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'$' | b'.' | b'_')
}

/// `line[at]` 의 `@` 뒤 이름과 그 끝 위치.
fn symbol(line: &str, at: usize) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    let start = at + 1;
    if bytes.get(start) == Some(&b'"') {
        let inner = line.get(start + 1..)?;
        let close = inner.find('"')?;
        return Some((inner.get(..close)?, start + 1 + close + 1));
    }
    let mut end = start;
    while bytes.get(end).is_some_and(|byte| name_byte(*byte)) {
        end += 1;
    }
    if end == start {
        return None;
    }
    Some((line.get(start..end)?, end))
}

/// 한 줄의 `@이름` 들을 차례로 부른다. `c"..."`, `!"..."` 문자열 안은 건너뛴다.
fn each_symbol<'a>(line: &'a str, mut visit: impl FnMut(&'a str, usize, usize)) {
    let bytes = line.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes.get(at) {
            Some(b'"') if at > 0 && matches!(bytes.get(at - 1), Some(b'c' | b'!')) => {
                match line.get(at + 1..).and_then(|rest| rest.find('"')) {
                    Some(close) => at += close + 2,
                    None => return,
                }
            }
            Some(b'@') => match self::symbol(line, at) {
                Some((name, end)) => {
                    visit(name, at, end);
                    at = end;
                }
                None => at += 1,
            },
            _ => at += 1,
        }
    }
}

/// 연결 단어.
const fn linkage(word: &str) -> bool {
    matches!(
        word.as_bytes(),
        b"private"
            | b"internal"
            | b"available_externally"
            | b"linkonce"
            | b"weak"
            | b"common"
            | b"appending"
            | b"extern_weak"
            | b"linkonce_odr"
            | b"weak_odr"
            | b"external"
    )
}

/// 줄이 가리키는 속성 묶음 번호들 가운데 `noinline` 묶음이 있는지.
fn names_noinline(line: &str, from: usize, noinline: &[u32]) -> bool {
    if noinline.is_empty() {
        return false;
    }
    let tail = line.get(from..).unwrap_or("");
    tail.match_indices('#').any(|(at, _)| {
        let digits: &str = tail
            .get(at + 1..)
            .map(|rest| {
                let end = rest.bytes().position(|byte| !byte.is_ascii_digit()).unwrap_or(rest.len());
                rest.get(..end).unwrap_or("")
            })
            .unwrap_or("");
        digits.parse::<u32>().is_ok_and(|group| noinline.contains(&group))
    })
}

/// 모듈 문장을 줄 단위로 읽는다.
fn scan(text: &str) -> (Module<'_>, Vec<u32>) {
    let mut preamble = Vec::new();
    let mut functions = Vec::new();
    let mut globals = Vec::new();
    let mut noinline = Vec::new();
    let length = text.len();
    let line_end = |from: usize| text.get(from..).and_then(|rest| rest.find('\n')).map_or(length, |at| from + at);
    let mut at = 0;
    while at < length {
        let end = line_end(at);
        let line = text.get(at..end).unwrap_or("");
        let next = (end + 1).min(length);
        if line.starts_with("define ") {
            let mut cursor = next;
            let mut size = 0_u64;
            while cursor < length {
                let close = line_end(cursor);
                let inner = text.get(cursor..close).unwrap_or("");
                cursor = (close + 1).min(length);
                if inner.trim_end() == "}" {
                    break;
                }
                if inner.starts_with("  ") {
                    size += 1;
                }
            }
            let name_at = line.find('@').unwrap_or(0);
            let name = self::symbol(line, name_at).map_or("", |(name, _)| name);
            let local = line
                .get(..name_at)
                .unwrap_or("")
                .split_whitespace()
                .any(|word| word == "internal" || word == "private");
            functions.push(Function {
                name,
                head: line,
                body: text.get(next..cursor).unwrap_or(""),
                size,
                local,
                loops: false,
                refs: Vec::new(),
            });
            at = cursor;
            continue;
        }
        if line.starts_with('@')
            && let Some((name, name_end)) = self::symbol(line, 0)
            && let Some(rest) = line.get(name_end..).and_then(|rest| rest.trim_start().strip_prefix('='))
        {
            let mut words = rest.split_whitespace();
            let first = words.next().unwrap_or("");
            if first == "external" || first == "extern_weak" {
                preamble.push(line);
            } else {
                let local = first == "private" || first == "internal";
                let kind = rest
                    .split_whitespace()
                    .find(|word| *word == "global" || *word == "constant")
                    .unwrap_or("");
                let unnamed = rest.split_whitespace().take_while(|word| *word != kind).any(|word| word == "unnamed_addr");
                globals.push(Global {
                    name,
                    line,
                    local,
                    copied: local && unnamed && kind == "constant",
                    refs: Vec::new(),
                });
            }
        } else if !line.trim().is_empty() && !line.trim_start().starts_with(';') {
            if let Some(rest) = line.strip_prefix("attributes #")
                && line.split_whitespace().any(|word| word == "noinline")
                && let Some(group) = rest.split_whitespace().next().and_then(|word| word.parse::<u32>().ok())
            {
                noinline.push(group);
            }
            preamble.push(line);
        }
        at = next;
    }
    (
        Module {
            preamble,
            functions,
            globals,
        },
        noinline,
    )
}

/// 쓰임을 모아 정리한다.
fn settle(mut refs: Vec<(Target, u8)>) -> Vec<(Target, u8)> {
    refs.sort_unstable_by_key(|(target, _)| *target);
    let mut out: Vec<(Target, u8)> = Vec::with_capacity(refs.len());
    for (target, flags) in refs {
        match out.last_mut() {
            Some((last, held)) if *last == target => *held |= flags,
            _ => out.push((target, flags)),
        }
    }
    out
}

/// 줄이 블록 이름이면 그 이름.
fn label_of(line: &str) -> Option<&str> {
    let head = line.split(';').next().unwrap_or("").trim_end();
    let label = head.strip_suffix(':')?;
    (!label.is_empty() && label.bytes().all(name_byte)).then_some(label)
}

/// 블록 그래프에서 되돌이 가지가 만드는 자연 반복의 블록을 표시한다.
fn loop_blocks(successors: &[Vec<u32>]) -> (Vec<bool>, bool) {
    let count = successors.len();
    let mut inside = vec![false; count];
    if count == 0 {
        return (inside, false);
    }
    let mut predecessors: Vec<Vec<u32>> = vec![Vec::new(); count];
    for (from, list) in successors.iter().enumerate() {
        for to in list {
            if let Some(held) = predecessors.get_mut(at(*to)) {
                held.push(index(from));
            }
        }
    }
    // 0: 아직, 1: 걷는 중, 2: 끝.
    let mut state = vec![0_u8; count];
    let mut backs: Vec<(u32, u32)> = Vec::new();
    let mut stack: Vec<(u32, usize)> = vec![(0, 0)];
    if let Some(first) = state.first_mut() {
        *first = 1;
    }
    while let Some((block, next)) = stack.last().copied() {
        let list = successors.get(at(block)).map_or(&[][..], Vec::as_slice);
        if let Some(to) = list.get(next).copied() {
            if let Some(top) = stack.last_mut() {
                top.1 += 1;
            }
            match state.get(at(to)).copied() {
                Some(0) => {
                    if let Some(mark) = state.get_mut(at(to)) {
                        *mark = 1;
                    }
                    stack.push((to, 0));
                }
                Some(1) => backs.push((block, to)),
                _ => {}
            }
        } else {
            if let Some(mark) = state.get_mut(at(block)) {
                *mark = 2;
            }
            stack.pop();
        }
    }
    let any = !backs.is_empty();
    let mut seen = vec![0_u32; count];
    for (generation, (tail, header)) in backs.into_iter().enumerate() {
        let generation = index(generation + 1);
        if let Some(mark) = inside.get_mut(at(header)) {
            *mark = true;
        }
        if let Some(mark) = seen.get_mut(at(header)) {
            *mark = generation;
        }
        let mut walk = vec![tail];
        while let Some(block) = walk.pop() {
            if seen.get(at(block)) == Some(&generation) {
                continue;
            }
            if let Some(mark) = seen.get_mut(at(block)) {
                *mark = generation;
            }
            if let Some(mark) = inside.get_mut(at(block)) {
                *mark = true;
            }
            if let Some(list) = predecessors.get(at(block)) {
                walk.extend(list.iter().copied());
            }
        }
    }
    (inside, any)
}

/// 함수 몸체 하나의 쓰임과 되돌이 가지 유무.
///
/// 블록 그래프의 자연 반복 안에 있는 인라인 가능 호출은 [`LOOP_CALL`] 도 받는다.
fn function_refs(function: &Function<'_>, names: &BTreeMap<&str, Target>, noinline: &[u32]) -> (Vec<(Target, u8)>, bool) {
    let mut raw: Vec<(Target, u8, u32)> = Vec::new();
    let mut labels: BTreeMap<&str, u32> = BTreeMap::new();
    let mut edges: Vec<Vec<&str>> = Vec::new();
    let mut open = false;
    for line in function.body.lines() {
        if !line.starts_with(' ') {
            if let Some(label) = self::label_of(line) {
                labels.insert(label, index(edges.len()));
                edges.push(Vec::new());
                open = true;
            }
            continue;
        }
        if !open {
            edges.push(Vec::new());
            open = true;
        }
        let block = index(edges.len().saturating_sub(1));
        if line.contains("label %")
            && let Some(list) = edges.last_mut()
        {
            for (label_at, _) in line.match_indices("label %") {
                let rest = line.get(label_at + 7..).unwrap_or("");
                let end = rest.bytes().position(|byte| !name_byte(byte)).unwrap_or(rest.len());
                list.push(rest.get(..end).unwrap_or(""));
            }
        }
        if !line.contains('@') {
            continue;
        }
        self::each_symbol(line, |name, at, end| {
            let Some(target) = names.get(name) else {
                return;
            };
            let call = line.as_bytes().get(end) == Some(&b'(')
                && line.get(..at).is_some_and(|front| front.contains("call "));
            let flags = if call && !self::names_noinline(line, end, noinline) {
                INLINE_CALL
            } else {
                OTHER
            };
            raw.push((*target, flags, block));
        });
    }
    let successors: Vec<Vec<u32>> = edges
        .iter()
        .map(|list| list.iter().filter_map(|label| labels.get(label).copied()).collect())
        .collect();
    let (inside, loops) = self::loop_blocks(&successors);
    let refs = raw
        .into_iter()
        .map(|(target, flags, block)| {
            if flags == INLINE_CALL && inside.get(at(block)).copied().unwrap_or(false) {
                (target, flags | LOOP_CALL)
            } else {
                (target, flags)
            }
        })
        .collect();
    (self::settle(refs), loops)
}

fn index(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(NONE)
}

fn at(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// 가져오기 닫힘을 계산하는 작업 공간.
struct Closure {
    mark: Vec<u32>,
    declared: Vec<u32>,
    generation: u32,
}

impl Closure {
    fn new(count: usize) -> Self {
        Self {
            mark: vec![0; count],
            declared: vec![0; count],
            generation: 0,
        }
    }
}

/// 나누기 계획에 쓰는 함수 사이 관계.
struct Graph {
    parent: Vec<u32>,
    children: Vec<Vec<u32>>,
    subtree: Vec<u64>,
    reachable: Vec<bool>,
}

impl Graph {
    /// 뿌리 `root` 의 단위 줄기를 `out` 에 더한다.
    fn stem(&self, root: u32, out: &mut Vec<u32>) {
        let mut stack = vec![root];
        while let Some(function) = stack.pop() {
            out.push(function);
            if let Some(children) = self.children.get(at(function)) {
                stack.extend(children.iter().copied());
            }
        }
    }
}

/// `members` 에서 인라인 호출로 닿는 작은 지역 함수를 지역 사본으로 들이고,
/// 나머지 부름은 선언으로 모은다. (가져온 함수, 선언한 함수) 를 돌려준다.
fn close_over(
    module: &Module<'_>,
    graph: &Graph,
    settings: &Settings,
    members: &[u32],
    work: &mut Closure,
) -> (Vec<u32>, Vec<u32>) {
    work.generation += 1;
    let generation = work.generation;
    for member in members {
        if let Some(slot) = work.mark.get_mut(at(*member)) {
            *slot = generation;
        }
    }
    let mut queue: Vec<u32> = members.to_vec();
    let mut imports = Vec::new();
    let mut declared = Vec::new();
    let mut cursor = 0;
    let mut stem = Vec::new();
    while let Some(function) = queue.get(cursor).copied() {
        cursor += 1;
        let Some(held) = module.functions.get(at(function)) else {
            continue;
        };
        for (target, flags) in &held.refs {
            let Target::Function(callee) = *target else {
                continue;
            };
            let slot = at(callee);
            if work.mark.get(slot) == Some(&generation) {
                continue;
            }
            let importable = flags & INLINE_CALL != 0
                && module.functions.get(slot).is_some_and(|callee| callee.local)
                && graph.parent.get(slot) == Some(&NONE)
                && graph.subtree.get(slot).is_some_and(|size| *size <= settings.import);
            if importable {
                stem.clear();
                graph.stem(callee, &mut stem);
                for function in &stem {
                    if let Some(mark) = work.mark.get_mut(at(*function)) {
                        *mark = generation;
                    }
                    queue.push(*function);
                    imports.push(*function);
                }
            } else if work.declared.get(slot) != Some(&generation) {
                if let Some(mark) = work.declared.get_mut(slot) {
                    *mark = generation;
                }
                declared.push(callee);
            }
        }
    }
    declared.retain(|function| work.mark.get(at(*function)) != Some(&generation));
    (imports, declared)
}

/// 모듈 문장을 읽고 조각으로 나눈다.
#[allow(clippy::too_many_lines)]
pub(crate) fn plan<'a>(text: &'a str, settings: &Settings, threads: usize) -> Layout<'a> {
    let (mut module, noinline) = self::scan(text);
    let mut names: BTreeMap<&str, Target> = BTreeMap::new();
    for (slot, function) in module.functions.iter().enumerate() {
        names.insert(function.name, Target::Function(index(slot)));
    }
    for (slot, global) in module.globals.iter().enumerate() {
        names.insert(global.name, Target::Global(index(slot)));
    }
    let chunk = module.functions.len().div_ceil(threads.max(1)).max(1);
    thread::scope(|scope| {
        for functions in module.functions.chunks_mut(chunk) {
            let names = &names;
            let noinline = &noinline;
            scope.spawn(move || {
                for function in functions {
                    let (refs, loops) = self::function_refs(function, names, noinline);
                    function.refs = refs;
                    function.loops = loops;
                }
            });
        }
    });
    for global in &mut module.globals {
        let mut refs = Vec::new();
        let body = global.line.get(global.name.len() + 1..).unwrap_or("");
        self::each_symbol(body, |name, _, _| {
            if let Some(target) = names.get(name) {
                refs.push((*target, OTHER));
            }
        });
        global.refs = self::settle(refs);
    }

    let count = module.functions.len();
    let global_count = module.globals.len();
    // 닿는 정의.
    let mut reachable = vec![false; count];
    let mut global_seen = vec![false; global_count];
    let mut pinned = vec![false; count];
    let mut stack: Vec<Target> = Vec::new();
    for (slot, function) in module.functions.iter().enumerate() {
        if !function.local {
            stack.push(Target::Function(index(slot)));
        }
    }
    for (slot, global) in module.globals.iter().enumerate() {
        if !global.local {
            stack.push(Target::Global(index(slot)));
        }
    }
    while let Some(target) = stack.pop() {
        let refs = match target {
            Target::Function(function) => {
                let Some(seen) = reachable.get_mut(at(function)) else {
                    continue;
                };
                if *seen {
                    continue;
                }
                *seen = true;
                module.functions.get(at(function)).map(|held| &held.refs)
            }
            Target::Global(global) => {
                let Some(seen) = global_seen.get_mut(at(global)) else {
                    continue;
                };
                if *seen {
                    continue;
                }
                *seen = true;
                if let Some(held) = module.globals.get(at(global)) {
                    for (target, _) in &held.refs {
                        if let Target::Function(function) = target
                            && let Some(slot) = pinned.get_mut(at(*function))
                        {
                            *slot = true;
                        }
                    }
                }
                module.globals.get(at(global)).map(|held| &held.refs)
            }
        };
        if let Some(refs) = refs {
            stack.extend(refs.iter().map(|(target, _)| *target));
        }
    }

    // 쓰는 함수가 하나뿐인 지역 함수는 그 함수에 붙는다.
    let mut users = vec![0_u32; count];
    let mut sole = vec![NONE; count];
    let mut sole_flags = vec![0_u8; count];
    for (slot, function) in module.functions.iter().enumerate() {
        if !reachable.get(slot).copied().unwrap_or(false) {
            continue;
        }
        for (target, flags) in &function.refs {
            if let Target::Function(callee) = *target {
                let callee = at(callee);
                if let Some(users) = users.get_mut(callee) {
                    *users += 1;
                }
                if let Some(sole) = sole.get_mut(callee) {
                    *sole = index(slot);
                }
                if let Some(sole_flags) = sole_flags.get_mut(callee) {
                    *sole_flags = *flags;
                }
            }
        }
    }
    let mut parent = vec![NONE; count];
    for (slot, function) in module.functions.iter().enumerate() {
        let merged = reachable.get(slot).copied().unwrap_or(false)
            && function.local
            && !pinned.get(slot).copied().unwrap_or(true)
            && users.get(slot) == Some(&1)
            && sole.get(slot).is_some_and(|user| at(*user) != slot)
            && sole_flags.get(slot).is_some_and(|flags| flags & OTHER == 0 && flags & INLINE_CALL != 0)
            && function.size <= settings.single;
        if merged && let (Some(out), Some(user)) = (parent.get_mut(slot), sole.get(slot)) {
            *out = *user;
        }
    }
    let mut children: Vec<Vec<u32>> = vec![Vec::new(); count];
    for (slot, up) in parent.iter().enumerate() {
        if *up != NONE
            && let Some(list) = children.get_mut(at(*up))
        {
            list.push(index(slot));
        }
    }
    // 줄기 크기: 부모가 없는 함수에서 내려가며 뒤순서로 더한다. 줄기가
    // [`Settings::cap`] 을 넘으면 큰 아이 줄기부터 떼어 새 단위로 세운다.
    let mut subtree: Vec<u64> = module.functions.iter().map(|function| function.size).collect();
    let mut order: Vec<u32> = Vec::with_capacity(count);
    for slot in 0..count {
        if parent.get(slot) == Some(&NONE) && reachable.get(slot).copied().unwrap_or(false) {
            let mut walk = vec![index(slot)];
            while let Some(function) = walk.pop() {
                order.push(function);
                if let Some(list) = children.get(at(function)) {
                    walk.extend(list.iter().copied());
                }
            }
        }
    }
    for function in order.iter().rev() {
        let slot = at(*function);
        let own = module.functions.get(slot).map_or(0, |held| held.size);
        // 반복 밖에서 부르는 아이를 먼저, 큰 아이부터 뗀다.
        let mut list: Vec<(bool, u64, u32)> = children
            .get(slot)
            .map(|list| {
                list.iter()
                    .map(|child| {
                        let looped = sole_flags.get(at(*child)).is_some_and(|flags| flags & LOOP_CALL != 0);
                        (!looped, subtree.get(at(*child)).copied().unwrap_or(0), *child)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut total = own + list.iter().map(|(_, size, _)| *size).sum::<u64>();
        if settings.enabled && total > settings.cap {
            list.sort_unstable_by(|left, right| right.cmp(left));
            let mut kept = Vec::with_capacity(list.len());
            for (_, size, child) in list {
                if total > settings.cap {
                    total -= size;
                    if let Some(up) = parent.get_mut(at(child)) {
                        *up = NONE;
                    }
                } else {
                    kept.push(child);
                }
            }
            if let Some(held) = children.get_mut(slot) {
                *held = kept;
            }
        }
        if let Some(held) = subtree.get_mut(slot) {
            *held = total;
        }
    }
    let graph = Graph {
        parent,
        children,
        subtree,
        reachable,
    };

    // 단위와 비용.
    let mut work = Closure::new(count);
    // 단위: (뿌리, 줄기, 혼자 둘 때 가져올 함수, 비용).
    let size_of = |function: &u32| module.functions.get(at(*function)).map_or(0, |held| held.size);
    let mut units: Vec<(u32, Vec<u32>, Vec<u32>, u64)> = Vec::new();
    for slot in 0..count {
        if graph.parent.get(slot) != Some(&NONE) || !graph.reachable.get(slot).copied().unwrap_or(false) {
            continue;
        }
        let mut members = Vec::new();
        graph.stem(index(slot), &mut members);
        let imports = if settings.enabled {
            self::close_over(&module, &graph, settings, &members, &mut work).0
        } else {
            Vec::new()
        };
        let cost = members.iter().chain(imports.iter()).map(size_of).sum();
        units.push((index(slot), members, imports, cost));
    }

    if ::std::env::var("POLYTIME_LLVM_AOT_EXPLAIN").is_ok_and(|value| value == "2") {
        let mut looped = vec![false; count];
        for function in &module.functions {
            for (target, flags) in &function.refs {
                if let Target::Function(callee) = target
                    && flags & LOOP_CALL != 0
                    && let Some(mark) = looped.get_mut(at(*callee))
                {
                    *mark = true;
                }
            }
        }
        let mut listed: Vec<&(u32, Vec<u32>, Vec<u32>, u64)> = units.iter().collect();
        listed.sort_by_key(|unit| ::core::cmp::Reverse(unit.3));
        for (root, members, imports, cost) in listed.into_iter().take(40) {
            let own: u64 = members.iter().map(size_of).sum();
            ::std::eprintln!(
                "polytime-llvm-aot: unit cost {cost} own {own} members {} imports {} looped {} loops {} root {}",
                members.len(),
                imports.len(),
                looped.get(at(*root)).copied().unwrap_or(false),
                module.functions.get(at(*root)).is_some_and(|function| function.loops),
                module.functions.get(at(*root)).map_or("", |function| function.name),
            );
        }
    }

    // 조각에 담는다. 큰 단위부터, 새로 늘어나는 줄 수(가져올 함수 가운데 그 조각에
    // 아직 없는 것)가 가장 적은 조각에 넣는다. 같은 작은 함수를 부르는 단위가 한
    // 조각에 모이므로 사본이 줄어든다.
    let mut groups: Vec<(Vec<u32>, bool)> = Vec::new();
    if settings.enabled {
        let words = count.div_ceil(64);
        struct Bin {
            members: Vec<u32>,
            have: Vec<u64>,
            cost: u64,
            limit: u64,
        }
        let mut bins: Vec<Bin> = Vec::new();
        let mut order: Vec<usize> = (0..units.len()).collect();
        order.sort_by(|left, right| {
            let (left_unit, right_unit) = (units.get(*left), units.get(*right));
            let left_key = left_unit.map_or((0, 0), |unit| (unit.3, unit.0));
            let right_key = right_unit.map_or((0, 0), |unit| (unit.3, unit.0));
            right_key.0.cmp(&left_key.0).then(left_key.1.cmp(&right_key.1))
        });
        let has = |have: &[u64], function: u32| {
            let slot = at(function);
            have.get(slot / 64).is_some_and(|word| word >> (slot % 64) & 1 == 1)
        };
        for number in order {
            let Some((root, members, imports, cost)) = units.get(number) else {
                continue;
            };
            let flat = settings.flat != 0
                && module.functions.get(at(*root)).is_some_and(|function| {
                    function.size >= settings.flat && !function.loops
                });
            if flat {
                groups.push((members.clone(), flat));
                continue;
            }
            // 제 줄 수가 `big` 이상인 단위는 새 조각을 연다. 다른 단위는 새로 늘어나는
            // 줄 수가 가장 적은 조각에 든다. 조각마다 한도는 목표와 첫 단위 비용 가운데
            // 큰 쪽에 여유(목표의 8 분의 1)를 더한 값이다: 큰 조각도 거의 공짜로 들어오는
            // 작은 단위(진입점처럼 가져오기만 큰 단위)를 받는다.
            let own: u64 = members.iter().map(size_of).sum();
            let mut best: Option<(u64, u64, usize)> = None;
            if own < settings.big {
                for (slot, bin) in bins.iter().enumerate() {
                    if bin.cost >= bin.limit {
                        continue;
                    }
                    let added: u64 = members
                        .iter()
                        .chain(imports.iter())
                        .filter(|function| !has(&bin.have, **function))
                        .map(size_of)
                        .sum();
                    if bin.cost + added > bin.limit {
                        continue;
                    }
                    let key = (added, bin.cost, slot);
                    if best.is_none_or(|held| key < held) {
                        best = Some(key);
                    }
                }
            }
            let slot = match best {
                Some((_, _, slot)) => slot,
                None => {
                    bins.push(Bin {
                        members: Vec::new(),
                        have: vec![0; words],
                        cost: 0,
                        limit: settings.target.max(*cost) + settings.target / 8,
                    });
                    bins.len() - 1
                }
            };
            if let Some(bin) = bins.get_mut(slot) {
                bin.members.extend(members.iter().copied());
                for function in members.iter().chain(imports.iter()) {
                    let at_slot = at(*function);
                    if let Some(word) = bin.have.get_mut(at_slot / 64) {
                        let bit = 1_u64 << (at_slot % 64);
                        if *word & bit == 0 {
                            *word |= bit;
                            bin.cost += size_of(function);
                        }
                    }
                }
            }
        }
        groups.extend(bins.into_iter().map(|bin| (bin.members, false)));
    } else {
        let all: Vec<u32> = units.iter().flat_map(|(_, members, _, _)| members.iter().copied()).collect();
        groups.push((all, false));
    }

    let mut parts = Vec::with_capacity(groups.len());
    let mut exported = vec![false; count];
    let mut imported_lines = 0_u64;
    for (mut members, flat) in groups {
        members.sort_unstable();
        let (mut imports, mut declared) = if settings.enabled {
            self::close_over(&module, &graph, settings, &members, &mut work)
        } else {
            (Vec::new(), Vec::new())
        };
        imports.sort_unstable();
        // 쓰는 전역과 그 전역이 가리키는 함수.
        let mut globals: Vec<u32> = Vec::new();
        for function in members.iter().chain(imports.iter()) {
            if let Some(held) = module.functions.get(at(*function)) {
                for (target, _) in &held.refs {
                    if let Target::Global(global) = target {
                        globals.push(*global);
                    }
                }
            }
        }
        let mut cursor = 0;
        globals.sort_unstable();
        globals.dedup();
        while let Some(global) = globals.get(cursor).copied() {
            cursor += 1;
            if let Some(held) = module.globals.get(at(global)) {
                for (target, _) in &held.refs {
                    match target {
                        Target::Global(inner) if !globals.contains(inner) => globals.push(*inner),
                        Target::Function(function)
                            if members.binary_search(function).is_err()
                                && imports.binary_search(function).is_err()
                                && !declared.contains(function) =>
                        {
                            declared.push(*function);
                        }
                        _ => {}
                    }
                }
            }
        }
        globals.sort_unstable();
        declared.sort_unstable();
        for function in &declared {
            if let Some(slot) = exported.get_mut(at(*function)) {
                *slot = true;
            }
        }
        let own: u64 = members.iter().chain(imports.iter()).filter_map(|member| module.functions.get(at(*member))).map(|function| function.size).sum();
        imported_lines += imports
            .iter()
            .filter_map(|member| module.functions.get(at(*member)))
            .map(|function| function.size)
            .sum::<u64>();
        parts.push(Part {
            members,
            imports,
            declared,
            globals,
            cost: own,
            flat,
        });
    }
    // 외부 전역에서만 닿는 전역은 첫 조각이 맡는다.
    for (slot, global) in module.globals.iter().enumerate() {
        if !global.local
            && global_seen.get(slot).copied().unwrap_or(false)
            && !parts.iter().any(|part| part.globals.contains(&index(slot)))
            && let Some(first) = parts.first_mut()
        {
            first.globals.push(index(slot));
            first.globals.sort_unstable();
            for (target, _) in &global.refs {
                if let Target::Function(function) = target
                    && first.members.binary_search(function).is_err()
                    && first.imports.binary_search(function).is_err()
                    && !first.declared.contains(function)
                {
                    first.declared.push(*function);
                    if let Some(mark) = exported.get_mut(at(*function)) {
                        *mark = true;
                    }
                }
            }
        }
    }
    let mut global_owner = vec![NONE; global_count];
    let mut global_exported = vec![false; global_count];
    for (number, part) in parts.iter().enumerate() {
        for global in &part.globals {
            let copied = module.globals.get(at(*global)).is_some_and(|held| held.copied);
            if copied {
                continue;
            }
            match global_owner.get_mut(at(*global)) {
                Some(owner) if *owner == NONE => *owner = index(number),
                Some(_) => {
                    if let Some(mark) = global_exported.get_mut(at(*global)) {
                        *mark = true;
                    }
                }
                None => {}
            }
        }
    }
    let kept = graph.reachable.iter().filter(|seen| **seen).count();
    let lines = module
        .functions
        .iter()
        .zip(graph.reachable.iter())
        .filter(|(_, seen)| **seen)
        .map(|(function, _)| function.size)
        .sum();
    Layout {
        module,
        parts,
        exported,
        global_owner,
        global_exported,
        kept,
        dropped: count - kept,
        imported: imported_lines,
        lines,
    }
}

/// `define` 줄의 연결을 `hidden` 외부 연결로 바꾸거나 (`declare` 가 거짓),
/// 같은 서명의 `declare` 줄을 만든다.
fn rewrite_head(head: &str, local: bool, declare: bool) -> String {
    let name_at = head.find('@').unwrap_or(0);
    let (front, back) = head.split_at(name_at);
    let mut out = String::with_capacity(head.len() + 8);
    out.push_str(if declare { "declare" } else { "define" });
    if local {
        out.push_str(" hidden");
    }
    for word in front.split_whitespace().skip(1) {
        if word == "internal" || word == "private" {
            continue;
        }
        out.push(' ');
        out.push_str(word);
    }
    out.push(' ');
    if declare {
        let back = back.trim_end();
        out.push_str(back.strip_suffix('{').unwrap_or(back).trim_end());
    } else {
        out.push_str(back);
    }
    out
}

/// 전역 정의 줄을 `hidden` 외부 연결로 바꾼다.
fn export_global(line: &str) -> String {
    let Some(equal) = line.find(" = ") else {
        return String::from(line);
    };
    let (front, rest) = line.split_at(equal + 3);
    for word in ["internal ", "private "] {
        if let Some(tail) = rest.strip_prefix(word) {
            return format!("{front}hidden {tail}");
        }
    }
    String::from(line)
}

/// 타입 글자 수. 괄호 짝을 맞춘다.
fn type_length(text: &str) -> usize {
    let mut depth = 0_i32;
    for (offset, byte) in text.bytes().enumerate() {
        match byte {
            b'[' | b'{' | b'<' | b'(' => depth += 1,
            b']' | b'}' | b'>' | b')' => {
                depth -= 1;
                if depth == 0 {
                    return offset + 1;
                }
            }
            b' ' | b',' if depth == 0 => return offset,
            _ => {}
        }
    }
    text.len()
}

/// 전역 정의 줄에서 외부 선언 줄을 만든다.
fn declare_global(line: &str) -> String {
    let Some(equal) = line.find(" = ") else {
        return String::from(line);
    };
    let front = line.get(..equal).unwrap_or("");
    let rest = line.get(equal + 3..).unwrap_or("");
    let mut kept = String::new();
    let mut cursor = rest;
    let mut kind = "global";
    loop {
        let (word, tail) = cursor.split_once(' ').unwrap_or((cursor, ""));
        cursor = tail;
        if word == "global" || word == "constant" {
            kind = word;
            break;
        }
        if word.is_empty() && tail.is_empty() {
            break;
        }
        let dropped = self::linkage(word)
            || matches!(word, "hidden" | "protected" | "default" | "dso_local" | "dso_preemptable" | "unnamed_addr" | "local_unnamed_addr");
        if !dropped && !word.is_empty() {
            kept.push_str(word);
            kept.push(' ');
        }
    }
    let ty = cursor.get(..self::type_length(cursor)).unwrap_or("ptr");
    let align = rest
        .rfind(", align ")
        .and_then(|at| rest.get(at..))
        .filter(|tail| tail.get(8..).is_some_and(|digits| digits.trim().bytes().all(|byte| byte.is_ascii_digit())))
        .unwrap_or("");
    format!("{front} = external hidden {kept}{kind} {ty}{align}")
}

impl Layout<'_> {
    /// 조각 `number` 의 모듈 문장.
    pub(crate) fn render(&self, number: usize) -> String {
        let Some(part) = self.parts.get(number) else {
            return String::new();
        };
        let functions = &self.module.functions;
        let size: usize = part
            .members
            .iter()
            .chain(part.imports.iter())
            .filter_map(|member| functions.get(at(*member)))
            .map(|function| function.head.len() + function.body.len() + 1)
            .sum();
        let mut out = String::with_capacity(size + part.declared.len() * 256 + 16384);
        for line in &self.module.preamble {
            out.push_str(line);
            out.push('\n');
        }
        for global in &part.globals {
            let Some(held) = self.module.globals.get(at(*global)) else {
                continue;
            };
            let owner = self.global_owner.get(at(*global)).copied().unwrap_or(NONE);
            if held.copied || owner == index(number) {
                if !held.copied && held.local && self.global_exported.get(at(*global)).copied().unwrap_or(false) {
                    out.push_str(&self::export_global(held.line));
                } else {
                    out.push_str(held.line);
                }
            } else {
                out.push_str(&self::declare_global(held.line));
            }
            out.push('\n');
        }
        for function in &part.declared {
            if let Some(held) = functions.get(at(*function)) {
                out.push_str(&self::rewrite_head(held.head, held.local, true));
                out.push('\n');
            }
        }
        for member in &part.members {
            let Some(held) = functions.get(at(*member)) else {
                continue;
            };
            if held.local && self.exported.get(at(*member)).copied().unwrap_or(false) {
                out.push_str(&self::rewrite_head(held.head, true, false));
            } else {
                out.push_str(held.head);
            }
            out.push('\n');
            out.push_str(held.body);
            if !held.body.ends_with('\n') {
                out.push('\n');
            }
        }
        for import in &part.imports {
            let Some(held) = functions.get(at(*import)) else {
                continue;
            };
            out.push_str(held.head);
            out.push('\n');
            out.push_str(held.body);
            if !held.body.ends_with('\n') {
                out.push('\n');
            }
        }
        out
    }

    /// 조각 하나의 설명 (함수 수, 가져온 수, 선언 수, 제 줄 수, 가져온 줄 수, 가장 큰 함수 줄 수).
    pub(crate) fn outline(&self, number: usize) -> (usize, usize, usize, u64, u64, u64) {
        let size = |function: &u32| self.module.functions.get(at(*function)).map_or(0, |held| held.size);
        self.parts.get(number).map_or((0, 0, 0, 0, 0, 0), |part| {
            (
                part.members.len(),
                part.imports.len(),
                part.declared.len(),
                part.members.iter().map(size).sum(),
                part.imports.iter().map(size).sum(),
                part.members.iter().map(size).max().unwrap_or(0),
            )
        })
    }

    /// 조각에서 가장 큰 함수 이름. 설명 출력에 쓴다.
    pub(crate) fn first_name(&self, number: usize) -> &str {
        self.parts
            .get(number)
            .and_then(|part| {
                part.members
                    .iter()
                    .filter_map(|member| self.module.functions.get(at(*member)))
                    .max_by_key(|function| function.size)
            })
            .map_or("", |function| function.name)
    }
}
