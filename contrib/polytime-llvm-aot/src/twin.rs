//! 반복 하나를 두 벌로 옮기는 계획을 세운다.
//!
//! 게스트 이미지는 주소를 `Xadd32 d = a + b` 로 만들고 `Offset 0` 으로 읽고 쓴다.
//! 계약은 이 덧셈을 32 비트로 감싼 값으로 정하므로, 한 벌만 쓰는 옮김은
//! `m + zext32(a + b)` 를 쓰고 x86 은 32 비트 덧셈 한 번을 따로 치른다. `a` 가 반복
//! 내내 같은 값이고 `b` 의 위 경계 `U` 가 반복 내내 고정이면, 반복 앞에서
//! `a + U < 2^32` 를 한 번 본 입력에서 `m + zext(a) + zext(b)` 가 같은 바이트다.
//! 이 모듈은 그런 반복을 찾는다. [`crate::lower`] 는 찾은 반복을 두 벌로 쓴다:
//! - 빠른 벌: 조건이 선 입력만 들어온다. 덧셈에 `nuw` 를 달고 주소를
//!   `(m + zext a) + zext b` 로 쓴다. LLVM 은 앞 항을 반복 밖으로 올리고 뒤 항을 x86
//!   주소 방식의 색인으로 접는다.
//! - 느린 벌: 한 벌만 쓰던 옮김 그대로다.
//!
//! 머리로 들어가는 바깥 가지는 조건 블록을 거쳐 두 벌 중 하나로 간다. 두 벌은
//! 레지스터 `alloca` 와 바깥 블록을 함께 쓰고, mem2reg 가 만나는 자리에 phi 를 둔다.
//! 모든 `nuw` 는 그 입력에서 참인 조건을 반복 앞에서 본 뒤에만 선다.
//!
//! 위 경계 `U` 의 출처:
//! - 반복 안의 32 비트 무부호 비교 가지가 한 가지 위에 남긴 사실 (`b <u L`,
//!   `b <=u L`; `L` 은 반복 내내 같은 레지스터 값이나 상수).
//! - 값을 만든 단계: 8/16 비트 무부호 적재, `Zext8`, `Zext16`, 상수, 경계가 있는
//!   값의 `and`, 오른쪽 자리 옮김, `or`, 32 비트 안에 머무는 덧셈.
//!
//! 세는 값 `r` 도 같은 틀로 다룬다: 반복 안에서 `r` 을 쓰는 단계가 `r = r + 1` 하나이고
//! 머리 블록 끝의 가지가 머리로 들어온 `r` 로 `low32(r) == low32(E)` 에서 반복을 떠나면,
//! 반복 앞에서 64 비트 `r <=u zext(low32(E))` 를 본 입력의 모든 바퀴에서 머리로 들어온
//! `r` 은 `[r0, low32(E)]` 안에 있다. 머리 밖 블록은 `r <u low32(E)` 인 바퀴에서만 돌므로
//! 그곳의 `r + 1` 은 32 비트 안에 머문다. 머리 안의 걸음은 떠나는 바퀴에도 돌아
//! `low32(E) + 1` 을 내므로, 조건 블록이 `low32(E) <u 2^32 - 1` 도 본다. 빠른 벌은
//! 그 덧셈을 64 비트 `add nuw nsw` 로 쓰고, `r` 과 그 사본의 0 확장을 값 그대로 쓴다.
//! LLVM 은 `r` 을 64 비트 세는 값으로 보고 주소 색인으로 쓴다.
//!
//! 비교 가지도 같은 틀로 다룬다: 반복 안의 32 비트 무부호 비교 `V cmp L` 에서 `L` 이 반복
//! 내내 같은 레지스터 값이나 상수이고 `V` 의 위 경계가 `a + U` (`a` 는 반복 내내 같은 값,
//! `U` 는 상수) 나 상수 `U` 이면, 반복 앞에서 64 비트 `zext(low32(a)) + U <u zext(low32(L))`
//! (또는 `<=u`) 를 본 입력의 모든 바퀴에서 `V <u L` (또는 `V <=u L`) 이다. 빠른 벌은 그
//! 가지를 늘 같은 쪽으로 쓴다. 같은 조건에서 `a + U < 2^32` 이므로 `V` 를 만든 덧셈에도
//! `nuw` 를 단다. 게스트의 범위 검사 가지가 이 모양이다.
//!
//! 계획은 몸체마다 한 번 세운다. 빠른 벌의 이득은 주소가 게스트 메모리로 갈 때만
//! 생기므로, 인스턴스마다 접근 행선지를 보고 표시를 고르는 일은 옮길 때 한다.

use ::std::{collections::BTreeMap, vec, vec::Vec};

use ::polyasm_format::{
    access::{AddressFamily, Direction, Value},
    executable::Opcode,
    width::Width,
};
use ::polytime_backend_jit::analysis::{Bodies, steps::Step};

use crate::{
    flow::{ANSWER_MASK, Control, Event, Flow},
    lower::{Compare, branch_compare, branch_immediate},
};

/// 두 벌로 옮기는 반복 하나의 단계 수 상한.
const MOST_STEPS: usize = 1024;

/// 32 비트 값의 가장 큰 값.
const LOW: u64 = 0xffff_ffff;

/// 반복 한 바퀴 안에서 값 하나의 이름.
///
/// 몸체 안 반복의 블록 그래프에서 뒤로 가는 가지를 뺀 그래프는 위상 순서를 가지므로,
/// 단계 하나는 한 바퀴에 많아야 한 번 돈다. 그래서 단계 하나가 쓴 값은 한 바퀴 안에서
/// 이름 하나로 부른다.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Sym {
    /// 이번 바퀴에 머리로 들어올 때 레지스터가 든 값.
    Entry(u8),
    /// 단계 하나가 레지스터 하나에 쓴 값.
    Made(u32, u8),
    /// 블록 머리에서 서로 다른 값이 만난 값.
    Joined(u32, u8),
}

/// 비교 사실의 오른쪽.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Limit {
    Value(Sym),
    Constant(u64),
}

/// 한 길 위에서 참인 사실: `value` 의 낮은 32 비트가 `limit` 의 낮은 32 비트보다
/// 작다 (`strict`) 또는 작거나 같다.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Fact {
    value: Sym,
    limit: Limit,
    strict: bool,
}

/// 한 자리의 레지스터 이름과 사실.
#[derive(Clone, Debug)]
struct State {
    regs: [Sym; 64],
    facts: Vec<Fact>,
}

impl State {
    fn entry() -> Self {
        let mut regs = [Sym::Entry(0); 64];
        for (at, slot) in regs.iter_mut().enumerate() {
            *slot = Sym::Entry(at as u8);
        }
        Self { regs, facts: Vec::new() }
    }
}

/// 조건 블록이 보는 레지스터나 상수.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Bound {
    Register(u8),
    Constant(u32),
}

/// 반복 앞에서 한 번 보는 조건 하나. 레지스터는 머리로 들어가기 직전의 값이고, 반복
/// 안에서 같은 값을 지킨다.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Guard {
    /// `zext(low32(base)) + most <= 2^32 - 1`.
    Room { base: u8, most: u64 },
    /// `strict` 면 `zext(low32(base)) + zext(low32(limit)) <= 2^32`, 그 밖에는
    /// `<= 2^32 - 1`.
    Span { base: u8, limit: u8, strict: bool },
    /// `start <=u zext(low32(end))`, `start` 는 64 비트 값 그대로다. `leaving` 이면 걸음이
    /// 떠나는 바퀴에도 돌므로 `zext(low32(end)) <u 2^32 - 1` 도 본다. 이 조건이 선 입력의
    /// 모든 바퀴에서 세는 값과 걸음의 답은 `2^32` 보다 작다.
    Order { start: u8, end: Bound, leaving: bool },
    /// `zext(low32(base)) + most` (`base` 가 없으면 `most`) 가 `zext(low32(limit))` 보다
    /// 작다 (`strict`) 또는 작거나 같다. 64 비트로 셈한다.
    Below {
        base: Option<u8>,
        most: u64,
        limit: Bound,
        strict: bool,
    },
}

/// 빠른 벌에서 늘 같은 쪽으로 가는 비교 가지 하나.
#[derive(Clone, Debug)]
pub(crate) struct Known {
    /// 가지 단계.
    pub(crate) step: u32,
    /// 가지를 늘 타면 참, 늘 지나치면 거짓.
    pub(crate) taken: bool,
    /// 이 가지가 늘 같은 쪽으로 가는 조건.
    pub(crate) guard: Guard,
}

/// 빠른 벌에서 `nuw` 를 다는 32 비트 덧셈 하나.
#[derive(Clone, Debug)]
pub(crate) struct Mark {
    /// 덧셈 단계.
    pub(crate) step: u32,
    /// 세는 값의 한 걸음(`r = r + 1`)이면 참, 주소 덧셈이면 거짓.
    pub(crate) counter: bool,
    /// 반복 내내 같은 값을 든 피연산자의 슬롯 (1 또는 2). 세는 값은 1.
    pub(crate) base_slot: usize,
    /// 이 덧셈이 32 비트 안에 머무는 조건.
    pub(crate) guard: Guard,
    /// 이 값을 주소로 쓰는 접근 단계.
    pub(crate) uses: Vec<u32>,
    /// 다른 항이 같은 바퀴에서 표시를 단 덧셈 단계의 합이면 그 단계. 빠른 벌은 두 덧셈의
    /// 반복 내내 같은 항을 한데 모아 주소의 기준으로 쓴다.
    pub(crate) chain: Option<u32>,
}

/// 두 벌로 옮기는 반복 하나.
#[derive(Clone, Debug)]
pub(crate) struct Twin {
    /// 머리 블록의 첫 단계.
    pub(crate) header: u32,
    /// 블록마다 반복 안에 드는지.
    pub(crate) inside: Vec<bool>,
    /// 빠른 벌의 덧셈 표시.
    pub(crate) marks: Vec<Mark>,
    /// 빠른 벌에서 늘 같은 쪽으로 가는 비교 가지.
    pub(crate) known: Vec<Known>,
}

/// 모든 몸체의 두 벌 계획.
pub(crate) fn plan(bodies: &Bodies, flows: &[Flow], threads: usize) -> Vec<Vec<Twin>> {
    let list = bodies.bodies();
    let count = list.len();
    let chunk = count.div_ceil(threads.max(1)).max(1);
    let mut out: Vec<Vec<Twin>> = Vec::with_capacity(count);
    ::std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut start = 0;
        while start < count {
            let end = (start + chunk).min(count);
            handles.push(scope.spawn(move || {
                let mut held = Vec::with_capacity(end - start);
                for own in start..end {
                    let twins = match (list.get(own), flows.get(own)) {
                        (Some(body), Some(flow)) => self::body_twins(bodies.window(body), flow),
                        _ => Vec::new(),
                    };
                    held.push(twins);
                }
                held
            }));
            start = end;
        }
        for handle in handles {
            match handle.join() {
                Ok(held) => out.extend(held),
                Err(_) => out.clear(),
            }
        }
    });
    if out.len() != count {
        out = vec![Vec::new(); count];
    }
    out
}

/// 블록 그래프의 역후위 순서 (들어가는 블록에서 닿는 블록만).
fn reverse_postorder(successors: &[Vec<u32>]) -> Vec<u32> {
    let count = successors.len();
    let mut order = Vec::with_capacity(count);
    if count == 0 {
        return order;
    }
    let mut seen = vec![false; count];
    let mut stack: Vec<(u32, usize)> = vec![(0, 0)];
    seen[0] = true;
    while let Some((block, next)) = stack.last().copied() {
        let list = successors.get(block as usize).map_or(&[][..], Vec::as_slice);
        if let Some(to) = list.get(next).copied() {
            if let Some(top) = stack.last_mut() {
                top.1 += 1;
            }
            if let Some(mark) = seen.get_mut(to as usize)
                && !*mark
            {
                *mark = true;
                stack.push((to, 0));
            }
        } else {
            order.push(block);
            stack.pop();
        }
    }
    order.reverse();
    order
}

/// 직접 지배 블록 (Cooper, Harvey, Kennedy). 들어가는 블록에서 닿는 블록만 채우고 나머지
/// 칸은 `u32::MAX` 다.
fn dominators(order: &[u32], number: &[u32], predecessors: &[Vec<u32>]) -> Vec<u32> {
    let count = number.len();
    let mut idom = vec![u32::MAX; count];
    let Some(first) = order.first().copied() else {
        return idom;
    };
    idom[first as usize] = first;
    let intersect = |idom: &[u32], mut left: u32, mut right: u32| -> u32 {
        while left != right {
            while number[left as usize] > number[right as usize] {
                left = idom[left as usize];
            }
            while number[right as usize] > number[left as usize] {
                right = idom[right as usize];
            }
        }
        left
    };
    loop {
        let mut moved = false;
        for block in order.iter().skip(1).copied() {
            let mut chosen = u32::MAX;
            for pred in predecessors.get(block as usize).map_or(&[][..], Vec::as_slice) {
                if idom[*pred as usize] == u32::MAX {
                    continue;
                }
                chosen = if chosen == u32::MAX { *pred } else { intersect(&idom, *pred, chosen) };
            }
            if chosen != u32::MAX && idom[block as usize] != chosen {
                idom[block as usize] = chosen;
                moved = true;
            }
        }
        if !moved {
            return idom;
        }
    }
}

/// `head` 가 `block` 을 지배하는지.
fn dominates(idom: &[u32], head: u32, mut block: u32) -> bool {
    loop {
        if block == head {
            return true;
        }
        let up = idom[block as usize];
        if up == block || up == u32::MAX {
            return false;
        }
        block = up;
    }
}

/// 몸체 하나의 두 벌 계획.
fn body_twins(steps: &[Step], flow: &Flow) -> Vec<Twin> {
    let blocks = flow.starts.len();
    let mut out = Vec::new();
    if blocks == 0 || flow.offsets.len() != steps.len() + 1 || flow.successors.len() != blocks {
        return out;
    }
    let mut predecessors: Vec<Vec<u32>> = vec![Vec::new(); blocks];
    for (from, list) in flow.successors.iter().enumerate() {
        for to in list {
            if let Some(held) = predecessors.get_mut(*to as usize) {
                held.push(from as u32);
            }
        }
    }
    let order = self::reverse_postorder(&flow.successors);
    let mut number = vec![u32::MAX; blocks];
    for (at, block) in order.iter().enumerate() {
        number[*block as usize] = at as u32;
    }
    let idom = self::dominators(&order, &number, &predecessors);
    let mut tails: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for block in order.iter().copied() {
        for to in &flow.successors[block as usize] {
            if number[*to as usize] <= number[block as usize] && self::dominates(&idom, *to, block) {
                tails.entry(*to).or_default().push(block);
            }
        }
    }
    for (header, latches) in tails {
        if flow.doomed.get(header as usize).copied().unwrap_or(true) {
            continue;
        }
        let mut inside = vec![false; blocks];
        inside[header as usize] = true;
        let mut walk = latches.clone();
        while let Some(block) = walk.pop() {
            let slot = block as usize;
            if inside[slot] || number[slot] == u32::MAX {
                continue;
            }
            inside[slot] = true;
            walk.extend(predecessors[slot].iter().copied());
        }
        let Some(ranked) = self::ranked(flow, &inside, header) else {
            continue;
        };
        let size: usize = ranked
            .iter()
            .map(|block| {
                let start = flow.starts[*block as usize] as usize;
                let end = flow.starts.get(*block as usize + 1).map_or(steps.len(), |end| *end as usize);
                end - start
            })
            .sum();
        if size > MOST_STEPS {
            continue;
        }
        let mut walker = Walker::new(steps, flow);
        let (marks, known) = walker.run(header, &ranked, &latches, &inside, &predecessors);
        if !marks.is_empty() || !known.is_empty() {
            out.push(Twin {
                header: flow.starts[header as usize],
                inside,
                marks,
                known,
            });
        }
    }
    out
}

/// 반복 블록의 위상 순서 (머리로 가는 가지를 뺀 그래프). 안쪽 반복이 있으면 `None`.
fn ranked(flow: &Flow, inside: &[bool], header: u32) -> Option<Vec<u32>> {
    let blocks = inside.len();
    let mut pending = vec![0_u32; blocks];
    let mut members = 0;
    for (block, held) in inside.iter().enumerate() {
        if !*held {
            continue;
        }
        members += 1;
        for to in &flow.successors[block] {
            if inside[*to as usize] && *to != header {
                pending[*to as usize] += 1;
            }
        }
    }
    let mut ready = vec![header];
    let mut out = Vec::with_capacity(members);
    while let Some(block) = ready.pop() {
        out.push(block);
        for to in &flow.successors[block as usize] {
            let slot = *to as usize;
            if inside[slot] && *to != header {
                pending[slot] -= 1;
                if pending[slot] == 0 {
                    ready.push(*to);
                }
            }
        }
    }
    (out.len() == members).then_some(out)
}

/// 주소 덧셈 후보.
struct Add {
    step: u32,
    block: u32,
    dest: u8,
    left: Sym,
    right: Sym,
    facts: Vec<Fact>,
}

/// 상수 한 걸음 덧셈 후보 (`d = s + imm`).
struct Stride {
    step: u32,
    block: u32,
    dest: u8,
    source: u8,
    from: Sym,
    amount: i64,
}

/// 반복 몸을 한 번 걸으며 값 이름과 사실을 모은다.
struct Walker<'a> {
    steps: &'a [Step],
    flow: &'a Flow,
    /// 낮은 32 비트가 다른 값과 같은 값.
    low: BTreeMap<Sym, Sym>,
    /// 낮은 32 비트의 위 경계 (포함).
    most: BTreeMap<Sym, u64>,
    /// 레지스터마다 반복 안에서 쓰는 단계 수.
    writes: [u32; 64],
    adds: Vec<Add>,
    strides: Vec<Stride>,
    /// 32 비트 주소 접근: (단계, 블록, 주소 값의 낮은 이름).
    accesses: Vec<(u32, u32, Sym)>,
}

fn register(step: &Step, slot: usize) -> Option<u8> {
    step.regs.get(slot).copied().flatten().map(|held| held.number())
}

/// `or` 결과의 위 경계.
fn or_most(left: u64, right: u64) -> u64 {
    let high = left.max(right);
    if high == 0 {
        return 0;
    }
    let bits = u64::BITS - high.leading_zeros();
    ((1_u64 << bits) - 1).min(LOW)
}

impl<'a> Walker<'a> {
    fn new(steps: &'a [Step], flow: &'a Flow) -> Self {
        Self {
            steps,
            flow,
            low: BTreeMap::new(),
            most: BTreeMap::new(),
            writes: [0; 64],
            adds: Vec::new(),
            strides: Vec::new(),
            accesses: Vec::new(),
        }
    }

    fn lowered(&self, sym: Sym) -> Sym {
        self.low.get(&sym).copied().unwrap_or(sym)
    }

    fn most_of(&self, sym: Option<Sym>) -> u64 {
        sym.map(|sym| self.lowered(sym))
            .and_then(|sym| self.most.get(&sym).copied())
            .unwrap_or(LOW)
    }

    fn range(&self, block: u32) -> (usize, usize) {
        let start = self.flow.starts[block as usize] as usize;
        let end = self
            .flow
            .starts
            .get(block as usize + 1)
            .map_or(self.steps.len(), |end| *end as usize);
        (start, end)
    }

    /// 단계 하나의 값 이름을 옮긴다.
    #[allow(clippy::too_many_lines)]
    fn transfer(&mut self, index: usize, block: u32, state: &mut State) {
        let Some(step) = self.steps.get(index) else {
            return;
        };
        let at = index as u32;
        let opcode = step.opcode;
        let from = self.flow.offsets[index] as usize;
        let to = self.flow.offsets[index + 1] as usize;
        let events = self.flow.events.get(from..to).unwrap_or_default();
        if opcode == Opcode::Xmov
            && !crate::lower::barrier(step)
            && let (Some(into), Some(source)) = (register(step, 0), register(step, 1))
        {
            state.regs[into as usize] = state.regs[source as usize];
            self.writes[into as usize] += 1;
            return;
        }
        if opcode == Opcode::Zext32
            && let (Some(into), Some(source)) = (register(step, 0), register(step, 1))
        {
            let made = Sym::Made(at, into);
            let low = self.lowered(state.regs[source as usize]);
            self.low.insert(made, low);
            state.regs[into as usize] = made;
            self.writes[into as usize] += 1;
            return;
        }
        if let Some(access) = opcode.access()
            && matches!(access.family, AddressFamily::Offset | AddressFamily::Zero)
            && access.address_bytes == 4
            && let Some(base) = register(step, 1)
        {
            let sym = self.lowered(state.regs[base as usize]);
            self.accesses.push((at, block, sym));
        }
        let left = register(step, 1).map(|held| state.regs[held as usize]);
        let right = register(step, 2).map(|held| state.regs[held as usize]);
        let mut written = 0_u64;
        for event in events {
            match *event {
                Event::Write(held) => written |= 1_u64 << held,
                Event::Call(_) => written |= ANSWER_MASK,
                Event::Read(_) | Event::Return => {}
            }
        }
        for held in crate::lower::bits(written) {
            state.regs[held as usize] = Sym::Made(at, held);
            self.writes[held as usize] += 1;
        }
        let Some(into) = register(step, 0).filter(|into| written & (1_u64 << into) != 0) else {
            return;
        };
        let made = Sym::Made(at, into);
        let immediate = ::polytime_backend_jit::walk::immediate_of(step);
        let most = match opcode {
            Opcode::Zext8 => Some(0xff),
            Opcode::Zext16 => Some(0xffff),
            Opcode::Xzero => Some(0),
            Opcode::Xone => Some(1),
            Opcode::Xconst8 | Opcode::Xconst16 | Opcode::Xconst32 | Opcode::Xconst64 => {
                Some(step.immediate as u64 & LOW)
            }
            Opcode::XBand32 => Some(self.most_of(left).min(self.most_of(right))),
            Opcode::Xband32S8 | Opcode::Xband32S32 => {
                Some(self.most_of(left).min(immediate as u64 & LOW))
            }
            Opcode::Xshr32UU6 => Some(self.most_of(left) >> (step.aux & 31)),
            Opcode::Xshr32U => Some(self.most_of(left)),
            Opcode::XBor32 => Some(self::or_most(self.most_of(left), self.most_of(right))),
            Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
                Some(self::or_most(self.most_of(left), immediate as u64 & LOW))
            }
            Opcode::Xadd32 => self.most_of(left).checked_add(self.most_of(right)).filter(|sum| *sum <= LOW),
            Opcode::Xadd32U8 | Opcode::Xadd32U32 => u64::try_from(immediate)
                .ok()
                .and_then(|amount| self.most_of(left).checked_add(amount))
                .filter(|sum| *sum <= LOW),
            _ => opcode.access().and_then(|access| {
                match (access.direction, access.value, access.width.bytes(), access.atomic) {
                    (Direction::Read, Value::Integer { signed: false }, 1, None) => Some(0xff),
                    (Direction::Read, Value::Integer { signed: false }, 2, None) => Some(0xffff),
                    _ => None,
                }
            }),
        };
        if let Some(most) = most.filter(|most| *most < LOW) {
            self.most.insert(made, most);
        }
        match opcode {
            Opcode::Xadd32 => {
                if let (Some(left), Some(right)) = (left, right) {
                    let (left, right) = (self.lowered(left), self.lowered(right));
                    let facts = state
                        .facts
                        .iter()
                        .filter(|fact| fact.value == left || fact.value == right)
                        .copied()
                        .collect();
                    self.adds.push(Add {
                        step: at,
                        block,
                        dest: into,
                        left,
                        right,
                        facts,
                    });
                }
            }
            Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
                if let (Some(source), Some(from)) = (register(step, 1), left) {
                    self.strides.push(Stride {
                        step: at,
                        block,
                        dest: into,
                        source,
                        from: self.lowered(from),
                        amount: immediate,
                    });
                }
            }
            _ => {}
        }
    }

    /// 블록 끝 가지의 비교: 32 비트 무부호 비교와 같음 비교를 읽는다.
    fn compare(&self, block: u32, state: &State) -> Option<(Compare, Sym, Limit, u32)> {
        let (start, end) = self.range(block);
        if end <= start {
            return None;
        }
        let last = end - 1;
        let Some(Control::Branch(target)) = self.flow.control.get(last) else {
            return None;
        };
        let step = self.steps.get(last)?;
        let compare = branch_compare(step.opcode)?;
        if ::polyasm_format::width::width(step.opcode) != Some(Width::Low) {
            return None;
        }
        let left = self.lowered(state.regs[register(step, 0)? as usize]);
        let right = match register(step, 1) {
            Some(held) => Limit::Value(self.lowered(state.regs[held as usize])),
            None => Limit::Constant(branch_immediate(step) as u64 & LOW),
        };
        let target_block = *self.flow.block_of.get(*target as usize)?;
        Some((compare, left, right, target_block))
    }

    /// 블록 끝에서 `to` 로 가는 가지 위의 사실.
    fn edge_facts(&self, block: u32, to: u32, state: &State) -> Vec<Fact> {
        let mut out = Vec::new();
        let Some((compare, left, right, target)) = self.compare(block, state) else {
            return out;
        };
        let (_, end) = self.range(block);
        let fall = self.flow.block_of.get(end).copied();
        if fall == Some(target) {
            return out;
        }
        let taken = to == target;
        // `left compare right` 가 참인 가지인지.
        let truth = taken;
        let mut push = |value: Limit, limit: Limit, strict: bool| {
            if let Limit::Value(value) = value {
                out.push(Fact { value, limit, strict });
            }
        };
        let left_limit = Limit::Value(left);
        match (compare, truth) {
            (Compare::Ult, true) | (Compare::Uge, false) => push(left_limit, right, true),
            (Compare::Ule, true) | (Compare::Ugt, false) => push(left_limit, right, false),
            (Compare::Ugt, true) | (Compare::Ule, false) => push(right, left_limit, true),
            (Compare::Uge, true) | (Compare::Ult, false) => push(right, left_limit, false),
            _ => {}
        }
        out
    }

    /// 반복 몸을 걷고 빠른 벌의 덧셈 표시와 늘 같은 쪽으로 가는 가지를 돌려준다.
    #[allow(clippy::too_many_lines)]
    fn run(
        &mut self,
        header: u32,
        ranked: &[u32],
        latches: &[u32],
        inside: &[bool],
        predecessors: &[Vec<u32>],
    ) -> (Vec<Mark>, Vec<Known>) {
        let blocks = inside.len();
        let mut ends: Vec<Option<State>> = vec![None; blocks];
        for block in ranked.iter().copied() {
            let mut state = if block == header {
                State::entry()
            } else {
                let mut joined: Option<State> = None;
                for pred in &predecessors[block as usize] {
                    let Some(Some(end)) = ends.get(*pred as usize) else {
                        continue;
                    };
                    let mut facts = end.facts.clone();
                    facts.extend(self.edge_facts(*pred, block, end));
                    facts.sort_unstable();
                    facts.dedup();
                    match &mut joined {
                        None => {
                            joined = Some(State {
                                regs: end.regs,
                                facts,
                            });
                        }
                        Some(held) => {
                            for (at, slot) in held.regs.iter_mut().enumerate() {
                                if *slot != end.regs[at] {
                                    *slot = Sym::Joined(block, at as u8);
                                }
                            }
                            held.facts.retain(|fact| facts.binary_search(fact).is_ok());
                        }
                    }
                }
                let Some(joined) = joined else {
                    return (Vec::new(), Vec::new());
                };
                joined
            };
            let (start, end) = self.range(block);
            for index in start..end {
                self.transfer(index, block, &mut state);
            }
            ends[block as usize] = Some(state);
        }
        // 반복 내내 같은 값: 모든 되돌이 블록 끝에서 머리 값 그대로인 레지스터.
        let mut steady = [true; 64];
        for latch in latches {
            let Some(Some(end)) = ends.get(*latch as usize) else {
                return (Vec::new(), Vec::new());
            };
            for (at, slot) in steady.iter_mut().enumerate() {
                if end.regs[at] != Sym::Entry(at as u8) {
                    *slot = false;
                }
            }
        }
        let fixed = |sym: Sym| -> Option<u8> {
            match sym {
                Sym::Entry(held) if held < 32 && steady[held as usize] => Some(held),
                _ => None,
            }
        };
        let mut marks = Vec::new();
        for add in &self.adds {
            let uses: Vec<u32> = self
                .accesses
                .iter()
                .filter(|(at, block, sym)| {
                    *block == add.block && *at > add.step && *sym == Sym::Made(add.step, add.dest)
                })
                .map(|(at, _, _)| *at)
                .collect();
            if uses.is_empty() {
                continue;
            }
            let mut chosen: Option<(Guard, usize)> = None;
            for (base_slot, base, other) in [(1, add.left, add.right), (2, add.right, add.left)] {
                let Some(base) = fixed(base) else {
                    continue;
                };
                if fixed(other).is_some() {
                    continue;
                }
                let mut most = self.most.get(&other).copied().unwrap_or(LOW);
                let mut span: Option<(u8, bool)> = None;
                for fact in add.facts.iter().filter(|fact| fact.value == other) {
                    match fact.limit {
                        Limit::Constant(limit) => {
                            let bound = if fact.strict { limit.checked_sub(1) } else { Some(limit) };
                            if let Some(bound) = bound {
                                most = most.min(bound);
                            }
                        }
                        Limit::Value(limit) => {
                            if let Some(limit) = fixed(limit) {
                                span = match span {
                                    Some((_, true)) => span,
                                    _ => Some((limit, fact.strict)),
                                };
                            }
                        }
                    }
                }
                let guard = if most < LOW {
                    Some(Guard::Room { base, most })
                } else {
                    span.map(|(limit, strict)| Guard::Span { base, limit, strict })
                };
                if let Some(guard) = guard {
                    chosen = Some((guard, base_slot));
                    break;
                }
            }
            if let Some((guard, base_slot)) = chosen {
                marks.push(Mark {
                    step: add.step,
                    counter: false,
                    base_slot,
                    guard,
                    uses,
                    chain: None,
                });
            }
        }
        let known = self.known(ranked, &ends, &fixed, &mut marks);
        // 다른 항이 표시를 단 다른 덧셈의 값이면 그 덧셈을 잇는다: 두 덧셈 모두 32 비트
        // 안에 머물므로 `a + (c + d)` 는 `(a + c) + d` 와 같은 바이트를 가리킨다.
        let steps: Vec<u32> = marks.iter().map(|mark| mark.step).collect();
        for mark in &mut marks {
            let Some(add) = self.adds.iter().find(|add| add.step == mark.step) else {
                continue;
            };
            let other = if mark.base_slot == 1 { add.right } else { add.left };
            if let Some(source) = self.adds.iter().find(|held| Sym::Made(held.step, held.dest) == other)
                && source.step != mark.step
                && steps.contains(&source.step)
            {
                mark.chain = Some(source.step);
            }
        }
        if let Some(counter) = self.counter(header, &ends, inside, &steady) {
            marks.push(counter);
        }
        (marks, known)
    }

    /// 빠른 벌에서 늘 같은 쪽으로 가는 비교 가지. 가지의 값이 반복 내내 같은 항 `a` 와 위
    /// 경계 `U` 를 가진 다른 항의 덧셈이면, 그 덧셈에도 같은 조건으로 `nuw` 표시를 단다.
    fn known(
        &self,
        ranked: &[u32],
        ends: &[Option<State>],
        fixed: &dyn Fn(Sym) -> Option<u8>,
        marks: &mut Vec<Mark>,
    ) -> Vec<Known> {
        // 덧셈 값마다 (반복 내내 같은 항, 다른 항의 위 경계, 덧셈 단계, 같은 항의 슬롯).
        let mut sums: BTreeMap<Sym, (u8, u64, u32, usize)> = BTreeMap::new();
        for add in &self.adds {
            for (slot, base, other) in [(1, add.left, add.right), (2, add.right, add.left)] {
                let Some(base) = fixed(base) else {
                    continue;
                };
                if fixed(other).is_some() {
                    continue;
                }
                let mut most = self.most.get(&other).copied().unwrap_or(LOW);
                for fact in add.facts.iter().filter(|fact| fact.value == other) {
                    if let Limit::Constant(limit) = fact.limit {
                        let bound = if fact.strict { limit.checked_sub(1) } else { Some(limit) };
                        if let Some(bound) = bound {
                            most = most.min(bound);
                        }
                    }
                }
                if most < LOW {
                    sums.insert(Sym::Made(add.step, add.dest), (base, most, add.step, slot));
                    break;
                }
            }
        }
        let mut out = Vec::new();
        for block in ranked.iter().copied() {
            let Some(Some(end)) = ends.get(block as usize) else {
                continue;
            };
            let Some((compare, left, right, target)) = self.compare(block, end) else {
                continue;
            };
            let (_, stop) = self.range(block);
            if stop == 0 || self.flow.block_of.get(stop).copied() == Some(target) {
                continue;
            }
            let limit_of = |limit: Limit| -> Option<Bound> {
                match limit {
                    Limit::Constant(value) => u32::try_from(value).ok().map(Bound::Constant),
                    Limit::Value(sym) => fixed(sym).map(Bound::Register),
                }
            };
            // (값, 경계, 값이 비교의 왼쪽인지)
            let mut pairs = Vec::new();
            if let Some(limit) = limit_of(right) {
                pairs.push((left, limit, true));
            }
            if let Limit::Value(value) = right
                && let Some(limit) = limit_of(Limit::Value(left))
            {
                pairs.push((value, limit, false));
            }
            for (value, limit, value_left) in pairs {
                // (`V <u L` 이 필요한지, 가지를 늘 타는지)
                let (strict, taken) = match (compare, value_left) {
                    (Compare::Ult, true) | (Compare::Ugt, false) => (true, true),
                    (Compare::Ule, true) | (Compare::Uge, false) => (false, true),
                    (Compare::Ugt, true) | (Compare::Ult, false) => (false, false),
                    (Compare::Uge, true) | (Compare::Ule, false) => (true, false),
                    _ => continue,
                };
                let upper = match self.most.get(&value).copied().filter(|most| *most < LOW) {
                    Some(most) => Some((None, most, None)),
                    None => sums
                        .get(&value)
                        .map(|(base, most, step, slot)| (Some(*base), *most, Some((*step, *slot)))),
                };
                let Some((base, most, add)) = upper else {
                    continue;
                };
                // 두 항이 모두 상수인 비교는 LLVM 이 스스로 접는다.
                if base.is_none() && matches!(limit, Bound::Constant(_)) {
                    continue;
                }
                let guard = Guard::Below { base, most, limit, strict };
                out.push(Known {
                    step: (stop - 1) as u32,
                    taken,
                    guard,
                });
                if let Some((step, slot)) = add
                    && !marks.iter().any(|mark| mark.step == step)
                {
                    marks.push(Mark {
                        step,
                        counter: false,
                        base_slot: slot,
                        guard,
                        uses: Vec::new(),
                        chain: None,
                    });
                }
                break;
            }
        }
        out
    }

    /// 머리 블록 끝의 같음 비교로 떠나는 세는 값.
    fn counter(
        &self,
        header: u32,
        ends: &[Option<State>],
        inside: &[bool],
        steady: &[bool; 64],
    ) -> Option<Mark> {
        let end = ends.get(header as usize)?.as_ref()?;
        let (compare, left, right, target) = self.compare(header, end)?;
        let (_, last) = self.range(header);
        let fall = *self.flow.block_of.get(last)?;
        let stays = |block: u32| inside.get(block as usize).copied().unwrap_or(false);
        let leaves_on_equal = match compare {
            Compare::Eq => !stays(target) && stays(fall),
            Compare::Ne => stays(target) && !stays(fall),
            _ => false,
        };
        if !leaves_on_equal {
            return None;
        }
        let bound_of = |limit: Limit| -> Option<Bound> {
            match limit {
                Limit::Constant(value) => u32::try_from(value).ok().map(Bound::Constant),
                Limit::Value(Sym::Entry(held)) if held < 32 && steady[held as usize] => {
                    Some(Bound::Register(held))
                }
                Limit::Value(_) => None,
            }
        };
        let mut pairs = Vec::new();
        if let Some(end) = bound_of(right) {
            pairs.push((left, end));
        }
        if let Limit::Value(right) = right
            && let Some(end) = bound_of(Limit::Value(left))
        {
            pairs.push((right, end));
        }
        for (value, end) in pairs {
            let Sym::Entry(held) = value else {
                continue;
            };
            if held >= 32 || steady[held as usize] || self.writes[held as usize] != 1 {
                continue;
            }
            let Some(stride) = self.strides.iter().find(|stride| {
                stride.dest == held
                    && stride.source == held
                    && stride.amount == 1
                    && stride.from == Sym::Entry(held)
            }) else {
                continue;
            };
            // 머리 밖 블록은 머리의 머무는 가지를 지난 바퀴, 곧 `r <u low32(E)` 인 바퀴에서만
            // 돈다. 머리 안의 걸음은 `r = low32(E)` 인 떠나는 바퀴에도 돌아 `E + 1` 을 내므로,
            // 조건 블록이 `low32(E) <u 2^32 - 1` 도 본다.
            let leaving = stride.block == header;
            if leaving && end == Bound::Constant(u32::MAX) {
                continue;
            }
            let uses: Vec<u32> = self
                .accesses
                .iter()
                .filter(|(_, _, sym)| {
                    *sym == Sym::Entry(held) || *sym == Sym::Made(stride.step, held)
                })
                .map(|(at, _, _)| *at)
                .collect();
            if uses.is_empty() {
                continue;
            }
            return Some(Mark {
                step: stride.step,
                counter: true,
                base_slot: 1,
                guard: Guard::Order { start: held, end, leaving },
                uses,
                chain: None,
            });
        }
        None
    }
}
