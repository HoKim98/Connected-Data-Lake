//! 옮긴 프레임에서 0 으로 채울 바이트를 고른다.
//!
//! 게스트 스택의 바이트는 늘 정해진 값을 담고, LLVM `alloca` 의 첫 바이트는 `undef` 다.
//! `undef` 바이트를 읽은 값이 비교나 주소로 가면 LLVM 은 그 경로를 마음대로 고른다.
//! 그래서 옮긴 프레임은 게스트 스택처럼 정해진 바이트로 시작해야 한다.
//!
//! 프레임 전체를 진입마다 0 으로 채우면 이 조건이 선다. 이 모듈은 같은 결과를 더 적은
//! 저장으로 낸다. 전방 자료 흐름 두 개가 블록마다 프레임 바이트 집합을 따라간다.
//! - 반드시 쓴 바이트: 진입에서 이 자리까지 모든 길이 쓴 바이트 (교집합).
//! - 쓸 수도 있는 바이트: 진입에서 이 자리까지 어느 한 길이 쓴 바이트 (합집합).
//!
//! 진입 때 0 으로 채우는 바이트는 두 가지다.
//! 1. 읽기 하나가 닿는 바이트 가운데 그 자리에서 반드시 쓴 바이트 밖의 바이트.
//! 2. 트랩으로만 끝나는 블록으로 가는 가지가 게스트 스택에 적는 바이트 가운데, 쓸 수도
//!    있는 바이트이면서 반드시 쓴 바이트 밖의 바이트.
//!
//! 그 가지가 적는 바이트 가운데 쓸 수도 있는 바이트 밖의 바이트는 모든 길이 비워 둔
//! 바이트다. 게스트 스택에 적은 뒤 그 범위를 0 으로 채운다.
//!
//! 읽기마다 닿는 바이트는 반드시 쓴 값이거나 진입의 0 에서 출발한 값이다. 둘 다 프레임
//! 전체를 0 으로 채운 프로그램이 같은 자리에서 읽는 값과 같다. 게스트 스택에 적는 바이트도
//! 같은 까닭으로 같다.

use ::std::{collections::BTreeMap, vec::Vec};

use ::polyasm_format::{access::Direction, executable::Opcode};

use super::{Analysis, Doomed, Instance, OWN, Reach, Redirect};
use crate::{flow::Flow, image::Image};

/// 진입 0 채우기 범위를 하나로 잇는 틈의 최대 바이트 수. 틈의 바이트를 더 채우는 일은
/// 결과를 그대로 두고 채우기 수를 줄인다.
const GAP: i64 = 8;

/// 옮긴 프레임 하나의 0 채우기 계획. 범위는 모두 진입 스택 포인터 기준 `[시작, 끝)` 이다.
#[derive(Clone, Debug, Default)]
pub(crate) struct Fill {
    /// 진입 때 0 으로 채우는 범위.
    pub(crate) entry: Vec<(i64, i64)>,
    /// 트랩으로만 끝나는 블록으로 가는 가지 (출발 블록, 도착 블록) 마다, 그 트랩 길이 닿는
    /// 바이트를 게스트 스택에 적은 뒤 0 으로 채우는 범위.
    pub(crate) doomed: BTreeMap<(u32, u32), Vec<(i64, i64)>>,
}

impl Fill {
    /// 프레임 전체 `[low, 0)` 를 진입 때 채우는 계획.
    pub(crate) fn whole(low: i64) -> Self {
        Self { entry: ::std::vec![(low, 0)], doomed: BTreeMap::new() }
    }
}

/// 프레임 바이트 집합. 비트 `k` 는 오프셋 `low + k` 다.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Bytes(Vec<u64>);

impl Bytes {
    fn empty(size: usize) -> Self {
        Self(::std::vec![0; size.div_ceil(64)])
    }

    fn full(size: usize) -> Self {
        let mut out = Self::empty(size);
        out.insert(0, size);
        out
    }

    fn on(&self, bit: usize) -> bool {
        self.0.get(bit / 64).is_some_and(|word| word & (1 << (bit % 64)) != 0)
    }

    fn insert(&mut self, start: usize, end: usize) {
        for bit in start..end {
            if let Some(word) = self.0.get_mut(bit / 64) {
                *word |= 1 << (bit % 64);
            }
        }
    }

    fn union(&mut self, other: &Self) {
        for (word, held) in self.0.iter_mut().zip(&other.0) {
            *word |= *held;
        }
    }

    fn intersect(&mut self, other: &Self) {
        for (word, held) in self.0.iter_mut().zip(&other.0) {
            *word &= *held;
        }
    }

    /// `[start, end)` 가운데 `known` 에 빠진 바이트를 더한다.
    fn uncovered(&mut self, start: usize, end: usize, known: &Self) {
        for bit in start..end {
            if !known.on(bit)
                && let Some(word) = self.0.get_mut(bit / 64)
            {
                *word |= 1 << (bit % 64);
            }
        }
    }

    /// `left` 에 있고 `right` 에 빠진 바이트를 더한다: `self |= left & !right`.
    fn difference(&mut self, left: &Self, right: &Self) {
        for ((word, held), taken) in self.0.iter_mut().zip(&left.0).zip(&right.0) {
            *word |= *held & !*taken;
        }
    }

    /// 켜진 비트의 범위를 오프셋으로 돌려준다. `gap` 이하의 틈은 잇는다.
    fn ranges(&self, size: usize, low: i64, gap: i64) -> Vec<(i64, i64)> {
        let mut out: Vec<(i64, i64)> = Vec::new();
        let mut bit = 0;
        while bit < size {
            if !self.on(bit) {
                bit += 1;
                continue;
            }
            let start = bit;
            while bit < size && self.on(bit) {
                bit += 1;
            }
            let (start, end) = (low + start as i64, low + bit as i64);
            match out.last_mut() {
                Some(last) if start - last.1 <= gap => last.1 = end,
                _ => out.push((start, end)),
            }
        }
        out
    }
}

/// 단계 하나가 자기 프레임에 하는 일. 범위는 비트 순번 `[시작, 끝)` 이다.
#[derive(Copy, Clone, Debug)]
enum Effect {
    /// 읽는다.
    Read(usize, usize),
    /// 범위 전체를 쓴다.
    Write(usize, usize),
    /// 범위 안 어딘가를 쓸 수 있다.
    Touch(usize, usize),
}

/// 단계마다 자기 프레임 효과를 모으는 문맥.
struct Effects<'a> {
    analysis: &'a Analysis,
    zones: BTreeMap<(u32, u8), (i64, i64)>,
    low: i64,
    size: usize,
}

impl Effects<'_> {
    /// 오프셋 범위를 프레임 안 비트 범위로 자른다.
    fn clamp(&self, start: i64, end: i64) -> (usize, usize) {
        let start = (start.clamp(self.low, 0) - self.low) as usize;
        let end = (end.clamp(self.low, 0) - self.low) as usize;
        (start, end.max(start).min(self.size))
    }

    /// 주소 슬롯 하나가 닿는 자기 프레임 비트 범위. `width` 는 고정 위치 접근의 폭이다.
    fn range(&self, index: usize, slot: u8, width: Option<i64>) -> Option<(usize, usize)> {
        let redirect = self.analysis.redirects.get(index).and_then(|held| held.get(usize::from(slot)))?;
        match (*redirect, width) {
            (Redirect::Direct(at), Some(width)) => Some(self.clamp(at, at.saturating_add(width))),
            (Redirect::Direct(_) | Redirect::Dynamic, _) => Some(match self.zones.get(&(index as u32, slot)) {
                Some((start, end)) => self.clamp(*start, *end),
                None => (0, self.size),
            }),
            _ => None,
        }
    }

    /// 대량 메모리 연산 슬롯 하나가 알려진 범위 전체를 쓰는지.
    fn exact(&self, index: usize, slot: u8) -> bool {
        self.analysis.exact.contains(&(index as u32, slot))
    }

    /// 단계 하나의 효과.
    fn of(&self, index: usize, opcode: Opcode, out: &mut Vec<Effect>) {
        if let Some(access) = opcode.access() {
            let width = i64::from(access.width.bytes());
            let direct = matches!(
                self.analysis.redirects.get(index).map(|held| held[0]),
                Some(Redirect::Direct(_))
            );
            if let Some((start, end)) = self.range(index, 0, Some(width)) {
                match access.direction {
                    Direction::Read => out.push(Effect::Read(start, end)),
                    Direction::Write if direct => out.push(Effect::Write(start, end)),
                    Direction::Write => out.push(Effect::Touch(start, end)),
                    Direction::ReadModifyWrite => {
                        out.push(Effect::Read(start, end));
                        out.push(Effect::Touch(start, end));
                    }
                }
            }
            return;
        }
        let read = |out: &mut Vec<Effect>, slot: u8| {
            if let Some((start, end)) = self.range(index, slot, None) {
                out.push(Effect::Read(start, end));
            }
        };
        let write = |out: &mut Vec<Effect>, slot: u8| {
            if let Some((start, end)) = self.range(index, slot, None) {
                out.push(if self.exact(index, slot) {
                    Effect::Write(start, end)
                } else {
                    Effect::Touch(start, end)
                });
            }
        };
        match opcode {
            Opcode::MemoryCopy | Opcode::MemoryMove | Opcode::MemoryCopy8 | Opcode::MemoryCopy64 => {
                read(out, 1);
                write(out, 0);
            }
            Opcode::MemorySet => write(out, 0),
            Opcode::MemoryCompare => {
                read(out, 0);
                read(out, 1);
            }
            _ => {}
        }
    }
}

/// 옮긴 인스턴스 하나의 0 채우기 계획을 만든다. 프레임이나 흐름이 비면 프레임 전체를
/// 채운다.
pub(crate) fn fill(
    image: &Image,
    flow: &Flow,
    instance: Instance,
    analysis: &Analysis,
    reaches: &BTreeMap<Instance, Reach>,
) -> Fill {
    let low = analysis.low;
    let blocks = flow.starts.len();
    let size = usize::try_from(low.unsigned_abs()).unwrap_or(0);
    let Some(body) = image.bodies.bodies().get(instance.body) else {
        return Fill::whole(low);
    };
    if size == 0 || blocks == 0 {
        return Fill::whole(low);
    }
    let steps = image.bodies.window(body);
    let context = Effects {
        analysis,
        zones: analysis
            .zones
            .iter()
            .map(|(step, slot, start, end)| ((*step, *slot), (*start, *end)))
            .collect(),
        low,
        size,
    };
    let calls: BTreeMap<u32, usize> = analysis
        .requirements
        .iter()
        .enumerate()
        .filter(|(_, (_, special))| special.own)
        .map(|(at, (step, _))| (*step, at))
        .collect();
    let doomed = |block: usize| flow.doomed.get(block).copied().unwrap_or(false);
    let range = |block: usize| {
        let start = flow.starts.get(block).copied().unwrap_or(0) as usize;
        let end = flow.starts.get(block + 1).map_or(steps.len(), |end| *end as usize);
        start.min(steps.len())..end.min(steps.len())
    };

    let mut effects: Vec<Vec<Effect>> = ::std::vec![Vec::new(); steps.len()];
    for block in (0..blocks).filter(|block| !doomed(*block)) {
        for index in range(block) {
            let out = &mut effects[index];
            context.of(index, steps[index].opcode, out);
            // 자기 프레임을 받는 호출 대상은 넘긴 주소에서 닿는 범위를 읽고 쓸 수 있다.
            let Some(at) = calls.get(&(index as u32)).copied() else {
                continue;
            };
            let callee = analysis.requirements[at].1.instance;
            let reach = reaches.get(&callee).filter(|reach| !reach.unknown);
            let passed = analysis.passed.get(at).map(Vec::as_slice).unwrap_or_default();
            for held in passed.iter().filter(|held| held.from == OWN) {
                let span = match (reach, held.at) {
                    (Some(reach), Some(base)) => reach
                        .hull
                        .get(&held.register)
                        .map(|(start, end)| context.clamp(base.saturating_add(*start), base.saturating_add(*end))),
                    _ => Some((0, size)),
                };
                if let Some((start, end)) = span {
                    out.push(Effect::Read(start, end));
                    out.push(Effect::Touch(start, end));
                }
            }
        }
    }

    let mut predecessors: Vec<Vec<usize>> = ::std::vec![Vec::new(); blocks];
    for (block, next) in flow.successors.iter().enumerate() {
        if doomed(block) {
            continue;
        }
        for to in next {
            if let Some(held) = predecessors.get_mut(*to as usize) {
                held.push(block);
            }
        }
    }
    let entry = |block: usize, must: &[Bytes], may: &[Bytes]| -> (Bytes, Bytes) {
        let mut held_must = Bytes::full(size);
        let mut held_may = Bytes::empty(size);
        for from in &predecessors[block] {
            held_must.intersect(&must[*from]);
            held_may.union(&may[*from]);
        }
        if block == 0 {
            held_must = Bytes::empty(size);
        }
        (held_must, held_may)
    };
    let apply = |effect: &Effect, must: &mut Bytes, may: &mut Bytes| match *effect {
        Effect::Write(start, end) => {
            must.insert(start, end);
            may.insert(start, end);
        }
        Effect::Touch(start, end) => may.insert(start, end),
        Effect::Read(..) => {}
    };

    let mut must: Vec<Bytes> = ::std::vec![Bytes::full(size); blocks];
    let mut may: Vec<Bytes> = ::std::vec![Bytes::empty(size); blocks];
    let mut moved = true;
    while moved {
        moved = false;
        for block in (0..blocks).filter(|block| !doomed(*block)) {
            let (mut held_must, mut held_may) = entry(block, &must, &may);
            for index in range(block) {
                for effect in &effects[index] {
                    apply(effect, &mut held_must, &mut held_may);
                }
            }
            if held_must != must[block] || held_may != may[block] {
                must[block] = held_must;
                may[block] = held_may;
                moved = true;
            }
        }
    }

    let whole = Bytes::full(size);
    let mut zero = Bytes::empty(size);
    let mut out = Fill::default();
    for block in (0..blocks).filter(|block| !doomed(*block)) {
        let (mut held_must, mut held_may) = entry(block, &must, &may);
        for index in range(block) {
            for effect in &effects[index] {
                if let Effect::Read(start, end) = *effect {
                    zero.uncovered(start, end, &held_must);
                }
                apply(effect, &mut held_must, &mut held_may);
            }
        }
        for to in flow.successors.get(block).map(Vec::as_slice).unwrap_or_default() {
            // 트랩 길로 가는 가지는 그 길이 닿는 바이트만 게스트 스택에 적는다.
            if !doomed(*to as usize) {
                continue;
            }
            let written = match analysis.doomed_frame.get(*to as usize).unwrap_or(&Doomed::Whole) {
                Doomed::Nothing => continue,
                Doomed::Whole => whole.clone(),
                Doomed::Bytes(list) => {
                    let mut held = Bytes::empty(size);
                    for (start, end) in list {
                        let (start, end) = context.clamp(*start, *end);
                        held.insert(start, end);
                    }
                    held
                }
            };
            let mut unsure = Bytes::empty(size);
            unsure.difference(&held_may, &held_must);
            unsure.intersect(&written);
            zero.union(&unsure);
            let mut blank = Bytes::empty(size);
            blank.difference(&written, &held_may);
            out.doomed.insert((block as u32, *to), blank.ranges(size, low, 0));
        }
    }
    out.entry = zero.ranges(size, low, GAP);
    out
}
