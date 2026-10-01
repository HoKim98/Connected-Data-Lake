//! 레코드마다 블록을 나누고, 레코드 사이의 레지스터 흐름을 푼다.
//!
//! 방출기는 레코드 하나를 LLVM 함수 하나로 만든다. 함수의 인자는 그
//! 레코드가 쓰기 전에 읽는 게스트 레지스터이고, 반환값은 호출자가 호출
//! 뒤에 읽는 답 레지스터(x0, x1, f0)다. 두 집합은 서로를 정의하므로 프로그램
//! 전체에 걸친 고정점으로 푼다. 집합은 커지기만 하므로 반복은 끝난다.
//!
//! 레지스터 비트: x0..x31 은 0..31, f0..f31 은 32..63 이다. x30 은 스택
//! 포인터로 항상 따로 넘기므로 두 집합 밖에 둔다.

use ::std::vec::Vec;

use ::polyasm_format::executable::Opcode;
use ::polytime_backend_jit::analysis::{Bodies, steps::Body};
use ::wasm_direct_core::{error::bail, result::Result};

/// 게스트 스택 포인터 레지스터 번호 ([`polyasm_format::executable::STACK_POINTER`]).
pub(crate) const STACK_REGISTER: u8 = ::polyasm_format::executable::STACK_POINTER.number();

/// 호출 너머로 보존되는 레지스터: 프레임 저장 뱅크 ([`polyasm_format::saved`]),
/// 곧 x16..x29 와 x31.
///
/// 호출된 쪽이 이 레지스터의 들어온 값을 읽는 일은 스택에 저장했다가 돌아가기
/// 전에 되돌려 놓는 일뿐이다. SSA 모델에서는 호출자의 값이 호출자 쪽에 그대로
/// 남으므로, 이 레지스터는 인자 집합 밖에 두고 호출된 쪽에서 0 으로 시작한다.
pub(crate) const PRESERVED_MASK: u64 = {
    let mut mask = 0_u64;
    let mut bit = 0_u32;
    while bit < u32::BITS {
        if let Some(register) = ::polyasm_format::saved::named(bit) {
            mask |= 1_u64 << register.number();
        }
        bit += 1;
    }
    mask
};

/// 호출이 바꾸는 레지스터: 보존 뱅크와 스택 포인터를 뺀 정수 레지스터 전부
/// (x0..x15) 와 실수 레지스터 전부 (f0..f31).
///
/// 보존 뱅크는 ABI 가 호출 너머로 지키므로 호출자의 SSA 값이 그대로 남는다.
pub(crate) const ANSWER_MASK: u64 = {
    let integer = u64::MAX >> (u64::BITS as usize - ::polyasm_format::executable::INTEGER_REGISTERS);
    let float = u64::MAX >> (u64::BITS as usize - ::polyasm_format::executable::FLOATING_REGISTERS);
    (integer & !PRESERVED_MASK & !(1_u64 << STACK_REGISTER)) | (float << 32)
};

/// 한 호출이 들어가는 곳.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Callee {
    /// 몸체 순번 하나.
    Body(usize),
    /// 간접 호출 분배 함수.
    Dispatch,
    /// 몸체 자리에 트랩 상태를 돌려주는 레코드.
    Refused,
}

/// 한 단계가 레지스터에 하는 일, 방출 순서대로.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Read(u8),
    Write(u8),
    Call(Callee),
    Return,
}

/// 한 단계 뒤에 실행이 가는 곳.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Control {
    /// 다음 단계로 흐른다.
    Next,
    /// 이 몸체의 한 단계로만 간다.
    Jump(u32),
    /// 한 단계 또는 다음 단계로 간다.
    Branch(u32),
    /// 표의 팔 하나로 간다. 비어 있는 팔은 트랩이다.
    Table(Vec<Option<u32>>),
    /// 반환하거나 트랩으로 끝난다.
    Stop,
}

/// 몸체 하나의 블록 구조와 사건 기록.
#[derive(Clone, Debug, Default)]
pub(crate) struct Flow {
    /// 단계마다 블록을 시작하는지.
    pub(crate) leader: Vec<bool>,
    /// 단계마다 흐름.
    pub(crate) control: Vec<Control>,
    /// 블록 시작 단계.
    pub(crate) starts: Vec<u32>,
    /// 블록마다 뒤따르는 블록.
    pub(crate) successors: Vec<Vec<u32>>,
    /// 모든 단계의 사건을 이어 붙인 것.
    pub(crate) events: Vec<Event>,
    /// 단계마다 사건의 시작 위치. 길이는 단계 수 더하기 하나.
    pub(crate) offsets: Vec<u32>,
    /// 단계마다 레지스터 쓰기만 하는 순수한 단계인지. 순수한 단계의 결과가
    /// 죽어 있으면 그 단계의 읽기도 죽은 읽기로 본다.
    pub(crate) pure: Vec<bool>,
    /// 단계마다 그 앞에서 어느 한 길에서라도 값이 정해진 레지스터.
    ///
    /// 선언한 인자, 이 몸체의 쓰기, 호출의 선언된 답이 값을 정한다. 호출은
    /// 정수 인자 창을 지우고 실수 뱅크의 값을 유지한다. 값이 정해지기 전의 레지스터를 읽는 것은
    /// ABI 가 쓰레기로 보는 값을 읽는 것이므로, 그 읽기는 죽은 읽기로 본다.
    pub(crate) defined: Vec<u64>,
    /// 이 몸체가 선언한 답 레지스터.
    pub(crate) returns: u64,
    /// 단계마다 속한 블록.
    pub(crate) block_of: Vec<u32>,
    /// 블록마다 모든 길이 트랩으로 끝나는지.
    ///
    /// 이런 블록에서는 모든 길이 트랩으로 끝나므로 프레임이 새어 나가도 결과가
    /// 같다. 들어가기
    /// 직전에 옮긴 프레임을 게스트 메모리에 적어 두고 그 뒤로는 게스트 메모리를
    /// 쓴다.
    pub(crate) doomed: Vec<bool>,
}

/// 사건 하나 뒤에 어느 한 길에서라도 값이 정해진 레지스터.
fn settle(state: u64, event: Event, returns: &dyn Fn(Callee) -> u64) -> u64 {
    match event {
        Event::Write(register) if register != STACK_REGISTER => state | (1_u64 << register),
        Event::Call(callee) => (state & !0xffff) | returns(callee),
        _ => state,
    }
}

/// 모든 몸체에서 단계마다 어느 한 길에서라도 값이 정해진 레지스터를 구한다.
pub(crate) fn define(
    flows: &mut [Flow],
    entry: &[u64],
    returns: &[u64],
    addressed: &[usize],
) {
    let dispatch: u64 = addressed
        .iter()
        .map(|index| returns.get(*index).copied().unwrap_or(0))
        .fold(0, |held, mask| held | mask);
    let answer = |callee: Callee| -> u64 {
        match callee {
            Callee::Body(index) => returns.get(index).copied().unwrap_or(0) & ANSWER_MASK,
            Callee::Dispatch => dispatch & ANSWER_MASK,
            Callee::Refused => 0,
        }
    };
    for (own, flow) in flows.iter_mut().enumerate() {
        let steps = flow.control.len();
        let blocks = flow.starts.len();
        let mut heads = ::std::vec![0_u64; blocks];
        let mut reached = ::std::vec![false; blocks];
        let mut defined = ::std::vec![0_u64; steps];
        if blocks == 0 {
            flow.defined = defined;
            continue;
        }
        heads[0] = entry.get(own).copied().unwrap_or(0);
        reached[0] = true;
        let mut pending = ::std::vec![0_usize];
        while let Some(block) = pending.pop() {
            let start = flow.starts[block] as usize;
            let end = flow.starts.get(block + 1).map_or(steps, |end| *end as usize);
            let mut state = heads[block];
            for step in start..end {
                if let Some(slot) = defined.get_mut(step) {
                    *slot = state;
                }
                let from = flow.offsets.get(step).copied().unwrap_or(0) as usize;
                let to = flow.offsets.get(step + 1).copied().unwrap_or(0) as usize;
                for event in flow.events.get(from..to).unwrap_or_default() {
                    state = self::settle(state, *event, &answer);
                }
            }
            for to in flow.successors.get(block).cloned().unwrap_or_default() {
                let to = to as usize;
                let joined = heads[to] | state;
                if !reached[to] || joined != heads[to] {
                    reached[to] = true;
                    heads[to] = joined;
                    pending.push(to);
                }
            }
        }
        flow.defined = defined;
        flow.returns = returns.get(own).copied().unwrap_or(0);
    }
}

/// 단계 하나가 레지스터 쓰기만 하는 순수한 단계인지.
fn pure(step: &::polytime_backend_jit::analysis::steps::Step) -> bool {
    use ::polyasm_format::access::{AddressFamily, Direction};
    let opcode = step.opcode;
    if crate::lower::barrier(step) {
        return false;
    }
    if opcode.banks().slots().iter().any(|bank| *bank == Some(::polyasm_format::bank::Bank::Vector)) {
        return false;
    }
    if let Some(access) = opcode.access() {
        return matches!(access.direction, Direction::Read)
            && access.atomic.is_none()
            && !matches!(access.family, AddressFamily::Zero);
    }
    if ::polyasm_format::transfer::branches(opcode) || ::polyasm_format::transfer::calls(opcode) {
        return false;
    }
    if let Some(::polyasm_format::convert::Conversion::ToInteger {
        out_of_range: ::polyasm_format::convert::OutOfRange::Refuses,
        ..
    }) = ::polyasm_format::convert::converted(opcode)
    {
        return false;
    }
    !matches!(
        opcode,
        Opcode::Jump
            | Opcode::BrTable32
            | Opcode::Ret
            | Opcode::Trap
            | Opcode::RuntimeWorkRead
            | Opcode::RuntimeWorkAbort
            | Opcode::RuntimeWorkWake
            | Opcode::RuntimeWorkWakeCurrent
            | Opcode::EpipeRunHost
            | Opcode::MemoryCopy
            | Opcode::MemoryMove
            | Opcode::MemorySet
            | Opcode::MemoryCopy8
            | Opcode::MemoryCopy64
            | Opcode::XDiv32U
            | Opcode::XDiv64U
            | Opcode::XRem32U
            | Opcode::XRem64U
            | Opcode::XDiv32S
            | Opcode::XDiv64S
            | Opcode::XRem32S
            | Opcode::XRem64S
            | Opcode::PushFrameSave
            | Opcode::PopFrameRestore
            | Opcode::StackAlloc32
            | Opcode::StackFree32
            | Opcode::PushFrame
            | Opcode::PopFrame
            | Opcode::AtomicFence
    )
}

/// 한 단계의 흐름을 읽는다.
pub(crate) fn control(
    bodies: &Bodies,
    body: &Body,
    index: u32,
) -> Result<Control> {
    let Some(step) = bodies.window(body).get(index as usize) else {
        bail!(InvalidData, "a step index leaves its record")
    };
    let local = |target: Option<u32>| -> Result<u32> {
        let Some(target) = target else {
            bail!(InvalidData, "a transfer leaves its landing empty")
        };
        let Some(local) = target.checked_sub(body.first) else {
            bail!(InvalidData, "a transfer reaches before its own record")
        };
        if local >= body.count {
            bail!(InvalidData, "a transfer reaches past its own record")
        }
        Ok(local)
    };
    Ok(match step.opcode {
        Opcode::Jump => Control::Jump(local(step.target)?),
        Opcode::Ret | Opcode::Trap => Control::Stop,
        Opcode::BrTable32 => {
            let mut arms = Vec::new();
            for arm in bodies.table(step) {
                arms.push(arm.filter(|arm| *arm < body.count));
            }
            if arms.is_empty() {
                bail!(InvalidData, "a jump table holds zero arms")
            }
            Control::Table(arms)
        }
        opcode if ::polyasm_format::transfer::branches(opcode) => {
            Control::Branch(local(step.target)?)
        }
        _ => Control::Next,
    })
}

impl Flow {
    /// 블록 경계와 흐름을 만든다. 사건은 방출기가 따로 채운다.
    pub(crate) fn open(bodies: &Bodies, body: &Body) -> Result<Self> {
        let count = body.count;
        let mut leader = ::std::vec![false; count as usize];
        let mut controls = Vec::with_capacity(count as usize);
        let pure: Vec<bool> = bodies.window(body).iter().map(self::pure).collect();
        if let Some(first) = leader.first_mut() {
            *first = true;
        }
        for index in 0..count {
            let control = self::control(bodies, body, index)?;
            let next = index + 1;
            let mut mark = |at: u32| {
                if let Some(slot) = leader.get_mut(at as usize) {
                    *slot = true;
                }
            };
            match &control {
                Control::Next => {}
                Control::Jump(target) => {
                    mark(*target);
                    mark(next);
                }
                Control::Branch(target) => {
                    mark(*target);
                    mark(next);
                }
                Control::Table(arms) => {
                    for arm in arms.iter().flatten() {
                        mark(*arm);
                    }
                    mark(next);
                }
                Control::Stop => mark(next),
            }
            controls.push(control);
        }
        let mut starts = Vec::new();
        let mut block_of = ::std::vec![0_u32; count as usize];
        for (index, lead) in leader.iter().enumerate() {
            if *lead {
                starts.push(index as u32);
            }
            if let Some(slot) = block_of.get_mut(index) {
                *slot = starts.len().saturating_sub(1) as u32;
            }
        }
        let mut successors = Vec::with_capacity(starts.len());
        for (block, start) in starts.iter().enumerate() {
            let end = starts.get(block + 1).copied().unwrap_or(count);
            let last = end.saturating_sub(1).max(*start);
            let mut next = Vec::new();
            let block_at = |at: u32| block_of.get(at as usize).copied();
            match controls.get(last as usize) {
                Some(Control::Next) => {
                    if let Some(to) = block_at(last + 1) {
                        next.push(to);
                    }
                }
                Some(Control::Jump(target)) => {
                    next.extend(block_at(*target));
                }
                Some(Control::Branch(target)) => {
                    next.extend(block_at(*target));
                    next.extend(block_at(last + 1));
                }
                Some(Control::Table(arms)) => {
                    for arm in arms.iter().flatten() {
                        next.extend(block_at(*arm));
                    }
                }
                Some(Control::Stop) | None => {}
            }
            next.sort_unstable();
            next.dedup();
            successors.push(next);
        }
        let steps = bodies.window(body);
        let mut doomed = ::std::vec![false; starts.len()];
        loop {
            let mut moved = false;
            for block in (0..starts.len()).rev() {
                if doomed[block] {
                    continue;
                }
                let end = starts.get(block + 1).copied().unwrap_or(count);
                let last = end.saturating_sub(1) as usize;
                let traps = steps
                    .get(last)
                    .is_some_and(|step| step.opcode == Opcode::Trap);
                let next = &successors[block];
                let falls = matches!(controls.get(last), Some(Control::Next)) && next.is_empty();
                let ends = traps
                    || falls
                    || (!next.is_empty()
                        && next.iter().all(|to| doomed.get(*to as usize).copied().unwrap_or(false)));
                if ends {
                    doomed[block] = true;
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }
        Ok(Self {
            leader,
            control: controls,
            starts,
            successors,
            events: Vec::new(),
            offsets: Vec::new(),
            pure,
            defined: Vec::new(),
            returns: 0,
            block_of,
            doomed,
        })
    }

    /// 한 블록 끝의 살아 있는 집합에서 블록 머리의 집합을 구한다.
    ///
    /// `sites` 가 있으면 호출마다 호출 직후 살아 있는 답 레지스터를 모은다.
    fn backward(
        &self,
        block: usize,
        mut live: u64,
        plan: &Plan,
        own: usize,
        mut sites: Option<&mut Vec<(Callee, u64, usize)>>,
    ) -> u64 {
        let start = self.starts.get(block).copied().unwrap_or(0) as usize;
        let end = self
            .starts
            .get(block + 1)
            .copied()
            .unwrap_or((self.offsets.len().saturating_sub(1)) as u32)
            as usize;
        for step in (start..end).rev() {
            let from = self.offsets.get(step).copied().unwrap_or(0) as usize;
            let to = self.offsets.get(step + 1).copied().unwrap_or(0) as usize;
            let Some(events) = self.events.get(from..to) else {
                continue;
            };
            if self.pure.get(step).copied().unwrap_or(false) {
                let mut writes = 0_u64;
                for event in events {
                    if let Event::Write(register) = *event
                        && register != STACK_REGISTER
                    {
                        writes |= 1_u64 << register;
                    }
                }
                if writes & live == 0 {
                    continue;
                }
            }
            let mut masks = [0_u64; 40];
            let mut state = self.defined.get(step).copied().unwrap_or(!0);
            for (at, event) in events.iter().enumerate() {
                if let Some(slot) = masks.get_mut(at) {
                    *slot = state;
                }
                state = self::settle(state, *event, &|callee| plan.declared_answer(callee));
            }
            for (at, event) in events.iter().enumerate().rev() {
                let defined = masks.get(at).copied().unwrap_or(!0);
                match *event {
                    Event::Read(register) if register != STACK_REGISTER => {
                        live |= (1_u64 << register) & defined;
                    }
                    Event::Write(register) if register != STACK_REGISTER => {
                        live &= !(1_u64 << register);
                    }
                    Event::Read(_) | Event::Write(_) => {}
                    Event::Call(callee) => {
                        let (live_in, returned, modified) = plan.callee(callee);
                        if let Some(sites) = sites.as_deref_mut() {
                            sites.push((callee, live & modified, step));
                        }
                        live &= !returned;
                        live |= live_in & defined;
                    }
                    Event::Return => {
                        live |= plan.used_answers.get(own).copied().unwrap_or(0) & defined;
                    }
                }
            }
        }
        live
    }

    /// 블록마다 머리에서 살아 있는 집합을 고정점까지 구한다.
    fn blocks_live(&self, plan: &Plan, own: usize) -> Vec<u64> {
        let count = self.starts.len();
        let mut heads = ::std::vec![0_u64; count];
        loop {
            let mut moved = false;
            for block in (0..count).rev() {
                let mut out = 0_u64;
                if let Some(next) = self.successors.get(block) {
                    for to in next {
                        out |= heads.get(*to as usize).copied().unwrap_or(0);
                    }
                }
                let head = self.backward(block, out, plan, own, None);
                if let Some(slot) = heads.get_mut(block)
                    && *slot != head
                {
                    *slot = head;
                    moved = true;
                }
            }
            if !moved {
                return heads;
            }
        }
    }
}

/// 모든 레코드의 인자 집합과 답 집합.
#[derive(Clone, Debug, Default)]
pub(crate) struct Plan {
    /// 몸체마다 쓰기 전에 읽는 레지스터.
    pub(crate) live_in: Vec<u64>,
    /// 몸체마다 돌려주는 레지스터: 호출자가 호출 뒤에 읽고 몸체가 바꿀 수
    /// 있는 레지스터, 그리고 간접 호출 대상이면 분배 함수가 돌려주는 선언된 답.
    pub(crate) used_answers: Vec<u64>,
    /// 몸체마다 어느 한 길에서라도 바꾸는 호출자 저장 레지스터.
    pub(crate) modified: Vec<u64>,
    /// 간접 호출 분배 함수의 인자 집합.
    pub(crate) dispatch_in: u64,
    /// 간접 호출 분배 함수의 답 집합.
    pub(crate) dispatch_answers: u64,
    /// 간접 호출 대상 전체가 바꾸는 레지스터.
    pub(crate) dispatch_modified: u64,
    /// 몸체마다 선언한 답 레지스터.
    pub(crate) declared_returns: Vec<u64>,
    /// 간접 호출 대상 전체가 선언한 답 레지스터.
    pub(crate) dispatch_returns: u64,
    /// 간접 호출 자리마다 호출 뒤에 읽는 답 레지스터.
    pub(crate) site_answers: ::std::collections::BTreeMap<(usize, u32), u64>,
}

impl Plan {
    /// 빈 계획.
    pub(crate) fn empty(count: usize) -> Self {
        Self {
            live_in: ::std::vec![0; count],
            used_answers: ::std::vec![0; count],
            modified: ::std::vec![0; count],
            dispatch_in: 0,
            dispatch_answers: 0,
            dispatch_modified: 0,
            declared_returns: ::std::vec![0; count],
            dispatch_returns: 0,
            site_answers: ::std::collections::BTreeMap::new(),
        }
    }

    /// 호출 대상이 선언한 답 레지스터.
    pub(crate) fn declared_answer(&self, callee: Callee) -> u64 {
        match callee {
            Callee::Body(index) => {
                self.declared_returns.get(index).copied().unwrap_or(0) & ANSWER_MASK
            }
            Callee::Dispatch => self.dispatch_returns & ANSWER_MASK,
            Callee::Refused => 0,
        }
    }

    /// 호출 대상 하나의 (인자, 답, 바꾸는 레지스터).
    pub(crate) fn callee(&self, callee: Callee) -> (u64, u64, u64) {
        match callee {
            Callee::Body(index) => (
                self.live_in.get(index).copied().unwrap_or(0),
                self.used_answers.get(index).copied().unwrap_or(0),
                self.modified.get(index).copied().unwrap_or(0),
            ),
            Callee::Dispatch => (
                self.dispatch_in,
                self.dispatch_answers,
                self.dispatch_modified,
            ),
            Callee::Refused => (0, 0, 0),
        }
    }
}

/// 프로그램 전체 고정점을 푼다.
///
/// `addressed` 는 간접 호출이 닿는 몸체 순번, `seeds` 는 진입 함수가 x0 을
/// 읽는 몸체 순번이다.
pub(crate) fn solve(
    flows: &[Flow],
    addressed: &[usize],
    seeds: &[usize],
) -> Plan {
    let count = flows.len();
    let mut plan = Plan::empty(count);
    for (own, flow) in flows.iter().enumerate() {
        plan.declared_returns[own] = flow.returns;
    }
    plan.dispatch_returns = addressed
        .iter()
        .map(|index| flows.get(*index).map_or(0, |flow| flow.returns))
        .fold(0, |held, mask| held | mask);

    // 바꾸는 레지스터: 자기 쓰기와 부르는 몸체의 바꾸는 레지스터.
    let mut own_writes = ::std::vec![0_u64; count];
    for (own, flow) in flows.iter().enumerate() {
        for event in &flow.events {
            if let Event::Write(register) = *event
                && register != STACK_REGISTER
            {
                own_writes[own] |= (1_u64 << register) & ANSWER_MASK;
            }
        }
    }
    plan.modified.clone_from(&own_writes);
    loop {
        let mut moved = false;
        for (own, flow) in flows.iter().enumerate() {
            let mut held = own_writes[own];
            for event in &flow.events {
                if let Event::Call(callee) = *event {
                    held |= plan.callee(callee).2;
                }
            }
            if held != plan.modified[own] {
                plan.modified[own] = held;
                moved = true;
            }
        }
        let mut dispatch = 0;
        for index in addressed {
            dispatch |= plan.modified.get(*index).copied().unwrap_or(0);
        }
        if dispatch != plan.dispatch_modified {
            plan.dispatch_modified = dispatch;
            moved = true;
        }
        if !moved {
            break;
        }
    }

    for seed in seeds {
        if let Some(slot) = plan.used_answers.get_mut(*seed) {
            *slot |= 1 & plan.modified.get(*seed).copied().unwrap_or(0);
        }
    }
    let mut sites = Vec::new();
    loop {
        let mut moved = false;
        for (own, flow) in flows.iter().enumerate() {
            let heads = flow.blocks_live(&plan, own);
            let entry = heads.first().copied().unwrap_or(0)
                & !(1_u64 << STACK_REGISTER)
                & !PRESERVED_MASK;
            if let Some(slot) = plan.live_in.get_mut(own)
                && (*slot | entry) != *slot
            {
                *slot |= entry;
                moved = true;
            }
            sites.clear();
            for block in 0..flow.starts.len() {
                let mut out = 0_u64;
                if let Some(next) = flow.successors.get(block) {
                    for to in next {
                        out |= heads.get(*to as usize).copied().unwrap_or(0);
                    }
                }
                flow.backward(block, out, &plan, own, Some(&mut sites));
            }
            for (callee, after, _) in &sites {
                let slot = match callee {
                    Callee::Body(index) => plan.used_answers.get_mut(*index),
                    Callee::Dispatch => Some(&mut plan.dispatch_answers),
                    Callee::Refused => None,
                };
                if let Some(slot) = slot
                    && (*slot | after) != *slot
                {
                    *slot |= after;
                    moved = true;
                }
            }
        }
        let mut dispatch_in = plan.dispatch_in;
        for index in addressed {
            dispatch_in |= plan.live_in.get(*index).copied().unwrap_or(0);
            // 분배 함수는 대상이 답하지 않는 비트를 0 으로 채운다. 그래서 간접 호출
            // 대상은 바꾸지 않고 돌려주는 인자 레지스터까지 선언한 답을 모두 돌려준다
            // (`fn as_any(&self) -> &dyn Any { self }` 의 x0).
            let wanted = plan.dispatch_answers
                & plan.declared_returns.get(*index).copied().unwrap_or(0);
            if let Some(slot) = plan.used_answers.get_mut(*index)
                && (*slot | wanted) != *slot
            {
                *slot |= wanted;
                moved = true;
            }
        }
        if dispatch_in != plan.dispatch_in {
            plan.dispatch_in = dispatch_in;
            moved = true;
        }
        if !moved {
            for (own, flow) in flows.iter().enumerate() {
                let heads = flow.blocks_live(&plan, own);
                for block in 0..flow.starts.len() {
                    let mut out = 0_u64;
                    if let Some(next) = flow.successors.get(block) {
                        for to in next {
                            out |= heads.get(*to as usize).copied().unwrap_or(0);
                        }
                    }
                    sites.clear();
                    flow.backward(block, out, &plan, own, Some(&mut sites));
                    for (callee, after, step) in &sites {
                        if *callee == Callee::Dispatch {
                            let needed = after & plan.dispatch_answers;
                            let rounded = [0_u64, 0b1, 0b11]
                                .into_iter()
                                .find(|held| needed & !held == 0)
                                .map_or(plan.dispatch_answers, |held| held & plan.dispatch_answers);
                            plan.site_answers.insert((own, *step as u32), rounded);
                        }
                    }
                }
            }
            return plan;
        }
    }
}
