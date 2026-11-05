// SPDX-License-Identifier: MIT

use super::{Field, ObjectHeap};
use crate::native::{
    maps::MapTable, ring::RingTable, CallbackEntry, Executable, NativeHelper,
    NativeImage, NativeOutcome, PacketGeometry,
};
use core::ffi::c_void;
use std::{
    collections::{BTreeMap, VecDeque},
    rc::Rc,
    string::String,
    vec::Vec,
};

pub const TIMER_CANCEL_ASYNC: u32 = 0x8000_0360;
pub const TIMER_INTERRUPT: u32 = 0x8000_0361;
pub const TIMER_RETURN: u32 = 0x8000_0362;
pub const TIMER_ARGUMENT: u32 = 0x8000_0363;
pub const TIMER_KEY: u32 = 0x8000_0364;

/// Program storage retained by every installed callback and active delivery.
pub struct TimerProgram {
    image: NativeImage,
    executable: Executable,
}

impl TimerProgram {
    pub fn new(image: NativeImage) -> Result<Rc<Self>, String> {
        let executable = image.executable()?;
        Ok(Rc::new(Self { image, executable }))
    }

    pub fn image(&self) -> &NativeImage {
        &self.image
    }

    pub fn entry(&self) -> *const u8 {
        self.executable.entry()
    }
}

/// Inputs supplied by the execution owner at each scheduling boundary.
#[derive(Copy, Clone, Debug)]
pub struct TimerEnvironment {
    pub monotonic_ns: i64,
    pub boottime_ns: i64,
    pub cpu: u32,
    pub hard_irq: bool,
}

#[derive(Copy, Clone, Debug)]
pub struct TimerInput {
    pub ordinal: u32,
    pub environment: TimerEnvironment,
    pub value: Option<u64>,
    pub preempt_count: Option<u32>,
}

#[derive(Copy, Clone)]
struct Binding {
    map: u64,
    value: u64,
}

#[derive(Clone)]
struct Callback {
    program: Option<Rc<TimerProgram>>,
    token: u64,
}

#[derive(Copy, Clone)]
struct Alarm {
    deadline: i64,
    cpu: u32,
    pinned: bool,
    order: u64,
}

#[derive(Copy, Clone)]
enum Command {
    Start(u64, u64),
    Cancel,
}

struct Timer {
    generation: u64,
    clock: u64,
    boot: bool,
    callback: Option<Callback>,
    alarm: Option<Alarm>,
    deferred: Vec<Command>,
    worker_cpu: Option<u32>,
}

#[derive(Default)]
pub(super) struct Timers {
    bindings: BTreeMap<u64, Binding>,
    maps: BTreeMap<u64, bool>,
    timers: BTreeMap<u64, Timer>,
    program: Option<Rc<TimerProgram>>,
    environment: Option<TimerEnvironment>,
    inputs: Option<VecDeque<TimerInput>>,
    running: Option<(u64, u64)>,
    interrupted: Option<TimerInvocation>,
    preempt_counter: Option<core::ptr::NonNull<u32>>,
    interrupted_preempt: Option<u32>,
    sequence: u64,
}

impl Drop for Timers {
    fn drop(&mut self) {
        if let (Some(pointer), Some(previous)) =
            (self.preempt_counter, self.interrupted_preempt.take())
        {
            unsafe { pointer.as_ptr().write(previous) };
        }
    }
}

/// A delivery retains the selected program even when its map value is deleted
/// by that callback. The owner retains the map allocation until completion.
pub struct TimerInvocation {
    address: u64,
    generation: u64,
    program: Rc<TimerProgram>,
    function: u64,
    previous: Option<Rc<TimerProgram>>,
    pub map: u64,
    pub value: u64,
    pub cpu: u32,
}

impl TimerInvocation {
    pub fn program(&self) -> &TimerProgram {
        &self.program
    }

    pub fn callback(&self, key: u64) -> CallbackEntry {
        CallbackEntry {
            token: self.function,
            arguments: [self.map, key, self.value, 0, 0],
        }
    }
}

impl Timers {
    fn set_environment(
        &mut self,
        environment: TimerEnvironment,
    ) -> Result<(), String> {
        if environment.monotonic_ns < 0
            || environment.boottime_ns < environment.monotonic_ns
            || self.environment.is_some_and(|old| {
                environment.monotonic_ns < old.monotonic_ns
                    || environment.boottime_ns < old.boottime_ns
            })
        {
            return Err("timer clock domain order".into());
        }
        self.environment = Some(environment);
        Ok(())
    }

    fn serial(&mut self) -> Result<u64, String> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or("timer sequence extent")?;
        Ok(self.sequence)
    }

    pub(super) fn remove(&mut self, address: u64) {
        self.timers.remove(&address);
    }

    fn arm(
        &mut self,
        address: u64,
        nsecs: u64,
        flags: u64,
    ) -> Result<(), String> {
        let environment = self.environment.ok_or("timer scheduling inputs")?;
        let order = self.serial()?;
        let timer = self
            .timers
            .get_mut(&address)
            .ok_or("timer scheduling owner")?;
        let now = if timer.boot {
            environment.boottime_ns
        } else {
            environment.monotonic_ns
        };
        let deadline = if flags & 1 != 0 {
            nsecs as i64
        } else {
            now.saturating_add(nsecs as i64)
        };
        timer.alarm = Some(Alarm {
            deadline,
            cpu: environment.cpu,
            pinned: flags & 2 != 0,
            order,
        });
        Ok(())
    }

    pub(super) fn call(
        &mut self,
        ordinal: u32,
        args: &[u64],
    ) -> Result<u64, String> {
        if let Some(inputs) = &mut self.inputs {
            let input =
                inputs.pop_front().ok_or("timer call input exhaustion")?;
            if input.ordinal != ordinal {
                return Err("timer call input order".into());
            }
            self.set_environment(input.environment)?;
        }
        let address = args[0];
        let binding =
            *self.bindings.get(&address).ok_or("timer field owner")?;
        let error = |errno: i64| Ok(errno as u64);
        match ordinal {
            169 => {
                if !matches!(args[2], 0 | 1 | 7) {
                    return error(-22);
                }
                if binding.map != args[1] {
                    return Err("timer map identity".into());
                }
                if self.timers.contains_key(&address) {
                    return error(-16);
                }
                if !self
                    .maps
                    .get(&binding.map)
                    .copied()
                    .ok_or("timer user reference input")?
                {
                    return error(-1);
                }
                let generation = self.serial()?;
                // Linux initializes CLOCK_REALTIME with REL_SOFT, selecting
                // its monotonic base for subsequent relative and absolute arms.
                self.timers.insert(
                    address,
                    Timer {
                        generation,
                        clock: args[2],
                        boot: args[2] == 7,
                        callback: None,
                        alarm: None,
                        deferred: Vec::new(),
                        worker_cpu: None,
                    },
                );
                // SAFETY: bind_timer_value accepts an exclusively owned
                // timer field in an unsafe map-value storage binding.
                unsafe {
                    core::ptr::write(address as *mut u64, 1);
                }
                Ok(0)
            }
            170 => {
                let Some(timer) = self.timers.get_mut(&address) else {
                    return error(-22);
                };
                let program = self
                    .program
                    .as_ref()
                    .ok_or("timer callback program owner")?;
                if !program.image.has_callback(args[1]) {
                    return Err("timer callback function entry".into());
                }
                timer.callback = Some(Callback {
                    program: Some(Rc::clone(program)),
                    token: args[1],
                });
                Ok(0)
            }
            171 => {
                if args[2] & !3 != 0 {
                    return error(-22);
                }
                let Some(timer) = self
                    .timers
                    .get_mut(&address)
                    .filter(|timer| timer.callback.is_some())
                else {
                    return error(-22);
                };
                let environment =
                    self.environment.ok_or("timer scheduling inputs")?;
                if environment.hard_irq {
                    if timer.deferred.len() >= 1 << 20
                        || timer.deferred.try_reserve(1).is_err()
                    {
                        return error(-12);
                    }
                    if timer.deferred.is_empty() {
                        timer.worker_cpu = Some(environment.cpu);
                    }
                    timer.deferred.push(Command::Start(args[1], args[2]));
                } else {
                    self.arm(address, args[1], args[2])?;
                }
                Ok(0)
            }
            172 | TIMER_CANCEL_ASYNC => {
                let environment =
                    self.environment.ok_or("timer cancellation context")?;
                if ordinal == 172 && environment.hard_irq {
                    return error(-95);
                }
                let Some(timer) = self.timers.get_mut(&address) else {
                    return error(-22);
                };
                if environment.hard_irq {
                    if timer.deferred.len() >= 1 << 20
                        || timer.deferred.try_reserve(1).is_err()
                    {
                        return error(-12);
                    }
                    if timer.deferred.is_empty() {
                        timer.worker_cpu = Some(environment.cpu);
                    }
                    timer.deferred.push(Command::Cancel);
                    return error(-125);
                }
                if self.running == Some((address, timer.generation)) {
                    return error(if ordinal == 172 { -35 } else { -1 });
                }
                if ordinal == 172 {
                    timer.callback = None;
                }
                Ok(u64::from(timer.alarm.take().is_some()))
            }
            _ => Err("timer operation ordinal".into()),
        }
    }
}

impl ObjectHeap<'_> {
    /// Imports a quiescent timer with an opaque external callback identity.
    /// Delivery requires a native image; cancellation, replacement and
    /// deletion operate on this imported state directly.
    pub fn import_timer(
        &mut self,
        address: u64,
        clock: u64,
        callback: Option<(u64, u64)>,
        deadline: Option<i64>,
        cpu: u32,
    ) -> Result<(), String> {
        if !matches!(clock, 0 | 1 | 7)
            || !self.timers.bindings.contains_key(&address)
            || self.timers.timers.contains_key(&address)
            || callback.is_some_and(|(program, function)| {
                program == 0 || function == 0
            })
            || deadline.is_some() && callback.is_none()
        {
            return Err("timer input state ownership".into());
        }
        let generation = self.timers.serial()?;
        let order = self.timers.serial()?;
        self.timers.timers.insert(
            address,
            Timer {
                generation,
                clock,
                boot: clock == 7,
                callback: callback.map(|(_, token)| Callback {
                    program: None,
                    token,
                }),
                alarm: deadline.map(|deadline| Alarm {
                    deadline,
                    cpu,
                    pinned: false,
                    order,
                }),
                deferred: Vec::new(),
                worker_cpu: None,
            },
        );
        // SAFETY: The field belongs to an exclusively bound map allocation.
        unsafe {
            core::ptr::write(address as *mut u64, 1);
        }
        Ok(())
    }

    pub(super) fn timer_has_inputs(&self) -> bool {
        self.timers.inputs.is_some()
    }

    pub(super) fn timer_clock(&mut self, ordinal: u32) -> Result<u64, String> {
        let input = self
            .timers
            .inputs
            .as_mut()
            .and_then(|inputs| inputs.pop_front())
            .ok_or("timer clock input exhaustion")?;
        if input.ordinal != ordinal {
            return Err("timer clock input order".into());
        }
        self.timers.set_environment(input.environment)?;
        input
            .value
            .ok_or_else(|| "timer clock sampled value".into())
    }

    /// # Safety
    /// The caller supplies bind's aligned, exclusive map-value storage and
    /// retains it until every pending delivery completes.
    pub unsafe fn bind_map_value(
        &mut self,
        address: u64,
        layout: super::Layout,
        map: u64,
        user_reference: bool,
    ) -> Result<(), String> {
        let timer = layout
            .fields
            .iter()
            .any(|field| matches!(field, Field::Timer(_)));
        unsafe {
            self.bind(address, layout)?;
        }
        if timer {
            self.bind_timer_value(address, map, user_reference)?;
        }
        Ok(())
    }

    pub fn timer_state(
        &self,
        address: u64,
    ) -> Result<Option<(u64, bool, bool, usize)>, String> {
        if !self.timers.bindings.contains_key(&address) {
            return Err("timer state owner".into());
        }
        Ok(self.timers.timers.get(&address).map(|timer| {
            (
                timer.clock,
                timer.callback.is_some(),
                timer.alarm.is_some(),
                timer.deferred.len(),
            )
        }))
    }

    /// The bound value and its storage remain owned through all queued
    /// callbacks. All map update/delete operations use the field dispatcher.
    pub fn bind_timer_value(
        &mut self,
        address: u64,
        map: u64,
        user_reference: bool,
    ) -> Result<(), String> {
        if map == 0 {
            return Err("timer map handle".into());
        }
        let layout = self.bindings.get(&address).ok_or("timer value layout")?;
        if self
            .timers
            .maps
            .get(&map)
            .is_some_and(|&live| live != user_reference)
        {
            return Err("timer map reference consistency".into());
        }
        let mut fields = Vec::new();
        for field in &layout.fields {
            if let Field::Timer(offset) = *field {
                let timer = address + offset as u64;
                if self.timers.bindings.contains_key(&timer) {
                    return Err("timer field binding alias".into());
                }
                fields.push(timer);
            }
        }
        if fields.len() != 1 {
            return Err("timer map field cardinality".into());
        }
        self.timers.maps.insert(map, user_reference);
        for timer in fields {
            self.timers.bindings.insert(
                timer,
                Binding {
                    map,
                    value: address,
                },
            );
        }
        Ok(())
    }

    pub fn set_timer_program(&mut self, program: Rc<TimerProgram>) {
        self.timers.program = Some(program);
    }

    pub fn set_timer_environment(
        &mut self,
        environment: TimerEnvironment,
    ) -> Result<(), String> {
        self.timers.set_environment(environment)
    }

    pub fn set_timer_inputs(
        &mut self,
        inputs: Vec<TimerInput>,
    ) -> Result<(), String> {
        self.finish_timer_inputs()?;
        self.timers.inputs = Some(inputs.into());
        Ok(())
    }

    pub fn finish_timer_inputs(&self) -> Result<(), String> {
        if self
            .timers
            .inputs
            .as_ref()
            .is_some_and(|inputs| !inputs.is_empty())
        {
            return Err("timer call input consumption".into());
        }
        Ok(())
    }

    /// Binds the current CPU's preemption word in the owner's kernel memory.
    ///
    /// # Safety
    /// The aligned word remains writable and exclusively scheduled through
    /// this heap until the heap is dropped, including any interrupted callback.
    pub unsafe fn set_timer_preempt_counter(
        &mut self,
        pointer: *mut u32,
    ) -> Result<(), String> {
        if !pointer.is_aligned()
            || self.timers.running.is_some()
            || self.timers.preempt_counter.is_some()
        {
            return Err("timer preemption binding".into());
        }
        self.timers.preempt_counter = Some(
            core::ptr::NonNull::new(pointer)
                .ok_or("timer preemption address")?,
        );
        Ok(())
    }

    pub(super) fn timer_interrupt(&mut self) -> Result<u64, String> {
        if self.timers.running.is_some() {
            return Ok(0);
        }
        let Some(input) = self
            .timers
            .inputs
            .as_ref()
            .and_then(|inputs| inputs.front())
            .copied()
        else {
            return Ok(0);
        };
        if input.ordinal != TIMER_INTERRUPT {
            return Ok(0);
        }
        if self.timers.preempt_counter.is_some()
            && input.preempt_count.is_none()
        {
            return Err("timer interrupt preemption input".into());
        }
        self.timers.set_environment(input.environment)?;
        let previous = self
            .timers
            .program
            .clone()
            .ok_or("timer interrupted program")?;
        let delivery = self
            .take_timer()?
            .ok_or("timer interrupt without an expired alarm")?;
        if !Rc::ptr_eq(&previous, &delivery.program) {
            self.finish_timer(delivery)?;
            return Err(
                "timer interrupt requires its retained program image".into()
            );
        }
        self.timers.inputs.as_mut().unwrap().pop_front();
        if let Some(pointer) = self.timers.preempt_counter {
            self.timers.interrupted_preempt =
                Some(unsafe { pointer.as_ptr().read() });
            unsafe { pointer.as_ptr().write(input.preempt_count.unwrap()) };
        }
        let token = delivery.function;
        self.timers.interrupted = Some(delivery);
        Ok(token)
    }

    pub(super) fn timer_argument(&self, index: u64) -> Result<u64, String> {
        let delivery = self
            .timers
            .interrupted
            .as_ref()
            .ok_or("timer interrupt arguments")?;
        match index {
            0 => Ok(delivery.map),
            2 => Ok(delivery.value),
            _ => Err("timer interrupt argument index".into()),
        }
    }

    pub(super) fn timer_return(&mut self) -> Result<u64, String> {
        let input = self
            .timers
            .inputs
            .as_mut()
            .and_then(|inputs| inputs.pop_front())
            .ok_or("timer interrupt return input")?;
        if input.ordinal != TIMER_RETURN {
            return Err("timer interrupt return order".into());
        }
        self.timers.set_environment(input.environment)?;
        let delivery = self
            .timers
            .interrupted
            .take()
            .ok_or("timer interrupt return owner")?;
        self.finish_timer(delivery)?;
        if let (Some(pointer), Some(previous)) = (
            self.timers.preempt_counter,
            self.timers.interrupted_preempt.take(),
        ) {
            unsafe { pointer.as_ptr().write(previous) };
        }
        Ok(0)
    }

    /// Drops the userspace/pin reference domain and cancels every owned timer.
    pub fn release_timer_map(&mut self, map: u64) -> Result<(), String> {
        let live = self
            .timers
            .maps
            .get_mut(&map)
            .ok_or("timer map reference owner")?;
        *live = false;
        for (&address, binding) in &self.timers.bindings {
            if binding.map == map {
                unsafe {
                    core::ptr::write(address as *mut u64, 0);
                }
            }
        }
        self.timers
            .timers
            .retain(|address, _| self.timers.bindings[address].map != map);
        Ok(())
    }

    /// Executes deferred IRQ commands at the owner's explicit IRQ-work
    /// boundary, retaining enqueue order within each timer.
    pub fn flush_timer_commands(&mut self) -> Result<(), String> {
        let environment =
            self.timers.environment.ok_or("timer IRQ-work inputs")?;
        if environment.hard_irq {
            return Err("timer IRQ-work execution context".into());
        }
        let addresses: Vec<_> = self.timers.timers.keys().copied().collect();
        for address in addresses {
            let timer = self.timers.timers.get_mut(&address).unwrap();
            if timer.worker_cpu != Some(environment.cpu) {
                continue;
            }
            timer.worker_cpu = None;
            let commands = core::mem::take(&mut timer.deferred);
            for command in commands {
                match command {
                    Command::Start(nsecs, flags) => {
                        self.timers.arm(address, nsecs, flags)?
                    }
                    Command::Cancel => {
                        let timer =
                            self.timers.timers.get_mut(&address).unwrap();
                        if self.timers.running
                            != Some((address, timer.generation))
                        {
                            timer.alarm = None;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Selects an expired callback on this serial CPU executor. Scheduling
    /// across CPUs is supplied by the owner through successive environments.
    pub fn take_timer(&mut self) -> Result<Option<TimerInvocation>, String> {
        let environment = self
            .timers
            .environment
            .ok_or("timer delivery clock inputs")?;
        if environment.hard_irq || self.timers.running.is_some() {
            return Err("timer softirq delivery context".into());
        }
        loop {
            let selected = self
                .timers
                .timers
                .iter()
                .filter_map(|(&address, timer)| {
                    let alarm = timer.alarm?;
                    let now = if timer.boot {
                        environment.boottime_ns
                    } else {
                        environment.monotonic_ns
                    };
                    (alarm.deadline <= now
                        && (!alarm.pinned || alarm.cpu == environment.cpu))
                        .then_some((
                            alarm.deadline as i128 - now as i128,
                            alarm.order,
                            address,
                        ))
                })
                .min();
            let Some((_, _, address)) = selected else {
                return Ok(None);
            };
            let timer = self.timers.timers.get_mut(&address).unwrap();
            let Some(callback) = timer.callback.clone() else {
                timer.alarm = None;
                continue;
            };
            let program = callback
                .program
                .ok_or("timer delivery requires its retained program image")?;
            timer.alarm = None;
            let binding = self.timers.bindings[&address];
            self.timers.running = Some((address, timer.generation));
            let previous = self.timers.program.replace(Rc::clone(&program));
            return Ok(Some(TimerInvocation {
                address,
                generation: timer.generation,
                program,
                function: callback.token,
                previous,
                map: binding.map,
                value: binding.value,
                cpu: environment.cpu,
            }));
        }
    }

    pub fn finish_timer(
        &mut self,
        invocation: TimerInvocation,
    ) -> Result<(), String> {
        if self.timers.running
            != Some((invocation.address, invocation.generation))
        {
            return Err("timer delivery identity".into());
        }
        self.timers.running = None;
        self.timers.program = invocation.previous;
        Ok(())
    }

    /// # Safety
    /// The caller supplies the map/ring executor's exclusive storage and
    /// admitted helper ownership. The key scratch extent belongs to this
    /// invocation, stays disjoint from map, ring and context storage, and is
    /// large enough for the selected map's key. The scheduling environment
    /// and helper CPU/clock domains describe the same delivery context.
    pub unsafe fn execute_due_timer(
        &mut self,
        maps: &mut MapTable,
        rings: &mut RingTable,
        memory: &mut [u8],
        stack: &mut [u8],
        key_offset: usize,
        helper: Option<NativeHelper>,
        owner: *mut c_void,
        fuel: u64,
        packet: *const PacketGeometry,
    ) -> Result<Option<NativeOutcome>, String> {
        let Some(delivery) = self.take_timer()? else {
            return Ok(None);
        };
        let result = (|| {
            let value_offset = delivery
                .value
                .checked_sub(memory.as_ptr() as u64)
                .and_then(|value| usize::try_from(value).ok())
                .ok_or("timer delivery value owner")?;
            let key_offset = maps.callback_key_offset(
                delivery.map,
                value_offset,
                key_offset,
                memory,
            )?;
            let callback = delivery
                .callback(memory.as_mut_ptr() as u64 + key_offset as u64);
            let mut context = super::ObjectContext {
                heap: self,
                helper,
                owner,
            };
            unsafe {
                rings.execute_selected_with_maps(
                    maps,
                    delivery.program.image(),
                    delivery.program.entry(),
                    memory,
                    stack,
                    Some(super::object_helper),
                    (&mut context as *mut super::ObjectContext<'_, '_>).cast(),
                    fuel,
                    packet,
                    Some(callback),
                )
            }
        })();
        self.finish_timer(delivery)?;
        result.map(Some)
    }
}
