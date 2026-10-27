//! The warm-up record of one stepped run: dynamic steps per program step,
//! calls per record, and the calls captured for lift admission.
//!
//! [`recorder`] answers the factory a stepping lane installs. Every
//! stepped instance of the image then reports to one [`Recorder`], and every
//! recorder of the process adds into one [`Profile`] written to the
//! directory the run names:
//!
//! - `steps.bin`: one little-endian `u64` per decoded step of the image, in
//!   program order, counting how often it retired;
//! - `profile.json`: the step and call totals per record;
//! - `captures/<record>-<call>.cap`: one captured call each ([`Capture`]);
//! - `snapshots/<name>.{mem,regs,json}`: when the directory holds
//!   `snapshot.json`, the whole linear memory and the register files of chosen
//!   calls: `{"records": [..], "call": n}` takes call `n` (counting from one,
//!   the first call by default) of each listed record as it enters
//!   (`<record>-<call>`); `{"patterns": [[hex, ..], ..]}` takes the first call
//!   each of whose pattern groups one of the integer argument registers its
//!   record declares addresses (the guest bytes there begin with one of the
//!   group's alternatives), as it enters (`<record>-entry`) and as it returns
//!   (`<record>-exit`): the state a device run of that call starts from and the
//!   state it leaves; `"captures": false` leaves out the captured calls. Zero
//!   pages stay holes of the sparse memory file.
//!
//! A captured call holds what its CPU body needed and left: the register
//! files at entry and at return, the first value of every byte it read before
//! writing it, and the final value of every byte it wrote. That is the whole
//! of what an evaluation of the lifted record needs to start from and what
//! its answer is held to.

use std::{
    collections::BTreeMap,
    io::Write as _,
    path::PathBuf,
    sync::{Arc, Mutex},
};

pub(crate) use crate::consts::lift::observe::PAGE;
use crate::consts::lift::observe::{
    CAPTURE_PAGES, CAPTURE_STEPS, CAPTURES_PER_RECORD, FLUSH_STEPS, MAGIC,
    WORDS,
};
use polytime_core::ir::Image;
use polytime_core::{environment::Environment, observe::Observer};

/// The register files of one moment of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Registers {
    pub(crate) ints: Vec<u64>,
    pub(crate) floats: Vec<u64>,
    pub(crate) vectors: Vec<u8>,
}

impl Registers {
    fn read(environment: &mut dyn Environment) -> Self {
        let ints = environment.registers().to_vec();
        let floats = environment
            .floats()
            .map(|file| file.to_vec())
            .unwrap_or_default();
        let vectors = match environment.vectors() {
            Some(file) => (0..file.count())
                .flat_map(|register| {
                    file.read(register).map(<[u8]>::to_vec).unwrap_or_default()
                })
                .collect(),
            None => Vec::new(),
        };
        Self {
            ints,
            floats,
            vectors,
        }
    }
}

/// One captured call of one record.
#[derive(Clone, Debug, Default)]
pub(crate) struct Capture {
    pub(crate) record: u32,
    /// Which call of the record this is, counting from one.
    pub(crate) call: u64,
    /// Steps the call retired, its callees' among them.
    pub(crate) steps: u64,
    /// Whether the call reached the host.
    pub(crate) hosted: bool,
    pub(crate) stack_base: u64,
    pub(crate) stack_bytes: u64,
    pub(crate) entry: Registers,
    pub(crate) exit: Registers,
    /// The first value of every byte read before the call wrote it, as runs.
    pub(crate) read: Vec<(u64, Vec<u8>)>,
    /// The final value of every byte the call wrote, as runs.
    pub(crate) written: Vec<(u64, Vec<u8>)>,
}

struct CapturePage {
    first: Box<[u8; PAGE as usize]>,
    known: [u64; WORDS],
    read: [u64; WORDS],
    written: [u64; WORDS],
}

impl CapturePage {
    fn new() -> Self {
        Self {
            first: Box::new([0; PAGE as usize]),
            known: [0; WORDS],
            read: [0; WORDS],
            written: [0; WORDS],
        }
    }
}

const fn bit(set: &[u64; WORDS], offset: usize) -> bool {
    set[offset / 64] >> (offset % 64) & 1 == 1
}

fn set(set: &mut [u64; WORDS], offset: usize) {
    set[offset / 64] |= 1 << (offset % 64);
}

/// A capture being taken.
struct Taking {
    record: u32,
    call: u64,
    started: u64,
    hosted: bool,
    stack_base: u64,
    stack_bytes: u64,
    entry: Registers,
    pages: BTreeMap<u64, CapturePage>,
}

impl Taking {
    fn read(&mut self, at: u64, bytes: &[u8]) {
        for (offset, &byte) in bytes.iter().enumerate() {
            let address = at.wrapping_add(offset as u64);
            let page = self
                .pages
                .entry(address / PAGE)
                .or_insert_with(CapturePage::new);
            let within = (address % PAGE) as usize;
            if !bit(&page.known, within) {
                page.first[within] = byte;
                set(&mut page.known, within);
                set(&mut page.read, within);
            }
        }
    }

    fn written(&mut self, at: u64, len: usize) {
        for offset in 0..len {
            let address = at.wrapping_add(offset as u64);
            let page = self
                .pages
                .entry(address / PAGE)
                .or_insert_with(CapturePage::new);
            let within = (address % PAGE) as usize;
            set(&mut page.known, within);
            set(&mut page.written, within);
        }
    }

    fn finish(
        self,
        steps: u64,
        exit: Registers,
        environment: &mut dyn Environment,
    ) -> Capture {
        let mut read: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut written: Vec<(u64, Vec<u8>)> = Vec::new();
        for (&page, held) in &self.pages {
            for within in 0..PAGE as usize {
                let address = page * PAGE + within as u64;
                if bit(&held.read, within) {
                    push_byte(&mut read, address, held.first[within]);
                }
                if bit(&held.written, within) {
                    let now = environment
                        .read_at(polytime_core::environment::Ranged {
                            at: address,
                            len: 1,
                        })
                        .and_then(|bytes| bytes.first().copied())
                        .unwrap_or(0);
                    push_byte(&mut written, address, now);
                }
            }
        }
        Capture {
            record: self.record,
            call: self.call,
            steps,
            hosted: self.hosted,
            stack_base: self.stack_base,
            stack_bytes: self.stack_bytes,
            entry: self.entry,
            exit,
            read,
            written,
        }
    }
}

fn push_byte(runs: &mut Vec<(u64, Vec<u8>)>, address: u64, byte: u8) {
    if let Some((start, bytes)) = runs.last_mut()
        && *start + bytes.len() as u64 == address
    {
        bytes.push(byte);
        return;
    }
    runs.push((address, vec![byte]));
}

/// The step and call totals of every instance of one image in one process.
pub(crate) struct Profile {
    directory: PathBuf,
    /// Program index of each record's first step, by record number.
    first: Vec<u32>,
    /// Step count of each record's body, by record number.
    count: Vec<u32>,
    records: Vec<u32>,
    names: Vec<String>,
    steps: Vec<u64>,
    calls: Vec<u64>,
    captured: Vec<u32>,
    /// Steps that named an index past the decoded body of their record.
    strays: u64,
    /// Calls whose entry state `snapshot.json` asks for, and those taken.
    snapshots: Vec<(u32, u64)>,
    taken: Vec<(u32, u64)>,
    /// Pattern groups of the call `snapshot.json` asks for by its
    /// arguments, and whether that call was found.
    patterns: Vec<Vec<Vec<u8>>>,
    matched: bool,
    /// Integer argument registers each record declares, by record number.
    arguments: Vec<u8>,
    /// Bytes of one guest pointer.
    pointer: usize,
    /// Whether calls are captured.
    capturing: bool,
}

impl Profile {
    fn new(directory: PathBuf, image: &Image) -> Self {
        let program = image.program();
        let records: Vec<u32> = program.records().collect();
        let widest = records
            .iter()
            .copied()
            .max()
            .map_or(0, |record| record as usize + 1);
        let mut first = vec![u32::MAX; widest];
        let mut count = vec![0; widest];
        let mut names = vec![String::new(); widest];
        let mut total = 0;
        let mut arguments = vec![0u8; widest];
        for &record in &records {
            if let Some(function) = program.function_by_record(record) {
                use polyasm_format::executable::ScalarType;
                arguments[record as usize] = function
                    .params
                    .iter()
                    .map(|param| match param.ty {
                        ScalarType::F16
                        | ScalarType::F32
                        | ScalarType::F64
                        | ScalarType::F128 => 0,
                        ScalarType::I128 => 2,
                        _ => 1,
                    })
                    .sum::<u8>();
                first[record as usize] = function.first;
                count[record as usize] = function.count;
                names[record as usize] =
                    ::polyasm_format::ir::Program::record_name(image, record)
                        .to_owned();
                total = total
                    .max(function.first as usize + function.count as usize);
            }
        }
        let asked = std::fs::read(directory.join("snapshot.json"))
            .ok()
            .and_then(|bytes| {
                polytime_core::json::parse(&bytes).ok()
            });
        let snapshots = asked
            .as_ref()
            .map(|asked| {
                let call = asked
                    .get("call")
                    .and_then(polytime_core::json::Value::as_u64)
                    .unwrap_or(1);
                asked
                    .get("records")
                    .and_then(polytime_core::json::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|record| record.as_u64())
                    .map(|record| (record as u32, call))
                    .collect()
            })
            .unwrap_or_default();
        let hex = |text: &str| {
            (0..text.len() / 2)
                .filter_map(|at| {
                    u8::from_str_radix(text.get(2 * at..2 * at + 2)?, 16).ok()
                })
                .collect::<Vec<u8>>()
        };
        let patterns = asked
            .as_ref()
            .and_then(|asked| asked.get("patterns"))
            .and_then(polytime_core::json::Value::as_array)
            .into_iter()
            .flatten()
            .map(|group| {
                group
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(polytime_core::json::Value::as_str)
                    .map(hex)
                    .filter(|bytes| !bytes.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|group: &Vec<Vec<u8>>| !group.is_empty())
            .collect();
        let capturing = asked
            .as_ref()
            .and_then(|asked| asked.get("captures"))
            .and_then(polytime_core::json::Value::as_bool)
            .unwrap_or(true);
        let pointer = if image.pointer_width()
            == polyasm_format::syscall::PointerWidth::Bits32
        {
            4
        } else {
            8
        };
        Self {
            directory,
            first,
            count,
            records,
            names,
            steps: vec![0; total],
            calls: vec![0; widest],
            captured: vec![0; widest],
            strays: 0,
            snapshots,
            taken: Vec::new(),
            patterns,
            matched: false,
            arguments,
            pointer,
            capturing,
        }
    }

    /// Writes `steps.bin` and `profile.json`.
    pub(crate) fn flush(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.directory)?;
        let mut bytes = Vec::with_capacity(self.steps.len() * 8);
        for value in &self.steps {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        std::fs::write(self.directory.join("steps.bin"), bytes)?;
        let mut rows = Vec::new();
        let mut total = 0_u64;
        for &record in &self.records {
            let first = self.first[record as usize] as usize;
            let count = self.count[record as usize] as usize;
            let steps: u64 = self.steps[first..first + count].iter().sum();
            total += steps;
            let calls = self.calls[record as usize];
            if steps == 0 && calls == 0 {
                continue;
            }
            rows.push(polytime_core::json::json!({
                "record": record, "name": self.names[record as usize], "first": first, "count": count,
                "calls": calls, "steps": steps,
            }));
        }
        let document = polytime_core::json::json!({
            "instructions": self.steps.len(), "steps": total, "strays": self.strays, "records": rows,
        });
        std::fs::write(
            self.directory.join("profile.json"),
            polytime_core::json::encode(&document).map_err(std::io::Error::other)?,
        )
    }
}

/// One instance's observer.
pub(crate) struct Recorder {
    shared: Arc<Mutex<Profile>>,
    first: Vec<u32>,
    count: Vec<u32>,
    steps: Vec<u64>,
    calls: Vec<u64>,
    captured: Vec<u32>,
    strays: u64,
    retired: u64,
    flushed: u64,
    stack: Vec<Option<usize>>,
    taking: Vec<Option<Taking>>,
    directory: PathBuf,
    /// Per entered call: the record whose exit state `snapshot.json` asks for.
    exits: Vec<Option<u32>>,
    /// The pattern groups this instance looks for, until one call holds them.
    patterns: Vec<Vec<Vec<u8>>>,
    /// Integer argument registers each record declares.
    arguments: Vec<u8>,
    pointer: usize,
    capturing: bool,
}

impl Recorder {
    fn new(shared: Arc<Mutex<Profile>>) -> Self {
        let (first, count, length, widest, directory, captured) = {
            let profile = shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                profile.first.clone(),
                profile.count.clone(),
                profile.steps.len(),
                profile.calls.len(),
                profile.directory.clone(),
                profile.captured.clone(),
            )
        };
        let (patterns, arguments, pointer, capturing) = shared
            .lock()
            .map(|profile| {
                (
                    if profile.matched {
                        Vec::new()
                    } else {
                        profile.patterns.clone()
                    },
                    profile.arguments.clone(),
                    profile.pointer,
                    profile.capturing,
                )
            })
            .unwrap_or((Vec::new(), Vec::new(), 8, true));
        Self {
            shared,
            first,
            count,
            steps: vec![0; length],
            calls: vec![0; widest],
            captured,
            strays: 0,
            retired: 0,
            flushed: 0,
            stack: Vec::new(),
            taking: Vec::new(),
            directory,
            exits: Vec::new(),
            patterns,
            arguments,
            pointer,
            capturing,
        }
    }

    fn merge(&mut self) {
        let mut profile = self
            .shared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (total, value) in
            profile.steps.iter_mut().zip(self.steps.iter_mut())
        {
            *total += *value;
            *value = 0;
        }
        for (total, value) in
            profile.calls.iter_mut().zip(self.calls.iter_mut())
        {
            *total += *value;
            *value = 0;
        }
        for (total, value) in
            profile.captured.iter_mut().zip(self.captured.iter())
        {
            *total = (*total).max(*value);
        }
        profile.strays += std::mem::take(&mut self.strays);
        if let Err(error) = profile.flush() {
            ::wasm_direct_core::tracing::warn!(
                "polytime-npu-lift: profile flush into {}: {error}",
                profile.directory.display()
            );
        }
        self.flushed = self.retired;
    }

    fn wanted(&self, record: u32, call: u64) -> bool {
        self.capturing
            && self
                .captured
                .get(record as usize)
                .is_some_and(|&taken| taken < CAPTURES_PER_RECORD)
            && (call <= 2
                || call.is_power_of_two()
                    && call.trailing_zeros().is_multiple_of(3))
    }

    /// Write the entry state of call `call` of `record` when
    /// `snapshot.json` asks for it and no instance took it yet.
    fn snapshot(
        &mut self,
        record: u32,
        call: u64,
        environment: &mut dyn Environment,
    ) {
        {
            let mut profile = self
                .shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !profile.snapshots.contains(&(record, call))
                || profile.taken.contains(&(record, call))
            {
                return;
            }
            profile.taken.push((record, call));
        }
        self.write_state(&format!("{record}-{call}"), record, environment);
    }

    /// Whether every pattern group has an integer argument register the
    /// record declares addressing guest bytes that begin with one of its
    /// alternatives.
    fn holds_patterns(
        &self,
        record: u32,
        environment: &mut dyn Environment,
    ) -> bool {
        let declared =
            self.arguments.get(record as usize).copied().unwrap_or(0) as usize;
        let registers = environment
            .registers()
            .iter()
            .take(declared)
            .copied()
            .collect::<Vec<_>>();
        let memory = environment.linear();
        self.patterns.iter().all(|group| {
            registers.iter().any(|&at| {
                group.iter().any(|bytes| {
                    usize::try_from(at)
                        .ok()
                        .and_then(|start| {
                            memory.get(start..start.checked_add(bytes.len())?)
                        })
                        .is_some_and(|held| held == bytes.as_slice())
                })
            })
        })
    }

    /// Write the linear memory and the register files as `snapshots/<stem>`.
    fn write_state(
        &mut self,
        stem: &str,
        record: u32,
        environment: &mut dyn Environment,
    ) {
        let call = self.calls.get(record as usize).copied().unwrap_or(0);
        let windows = environment.capabilities().windows;
        let registers = Registers::read(environment);
        let directory = self.directory.join("snapshots");
        let written = (|| -> std::io::Result<u64> {
            std::fs::create_dir_all(&directory)?;
            let mut bytes = Vec::new();
            put_registers(&mut bytes, &registers);
            std::fs::write(directory.join(format!("{stem}.regs")), bytes)?;
            let memory = environment.linear();
            let mut file =
                std::fs::File::create(directory.join(format!("{stem}.mem")))?;
            let mut nonzero = 0u64;
            for (index, page) in memory.chunks(PAGE as usize).enumerate() {
                if page.iter().all(|&byte| byte == 0) {
                    continue;
                }
                use std::io::{Seek, SeekFrom};
                file.seek(SeekFrom::Start(index as u64 * PAGE))?;
                file.write_all(page)?;
                nonzero += 1;
            }
            file.set_len(memory.len() as u64)?;
            let pointer = self.pointer;
            let document = polytime_core::json::json!({"record": record, "call": call, "linear_bytes": memory.len(), "pointer": pointer,
                "window_linear_bytes": windows.linear_bytes, "stack_base": windows.stack_base,
                "stack_bytes": windows.stack_bytes, "nonzero_pages": nonzero, "page": PAGE,
                "retired": self.retired});
            std::fs::write(
                directory.join(format!("{stem}.json")),
                polytime_core::json::encode(&document).map_err(std::io::Error::other)?,
            )?;
            Ok(nonzero)
        })();
        if let Err(error) = written {
            ::wasm_direct_core::tracing::warn!(
                "polytime-npu-lift: snapshot {stem}: {error}"
            );
        }
    }

    fn active(&mut self) -> impl Iterator<Item = &mut Taking> {
        self.taking.iter_mut().flatten()
    }

    fn write(&self, capture: &Capture) -> std::io::Result<()> {
        let directory = self.directory.join("captures");
        std::fs::create_dir_all(&directory)?;
        let path =
            directory.join(format!("{}-{}.cap", capture.record, capture.call));
        let mut file = std::io::BufWriter::new(std::fs::File::create(path)?);
        file.write_all(&encode(capture))?;
        file.flush()
    }
}

impl Observer for Recorder {
    #[inline]
    fn retired(&mut self, record: u32, index: u32) {
        self.retired += 1;
        let (Some(&first), Some(&count)) = (
            self.first.get(record as usize),
            self.count.get(record as usize),
        ) else {
            self.strays += 1;
            return;
        };
        if index < count {
            self.steps[(first + index) as usize] += 1;
        } else {
            self.strays += 1;
        }
    }

    fn entered(&mut self, record: u32, environment: &mut dyn Environment) {
        let Some(calls) = self.calls.get_mut(record as usize) else {
            self.stack.push(None);
            self.exits.push(None);
            return;
        };
        *calls += 1;
        let call = *calls;
        let total = self
            .shared
            .lock()
            .map(|profile| {
                profile.calls.get(record as usize).copied().unwrap_or(0)
            })
            .unwrap_or(0)
            + call;
        self.snapshot(record, total, environment);
        let mut exit = None;
        if !self.patterns.is_empty() && self.holds_patterns(record, environment)
        {
            let first = {
                let mut profile = self
                    .shared
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let first = !profile.matched;
                profile.matched = true;
                first
            };
            self.patterns.clear();
            if first {
                self.write_state(
                    &format!("{record}-entry"),
                    record,
                    environment,
                );
                exit = Some(record);
            }
        }
        self.exits.push(exit);
        if self.wanted(record, total) {
            let windows = environment.capabilities().windows;
            self.captured[record as usize] += 1;
            self.taking.push(Some(Taking {
                record,
                call: total,
                started: self.retired,
                hosted: false,
                stack_base: windows.stack_base,
                stack_bytes: windows.stack_bytes,
                entry: Registers::read(environment),
                pages: BTreeMap::new(),
            }));
            self.stack.push(Some(self.taking.len() - 1));
        } else {
            self.stack.push(None);
        }
    }

    fn returned(&mut self, environment: &mut dyn Environment) {
        if let Some(Some(record)) = self.exits.pop() {
            self.write_state(&format!("{record}-exit"), record, environment);
        }
        if let Some(Some(slot)) = self.stack.pop()
            && let Some(taking) =
                self.taking.get_mut(slot).and_then(Option::take)
        {
            let steps = self.retired - taking.started;
            if steps <= CAPTURE_STEPS {
                let capture = taking.finish(
                    steps,
                    Registers::read(environment),
                    environment,
                );
                if let Err(error) = self.write(&capture) {
                    ::wasm_direct_core::tracing::warn!(
                        "polytime-npu-lift: capture {}-{}: {error}",
                        capture.record,
                        capture.call
                    );
                }
            }
            while self.taking.last().is_some_and(Option::is_none) {
                self.taking.pop();
            }
        }
        let retired = self.retired;
        for taking in self.taking.iter_mut() {
            if taking.as_ref().is_some_and(|taking| {
                taking.pages.len() > CAPTURE_PAGES
                    || retired - taking.started > CAPTURE_STEPS
            }) {
                *taking = None;
            }
        }
        if self.stack.is_empty() && self.retired - self.flushed >= FLUSH_STEPS {
            self.merge();
        }
    }

    #[inline]
    fn read(&mut self, at: u64, bytes: &[u8]) {
        if self.taking.is_empty() {
            return;
        }
        for taking in self.active() {
            taking.read(at, bytes);
        }
    }

    #[inline]
    fn written(&mut self, at: u64, len: usize) {
        if self.taking.is_empty() {
            return;
        }
        for taking in self.active() {
            taking.written(at, len);
        }
    }

    fn hosted(&mut self, _ordinal: u32, _arguments: &[u64], _answers: &[u64]) {
        for taking in self.active() {
            taking.hosted = true;
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.merge();
    }
}

/// The factory that has every stepped instance report into `directory`.
pub(crate) fn recorder(
    directory: PathBuf,
) -> polytime_core::warm::ObserverFactory {
    let profiles: Mutex<Option<Arc<Mutex<Profile>>>> = Mutex::new(None);
    Box::new(move |image: &Image| {
        let shared = {
            let mut held = profiles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            held.get_or_insert_with(|| {
                Arc::new(Mutex::new(Profile::new(directory.clone(), image)))
            })
            .clone()
        };
        Box::new(Recorder::new(shared))
    })
}

fn put_registers(bytes: &mut Vec<u8>, registers: &Registers) {
    bytes.extend_from_slice(&(registers.ints.len() as u32).to_le_bytes());
    for value in &registers.ints {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(&(registers.floats.len() as u32).to_le_bytes());
    for value in &registers.floats {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(&(registers.vectors.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&registers.vectors);
}

fn put_runs(bytes: &mut Vec<u8>, runs: &[(u64, Vec<u8>)]) {
    bytes.extend_from_slice(&(runs.len() as u64).to_le_bytes());
    for (at, run) in runs {
        bytes.extend_from_slice(&at.to_le_bytes());
        bytes.extend_from_slice(&(run.len() as u64).to_le_bytes());
        bytes.extend_from_slice(run);
    }
}

/// The bytes of one capture file.
pub(crate) fn encode(capture: &Capture) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(&capture.record.to_le_bytes());
    bytes.extend_from_slice(&capture.call.to_le_bytes());
    bytes.extend_from_slice(&capture.steps.to_le_bytes());
    bytes.push(u8::from(capture.hosted));
    bytes.extend_from_slice(&capture.stack_base.to_le_bytes());
    bytes.extend_from_slice(&capture.stack_bytes.to_le_bytes());
    put_registers(&mut bytes, &capture.entry);
    put_registers(&mut bytes, &capture.exit);
    put_runs(&mut bytes, &capture.read);
    put_runs(&mut bytes, &capture.written);
    bytes
}
