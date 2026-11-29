//! The card session: one granted RNGD card reached through the nodes of the
//! own driver.
//!
//! The management device takes the management commands, one command entry
//! and its completion entry in one control request, and the window
//! descriptor of the processing elements over card memory. The eight local
//! channel devices take the channel commands through the asynchronous ring of
//! the Linux kernel: the command body at byte 48 of a submission entry names
//! the channel descriptors in node memory, and the operation code of the
//! entry names the direction. Card memory the session places linear memory
//! in sits inside the window, from its base upward at 256-byte boundaries.
//!
//! A grant opens the card polylogy observes free, places the window of the
//! first cluster, opens its secure windows, places the resident image in the
//! local memory of each of its PEs, opens their run gate and posts the
//! Initialize frame; from then on the node of the PE group takes the stage
//! task frames of the session, one submission entry each with the command
//! descriptor of the frame at byte 48.

mod atu;
mod claim;
mod resident;
pub(crate) mod sfr;
mod watch;
mod window;

use ::alloc::{
    collections::{BTreeMap, BTreeSet},
    format, vec,
    vec::Vec,
};
use ::core::{
    ffi::{c_int, c_ulong, c_void},
    fmt::{self, Debug, Formatter},
    ptr,
};
use ::std::{
    ffi::CString,
    fs,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::{Duration, Instant},
};

use ::io_uring::{IoUring, opcode, squeue::Flags, types};
use ::polytime_core::{Result, ir::Type};
use ::wasm_direct_core::error::{Error, bail};

use crate::{
    arch::{
        Arch,
        rngd::{
            channel::{Operation, Region},
            management::{Command, Request, Window},
            queue::{Frame, Operation::Place},
        },
    },
    consts::{
        BASE, BATCH_LIMIT, BLOCK_ALIGN, BOOT_LAYOUTS, BOOT_PREPARE, BOOT_STAGE,
        CHANNEL_DESCRIPTOR, CHANNEL_PART, CHANNEL_REQUEST_BOOT, CHANNELS,
        CLASS_MANAGEMENT, CLUSTER_MASK, CLUSTER_NODE, CONTROL_SIZE_SHIFT,
        EBUSY, EINVAL, EIO, GROUP_FRAMES, INITIALIZE_CACHE, INITIALIZE_TICKS,
        LINEAR_ROOM, MANAGEMENT_CONTROL, MANAGEMENT_REQUEST,
        MANAGEMENT_WINDOW_REQUEST, NODES, O_CLOEXEC, O_RDWR, PE_MEMORY_BASE,
        PE_RELEASE_FREQUENCY, PEER_MASK, PEER_NODE, PROGRAM_CACHE,
        PROGRAM_CACHE_EXTRA, PROGRAM_CACHE_LIMIT, PROGRAM_PAGE, REPLY_LIMIT,
        RESERVED_BYTES, RING_ENTRIES, ROW_DONE, TASKS, TEXT_BYTES,
        TICKS_SECOND, VECTOR_ANSWER, VIRTUAL_ID, WINDOW_BYTES,
    },
    schedule::{self, Access, Bulk, Call, Dims, Product, Text, Vector},
};

use self::{watch::Watch, window::PeWindow};

/// One node of a card the session opens.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Node {
    /// The management device.
    Management,
    /// A local channel device by its number.
    Channel(u8),
    /// The node of the PE group of the cluster the session runs.
    Group,
    /// The node of the PE group of the second cluster.
    Peer,
}

/// One granted card: its management device, its local channel devices, the
/// ring of its channel commands and of its stage task frames, the window of
/// its processing elements and the node of the PE group it runs.
pub(crate) struct Card {
    chip: u32,
    management: OwnedFd,
    channels: Vec<OwnedFd>,
    ring: IoUring,
    /// The base and the bytes of the window, and the next free byte.
    window: (u64, u64),
    next: u64,
    group: Option<OwnedFd>,
    /// The node of the PE group of the second cluster where it runs.
    peer: Option<OwnedFd>,
    /// The CNT ticks of the program copies and of the tasks of the Run
    /// replies since the session took them, the longer of two side by side.
    ticks: [u64; 2],
}

/// The spans of linear memory that stand equal to card memory, each with the
/// generation of the call that moved it, the generation of the last call,
/// and the write watch over the pages of linear memory: a held span stays
/// equal until the node writes one of its pages. A session the watch leaves
/// keeps the bytes of linear memory as the node last moved or read them and
/// compares each region against them.
#[derive(Default)]
struct Mirror {
    bytes: Vec<u8>,
    held: Vec<(u64, u64, u64)>,
    generation: u64,
    watch: Option<Watch>,
    unwatched: bool,
}

/// The program cache of the PEs of one cluster as the session places it: the
/// cache address, the bytes and the clock of the last run of the slot of each
/// task, the clock, the next slot the run handler of the resident takes for
/// the first run of a task, and whether the session placed a text. The
/// first Place frame hands placement to the session for the whole grant, so
/// from then on each task the cluster runs takes its slot here.
struct Slots {
    placed: BTreeMap<u32, (u64, u64, u64)>,
    clock: u64,
    next: u64,
    owned: bool,
}

impl Default for Slots {
    fn default() -> Self {
        Self {
            placed: BTreeMap::new(),
            clock: 0,
            next: PROGRAM_CACHE,
            owned: false,
        }
    }
}

impl Slots {
    /// Answers the Place entries that give `task` of `bytes` text bytes its
    /// slot: zero entries for a task that holds one, and zero entries while
    /// the slot the run handler of the resident takes at its first run
    /// stands inside the cache; else the tasks whose slots leave (cache
    /// address 0), least recent first, until a span of whole pages inside one
    /// region of the cache takes the text, then the task and its cache
    /// address.
    fn place(&mut self, task: u32, bytes: u32) -> Vec<(u32, u32)> {
        self.clock += 1;
        if let Some(slot) = self.placed.get_mut(&task) {
            slot.2 = self.clock;
            return Vec::new();
        }
        let length = u64::from(bytes).next_multiple_of(PROGRAM_PAGE);
        // the run handler takes the next whole pages of the first region,
        // else of the second one, as long as they hold the text
        if !self.owned {
            let at = if self.next < BASE && self.next + length > BASE {
                PROGRAM_CACHE_EXTRA
            } else {
                self.next
            };
            if at + length <= PROGRAM_CACHE_LIMIT {
                self.next = at + length;
                self.placed.insert(task, (at, length, self.clock));
                return Vec::new();
            }
            self.owned = true;
        }
        let mut entries = Vec::new();
        loop {
            if let Some(at) = self.free(length) {
                self.placed.insert(task, (at, length, self.clock));
                entries.push((task, at as u32));
                return entries;
            }
            let least = self.placed.iter().min_by_key(|(_, slot)| slot.2);
            let Some((&least, _)) = least else {
                return entries;
            };
            self.placed.remove(&least);
            entries.push((least, 0));
        }
    }

    /// Answers the first cache address from which `length` bytes stand free
    /// inside one region of the program cache.
    fn free(&self, length: u64) -> Option<u64> {
        let regions = [
            (PROGRAM_CACHE, BASE),
            (PROGRAM_CACHE_EXTRA, PROGRAM_CACHE_LIMIT),
        ];
        regions.into_iter().find_map(|(start, end)| {
            let mut taken: Vec<(u64, u64)> = (self.placed.values())
                .filter(|slot| (start..end).contains(&slot.0))
                .map(|slot| (slot.0, slot.1))
                .collect();
            taken.sort_unstable();
            let mut at = start;
            for (slot, bytes) in taken {
                if slot >= at + length {
                    break;
                }
                at = at.max(slot + bytes);
            }
            (at + length <= end).then_some(at)
        })
    }
}

/// The card of a machine, granted at its first stage run: the card address
/// and the bytes of linear memory, which card memory holds for the whole
/// grant, the mirror of linear memory on the card, and the task identifier
/// and the card address of each stage text each record sent. A clone takes a
/// card of its own at its first stage run.
#[derive(Default)]
pub(crate) struct Grant {
    card: Option<Card>,
    linear: Option<(u64, usize)>,
    mirror: Mirror,
    /// The stage region of the copies of regions free to overlap.
    stage: Option<(u64, u64)>,
    tasks: BTreeMap<u32, BTreeMap<Vec<u8>, (u32, u64)>>,
    /// The scratch of the products of two matrices, the extents whose
    /// identity it holds, and the text of each product record by extents.
    scratch: Option<(u64, u64)>,
    identity: Option<Dims>,
    products: BTreeMap<(u32, Dims), Text>,
    /// The answer cells of the calls of the vector unit, and the text of each
    /// record of the vector unit by count of elements.
    cells: Option<u64>,
    vectors: BTreeMap<(u32, u64, Vector), Text>,
    /// The text of each record of a row of the operator set by call, and the
    /// scratch of the calls whose text takes one.
    rows: BTreeMap<(u32, Call), Text>,
    room: Option<(u64, u64)>,
    /// The tasks the second cluster holds.
    peers: BTreeSet<u32>,
    /// The program cache of the first and of the second cluster.
    slots: [Slots; 2],
    /// Whether the first card run of the grant stands in the trace at the
    /// info level; every later run takes the debug level, so the hot path
    /// writes zero lines a record.
    announced: bool,
}

impl Clone for Grant {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// Every grant stands for the card of its machine alone.
impl PartialEq for Grant {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Grant {}

impl Debug for Grant {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let chip = self.card.as_ref().map(|card| card.chip);
        f.debug_struct("Grant").field("chip", &chip).finish()
    }
}

impl Grant {
    /// Runs the stage text `text` of `record`, whose parameters take the
    /// bits of `inputs`, on the card over `memory`. Linear memory lives in
    /// card memory for the whole grant: the text takes the shape of each
    /// transfer of the call, the regions the card reads move to card memory
    /// where card memory holds other bytes, together with each text the
    /// record sends first, which loads as a task of its own at its first
    /// run, the Run frame carries the linear base
    /// and the invocation words, and the regions the card writes move back
    /// with the answer cells of a function that answers a value, whose word
    /// the run answers. A function the card spells as rows takes the text of
    /// the rows of its call, each operand address an invocation word past
    /// the words of the call, and answers the done word of the row; a call
    /// the rows leave answers nothing, and the fallback body of the function
    /// runs. A text whose transfers alone move zero bytes runs zero commands.
    pub(crate) fn run(
        &mut self,
        arch: Arch,
        record: u32,
        text: &Text,
        inputs: &[u64],
        memory: &mut [u8],
    ) -> Result<Option<Vec<u64>>> {
        let entered = Instant::now();
        let row = if let Some(set) = text.set {
            match Call::set(&set, inputs, memory) {
                Some(call) => Some(call),
                None => return Ok(None),
            }
        } else if let Some(spelled) = text.spelled {
            match Call::spelled(&spelled, inputs, memory) {
                Some(call) => Some(call),
                None => {
                    ::wasm_direct_core::tracing::debug!(
                        record,
                        function = ?spelled.function,
                        "the rows leave the call to its fallback body",
                    );
                    return Ok(None);
                }
            }
        } else {
            None
        };
        let function = text.spelled.map(|spelled| spelled.function);
        if self.card.is_none() {
            self.card = Card::grant()?;
        }
        // a machine that holds zero cards of the class runs the record off
        // the card, as the machine without the session runs it
        let Some(card) = self.card.as_mut() else {
            ::wasm_direct_core::tracing::debug!(
                record,
                "the machine holds zero cards: the record runs off the card",
            );
            return Ok(None);
        };
        let linear = match self.linear {
            Some((at, bytes)) if bytes >= memory.len() => at,
            _ => {
                let bytes = memory.len() as u64 + LINEAR_ROOM;
                let at = card.place(bytes)?;
                self.linear = Some((at, bytes as usize));
                self.mirror.held.clear();
                at
            }
        };
        let staged = text.transfers.iter().filter(|t| t.bulk == Bulk::Move);
        let widest = staged.filter_map(|t| t.length(inputs)).max();
        let stage = match (self.stage, widest) {
            (Some((at, bytes)), Some(widest)) if bytes >= widest => at,
            (_, Some(widest)) if widest > 0 => {
                let at = card.place(widest)?;
                self.stage = Some((at, widest));
                at
            }
            (stage, _) => stage.map_or(0, |(at, _)| at),
        };
        // a product takes the text of its extents, its scratch past the
        // invocation words and the identity of its extents in the scratch
        let mut words = inputs.to_vec();
        let mut identity = Vec::new();
        let mut answer = None;
        let mut runs = Vec::new();
        let mut peer = None;
        let mut paired = false;
        let operated = row.is_some();
        let batch = row.as_ref().and_then(|(call, _)| call.batch());
        // a General Matrix Multiply row takes the product text of the
        // extents of its descriptor over its operand addresses
        let product = match (text.product, &row) {
            (Some(product), _) => {
                Some((product, Dims::read(&product, inputs, memory)?))
            }
            (None, Some((call, addresses))) => call.product().map(|dims| {
                let at = words.len();
                words.extend(addresses.iter().copied());
                let product = Product {
                    shape: at,
                    left: at,
                    right: at + 1,
                    out: at + 2,
                    wide: Type::F32,
                };
                (product, dims)
            }),
            (None, None) => None,
        };
        let (text, mut regions) = match (product, text.vector, row) {
            (None, None, Some((call, addresses))) => {
                let built = match self.rows.get(&(record, call.clone())) {
                    Some(text) => text.clone(),
                    None => {
                        let built = schedule::row(&call, words.len())?;
                        self.rows.insert((record, call.clone()), built.clone());
                        built
                    }
                };
                let regions = call.regions(&addresses);
                // a call whose text takes a scratch runs it once a run of
                // its operand words, the scratch address past them; two runs
                // and more take both clusters side by side, each run of the
                // second cluster over a scratch of its own
                let parts = call.runs(&addresses);
                let bytes = call.scratch().next_multiple_of(BLOCK_ALIGN as u64);
                paired = bytes > 0 && parts.len() > 1 && card.peer.is_some();
                let spans = if paired { 2 } else { 1 };
                let scratch = match bytes {
                    0 => None,
                    bytes => Some(match self.room {
                        Some((at, held)) if held >= spans * bytes => at,
                        _ => {
                            let at = card.place(spans * bytes)?;
                            self.room.insert((at, spans * bytes)).0
                        }
                    }),
                };
                // the count of a Compact row lands in the scratch of its one
                // run and answers the call
                if call.answers() {
                    answer = scratch;
                }
                for (k, run) in parts.into_iter().enumerate() {
                    let span = if paired { k as u64 % 2 } else { 0 };
                    let at = scratch.map(|at| at + span * bytes);
                    let mut each = words.clone();
                    each.extend(run.into_iter().chain(at));
                    runs.push(each);
                }
                words.extend(addresses);
                (built, regions)
            }
            (None, Some(vector), _) => {
                let Some(vector) = vector.resolve(inputs) else {
                    return Ok(None);
                };
                let count = vector.count(inputs, memory)?;
                let cells = match self.cells {
                    Some(at) => at,
                    None => *self.cells.insert(card.place(VECTOR_ANSWER)?),
                };
                let key = (record, count, vector);
                let built = match self.vectors.get(&key) {
                    Some(text) => text.clone(),
                    None => {
                        let built =
                            schedule::vector(&vector, count, words.len())?;
                        self.vectors.insert(key, built.clone());
                        built
                    }
                };
                words.push(cells);
                answer = vector.answers().then_some(cells);
                (built, vector.regions(inputs, count))
            }
            (Some((product, whole)), ..) => {
                // a product deals over both clusters of the card: each
                // cluster runs the text of its part over a scratch of its
                // own, the second one its operand words moved; a batch of
                // products runs one product a run, two runs side by side on
                // the two clusters, each over a scratch of its own
                let dealt = match batch {
                    Some(_) => None,
                    None => {
                        card.peer.as_ref().and_then(|_| whole.deal(&product))
                    }
                };
                let dims = dealt.as_ref().map_or(whole, |(part, _)| *part);
                let bytes = dims.scratch().next_multiple_of(BLOCK_ALIGN as u64);
                paired = batch.is_some() && card.peer.is_some();
                let spans = if dealt.is_some() || paired { 2 } else { 1 };
                let scratch = match self.scratch {
                    Some((at, held)) if held >= spans * bytes => at,
                    _ => {
                        let at = card.place(spans * bytes)?;
                        (self.scratch, self.identity) =
                            (Some((at, spans * bytes)), None);
                        at
                    }
                };
                if self.identity != Some(dims) {
                    let (image, at) = dims.identity();
                    if !image.is_empty() {
                        for span in 0..spans {
                            let to = scratch + span * bytes + at;
                            identity.push((image.clone(), to));
                        }
                    }
                    self.identity = Some(dims);
                }
                let built = match self.products.get(&(record, dims)) {
                    Some(text) => text.clone(),
                    None => {
                        let built = schedule::product(
                            arch,
                            &product,
                            dims,
                            words.len(),
                        )?;
                        self.products.insert((record, dims), built.clone());
                        built
                    }
                };
                let mut regions = whole.regions(&product, &words);
                words.push(scratch);
                if let Some((count, steps)) = batch {
                    // each region spans the matrices of every product, and
                    // an output whose products leave gaps moves both ways
                    let sides = [product.left, product.right, product.out];
                    let one = regions.clone();
                    for region in &mut regions {
                        let side =
                            sides.iter().position(|&w| words[w] == region.1);
                        let step = side.map_or(0, |side| steps[side]);
                        region.2 += (count - 1) * step;
                    }
                    let out = one.iter().find(|r| r.0 == Access::Write);
                    let gaps = out.is_some_and(|r| steps[2] > r.2);
                    if let Some(&(_, at, length)) = out.filter(|_| gaps) {
                        regions.push((
                            Access::Read,
                            at,
                            length + (count - 1) * steps[2],
                        ));
                    }
                    for k in 0..count {
                        let mut each = words.clone();
                        for (word, step) in sides.into_iter().zip(steps) {
                            each[word] += k * step;
                        }
                        if paired && k % 2 == 1 {
                            each.pop();
                            each.push(scratch + bytes);
                        }
                        runs.push(each);
                    }
                }
                if let Some((_, moves)) = dealt {
                    let mut each = words.clone();
                    for (word, offset) in moves {
                        each[word] += offset;
                    }
                    each.pop();
                    each.push(scratch + bytes);
                    peer = Some(each);
                }
                (built, regions)
            }
            (None, None, None) => (text.clone(), Vec::new()),
        };
        // a text past one program cache region of the PE, which the Load of
        // the PE queue answers with EINVAL, runs off the card: the portable
        // body of its row
        if text.bytes.len() as u64 > TEXT_BYTES {
            return Ok(None);
        }
        let mut bytes = text.bytes.clone();
        let mut moves = text.starts > 0 || operated;
        for transfer in &text.transfers {
            let linear = memory.len() as u64;
            moves |= transfer.shape(&mut bytes, inputs, linear, stage)?;
        }
        if !moves {
            return Ok(Some(Vec::new()));
        }
        let called = Instant::now();
        let named = text.transfers.iter();
        regions.extend(named.flat_map(|transfer| transfer.regions(inputs)));
        // a region the card holds and the node left unwritten since its move
        // moves zero bytes and takes zero compares; of a region the node
        // wrote in part, the spans past the held ones move alone
        self.mirror.observe(memory, &regions);
        let observed = called.elapsed();
        let node = memory.as_mut_ptr() as u64;
        let read = regions.iter().filter(|region| region.0 == Access::Read);
        let reads: Vec<_> = read
            .flat_map(|&(access, at, length)| {
                let gaps = self.mirror.gaps(at, length, memory);
                gaps.into_iter()
                    .map(move |(at, length)| (access, at, length))
            })
            .collect();
        let mut writes: Vec<Region> = reads
            .iter()
            .map(|&(_, at, length)| Region {
                source: node + at,
                destination: linear + at,
                length,
            })
            .collect();
        // each text of a record stands as a task of its own at its own card
        // address, loaded once
        let next = self.tasks.values().map(BTreeMap::len).sum::<usize>();
        let next = next as u32 + 1;
        let texts = self.tasks.get(&record);
        let sent = texts.and_then(|texts| texts.get(bytes.as_slice()));
        let (task, address, sent) = match sent {
            Some(&(task, address)) => (task, address, true),
            None if next >= TASKS => {
                bail!(OutOfMemory, "{next} tasks pass the PE")
            }
            None => (next, card.place(bytes.len() as u64)?, false),
        };
        if !sent {
            writes.push(Region {
                source: bytes.as_ptr() as u64,
                destination: address,
                length: bytes.len() as u64,
            });
        }
        for (image, at) in &identity {
            writes.push(Region {
                source: image.as_ptr() as u64,
                destination: *at,
                length: image.len() as u64,
            });
        }
        // a text the card holds runs its moves to the card and its runs on
        // one cluster as one linked chain in one submission
        let chained = sent
            && peer.is_none()
            && !paired
            && runs.len().max(1) + 2 <= RING_ENTRIES as usize;
        if !chained {
            card.transfer(Operation::NodeToCard, &writes)?;
        }
        let moved: u64 = writes.iter().map(|region| region.length).sum();
        let read = regions.iter().filter(|region| region.0 == Access::Read);
        let kept = read.map(|region| region.2).sum::<u64>()
            - reads.iter().map(|region| region.2).sum::<u64>();
        self.mirror
            .settle(reads.iter().map(|&(_, at, length)| (at, length)));
        for &(_, at, length) in &reads {
            self.mirror.hold(at, length, memory);
        }
        let size = bytes.len() as u32;
        if !sent {
            let status = card.request(&Frame::load(task, address, size, 0)?)?;
            if status != 0 {
                bail!(Other, "the Load of record {record} answers {status}")
            }
            let texts = self.tasks.entry(record).or_default();
            texts.insert(bytes, (task, address));
        }
        // the second cluster loads each text it runs once as well
        if (peer.is_some() || paired) && self.peers.insert(task) {
            let load = Frame::load(task, address, size, 0)?;
            let status = card.request_peer(&[], &load)?;
            if status != 0 {
                self.peers.remove(&task);
                bail!(
                    Other,
                    "the peer Load of record {record} answers {status}"
                )
            }
        }
        // each text runs from a slot of the program cache the session places,
        // the least recent slots leaving where the cache stands full, so zero
        // texts copy themselves to PE address 0 at each Run
        for list in self.slots[0].place(task, size).chunks(BATCH_LIMIT) {
            let status = card.request(&Frame::list(Place, list)?)?;
            if status != 0 {
                bail!(Other, "the Place of record {record} answers {status}")
            }
        }
        if peer.is_some() || paired {
            for list in self.slots[1].place(task, size).chunks(BATCH_LIMIT) {
                let place = Frame::list(Place, list)?;
                let status = card.request_peer(&[], &place)?;
                if status != 0 {
                    bail!(
                        Other,
                        "the peer Place of record {record} answers {status}"
                    )
                }
            }
        }
        if runs.is_empty() {
            runs.push(words);
        }
        let written = regions.iter().filter(|r| r.0 == Access::Write);
        let mut back: Vec<Region> = written
            .clone()
            .map(|&(_, at, length)| Region {
                source: linear + at,
                destination: node + at,
                length,
            })
            .collect();
        let mut flit = [0_u8; 32];
        if let Some(cells) = answer {
            back.push(Region {
                source: cells,
                destination: flit.as_mut_ptr() as u64,
                length: flit.len() as u64,
            });
        }
        let started = Instant::now();
        card.ticks = [0; 2];
        let mut status = 0;
        let frame = |words: &[u64]| {
            let mut frame = vec![linear, 0];
            frame.extend_from_slice(words);
            Frame::run(task, &frame, &[])
        };
        if chained {
            let frames = runs.iter().map(|words| frame(words));
            let frames = frames.collect::<Result<Vec<_>>>()?;
            // a chain of the move to the card, the runs and the move back
            // answers wrong decode tokens, while a chain of any two of them
            // answers the official ones: the move back takes its own round
            // trip
            status = card.chain(&writes, &frames, &[])?;
        }
        // paired runs go two at a time, the second on the second cluster
        let unchained = if chained { &runs[..0] } else { &runs[..] };
        for words in unchained.chunks(if paired { 2 } else { 1 }) {
            let run = frame(&words[0])?;
            status = match (&peer, words.get(1)) {
                // both clusters run their parts side by side
                (Some(each), _) => card.request_peer(&[run], &frame(each)?)?,
                (None, Some(other)) => {
                    card.request_peer(&[run], &frame(other)?)?
                }
                (None, None) => card.request(&run)?,
            };
            if status != 0 {
                break;
            }
        }
        let ran = started.elapsed();
        let [copy, task] = card.ticks.map(|ticks| {
            Duration::from_nanos(ticks * 1_000_000_000 / TICKS_SECOND)
        });
        if status != 0 {
            self.mirror.held.clear();
            bail!(
                Interrupted,
                "the Run of record {record} ({function:?}) answers {status}"
            )
        }
        card.transfer(Operation::CardToNode, &back)?;
        let spans = written.clone().map(|&(_, at, length)| (at, length));
        self.mirror.settle(spans);
        for &(_, at, length) in written {
            self.mirror.hold(at, length, memory);
        }
        let returned: u64 = back.iter().map(|region| region.length).sum();
        let watched = self.mirror.watch.is_some();
        if self.announced {
            ::wasm_direct_core::tracing::debug!(
                record,
                ?function,
                run = ?ran,
                copy = ?copy,
                task = ?task,
                call = ?called.elapsed(),
                shaped = ?called.duration_since(entered),
                observed = ?observed,
                linear = memory.len(),
                moved,
                kept,
                returned,
                watched,
                "the stages of the record run on the card",
            );
        } else {
            self.announced = true;
            ::wasm_direct_core::tracing::info!(
                record,
                ?function,
                run = ?ran,
                copy = ?copy,
                task = ?task,
                call = ?called.elapsed(),
                shaped = ?called.duration_since(entered),
                observed = ?observed,
                linear = memory.len(),
                moved,
                kept,
                returned,
                watched,
                "the stages of the record run on the card",
            );
        }
        if operated && answer.is_none() {
            return Ok(Some(vec![ROW_DONE]));
        }
        let mut word = [0_u8; 8];
        word[..4].copy_from_slice(&flit[..4]);
        Ok(Some(
            answer
                .map(|_| u64::from_le_bytes(word))
                .into_iter()
                .collect(),
        ))
    }
}

impl Mirror {
    /// Opens the next generation over `memory`: the watch answers the pages
    /// the node wrote among the pages of `regions` since their last scan, and
    /// each held span on such a page leaves the mirror. Linear memory grown
    /// in place keeps its held spans, the watch registering its new pages
    /// alone; a memory of other bytes opens a watch of its own over zero
    /// held spans.
    fn observe(&mut self, memory: &[u8], regions: &[(Access, u64, u64)]) {
        self.generation += 1;
        let grown = self.watch.as_mut().filter(|watch| watch.grows(memory));
        if let Some(Err(error)) = grown.map(|watch| watch.grow(memory)) {
            ::wasm_direct_core::tracing::warn!(
                %error,
                "the session opens a watch over the grown memory",
            );
            self.watch = None;
        }
        let covered = self.watch.as_ref().map(|watch| watch.covers(memory));
        if covered == Some(false) || (covered.is_none() && !self.unwatched) {
            self.held.clear();
            // the pages of the watch before stay registered until it closes
            self.watch = None;
            self.watch = Watch::open(memory)
                .inspect_err(|error| {
                    ::wasm_direct_core::tracing::warn!(
                        %error,
                        "the session compares each region with its mirror",
                    );
                    self.unwatched = true;
                })
                .ok();
        }
        let Some(watch) = &self.watch else {
            return;
        };
        let spans = regions.iter().map(|&(_, at, length)| (at, length));
        match watch.written(spans) {
            // a held span keeps its bytes past the written pages, which the
            // watch answers in rising order
            Ok(written) => {
                let mut held = Vec::with_capacity(self.held.len());
                for &(from, to, generation) in &self.held {
                    let mut next = from;
                    for &(start, end) in &written {
                        if end <= next || start >= to {
                            continue;
                        }
                        if start > next {
                            held.push((next, start, generation));
                        }
                        next = end;
                    }
                    if to > next {
                        held.push((next, to, generation));
                    }
                }
                self.held = held;
            }
            Err(error) => {
                ::wasm_direct_core::tracing::warn!(
                    %error,
                    "the session moves every region of the call",
                );
                self.held.clear();
            }
        }
    }

    /// Protects again the pages of `spans` the channel commands of the card
    /// session touched since the scan of this generation, so they answer
    /// unwritten at the next scan.
    fn settle(&mut self, spans: impl Iterator<Item = (u64, u64)>) {
        let Some(watch) = &self.watch else {
            return;
        };
        if let Err(error) = watch.written(spans) {
            ::wasm_direct_core::tracing::warn!(
                %error,
                "the session moves every region of the next call",
            );
            self.held.clear();
        }
    }

    /// Answers whether card memory holds the `length` bytes of `memory` at
    /// `at` as they stand.
    fn holds(&self, at: u64, length: u64, memory: &[u8]) -> bool {
        let end = at + length;
        let mut held = self.held.iter();
        let inside = held.any(|&(from, to, _)| from <= at && end <= to);
        let span = at as usize..end as usize;
        let equal = || self.bytes.get(span.clone()) == memory.get(span.clone());
        inside && (self.watch.is_some() || equal())
    }

    /// Answers the spans of the `length` bytes of `memory` at `at` that card
    /// memory holds apart from them, in rising order: under the watch the
    /// bytes past every held span, else the whole region where its bytes
    /// stand apart from the mirror.
    fn gaps(&self, at: u64, length: u64, memory: &[u8]) -> Vec<(u64, u64)> {
        if self.watch.is_none() {
            let apart = !self.holds(at, length, memory);
            return apart.then_some((at, length)).into_iter().collect();
        }
        let end = at + length;
        let mut spans: Vec<(u64, u64)> = (self.held.iter())
            .filter(|&&(from, to, _)| from < end && to > at)
            .map(|&(from, to, _)| (from.max(at), to.min(end)))
            .collect();
        spans.sort_unstable();
        let mut gaps = Vec::new();
        let mut next = at;
        for (from, to) in spans {
            if from > next {
                gaps.push((next, from - next));
            }
            next = next.max(to);
        }
        if end > next {
            gaps.push((next, end - next));
        }
        gaps
    }

    /// Records that card memory holds the `length` bytes of `memory` at `at`
    /// as they stand, from this generation on.
    fn hold(&mut self, at: u64, length: u64, memory: &[u8]) {
        if self.watch.is_none() {
            if self.bytes.len() < memory.len() {
                self.bytes.resize(memory.len(), 0);
            }
            let span = at as usize..(at + length) as usize;
            self.bytes[span.clone()].copy_from_slice(&memory[span]);
        }
        let (mut from, mut to) = (at, at + length);
        self.held.retain(|&(start, end, _)| {
            let apart = end < from || start > to;
            if !apart {
                (from, to) = (from.min(start), to.max(end));
            }
            apart
        });
        self.held.push((from, to, self.generation));
    }
}

impl Node {
    /// Answers the path of the node of card `chip`.
    fn path(self, chip: u32) -> Result<CString> {
        let path = match self {
            Self::Management => format!("{NODES}/npu{chip}mgmt"),
            Self::Channel(channel) => format!("{NODES}/npu{chip}ch{channel}"),
            Self::Group => format!("{NODES}/npu{chip}{CLUSTER_NODE}"),
            Self::Peer => format!("{NODES}/npu{chip}{PEER_NODE}"),
        };
        CString::new(path).map_err(|_| Error::from_raw_os_error(EINVAL))
    }

    /// Opens the node of card `chip` for reads and writes.
    fn open(self, chip: u32) -> Result<OwnedFd> {
        let path = self.path(chip)?;
        // SAFETY: `path` ends in a zero byte and lives across the call.
        let fd = unsafe { ::libc::open(path.as_ptr(), O_RDWR | O_CLOEXEC) };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: the call above answers a fresh descriptor the session owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

impl Card {
    /// Opens the card polylogy grants and runs the resident loop on the PEs
    /// of its first cluster, the window of the cluster over card memory, then
    /// on the PEs of its second cluster over the same window, which runs its
    /// share of each product dealt over both clusters; a second cluster that
    /// fails to start leaves the first one running. A machine that holds
    /// zero management devices of the class answers `None`.
    pub(crate) fn grant() -> Result<Option<Self>> {
        let Some(chip) = self::claim::grant()? else {
            return Ok(None);
        };
        let mut card = Self::open(chip)?;
        card.window(CLUSTER_MASK, PE_MEMORY_BASE, WINDOW_BYTES)?;
        card.boot(CLUSTER_MASK)?;
        card.start(CLUSTER_MASK)?;
        let joined = card
            .window(PEER_MASK, PE_MEMORY_BASE, WINDOW_BYTES)
            .and_then(|()| card.boot(PEER_MASK))
            .and_then(|()| card.start(PEER_MASK));
        if let Err(error) = joined {
            card.peer = None;
            ::wasm_direct_core::tracing::warn!(
                chip = card.chip,
                %error,
                "the second cluster stays idle",
            );
        }
        Ok(Some(card))
    }

    /// Opens the management device and the local channel devices of card
    /// `chip`, and the ring of its channel commands.
    pub(crate) fn open(chip: u32) -> Result<Self> {
        let management = Node::Management.open(chip)?;
        let channels = (0..CHANNELS)
            .map(|channel| Node::Channel(channel).open(chip))
            .collect::<Result<Vec<_>>>()?;
        // the ring takes the completion work of the PE queue and the
        // channels at the next entry of its thread, flagged in the ring,
        // where a wake of that thread would interrupt it
        let ring = IoUring::builder()
            .setup_coop_taskrun()
            .setup_taskrun_flag()
            .build(RING_ENTRIES)
            .map_err(self::os)?;
        Ok(Self {
            chip,
            management,
            channels,
            ring,
            window: (0, 0),
            next: 0,
            group: None,
            peer: None,
            ticks: [0; 2],
        })
    }

    /// Submits `command` with `payload` to the management queue of the card
    /// and answers its response words.
    pub(crate) fn manage(
        &self,
        command: Command,
        payload: &[u32],
    ) -> Result<Vec<u32>> {
        let mut request: Request = command.entry(payload)?;
        let (fd, size) = (self.management.as_raw_fd(), size_of::<Request>());
        let data = request.as_mut_ptr().cast();
        self::control(fd, MANAGEMENT_REQUEST, size, data)?;
        command.completion(&request)
    }

    /// Places the window of the processing elements of `mask` over `size`
    /// bytes of card memory from `base`, the card memory the session places
    /// linear memory in.
    pub(crate) fn window(
        &mut self,
        mask: u8,
        base: u64,
        size: u64,
    ) -> Result<()> {
        let mut packed = Window::Element.descriptor(mask, base, size);
        let (fd, request) =
            (self.management.as_raw_fd(), MANAGEMENT_WINDOW_REQUEST);
        self::control(fd, request, packed.len(), packed.as_mut_ptr().cast())?;
        (self.window, self.next) = ((base, size), base);
        Ok(())
    }

    /// Answers the card address of `bytes` fresh bytes of the window at a
    /// 256-byte boundary.
    pub(crate) fn place(&mut self, bytes: u64) -> Result<u64> {
        let (base, size) = self.window;
        let at = self.next.next_multiple_of(BLOCK_ALIGN as u64);
        let end = at.checked_add(bytes).filter(|&end| end <= base + size);
        let Some(end) = end else {
            bail!(
                OutOfMemory,
                "{bytes} bytes pass the window of npu{}",
                self.chip
            )
        };
        self.next = end;
        Ok(at)
    }

    /// Posts `frame` to the PE queue of the cluster and answers the Status
    /// of its reply frame.
    pub(crate) fn request(&mut self, frame: &Frame) -> Result<i32> {
        let Some(group) = self.group.as_ref() else {
            bail!(NotConnected, "npu{} runs zero PE groups", self.chip)
        };
        let mut buffer = vec![0_u8; REPLY_LIMIT];
        buffer[..frame.bytes.len()].copy_from_slice(&frame.bytes);
        let at = buffer.as_mut_ptr() as u64;
        let descriptor = frame.descriptor(at, buffer.len());
        let fd = types::Fd(group.as_raw_fd());
        let entry = opcode::UringCmd16::new(fd, 0).cmd(descriptor).build();
        // SAFETY: the buffer stays in place up to the completion entry this
        // call waits for.
        self.complete(&entry.user_data(u64::from(frame.task)))?;
        let [copy, task] = Frame::ticks(&buffer);
        self.ticks = [self.ticks[0] + copy, self.ticks[1] + task];
        frame.reply(&buffer)
    }

    /// Posts `frames` to the PE queue of the first cluster (zero or one
    /// frame) and `peer` to the PE queue of the second cluster, so both run
    /// side by side, and answers the first Status of their reply frames
    /// that stands apart from zero.
    pub(crate) fn request_peer(
        &mut self,
        frames: &[Frame],
        peer: &Frame,
    ) -> Result<i32> {
        let (Some(group), Some(second)) =
            (self.group.as_ref(), self.peer.as_ref())
        else {
            bail!(NotConnected, "npu{} runs one PE group", self.chip)
        };
        let posts: Vec<(&Frame, i32)> = (frames.iter())
            .map(|frame| (frame, group.as_raw_fd()))
            .chain([(peer, second.as_raw_fd())])
            .collect();
        let mut buffers = vec![vec![0_u8; REPLY_LIMIT]; posts.len()];
        for (k, ((frame, fd), buffer)) in
            posts.iter().zip(&mut buffers).enumerate()
        {
            buffer[..frame.bytes.len()].copy_from_slice(&frame.bytes);
            let at = buffer.as_mut_ptr() as u64;
            let descriptor = frame.descriptor(at, buffer.len());
            let entry = opcode::UringCmd16::new(types::Fd(*fd), 0)
                .cmd(descriptor)
                .build()
                .user_data(k as u64);
            // SAFETY: every buffer stays in place up to the completion
            // entries this call waits for.
            unsafe { self.ring.submission().push(&entry) }
                .map_err(|_| Error::from_raw_os_error(EBUSY))?;
        }
        self.reap(posts.len())?;
        for _ in 0..posts.len() {
            let Some(completion) = self.ring.completion().next() else {
                bail!(
                    Interrupted,
                    "a frame of npu{} completes empty",
                    self.chip
                )
            };
            if completion.result() < 0 {
                return Err(Error::from_raw_os_error(-completion.result()));
            }
        }
        let ticks = buffers.iter().map(|buffer| Frame::ticks(buffer));
        let [copy, task] = ticks.fold([0; 2], |most, [copy, task]| {
            [most[0].max(copy), most[1].max(task)]
        });
        self.ticks = [self.ticks[0] + copy, self.ticks[1] + task];
        let mut status = 0;
        for ((frame, _), buffer) in posts.iter().zip(&buffers) {
            let answer = frame.reply(buffer)?;
            if status == 0 {
                status = answer;
            }
        }
        Ok(status)
    }

    /// Posts the channel command that moves `writes` to card memory, `frames`
    /// to the PE queue of the cluster and the channel command that moves
    /// `back` to node memory as one linked chain in one submission, so each
    /// entry starts once the one before it completes, and answers the first
    /// Status of the reply frames that stands apart from zero; zero regions
    /// on a side post zero entries there.
    pub(crate) fn chain(
        &mut self,
        writes: &[Region],
        frames: &[Frame],
        back: &[Region],
    ) -> Result<i32> {
        let Some(group) = self.group.as_ref() else {
            bail!(NotConnected, "npu{} runs zero PE groups", self.chip)
        };
        let list = |regions: &[Region]| -> Vec<u8> {
            let parts =
                regions.iter().flat_map(|region| region.parts(CHANNEL_PART));
            parts.flat_map(Region::encode).collect()
        };
        let (sent, received) = (list(writes), list(back));
        let channel = types::Fd(self.channels[0].as_raw_fd());
        let moving = |operation: Operation, list: &[u8]| {
            let count = (list.len() / CHANNEL_DESCRIPTOR) as u64;
            let body = Operation::body(count, list.as_ptr() as u64);
            opcode::UringCmd16::new(channel, operation as u32)
                .cmd(body)
                .build()
        };
        let mut buffers = vec![vec![0_u8; REPLY_LIMIT]; frames.len()];
        let mut entries = Vec::new();
        if !sent.is_empty() {
            entries.push(moving(Operation::NodeToCard, &sent));
        }
        let fd = types::Fd(group.as_raw_fd());
        for (frame, buffer) in frames.iter().zip(&mut buffers) {
            buffer[..frame.bytes.len()].copy_from_slice(&frame.bytes);
            let at = buffer.as_mut_ptr() as u64;
            let descriptor = frame.descriptor(at, buffer.len());
            entries
                .push(opcode::UringCmd16::new(fd, 0).cmd(descriptor).build());
        }
        if !received.is_empty() {
            entries.push(moving(Operation::CardToNode, &received));
        }
        let count = entries.len();
        for (k, entry) in entries.into_iter().enumerate() {
            let flags = match k + 1 < count {
                true => Flags::IO_LINK,
                false => Flags::empty(),
            };
            let entry = entry.flags(flags).user_data(k as u64);
            // SAFETY: the descriptor lists, every region and every reply
            // buffer stay in place up to the completion entries this call
            // waits for.
            unsafe { self.ring.submission().push(&entry) }
                .map_err(|_| Error::from_raw_os_error(EBUSY))?;
        }
        self.reap(count)?;
        // the first entry that fails cancels the entries linked past it
        let mut failed: Option<(u64, i32)> = None;
        for _ in 0..count {
            let Some(completion) = self.ring.completion().next() else {
                bail!(
                    Interrupted,
                    "a chain of npu{} completes empty",
                    self.chip
                )
            };
            let (k, result) = (completion.user_data(), completion.result());
            if result < 0 && failed.is_none_or(|(first, _)| k < first) {
                failed = Some((k, result));
            }
        }
        if let Some((_, result)) = failed {
            return Err(Error::from_raw_os_error(-result));
        }
        let mut status = 0;
        for (frame, buffer) in frames.iter().zip(&buffers) {
            let [copy, task] = Frame::ticks(buffer);
            self.ticks = [self.ticks[0] + copy, self.ticks[1] + task];
            let answer = frame.reply(buffer)?;
            if status == 0 {
                status = answer;
            }
        }
        Ok(status)
    }

    /// Runs one channel command of `operation` over `regions` on the first
    /// local channel device, in channel descriptors of up to 16,777,215
    /// bytes, and waits for its completion entry; zero regions run zero
    /// commands.
    fn transfer(
        &mut self,
        operation: Operation,
        regions: &[Region],
    ) -> Result<()> {
        let parts =
            regions.iter().flat_map(|region| region.parts(CHANNEL_PART));
        let list: Vec<u8> = parts.flat_map(Region::encode).collect();
        if list.is_empty() {
            return Ok(());
        }
        let count = (list.len() / CHANNEL_DESCRIPTOR) as u64;
        let body = Operation::body(count, list.as_ptr() as u64);
        let fd = types::Fd(self.channels[0].as_raw_fd());
        let entry = opcode::UringCmd16::new(fd, operation as u32)
            .cmd(body)
            .build()
            .user_data(operation as u64);
        // SAFETY: the descriptor list and every region stay in place up to
        // the completion entry this call waits for.
        self.complete(&entry)
    }

    /// Submits the entries the ring holds and polls its completion queue
    /// until `want` completion entries stand, entering the ring again each
    /// time it flags completion work for this thread, as the PE queue and
    /// the channels post their completions through the work of the
    /// submitting thread; the thread keeps its processor for the few
    /// microseconds a command takes, where a sleep and its wake take more.
    fn reap(&mut self, want: usize) -> Result<()> {
        self.ring.submit().map_err(self::os)?;
        while self.ring.completion().len() < want {
            if self.ring.submission().taskrun() {
                self.ring.submit().map_err(self::os)?;
            }
            ::core::hint::spin_loop();
        }
        Ok(())
    }

    /// Submits `entry` and waits for its completion entry, whose negative
    /// result answers its error.
    fn complete(&mut self, entry: &::io_uring::squeue::Entry) -> Result<()> {
        // SAFETY: the caller keeps every buffer the entry names in place up
        // to its completion entry.
        unsafe { self.ring.submission().push(entry) }
            .map_err(|_| Error::from_raw_os_error(EBUSY))?;
        self.reap(1)?;
        let Some(completion) = self.ring.completion().next() else {
            bail!(Interrupted, "a command of npu{} completes empty", self.chip)
        };
        if completion.result() < 0 {
            return Err(Error::from_raw_os_error(-completion.result()));
        }
        Ok(())
    }

    /// Answers the frequency limit of the PEs, after setting it to `limit`
    /// where one stands.
    fn frequency(&self, limit: Option<u32>) -> Result<u32> {
        match limit {
            Some(limit) => {
                self.manage(Command::SetFrequencyLimit, &[limit])?;
                Ok(limit)
            }
            None => {
                let reply = self.manage(Command::GetFrequencyLimit, &[])?;
                let Some(&limit) = reply.first() else {
                    bail!(InvalidData, "the frequency limit answers empty")
                };
                Ok(limit)
            }
        }
    }

    /// Places the resident image in the local memory of each PE of `mask`:
    /// the boot layout of the firmware release, the secure windows, the
    /// release of the clocks and the resets of the cores under the release
    /// frequency, the group words and the image of each PE.
    fn boot(&mut self, mask: u8) -> Result<()> {
        let window = PeWindow::open(self.chip)?;
        self.record_layout()?;
        self::atu::prepare(self, mask, VIRTUAL_ID)?;
        let mut reserved = [0_u32; 8];
        let mut request = [0_u8; 16];
        let flags = u32::from(mask) | BOOT_PREPARE;
        request[..4].copy_from_slice(&flags.to_le_bytes());
        request[4..8].copy_from_slice(&RESERVED_BYTES.to_le_bytes());
        let list = reserved.as_mut_ptr() as u64;
        request[8..].copy_from_slice(&list.to_le_bytes());
        let operating = self.frequency(None)?;
        self.frequency(Some(PE_RELEASE_FREQUENCY))?;
        let fd = self.channels[0].as_raw_fd();
        let prepared = self::control(
            fd,
            CHANNEL_REQUEST_BOOT,
            request.len(),
            request.as_mut_ptr().cast(),
        );
        self.frequency(Some(operating))?;
        if prepared? != RESERVED_BYTES as c_int {
            bail!(InvalidData, "the boot request answers past its spare list")
        }
        let controls = self::sfr::group_controls(self, mask, &reserved)?;
        let image = self::resident::image()?;
        for pe in (0..8_u8).filter(|pe| mask & (1 << pe) != 0) {
            let controls = controls[usize::from(pe)].unwrap_or_default();
            let bound = self::resident::bind_image(
                &image, self.chip, pe, VIRTUAL_ID, 1, mask, &controls,
            )?;
            let mut request = [0_u8; 16];
            let flags = (1_u32 << pe) | BOOT_STAGE;
            request[..4].copy_from_slice(&flags.to_le_bytes());
            request[4..8].copy_from_slice(&(bound.len() as u32).to_le_bytes());
            let at = bound.as_ptr() as u64;
            request[8..].copy_from_slice(&at.to_le_bytes());
            let data = request.as_mut_ptr().cast();
            let staged =
                self::control(fd, CHANNEL_REQUEST_BOOT, request.len(), data)?;
            if staged as usize != bound.len() {
                bail!(InvalidData, "the image of PE {pe} stages {staged} bytes")
            }
            window.place_image(self, pe, &bound)?;
        }
        Ok(())
    }

    /// Writes the boot layout of the firmware release of the card into its
    /// `boot_layout` record.
    fn record_layout(&self) -> Result<()> {
        let reply = self.manage(Command::IdentifyFirmwareRelease, &[])?;
        let release: Vec<u8> =
            reply.iter().flat_map(|word| word.to_le_bytes()).collect();
        let layout = BOOT_LAYOUTS.iter().find(|layout| {
            let known = layout.split_whitespace().next();
            let known = known.and_then(|word| word.strip_prefix("release="));
            known.is_some_and(|known| release.starts_with(known.as_bytes()))
        });
        let Some(layout) = layout else {
            bail!(
                Unsupported,
                "npu{} runs a release of zero layouts",
                self.chip
            )
        };
        let record = format!(
            "/sys/class/{CLASS_MANAGEMENT}/rngd!npu{}mgmt/boot_layout",
            self.chip
        );
        fs::write(record, format!("{layout}\n"))?;
        Ok(())
    }

    /// Opens the node of the PE group of `mask`, opens the secure run gate of
    /// its PEs and posts the Initialize frame of the cluster.
    fn start(&mut self, mask: u8) -> Result<()> {
        let peer = mask == PEER_MASK;
        let node = if peer { Node::Peer } else { Node::Group };
        let group = node.open(self.chip)?;
        let capabilities =
            self::control(group.as_raw_fd(), 0, 0, ptr::null_mut())?;
        if capabilities & GROUP_FRAMES == 0 {
            bail!(
                Unsupported,
                "the PE group of npu{} takes zero frames",
                self.chip
            )
        }
        self::atu::set_run(self, mask, true)?;
        let pe = mask.trailing_zeros();
        let initialize = Frame::initialize(
            self.chip,
            pe,
            VIRTUAL_ID,
            INITIALIZE_TICKS,
            INITIALIZE_CACHE,
        )?;
        let started = if peer {
            self.peer = Some(group);
            self.request_peer(&[], &initialize)
        } else {
            self.group = Some(group);
            self.request(&initialize)
        };
        match started {
            Ok(0) => Ok(()),
            Ok(status) => bail!(Other, "{}", self.report(pe as u8, status)),
            Err(error) => bail!(Other, "{error}: {}", self.report(pe as u8, 0)),
        }
    }

    /// Answers the boot report of PE `pe` beside the Status `status`.
    fn report(&self, pe: u8, status: i32) -> alloc::string::String {
        let queue = VIRTUAL_ID * 8 + u32::from(pe);
        let report = PeWindow::open(self.chip)
            .and_then(|window| window.boot_report(pe, queue));
        match report {
            Ok(report) => format!("status {status}: {report}"),
            Err(error) => format!("status {status}: {error}"),
        }
    }
}

/// Sends the control request `number` of `size` bytes at `data` to the node
/// `fd` and answers its result.
fn control(
    fd: c_int,
    number: u32,
    size: usize,
    data: *mut c_void,
) -> Result<c_int> {
    let size = (size as u32) << CONTROL_SIZE_SHIFT;
    let request = c_ulong::from(MANAGEMENT_CONTROL | size | number);
    // SAFETY: `data` spans the `size` bytes the request encodes.
    let result = unsafe { ::libc::ioctl(fd, request, data) };
    if result < 0 {
        return Err(Error::last_os_error());
    }
    Ok(result)
}

/// Answers the error of a failed call of the ring.
fn os(error: ::std::io::Error) -> Error {
    Error::from_raw_os_error(error.raw_os_error().unwrap_or(EIO))
}
