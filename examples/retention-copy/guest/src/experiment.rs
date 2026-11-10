//! The batch-stream measurement and the retained-view stream every view
//! measurement shares.

use std::{
    alloc::{Layout, alloc_zeroed, dealloc},
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap},
    fmt,
    hint::black_box,
    io,
    mem::MaybeUninit,
    str::FromStr,
    time::Instant,
};

use wasm_direct_core::{
    buf::{Buf, BufDyn},
    epipe::{EPipeBuf, EPipeBufQueue},
};
use wasm_direct_fs::Filesystem;

use crate::consts::experiment::{
    BATCHES, BLOCK, BLOCKS, COPY_RESERVE, FANOUT, PATTERN, POLICIES,
    QUEUE_SLOTS, REGION_BYTES, SLOT_BYTES, VIEW_WIDTHS,
};

/// Error of one measurement.
pub(crate) type E = Box<dyn std::error::Error + Send + Sync>;

/// The files one measurement writes into its result directory: each leaf
/// name and its bytes.
pub(crate) type Files = Vec<(&'static str, Vec<u8>)>;

/// Wraps a message into an I/O error.
pub(crate) fn bad(message: impl ToString) -> io::Error {
    io::Error::other(message.to_string())
}

/// The settings the runner writes on standard input, one `name=value` line
/// each.
pub(crate) struct Request(BTreeMap<String, String>);

impl Request {
    /// Reads the request from standard input.
    fn read() -> Result<Self, E> {
        let text = io::read_to_string(io::stdin())?;
        Ok(Self(
            text.lines()
                .filter_map(|line| line.split_once('='))
                .map(|(name, value)| (name.into(), value.into()))
                .collect(),
        ))
    }

    /// The value of the setting `name`.
    pub(crate) fn get(&self, name: &str) -> Result<&str, E> {
        match self.0.get(name) {
            Some(value) => Ok(value),
            None => {
                Err(bad(format_args!("the request names no {name}")).into())
            }
        }
    }

    /// The value of the setting `name`, parsed.
    pub(crate) fn parse<T>(&self, name: &str) -> Result<T, E>
    where
        T: FromStr,
        T::Err: Into<E>,
    {
        self.get(name)?.parse().map_err(Into::into)
    }
}

/// Runs one measurement over the file the request's `input` names, when it
/// names one, inside the wasm-direct-fs root its `root` names, and writes the
/// files the measurement answers into the directory its `output` names; a
/// failure lands there as `failure.txt`.
pub(crate) async fn measure(
    label: &str,
    execute: fn(&Request, &[u8]) -> Result<Files, E>,
) -> ::wasm_direct_core::result::Result<()> {
    run(execute).await.map_err(|error| {
        ::wasm_direct_core::error::Error::InvalidData(format_args!(
            "{label}: {error}; the result directory keeps the failure"
        ))
    })
}

/// Reads the request and the input, runs `execute` and writes its files.
async fn run(
    execute: fn(&Request, &[u8]) -> Result<Files, E>,
) -> Result<(), E> {
    let request = Request::read()?;
    let fs = Filesystem::new(String::from(request.get("root")?).leak());
    let out = request.get("output")?;
    let input = match request.get("input") {
        Ok(name) => fs.read(name).await?,
        Err(_) => Vec::new(),
    };
    match execute(&request, &input) {
        Ok(files) => {
            for (leaf, bytes) in files {
                fs.write(&format!("{out}/{leaf}"), &bytes).await?;
            }
            Ok(())
        }
        Err(error) => {
            fs.write(
                &format!("{out}/failure.txt"),
                error.to_string().as_bytes(),
            )
            .await?;
            Err(error)
        }
    }
}

/// Byte `n` of the input pattern.
#[allow(
    clippy::as_conversions,
    reason = "a residue below the pattern period fits one byte"
)]
pub(crate) const fn pattern(n: usize) -> u8 {
    (n % PATTERN) as u8
}

/// The zeroed, slot-aligned source region of one pool.
pub(crate) struct Region {
    /// Start of the region.
    ptr: *mut u8,
    /// Size and alignment of the region.
    layout: Layout,
}

impl Region {
    /// Allocates the zeroed source region.
    pub(crate) fn new() -> Result<Self, E> {
        let layout = Layout::from_size_align(REGION_BYTES, SLOT_BYTES)?;
        // SAFETY: `layout` has a nonzero size.
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err(bad("region allocation").into());
        }
        Ok(Self { ptr, layout })
    }

    /// Carves the ePipe buffer pool out of the region and answers it with its
    /// actual slot capacity.
    ///
    /// The region outlives the pool and every reference derived from it:
    /// callers declare the region first, so it drops last.
    pub(crate) fn pool(&self) -> Result<(EPipeBufQueue, usize), E> {
        // SAFETY: the region spans `layout.size()` writable bytes and
        // outlives the pool.
        let mut pool = unsafe {
            EPipeBufQueue::create_in(
                self.ptr.cast::<MaybeUninit<u8>>(),
                self.layout.size(),
                SLOT_BYTES,
                QUEUE_SLOTS,
            )
        }
        .map_err(bad)?;
        // Observe the allocator's actual capacity, then return every probe
        // reference.
        let mut probes = Vec::new();
        while let Ok(buffer) = pool.try_alloc() {
            probes.push(buffer);
        }
        let capacity = probes.len();
        drop(probes);
        Ok((pool, capacity))
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from `alloc_zeroed` with this same `layout`.
        unsafe { dealloc(self.ptr, self.layout) }
    }
}

/// Bytes a retained view reads.
enum Data {
    /// A shared reference into a pool slot.
    Shared(EPipeBuf),
    /// A private copy.
    Owned(Box<[u8]>),
}

/// One view a consumer sorts.
struct View {
    /// Input the view comes from.
    parent: usize,
    /// Offset of the view inside its input.
    offset: usize,
    /// Bytes of the view.
    len: usize,
    /// Bytes the view reads.
    data: Data,
}

impl View {
    /// The bytes of the view.
    fn bytes(&self) -> &[u8] {
        match &self.data {
            Data::Shared(buffer) => {
                &buffer.as_slice()[self.offset..self.offset + self.len]
            }
            Data::Owned(bytes) => bytes,
        }
    }
}

/// Folds the bytes into their FNV-1a checksum.
fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |sum, &byte| {
        (sum ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// The views of the open batch and the copies they own.
#[derive(Default)]
struct Queue {
    /// Views of the open batch.
    views: Vec<View>,
    /// Copied bytes the open batch owns.
    owned: usize,
    /// Most copied bytes any batch owned.
    peak: usize,
    /// Copied bytes of the whole stream.
    copied: usize,
    /// Reference groups copied on allocation pressure.
    groups: usize,
    /// Reference groups by copy cost: cost, first view, end view.
    candidates: BinaryHeap<Reverse<(usize, usize, usize)>>,
}

impl Queue {
    /// Sorts the batch, folds every view's checksum and releases the batch.
    fn consume(&mut self) {
        self.views.sort_by(|a, b| {
            a.bytes()
                .cmp(b.bytes())
                .then_with(|| a.parent.cmp(&b.parent))
        });
        for view in &self.views {
            black_box(checksum(view.bytes()));
        }
        self.views.clear();
        self.candidates.clear();
        self.owned = 0;
    }

    /// Copies the views at `indices` when the reserve holds their bytes.
    fn move_indices(
        &mut self,
        indices: &[usize],
        reserve: usize,
    ) -> Result<bool, E> {
        let cost: usize = indices.iter().map(|&i| self.views[i].len).sum();
        if self
            .owned
            .checked_add(cost)
            .ok_or_else(|| bad("copy overflow"))?
            > reserve
        {
            return Ok(false);
        }
        // Allocate every replacement before dropping any original reference.
        let copies: Vec<_> = indices
            .iter()
            .map(|&i| self.views[i].bytes().to_vec().into_boxed_slice())
            .collect();
        self.owned += cost;
        self.peak = self.peak.max(self.owned);
        self.copied += cost;
        for (&i, bytes) in indices.iter().zip(copies) {
            self.views[i].data = Data::Owned(bytes);
            self.views[i].offset = 0;
        }
        Ok(true)
    }

    /// Copies the cheapest reference group when the reserve holds it.
    fn reclaim(&mut self, reserve: usize) -> Result<bool, E> {
        let Some(Reverse((cost, start, end))) = self.candidates.peek().copied()
        else {
            return Ok(false);
        };
        if cost > reserve.saturating_sub(self.owned) {
            return Ok(false);
        }
        self.candidates.pop();
        let indices: Vec<_> = (start..end).collect();
        let moved = self.move_indices(&indices, reserve)?;
        self.groups += usize::from(moved);
        Ok(moved)
    }

    /// Copies the smallest shared view when the reserve holds it.
    fn reclaim_smallest(&mut self, reserve: usize) -> Result<bool, E> {
        let choice = self
            .views
            .iter()
            .enumerate()
            .filter(|(_, view)| matches!(view.data, Data::Shared(_)))
            .min_by_key(|(_, view)| view.len)
            .map(|(i, _)| i);
        match choice {
            Some(i) => self.move_indices(&[i], reserve),
            None => Ok(false),
        }
    }
}

/// Counters of one measured stream.
pub(crate) struct Stream {
    /// Slots the pool actually holds.
    pub(crate) capacity: usize,
    /// Copied bytes of the whole stream.
    pub(crate) copied: usize,
    /// Inputs the consumer released.
    pub(crate) consumed: usize,
    /// Nanoseconds from the first input to the end state.
    pub(crate) elapsed: u128,
    /// Reference groups copied on allocation pressure.
    pub(crate) groups: usize,
    /// End state: `complete`, `blocked` or `copy-budget-exhausted`.
    pub(crate) outcome: &'static str,
    /// Most copied bytes any batch owned.
    pub(crate) peak: usize,
    /// Inputs the producer finished.
    pub(crate) produced: usize,
    /// Bytes of the source region.
    pub(crate) region: usize,
    /// Allocation failures the producer met.
    pub(crate) waits: usize,
}

/// Streams `frames` inputs through a fresh pool under `policy`.
///
/// Input `id` retains a first view of one block and a second view of
/// `width(id)` bytes, and the consumer sorts every complete batch of `batch`
/// inputs. The pool precedes the timing.
pub(crate) fn stream(
    policy: Policy,
    batch: usize,
    frames: usize,
    reserve: usize,
    width: impl Fn(usize) -> usize,
) -> Result<Stream, E> {
    let region = Region::new()?;
    let (mut pool, capacity) = region.pool()?;
    let mut queue = Queue::default();
    let mut produced = 0;
    let mut consumed = 0;
    let mut waits = 0;
    let mut outcome = "complete";
    let start = Instant::now();
    'stream: for id in 0..frames {
        let width = width(id);
        let mut buffer = loop {
            if let Ok(buffer) = pool.try_alloc() {
                break buffer;
            }
            waits += 1;
            if policy == Policy::Group && queue.reclaim(reserve)?
                || policy == Policy::Smallest
                    && queue.reclaim_smallest(reserve)?
            {
                continue;
            }
            // The sole consumer requires a complete batch, and every reference
            // stays held until that batch completes.
            outcome = "blocked";
            break 'stream;
        };
        for block_index in 0..BLOCKS {
            let block = [pattern(id + block_index); BLOCK];
            buffer.extend_from_slice(&block).map_err(bad)?;
        }
        let buffer = buffer.freeze();
        for branch in 0..FANOUT {
            let shared =
                buffer.try_clone().ok_or_else(|| bad("reference clone"))?;
            queue.views.push(View {
                parent: id,
                offset: branch * width,
                len: if branch == 0 { BLOCK } else { width },
                data: Data::Shared(shared),
            });
        }
        drop(buffer);
        let end = queue.views.len();
        if policy == Policy::Group {
            let cost = queue.views[end - FANOUT..end]
                .iter()
                .map(|view| view.len)
                .sum();
            queue.candidates.push(Reverse((cost, end - FANOUT, end)));
        }
        if (policy == Policy::Eager
            || policy == Policy::Headroom && id % batch >= capacity - 1)
            && !queue.move_indices(
                &(end - FANOUT..end).collect::<Vec<_>>(),
                reserve,
            )?
        {
            outcome = "copy-budget-exhausted";
            break;
        }
        produced += 1;
        if produced % batch == 0 {
            queue.consume();
            consumed += batch;
        }
    }
    let elapsed = start.elapsed().as_nanos();
    Ok(Stream {
        capacity,
        copied: queue.copied,
        consumed,
        elapsed,
        groups: queue.groups,
        outcome,
        peak: queue.peak,
        produced,
        region: REGION_BYTES,
        waits,
    })
}

/// Measures one batch stream with a uniform second view and answers
/// `result.csv`.
pub(crate) fn execute(request: &Request, _input: &[u8]) -> Result<Files, E> {
    let policy = Policy::of(request.get("policy")?)
        .ok_or_else(|| bad("protocol input"))?;
    let batch: usize = request.parse("batch")?;
    let width: usize = request.parse("view")?;
    let frames: usize = request.parse("frames")?;
    if !POLICIES.contains(&policy)
        || !BATCHES.contains(&batch)
        || !VIEW_WIDTHS.contains(&width)
        || !frames.is_multiple_of(batch)
    {
        return Err(bad("protocol input").into());
    }
    let Stream {
        capacity,
        copied,
        consumed,
        elapsed,
        groups,
        outcome,
        peak,
        produced,
        region,
        waits,
    } = stream(policy, batch, frames, COPY_RESERVE, |_| width)?;
    Ok(vec![(
        "result.csv",
        format!(
            "policy,batch,second_view_bytes,fanout,source_slots,\
             source_region_bytes,copy_reserve_bytes,frames_requested,\
             frames_produced,frames_consumed,elapsed_ns,copied_bytes,\
             peak_copy_bytes,reclaimed_groups,allocation_failures,outcome\n\
             {policy},{batch},{width},{FANOUT},{capacity},{region},\
             {COPY_RESERVE},{frames},{produced},{consumed},{elapsed},{copied},\
             {peak},{groups},{waits},{outcome}\n",
        )
        .into_bytes(),
    )])
}

/// A copying policy of the view measurements.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Policy {
    Zero,
    Eager,
    Smallest,
    Group,
    Headroom,
}

impl Policy {
    /// The policy `text` names.
    pub(crate) fn of(text: &str) -> Option<Self> {
        match text {
            "zero" => Some(Self::Zero),
            "eager" => Some(Self::Eager),
            "smallest" => Some(Self::Smallest),
            "group" => Some(Self::Group),
            "headroom" => Some(Self::Headroom),
            _ => None,
        }
    }

    /// The text of the policy.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Zero => "zero",
            Self::Eager => "eager",
            Self::Smallest => "smallest",
            Self::Group => "group",
            Self::Headroom => "headroom",
        }
    }
}

impl fmt::Display for Policy {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name().fmt(f)
    }
}

/// An order of small and large second views across one batch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Profile {
    Ascending,
    Descending,
    Alternating,
    Shuffled,
}

impl Profile {
    /// The profile `text` names.
    pub(crate) fn of(text: &str) -> Option<Self> {
        match text {
            "ascending" => Some(Self::Ascending),
            "descending" => Some(Self::Descending),
            "alternating" => Some(Self::Alternating),
            "shuffled" => Some(Self::Shuffled),
            _ => None,
        }
    }

    /// The text of the profile.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Ascending => "ascending",
            Self::Descending => "descending",
            Self::Alternating => "alternating",
            Self::Shuffled => "shuffled",
        }
    }
}

impl fmt::Display for Profile {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name().fmt(f)
    }
}
