//! The batch-stream measurement and the retained-view stream every view
//! measurement shares.

use std::{
    alloc::{Layout, alloc_zeroed, dealloc},
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap},
    fs, io,
    mem::MaybeUninit,
    path::Path,
    str::FromStr,
    time::Instant,
};

use wasm_direct_core::{
    buf::{Buf, BufDyn},
    epipe::{EPipeBuf, EPipeBufQueue},
};

use crate::consts::experiment::{
    BATCHES, BLOCK, BLOCKS, COPY_RESERVE, FANOUT, PATTERN, POLICIES,
    QUEUE_SLOTS, REGION_BYTES, SLOT_BYTES, VIEW_WIDTHS,
};

/// Error of one measurement.
pub(crate) type E = Box<dyn std::error::Error + Send + Sync>;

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

/// Runs one measurement into the new directory the request's `output` names
/// and keeps its failure there as `failure.txt`.
pub(crate) fn measure(
    label: &str,
    execute: fn(&Path, &Request) -> Result<(), E>,
) -> ::wasm_direct_core::result::Result<()> {
    let run = || -> Result<(), E> {
        let request = Request::read()?;
        let out = Path::new(request.get("output")?);
        fs::create_dir(out)?;
        let result = execute(out, &request);
        if let Err(error) = &result {
            fs::write(out.join("failure.txt"), error.to_string())?;
        }
        result
    };
    run().map_err(|error| {
        ::wasm_direct_core::error::Error::InvalidData(format_args!(
            "{label}: {error}; the result directory keeps the failure"
        ))
    })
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
    /// Checksum the view's bytes carry.
    expected: u64,
    /// Rank of the view's first byte.
    sort_key: usize,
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
    /// Sorts the batch, consumes every view's checksum and releases the batch.
    fn consume(&mut self) -> Result<(), E> {
        let mut expected_order: Vec<_> = self
            .views
            .iter()
            .map(|view| (view.sort_key, view.len, view.parent))
            .collect();
        expected_order.sort_unstable();
        self.views.sort_by(|a, b| {
            a.bytes()
                .cmp(b.bytes())
                .then_with(|| a.parent.cmp(&b.parent))
        });
        for (view, expected) in self.views.iter().zip(expected_order) {
            if (view.sort_key, view.len, view.parent) != expected {
                return Err(bad("batch sort order").into());
            }
        }
        if self
            .views
            .iter()
            .any(|view| checksum(view.bytes()) != view.expected)
        {
            return Err(bad("checksum or lifetime corruption").into());
        }
        self.views.clear();
        self.candidates.clear();
        self.owned = 0;
        Ok(())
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
/// inputs. Expected checksums and the pool precede the timing.
pub(crate) fn stream(
    policy: &str,
    batch: usize,
    frames: usize,
    reserve: usize,
    width: impl Fn(usize) -> usize,
) -> Result<Stream, E> {
    let region = Region::new()?;
    let (mut pool, capacity) = region.pool()?;
    let oracle = VIEW_WIDTHS.map(|width| {
        (0..PATTERN)
            .map(|id| {
                ::core::array::from_fn::<_, FANOUT, _>(|branch| {
                    let len = if branch == 0 { BLOCK } else { width };
                    let bytes: Vec<u8> = (0..len)
                        .map(|j| pattern(id + (branch * width + j) / BLOCK))
                        .collect();
                    checksum(&bytes)
                })
            })
            .collect::<Vec<_>>()
    });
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
            if policy == "group" && queue.reclaim(reserve)?
                || policy == "smallest" && queue.reclaim_smallest(reserve)?
            {
                continue;
            }
            // The only consumer requires a complete batch. No runnable actor
            // can release a reference.
            outcome = "blocked";
            break 'stream;
        };
        for block_index in 0..BLOCKS {
            let block = [pattern(id + block_index); BLOCK];
            buffer.extend_from_slice(&block).map_err(bad)?;
        }
        let buffer = buffer.freeze();
        let expected = oracle[usize::from(width != BLOCK)][id % PATTERN];
        for (branch, expected) in expected.into_iter().enumerate() {
            let shared =
                buffer.try_clone().ok_or_else(|| bad("reference clone"))?;
            queue.views.push(View {
                parent: id,
                offset: branch * width,
                len: if branch == 0 { BLOCK } else { width },
                data: Data::Shared(shared),
                expected,
                sort_key: (id + branch * width / BLOCK) % PATTERN,
            });
        }
        drop(buffer);
        let end = queue.views.len();
        if policy == "group" {
            let cost = queue.views[end - FANOUT..end]
                .iter()
                .map(|view| view.len)
                .sum();
            queue.candidates.push(Reverse((cost, end - FANOUT, end)));
        }
        if (policy == "eager"
            || policy == "headroom" && id % batch >= capacity - 1)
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
            queue.consume()?;
            consumed += batch;
        }
    }
    let elapsed = start.elapsed().as_nanos();
    if outcome == "complete"
        && (produced != frames || consumed != frames || !queue.views.is_empty())
    {
        return Err(bad("completion mismatch").into());
    }
    if queue.peak > reserve {
        return Err(bad("copy reserve exceeded").into());
    }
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

/// Measures one batch stream with a uniform second view and writes
/// `result.csv`.
pub(crate) fn execute(out: &Path, request: &Request) -> Result<(), E> {
    let policy = request.get("policy")?;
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
    fs::write(
        out.join("result.csv"),
        format!(
            "policy,batch,second_view_bytes,fanout,source_slots,\
             source_region_bytes,copy_reserve_bytes,frames_requested,\
             frames_produced,frames_consumed,elapsed_ns,copied_bytes,\
             peak_copy_bytes,reclaimed_groups,allocation_failures,outcome\n\
             {policy},{batch},{width},{FANOUT},{capacity},{region},\
             {COPY_RESERVE},{frames},{produced},{consumed},{elapsed},{copied},\
             {peak},{groups},{waits},{outcome}\n",
        ),
    )?;
    Ok(())
}
