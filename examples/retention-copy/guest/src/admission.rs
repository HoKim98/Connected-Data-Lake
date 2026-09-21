use std::{
    alloc::{Layout, alloc_zeroed, dealloc},
    collections::BinaryHeap,
    env, fs, io,
    mem::MaybeUninit,
    path::PathBuf,
    time::Instant,
};
use wasm_direct_core::{
    buf::{Buf, BufDyn},
    epipe::{EPipeBuf, EPipeBufQueue},
};
type E = Box<dyn std::error::Error + Send + Sync>;
fn bad(s: impl ToString) -> io::Error {
    io::Error::other(s.to_string())
}
struct Region {
    ptr: *mut u8,
    layout: Layout,
}
impl Region {
    fn new() -> Result<Self, E> {
        let layout = Layout::from_size_align(2 * 1024 * 1024, 65536)?;
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err(bad("region allocation").into());
        }
        Ok(Self { ptr, layout })
    }
}
impl Drop for Region {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr, self.layout) }
    }
}
enum Data {
    Shared(EPipeBuf),
    Owned(Box<[u8]>),
}
struct View {
    parent: usize,
    offset: usize,
    len: usize,
    data: Data,
    expected: u64,
    sort_key: usize,
}
impl View {
    fn bytes(&self) -> &[u8] {
        match &self.data {
            Data::Shared(b) => {
                &b.as_slice()[self.offset..self.offset + self.len]
            }
            Data::Owned(b) => b,
        }
    }
}
fn checksum(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf29ce484222325u64, |h, &x| {
        (h ^ x as u64).wrapping_mul(0x100000001b3)
    })
}
struct Queue {
    views: Vec<View>,
    owned: usize,
    peak: usize,
    copied: usize,
    groups: usize,
    candidates: BinaryHeap<std::cmp::Reverse<(usize, usize, usize)>>,
}
impl Queue {
    fn consume(&mut self) -> Result<(), E> {
        let mut expected_order: Vec<_> = self
            .views
            .iter()
            .map(|v| (v.sort_key, v.len, v.parent))
            .collect();
        expected_order.sort_unstable();
        self.views.sort_by(|a, b| {
            a.bytes()
                .cmp(b.bytes())
                .then_with(|| a.parent.cmp(&b.parent))
        });
        for (v, expected) in self.views.iter().zip(expected_order) {
            if (v.sort_key, v.len, v.parent) != expected {
                return Err(bad("batch sort order").into());
            }
        }
        for v in &self.views {
            if checksum(v.bytes()) != v.expected {
                return Err(bad("checksum or lifetime corruption").into());
            }
        }
        self.views.clear();
        self.candidates.clear();
        self.owned = 0;
        Ok(())
    }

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
        for (&i, b) in indices.iter().zip(copies) {
            self.views[i].data = Data::Owned(b);
            self.views[i].offset = 0;
        }
        Ok(true)
    }

    fn reclaim(&mut self, reserve: usize) -> Result<bool, E> {
        let Some(std::cmp::Reverse((cost, start, end))) =
            self.candidates.peek().copied()
        else {
            return Ok(false);
        };
        if cost > reserve.saturating_sub(self.owned) {
            return Ok(false);
        }
        self.candidates.pop();
        let indices: Vec<_> = (start..end).collect();
        if self.move_indices(&indices, reserve)? {
            self.groups += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}
pub fn run() -> Result<(), E> {
    let out = PathBuf::from(env::var("RETENTION_OUTPUT")?);
    fs::create_dir(&out)?;
    let result = execute(&out);
    if let Err(e) = &result {
        fs::write(out.join("failure.txt"), e.to_string())?
    }
    result
}
fn execute(out: &std::path::Path) -> Result<(), E> {
    let policy = env::var("RETENTION_POLICY")?;
    let batch: usize = env::var("RETENTION_BATCH")?.parse()?;
    let profile = env::var("RETENTION_PROFILE")?;
    let frames: usize = env::var("RETENTION_FRAMES")
        .unwrap_or("1024".into())
        .parse()?;
    let fanout = 2usize;
    let reserve: usize = env::var("RETENTION_RESERVE")?.parse()?;
    if !["zero", "eager", "smallest", "group", "headroom"]
        .contains(&policy.as_str())
        || ![8, 16, 32, 64].contains(&batch)
        || !["ascending", "descending", "alternating", "shuffled"]
            .contains(&profile.as_str())
        || frames % batch != 0
    {
        return Err(bad("protocol input").into());
    }
    let region = Region::new()?;
    // Region precedes the pool and all derived references in destruction order.
    let mut pool: EPipeBufQueue = unsafe {
        EPipeBufQueue::create_in(
            region.ptr.cast::<MaybeUninit<u8>>(),
            region.layout.size(),
            65536,
            16,
        )
    }
    .map_err(bad)?;
    // Observe the allocator's actual capacity, then return every probe
    // reference.
    let mut probes = Vec::new();
    while let Ok(b) = pool.try_alloc() {
        probes.push(b)
    }
    let capacity = probes.len();
    drop(probes);
    let widths: Vec<usize> = (0..batch)
        .map(|i| match profile.as_str() {
            "ascending" => {
                if i < batch / 2 {
                    1024
                } else {
                    8192
                }
            }
            "descending" => {
                if i < batch / 2 {
                    8192
                } else {
                    1024
                }
            }
            "alternating" => {
                if i % 2 == 0 {
                    1024
                } else {
                    8192
                }
            }
            _ => {
                if (i * 17 + 11) % batch < batch / 2 {
                    1024
                } else {
                    8192
                }
            }
        })
        .collect();
    let mut prefix_costs: Vec<_> =
        widths[..batch - 1].iter().map(|w| 1024 + w).collect();
    prefix_costs.sort_unstable();
    let exact_reserve: usize = prefix_costs
        .into_iter()
        .take(batch.saturating_sub(capacity))
        .sum();
    let mut queue = Queue {
        views: Vec::new(),
        owned: 0,
        peak: 0,
        copied: 0,
        groups: 0,
        candidates: BinaryHeap::new(),
    };
    let oracle: [Vec<[u64; 2]>; 2] = [1024, 8192].map(|width| {
        (0..251)
            .map(|id| {
                [0, 1].map(|branch| {
                    let len = if branch == 0 { 1024 } else { width };
                    let bytes: Vec<u8> = (0..len)
                        .map(|j| {
                            ((id + (branch * width + j) / 1024) % 251) as u8
                        })
                        .collect();
                    checksum(&bytes)
                })
            })
            .collect::<Vec<_>>()
    });
    let mut produced = 0usize;
    let mut consumed = 0usize;
    let mut waits = 0usize;
    let mut outcome = "complete";
    let start = Instant::now();
    'stream: for id in 0..frames {
        let width = widths[id % batch];
        let mut buffer = loop {
            match pool.try_alloc() {
                Ok(b) => break b,
                Err(_) => {
                    waits += 1;
                    if policy == "group" && queue.reclaim(reserve)? {
                        continue;
                    }
                    if policy == "smallest" {
                        let choice = queue
                            .views
                            .iter()
                            .enumerate()
                            .filter(|(_, v)| matches!(v.data, Data::Shared(_)))
                            .min_by_key(|(_, v)| v.len)
                            .map(|(i, _)| i);
                        if let Some(i) = choice {
                            if queue.move_indices(&[i], reserve)? {
                                continue;
                            }
                        }
                    }
                    // The only consumer requires a complete batch. No runnable
                    // actor can release a reference.
                    outcome = "blocked";
                    break 'stream;
                }
            }
        };
        for block_index in 0..64 {
            let block = [((id + block_index) % 251) as u8; 1024];
            buffer.extend_from_slice(&block).map_err(bad)?;
        }
        let buffer = buffer.freeze();
        for branch in 0..fanout {
            let shared =
                buffer.try_clone().ok_or_else(|| bad("reference clone"))?;
            queue.views.push(View {
                parent: id,
                offset: branch * width,
                len: if branch == 0 { 1024 } else { width },
                data: Data::Shared(shared),
                expected: oracle[usize::from(width == 8192)][id % 251][branch],
                sort_key: (id + branch * width / 1024) % 251,
            });
        }
        drop(buffer);
        if policy == "group" {
            let end = queue.views.len();
            let cost =
                queue.views[end - fanout..end].iter().map(|v| v.len).sum();
            queue
                .candidates
                .push(std::cmp::Reverse((cost, end - fanout, end)));
        }
        if policy == "eager"
            || policy == "headroom" && id % batch >= capacity - 1
        {
            let len = queue.views.len();
            if !queue.move_indices(
                &(len - fanout..len).collect::<Vec<_>>(),
                reserve,
            )? {
                outcome = "copy-budget-exhausted";
                break;
            }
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
    let text = format!(
        "policy,batch,profile,fanout,source_slots,source_region_bytes,copy_reserve_bytes,frames_requested,frames_produced,frames_consumed,elapsed_ns,copied_bytes,peak_copy_bytes,reclaimed_groups,allocation_failures,outcome,exact_reserve_bytes\n{policy},{batch},{profile},{fanout},{capacity},{},{reserve},{frames},{produced},{consumed},{elapsed},{},{},{},{waits},{outcome},{exact_reserve}\n",
        region.layout.size(),
        queue.copied,
        queue.peak,
        queue.groups
    );
    fs::write(out.join("result.csv"), text)?;
    drop(queue);
    drop(pool);
    drop(region);
    Ok(())
}
