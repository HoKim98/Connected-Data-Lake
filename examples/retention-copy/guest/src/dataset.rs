use std::{
    alloc::{Layout, alloc_zeroed, dealloc},
    cmp::Reverse,
    collections::BinaryHeap,
    env,
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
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
const ROW: usize = 26;
const ROWS: usize = 2500;
struct Region {
    ptr: *mut u8,
    layout: Layout,
}
impl Region {
    fn new() -> Result<Self, E> {
        let layout = Layout::from_size_align(2097152, 65536)?;
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err(bad("source allocation").into());
        }
        Ok(Self { ptr, layout })
    }
}
impl Drop for Region {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr, self.layout) }
    }
}
enum Column {
    Shared(EPipeBuf, usize),
    Owned(Box<[u8]>),
}
impl Column {
    fn bytes<'a>(&'a self, source_row: usize, index: usize) -> &'a [u8] {
        match self {
            Self::Shared(b, offset) => &b.as_slice()
                [source_row * ROW + offset..source_row * ROW + offset + 8],
            Self::Owned(b) => &b[index * 8..index * 8 + 8],
        }
    }
}
struct Block {
    rows: Vec<u16>,
    columns: [Column; 3],
}
impl Block {
    fn tuple(&self, index: usize) -> (u64, i64, u64) {
        let row = self.rows[index] as usize;
        (
            u64::from_le_bytes(
                self.columns[0].bytes(row, index).try_into().unwrap(),
            ),
            i64::from_le_bytes(
                self.columns[1].bytes(row, index).try_into().unwrap(),
            ),
            u64::from_le_bytes(
                self.columns[2].bytes(row, index).try_into().unwrap(),
            ),
        )
    }

    fn materialize(&mut self) -> [Box<[u8]>; 3] {
        std::array::from_fn(|column| {
            let mut out = Vec::with_capacity(self.rows.len() * 8);
            for (index, &row) in self.rows.iter().enumerate() {
                out.extend_from_slice(
                    self.columns[column].bytes(row as usize, index),
                );
            }
            out.into_boxed_slice()
        })
    }
}
struct Queue {
    blocks: Vec<Block>,
    heap: BinaryHeap<Reverse<(usize, usize)>>,
    owned: usize,
    peak: usize,
    copied: usize,
    selected: usize,
}
impl Queue {
    fn copy(&mut self, index: usize, reserve: usize) -> Result<bool, E> {
        let cost = self.blocks[index].rows.len() * 24;
        if cost > reserve.saturating_sub(self.owned) {
            return Ok(false);
        }
        let copies = self.blocks[index].materialize();
        self.owned += cost;
        self.peak = self.peak.max(self.owned);
        self.copied += cost;
        self.blocks[index].columns = copies.map(Column::Owned);
        Ok(true)
    }

    fn reclaim(&mut self, reserve: usize) -> Result<bool, E> {
        let Some(Reverse((cost, index))) = self.heap.peek().copied() else {
            return Ok(false);
        };
        if cost > reserve.saturating_sub(self.owned) {
            return Ok(false);
        }
        self.heap.pop();
        self.copy(index, reserve)
    }

    fn consume(&mut self, out: &mut impl Write) -> Result<(), E> {
        let mut order: Vec<_> = self
            .blocks
            .iter()
            .enumerate()
            .flat_map(|(block, b)| {
                (0..b.rows.len()).map(move |row| (block, row))
            })
            .collect();
        order.sort_unstable_by_key(|&(block, row)| {
            self.blocks[block].tuple(row)
        });
        for (block, row) in order {
            let (key, price, id) = self.blocks[block].tuple(row);
            writeln!(out, "{key},{price},{id}")?;
            self.selected += 1;
        }
        self.blocks.clear();
        self.heap.clear();
        self.owned = 0;
        Ok(())
    }
}
fn price(row: &[u8]) -> i64 {
    i64::from_le_bytes(row[18..26].try_into().unwrap())
}
fn select(bytes: &[u8], minimum: i64) -> Result<Vec<u16>, E> {
    let mut selected = Vec::new();
    for (i, row) in bytes.chunks_exact(ROW).enumerate() {
        if row[0] != 0 || row[9] != 1 {
            return Err(bad("left relation format").into());
        }
        if price(row) >= minimum {
            selected.push(i as u16);
        }
    }
    Ok(selected)
}
fn bounds(
    path: &PathBuf,
    minimum: i64,
    batch: usize,
    slots: usize,
) -> Result<(usize, usize, usize), E> {
    let mut r = BufReader::new(File::open(path)?);
    let total = r.get_ref().metadata()?.len() as usize;
    if total % ROW != 0 {
        return Err(bad("input row alignment").into());
    }
    let frames = total.div_ceil(ROWS * ROW);
    let mut buffer = [0u8; ROWS * ROW];
    let mut sizes = Vec::new();
    for frame in 0..frames {
        let len = (total - frame * ROWS * ROW).min(ROWS * ROW);
        r.read_exact(&mut buffer[..len])?;
        sizes.push(select(&buffer[..len], minimum)?.len() * 24);
    }
    let mut peak = 0;
    let mut copied = 0;
    for chunk in sizes.chunks(batch) {
        let mut prefix = chunk[..chunk.len() - 1].to_vec();
        prefix.sort_unstable();
        let c: usize =
            prefix.iter().take(chunk.len().saturating_sub(slots)).sum();
        peak = peak.max(c);
        copied += c;
    }
    Ok((frames, peak, copied))
}
pub fn run() -> Result<(), E> {
    let root = PathBuf::from(env::var("RETENTION_OUTPUT")?);
    fs::create_dir(&root)?;
    let result = execute(&root);
    if let Err(e) = &result {
        fs::write(root.join("failure.txt"), e.to_string())?;
    }
    result
}
fn execute(root: &std::path::Path) -> Result<(), E> {
    let input = PathBuf::from(env::var("RETENTION_INPUT")?);
    let policy = env::var("RETENTION_POLICY")?;
    let batch: usize = env::var("RETENTION_BATCH")?.parse()?;
    let minimum: i64 = env::var("RETENTION_MINIMUM")?.parse()?;
    let mode = env::var("RETENTION_RESERVE_MODE")?;
    if !["zero", "eager", "group", "headroom"].contains(&policy.as_str())
        || ![32, 64].contains(&batch)
        || !["exact", "ample"].contains(&mode.as_str())
    {
        return Err(bad("dataset protocol").into());
    }
    let region = Region::new()?;
    let mut pool = unsafe {
        EPipeBufQueue::create_in(
            region.ptr.cast::<MaybeUninit<u8>>(),
            region.layout.size(),
            65536,
            16,
        )
    }
    .map_err(bad)?;
    let mut probes = Vec::new();
    while let Ok(b) = pool.try_alloc() {
        probes.push(b)
    }
    let capacity = probes.len();
    drop(probes);
    let (frames, bound, copy_bound) = bounds(&input, minimum, batch, capacity)?;
    let reserve = if mode == "exact" {
        bound
    } else {
        8 * 1024 * 1024
    };
    let mut reader = BufReader::with_capacity(65536, File::open(&input)?);
    let input_bytes = reader.get_ref().metadata()?.len() as usize;
    let mut writer =
        BufWriter::with_capacity(65536, File::create(root.join("rows.csv"))?);
    let mut scratch = [0u8; ROWS * ROW];
    let mut queue = Queue {
        blocks: Vec::new(),
        heap: BinaryHeap::new(),
        owned: 0,
        peak: 0,
        copied: 0,
        selected: 0,
    };
    let mut produced = 0;
    let mut consumed = 0;
    let mut retained = 0;
    let mut outcome = "complete";
    let start = Instant::now();
    'stream: for frame in 0..frames {
        let mut buffer = loop {
            match pool.try_alloc() {
                Ok(b) => break b,
                Err(_) => {
                    if policy == "group" && queue.reclaim(reserve)? {
                        continue;
                    }
                    outcome = "blocked";
                    break 'stream;
                }
            }
        };
        let len = (input_bytes - frame * ROWS * ROW).min(ROWS * ROW);
        reader.read_exact(&mut scratch[..len])?;
        buffer.extend_from_slice(&scratch[..len]).map_err(bad)?;
        let rows = select(&scratch[..len], minimum)?;
        let buffer = buffer.freeze();
        if !rows.is_empty() {
            let key = buffer.try_clone().ok_or_else(|| bad("key reference"))?;
            let price =
                buffer.try_clone().ok_or_else(|| bad("price reference"))?;
            let id = buffer
                .try_clone()
                .ok_or_else(|| bad("identity reference"))?;
            let cost = rows.len() * 24;
            let index = queue.blocks.len();
            queue.blocks.push(Block {
                rows,
                columns: [
                    Column::Shared(key, 10),
                    Column::Shared(price, 18),
                    Column::Shared(id, 1),
                ],
            });
            drop(buffer);
            if policy == "group" {
                queue.heap.push(Reverse((cost, index)));
            }
            if policy == "eager"
                || policy == "headroom" && retained >= capacity - 1
            {
                if !queue.copy(index, reserve)? {
                    outcome = "copy-budget-exhausted";
                    break;
                }
            } else {
                retained += 1;
            }
        } else {
            drop(buffer);
        }
        produced += 1;
        if produced % batch == 0 || produced == frames {
            queue.consume(&mut writer)?;
            consumed = produced;
            retained = 0;
        }
    }
    writer.flush()?;
    let elapsed = start.elapsed().as_nanos();
    if outcome == "complete" && consumed != frames {
        return Err(bad("incomplete consumption").into());
    }
    if queue.peak > reserve {
        return Err(bad("copy reserve exceeded").into());
    }
    let result = format!(
        "policy,batch,minimum,mode,slots,source_bytes,reserve_bytes,frames,produced,consumed,elapsed_ns,copied_bytes,peak_copy_bytes,selected_rows,outcome,exact_reserve,exact_copy_bytes,input_bytes\n{policy},{batch},{minimum},{mode},{capacity},{},{reserve},{frames},{produced},{consumed},{elapsed},{},{},{},{outcome},{bound},{copy_bound},{input_bytes}\n",
        region.layout.size(),
        queue.copied,
        queue.peak,
        queue.selected
    );
    fs::write(root.join("result.csv"), result)?;
    drop(queue);
    drop(pool);
    drop(region);
    Ok(())
}
