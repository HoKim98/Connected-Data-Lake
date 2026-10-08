//! The relational dataset measurement: actual TPC-H rows filtered, projected
//! to three retained columns, sorted per batch and written out.

use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Write},
    path::Path,
    time::Instant,
};

use wasm_direct_core::{
    buf::{Buf, BufDyn},
    epipe::EPipeBuf,
};

use crate::{
    consts::{
        dataset::{
            AMPLE_RESERVE, BATCHES, COLUMN, COPY_PER_ROW, IO_BUFFER, MODES,
            POLICIES, ROW, ROWS,
        },
        experiment::REGION_BYTES,
    },
    experiment::{E, Region, Request, bad},
};

/// Bytes one projected column reads.
enum Column {
    /// A shared reference into a pool slot and the column's offset in a row.
    Shared(EPipeBuf, usize),
    /// A private copy of the selected rows' values.
    Owned(Box<[u8]>),
}

impl Column {
    /// The value of selected row `index`, source row `source_row`.
    fn bytes(&self, source_row: usize, index: usize) -> &[u8] {
        let (bytes, start) = match self {
            Self::Shared(buffer, offset) => {
                (buffer.as_slice(), source_row * ROW + offset)
            }
            Self::Owned(bytes) => (&bytes[..], index * COLUMN),
        };
        &bytes[start..start + COLUMN]
    }

    /// The value of selected row `index`, source row `source_row`, as eight
    /// little-endian bytes.
    fn value(&self, source_row: usize, index: usize) -> [u8; COLUMN] {
        let mut value = [0; COLUMN];
        value.copy_from_slice(self.bytes(source_row, index));
        value
    }
}

/// The selected rows of one source block and their three columns.
struct Block {
    /// Source rows the filter selected.
    rows: Vec<u16>,
    /// Order key, price and row identity.
    columns: [Column; 3],
}

impl Block {
    /// Order key, price and row identity of selected row `index`.
    fn tuple(&self, index: usize) -> (u64, i64, u64) {
        let row = usize::from(self.rows[index]);
        let [key, price, id] =
            [0, 1, 2].map(|column| self.columns[column].value(row, index));
        (
            u64::from_le_bytes(key),
            i64::from_le_bytes(price),
            u64::from_le_bytes(id),
        )
    }

    /// Copies every column's selected values.
    fn materialize(&self) -> [Box<[u8]>; 3] {
        ::core::array::from_fn(|column| {
            let mut out = Vec::with_capacity(self.rows.len() * COLUMN);
            for (index, &row) in self.rows.iter().enumerate() {
                out.extend_from_slice(
                    self.columns[column].bytes(usize::from(row), index),
                );
            }
            out.into_boxed_slice()
        })
    }
}

/// The blocks of the open batch and the copies they own.
#[derive(Default)]
struct Queue {
    /// Blocks of the open batch.
    blocks: Vec<Block>,
    /// Blocks by copy cost: cost, block index.
    heap: BinaryHeap<Reverse<(usize, usize)>>,
    /// Copied bytes the open batch owns.
    owned: usize,
    /// Most copied bytes any batch owned.
    peak: usize,
    /// Copied bytes of the whole stream.
    copied: usize,
    /// Rows the consumer wrote.
    selected: usize,
}

impl Queue {
    /// Copies block `index` when the reserve holds its bytes.
    fn copy(&mut self, index: usize, reserve: usize) -> bool {
        let cost = self.blocks[index].rows.len() * COPY_PER_ROW;
        if cost > reserve.saturating_sub(self.owned) {
            return false;
        }
        let copies = self.blocks[index].materialize();
        self.owned += cost;
        self.peak = self.peak.max(self.owned);
        self.copied += cost;
        self.blocks[index].columns = copies.map(Column::Owned);
        true
    }

    /// Copies the cheapest block when the reserve holds it.
    fn reclaim(&mut self, reserve: usize) -> bool {
        let Some(Reverse((cost, index))) = self.heap.peek().copied() else {
            return false;
        };
        if cost > reserve.saturating_sub(self.owned) {
            return false;
        }
        self.heap.pop();
        self.copy(index, reserve)
    }

    /// Sorts the batch's rows, writes them and releases the batch.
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

/// Selects the rows of one source block whose price reaches `minimum`.
fn select(bytes: &[u8], minimum: i64) -> Result<Vec<u16>, E> {
    let mut selected = Vec::new();
    for (i, row) in bytes.as_chunks::<ROW>().0.iter().enumerate() {
        if row[0] != 0 || row[9] != 1 {
            return Err(bad("left relation format").into());
        }
        let mut price = [0; COLUMN];
        price.copy_from_slice(&row[18..ROW]);
        if i64::from_le_bytes(price) >= minimum {
            selected.push(u16::try_from(i)?);
        }
    }
    Ok(selected)
}

/// Bytes of the input file.
fn input_len(file: &File) -> Result<usize, E> {
    Ok(usize::try_from(file.metadata()?.len())?)
}

/// Scans the input and answers its source blocks, the exact copy reserve of
/// `slots` pool slots and the copied bytes that reserve leads to.
fn bounds(
    path: &Path,
    minimum: i64,
    batch: usize,
    slots: usize,
) -> Result<(usize, usize, usize), E> {
    let mut reader = BufReader::new(File::open(path)?);
    let total = input_len(reader.get_ref())?;
    if !total.is_multiple_of(ROW) {
        return Err(bad("input row alignment").into());
    }
    let frames = total.div_ceil(ROWS * ROW);
    let mut buffer = [0; ROWS * ROW];
    let mut sizes = Vec::new();
    for frame in 0..frames {
        let len = (total - frame * ROWS * ROW).min(ROWS * ROW);
        reader.read_exact(&mut buffer[..len])?;
        sizes.push(select(&buffer[..len], minimum)?.len() * COPY_PER_ROW);
    }
    let mut peak = 0;
    let mut copied = 0;
    for chunk in sizes.chunks(batch) {
        let mut prefix = chunk[..chunk.len() - 1].to_vec();
        prefix.sort_unstable();
        let cost: usize =
            prefix.iter().take(chunk.len().saturating_sub(slots)).sum();
        peak = peak.max(cost);
        copied += cost;
    }
    Ok((frames, peak, copied))
}

/// Measures one pass over the left relation and writes `rows.csv` and
/// `result.csv`.
pub(crate) fn execute(root: &Path, request: &Request) -> Result<(), E> {
    let input = Path::new(request.get("input")?);
    let policy = request.get("policy")?;
    let batch: usize = request.parse("batch")?;
    let minimum: i64 = request.parse("minimum")?;
    let mode = request.get("mode")?;
    if !POLICIES.contains(&policy)
        || !BATCHES.contains(&batch)
        || !MODES.contains(&mode)
    {
        return Err(bad("dataset protocol").into());
    }
    let region = Region::new()?;
    let (mut pool, capacity) = region.pool()?;
    let (frames, bound, copy_bound) = bounds(input, minimum, batch, capacity)?;
    let reserve = if mode == "exact" {
        bound
    } else {
        AMPLE_RESERVE
    };
    let mut reader = BufReader::with_capacity(IO_BUFFER, File::open(input)?);
    let input_bytes = input_len(reader.get_ref())?;
    let mut writer = BufWriter::with_capacity(
        IO_BUFFER,
        File::create(root.join("rows.csv"))?,
    );
    let mut scratch = [0; ROWS * ROW];
    let mut queue = Queue::default();
    let mut produced = 0;
    let mut consumed = 0;
    let mut retained = 0;
    let mut outcome = "complete";
    let start = Instant::now();
    'stream: for frame in 0..frames {
        let mut buffer = loop {
            if let Ok(buffer) = pool.try_alloc() {
                break buffer;
            }
            if policy == "group" && queue.reclaim(reserve) {
                continue;
            }
            outcome = "blocked";
            break 'stream;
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
            let cost = rows.len() * COPY_PER_ROW;
            let index = queue.blocks.len();
            queue.blocks.push(Block {
                rows,
                columns: [
                    Column::Shared(key, 10),
                    Column::Shared(price, 18),
                    Column::Shared(id, 1),
                ],
            });
            if policy == "group" {
                queue.heap.push(Reverse((cost, index)));
            }
            if policy == "eager"
                || policy == "headroom" && retained >= capacity - 1
            {
                if !queue.copy(index, reserve) {
                    outcome = "copy-budget-exhausted";
                    break;
                }
            } else {
                retained += 1;
            }
        }
        drop(buffer);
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
    let Queue {
        copied,
        peak,
        selected,
        ..
    } = queue;
    fs::write(
        root.join("result.csv"),
        format!(
            "policy,batch,minimum,mode,slots,source_bytes,reserve_bytes,\
             frames,produced,consumed,elapsed_ns,copied_bytes,\
             peak_copy_bytes,selected_rows,outcome,exact_reserve,\
             exact_copy_bytes,input_bytes\n\
             {policy},{batch},{minimum},{mode},{capacity},{REGION_BYTES},\
             {reserve},{frames},{produced},{consumed},{elapsed},{copied},\
             {peak},{selected},{outcome},{bound},{copy_bound},{input_bytes}\n",
        ),
    )?;
    Ok(())
}
