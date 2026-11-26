//! The text of one call of the Grouped General Matrix Multiply row on the
//! transfer engines, the DPE and the vector unit, in the composition of the
//! official expert products, shaped by the descriptor of the call.
//!
//! The text runs the steps of the row in order:
//!
//! 1. take: the matrix of the group each route slot names moves into a block of
//!    the text, and so does the bias row of that group, through the take
//!    descriptors of the Gather row, the route their indices;
//! 2. columns: one identity product on the DPE writes every taken matrix along
//!    its columns;
//! 3. products: the weight-stationary walk of each token and route slot, the
//!    token row by the columns of the taken matrix of the slot, FP32 Commit;
//! 4. combine: the product rows a slice of the lead PE, the bias row of each
//!    slot added by the alternating run, the sum times the route weight of the
//!    slot on Mul0 from the register file, and for the Combined form the slots
//!    of each token summed in slot order by alternating runs, a token a slice.
//!
//! The taken matrices, their columns and the product rows live in blocks of
//! the text for the life of the call; the input, the group weights, the
//! route, the route weights and the group bias stay in place.

use ::alloc::vec;

use ::polytime_core::Result;

use crate::{
    arch::rngd::{
        dpe::{Output, Shape},
        tuc::Form,
        vector::{self, Fp, Main, Module, Pair, Route, Unit},
    },
    consts::{
        BF16_ONE, CELLS_DMA, SLICE_STRIDE, SLICES_PE, TAKE_EXTENT,
        TAKE_INDICES, VECTOR_CHUNK, VECTOR_PAIR_CHUNKS, VECTOR_SRAM,
    },
};

use super::{
    Code, Role, Schedule,
    product::{Matrix, Place, Stationary, Walk},
    take::{Take, dense, shape},
    vector::{OUT, REGIONS, fragment},
};

/// One grouped product: the tokens T, the depth K, the groups G, the
/// columns N and the route slots P, the bytes of each route index, whether
/// the route weights and the group bias stand, and whether the output holds
/// a row a route slot; the guest address of the input, the group weights,
/// the route, the route weights, the output and the group bias in
/// invocation words 0 to 5 past the words of the call.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Grouped {
    tokens: u64,
    depth: u64,
    groups: u64,
    columns: u64,
    slots: u64,
    index: u64,
    weights: bool,
    bias: bool,
    per_slot: bool,
}

impl Grouped {
    /// Answers the grouped product of the records `[input, group weights,
    /// route, route weights, output, group bias]` under the Output Form word
    /// `form` over `memory`, with the element count of each record: BF16
    /// input and group weights, 32-bit or 64-bit integer routes each naming a
    /// group, FP32 route weights and group bias where they stand and an FP32
    /// output, dense, K and N in 16s up to 1024, a token and slot a slice;
    /// nothing for every other call.
    pub(crate) fn read(
        memory: &[u8],
        records: [&[u64]; 6],
        form: u64,
    ) -> Option<(Self, [u64; 6])> {
        let [x, w, route, weighting, y, bias] = records;
        let stands = |it: &[u64]| it[15] != Role::Absent.word();
        if form > 1 || ![x, w, route, y].iter().all(|it| stands(it)) {
            return None;
        }
        let index = match Code::of(route[1])? {
            Code::I32 => 4,
            Code::I64 => 8,
            _ => return None,
        };
        let plain = [x[1], w[1], y[1]]
            == [Code::Bf16.word(), Code::Bf16.word(), Code::F32.word()];
        let ([tokens, depth], [groups, kd, columns]) =
            (self::axes(x)?, self::axes(w)?);
        let [rt, slots] = self::axes(route)?;
        let per_slot = form == 1;
        let out = match per_slot {
            true => self::axes::<3>(y)? == [tokens, slots, columns],
            false => self::axes::<2>(y)? == [tokens, columns],
        };
        if !plain || !out || kd != depth || rt != tokens {
            return None;
        }
        let side = |it: &[u64], extents: [u64; 2]| {
            !stands(it)
                || (it[1] == Code::F32.word()
                    && self::axes(it) == Some(extents))
        };
        if !side(weighting, [tokens, slots]) || !side(bias, [groups, columns]) {
            return None;
        }
        let rows = tokens * slots;
        let cps = Shape::of(columns)?.channels();
        let size = 4 * columns.next_multiple_of(8 * VECTOR_CHUNK);
        let reach = Shape::of(depth).is_some()
            && (1..=SLICES_PE).contains(&rows)
            && (rows * depth).div_ceil(cps * CELLS_DMA as u64) <= SLICES_PE
            && groups <= TAKE_EXTENT
            && rows <= TAKE_INDICES
            && REGIONS + (slots + 2).max(4) * size <= VECTOR_SRAM
            && (columns / 8).div_ceil(VECTOR_CHUNK) <= VECTOR_PAIR_CHUNKS;
        if !reach {
            return None;
        }
        for k in 0..rows {
            let at = usize::try_from(route[0] + k * index).ok()?;
            let bytes = memory.get(at..at + index as usize)?;
            let mut word = [0_u8; 8];
            word[..bytes.len()].copy_from_slice(bytes);
            let value = match index {
                4 => i64::from(i32::from_le_bytes(word[..4].try_into().ok()?)),
                _ => i64::from_le_bytes(word),
            };
            if !(0..groups as i64).contains(&value) {
                return None;
            }
        }
        let count = |it: &[u64], width: u64| match stands(it) {
            true => dense(memory, it, width),
            false => Some(0),
        };
        let counts = [
            count(x, 2)?,
            count(w, 2)?,
            count(route, index)?,
            count(weighting, 4)?,
            count(y, 4)?,
            count(bias, 4)?,
        ];
        let grouped = Self {
            tokens,
            depth,
            groups,
            columns,
            slots,
            index,
            weights: stands(weighting),
            bias: stands(bias),
            per_slot,
        };
        Some((grouped, counts))
    }

    /// Answers the bytes of each route index and whether the route weights
    /// and the group bias stand.
    pub(crate) const fn sides(&self) -> (u64, bool, bool) {
        (self.index, self.weights, self.bias)
    }
}

/// Answers the `N` extents of the operand words `record` of rank `N`.
fn axes<const N: usize>(record: &[u64]) -> Option<[u64; N]> {
    self::shape(record)?.try_into().ok()
}

impl Schedule<'_> {
    /// Writes the four steps of `grouped`, the guest address of its input in
    /// invocation word `words`, of its group weights, its route, its route
    /// weights, its output and its group bias in the five words past it.
    pub(super) fn grouped(
        &mut self,
        words: usize,
        grouped: &Grouped,
    ) -> Result<()> {
        let [x, w, route, _, y, bias] = ::core::array::from_fn(|k| words + k);
        let g = *grouped;
        let (k, n, p) = (g.depth, g.columns, g.slots);
        let rows = g.tokens * p;
        let pes = CELLS_DMA;
        let block = |at: usize, pitch: u64| Matrix {
            at: Place::Block(at),
            pitch,
        };
        // the matrix and the bias row of the group of each route slot
        let taken = self.block(&vec![0; (rows * 2 * k * n) as usize]);
        let matrices = Take::rows(g.index, rows, g.groups, 2 * k * n);
        let word = |k: usize| Place::Word(k, 0);
        let sides = [word(w), word(route)];
        self.taken(words, sides, Place::Block(taken), &matrices);
        let biases = g.bias.then(|| {
            let at = self.block(&vec![0; (rows * 4 * n) as usize]);
            let take = Take::rows(g.index, rows, g.groups, 4 * n);
            let sides = [word(bias), word(route)];
            self.taken(words, sides, Place::Block(at), &take);
            at
        });
        // the columns of every taken matrix: X = I of N, W = the taken rows
        // as channel rows of N, Y = the columns, N rows of rows · K
        let mut identity = vec![0_u8; (2 * n * n) as usize];
        for row in 0..n as usize {
            let at = row * 2 * n as usize + 2 * row;
            identity[at..at + 2].copy_from_slice(&BF16_ONE.to_le_bytes());
        }
        let identity = self.block(&identity);
        let along = self.block(&vec![0; (n * 2 * rows * k) as usize]);
        let walk = Stationary {
            x: block(identity, 2 * n),
            w: block(taken, 2 * n),
            y: block(along, 2 * rows * k),
            rows: n,
            channels: rows * k,
            depth: n,
            output: Output::Bf16,
            fan: None,
        };
        self.stationary(words, &walk, pes)?;
        // the product of each token and slot, straight into the output
        // where no step follows it
        let direct = !g.weights && !g.bias && (g.per_slot || p == 1);
        let products =
            (!direct).then(|| self.block(&vec![0; (rows * 4 * n) as usize]));
        for r in 0..rows {
            let target = match products {
                Some(at) => block(at + (r * 4 * n) as usize, 4 * n),
                None => Matrix {
                    at: Place::Word(y, r * 4 * n),
                    pitch: 4 * n,
                },
            };
            let walk = Stationary {
                x: Matrix {
                    at: Place::Word(x, r / p * 2 * k),
                    pitch: 2 * k,
                },
                w: block(along + (r * 2 * k) as usize, 2 * rows * k),
                y: target,
                rows: 1,
                channels: n,
                depth: k,
                output: Output::F32,
                fan: None,
            };
            self.stationary(words, &walk, pes)?;
        }
        if let Some(products) = products {
            self.combine(words, g, products, biases);
        }
        Ok(())
    }

    /// Writes the combine of the product rows of `g` at the block
    /// `products`: the rows a slice, the bias rows of the block `biases`
    /// added, each row times its route weight, then the rows into the
    /// output, or for the Combined form the slots of each token summed in
    /// slot order, a token a slice, and those rows into the output.
    fn combine(
        &mut self,
        words: usize,
        g: Grouped,
        products: usize,
        biases: Option<usize>,
    ) {
        let [weights, y] = [words + 3, words + 4];
        let (t, n, p) = (g.tokens, g.columns, g.slots);
        let rows = t * p;
        let flits = n / 8;
        let chunks = flits.div_ceil(VECTOR_CHUNK);
        let size = 4 * n.next_multiple_of(8 * VECTOR_CHUNK);
        let region = |k: u64| REGIONS + k * size;
        let f = fragment(4 * n);
        let axes = |lines: u64, from: u64, to: u64| {
            vec![(1, f, f), (4 * n / f, f, f), (lines, from, to)]
        };
        self.prelude();
        let mut walks = vec![Walk {
            from: Place::Block(products),
            to: Place::Slice(region(0)),
            axes: axes(rows, 4 * n, SLICE_STRIDE),
        }];
        if let Some(at) = biases {
            walks.push(Walk {
                from: Place::Block(at),
                to: Place::Slice(region(1)),
                axes: axes(rows, 4 * n, SLICE_STRIDE),
            });
        }
        if g.weights {
            walks.push(Walk {
                from: Place::Word(weights, 0),
                to: Place::Slice(OUT),
                axes: vec![(1, 4, 4), (rows, 4, SLICE_STRIDE)],
            });
        }
        let tags = walks.len() as u8;
        for (tag, walk) in walks.into_iter().enumerate() {
            let walks = [Some(walk), None, None, None];
            self.walks(words, walks.into_iter(), tag as u8);
        }
        self.settle(0..tags);
        let mut at = region(0);
        if biases.is_some() {
            let sum =
                Main::pair(Pair::Add, at, region(1), region(2), chunks, 0);
            self.branch(&sum, &[]);
            at = region(2);
        }
        if g.weights {
            let mut scale = Main::new(Route::File);
            scale.fetch_cells(OUT, 1);
            self.file(&scale, 0);
            let mut product = Main::new(Route::Commit);
            product.fetch_run(at, flits);
            product.chain(&[Fp::Mul0]);
            product.mode(Fp::Mul0.at(), vector::file(Unit::Mul0.code()));
            product.per_row(0, Module::Mul0, 0, flits, 1);
            product.commit_run(region(3), flits);
            self.main(&product, Form::Vector, &[]);
            at = region(3);
        }
        let out = |schedule: &mut Self, from: u64, lines: u64| {
            let walk = Walk {
                from: Place::Slice(from),
                to: Place::Word(y, 0),
                axes: axes(lines, SLICE_STRIDE, 4 * n),
            };
            schedule.walks(
                words,
                [Some(walk), None, None, None].into_iter(),
                0,
            );
            schedule.wait(0);
        };
        if g.per_slot || p == 1 {
            out(self, at, rows);
            return;
        }
        // the slots of each token into the regions of its slice, slot s in
        // region s
        let walk = Walk {
            from: Place::Slice(at),
            to: Place::Block(products),
            axes: axes(rows, SLICE_STRIDE, 4 * n),
        };
        self.walks(words, [Some(walk), None, None, None].into_iter(), 0);
        self.wait(0);
        let walk = Walk {
            from: Place::Block(products),
            to: Place::Slice(region(0)),
            axes: vec![
                (1, f, f),
                (4 * n / f, f, f),
                (p, 4 * n, size),
                (t, p * 4 * n, SLICE_STRIDE),
            ],
        };
        self.walks(words, [Some(walk), None, None, None].into_iter(), 0);
        self.wait(0);
        let (mut sum, mut spare) = (region(p), region(p + 1));
        let first = Main::pair(Pair::Add, region(0), region(1), sum, chunks, 0);
        self.branch(&first, &[]);
        for s in 2..p {
            let (a, b) = (sum.min(region(s)), sum.max(region(s)));
            let next = Main::pair(Pair::Add, a, b, spare, chunks, 0);
            self.branch(&next, &[]);
            ::core::mem::swap(&mut sum, &mut spare);
        }
        out(self, sum, t);
    }
}
