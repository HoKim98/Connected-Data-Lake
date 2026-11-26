//! The text of one call of a function of the matrix or the math set on the
//! vector unit, in the compositions of the official row reductions and
//! element maps, shaped by the count of elements of the call.
//!
//! A slice of `n` elements spreads over a group of `G` slices of the lead
//! PE, `G` the least power of two whose regions fit slice SRAM: slice `m` of
//! the group holds elements `[m·s, (m + 1)·s)`, `s` the segment, and the
//! tail of the last segment holds the identity of the fold. The sum folds
//! each slice's 4-lane units into the register file and the group through
//! the VRU, and a route-10 Main adds the register-file value to a zero flit
//! into slice SRAM; the dot product first takes the products of the two
//! slices by the alternating run (FMA MulF), and `axpy` takes `alpha · x +
//! y` by the alternating run (Mul0 by the scalar, FMA AddF). The softmax
//! folds the largest element and the total of `exp(x − max)` into the
//! register file and divides each `exp(x − max)` by the total. A value of
//! the math set rides in the scalar word of the FMA unit over a zero flit
//! into the Exp unit, the FPU logarithm and Mul0 (the power), or the angle
//! reduction `x − 2π·q` and the FPU sine or cosine. Every answer leaves as
//! one flit into the answer cells of the call.

use ::alloc::{vec, vec::Vec};
use ::core::ops::Range;

use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::{
    arch::rngd::{
        tuc::{Command, Form, Operand},
        vector::{
            self, Fp, Fxp, Lane, Main, Module, Pair, Reduction, Route, scalar,
        },
    },
    consts::{
        CELLS_DMA, FRAGMENT_BYTES, GROUP_VALUE, GROUP_WORD_SHIFT, MAIN_BYTES,
        MAIN_SFR, PATTERN_BYTES, SET_ADD, SET_LARGER, SIGN_BIT, SLICE_STRIDE,
        SLICES_PE, TRF_SFR, VECTOR_CHUNK, VECTOR_COUNT16, VECTOR_PAIR_CHUNKS,
        VECTOR_ROWS, VECTOR_SRAM, VECTOR_TURN, VECTOR_TURNS,
    },
};

use super::{
    Access, Element, Field, Map, Schedule, Text, Vector,
    product::{Place, Walk},
};

/// The SRAM offsets of a slice: the zero flit, the answer flits, the angle
/// flits of the sine and the cosine, and the first operand region.
pub(super) const ZERO: u64 = 0x0;
pub(super) const OUT: u64 = 0x200;
const TURNS: u64 = 0x400;
const ANGLE: u64 = 0x600;
const REST: u64 = 0x800;
pub(super) const REGIONS: u64 = 0xa00;

/// The FP32 bits of negative infinity, the identity of the largest element.
pub(super) const NEG_INFINITY: u32 = 0xff80_0000;

/// The spread of a slice of elements over the slices of the lead PE.
#[derive(Copy, Clone)]
pub(super) struct Spread {
    pub(super) count: u64,
    pub(super) group: u64,
    pub(super) segment: u64,
}

impl Vector {
    /// Answers the count of elements of the call of `words` over `memory`:
    /// the count of each slice, the least of two, or zero for a value; or
    /// the trap of a slice past linear memory, or `Unsupported` for a slice
    /// off an 8-byte boundary.
    pub(crate) fn count(&self, words: &[u64], memory: &[u8]) -> Result<u64> {
        let slices = self.slices();
        let word = |k: usize| words.get(k).copied().unwrap_or(0);
        let count = slices.iter().map(|&[_, n]| word(n)).min();
        let count = count.unwrap_or(0);
        for &[at, _] in &slices {
            let at = word(at);
            let end = count.checked_mul(4).and_then(|n| at.checked_add(n));
            if end.is_none_or(|end| end > memory.len() as u64) {
                bail!(Interrupted, "the slice at {at} passes the end of memory")
            }
            if count > 0 && !at.is_multiple_of(8) {
                bail!(Unsupported, "the vector unit reads slices from 8 bytes")
            }
        }
        Ok(count)
    }

    /// Answers the regions of linear memory the call of `words` over `count`
    /// elements names: the slices the card reads and the slice it writes.
    pub(crate) fn regions(
        &self,
        words: &[u64],
        count: u64,
    ) -> Vec<(Access, u64, u64)> {
        let word = |k: usize| words.get(k).copied().unwrap_or(0);
        let bytes = 4 * count;
        match *self {
            Self::Sum { x, .. } => vec![(Access::Read, word(x[0]), bytes)],
            Self::Dot { x, y, .. } => vec![
                (Access::Read, word(x[0]), bytes),
                (Access::Read, word(y[0]), bytes),
            ],
            Self::Axpy { x, y, .. } => vec![
                (Access::Read, word(x[0]), bytes),
                (Access::Read, word(y[0]), bytes),
                (Access::Write, word(y[0]), bytes),
            ],
            Self::Softmax { to, from } => vec![
                (Access::Read, word(from[0]), bytes),
                (Access::Write, word(to[0]), bytes),
            ],
            Self::Reduce { x, .. } | Self::Largest { x } => {
                vec![(Access::Read, word(x[0]), bytes)]
            }
            Self::Map { .. } | Self::Pow { .. } => Vec::new(),
        }
    }

    /// Answers the function the call of `words` runs on the vector unit: the
    /// fold of the vector set as the sum where it adds from zero and as the
    /// largest element where it takes the larger from negative infinity,
    /// every other function as it stands; nothing for every other fold of
    /// the vector set, which runs its fallback body.
    pub(crate) fn resolve(&self, words: &[u64]) -> Option<Self> {
        let Self::Reduce {
            operation,
            start,
            x,
        } = *self
        else {
            return Some(*self);
        };
        let word = |k: usize| words.get(k).copied().unwrap_or(u64::MAX);
        let start = word(start) as u32;
        match (word(operation), start) {
            (SET_ADD, 0 | SIGN_BIT) => Some(Self::Sum {
                element: Element::F32,
                x,
            }),
            (SET_LARGER, NEG_INFINITY) => Some(Self::Largest { x }),
            _ => None,
        }
    }

    /// Answers whether the call answers a value through its answer cells.
    pub(crate) const fn answers(&self) -> bool {
        matches!(
            self,
            Self::Sum { .. }
                | Self::Dot { .. }
                | Self::Reduce { .. }
                | Self::Largest { .. }
                | Self::Map { .. }
                | Self::Pow { .. }
        )
    }

    /// Answers the slices of the function.
    fn slices(&self) -> Vec<[usize; 2]> {
        match *self {
            Self::Sum { x, .. }
            | Self::Reduce { x, .. }
            | Self::Largest { x } => vec![x],
            Self::Dot { x, y, .. } | Self::Axpy { x, y, .. } => vec![x, y],
            Self::Softmax { to, from } => vec![to, from],
            Self::Map { .. } | Self::Pow { .. } => Vec::new(),
        }
    }
}

/// Answers the text of the call of `vector` over `count` elements, its
/// answer cells in invocation word `cells`.
pub(crate) fn text(vector: &Vector, count: u64, cells: usize) -> Result<Text> {
    let mut schedule = Schedule::default();
    schedule.prelude();
    match *vector {
        Vector::Sum { element, x } => {
            let spread = self::spread(count, 1, 8)?;
            schedule.inward(cells, spread, &[x[0]], 0, true);
            schedule.fold(element, spread, REGIONS);
            schedule.outward(cells, spread.group - 1);
        }
        Vector::Reduce { x, .. } => {
            let element = Element::F32;
            let spread = self::spread(count, 1, 8)?;
            schedule.inward(cells, spread, &[x[0]], 0, true);
            schedule.fold(element, spread, REGIONS);
            schedule.outward(cells, spread.group - 1);
        }
        Vector::Largest { x } => {
            let spread = self::spread(count, 1, 8)?;
            schedule.inward(cells, spread, &[x[0]], NEG_INFINITY, true);
            let op = Reduction::FloatMax;
            schedule.folded(op, Element::F32, spread, REGIONS);
            schedule.outward(cells, spread.group - 1);
        }
        Vector::Dot { element, x, y } => {
            let spread = self::spread(count, 3, 8 * VECTOR_CHUNK)?;
            schedule.inward(cells, spread, &[x[0], y[0]], 0, true);
            let op = match element {
                Element::F32 => Pair::Mul,
                Element::I32 => Pair::MulInt,
            };
            let stride = self::stride(spread);
            let [xr, yr, pr] = [0, 1, 2].map(|k| REGIONS + k * stride);
            schedule.pairs(op, xr, yr, pr, spread, None);
            schedule.fold(element, spread, pr);
            schedule.outward(cells, spread.group - 1);
        }
        Vector::Axpy {
            element,
            alpha,
            x,
            y,
        } => {
            let spread = self::spread(count, 3, 8 * VECTOR_CHUNK)?;
            schedule.inward(cells, spread, &[x[0], y[0]], 0, false);
            let op = match element {
                Element::F32 => Pair::Axpy,
                Element::I32 => Pair::AxpyInt,
            };
            let stride = self::stride(spread);
            let [xr, yr, pr] = [0, 1, 2].map(|k| REGIONS + k * stride);
            schedule.pairs(op, yr, xr, pr, spread, Some(alpha));
            schedule.land(cells, spread, y[0], pr);
        }
        Vector::Softmax { to, from } => {
            let spread = self::spread(count, 2, 8)?;
            schedule.inward(cells, spread, &[from[0]], NEG_INFINITY, true);
            schedule.softmax(spread, Lane::F32);
            let stride = self::stride(spread);
            schedule.land(cells, spread, to[0], REGIONS + stride);
        }
        Vector::Map { map, x } => {
            schedule.zero(cells, 0);
            match map {
                Map::Exp => schedule.exp(x),
                Map::Sin => schedule.turn(x, 9),
                Map::Cos => schedule.turn(x, 10),
            }
            schedule.outward(cells, 0);
        }
        Vector::Pow { base, exponent } => {
            schedule.zero(cells, 0);
            schedule.pow(base, exponent);
            schedule.outward(cells, 0);
        }
    }
    schedule.finish()
}

/// Answers the spread of `count` elements whose `regions` regions a slice
/// fit slice SRAM, the segment a multiple of `quantum` elements: the least
/// group of slices of the lead PE, or `Unsupported` past one pass.
pub(super) fn spread(count: u64, regions: u64, quantum: u64) -> Result<Spread> {
    self::within(count, regions, quantum, SLICES_PE)
}

/// Answers the spread of `count` elements over up to `slices` slices, the
/// slices past the 64 of the lead PE dealt over the fused PEs in turn.
pub(super) fn within(
    count: u64,
    regions: u64,
    quantum: u64,
    slices: u64,
) -> Result<Spread> {
    for log in 0..=slices.ilog2() {
        let group = 1 << log;
        let segment = count.div_ceil(group).max(1).next_multiple_of(quantum);
        let spread = Spread {
            count,
            group,
            segment,
        };
        let fits = REGIONS + regions * self::stride(spread) <= VECTOR_SRAM;
        if fits && (group == 1 || count > (group - 1) * segment) {
            return Ok(spread);
        }
    }
    bail!(
        Unsupported,
        "the vector unit takes {count} elements in passes"
    )
}

/// Answers the bytes from one region of a slice to the next.
pub(super) fn stride(spread: Spread) -> u64 {
    (4 * spread.segment).next_multiple_of(256)
}

/// Answers the fragment of a run of `bytes` into or out of a slice: the run
/// itself where it holds whole 8-byte words up to 8 KiB, as the official
/// reductions move their runs, else the widest fragment that divides it.
pub(super) fn piece(bytes: u64) -> u64 {
    match bytes {
        ..=FRAGMENT_BYTES if bytes.is_multiple_of(8) => bytes,
        _ => self::fragment(bytes),
    }
}

/// Answers the widest fragment up to 8 KiB that divides `bytes`.
pub(super) fn fragment(bytes: u64) -> u64 {
    let mut fragment = FRAGMENT_BYTES;
    while !bytes.is_multiple_of(fragment) {
        fragment /= 2;
    }
    fragment
}

impl Schedule<'_> {
    /// Writes the SRAM page table and the zero Sub image every call reads.
    pub(super) fn prelude(&mut self) {
        self.pages();
        let zero = self.block(&[0; 64]);
        for piece in 0..4 {
            self.load(TRF_SFR + 64 * piece, zero, 64);
        }
    }

    /// Writes the zero flit into the SRAM of slice `slice` on tag 0 and its
    /// `Wait`.
    fn zero(&mut self, cells: usize, slice: u64) {
        let zeros = self.block(&[0; PATTERN_BYTES as usize]);
        let walk = Walk {
            from: Place::Block(zeros),
            to: Place::Slice(slice * SLICE_STRIDE + ZERO),
            axes: vec![(1, 32, 32)],
        };
        self.walks(cells, [Some(walk), None, None, None].into_iter(), 0);
        self.wait(0);
    }

    /// Writes the moves of the slices of the invocation words `words` into
    /// their regions of the group, the tail of each region `pad`, and the
    /// zero flit of the last slice where `zero`, each move on a tag of its
    /// own, then the `Wait` of each tag.
    pub(super) fn inward(
        &mut self,
        cells: usize,
        spread: Spread,
        words: &[usize],
        pad: u32,
        zero: bool,
    ) {
        self.inward_from(cells, spread, words, pad, zero, 0);
    }

    /// Writes the moves of the slices of the invocation words `words` from
    /// element `origin` on into their regions of the group dealt over the
    /// fused PEs, the tail of each region `pad`, each move on a tag of its
    /// own, then the `Wait` of each tag.
    pub(super) fn inward_at(
        &mut self,
        cells: usize,
        spread: Spread,
        words: &[usize],
        pad: u32,
        origin: u64,
    ) {
        self.inward_from(cells, spread, words, pad, false, origin);
    }

    /// Writes the moves of [`Self::inward`] from element `origin` on.
    fn inward_from(
        &mut self,
        cells: usize,
        spread: Spread,
        words: &[usize],
        pad: u32,
        zero: bool,
        origin: u64,
    ) {
        let mut tag = 0;
        let last = spread.group - 1;
        if zero {
            let zeros = self.block(&[0; PATTERN_BYTES as usize]);
            let walk = Walk {
                from: Place::Block(zeros),
                to: Place::Slice(last % SLICES_PE * SLICE_STRIDE + ZERO),
                axes: vec![(1, 32, 32)],
            };
            self.walks(cells, self::on(last, walk), tag);
            tag += 1;
        }
        let stride = self::stride(spread);
        let full = (spread.count / spread.segment).min(spread.group);
        if full < spread.group {
            // the tail of the last segment holds the identity of the fold
            let rest = 4 * (spread.count - full * spread.segment);
            let start = rest.next_multiple_of(8);
            let bytes = 4 * spread.segment - start;
            if bytes > 0 {
                let fill: Vec<u8> = (0..PATTERN_BYTES / 4)
                    .flat_map(|_| pad.to_le_bytes())
                    .collect();
                let fill = self.block(&fill);
                let f = self::fragment(bytes).min(PATTERN_BYTES);
                let to = full % SLICES_PE * SLICE_STRIDE + REGIONS + start;
                let walk = Walk {
                    from: Place::Block(fill),
                    to: Place::Slice(to),
                    axes: vec![
                        (1, f, f),
                        (bytes / f, 0, f),
                        (words.len() as u64, 0, stride),
                    ],
                };
                self.walks(cells, self::on(full, walk), tag);
                tag += 1;
            }
        }
        for (k, &word) in words.iter().enumerate() {
            let base = REGIONS + k as u64 * stride;
            for walks in self::dealt(spread, 4, word, base, true, origin) {
                self.walks(cells, walks.into_iter(), tag);
                tag += 1;
            }
        }
        self.settle(0..tag);
    }

    /// Writes the moves of the region at `base` of the group into the slice
    /// of invocation word `word`, each on a tag of its own, then the `Wait`
    /// of each tag.
    pub(super) fn land(
        &mut self,
        cells: usize,
        spread: Spread,
        word: usize,
        base: u64,
    ) {
        self.land_at(cells, spread, word, base, 0, 4);
    }

    /// Writes the moves of the regions at `base` of the group, dealt over
    /// the fused PEs, into the slice of invocation word `word` from element
    /// `origin` on, its elements `size` bytes each, each on a tag of its
    /// own, then the `Wait` of each tag.
    pub(super) fn land_at(
        &mut self,
        cells: usize,
        spread: Spread,
        word: usize,
        base: u64,
        origin: u64,
        size: u64,
    ) {
        let walks = self::dealt(spread, size, word, base, false, origin);
        let tags = walks.len() as u8;
        for (tag, walks) in walks.into_iter().enumerate() {
            self.walks(cells, walks.into_iter(), tag as u8);
        }
        self.settle(0..tags);
    }

    /// Writes one `Direct Memory Access` on `tag` of the walks `walk`
    /// answers for `rows` slices a row dealt over the fused PEs: the engine
    /// of PE `p` moves rows `[64·p, 64·p + 64)`, `walk` taking the first row
    /// and the rows of each PE.
    pub(super) fn deal(
        &mut self,
        cells: usize,
        rows: u64,
        tag: u8,
        walk: impl Fn(u64, u64) -> Walk,
    ) {
        let walks = (0..rows.div_ceil(SLICES_PE)).map(|pe| {
            let first = pe * SLICES_PE;
            Some(walk(first, (rows - first).min(SLICES_PE)))
        });
        self.walks(cells, walks, tag);
    }

    /// Writes the `Wait` of each tag of `tags`.
    pub(super) fn settle(&mut self, tags: Range<u8>) {
        for tag in tags {
            self.wait(tag);
        }
    }

    /// Writes the fold of the region at `base` of the group into register
    /// row 0 and the route-10 Main that adds it to the zero flit into the
    /// answer flit of each slice.
    fn fold(&mut self, element: Element, spread: Spread, base: u64) {
        let op = match element {
            Element::F32 => Reduction::FloatAdd,
            Element::I32 => Reduction::IntAdd,
        };
        self.folded(op, element, spread, base);
    }

    /// Writes the fold `op` of the region at `base` of the group into
    /// register row 0 and the route-10 Main that adds it to the zero flit
    /// into the answer flit of each slice.
    fn folded(
        &mut self,
        op: Reduction,
        element: Element,
        spread: Spread,
        base: u64,
    ) {
        let flits = spread.segment / 8;
        let log = spread.group.ilog2() as u8;
        let mut fold = Main::new(Route::File);
        fold.fetch_run(base, flits);
        fold.reduce(op, spread.segment / 4, 1, 0);
        fold.group(op, log);
        self.file(&fold, 0);
        let mut statistic = Main::new(Route::Commit);
        statistic.fetch_run(ZERO, 1);
        match element {
            Element::F32 => {
                statistic.chain(&[Fp::Fma]);
                statistic.mode(Fp::Fma.at(), vector::file(1));
                statistic.per_lane(0, Module::Fma, 0, 1);
            }
            Element::I32 => {
                statistic.fixed(&[Fxp::Add]);
                statistic.mode(Fxp::Add.at(), vector::file(1));
                statistic.per_lane(0, Module::FxpAdd, 0, 1);
            }
        }
        statistic.commit_run(OUT, 1);
        self.main(&statistic, Form::Vector, &[]);
    }

    /// Writes the alternating-run Mains of `op` over the regions at `first`
    /// and `second` of each slice into `target`, `scalar` the invocation
    /// word of the scalar of the unit that takes one.
    fn pairs(
        &mut self,
        op: Pair,
        first: u64,
        second: u64,
        target: u64,
        spread: Spread,
        scalar: Option<usize>,
    ) {
        let chunks = spread.segment / (8 * VECTOR_CHUNK);
        let at = match op {
            Pair::AxpyInt => Fxp::Mul.at(),
            Pair::Mul
            | Pair::MulInt
            | Pair::Axpy
            | Pair::SubThen(_)
            | Pair::Or
            | Pair::Add
            | Pair::Max
            | Pair::Min => Fp::Mul0.at(),
        };
        let mut done = 0;
        while done < chunks {
            let taken = (chunks - done).min(VECTOR_PAIR_CHUNKS);
            let skip = 32 * VECTOR_CHUNK * done;
            let main = Main::pair(
                op,
                first + skip,
                second + skip,
                target + skip,
                taken,
                0,
            );
            let words: Vec<(usize, usize)> =
                scalar.map(|word| (at + 8, word)).into_iter().collect();
            self.branch(&main, &words);
            done += taken;
        }
    }

    /// Writes the softmax of the region of each slice into the next region:
    /// the largest element into register row 0, the total of `exp(x − max)`
    /// into register row 1, and `exp(x − max) / total`.
    pub(super) fn softmax(&mut self, spread: Spread, lane: Lane) {
        let flits = spread.segment / 8;
        let log = spread.group.ilog2() as u8;
        let accesses = spread.segment / 4;
        // FP32 rows fetch whole flits, the other lanes widen on the fetch
        let fetch = |main: &mut Main| match lane {
            Lane::F32 => main.fetch_run(REGIONS, flits),
            _ => main.fetch_lane(REGIONS, flits, lane),
        };
        let mut maximum = Main::new(Route::File);
        fetch(&mut maximum);
        maximum.reduce(Reduction::FloatMax, accesses, 1, NEG_INFINITY);
        maximum.group(Reduction::FloatMax, log);
        self.file(&maximum, 0);
        let mut total = Main::new(Route::File);
        fetch(&mut total);
        total.chain(&[Fp::Fma, Fp::Exp]);
        total.mode(Fp::Fma.at(), vector::file(2));
        total.per_row(0, Module::Fma, 0, flits, 1);
        total.mode(Fp::Exp.at(), scalar(1, 0));
        total.reduce(Reduction::FloatAdd, accesses, 1, 0);
        total.group(Reduction::FloatAdd, log);
        self.file(&total, 1);
        let mut probability = Main::new(Route::Commit);
        fetch(&mut probability);
        probability.chain(&[Fp::Fma, Fp::Exp, Fp::Fpu]);
        probability.mode(Fp::Fma.at(), vector::file(2));
        probability.per_row(0, Module::Fma, 0, flits, 1);
        probability.mode(Fp::Exp.at(), scalar(1, 0));
        probability.mode(Fp::Fpu.at(), vector::file(1));
        probability.per_row(1, Module::Fpu, 32, flits, 1);
        let out = REGIONS + self::stride(spread);
        match lane {
            Lane::F32 => probability.commit_run(out, flits),
            _ => probability.commit_lane(out, flits, lane),
        }
        self.main(&probability, Form::Vector, &[]);
    }

    /// Writes the exponential of the value of invocation word `x` into the
    /// answer flit of slice 0: the zero flit plus the scalar, the Exp unit.
    fn exp(&mut self, x: usize) {
        let mut main = Main::new(Route::Commit);
        main.fetch_run(ZERO, 1);
        main.chain(&[Fp::Fma, Fp::Exp]);
        main.unit(Fp::Fma.at(), scalar(1, 0), 0);
        main.mode(Fp::Exp.at(), scalar(1, 0));
        main.commit_run(OUT, 1);
        self.main(&main, Form::Vector, &[(Fp::Fma.at() + 8, x)]);
    }

    /// Writes `base` raised to `exponent` of the values of the two
    /// invocation words into the answer flit of slice 0: the zero flit plus
    /// the base, the FPU logarithm, Mul0 by the exponent, the Exp unit.
    fn pow(&mut self, base: usize, exponent: usize) {
        let mut main = Main::new(Route::Commit);
        main.fetch_run(ZERO, 1);
        main.chain(&[Fp::Fma, Fp::Fpu, Fp::Mul0, Fp::Exp]);
        main.unit(Fp::Fma.at(), scalar(1, 0), 0);
        main.mode(Fp::Fpu.at(), scalar(8, 0));
        main.unit(Fp::Mul0.at(), scalar(1, 0), 0);
        main.mode(Fp::Exp.at(), scalar(1, 0));
        main.commit_run(OUT, 1);
        let words = [(Fp::Fma.at() + 8, base), (Fp::Mul0.at() + 8, exponent)];
        self.main(&main, Form::Vector, &words);
    }

    /// Writes the FPU function `op` (9 the sine, 10 the cosine) of the value
    /// of invocation word `x` into the answer flit of slice 0 over the angle
    /// `x − 2π·q`, `q` the whole turns of `x`: `q` as an integer, `x −
    /// q·2π_high`, `q·2π_low`, and their difference into the FPU by the
    /// alternating run.
    fn turn(&mut self, x: usize, op: u64) {
        let [high, low] = VECTOR_TURN;
        let mut turns = Main::new(Route::Commit);
        turns.fetch_run(ZERO, 1);
        turns.chain(&[Fp::Fma, Fp::Mul0]);
        turns.unit(Fp::Fma.at(), scalar(1, 0), 0);
        turns.unit(Fp::Mul0.at(), scalar(1, 0), VECTOR_TURNS);
        turns.narrow();
        turns.commit_run(TURNS, 1);
        self.main(&turns, Form::Vector, &[(Fp::Fma.at() + 8, x)]);
        let mut angle = Main::new(Route::Commit);
        angle.fetch_run(TURNS, 1);
        angle.widen();
        angle.chain(&[Fp::Mul0, Fp::Fma]);
        angle.unit(Fp::Mul0.at(), scalar(1, 0), high);
        angle.unit(Fp::Fma.at(), scalar(2, 2), 0);
        angle.commit_run(ANGLE, 1);
        self.main(&angle, Form::Vector, &[(Fp::Fma.at() + 8, x)]);
        let mut rest = Main::new(Route::Commit);
        rest.fetch_run(TURNS, 1);
        rest.widen();
        rest.chain(&[Fp::Mul0]);
        rest.unit(Fp::Mul0.at(), scalar(1, 0), low);
        rest.commit_run(REST, 1);
        self.main(&rest, Form::Vector, &[]);
        let main = Main::pair(Pair::SubThen(op), REST, ANGLE, OUT, 1, 0);
        self.branch(&main, &[]);
    }

    /// Writes a route-2 Main whose flits land in register row `row` of each
    /// slice: the Sub piece of the row, the image, the Start and its `Wait`.
    pub(super) fn file(&mut self, main: &Main, row: u64) {
        self.file_rows(main, row, 1);
    }

    /// Writes a route-2 Main whose flits land in the `rows` register rows
    /// from `row` of each slice: the Sub piece of the rows, the image, the
    /// Start and its `Wait`.
    pub(super) fn file_rows(&mut self, main: &Main, row: u64, rows: u64) {
        let mut piece = [0_u8; 64];
        piece[0x10..0x12].copy_from_slice(&(row as u16).to_le_bytes());
        piece[0x12..0x14].copy_from_slice(&(rows as u16).to_le_bytes());
        let piece = self.block(&piece);
        self.load(VECTOR_ROWS, piece, 64);
        self.main(main, Form::Statistic, &[]);
    }

    /// Writes the image of `main` into the first Main context, each scalar
    /// word at its offset taking the value of its invocation word, then the
    /// Start of `form` and its `Wait`.
    pub(super) fn main(
        &mut self,
        main: &Main,
        form: Form,
        words: &[(usize, usize)],
    ) {
        let at = self.block(&main.0);
        for &(offset, word) in words {
            let header =
                u64::from(GROUP_VALUE) | ((word as u64) << GROUP_WORD_SHIFT);
            self.relocate(header, Field::Word(at + offset, 0));
        }
        self.load(MAIN_SFR, at, MAIN_BYTES);
        self.start(form);
    }

    /// Writes an alternating-run Main: the image, its branch word set after
    /// the image, the Start of the vector unit and its `Wait`.
    pub(super) fn branch(&mut self, main: &Main, words: &[(usize, usize)]) {
        self.branch_word(main, words, VECTOR_COUNT16);
    }

    /// Writes a Main whose Branch unit word the schedule sets after the
    /// image to `branch`: the image, the branch word, the Start of the vector
    /// unit and its `Wait`.
    pub(super) fn branch_word(
        &mut self,
        main: &Main,
        words: &[(usize, usize)],
        branch: u64,
    ) {
        let at = self.block(&main.0);
        for &(offset, word) in words {
            let header =
                u64::from(GROUP_VALUE) | ((word as u64) << GROUP_WORD_SHIFT);
            self.relocate(header, Field::Word(at + offset, 0));
        }
        self.load(MAIN_SFR, at, MAIN_BYTES);
        self.room(1, 2);
        let value = self.cell(Operand::Value(branch), None);
        let address = Operand::RegisterAddress {
            width: 8,
            address: MAIN_SFR + 0x230,
        };
        let address = self.cell(address, None);
        self.command(Command::SetRegister { value, address });
        self.start(Form::Vector);
    }

    /// Writes the move of the answer flit of slice `slice` into the answer
    /// cells of the call and its `Wait`.
    fn outward(&mut self, cells: usize, slice: u64) {
        let walk = Walk {
            from: Place::Slice(slice * SLICE_STRIDE + OUT),
            to: Place::Scratch(0),
            axes: vec![(1, 32, 32)],
        };
        self.walks(cells, [Some(walk), None, None, None].into_iter(), 0);
        self.wait(0);
    }
}

/// Answers the slots of the one walk `walk` into slice `slice` of a group
/// dealt over the fused PEs: the engine of the PE that holds the slice.
fn on(slice: u64, walk: Walk) -> impl Iterator<Item = Option<Walk>> {
    let pe = (slice / SLICES_PE) as usize;
    let mut walk = Some(walk);
    (0..=pe).map(move |k| if k == pe { walk.take() } else { None })
}

/// Answers the transfers of [`spans`] over the slices of `spread` dealt over
/// the fused PEs from element `origin` of the slice on: slice `m` of the
/// group stands in slice `m mod 64` of PE `m / 64`, whose engine moves it;
/// each entry holds the walk of each engine, the engines past it idle.
pub(super) fn dealt(
    spread: Spread,
    size: u64,
    word: usize,
    base: u64,
    inward: bool,
    origin: u64,
) -> Vec<Vec<Option<Walk>>> {
    let span = SLICES_PE * spread.segment;
    let pes = spread.group.div_ceil(SLICES_PE).min(CELLS_DMA as u64);
    let mut parts: Vec<Vec<Walk>> = (0..pes)
        .map(|pe| {
            let at = size * (origin + pe * span);
            let part = Spread {
                count: spread.count.saturating_sub(pe * span).min(span),
                group: (spread.group - pe * SLICES_PE).min(SLICES_PE),
                segment: spread.segment,
            };
            let shift = |place: Place| match place {
                Place::Word(..) => place.offset(at),
                Place::Scratch(_) | Place::Slice(_) | Place::Block(_) => place,
            };
            let walks = self::spans(part, size, word, base, inward);
            (walks.into_iter())
                .map(|walk| {
                    let (from, to) = (shift(walk.from), shift(walk.to));
                    Walk { from, to, ..walk }
                })
                .rev()
                .collect()
        })
        .collect();
    let entries = parts.iter().map(Vec::len).max().unwrap_or(0);
    (0..entries)
        .map(|_| parts.iter_mut().map(Vec::pop).collect())
        .collect()
}

/// Answers the transfers between the slice of invocation word `word`, its
/// elements `size` bytes each, and the regions at `base` of the slices of
/// `spread`: the whole segments in one transfer, the tail in 8 KiB fragments
/// and its rest; `inward` moves the slice into the regions.
pub(super) fn spans(
    spread: Spread,
    size: u64,
    word: usize,
    base: u64,
    inward: bool,
) -> Vec<Walk> {
    let bytes = size * spread.segment;
    let full = (spread.count / spread.segment).min(spread.group);
    let mut walks = Vec::new();
    let mut push = |linear: u64, slice: u64, axes: Vec<(u64, u64, u64)>| {
        let (linear, slice) = (Place::Word(word, linear), Place::Slice(slice));
        let (from, to) = if inward {
            (linear, slice)
        } else {
            (slice, linear)
        };
        let axes = if inward {
            axes
        } else {
            axes.into_iter()
                .map(|(n, from, to)| (n, to, from))
                .collect()
        };
        walks.push(Walk { from, to, axes });
    };
    if full > 0 {
        let f = self::piece(bytes);
        let axes =
            vec![(1, f, f), (bytes / f, f, f), (full, bytes, SLICE_STRIDE)];
        push(0, base, axes);
    }
    let rest = size * spread.count - full * bytes;
    let (linear, slice) = (full * bytes, full * SLICE_STRIDE + base);
    let head = rest / FRAGMENT_BYTES * FRAGMENT_BYTES;
    if head > 0 {
        let f = FRAGMENT_BYTES;
        push(linear, slice, vec![(1, f, f), (head / f, f, f)]);
    }
    if rest > head {
        let tail = rest - head;
        push(linear + head, slice + head, vec![(1, tail, tail)]);
    }
    walks
}
