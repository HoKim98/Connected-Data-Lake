//! The text of one call of the Attend row on the DPE and the vector unit, in
//! the composition of the official attention tasks, shaped by the descriptor
//! of the call.
//!
//! The text runs one key head a fused PE, as the official attention task
//! posts the share of each PE in its own slot: each run of the text takes
//! as many key heads as fused PEs (the most up to four that divide the key
//! heads), and the session runs it once for each image and each run of key
//! heads, the invocation words of the queries, the keys, the values and the
//! output moved to the first query head of the run, the runs side by side on
//! both clusters of the card. Each PE runs the steps of the Attend command
//! sequence over its own slices on its own engine: the values of its key
//! head along their lanes on the transpose engine of the vector unit (route
//! 12, Start `0x33`), the scores of its query heads with its keys on the DPE
//! (the weight-stationary walk, the keys as channel rows, the Scale word in
//! the epilogue of the vector route and the BF16 Commit, route 11, Start
//! `0x2f`; one query takes the query heads as the rows of one product), the
//! score rows a row a slice, the finite BF16 minimum for each hidden key by
//! the alternating run of the visibility row (past the causal bound, the
//! cached count or the window), the normalized exponential of each row
//! (largest score, sum of the exponential values, the quotient cast into
//! BF16), and the product of the probabilities with the values on the DPE,
//! which commits the rows of the output in its lane. One query keeps its
//! score and probability rows in slice SRAM from the Q·Kᵀ gather through the
//! P·V input; more queries hold them in the scratch of the run in card
//! memory beside the values along their lanes, whose address rides in the
//! invocation word past the four operand words; the queries, the keys, the
//! values and the output stay in place.

use ::alloc::{vec, vec::Vec};

use ::polytime_core::Result;

use crate::{
    arch::rngd::{
        dpe::Output,
        tuc::Form,
        vector::{self, Fp, Lane, Main, Module, Reduction, Route, Unit},
    },
    consts::{
        ATTEND_FLOOR, ATTEND_KEYS, BLOCK_ALIGN, CELLS_DMA, DEALT_SLICES,
        KEPT_MASKED, KEPT_PROBABILITIES, KEPT_SCORES, KEPT_TABLE, SLICE_STRIDE,
        SLICES_PE, TRANSPOSE_BYTES, TRANSPOSE_IN, TRANSPOSE_OUT, VECTOR_CHUNK,
        VECTOR_PAIR_CHUNKS, VECTOR_SRAM, VECTOR_STREAM_FIRST,
    },
};

use super::{
    Code, Role, Schedule,
    product::{Fan, Matrix, Place, Stationary, Walk},
    row,
    vector::{NEG_INFINITY, REGIONS, Spread, fragment, piece},
};

/// One attention: the images, the query positions, the query heads, the
/// cached positions, the key heads, the lanes of each query and key and of
/// each value, the FP32 bits of the scale, the causal bound and the window,
/// the output lane, the count of cached keys a query reads (the Lengths
/// slot) and the position of the first query (the Positions slot), over the
/// queries, the keys, the values and the output in invocation words 0 to 3
/// past the words of the call.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Attend {
    images: u64,
    queries: u64,
    heads: u64,
    keys: u64,
    key_heads: u64,
    depth: u64,
    lanes: u64,
    scale: u32,
    causal: bool,
    window: u64,
    output: Lane,
    length: u64,
    first: u64,
    /// The rows between two positions and between two key heads of the
    /// keys and of the values: the key heads of a position side by side,
    /// or each key head its own run of positions.
    pitch: u64,
    step: u64,
    /// The runs of query positions of the call, each its own run of the
    /// text, and the bytes between two rows of the BF16 mask its runs read
    /// in place from linear memory (zero for the visibility rows the text
    /// holds).
    chunks: u64,
    mask: u64,
}

impl Attend {
    /// Answers the attention of the records `[queries, keys, values,
    /// output]` under the attribute words `[scale, soft cap, window,
    /// causal]`, with the element count of each record: BF16 queries, keys
    /// and values and a BF16 or FP32 output, dense, of the four axes of the
    /// layout, key heads that divide the query heads, query positions a row
    /// a slice of the fused PEs, lanes in 16s up to 1024 and cached
    /// positions in 16s up to 8,192 whose value rows the transpose engines
    /// of one PE turn; the count of cached keys of the Lengths
    /// slot and the positions of the Positions slot, one image with
    /// consecutive positions, where `slots` holds them; nothing for every
    /// other call, the idle slots 4 and 5 and a Soft Cap of 0 among the
    /// conditions.
    pub(crate) fn read(
        records: [&[u64]; 4],
        attributes: [u64; 4],
        counts: [u64; 4],
        slots: [Option<Vec<u64>>; 2],
    ) -> Option<Self> {
        let [q, k, v, o] = records;
        let four = records
            .iter()
            .all(|it| it[2] == 4 && it[15] != Role::Absent.word());
        if !four || attributes[1] != 0 || attributes[3] > 1 {
            return None;
        }
        let axes = |it: &[u64]| [it[3], it[4], it[5], it[6]];
        let ([images, queries, heads, depth], [kb, keys, key_heads, kd]) =
            (axes(q), axes(k));
        let ([vb, vk, vg, lanes], [ob, oq, oh, oe]) = (axes(v), axes(o));
        let same = [kb, vb, ob] == [images; 3]
            && [vk, vg, kd] == [keys, key_heads, depth]
            && [oq, oh, oe] == [queries, heads, lanes];
        let sixteens = [depth, lanes]
            .iter()
            .all(|&n| n.is_multiple_of(16) && (16..=1024).contains(&n))
            && keys.is_multiple_of(16)
            && (16..=ATTEND_KEYS).contains(&keys);
        let size = 4 * keys.next_multiple_of(8 * VECTOR_CHUNK);
        let fits = REGIONS + 5 * size <= VECTOR_SRAM
            && (keys / 8).div_ceil(VECTOR_CHUNK) <= VECTOR_PAIR_CHUNKS;
        let grouped = key_heads > 0 && heads.is_multiple_of(key_heads);
        let reach = (1..=DEALT_SLICES).contains(&queries) && queries <= keys;
        if !same || !sixteens || !fits || !grouped || !reach {
            return None;
        }
        let output = match Code::of(o[1])? {
            Code::Bf16 => Lane::Bf16,
            Code::F32 => Lane::F32,
            _ => return None,
        };
        if [q, k, v].iter().any(|it| it[1] != Code::Bf16.word()) {
            return None;
        }
        let elements = [
            images * queries * heads * depth,
            images * keys * key_heads * depth,
            images * keys * key_heads * lanes,
            images * queries * heads * lanes,
        ];
        if elements != counts {
            return None;
        }
        let scale = match attributes[0] {
            0 => 1.0_f32,
            bits => f64::from_bits(bits) as f32,
        };
        let [positions, lengths] = slots;
        let one = images == 1 || positions.is_none() && lengths.is_none();
        let length = match lengths.as_deref() {
            None => keys,
            Some(&[length]) if one && length <= keys => length,
            Some(_) => return None,
        };
        let first = match positions.as_deref() {
            None => length.checked_sub(queries)?,
            Some([first, rest @ ..]) if one => {
                let mut steps = rest.iter().enumerate();
                let next = steps.all(|(k, &p)| p == first + 1 + k as u64);
                next.then_some(*first)?
            }
            Some(_) => return None,
        };
        let attend = Self {
            images,
            queries,
            heads,
            keys,
            key_heads,
            depth,
            lanes,
            scale: scale.to_bits(),
            causal: attributes[3] == 1,
            window: attributes[2],
            output,
            length,
            first,
            pitch: key_heads,
            step: 1,
            chunks: 1,
            mask: 0,
        };
        // the value rows of a key head turn within the slices of one PE
        (keys / attend.turn() <= SLICES_PE).then_some(attend)
    }

    /// Answers whether a query at `query` sees the key at `key`: the key
    /// within the cached count, the queries from the first position on (at
    /// the end of the cached keys for an idle Positions slot), a causal query
    /// seeing the keys up to its position, and a window keeping the keys
    /// within its count of positions up to the position of the query.
    const fn sees(&self, query: u64, key: u64) -> bool {
        let at = self.first + query;
        let causal = key < self.length && (!self.causal || key <= at);
        let window = self.window == 0 || key + self.window > at;
        causal && window
    }

    /// Answers the attention with the keys and the values `pitch` rows
    /// apart a position and `step` rows apart a key head.
    pub(crate) const fn laid(self, pitch: u64, step: u64) -> Self {
        Self {
            pitch,
            step,
            ..self
        }
    }

    /// Answers the attention whose `chunks` runs of query positions each
    /// read the rows of their queries from the BF16 mask in linear memory,
    /// its rows `mask` bytes apart.
    pub(crate) const fn masked(self, chunks: u64, mask: u64) -> Self {
        Self {
            chunks,
            mask,
            ..self
        }
    }

    /// Answers the key heads one run of the text takes, one a fused PE: the
    /// most key heads up to the fused PEs that divide the key heads.
    const fn fan(&self) -> u64 {
        let mut fan = CELLS_DMA as u64;
        while !self.key_heads.is_multiple_of(fan) {
            fan -= 1;
        }
        fan
    }

    /// Answers the value rows the transpose engine turns in one slice: the
    /// most rows in fours that divide the cached positions, whose rows and
    /// whose transpose each fit an area of the engine.
    const fn turn(&self) -> u64 {
        let most = TRANSPOSE_BYTES / (2 * self.lanes);
        let fit = if most < self.keys { most } else { self.keys };
        let mut turn = fit / 4 * 4;
        while turn > 4 && !self.keys.is_multiple_of(turn) {
            turn -= 4;
        }
        turn
    }

    /// Answers whether the score rows of each key head stay in slice SRAM
    /// from the Q·Kᵀ product through the P·V product: one query, whose query
    /// heads of a key head stand as the rows of one product within the
    /// slices of one PE, as the official decode attention task keeps them.
    const fn kept(&self) -> bool {
        self.queries == 1 && self.heads / self.key_heads <= SLICES_PE
    }

    /// Answers the offsets of the scratch of one key head in card memory and
    /// its bytes: the BF16 scores and the BF16 probabilities of the rows of
    /// its query heads, each query head its rows of queries in turn, and its
    /// values along their lanes, each at a 256-byte boundary.
    const fn layout(&self) -> ([u64; 3], u64) {
        let rows = self.heads / self.key_heads * self.queries;
        let row = 2 * self.keys;
        let sizes = [rows * row, rows * row, self.lanes * 2 * self.keys];
        let mut offsets = [0; 3];
        let mut at = 0;
        let mut k = 0;
        while k < sizes.len() {
            offsets[k] = at;
            at = (at + sizes[k]).next_multiple_of(BLOCK_ALIGN as u64);
            k += 1;
        }
        (offsets, at)
    }

    /// Answers the bytes of the scratch of one run in card memory: the
    /// scratch of each key head of the run.
    pub(crate) const fn scratch(&self) -> u64 {
        self.fan() * self.layout().1
    }

    /// Answers the operand addresses of each run of the text among the
    /// operand `addresses` of the call: the queries, the keys, the values and
    /// the output of the first query head of the first key head of the run,
    /// and the rows of the mask of its queries where the call reads them,
    /// for each image, each run of key heads and each run of query positions
    /// in turn.
    pub(crate) fn runs(&self, addresses: &[u64]) -> Vec<Vec<u64>> {
        let &[q, k, v, o, ..] = addresses else {
            return Vec::new();
        };
        let rows = addresses.get(4).copied().filter(|_| self.mask > 0);
        let (lq, lk, d, e) = (self.queries, self.keys, self.depth, self.lanes);
        let (heads, key_heads) = (self.heads, self.key_heads);
        let (chunks, mask) = (self.chunks, self.mask);
        let per = heads / key_heads;
        let element = self.output.bytes();
        let fan = self.fan() as usize;
        let images = 0..self.images;
        let groups =
            move |b: u64| (0..key_heads).step_by(fan).map(move |g| (b, g));
        (images.flat_map(groups))
            .flat_map(|(b, g)| (0..chunks).map(move |c| (b, g, c)))
            .map(|(b, g, c)| {
                let first = (b * chunks + c) * lq * heads;
                let mut run = vec![
                    q + 2 * d * (first + g * per),
                    k + 2 * d * (b * lk * key_heads + g * self.step),
                    v + 2 * e * (b * lk * key_heads + g * self.step),
                    o + element * e * (first + g * per),
                ];
                run.extend(rows.map(|at| at + c * lq * mask));
                run
            })
            .collect()
    }
}

impl Schedule<'_> {
    /// Writes the attention of the key heads of one run, one key head a
    /// fused PE, the guest address of the queries of its first key head in
    /// invocation word `words`, of its keys, its values and its output in the
    /// three words past it, and the card address of the scratch of the run in
    /// the word past them: the values along their lanes on the transpose
    /// engine, the scores of each query head on the DPE, the weights on the
    /// vector unit and their product with the values on the DPE.
    pub(super) fn attend(
        &mut self,
        words: usize,
        attend: &Attend,
    ) -> Result<()> {
        let [q, k, v, o] = [words, words + 1, words + 2, words + 3];
        // the mask rows of the run in the invocation word past the four
        // operand words where the call reads them from linear memory
        let masks = (attend.mask > 0).then_some(words + 4);
        let words = words + 4 + usize::from(masks.is_some());
        let a = *attend;
        let (lq, lk, d, e) = (a.queries, a.keys, a.depth, a.lanes);
        let per = a.heads / a.key_heads;
        let ([scores, narrow, along], unit) = a.layout();
        let (count, kept) = (a.fan(), a.kept());
        let fan = |strides, scale, kept| {
            Some(Fan {
                strides,
                count,
                scale,
                kept,
            })
        };
        let row = 2 * lk;
        let element = a.output.bytes();
        let held = |at: u64, pitch: u64| Matrix {
            at: Place::Scratch(at),
            pitch,
        };
        let guest = |word: usize, at: u64, pitch: u64| Matrix {
            at: Place::Word(word, at),
            pitch,
        };
        self.along(words, a, v, along, unit);
        // one query takes the query heads of a key head as the rows of one
        // product, more queries take one product a query head
        let (rows, heads) = if lq == 1 { (per, 1) } else { (lq, per) };
        let (queries, outputs) = if lq == 1 {
            (2 * d, element * e)
        } else {
            (2 * d * a.heads, element * e * a.heads)
        };
        // the scores take the scale in the epilogue of the product and
        // commit BF16, the kept rows stay where the gather leaves them
        let rows_kept = kept.then_some(KEPT_SCORES as u32);
        for head in 0..heads {
            let walk = Stationary {
                x: guest(q, 2 * d * head, queries),
                w: guest(k, 0, 2 * d * a.pitch),
                y: held(scores + head * lq * row, row),
                rows,
                channels: lk,
                depth: d,
                output: Output::Bf16,
                fan: fan(
                    [2 * d * per, 2 * d * a.step, unit],
                    Some(a.scale),
                    rows_kept,
                ),
            };
            self.stationary(words, &walk, CELLS_DMA)?;
        }
        self.weights(words, a, [scores, narrow], unit, masks);
        let output = match a.output {
            Lane::Bf16 => Output::Bf16,
            _ => Output::F32,
        };
        // the kept probabilities enter the P·V product from slice SRAM of
        // each PE
        let (x, shift) = if kept {
            let x = Matrix {
                at: Place::Slice(KEPT_PROBABILITIES),
                pitch: SLICE_STRIDE,
            };
            (x, 0)
        } else {
            (held(narrow, row), unit)
        };
        for head in 0..heads {
            let walk = Stationary {
                x: Matrix {
                    at: x.at.offset(head * lq * x.pitch),
                    ..x
                },
                w: held(along, row),
                y: guest(o, element * e * head, outputs),
                rows,
                channels: e,
                depth: lk,
                output,
                fan: fan([shift, unit, element * e * per], None, None),
            };
            self.stationary(words, &walk, CELLS_DMA)?;
        }
        Ok(())
    }

    /// Writes the values of the key head of each fused PE along their lanes
    /// into `along` of its scratch on the transpose engine (Start `0x33`),
    /// as the official attention tasks relayout their values: the value rows
    /// into the slices of the PE, `turn` rows a slice, the transpose Main,
    /// and the transposed blocks out, `E` rows of `2·Lk` bytes.
    fn along(
        &mut self,
        words: usize,
        a: Attend,
        v: usize,
        along: u64,
        unit: u64,
    ) {
        let (lk, e) = (a.keys, a.lanes);
        let (turn, count) = (a.turn(), a.fan());
        let (row, slices) = (2 * e, lk / turn);
        let pitch = row * a.pitch;
        let width = 2 * turn;
        let (f, g) = (piece(row), piece(width));
        self.prelude();
        let into = (0..CELLS_DMA as u64).map(|pe| {
            (pe < count).then(|| Walk {
                from: Place::Word(v, row * a.step * pe),
                to: Place::Slice(TRANSPOSE_IN),
                axes: vec![
                    (1, f, f),
                    (row / f, f, f),
                    (turn, pitch, row),
                    (slices, turn * pitch, SLICE_STRIDE),
                ],
            })
        });
        self.walks(words, into, 0);
        self.wait(0);
        let main = Main::transpose(turn, row, TRANSPOSE_IN, TRANSPOSE_OUT);
        self.main(&main, Form::Route, &[]);
        let out = (0..CELLS_DMA as u64).map(|pe| {
            (pe < count).then(|| Walk {
                from: Place::Slice(TRANSPOSE_OUT),
                to: Place::Scratch(along + pe * unit),
                axes: vec![
                    (1, g, g),
                    (width / g, g, g),
                    (e, width, 2 * lk),
                    (slices, SLICE_STRIDE, width),
                ],
            })
        });
        self.walks(words, out, 0);
        self.wait(0);
    }

    /// Writes the weights of the BF16 score rows of the key head of each
    /// fused PE in blocks of up to 64 rows a PE, one row a slice, the kept
    /// rows where the Q·Kᵀ gather leaves them and the others from `scores`
    /// of its scratch: the finite BF16 minimum for each hidden key (past the
    /// causal bound, the cached count or the window) by the alternating run
    /// of the visibility row (0 for a visible key, the minimum for a hidden
    /// one, the BF16 cast), the normalized exponential of each row (largest
    /// score, sum of the exponential values, the quotient cast into BF16),
    /// and the BF16 probability rows kept in slice SRAM or out to `narrow`
    /// of its scratch; the visibility rows of a run that reads them in place
    /// come from the mask rows of invocation word `rows`.
    fn weights(
        &mut self,
        words: usize,
        a: Attend,
        [scores, narrow]: [u64; 2],
        unit: u64,
        rows: Option<usize>,
    ) {
        let (lq, lk) = (a.queries, a.keys);
        let (per, count, kept) = (a.heads / a.key_heads, a.fan(), a.kept());
        let row = 2 * lk;
        let floor = ATTEND_FLOOR.to_le_bytes();
        let hidden =
            rows.is_some() || (0..lq).any(|i| (0..lk).any(|j| !a.sees(i, j)));
        let visibility: Vec<u8> = (0..lq)
            .flat_map(|i| (0..lk).map(move |j| (i, j)))
            .flat_map(|(i, j)| if a.sees(i, j) { [0; 2] } else { floor })
            .collect();
        let visibility = match rows {
            Some(word) => Some(Place::Word(word, 0)),
            None => hidden.then(|| Place::Block(self.block(&visibility))),
        };
        // the blocks: the first row, the query heads, the queries of each
        // and the first query
        let blocks: Vec<(u64, u64, u64, u64)> = if per * lq <= SLICES_PE {
            vec![(0, per, lq, 0)]
        } else {
            let step = SLICES_PE as usize;
            (0..per)
                .flat_map(|h| {
                    (0..lq).step_by(step).map(move |i| {
                        (h * lq + i, 1, (lq - i).min(SLICES_PE), i)
                    })
                })
                .collect()
        };
        let f = fragment(row);
        // the alternating run takes whole chunks of 16 flits
        let width = lk.next_multiple_of(8 * VECTOR_CHUNK);
        let pad = Spread {
            count: width,
            group: 1,
            segment: width,
        };
        self.prelude();
        for (first, heads, queries, query) in blocks {
            let rows = heads * queries;
            let mut tags = Vec::new();
            if !kept {
                let into = (0..CELLS_DMA as u64).map(|pe| {
                    (pe < count).then(|| Walk {
                        from: Place::Scratch(scores + pe * unit + first * row),
                        to: Place::Slice(KEPT_SCORES),
                        axes: vec![
                            (1, f, f),
                            (row / f, f, f),
                            (rows, row, SLICE_STRIDE),
                        ],
                    })
                });
                self.walks(words, into, 0);
                tags.push(0);
            }
            if let Some(visibility) = visibility {
                let seen = (0..CELLS_DMA as u64).map(|pe| {
                    (pe < count).then(|| Walk {
                        from: visibility.offset(query * row),
                        to: Place::Slice(KEPT_TABLE),
                        axes: vec![
                            (1, f, f),
                            (row / f, f, f),
                            (queries, row, SLICE_STRIDE),
                            (heads, 0, queries * SLICE_STRIDE),
                        ],
                    })
                });
                self.walks(words, seen, 1);
                tags.push(1);
            }
            self.cover(&tags);
            let mut source = KEPT_SCORES;
            if hidden {
                let add = Unit::ClipAdd;
                let ops =
                    vec![row::paired(add, add.code(), VECTOR_STREAM_FIRST)];
                let runs =
                    [(Lane::Bf16, KEPT_TABLE), (Lane::Bf16, KEPT_SCORES)];
                let target = (Lane::Bf16, KEPT_MASKED);
                if let Some(main) = row::runs(pad, runs, add, ops, target) {
                    self.branch(&Main::lane(&main), &[]);
                    source = KEPT_MASKED;
                }
            }
            self.probabilities(source, KEPT_PROBABILITIES, lk);
            if !kept {
                let out = (0..CELLS_DMA as u64).map(|pe| {
                    (pe < count).then(|| Walk {
                        from: Place::Slice(KEPT_PROBABILITIES),
                        to: Place::Scratch(narrow + pe * unit + first * row),
                        axes: vec![
                            (1, f, f),
                            (row / f, f, f),
                            (rows, SLICE_STRIDE, row),
                        ],
                    })
                });
                self.walks(words, out, 0);
                self.wait(0);
            }
        }
    }

    /// Writes the normalized exponential of the BF16 row of `keys` elements
    /// at `source` of each slice into BF16 probabilities at `target`, as the
    /// official softmax Mains compose it: the largest element into register
    /// row 0 (seed −∞), the total of `exp(x − max)` into register row 1, and
    /// `exp(x − max) / total` through the BF16 cast (`0x16`).
    fn probabilities(&mut self, source: u64, target: u64, keys: u64) {
        let flits = keys / 8;
        let accesses = keys / 4;
        let mut maximum = Main::new(Route::File);
        maximum.fetch_lane(source, flits, Lane::Bf16);
        maximum.reduce(Reduction::FloatMax, accesses, 1, NEG_INFINITY);
        self.file(&maximum, 0);
        let mut total = Main::new(Route::File);
        total.fetch_lane(source, flits, Lane::Bf16);
        total.chain(&[Fp::Fma, Fp::Exp]);
        total.mode(Fp::Fma.at(), vector::file(2));
        total.per_row(0, Module::Fma, 0, flits, 1);
        total.mode(Fp::Exp.at(), vector::scalar(1, 0));
        total.reduce(Reduction::FloatAdd, accesses, 1, 0);
        self.file(&total, 1);
        let mut probability = Main::new(Route::Commit);
        probability.fetch_lane(source, flits, Lane::Bf16);
        probability.chain(&[Fp::Fma, Fp::Exp, Fp::Fpu]);
        probability.mode(Fp::Fma.at(), vector::file(2));
        probability.per_row(0, Module::Fma, 0, flits, 1);
        probability.mode(Fp::Exp.at(), vector::scalar(1, 0));
        probability.mode(Fp::Fpu.at(), vector::file(1));
        probability.per_row(1, Module::Fpu, 32, flits, 1);
        probability.commit_lane(target, flits, Lane::Bf16);
        self.main(&probability, Form::Vector, &[]);
    }
}
