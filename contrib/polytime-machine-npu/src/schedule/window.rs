//! The text of one call of the Convolution or the Pooling row, in the
//! compositions of the RNGD book, shaped by the descriptor of the call.
//!
//! Transfers with the strides of the window gather the window positions of
//! each output position: one transfer a kernel position over the output
//! positions whose window position lies within the input, the rest of the
//! window holding the padding element. The Pooling row folds each window on
//! the vector unit, a channel a slice of the lead PE: the window positions of
//! each kernel position fill a region of their own, the alternating runs
//! fold the regions in kernel order (Clip Max for the largest element, Clip
//! Add for the sums), and a vector Start divides each sum by the count of
//! its window for the two average folds. The Convolution row gathers the
//! patch rows of each image and group
//! as BF16 channel rows and runs the weight-stationary walk on the DPE, the
//! kernels as the rows and the patch rows as the channels, FP32 Commit; the
//! vector unit adds the bias of each output channel, a channel a slice.

use ::alloc::{vec, vec::Vec};

use ::polytime_core::Result;

use crate::{
    arch::rngd::{
        dpe::{Output, Shape},
        tuc::Form,
        vector::{self, Fp, Main, Module, Pair, Route, Unit},
    },
    consts::{
        CELLS_DMA, SLICE_STRIDE, SLICES_PE, TAKE_TAGS, VECTOR_CHUNK,
        VECTOR_DIV, VECTOR_PAIR_CHUNKS, VECTOR_SRAM,
    },
};

use super::{
    Code, Role, Schedule,
    product::{Matrix, Place, Stationary, Walk},
    take::{dense, shape},
    vector::{NEG_INFINITY, OUT, REGIONS, fragment},
};

/// The geometry of one window row: the spatial axes, the input and the
/// output extent, the kernel extent, the stride, the padding and the
/// dilation step of each spatial axis.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Geometry {
    axes: usize,
    input: [u64; 3],
    output: [u64; 3],
    kernel: [u64; 3],
    stride: [u64; 3],
    padding: [u64; 3],
    dilation: [u64; 3],
}

/// One Pooling row: the geometry, the channels of every image, a channel a
/// slice, and the Window Fold word; the guest address of the input and the
/// output in invocation words 0 and 1 past the words of the call.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Pool {
    geometry: Geometry,
    channels: u64,
    fold: u64,
}

/// One Convolution row: the geometry, the images, the input channels, the
/// output channels and the channel groups, and whether the bias stands; the
/// guest address of the input, the weights, the bias and the output in
/// invocation words 0 to 3 past the words of the call.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Convolve {
    geometry: Geometry,
    images: u64,
    inputs: u64,
    outputs: u64,
    groups: u64,
    bias: bool,
}

impl Geometry {
    /// Answers the geometry of `axes` spatial axes of the input extents
    /// `input` and the output extents `output` under the attribute words
    /// `kernel`, `stride`, `padding` and `dilation` (0 the step 1 for the
    /// stride and the dilation, 0 the extent 1 for the kernel).
    fn new(
        input: &[u64],
        output: &[u64],
        words: [[u64; 3]; 4],
    ) -> Option<Self> {
        let axes = input.len();
        if !(1..=3).contains(&axes) || output.len() != axes {
            return None;
        }
        let [kernel, stride, padding, dilation] = words;
        let one = |n: u64| n.max(1);
        let mut geometry = Self {
            axes,
            input: [1; 3],
            output: [1; 3],
            kernel: kernel.map(one),
            stride: stride.map(one),
            padding,
            dilation: dilation.map(one),
        };
        geometry.input[..axes].copy_from_slice(input);
        geometry.output[..axes].copy_from_slice(output);
        for a in axes..3 {
            (geometry.kernel[a], geometry.padding[a]) = (1, 0);
        }
        Some(geometry)
    }

    /// Answers the count of output positions.
    fn positions(&self) -> u64 {
        self.output.iter().product()
    }

    /// Answers the count of kernel positions.
    fn window(&self) -> u64 {
        self.kernel.iter().product()
    }

    /// Answers the elements of one image channel of the input.
    fn plane(&self) -> u64 {
        self.input.iter().product()
    }

    /// Answers the output positions of `axis` whose window position at
    /// kernel position `j` lies within the input: the first and the end.
    fn inside(&self, axis: usize, j: u64) -> (u64, u64) {
        let (s, at, pad) = (
            self.stride[axis],
            j * self.dilation[axis],
            self.padding[axis],
        );
        let first = pad.saturating_sub(at).div_ceil(s);
        let last = (self.input[axis] + pad).checked_sub(at + 1);
        let end = last.map_or(0, |last| (last / s + 1).min(self.output[axis]));
        (first, end.max(first))
    }

    /// Answers the count of window positions within the input of each
    /// output position.
    fn counts(&self) -> Vec<u64> {
        let mut counts = vec![0; self.positions() as usize];
        for j in 0..self.window() {
            let [j0, j1, j2] = self.split(j);
            let [r0, r1, r2] =
                [(0, j0), (1, j1), (2, j2)].map(|(a, j)| self.inside(a, j));
            for p0 in r0.0..r0.1 {
                for p1 in r1.0..r1.1 {
                    for p2 in r2.0..r2.1 {
                        let p =
                            (p0 * self.output[1] + p1) * self.output[2] + p2;
                        counts[p as usize] += 1;
                    }
                }
            }
        }
        counts
    }

    /// Answers the kernel position `j` along each axis.
    const fn split(&self, j: u64) -> [u64; 3] {
        let [_, k1, k2] = self.kernel;
        [j / (k1 * k2), j / k2 % k1, j % k2]
    }

    /// Answers the transfer of kernel position `j` from the image channel at
    /// `from` into the rows at `to`, `pitch` elements a row of `element`
    /// bytes, `column` the element of each row it writes, and the channel
    /// axis `channels`; nothing where no output position reads within the
    /// input there.
    fn gather(
        &self,
        j: u64,
        [from, to]: [Place; 2],
        element: u64,
        [pitch, column]: [u64; 2],
        channels: (u64, u64, u64),
    ) -> Option<Walk> {
        let k = self.split(j);
        let ranges: Vec<(u64, u64)> =
            (0..3).map(|a| self.inside(a, k[a])).collect();
        if ranges.iter().any(|(first, end)| first == end) {
            return None;
        }
        let [_, i1, i2] = self.input;
        let [_, o1, o2] = self.output;
        let source = (0..3).fold(0, |at, a| {
            let place = ranges[a].0 * self.stride[a] + k[a] * self.dilation[a]
                - self.padding[a];
            at * self.input[a] + place
        });
        let target = (ranges[0].0 * o1 + ranges[1].0) * o2 + ranges[2].0;
        let mut axes = vec![(1, element, element)];
        let steps = [
            (2, self.stride[2], 1),
            (1, self.stride[1] * i2, o2),
            (0, self.stride[0] * i1 * i2, o1 * o2),
        ];
        for (a, from, to) in steps {
            let count = ranges[a].1 - ranges[a].0;
            if count > 1 || a == 2 {
                axes.push((count, element * from, element * pitch * to));
            }
        }
        axes.push(channels);
        Some(Walk {
            from: from.offset(element * source),
            to: to.offset(element * (target * pitch + column)),
            axes,
        })
    }
}

/// Answers the extents past the image and the channel axis of the operand
/// words `record`, and those two extents.
fn spatial(record: &[u64]) -> Option<(&[u64], [u64; 2])> {
    let extents = self::shape(record)?;
    let (head, rest) = extents.split_at_checked(2)?;
    Some((rest, [head[0], head[1]]))
}

impl Pool {
    /// Answers the Pooling row over the records `[x, y]` under the attribute
    /// words `words` over `memory`, with the element count of each record:
    /// FP32 images, dense, a channel of every image a slice, the window rows
    /// of a channel within slice SRAM; nothing for every other call.
    pub(crate) fn read(
        memory: &[u8],
        [x, y]: [&[u64]; 2],
        words: [u64; 14],
    ) -> Option<(Self, [u64; 2])> {
        let stands = [x, y].iter().all(|it| it[15] != Role::Absent.word());
        if !stands || [x[1], y[1]] != [Code::F32.word(); 2] || words[0] > 2 {
            return None;
        }
        let (input, [images, channels]) = self::spatial(x)?;
        let (output, head) = self::spatial(y)?;
        let axes = usize::try_from(words[1]).ok()?;
        if head != [images, channels] || input.len() != axes {
            return None;
        }
        let triple = |at: usize| [words[at], words[at + 1], words[at + 2]];
        let fold = words[0];
        let words = [triple(2), triple(5), triple(8), triple(11)];
        let geometry = Geometry::new(input, output, words)?;
        let pool = Self {
            geometry,
            channels: images * channels,
            fold,
        };
        let chunks = geometry.positions().div_ceil(8 * VECTOR_CHUNK);
        let size = 32 * VECTOR_CHUNK * chunks;
        let fits = REGIONS + (geometry.window() + 4) * size <= VECTOR_SRAM;
        let reach = (1..=SLICES_PE).contains(&pool.channels)
            && chunks <= VECTOR_PAIR_CHUNKS
            && geometry
                .padding
                .iter()
                .zip(geometry.kernel)
                .all(|(&p, k)| p < k);
        if !fits || !reach {
            return None;
        }
        let counts = [dense(memory, x, 4)?, dense(memory, y, 4)?];
        Some((pool, counts))
    }
}

impl Convolve {
    /// Answers the Convolution row over the records `[x, w, bias, y]` under
    /// the attribute words `words` over `memory`, with the element count of
    /// each record: BF16 images and kernels, FP32 bias and output, dense, the
    /// depth of each group in 16s up to 1024, an image channel a slice for
    /// the bias; nothing for every other call.
    pub(crate) fn read(
        memory: &[u8],
        [x, w, bias, y]: [&[u64]; 4],
        words: [u64; 11],
    ) -> Option<(Self, [u64; 4])> {
        let stands = [x, w, y].iter().all(|it| it[15] != Role::Absent.word());
        let plain = [x[1], w[1], y[1]]
            == [Code::Bf16.word(), Code::Bf16.word(), Code::F32.word()];
        if !stands || !plain {
            return None;
        }
        let (input, [images, inputs]) = self::spatial(x)?;
        let (kernel, [outputs, per]) = self::spatial(w)?;
        let (output, head) = self::spatial(y)?;
        let axes = usize::try_from(words[0]).ok()?;
        let groups = words[10].max(1);
        let split =
            inputs.is_multiple_of(groups) && outputs.is_multiple_of(groups);
        if head != [images, outputs]
            || input.len() != axes
            || !split
            || per * groups != inputs
        {
            return None;
        }
        let triple = |at: usize| [words[at], words[at + 1], words[at + 2]];
        let mut extents = [0; 3];
        extents[..axes].copy_from_slice(kernel);
        let words = [extents, triple(1), triple(4), triple(7)];
        let geometry = Geometry::new(input, output, words)?;
        let bias_stands = bias[15] != Role::Absent.word();
        if bias_stands
            && (bias[1] != Code::F32.word() || self::shape(bias)? != [outputs])
        {
            return None;
        }
        let depth = per * geometry.window();
        let positions = geometry.positions();
        let rows = images * outputs;
        let reach = Shape::of(depth).is_some()
            && positions.div_ceil(16 * CELLS_DMA as u64) <= SLICES_PE
            && (!bias_stands
                || (rows <= SLICES_PE
                    && REGIONS + 8 * positions <= VECTOR_SRAM));
        if !reach {
            return None;
        }
        let convolve = Self {
            geometry,
            images,
            inputs,
            outputs,
            groups,
            bias: bias_stands,
        };
        let bias = match bias_stands {
            true => dense(memory, bias, 4)?,
            false => 0,
        };
        let counts = [
            dense(memory, x, 2)?,
            dense(memory, w, 2)?,
            bias,
            dense(memory, y, 4)?,
        ];
        Some((convolve, counts))
    }

    /// Answers whether the bias stands.
    pub(crate) const fn bias(&self) -> bool {
        self.bias
    }
}

impl Schedule<'_> {
    /// Writes the transfers of `walks` `engines` a `Direct Memory Access`,
    /// one an engine of the fused PEs from the lead, each command on a tag
    /// of its own, and the `Wait` of each tag behind each `TAKE_TAGS` of them
    /// and behind the last. A transfer that reaches slice SRAM takes the
    /// engine of the lead PE alone: the engine of each PE reaches the slices
    /// of its own PE.
    fn spread_walks(&mut self, words: usize, walks: Vec<Walk>, engines: usize) {
        let mut tag = 0;
        let mut walks = walks.into_iter().peekable();
        while walks.peek().is_some() {
            let four: Vec<Option<Walk>> = (0..CELLS_DMA)
                .map(|k| if k < engines { walks.next() } else { None })
                .collect();
            self.walks(words, four.into_iter(), tag);
            tag += 1;
            if tag == TAKE_TAGS {
                self.settle(0..tag);
                tag = 0;
            }
        }
        self.settle(0..tag);
    }

    /// Writes the steps of `pool`, the guest address of its input in
    /// invocation word `words` and of its output in the word past it: the
    /// padding element over the region of each kernel position, the window
    /// position of each output position into the region of its kernel
    /// position, the regions folded in kernel order by alternating runs, and
    /// for the two average folds each sum over the count of its window.
    pub(super) fn pool(&mut self, words: usize, pool: &Pool) {
        let (x, y) = (words, words + 1);
        let g = pool.geometry;
        let (positions, window) = (g.positions(), g.window());
        let flits = positions.div_ceil(8);
        let chunks = flits.div_ceil(VECTOR_CHUNK);
        let size = 32 * VECTOR_CHUNK * chunks;
        let region = |k: u64| REGIONS + k * size;
        let (combine, padding) = match pool.fold {
            0 => (Pair::Max, NEG_INFINITY),
            _ => (Pair::Add, 0),
        };
        self.prelude();
        // the window positions within the input into the rows of a text block
        // that holds the padding element elsewhere, a row a kernel position
        // and channel, then the rows into the regions in whole 32-byte units
        let row = 32 * flits;
        let rows = pool.channels * window;
        let padded: Vec<u8> = (0..rows * row / 4)
            .flat_map(|_| padding.to_le_bytes())
            .collect();
        let rows_at = self.block(&padded);
        let plane = 4 * g.plane();
        let gathers = (0..window)
            .filter_map(|j| {
                let to = Place::Block(rows_at + (j * row) as usize);
                let channels = (pool.channels, plane, window * row);
                g.gather(j, [Place::Word(x, 0), to], 4, [1, 0], channels)
            })
            .collect();
        self.spread_walks(words, gathers, CELLS_DMA);
        let f = fragment(row);
        let walk = Walk {
            from: Place::Block(rows_at),
            to: Place::Slice(region(0)),
            axes: vec![
                (1, f, f),
                (row / f, f, f),
                (window, row, size),
                (pool.channels, window * row, SLICE_STRIDE),
            ],
        };
        self.spread_walks(words, vec![walk], 1);
        let slices = (pool.channels, 0, SLICE_STRIDE);
        let mut answer = region(0);
        if window > 1 {
            let (mut sum, mut spare) = (region(window), region(window + 1));
            let first =
                Main::pair(combine, region(0), region(1), sum, chunks, 0);
            self.branch(&first, &[]);
            for j in 2..window {
                let (a, b) = (sum.min(region(j)), sum.max(region(j)));
                let next = Main::pair(combine, a, b, spare, chunks, 0);
                self.branch(&next, &[]);
                ::core::mem::swap(&mut sum, &mut spare);
            }
            answer = sum;
        }
        if pool.fold != 0 {
            // each sum over the count of its window
            let count = |n: u64| match pool.fold {
                1 => n as f32,
                _ => window as f32,
            };
            let values: Vec<u8> = (g.counts().into_iter())
                .flat_map(|n| count(n).to_bits().to_le_bytes())
                .chain(::core::iter::repeat_n(
                    0,
                    (32 * flits - 4 * positions) as usize,
                ))
                .collect();
            let values = self.block(&values);
            let [counts, quotient] = [region(window + 2), region(window + 3)];
            let walk = Walk {
                from: Place::Block(values),
                to: Place::Slice(counts),
                axes: vec![(1, 32, 32), (flits, 32, 32), slices],
            };
            self.spread_walks(words, vec![walk], 1);
            let mut load = Main::new(Route::File);
            load.fetch_run(counts, flits);
            load.join();
            self.file_rows(&load, 0, flits);
            let mut divide = Main::new(Route::Commit);
            divide.fetch_run(answer, flits);
            divide.mode(VECTOR_DIV, vector::file(Unit::Div.code()));
            divide.per_lane(0, Module::Divide, 0, flits);
            divide.commit_run(quotient, flits);
            self.main(&divide, Form::Vector, &[]);
            answer = quotient;
        }
        let bytes = 4 * positions;
        let f = fragment(bytes);
        let walk = Walk {
            from: Place::Slice(answer),
            to: Place::Word(y, 0),
            axes: vec![
                (1, f, f),
                (bytes / f, f, f),
                (pool.channels, SLICE_STRIDE, bytes),
            ],
        };
        self.spread_walks(words, vec![walk], 1);
    }

    /// Writes the steps of `convolve`, the guest address of its input in
    /// invocation word `words`, of its weights, its bias and its output in
    /// the three words past it.
    pub(super) fn convolve(
        &mut self,
        words: usize,
        convolve: &Convolve,
    ) -> Result<()> {
        let [x, w, bias, y] = [words, words + 1, words + 2, words + 3];
        let c = *convolve;
        let g = c.geometry;
        let (positions, window) = (g.positions(), g.window());
        let (per, rows) = (c.inputs / c.groups, c.outputs / c.groups);
        let depth = per * window;
        let patch = self.block(&vec![0; (2 * positions * depth) as usize]);
        let products = c.bias.then(|| {
            self.block(&vec![
                0;
                (4 * c.images * c.outputs * positions) as usize
            ])
        });
        for image in 0..c.images {
            for group in 0..c.groups {
                // the patch rows of the image and the group
                let first = (image * c.inputs + group * per) * g.plane();
                let gathers = (0..window)
                    .filter_map(|j| {
                        let ends =
                            [Place::Word(x, 2 * first), Place::Block(patch)];
                        let channels = (per, 2 * g.plane(), 2 * window);
                        g.gather(j, ends, 2, [depth, j], channels)
                    })
                    .collect();
                self.spread_walks(words, gathers, CELLS_DMA);
                let row = image * c.outputs + group * rows;
                let target = match products {
                    Some(at) => Matrix {
                        at: Place::Block(at + (4 * row * positions) as usize),
                        pitch: 4 * positions,
                    },
                    None => Matrix {
                        at: Place::Word(y, 4 * row * positions),
                        pitch: 4 * positions,
                    },
                };
                let walk = Stationary {
                    x: Matrix {
                        at: Place::Word(w, 2 * group * rows * depth),
                        pitch: 2 * depth,
                    },
                    w: Matrix {
                        at: Place::Block(patch),
                        pitch: 2 * depth,
                    },
                    y: target,
                    rows,
                    channels: positions,
                    depth,
                    output: Output::F32,
                    fan: None,
                };
                self.stationary(words, &walk, CELLS_DMA)?;
            }
        }
        let Some(products) = products else {
            return Ok(());
        };
        // the bias of each output channel, an image channel a slice
        let lines = c.images * c.outputs;
        let bytes = 4 * positions;
        let f = fragment(bytes);
        let [from, to] = [REGIONS, REGIONS + bytes.next_multiple_of(256)];
        self.prelude();
        let moves = vec![
            Walk {
                from: Place::Block(products),
                to: Place::Slice(from),
                axes: vec![
                    (1, f, f),
                    (bytes / f, f, f),
                    (lines, bytes, SLICE_STRIDE),
                ],
            },
            Walk {
                from: Place::Word(bias, 0),
                to: Place::Slice(OUT),
                axes: vec![
                    (1, 4, 4),
                    (c.outputs, 4, SLICE_STRIDE),
                    (c.images, 0, c.outputs * SLICE_STRIDE),
                ],
            },
        ];
        self.spread_walks(words, moves, 1);
        let mut term = Main::new(Route::File);
        term.fetch_cells(OUT, 1);
        self.file(&term, 0);
        let flits = positions.div_ceil(8);
        let mut add = Main::new(Route::Commit);
        add.fetch_run(from, flits);
        add.chain(&[Fp::Fma]);
        add.mode(Fp::Fma.at(), vector::file(1));
        add.per_row(0, Module::Fma, 0, flits, 1);
        add.commit_run(to, flits);
        self.main(&add, Form::Vector, &[]);
        let walk = Walk {
            from: Place::Slice(to),
            to: Place::Word(y, 0),
            axes: vec![
                (1, f, f),
                (bytes / f, f, f),
                (lines, SLICE_STRIDE, bytes),
            ],
        };
        self.spread_walks(words, vec![walk], 1);
        Ok(())
    }
}
