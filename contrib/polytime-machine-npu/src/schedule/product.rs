//! The text of one product of two matrices in the composition of the
//! official tasks, shaped by the extents of the call.
//!
//! FP32 rows move to the scratch of the call at 64-byte pitches and the
//! vector unit turns them into BF16 rows; BF16 rows enter the DPE as they
//! stand. A right matrix of K rows of N takes the identity product on the
//! DPE, which writes it along its columns; a right matrix of N rows of K
//! gives its rows to the walk as they stand. The weight-stationary walk on
//! the DPE writes the product into the product matrix. Each walk: the SRAM
//! page table, the channel rows into a weight buffer of each slice, the rows
//! of the first block into the input buffer of each slice (tag 0), the TRF
//! image and its Start, then per block of up to 128 rows its Main image, the
//! DPE Start, the gather of the packets into one slice a row (tag 3) and the
//! rows into their target (tag 5). The channels pass in panels of up to 64
//! slices a fused PE, K in parts of up to 1,024 columns whose FP32 sums the
//! pair Add of the vector unit folds in slice SRAM. A K past 1,024 columns
//! whose chunks fit a K group takes the K-group walk of the official tasks:
//! G slices split K, the DPE of each walks its chunk, and the group
//! accumulator of the vector route adds their partial packets (route 11).

use ::alloc::{collections::BTreeMap, vec, vec::Vec};

use ::polytime_core::{Result, ir::Type};
use ::wasm_direct_core::error::bail;

use crate::{
    arch::{
        Arch,
        rngd::{
            dpe::{self, Output, Shape},
            tuc::{
                Command, Descriptor, Form, Mode, Operand, Selector, Side, Start,
            },
            vector::{self, Main, Pair},
        },
    },
    consts::{
        AXES, BF16_ONE, CELLS_DMA, CHUNK_ENTRIES, CHUNK_GROUPS, CHUNK_UNIT,
        DEAL_CHANNELS, DEAL_MXFP4_RUN, DEAL_ROWS, DEAL_RUN,
        DESCRIPTOR_DESTINATION, DESCRIPTOR_SOURCE, FRAGMENT_BYTES, GROUP_BLOCK,
        GROUP_GLOBAL, GROUP_VALUE, GROUP_WORD, GROUP_WORD_SHIFT, MAIN_BYTES,
        MAIN_CONTEXT, MAIN_SFR, MXFP4_CODE_BYTES, MXFP4_CODE_SRAM,
        MXFP4_ROW_BYTES, MXFP4_ROW_SRAM, MXFP4_SCALE_BYTES, MXFP4_SCALE_SRAM,
        MXFP4_SIGNED, MXFP4_TABLE, MXFP4_TABLE_SRAM, MXFP4_TAGS,
        MXFP4_WORD_SRAM, MXFP4_WORDS, NARROW_TARGET, PAGES, PAGES_ENABLE,
        PAGES_SFR, PATTERN_BYTES, PRODUCT_BUFFER, PRODUCT_COMMIT, PRODUCT_FOLD,
        PRODUCT_GATHER, PRODUCT_INPUT, PRODUCT_K, PRODUCT_NARROW, PRODUCT_PART,
        PRODUCT_ROWS, PRODUCT_STORE_TAG, PRODUCT_WEIGHT_TAG, PRODUCT_WEIGHTS,
        SLICE_STRIDE, SLICE_WINDOW, SLICES_PE, SRAM_END, TRF_BYTES, TRF_PIECE,
        TRF_SFR, VECTOR_CHUNK,
    },
};

use super::{Access, Field, Product, Schedule, Text, row, vector::REGIONS};

/// The extents of one product: the rows M, the columns N and the depth K,
/// the element strides of the rows of the left, the right and the product
/// matrix, the encodings of the three matrices, the layout of the right
/// matrix, where the left matrix is a selection matrix of the scratch the
/// axes of its rows, where the right matrix holds MXFP4 codes the bytes
/// from one row of its E8M0 block exponents to the next, and where a bias
/// row of N elements every product row shares stands the encoding of its
/// elements and where it joins the sums, and how far its text goes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Dims {
    rows: u64,
    columns: u64,
    depth: u64,
    strides: [u64; 3],
    elements: [Element; 3],
    weights: Weights,
    select: Option<[(u64, u64); 2]>,
    scales: Option<u64>,
    bias: Option<Element>,
    join: Join,
    reach: Reach,
}

/// Where the bias row of a product joins its sums.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Join {
    /// The FP32 sums take the bias ahead of their one narrowing.
    Sums,
    /// The sums narrowed into the BF16 product take the bias, then narrow
    /// once more, as a product and the sum of its bias write them.
    Narrowed,
}

/// How far the text of a product goes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Reach {
    /// The walk of the DPE writes the product matrix.
    Product,
    /// The vector units write the BF16 rows of the MXFP4 right matrix into
    /// the product matrix, and the DPE stays idle: the dequantization alone.
    Dequantized,
}

/// The encoding of the elements of one matrix of a product.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Element {
    /// Float of 32 bits: the rows take the vector conversion to BF16 ahead of
    /// the DPE, and the DPE commits FP32 sums.
    F32,
    /// BF16: the rows enter the DPE as they stand, and the DPE commits BF16
    /// sums.
    Bf16,
}

/// The layout of the right matrix of a product.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Weights {
    /// K rows of N elements: the identity product writes the matrix along
    /// its columns ahead of the walk.
    Columns,
    /// N rows of K elements, the layout of served weights: its rows are the
    /// channel rows of the walk as they stand.
    Rows,
}

impl Element {
    /// Answers the bytes of one element.
    pub(crate) const fn bytes(self) -> u64 {
        match self {
            Self::F32 => 4,
            Self::Bf16 => 2,
        }
    }
}

/// Where one side of a transfer lies: the guest address of an invocation
/// word plus bytes, the scratch of the call plus bytes, slice SRAM, or a data
/// block of the text plus bytes.
#[derive(Copy, Clone)]
pub(super) enum Place {
    Word(usize, u64),
    Scratch(u64),
    Slice(u64),
    Block(usize),
}

impl Place {
    /// Answers the place `bytes` past this one.
    pub(super) const fn offset(self, bytes: u64) -> Self {
        match self {
            Self::Word(word, at) => Self::Word(word, at + bytes),
            Self::Scratch(at) => Self::Scratch(at + bytes),
            Self::Slice(at) => Self::Slice(at + bytes),
            Self::Block(at) => Self::Block(at + bytes as usize),
        }
    }
}

/// One transfer: its two sides and its axes, each its limit and its source
/// and destination byte strides, axis 0 the fragment.
pub(super) struct Walk {
    pub(super) from: Place,
    pub(super) to: Place,
    pub(super) axes: Vec<(u64, u64, u64)>,
}

/// One matrix of a walk: its place and the bytes from one row to the next.
#[derive(Copy, Clone)]
pub(super) struct Matrix {
    pub(super) at: Place,
    pub(super) pitch: u64,
}

/// The scratch of a product: the FP32 rows of the left and the right matrix,
/// their BF16 rows, the BF16 right matrix along its columns, the BF16
/// identity, the product rows over whole flits and the FP32 sum rows of a
/// product with a bias row, each at a 256-byte boundary; a part the product
/// takes straight from the guest spans zero bytes.
struct Layout {
    left: Matrix,
    right: Matrix,
    left16: Matrix,
    right16: Matrix,
    columns16: Matrix,
    identity: Matrix,
    out16: Matrix,
    out32: Matrix,
    bytes: u64,
}

impl Dims {
    /// Answers the extents of the call of `words` over `memory`, read from
    /// the shape array of `product`, where the DPE takes them: K and N in
    /// whole 16-element flits, N up to 1,024.
    pub(crate) fn read(
        product: &Product,
        words: &[u64],
        memory: &[u8],
    ) -> Result<Self> {
        let width = match product.wide {
            Type::I64 => 8,
            _ => 4,
        };
        let at = words.get(product.shape).copied().unwrap_or(u64::MAX);
        let span = (at as usize)..(at as usize).saturating_add(6 * width);
        let Some(bytes) = memory.get(span) else {
            bail!(Interrupted, "the shape at {at} passes the end of memory")
        };
        let mut values = [0_u64; 6];
        for (value, word) in values.iter_mut().zip(bytes.chunks(width)) {
            let mut wide = [0; 8];
            wide[..width].copy_from_slice(word);
            *value = u64::from_le_bytes(wide);
        }
        let [rows, columns, depth, across, down, to] = values;
        let strides = [across, down, to];
        let elements = [Element::F32; 3];
        let dims = Self::new(
            rows,
            columns,
            depth,
            strides,
            elements,
            Weights::Columns,
        );
        let Some(dims) = dims else {
            bail!(Unsupported, "the DPE takes zero products of {values:?}")
        };
        Ok(dims)
    }

    /// Answers the extents of a product of `rows` rows, `columns` columns
    /// and `depth`, the element strides of the rows of the left, the right
    /// and the product matrix `strides`, the encodings `elements` of the
    /// three matrices and the layout `weights` of the right matrix, where
    /// the DPE takes them: K and N in whole 16-element flits, N up to 1,024
    /// where the identity product turns the right matrix.
    pub(crate) fn new(
        rows: u64,
        columns: u64,
        depth: u64,
        strides: [u64; 3],
        elements: [Element; 3],
        weights: Weights,
    ) -> Option<Self> {
        let [across, down, to] = strides;
        let flits = |extent: u64| extent > 0 && extent.is_multiple_of(16);
        // BF16 matrices of K or N off whole flits take the walk of their
        // extents filled to whole flits: each matrix filled with zeros past
        // its extents in the scratch, the product rows moved back over N
        let padded = false;
        let whole = flits(depth) && flits(columns);
        let turned = Shape::of(columns.next_multiple_of(16)).is_some();
        let reach = match weights {
            Weights::Columns => turned && down >= columns,
            Weights::Rows => down >= depth,
        };
        let admits = (whole || padded && columns > 0)
            && reach
            && rows > 0
            && across >= depth
            && to >= columns;
        admits.then_some(Self {
            rows,
            columns,
            depth,
            strides,
            elements,
            weights,
            select: None,
            scales: None,
            bias: None,
            join: Join::Sums,
            reach: Reach::Product,
        })
    }

    /// Answers the dequantization alone of N rows of K MXFP4 codes in the
    /// right matrix, two E2M1 codes a byte, the low code first, under one
    /// E8M0 exponent a block of 32 codes, the exponent rows `pitch` bytes
    /// apart in the operand word past the product matrix: the vector units
    /// write their BF16 rows of K elements into the product matrix, as the
    /// official mid_tokenwise_moe tasks dequantize their experts, and the
    /// DPE stays idle.
    pub(crate) const fn dequantized(rows: u64, depth: u64, pitch: u64) -> Self {
        Self {
            rows: 1,
            columns: rows,
            depth,
            strides: [depth; 3],
            elements: [Element::Bf16; 3],
            weights: Weights::Rows,
            select: None,
            scales: Some(pitch),
            bias: None,
            join: Join::Sums,
            reach: Reach::Dequantized,
        }
    }

    /// Answers the product plus the bias row of N elements of `element` in
    /// the operand word past the product matrix, which every product row
    /// shares: the DPE commits the FP32 sums into the scratch, and the vector
    /// unit adds the bias row to each sum row ahead of the product matrix,
    /// as the grouped product adds the bias rows of its groups.
    pub(crate) const fn biased(self, element: Element) -> Self {
        Self {
            bias: Some(element),
            ..self
        }
    }

    /// Answers the product plus the bias row of N elements of `element` in
    /// the operand word past the exponent rows of an MXFP4 right matrix or
    /// past the product matrix, which every product row shares: the DPE
    /// commits the BF16 product rows into the scratch, and the vector unit
    /// widens each, adds the bias row and narrows the sum into the product
    /// matrix, as a BF16 product and the sum of its bias write them.
    pub(crate) const fn narrowed(self, element: Element) -> Self {
        Self {
            bias: Some(element),
            join: Join::Narrowed,
            ..self
        }
    }

    /// Answers the invocation word of the bias row of `product`: past the
    /// exponent rows of an MXFP4 right matrix, else past the product matrix.
    const fn bias_word(&self, product: &Product) -> usize {
        match self.scales {
            Some(_) => product.out + 2,
            None => product.out + 1,
        }
    }

    /// Answers the product whose right matrix of N rows of K holds MXFP4
    /// codes, two E2M1 codes a byte, the low code first, under one E8M0
    /// exponent a block of 32 codes, the exponent rows `pitch` bytes apart
    /// in the operand word past the product matrix: the vector units
    /// dequantize its rows into BF16 rows of the scratch ahead of the walk,
    /// as the official mid_tokenwise_moe tasks dequantize their experts.
    pub(crate) const fn scaled(self, pitch: u64) -> Self {
        Self {
            scales: Some(pitch),
            ..self
        }
    }

    /// Answers the product whose left matrix is the BF16 selection matrix
    /// of the scratch over `select`, the extent and the column stride of
    /// each axis of its rows, the first the fastest: each row a 1 at the
    /// column its digits take, so each product row is one channel row's
    /// element, the identity product of the right matrix along its rows.
    pub(crate) const fn selecting(self, select: [(u64, u64); 2]) -> Self {
        Self {
            select: Some(select),
            ..self
        }
    }

    /// Answers the regions of linear memory the call of `words` names: the
    /// left and the right matrix the card reads, and the product matrix the
    /// card writes, which moves both ways where its rows leave gaps.
    pub(crate) fn regions(
        &self,
        product: &Product,
        words: &[u64],
    ) -> Vec<(Access, u64, u64)> {
        let word = |k: usize| words.get(k).copied().unwrap_or(0);
        let [across, down, to] = self.strides;
        let [left, right, product_bytes] = self.elements.map(Element::bytes);
        let span = |lines: u64, pitch: u64, width: u64, bytes: u64| {
            ((lines - 1) * pitch + width) * bytes
        };
        let (m, n, k) = (self.rows, self.columns, self.depth);
        if let (Reach::Dequantized, Some(pitch)) = (self.reach, self.scales) {
            // the code rows two codes a byte, the BF16 rows of K elements,
            // and the exponent rows of the operand word past them
            return vec![
                (Access::Read, word(product.right), n * k / 2),
                (Access::Write, word(product.out), 2 * n * k),
                (
                    Access::Read,
                    word(product.out + 1),
                    (n - 1) * pitch + k / 32,
                ),
            ];
        }
        let weights = match self.weights {
            Weights::Columns => span(k, down, n, right),
            Weights::Rows => span(n, down, k, right),
        };
        let out = span(m, to, n, product_bytes);
        let mut regions = vec![
            (Access::Read, word(product.left), span(m, across, k, left)),
            (Access::Read, word(product.right), weights),
            (Access::Write, word(product.out), out),
        ];
        if self.select.is_some() {
            // the selection matrix lies in the scratch
            regions.remove(0);
        }
        if let Some(pitch) = self.scales {
            // the code rows two codes a byte, and the exponent rows of the
            // operand word past the product matrix
            regions[1].2 = ((n - 1) * down + k) / 2;
            let exponents = (n - 1) * pitch + k / 32;
            regions.push((Access::Read, word(product.out + 1), exponents));
        }
        if let Some(element) = self.bias {
            // the bias row of its operand word
            let row = n * element.bytes();
            regions.push((Access::Read, word(self.bias_word(product)), row));
        }
        if to != n {
            regions.push((Access::Read, word(product.out), out));
        }
        regions
    }

    /// Answers the bytes of the scratch of the product.
    pub(crate) fn scratch(&self) -> u64 {
        self.layout().bytes
    }

    /// Answers the part of the product each cluster of the card runs where
    /// it deals over both clusters (CLUSTER_DEALING.md): its channels from
    /// 256 on in whole runs of 64 a cluster, so each cluster streams half the
    /// weights at every row count, else its rows from 32 on; with the byte
    /// offset of each invocation word of `product` the part of the second
    /// cluster moves (the left, the right and the product matrix, and the
    /// exponent rows and the bias row of an MXFP4 product, whose channels
    /// alone deal, so each cluster dequantizes half the weights).
    pub(crate) fn deal(
        &self,
        product: &Product,
    ) -> Option<(Self, Vec<(usize, u64)>)> {
        let [across, down, to] = self.strides;
        let [left, right, out] = self.elements.map(Element::bytes);
        let (m, n) = (self.rows, self.columns);
        let half = n / 2;
        let alone = self.reach == Reach::Dequantized;
        let biased = self.bias.is_some() && self.scales.is_none();
        if self.padded() || alone || biased {
            return None;
        }
        // an MXFP4 product deals its channels in whole flits of each
        // cluster, its dequantization in whole groups of four rows
        let run = match self.scales {
            Some(_) => DEAL_MXFP4_RUN,
            None => DEAL_RUN,
        };
        if n >= DEAL_CHANNELS && half.is_multiple_of(run) {
            let part = Self {
                columns: half,
                ..*self
            };
            // the code rows of an MXFP4 right matrix two codes a byte, its
            // exponent rows and the bias row of the second half
            let weights = match (self.scales, self.weights) {
                (Some(_), _) => half * down / 2,
                (None, Weights::Rows) => half * down * right,
                (None, Weights::Columns) => half * right,
            };
            let mut moves =
                vec![(product.right, weights), (product.out, half * out)];
            if let Some(pitch) = self.scales {
                moves.push((product.out + 1, half * pitch));
            }
            if let Some(element) = self.bias {
                moves.push((self.bias_word(product), half * element.bytes()));
            }
            return Some((part, moves));
        }
        // each cluster dequantizes the whole MXFP4 right matrix where the
        // rows deal, so an MXFP4 product deals its columns alone
        let rows = m >= DEAL_ROWS && m.is_multiple_of(2);
        if rows && self.select.is_none() && self.scales.is_none() {
            let half = m / 2;
            let part = Self {
                rows: half,
                ..*self
            };
            let moves = vec![
                (product.left, half * across * left),
                (product.out, half * to * out),
            ];
            return Some((part, moves));
        }
        None
    }

    /// Answers the BF16 identity of N rows, the bytes the session writes at
    /// the identity of the scratch, and its offset there; zero bytes where
    /// the right matrix lies in rows of K.
    pub(crate) fn identity(&self) -> (Vec<u8>, u64) {
        let layout = self.layout();
        let Place::Scratch(at) = layout.identity.at else {
            return (Vec::new(), 0);
        };
        let pitch = layout.identity.pitch as usize;
        let lines = match (self.select, self.weights) {
            (Some(_), _) => self.rows as usize,
            (None, Weights::Columns) => {
                self.columns.next_multiple_of(16) as usize
            }
            (None, Weights::Rows) => 0,
        };
        let mut bytes = vec![0; pitch * lines];
        for row in 0..lines {
            let column = match self.select {
                Some(select) => self::column(select, row as u64) as usize,
                None => row,
            };
            let at = row * pitch + 2 * column;
            bytes[at..at + 2].copy_from_slice(&BF16_ONE.to_le_bytes());
        }
        (bytes, at)
    }

    /// Answers whether K or N stands off whole flits, so the walk takes the
    /// extents filled to whole flits.
    const fn padded(&self) -> bool {
        !self.depth.is_multiple_of(16) || !self.columns.is_multiple_of(16)
    }

    fn layout(&self) -> Layout {
        let (m, n, k) = (self.rows, self.columns, self.depth);
        let (n16, k16) = (n.next_multiple_of(16), k.next_multiple_of(16));
        let padded = self.padded();
        let mut end = 0;
        let mut place = |lines: u64, pitch: u64| {
            let at = end;
            end = (at + lines * pitch).next_multiple_of(256);
            Matrix {
                at: Place::Scratch(at),
                pitch,
            }
        };
        let (wide_k, wide_n) =
            ((4 * k).next_multiple_of(64), (4 * n).next_multiple_of(64));
        let [left, right, _] = self.elements;
        let converted = |element: Element, lines: u64| match element {
            Element::F32 => lines,
            Element::Bf16 => 0,
        };
        let (lines, pitch) = match self.weights {
            Weights::Columns => (k, wide_n),
            Weights::Rows => (n, wide_k),
        };
        // the BF16 matrices of a padded walk fill whole flits of K and N
        let filled = match self.weights {
            Weights::Columns => k16,
            Weights::Rows => n16,
        };
        let staged = |element: Element, lines: u64, filled: u64| match padded {
            true => filled,
            false => converted(element, lines),
        };
        let turned = match self.weights {
            Weights::Columns => n16,
            Weights::Rows => 0,
        };
        let left_staged = !padded || !k.is_multiple_of(16);
        let left16_lines = match left_staged {
            true => staged(left, m, m),
            false => 0,
        };
        let left32 = place(converted(left, m), wide_k);
        let right32 = place(converted(right, lines), pitch);
        let left16 = place(left16_lines, wide_k / 2);
        let right16 = match (self.reach, self.scales) {
            // the dequantization alone writes the product matrix
            (Reach::Dequantized, _) => place(0, 2 * k16),
            // the BF16 rows the vector units dequantize
            (Reach::Product, Some(_)) => place(n, 2 * k16),
            (Reach::Product, None) => {
                place(staged(right, lines, filled), pitch / 2)
            }
        };
        let columns16 = place(turned, 2 * k16);
        let identity = match self.select {
            Some(_) => place(m, 2 * k16),
            None => place(turned, 2 * n16),
        };
        // the BF16 product rows over whole flits, and those the bias joins
        let narrowed = self.bias.is_some() && self.join == Join::Narrowed;
        let out16 = place(if n16 == n && !narrowed { 0 } else { m }, 2 * n16);
        // the FP32 sum rows the bias joins on the vector unit
        let summed = self.bias.is_some() && self.join == Join::Sums;
        let out32 = place(if summed { m } else { 0 }, 4 * n);
        Layout {
            left: left32,
            right: right32,
            left16,
            right16,
            columns16,
            identity,
            out16,
            out32,
            bytes: end.max(256),
        }
    }
}

/// Answers the text of the product `dims` of `product` on `arch`, the base
/// of its scratch in invocation word `scratch`.
pub(crate) fn text(
    arch: Arch,
    product: &Product,
    dims: Dims,
    scratch: usize,
) -> Result<Text> {
    let mut schedule = Schedule::default();
    let pes = arch.cluster_pes();
    if let (Reach::Dequantized, Some(pitch)) = (dims.reach, dims.scales) {
        // the BF16 rows of the MXFP4 code rows straight into the product
        // matrix, the exponent rows in the operand word past it
        let (rows, depth) = (dims.columns, dims.depth);
        let codes = Matrix {
            at: Place::Word(product.right, 0),
            pitch: depth / 2,
        };
        let exponents = Matrix {
            at: Place::Word(product.out + 1, 0),
            pitch,
        };
        let target = Matrix {
            at: Place::Word(product.out, 0),
            pitch: 2 * depth,
        };
        let matrices = [codes, exponents, target];
        schedule.dequantize(scratch, matrices, rows, depth, pes);
        return schedule.finish();
    }
    let layout = dims.layout();
    let [across, down, to] = dims.strides;
    let [left, right, out] = dims.elements;
    let (m, n, k) = (dims.rows, dims.columns, dims.depth);
    let (n16, k16) = (n.next_multiple_of(16), k.next_multiple_of(16));
    let guest = |word: usize, element: Element, stride: u64| Matrix {
        at: Place::Word(word, 0),
        pitch: element.bytes() * stride,
    };
    let (lines, width) = match dims.weights {
        Weights::Columns => (k, n),
        Weights::Rows => (n, k),
    };
    // the FP32 rows of the matrices into the scratch at 64-byte pitches
    let a = guest(product.left, left, across);
    let b = guest(product.right, right, down);
    let padded = dims.padded();
    let left_padded = padded && k16 != k;
    if padded {
        // the BF16 rows of a padded walk over zeros filling whole flits
        let filled = match dims.weights {
            Weights::Columns => k16,
            Weights::Rows => n16,
        };
        let mut fills = vec![(layout.right16, filled)];
        if left_padded {
            fills.push((layout.left16, m));
        }
        for (tag, (matrix, filled)) in fills.into_iter().enumerate() {
            schedule.zeros(scratch, matrix, filled, tag as u8);
        }
        schedule.settle(0..1 + u8::from(left_padded));
        let row = |from: Matrix, to: Matrix, lines: u64, bytes: u64| Walk {
            from: from.at,
            to: to.at,
            axes: vec![(1, bytes, bytes), (lines, from.pitch, to.pitch)],
        };
        let mut moves = vec![Some(row(b, layout.right16, lines, 2 * width))];
        if left_padded {
            moves.push(Some(row(a, layout.left16, m, 2 * k)));
        }
        moves.resize_with(CELLS_DMA, || None);
        schedule.walks(scratch, moves.into_iter(), 0);
        schedule.wait(0);
    }
    let mut moves = Vec::new();
    if left == Element::F32 {
        moves.push(Some(rows(a, layout.left, m, 4 * k)));
    }
    if right == Element::F32 {
        moves.push(Some(rows(b, layout.right, lines, 4 * width)));
    }
    if !moves.is_empty() {
        moves.resize_with(CELLS_DMA, || None);
        schedule.walks(scratch, moves.into_iter(), 0);
        schedule.wait(0);
    }
    let x = match left {
        // the selection matrix of the scratch as the left matrix
        _ if dims.select.is_some() => layout.identity,
        Element::F32 => {
            schedule.convert(scratch, layout.left, layout.left16, m, k, pes);
            layout.left16
        }
        Element::Bf16 if left_padded => layout.left16,
        Element::Bf16 => a,
    };
    let w16 = match right {
        // the MXFP4 code rows into BF16 rows of the scratch on the vector
        // units, the exponent rows in the operand word past the product
        _ if dims.scales.is_some() => {
            let codes = Matrix {
                at: Place::Word(product.right, 0),
                pitch: down / 2,
            };
            let exponents = Matrix {
                at: Place::Word(product.out + 1, 0),
                pitch: dims.scales.unwrap_or_default(),
            };
            let target = layout.right16;
            schedule.dequantize(scratch, [codes, exponents, target], n, k, pes);
            target
        }
        Element::F32 => {
            let (from, to) = (layout.right, layout.right16);
            schedule.convert(scratch, from, to, lines, width, pes);
            layout.right16
        }
        Element::Bf16 if padded => layout.right16,
        Element::Bf16 => b,
    };
    let walk = |x, w, y, rows, channels, depth, output| Stationary {
        x,
        w,
        y,
        rows,
        channels,
        depth,
        output,
        fan: None,
    };
    let w = match dims.weights {
        // the identity product: X = I of N, W = the BF16 rows of the right
        // matrix as K channel rows of N, Y = the right matrix along its
        // columns
        Weights::Columns => {
            let (identity, columns16) = (layout.identity, layout.columns16);
            let along =
                walk(identity, w16, columns16, n16, k16, n16, Output::Bf16);
            schedule.stationary(scratch, &along, pes)?;
            layout.columns16
        }
        Weights::Rows => w16,
    };
    let output = match out {
        Element::F32 => Output::F32,
        Element::Bf16 => Output::Bf16,
    };
    let y = guest(product.out, out, to);
    let (target, output) = match (dims.bias, dims.join) {
        // the FP32 sums into the scratch, ahead of the bias row the vector
        // unit adds
        (Some(_), Join::Sums) => (layout.out32, Output::F32),
        // the BF16 product rows into the scratch, ahead of the bias row the
        // vector unit adds
        (Some(_), Join::Narrowed) => (layout.out16, output),
        (None, _) if n16 == n => (y, output),
        (None, _) => (layout.out16, output),
    };
    let product_walk = walk(x, w, target, m, n16, k16, output);
    schedule.stationary(scratch, &product_walk, pes)?;
    if let Some(bias) = dims.bias {
        let words = [dims.bias_word(product), scratch];
        let sums = match dims.join {
            Join::Sums => layout.out32,
            Join::Narrowed => layout.out16,
        };
        schedule.bias(words, [bias, out], dims.join, sums, y, [m, n]);
    }
    if n16 != n && dims.bias.is_none() {
        // the product rows over N columns into the product matrix
        let bytes = 2 * n;
        let walk = Walk {
            from: layout.out16.at,
            to: y.at,
            axes: vec![(1, bytes, bytes), (m, layout.out16.pitch, y.pitch)],
        };
        let walks = [Some(walk), None, None, None];
        schedule.walks(scratch, walks.into_iter(), 0);
        schedule.wait(0);
    }
    schedule.finish()
}

impl Schedule<'_> {
    /// Writes the bias of a product over its FP32 sum rows at `sums`, M rows
    /// of N, as the grouped product adds the bias rows of its groups: the
    /// bias row of invocation word `bias` into the slice of each row of a
    /// pass (a BF16 row widened to FP32 on the vector unit), then each pass
    /// of up to `SLICES_PE` rows a slice of the lead PE, the bias added by
    /// the alternating run (Clip Add), the sums narrowed to BF16 for a BF16
    /// product, and the rows into the product matrix `y`; `scratch` the
    /// invocation word of the scratch. Where the bias joins the narrowed
    /// product (`join`), `sums` holds the BF16 product rows, each widened to
    /// FP32 on the vector unit ahead of the run.
    fn bias(
        &mut self,
        [bias, scratch]: [usize; 2],
        [element, out]: [Element; 2],
        join: Join,
        sums: Matrix,
        y: Matrix,
        [m, n]: [u64; 2],
    ) {
        let flits = n / 8;
        let chunks = flits.div_ceil(VECTOR_CHUNK);
        let size = 4 * n.next_multiple_of(8 * VECTOR_CHUNK);
        let region = |k: u64| REGIONS + k * size;
        let rows = |from: Place, to: Place, bytes: u64, lines, pitches| {
            let f = self::fragment(bytes);
            let (read, write) = pitches;
            Walk {
                from,
                to,
                axes: vec![(1, f, f), (bytes / f, f, f), (lines, read, write)],
            }
        };
        let one = |walk: Walk| [Some(walk), None, None, None].into_iter();
        // the bias row in the slice of each row of a pass, the source stride
        // 0 over the rows
        let staged = match element {
            Element::F32 => region(1),
            Element::Bf16 => region(4),
        };
        let row = element.bytes() * n;
        let lines = m.min(SLICES_PE);
        let at = Place::Slice(staged);
        let shared =
            rows(Place::Word(bias, 0), at, row, lines, (0, SLICE_STRIDE));
        self.prelude();
        self.walks(scratch, one(shared), 0);
        self.wait(0);
        let count = flits as u32;
        if element == Element::Bf16 {
            let from = (vector::Lane::Bf16, region(4));
            let to = (vector::Lane::F32, region(1));
            let widen = row::map(from, count, None, vec![], to);
            self.main(&Main::lane(&widen), Form::Vector, &[]);
        }
        let mut start = 0;
        while start < m {
            let lines = (m - start).min(SLICES_PE);
            let from = sums.at.offset(start * sums.pitch);
            let pitches = (sums.pitch, SLICE_STRIDE);
            // the BF16 product rows into the slice of the staged bias row,
            // which the run widened ahead of the passes
            let (staged, bytes) = match join {
                Join::Sums => (region(0), 4 * n),
                Join::Narrowed => (region(4), 2 * n),
            };
            let into = rows(from, Place::Slice(staged), bytes, lines, pitches);
            self.walks(scratch, one(into), 0);
            self.wait(0);
            if join == Join::Narrowed {
                let from = (vector::Lane::Bf16, region(4));
                let to = (vector::Lane::F32, region(0));
                let widen = row::map(from, count, None, vec![], to);
                self.main(&Main::lane(&widen), Form::Vector, &[]);
            }
            let [first, second, target] = [0, 1, 2].map(region);
            let sum = Main::pair(Pair::Add, first, second, target, chunks, 0);
            self.branch(&sum, &[]);
            let at = match out {
                Element::F32 => region(2),
                Element::Bf16 => {
                    let from = (vector::Lane::F32, region(2));
                    let to = (vector::Lane::Bf16, region(3));
                    let narrow = row::map(from, count, None, vec![], to);
                    self.main(&Main::lane(&narrow), Form::Vector, &[]);
                    region(3)
                }
            };
            let to = y.at.offset(start * y.pitch);
            let pitches = (SLICE_STRIDE, y.pitch);
            let back =
                rows(Place::Slice(at), to, out.bytes() * n, lines, pitches);
            self.walks(scratch, one(back), 0);
            self.wait(0);
            start += lines;
        }
    }
}

/// One weight-stationary walk: X rows by W channel rows into Y, the channels
/// dealt over the fused PEs, or every channel on each fused PE of `fan`.
pub(super) struct Stationary {
    pub(super) x: Matrix,
    pub(super) w: Matrix,
    pub(super) y: Matrix,
    pub(super) rows: u64,
    pub(super) channels: u64,
    pub(super) depth: u64,
    pub(super) output: Output,
    pub(super) fan: Option<Fan>,
}

/// One walk a fused PE, as the official attention task posts the share of
/// each PE in its own slot: fused PE `p` below `count` walks every channel
/// over X, W and Y moved by `p` times the three byte `strides`, and the PEs
/// from `count` on stay idle. With `scale`, the sums pass the multiplier of
/// the reduce unit by that FP32 word ahead of Commit (route 11, Start
/// `0x2f`); with `kept`, the rows stay in slice SRAM where the gather leaves
/// them, row r in slice r from that address, each panel past the channels of
/// the panels ahead of it, as the official attention task keeps its score
/// rows for its vector Mains.
#[derive(Copy, Clone)]
pub(super) struct Fan {
    pub(super) strides: [u64; 3],
    pub(super) count: u64,
    pub(super) scale: Option<u32>,
    pub(super) kept: Option<u32>,
}

impl Fan {
    /// Answers the bytes fused PE `pe` moves operand `operand` (X 0, W 1,
    /// Y 2) by under `fan`, zero where the channels deal over the PEs.
    fn shift(fan: Option<Self>, pe: u64, operand: usize) -> u64 {
        fan.map_or(0, |fan| pe * fan.strides[operand])
    }

    /// Answers whether fused PE `pe` walks under `fan`.
    fn walks(fan: Option<Self>, pe: u64) -> bool {
        fan.is_none_or(|fan| pe < fan.count)
    }
}

/// The K chunks of one K-group walk: the slices of a K group and their log2,
/// and the arrangement of a slice, the channel rows of its group over one
/// chunk of K/G columns.
#[derive(Copy, Clone)]
struct Chunks {
    group: (u64, u8),
    shape: Shape,
}

impl Chunks {
    /// Answers the chunks of K = `depth` past 1,024 columns over `channels`
    /// channels on `pes` fused PEs: the narrowest group whose chunks of whole
    /// flits fit the TRF of a slice, and the most accumulator entries E, a
    /// power of two up to eight with E 128-column units within 16, whose 8E
    /// channels a slice leave each PE a whole number of slices.
    fn of(depth: u64, channels: u64, pes: u64) -> Option<Self> {
        if depth <= PRODUCT_K {
            return None;
        }
        CHUNK_GROUPS.into_iter().find_map(|group| {
            let (slices, _) = group;
            let width = depth / slices;
            let units = width.div_ceil(CHUNK_UNIT);
            let fit = (16 / units).min(CHUNK_ENTRIES).checked_ilog2()?;
            let counts = (1..=fit).rev().map(|log| 1 << log);
            let mut shapes = counts
                .filter_map(|entries| Shape::with_entries(width, entries));
            let fits = |shape: &Shape| {
                depth.is_multiple_of(slices)
                    && channels.is_multiple_of(shape.channels() * pes)
            };
            shapes.find(fits).map(|shape| Self { group, shape })
        })
    }
}

/// Answers the transfer of `lines` rows of `bytes` from `from` to `to`, one
/// fragment a row up to 8 KiB.
pub(super) fn rows(from: Matrix, to: Matrix, lines: u64, bytes: u64) -> Walk {
    let mut fragment = FRAGMENT_BYTES.min(bytes);
    while !bytes.is_multiple_of(fragment) {
        fragment /= 2;
    }
    Walk {
        from: from.at,
        to: to.at,
        axes: vec![
            (1, fragment, fragment),
            (bytes / fragment, fragment, fragment),
            (lines, from.pitch, to.pitch),
        ],
    }
}

impl Schedule<'_> {
    /// Writes zeros over `lines` rows of `matrix` on `tag` from a zero
    /// pattern block of the text, the source stride 0.
    fn zeros(&mut self, scratch: usize, matrix: Matrix, lines: u64, tag: u8) {
        let bytes = lines * matrix.pitch;
        let f = bytes.isolate_lowest_one().min(PATTERN_BYTES);
        let zeros = self.block(&[0; PATTERN_BYTES as usize]);
        let walk = Walk {
            from: Place::Block(zeros),
            to: matrix.at,
            axes: vec![(1, f, f), (bytes / f, 0, f)],
        };
        self.walks(scratch, [Some(walk), None, None, None].into_iter(), tag);
    }
}

/// Answers the relocation group of the data blocks the engine of fused PE
/// `k` reads: the engine of a fused PE past the lead reads the blocks of the
/// lead through its window.
pub(super) const fn group(k: usize) -> u8 {
    if k == 0 { GROUP_BLOCK } else { GROUP_GLOBAL }
}

/// Answers the column the selection row `row` takes over the axes `select`
/// of its rows, each an extent and a column stride, the first the fastest.
const fn column(select: [(u64, u64); 2], row: u64) -> u64 {
    let [(inner, near), (outer, far)] = select;
    row % inner * near + row / inner % outer * far
}

/// Answers the widest fragment, a power of two up to `bytes` and 8 KiB, that
/// divides `bits`: each run of a weight row moves as one fragment.
fn runs(bits: u64, bytes: u64) -> u64 {
    let width = 1_u64.checked_shl(bits.trailing_zeros()).unwrap_or(u64::MAX);
    width.min(bytes).min(FRAGMENT_BYTES)
}

/// Answers the fragment of runs of `run` bytes `pitch` apart: the whole run
/// where run and pitch span whole 32-byte lines and the run 8 KiB at most,
/// else the widest power of two that divides both.
fn whole(pitch: u64, run: u64) -> u64 {
    let lines = run.is_multiple_of(32) && pitch.is_multiple_of(32);
    if lines && run <= FRAGMENT_BYTES {
        run
    } else {
        runs(pitch | run, run)
    }
}

/// Answers the widest fragment of 256 down to 32 bytes that divides `bits`.
fn fragment(bits: u64) -> u64 {
    let mut widths = [256, 128, 64, 32].into_iter();
    widths.find(|w| bits.is_multiple_of(*w)).unwrap_or(32)
}

impl Schedule<'_> {
    /// Writes one descriptor block an engine of `walks` and a `Direct Memory
    /// Access` of their pointers on `tag`, the slots past the walks idle.
    pub(super) fn walks(
        &mut self,
        scratch: usize,
        walks: impl Iterator<Item = Option<Walk>>,
        tag: u8,
    ) {
        let blocks: Vec<Option<usize>> = walks
            .enumerate()
            .map(|(k, walk)| {
                walk.map(|walk| {
                    let group = self::group(k);
                    self.descriptor(scratch, &walk, group, Mode::Direct, 0)
                })
            })
            .collect();
        self.post(&blocks, tag);
    }

    /// Writes a `Direct Memory Access` of the descriptor blocks `blocks` at
    /// their offsets on `tag`, one an engine of the fused PEs, the slots past
    /// the blocks idle.
    pub(super) fn post(&mut self, blocks: &[Option<usize>], tag: u8) {
        self.room(1, CELLS_DMA);
        let engines = (0..CELLS_DMA)
            .filter(|&k| blocks.get(k).copied().flatten().is_some())
            .fold(0_u8, |mask, k| mask | 1 << k);
        self.posts += 1;
        self.posted[usize::from(tag)] = (self.posts, engines);
        let mut cells = [0; CELLS_DMA];
        for (k, cell) in cells.iter_mut().enumerate() {
            *cell = match blocks.get(k).copied().flatten() {
                Some(at) => {
                    let address = at as u64;
                    let pointer = Operand::DescriptorPointer { tag, address };
                    self.cell(pointer, Some(u64::from(self::group(k))))
                }
                None => self.cell(Operand::Idle, None),
            };
        }
        self.command(Command::DirectMemoryAccess { cells });
    }

    /// Places the descriptor block of `walk` in `mode` with the selected
    /// axis `axis` of its index entries and the relocation fields of its
    /// sides, a data block of the text through the relocation group `group`,
    /// and answers its offset.
    pub(super) fn descriptor(
        &mut self,
        scratch: usize,
        walk: &Walk,
        group: u8,
        mode: Mode,
        axis: u16,
    ) -> usize {
        let side = |place: Place, source: bool| {
            let mut side = Side {
                address: match place {
                    Place::Slice(at) => SLICE_WINDOW + at,
                    Place::Word(..) | Place::Scratch(_) | Place::Block(_) => 0,
                },
                limits: [1; AXES],
                strides: [0; AXES],
            };
            for (axis, &(limit, from, to)) in walk.axes.iter().enumerate() {
                side.limits[axis] = limit as u16;
                let stride = if source { from } else { to };
                side.strides[axis] = stride as u32;
            }
            side
        };
        let (source, destination) =
            (side(walk.from, true), side(walk.to, false));
        let mut descriptor = Descriptor::direct(source, destination);
        if mode != Mode::Direct {
            (descriptor.mode, descriptor.selector) = (mode, axis);
            descriptor.accesses = 1;
        }
        let at = self.block(&descriptor.encode());
        for (place, field) in [
            (walk.from, DESCRIPTOR_SOURCE),
            (walk.to, DESCRIPTOR_DESTINATION),
        ] {
            let (kind, word, addend) = match place {
                Place::Word(word, addend) => (GROUP_WORD, word, addend),
                Place::Scratch(addend) => (GROUP_VALUE, scratch, addend),
                Place::Slice(_) => continue,
                Place::Block(block) => {
                    let field = Field::Block(at + field, Some(block));
                    self.relocate(u64::from(group), field);
                    continue;
                }
            };
            let header = u64::from(kind) | ((word as u64) << GROUP_WORD_SHIFT);
            self.relocate(header, Field::Word(at + field, addend));
        }
        at
    }

    /// Writes the `Wait` of `tag`.
    pub(super) fn wait(&mut self, tag: u8) {
        self.room(1, 0);
        self.command(Command::Wait(Selector::Tag(tag)));
    }

    /// Writes the `Wait` of each tag of `tags` whose transfers no later tag
    /// of `tags` settles: the tensor DMA of a PE completes in posting order,
    /// so the `Wait` of a tag posted later on the same engines settles every
    /// transfer posted ahead of it, as the official tasks leave out the
    /// WAITs a later WAIT of the same engines covers.
    pub(super) fn cover(&mut self, tags: &[u8]) {
        for &tag in tags {
            let (ordinal, engines) = self.posted[usize::from(tag)];
            let covered = tags.iter().any(|&later| {
                let (after, over) = self.posted[usize::from(later)];
                after > ordinal && engines & !over == 0
            });
            if !covered {
                self.wait(tag);
            }
        }
    }

    /// Writes the `Start` of `form` on the first Main context and its
    /// `Wait`.
    pub(super) fn start(&mut self, form: Form) {
        let start = Start { form, main: 0 };
        self.room(2, 0);
        self.command(Command::Start(start));
        self.command(Command::Wait(Selector::Start(start)));
        self.starts += 1;
    }

    /// Writes a `Load Registers` of `bytes` of the data block at `at` into
    /// the registers from `address`.
    pub(super) fn load(&mut self, address: u32, at: usize, bytes: usize) {
        self.room(1, 1);
        let block = Operand::RegisterBlock {
            address,
            units: (bytes / 8) as u8,
            local: at as u32,
        };
        let cell = self.cell(block, Some(u64::from(GROUP_BLOCK)));
        self.command(Command::LoadRegisters { cell });
    }

    /// Writes the SRAM page table every pass reads: the table on, its 128
    /// entries loaded, and its first entry.
    pub(super) fn pages(&mut self) {
        let table = self.block(&dpe::pages());
        let first = Operand::RegisterAddress {
            width: 1,
            address: PAGES_SFR,
        };
        let enable = Operand::RegisterAddress {
            width: 1,
            address: PAGES_ENABLE,
        };
        self.room(1, 1);
        let cell = self.cell(enable, None);
        self.command(Command::SetRegisterImmediate { cell, value: 1 });
        self.load(PAGES_SFR, table, PAGES);
        self.room(1, 1);
        let cell = self.cell(first, None);
        let value = PAGES as u32;
        self.command(Command::SetRegisterImmediate { cell, value });
    }

    /// Writes the conversion of `lines` FP32 rows of `columns` at `from` into
    /// BF16 rows at `to` on the vector units: the rows into slice SRAM one
    /// row block a slice, the conversion Main and its Start, and the BF16
    /// rows out.
    pub(super) fn convert(
        &mut self,
        scratch: usize,
        from: Matrix,
        to: Matrix,
        lines: u64,
        columns: u64,
        pes: usize,
    ) {
        let (pitch, out) = (from.pitch, to.pitch);
        let slices = SLICES_PE * pes as u64;
        let fits =
            (NARROW_TARGET / pitch).min((SRAM_END - NARROW_TARGET) / out);
        let shift = |place: Place, bytes: u64| match place {
            Place::Scratch(at) => Place::Scratch(at + bytes),
            Place::Word(word, at) => Place::Word(word, at + bytes),
            Place::Slice(at) => Place::Slice(at + bytes),
            Place::Block(at) => Place::Block(at + bytes as usize),
        };
        let (run, out_run) = (4 * columns, 2 * columns);
        let mut first = 0;
        while first < lines {
            let per = (lines - first).div_ceil(slices).min(fits);
            let count = (lines - first).min(per * slices);
            let used = count.div_ceil(per);
            let units = (per * pitch / 4).div_ceil(128);
            let main = dpe::narrow_main(0, NARROW_TARGET as u32, units);
            let main = self.block(&main);
            // per PE: whole slices of `per` rows, then a slice of the rest;
            // the transfers of one PE complete in posting order, one a round
            let mut rounds: [Vec<Option<Walk>>; 4] = Default::default();
            for pe in 0..pes as u64 {
                let low = (pe * SLICES_PE).min(used);
                let high = ((pe + 1) * SLICES_PE).min(used);
                let row = first + low * per;
                let here = (count - low * per).min((high - low) * per);
                let (whole, rest) = (here / per, here % per);
                let parts =
                    [(whole, per, 0), (u64::from(rest > 0), rest, whole)];
                let mut parts = parts.into_iter().filter(|part| part.0 > 0);
                for round in 0..2 {
                    let part = parts.next().filter(|_| low < high);
                    let (into, back) = part.map_or((None, None), |part| {
                        let (slices, lines, skip) = part;
                        let at = row + skip * per;
                        let base = skip * SLICE_STRIDE;
                        let into = Walk {
                            from: shift(from.at, at * pitch),
                            to: Place::Slice(base),
                            axes: vec![
                                (1, run, run),
                                (1, run, run),
                                (lines, pitch, pitch),
                                (slices, per * pitch, SLICE_STRIDE),
                            ],
                        };
                        let back = Walk {
                            from: Place::Slice(base + NARROW_TARGET),
                            to: shift(to.at, at * out),
                            axes: vec![
                                (1, out_run, out_run),
                                (1, out_run, out_run),
                                (lines, out, out),
                                (slices, SLICE_STRIDE, per * out),
                            ],
                        };
                        (Some(into), Some(back))
                    });
                    rounds[round].push(into);
                    rounds[2 + round].push(back);
                }
            }
            let [first_in, second_in, first_out, second_out] = rounds;
            self.pages();
            for (round, ins) in [first_in, second_in].into_iter().enumerate() {
                if ins.iter().any(Option::is_some) {
                    self.walks(scratch, ins.into_iter(), round as u8);
                }
            }
            self.wait(0);
            self.wait(1);
            self.load(MAIN_SFR, main, MAIN_BYTES);
            self.start(Form::Vector);
            for (round, outs) in [first_out, second_out].into_iter().enumerate()
            {
                if outs.iter().any(Option::is_some) {
                    self.walks(scratch, outs.into_iter(), round as u8);
                }
            }
            self.wait(0);
            self.wait(1);
            first += count;
        }
    }

    /// Writes the dequantization of `rows` MXFP4 code rows of `columns`
    /// codes into BF16 rows on the vector units, as the official
    /// mid_tokenwise_moe tasks dequantize their experts (mxfp4.py:717-781):
    /// `[codes, exponents, target]` the code rows (two codes a byte, the low
    /// code first), their E8M0 exponent rows (one a block of 32 codes) and
    /// the BF16 rows. Each pass gives every slice of the fused PEs up to R
    /// rows: the pair table (eight bytes a slice) and its table load on
    /// context 1, the code rows and the exponent span; the exponent Main on
    /// the second Main context turns each exponent into the signed word
    /// `e - 127` and the shift Main into its exponent delta, the register
    /// file load places the words, and the dequantization Main on the second
    /// Main context fetches each code byte as its E4M3 pair, adds the
    /// exponent and commits the BF16 rows, which leave one transfer a PE.
    pub(super) fn dequantize(
        &mut self,
        scratch: usize,
        [codes, exponents, target]: [Matrix; 3],
        rows: u64,
        columns: u64,
        pes: usize,
    ) {
        let (k, n, stride) = (columns, rows, exponents.pitch);
        let (row_codes, blocks) = (k / 2, k / 32);
        let reach =
            (MXFP4_ROW_BYTES / (2 * k)).min(MXFP4_CODE_BYTES / row_codes);
        let words = MXFP4_WORDS.min(MXFP4_SCALE_BYTES) - 7;
        let most = reach.min((words - blocks) / stride + 1) / 4 * 4;
        let slices = SLICES_PE * pes as u64;
        let pairs = self.block(&vector::mxfp4_pairs());
        let file = (4_u64 << 32) | (u64::from(slices.ilog2()) << 8);
        let mut first = 0;
        while first < n {
            let left = n - first;
            let per = most.min((4 * (left / (4 * slices))).max(4));
            let used = (left / per).min(slices);
            let span = ((per - 1) * stride + blocks).div_ceil(8) * 8;
            let (flits, units) = ((span / 8) as u16, span.div_ceil(64));
            let scale = self.block(&Main::mxfp4_scale(flits).0);
            let shifted = self.block(&Main::mxfp4_shift(flits).0);
            let (blocks16, per16, stride16) =
                (blocks as u16, per as u16, stride as u16);
            let dequant =
                Main::mxfp4_dequant(per * k / 64, blocks16, per16, stride16);
            let dequant = self.block(&dequant.0);
            // per PE: the pair table, the code rows, the exponent span and
            // the BF16 rows out, each a transfer of its own tag round
            let mut rounds: [Vec<Option<Walk>>; 4] = Default::default();
            for pe in 0..pes as u64 {
                let here = used.saturating_sub(SLICES_PE * pe).min(SLICES_PE);
                let row = first + SLICES_PE * pe * per;
                let walks = [
                    Walk {
                        from: Place::Block(pairs),
                        to: Place::Slice(MXFP4_TABLE_SRAM),
                        axes: vec![(1, 8, 8), (SLICES_PE, 8, SLICE_STRIDE)],
                    },
                    Walk {
                        from: codes.at.offset(row * codes.pitch),
                        to: Place::Slice(MXFP4_CODE_SRAM),
                        axes: vec![
                            (1, row_codes, row_codes),
                            (per, codes.pitch, row_codes),
                            (here, per * codes.pitch, SLICE_STRIDE),
                        ],
                    },
                    Walk {
                        from: exponents.at.offset(row * stride),
                        to: Place::Slice(MXFP4_SCALE_SRAM),
                        axes: vec![
                            (1, span, span),
                            (here, per * stride, SLICE_STRIDE),
                        ],
                    },
                    Walk {
                        from: Place::Slice(MXFP4_ROW_SRAM),
                        to: target.at.offset(row * target.pitch),
                        axes: vec![
                            (1, 2 * k, 2 * k),
                            (per, 2 * k, target.pitch),
                            (here, SLICE_STRIDE, per * target.pitch),
                        ],
                    },
                ];
                for (round, walk) in rounds.iter_mut().zip(walks) {
                    round.push((here > 0).then_some(walk));
                }
            }
            let [tables, codes_in, exponents_in, outs] = rounds;
            self.pages();
            self.walks(scratch, tables.into_iter(), 0);
            self.wait(0);
            // the table registers load on context 1, its Wait ahead of every
            // register write behind it
            self.room(2, 2);
            let table =
                MXFP4_TABLE.map(|it| self.cell(Operand::Value(it), None));
            self.command(Command::Table { cells: table });
            self.command(Command::Wait(Selector::Start(Start {
                form: Form::RegisterLoad,
                main: 0,
            })));
            self.walks(scratch, codes_in.into_iter(), 0);
            self.wait(0);
            self.walks(scratch, exponents_in.into_iter(), 0);
            self.wait(0);
            // the exponent Main on the second Main context, the shift Main
            // on the first, each branch word set after its image
            self.load(MAIN_SFR + MAIN_CONTEXT, scale, MAIN_BYTES);
            self.branch_second(MXFP4_SIGNED);
            self.start_second();
            self.load(MAIN_SFR, shifted, MAIN_BYTES);
            self.start(Form::Vector);
            // the exponent words into the register file on context 1
            self.room(2, 4);
            let loads =
                [(units << 32) | MXFP4_WORD_SRAM, file, (8 * units) << 16, 0];
            let loads = loads.map(|it| self.cell(Operand::Value(it), None));
            self.command(Command::FileLoad { cells: loads });
            self.command(Command::Wait(Selector::Start(Start {
                form: Form::RegisterLoad,
                main: 0,
            })));
            self.load(MAIN_SFR + MAIN_CONTEXT, dequant, MAIN_BYTES);
            self.branch_second(MXFP4_TAGS);
            self.start_second();
            self.walks(scratch, outs.into_iter(), 0);
            self.wait(0);
            first += used * per;
        }
    }

    /// Writes the branch word `value` of the Main image on the second Main
    /// context, as the official tasks set it after the image.
    fn branch_second(&mut self, value: u32) {
        self.room(1, 2);
        let value = self.cell(Operand::Value(u64::from(value)), None);
        let address = Operand::RegisterAddress {
            width: 8,
            address: MAIN_SFR + MAIN_CONTEXT + 0x230,
        };
        let address = self.cell(address, None);
        self.command(Command::SetRegister { value, address });
    }

    /// Writes the `Start` of the Vector form on the second Main context and
    /// its `Wait`, the words `0x2001002b` and `0x22000000` of the official
    /// mid_tokenwise_moe tasks.
    fn start_second(&mut self) {
        let start = Start {
            form: Form::Vector,
            main: 1,
        };
        self.room(2, 0);
        self.command(Command::Start(start));
        self.command(Command::Wait(Selector::Start(Start {
            main: 0,
            ..start
        })));
        self.starts += 1;
    }

    /// Writes one weight-stationary walk of `walk` over `pes` fused PEs: the
    /// channels in panels of up to 64 slices a PE, K in parts of up to 1,024
    /// columns whose FP32 sums the pair Add of the vector unit folds in
    /// slice SRAM, the rows in blocks; the weights of the next panel or part
    /// land in the other weight buffer while the DPE walks the present one.
    /// A K past 1,024 columns whose chunks fit a K group takes the K-group
    /// walk in place of the parts.
    pub(super) fn stationary(
        &mut self,
        scratch: usize,
        walk: &Stationary,
        pes: usize,
    ) -> Result<()> {
        // the channels deal over the fused PEs, or each PE of a fan walks
        // every channel
        let fan = walk.fan;
        let (scale, kept) =
            (fan.and_then(|fan| fan.scale), fan.and_then(|fan| fan.kept));
        let ways = if fan.is_some() { 1 } else { pes as u64 };
        if let Some(chunks) = Chunks::of(walk.depth, walk.channels, ways) {
            self.chunked(scratch, walk, chunks, pes);
            return Ok(());
        }
        let parts = self::parts(walk.depth);
        let mut shapes = Vec::with_capacity(parts.len());
        for &(_, depth) in &parts {
            let Some(shape) = Shape::of(depth) else {
                bail!(Unsupported, "the DPE takes zero K of {}", walk.depth)
            };
            shapes.push(shape);
        }
        let Some(&first) = shapes.first() else {
            bail!(Unsupported, "the DPE takes zero K of {}", walk.depth)
        };
        let (cps, pes64) = (first.channels(), pes as u64);
        let share = balanced(walk.channels.div_ceil(cps * ways)) * cps;
        let (span, lane) =
            (share * ways, if fan.is_some() { 0 } else { share });
        let panels = walk.channels.div_ceil(span);
        let counts = |panel: u64| -> Vec<u64> {
            let at = |pe: u64| {
                walk.channels.saturating_sub(panel * span + pe * lane)
            };
            let count = |pe: u64| share.min(at(pe));
            let each =
                |pe: u64| if Fan::walks(fan, pe) { count(pe) } else { 0 };
            (0..pes64).map(each).collect()
        };
        let row_bytes = 2 * first.columns;
        let max_rows = ((SRAM_END - u64::from(PRODUCT_INPUT)) / row_bytes)
            .min(PRODUCT_ROWS);
        let held = |count: u64| count.div_ceil(cps);
        let input_slices = share / cps;
        let folded = parts.len() > 1;
        let commit = if folded { Output::F32 } else { walk.output };
        let element = match commit {
            Output::F32 => 4,
            Output::Bf16 => 2,
        };
        let piece = element * cps;
        let blocks: Vec<(u64, u64)> = (0..walk.rows)
            .step_by(max_rows as usize)
            .map(|row0| (row0, (walk.rows - row0).min(max_rows)))
            .collect();
        // the passes: each panel, each row block of it, each part of K
        let mut passes = Vec::new();
        for panel in 0..panels {
            for block in 0..blocks.len() {
                passes
                    .extend((0..parts.len()).map(|part| (panel, block, part)));
            }
        }
        // half `half` of the channel rows of each PE into a weight buffer of
        // its slices: the first half of its slices, then the rest, each half
        // on a tag of its own
        let weights = |schedule: &mut Self,
                       panel: u64,
                       part: usize,
                       buffer: u32,
                       half: u64| {
            let (start, depth) = parts[part];
            let row_bytes = 2 * depth;
            let frag = runs(walk.w.pitch | row_bytes | (2 * start), row_bytes);
            let at = PRODUCT_WEIGHTS + buffer * PRODUCT_BUFFER;
            let walks =
                counts(panel).into_iter().enumerate().map(|(pe, count)| {
                    let slices = held(count);
                    let first = half * slices.div_ceil(2);
                    let here = if half == 0 {
                        slices.div_ceil(2)
                    } else {
                        slices / 2
                    };
                    (here > 0).then(|| {
                        let channel =
                            panel * span + pe as u64 * lane + first * cps;
                        let fragments = (row_bytes / frag, frag, frag);
                        let lines = (cps.min(count), walk.w.pitch, row_bytes);
                        let slices = (here, walk.w.pitch * cps, SLICE_STRIDE);
                        let axes =
                            vec![(1, frag, frag), fragments, lines, slices];
                        let moved = Fan::shift(fan, pe as u64, 1);
                        Walk {
                            from: walk.w.at.offset(
                                channel * walk.w.pitch + 2 * start + moved,
                            ),
                            to: Place::Slice(
                                u64::from(at) + first * SLICE_STRIDE,
                            ),
                            axes,
                        }
                    })
                });
            let walks: Vec<_> = walks.collect();
            let tag = PRODUCT_WEIGHT_TAG + 2 * buffer as u8 + half as u8;
            walks.iter().any(Option::is_some).then(|| {
                schedule.walks(scratch, walks.into_iter(), tag);
                tag
            })
        };
        // the rows of a block into the input buffer of each slice
        let input = |schedule: &mut Self, block: usize, part: usize| {
            let (row0, rows) = blocks[block];
            let (start, depth) = parts[part];
            let row_bytes = 2 * depth;
            let frag = fragment(walk.x.pitch | row_bytes | (2 * start));
            let inputs =
                counts(0).into_iter().enumerate().map(|(pe, count)| {
                    let moved = Fan::shift(fan, pe as u64, 0);
                    (count > 0).then(|| Walk {
                        from: walk
                            .x
                            .at
                            .offset(row0 * walk.x.pitch + 2 * start + moved),
                        to: Place::Slice(u64::from(PRODUCT_INPUT)),
                        axes: vec![
                            (1, frag, frag),
                            (row_bytes / frag, frag, frag),
                            (rows, walk.x.pitch, row_bytes),
                            (1, row_bytes, SLICE_STRIDE),
                            (input_slices, 0, SLICE_STRIDE),
                        ],
                    })
                });
            let inputs: Vec<_> = inputs.collect();
            schedule.walks(scratch, inputs.into_iter(), 0);
        };
        let key = |&(panel, _, part): &(u64, usize, usize)| (panel, part);
        let feed = |&(_, block, part): &(u64, usize, usize)| (block, part);
        let sums = [PRODUCT_GATHER, PRODUCT_FOLD];
        let (mut buffer, mut sum) = (0_u32, 0_usize);
        // the TRF image of each part and buffer and the Main image of each
        // part and row count land in the text once
        let mut images = BTreeMap::new();
        // the tags of the weights in flight and of the stores in flight
        let (mut landing, mut stored) = (Vec::new(), Vec::new());
        self.pages();
        let (panel, block, part) = passes[0];
        for half in 0..2 {
            landing.extend(weights(self, panel, part, 0, half));
        }
        input(self, block, part);
        for (i, pass) in passes.iter().enumerate() {
            let &(panel, block, part) = pass;
            let ((row0, rows), shape) = (blocks[block], shapes[part]);
            let counts = counts(panel);
            let turn = i == 0 || key(&passes[i - 1]) != key(pass);
            // the TRF image and the Main image load ahead of the weight wait
            if turn {
                buffer ^= u32::from(i > 0);
                let at = PRODUCT_WEIGHTS + buffer * PRODUCT_BUFFER;
                let trf = match images.get(&(part, buffer, 0)) {
                    Some(&trf) => trf,
                    None => self.block(&dpe::trf_image_at(shape, at)),
                };
                images.insert((part, buffer, 0), trf);
                for piece in 0..TRF_BYTES / TRF_PIECE {
                    let address = TRF_SFR + (piece * TRF_PIECE) as u32;
                    self.load(address, trf + piece * TRF_PIECE, TRF_PIECE);
                }
            }
            let main = match images.get(&(part, 2, rows)) {
                Some(&main) => main,
                None => {
                    let template = match scale {
                        Some(scale) => dpe::scaled_main(shape, commit, scale),
                        None => dpe::main_template(shape, commit),
                    };
                    let flits = shape.feed_flits();
                    self.block(&dpe::rows_main(&template, rows, flits))
                }
            };
            images.insert((part, 2, rows), main);
            // the Main contexts turn in strict alternation, pass by pass
            let product = Start {
                form: if scale.is_some() {
                    Form::ProductEpilogue
                } else {
                    Form::Product
                },
                main: (i % 2) as u8,
            };
            let context = MAIN_SFR + MAIN_CONTEXT * u32::from(product.main);
            self.load(context, main, MAIN_BYTES);
            // the first half of the next weights streams beside the TRF load
            // and the DPE, the second half beside the gather and the fold
            let later = passes[i + 1..]
                .iter()
                .find(|it| turn && key(it) != key(pass))
                .copied();
            if turn {
                let tags = ::core::mem::take(&mut landing);
                self.cover(&tags);
                if let Some((panel, _, part)) = later {
                    landing.extend(weights(self, panel, part, buffer ^ 1, 0));
                }
                self.start(Form::RegisterLoad);
            }
            self.wait(0);
            self.room(1, 0);
            self.command(Command::Start(product));
            self.starts += 1;
            // the stores read the sum this gather rewrites, and the next
            // input and the gather wait for the DPE that reads the input and
            // writes the packets
            let tags = ::core::mem::take(&mut stored);
            self.cover(&tags);
            self.room(1, 0);
            self.command(Command::Wait(Selector::Start(product)));
            let next = passes.get(i + 1).filter(|it| feed(it) != feed(pass));
            if let Some(&(_, block, part)) = next {
                input(self, block, part);
            }
            let target = match kept {
                Some(at) => at + (panel * span * element) as u32,
                None if part == 0 => sums[sum],
                None => PRODUCT_PART,
            };
            let gathers = counts.iter().map(|&count| {
                (count > 0).then(|| Walk {
                    from: Place::Slice(u64::from(PRODUCT_COMMIT)),
                    to: Place::Slice(u64::from(target)),
                    axes: vec![
                        (1, piece, piece),
                        (rows.min(64), piece, SLICE_STRIDE),
                        (rows.div_ceil(64), piece * 64, piece * held(count)),
                        (held(count), SLICE_STRIDE, piece),
                    ],
                })
            });
            let gathers: Vec<_> = gathers.collect();
            self.walks(scratch, gathers.into_iter(), 3);
            if let Some((panel, _, part)) = later {
                landing.extend(weights(self, panel, part, buffer ^ 1, 1));
            }
            self.wait(3);
            let bytes = rows.div_ceil(64) * piece * held(share);
            if part > 0 {
                // the running sum plus this part into the other sum
                let chunks = bytes.div_ceil(32).div_ceil(VECTOR_CHUNK);
                let (from, into) = (sums[sum], sums[1 - sum]);
                let part = u64::from(PRODUCT_PART);
                let main = Main::pair(
                    Pair::Add,
                    from.into(),
                    part,
                    into.into(),
                    chunks,
                    0,
                );
                self.prelude();
                self.branch(&main, &[]);
                sum = 1 - sum;
            }
            if part + 1 < parts.len() || kept.is_some() {
                continue;
            }
            let (mut from, mut element) = (sums[sum], element);
            if folded && walk.output == Output::Bf16 {
                let units = bytes.div_ceil(512);
                let main = dpe::narrow_main(from, PRODUCT_NARROW, units);
                let main = self.block(&main);
                self.pages();
                self.load(MAIN_SFR, main, MAIN_BYTES);
                self.start(Form::Vector);
                (from, element) = (PRODUCT_NARROW, 2);
            }
            let piece = element * cps;
            for (j, line) in (0..rows).step_by(64).enumerate() {
                let stores = counts.iter().enumerate().map(|(pe, &count)| {
                    (count > 0).then(|| {
                        let channel = panel * span + pe as u64 * lane;
                        let run = element * count;
                        let first = (row0 + line) * walk.y.pitch
                            + element * channel
                            + Fan::shift(fan, pe as u64, 2);
                        let frag = if run.is_multiple_of(32) && run <= 8192 {
                            run
                        } else {
                            fragment(run)
                        };
                        let high = (line / 64) * piece * held(count);
                        Walk {
                            from: Place::Slice(u64::from(from) + high),
                            to: walk.y.at.offset(first),
                            axes: vec![
                                (1, frag, frag),
                                (run / frag, frag, frag),
                                (
                                    (rows - line).min(64),
                                    SLICE_STRIDE,
                                    walk.y.pitch,
                                ),
                            ],
                        }
                    })
                });
                let stores: Vec<_> = stores.collect();
                let tag = PRODUCT_STORE_TAG + j as u8;
                self.walks(scratch, stores.into_iter(), tag);
                stored.push(tag);
            }
        }
        self.cover(&stored);
        Ok(())
    }

    /// Writes one K-group walk of `walk` in `chunks` over `pes` fused PEs:
    /// slice `G·g + j` holds the channel rows of K group g over K chunk j and
    /// chunk j of each input row, the DPE of each slice walks its chunk, and
    /// the group accumulator of the vector route adds the partial packets of
    /// the G slices and sends the sum of row t to slice `G·g + t mod G`, whose
    /// Commit writes it (route 11, EXEC `0x2f`); a gather moves the pieces of
    /// row t into slice `t mod G` and the stores write the rows into Y, and a
    /// block of rows within one group leaves the Commit slices straight. The
    /// channels pass in panels of 64/G groups a PE, the rows in blocks of
    /// whole groups; the weights of the next panel land in the other weight
    /// buffer while the DPE walks the present one.
    fn chunked(
        &mut self,
        scratch: usize,
        walk: &Stationary,
        chunks: Chunks,
        pes: usize,
    ) {
        let Chunks { group, shape } = chunks;
        let (slices, pes64) = (group.0, pes as u64);
        let (row_bytes, channels) = (2 * shape.columns, shape.channels());
        let packet = shape.packet(walk.output);
        let (piece, element) =
            (shape.entries * packet, packet / shape.mac_rows);
        let share = SLICES_PE / slices * channels;
        // the channels deal over the fused PEs, or each PE of a fan walks
        // every channel
        let fan = walk.fan;
        let ways = if fan.is_some() { 1 } else { pes64 };
        let panels: Vec<(u64, u64)> = (0..walk.channels)
            .step_by((share * ways) as usize)
            .map(|first| (first, ((walk.channels - first) / ways).min(share)))
            .collect();
        let lane = |count: u64| if fan.is_some() { 0 } else { count };
        let fits = (SRAM_END - u64::from(PRODUCT_INPUT)) / row_bytes;
        let max_rows = fits.min(PRODUCT_ROWS) / slices * slices;
        let blocks: Vec<(u64, u64)> = (0..walk.rows)
            .step_by(max_rows as usize)
            .map(|row0| (row0, (walk.rows - row0).min(max_rows)))
            .collect();
        let passes: Vec<(usize, usize)> = (0..blocks.len())
            .flat_map(|block| (0..panels.len()).map(move |p| (block, p)))
            .collect();
        // the channel rows of each PE into a weight buffer of its slices:
        // chunk j of each row into slice G·g + j, the source in order
        let weights = |schedule: &mut Self, panel: usize, buffer: u32| {
            let (first, count) = panels[panel];
            let frag = self::whole(walk.w.pitch, row_bytes);
            let at = PRODUCT_WEIGHTS + buffer * PRODUCT_BUFFER;
            let walks = (0..pes64).map(|pe| {
                let channel = first + pe * lane(count);
                let moved = Fan::shift(fan, pe, 1);
                let walk = Walk {
                    from: walk.w.at.offset(channel * walk.w.pitch + moved),
                    to: Place::Slice(u64::from(at)),
                    axes: vec![
                        (1, frag, frag),
                        (row_bytes / frag, frag, frag),
                        (slices, row_bytes, SLICE_STRIDE),
                        (channels, walk.w.pitch, row_bytes),
                        (
                            count / channels,
                            channels * walk.w.pitch,
                            slices * SLICE_STRIDE,
                        ),
                    ],
                };
                Fan::walks(fan, pe).then_some(walk)
            });
            let tag = PRODUCT_WEIGHT_TAG + 2 * buffer as u8;
            schedule.walks(scratch, walks, tag);
            tag
        };
        // chunk j of each row of a block into slice G·g + j of every group
        let input = |schedule: &mut Self, block: usize| {
            let (row0, rows) = blocks[block];
            let frag = self::whole(walk.x.pitch, row_bytes);
            let walks = (0..pes64).map(|pe| {
                let moved = Fan::shift(fan, pe, 0);
                Fan::walks(fan, pe).then(|| Walk {
                    from: walk.x.at.offset(row0 * walk.x.pitch + moved),
                    to: Place::Slice(u64::from(PRODUCT_INPUT)),
                    axes: vec![
                        (1, frag, frag),
                        (row_bytes / frag, frag, frag),
                        (slices, row_bytes, SLICE_STRIDE),
                        (rows, walk.x.pitch, row_bytes),
                        (SLICES_PE / slices, 0, slices * SLICE_STRIDE),
                    ],
                })
            });
            schedule.walks(scratch, walks, 0);
        };
        // the TRF image of each buffer and the Main image of each row count
        // land in the text once
        let (mut trfs, mut mains) = ([None; 2], BTreeMap::new());
        let (mut buffer, mut stored) = (0_u32, Vec::new());
        self.pages();
        input(self, 0);
        let mut landing = Some(weights(self, 0, 0));
        for (i, &(block, panel)) in passes.iter().enumerate() {
            let ((row0, rows), (first, count)) = (blocks[block], panels[panel]);
            let lines = rows.div_ceil(slices);
            // the TRF image of the buffer and the Main image of the rows load
            // ahead of the weight wait, the Main into context i mod 2
            let at = PRODUCT_WEIGHTS + buffer * PRODUCT_BUFFER;
            let trf = match trfs[buffer as usize] {
                Some(trf) => trf,
                None => self.block(&dpe::trf_image_at(shape, at)),
            };
            trfs[buffer as usize] = Some(trf);
            for piece in 0..TRF_BYTES / TRF_PIECE {
                let address = TRF_SFR + (piece * TRF_PIECE) as u32;
                self.load(address, trf + piece * TRF_PIECE, TRF_PIECE);
            }
            let main = match mains.get(&lines) {
                Some(&main) => main,
                None => {
                    let rows = lines * slices;
                    let image =
                        dpe::grouped_main(shape, walk.output, group, rows);
                    self.block(&image)
                }
            };
            mains.insert(lines, main);
            let product = Start {
                form: Form::ProductEpilogue,
                main: (i % 2) as u8,
            };
            let context = MAIN_SFR + MAIN_CONTEXT * u32::from(product.main);
            self.load(context, main, MAIN_BYTES);
            // the weights of this pass arrive, and the next pass's weights
            // stream into the other buffer beside the TRF load, the DPE, the
            // gather and the stores
            if let Some(tag) = landing.take() {
                self.wait(tag);
            }
            if let Some(&(_, next)) = passes.get(i + 1) {
                landing = Some(weights(self, next, buffer ^ 1));
            }
            self.start(Form::RegisterLoad);
            self.wait(0);
            // rows within one group leave the Commit slices straight: the
            // stores of the pass before read the Commit this pass rewrites
            let straight = rows <= slices;
            if straight {
                for tag in stored.drain(..) {
                    self.wait(tag);
                }
            }
            self.room(1, 0);
            self.command(Command::Start(product));
            self.starts += 1;
            // the stores read the rows this gather rewrites
            for tag in stored.drain(..) {
                self.wait(tag);
            }
            self.room(1, 0);
            self.command(Command::Wait(Selector::Start(product)));
            // the rows of the next block enter the input the DPE has read
            let next = passes.get(i + 1).filter(|it| it.0 != block);
            if let Some(&(block, _)) = next {
                input(self, block);
            }
            // the piece of row t = G·b + d of group g, held by slice G·g + d
            // at the Commit plus b pieces, into slice d at the gather plus b
            // rows plus g pieces
            let gathered = element * count;
            if straight {
                // the piece of row t of group g, held by slice G·g + t at the
                // Commit, into row t of Y at the channels of group g
                let frag = if piece.is_multiple_of(32) {
                    piece.min(FRAGMENT_BYTES)
                } else {
                    fragment(piece)
                };
                let stores = (0..pes64).map(|pe| {
                    let channel = first + pe * lane(count);
                    let to = row0 * walk.y.pitch
                        + element * channel
                        + Fan::shift(fan, pe, 2);
                    Fan::walks(fan, pe).then(|| Walk {
                        from: Place::Slice(u64::from(PRODUCT_COMMIT)),
                        to: walk.y.at.offset(to),
                        axes: vec![
                            (1, frag, frag),
                            (piece / frag, frag, frag),
                            (count / channels, slices * SLICE_STRIDE, piece),
                            (rows, SLICE_STRIDE, walk.y.pitch),
                        ],
                    })
                });
                self.walks(scratch, stores, PRODUCT_STORE_TAG);
                stored.push(PRODUCT_STORE_TAG);
                buffer ^= 1;
                continue;
            }
            let gathers = (0..pes64).map(|pe| {
                Fan::walks(fan, pe).then(|| Walk {
                    from: Place::Slice(u64::from(PRODUCT_COMMIT)),
                    to: Place::Slice(u64::from(PRODUCT_GATHER)),
                    axes: vec![
                        (1, piece, piece),
                        (count / channels, slices * SLICE_STRIDE, piece),
                        (lines, piece, gathered),
                        (slices.min(rows), SLICE_STRIDE, SLICE_STRIDE),
                    ],
                })
            });
            self.walks(scratch, gathers, 3);
            self.wait(3);
            // the rows into Y: the whole groups of rows, then the rest
            let fits = gathered <= FRAGMENT_BYTES;
            let frag = if gathered.is_multiple_of(32) && fits {
                gathered
            } else {
                fragment(gathered)
            };
            let (whole, rest) = (rows / slices, rows % slices);
            let parts = [(0, whole, slices), (whole, 1, rest)];
            let parts = parts.into_iter().filter(|&(_, b, d)| b > 0 && d > 0);
            for (j, (b, groups, members)) in parts.enumerate() {
                let stores = (0..pes64).map(|pe| {
                    let channel = first + pe * lane(count);
                    let row = row0 + b * slices;
                    let to = row * walk.y.pitch
                        + element * channel
                        + Fan::shift(fan, pe, 2);
                    Fan::walks(fan, pe).then(|| Walk {
                        from: Place::Slice(
                            u64::from(PRODUCT_GATHER) + b * gathered,
                        ),
                        to: walk.y.at.offset(to),
                        axes: vec![
                            (1, frag, frag),
                            (gathered / frag, frag, frag),
                            (groups, gathered, slices * walk.y.pitch),
                            (members, SLICE_STRIDE, walk.y.pitch),
                        ],
                    })
                });
                let tag = PRODUCT_STORE_TAG + j as u8;
                self.walks(scratch, stores, tag);
                stored.push(tag);
            }
            buffer ^= 1;
        }
        for tag in stored {
            self.wait(tag);
        }
    }
}

/// Answers the parts of K the stationary walk takes, each its first column
/// and its width: the fewest parts of at most 1,024 columns, each as wide as
/// the first in whole 16-column flits, the last the rest.
fn parts(depth: u64) -> Vec<(u64, u64)> {
    let count = depth.div_ceil(PRODUCT_K).max(1);
    let width = depth.div_ceil(count).next_multiple_of(16).max(16);
    let starts = (0..depth).step_by(width as usize);
    starts
        .map(|start| (start, width.min(depth - start)))
        .collect()
}

/// Answers the slices of the widest panel over `slices`: the fewest panels of
/// at most 64 slices, each `⌈slices / panels⌉` up to whole eight-slice
/// groups.
fn balanced(slices: u64) -> u64 {
    let panels = slices.div_ceil(64);
    slices.div_ceil(panels).next_multiple_of(8).min(slices)
}
