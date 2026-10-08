//! Sums of products `Y[m, n] = Σ_k X[m, k] · W[n, k]` on the RNGD tensor unit.
//!
//! A stage of sums of products compiles one shared matrix body ([`body`]) over
//! the reduction lengths its calls take. Each call runs the form the body's
//! dispatch picks for its rows, channels, reduction length and operand
//! placement ([`form`]): the weight-stationary walk, its narrow one-row
//! slices, the streamed one-row walk, the K-group walk or the core loop.
//!
//! The form fixes the accumulation ([`Order`]). The K columns split into
//! the parts the form spreads over slices: one part for the stationary,
//! narrow and streamed walks, the slice chunks of a K group. A part sums MAC
//! roots of `2^depth` consecutive products, the depth the form's Main image
//! sets, each root aligned and rounded once to FP32 by the MAC rule
//! ([`crate::target::numerics::root`]), the roots added as one FP32 chain
//! in K order. The group accumulator adds the parts' partials as one FP32
//! chain in slice order. The core loop adds exact FP32 products one column
//! at a time. A BF16 output is the FP32 result rounded to nearest even.
//! [`Order::dot`] computes exactly this, so the CPU reference of any shape
//! gives the device's bits.

use crate::target::numerics::{Format, root};
use polyasm_format::{
    executable::Opcode,
    operator::{Descriptor, Encoding},
};

use crate::compiler::{
    device::NativeDeviceTask,
    native_matmul::{
        MatmulPlan, MatrixOutput, emit_callable_shared, forms,
        schedule::{self, Factor, Matrix, Post, Product, Run, Schedule, Slot},
    },
};

use super::rows::{self, Address, Form as RowForm, View};
pub use crate::consts::compiler::lower::rngd::dpe::PROGRAMS;
use crate::consts::compiler::lower::rngd::dpe::{
    DIAGONAL_ROWS, DIAGONAL_WEIGHT_BYTES, IDENTITY, POSITION_PAD, STATIONARY_K,
};

/// One call of a stage of sums of products.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// Rows M of X and Y.
    pub rows: u64,
    /// Channels N: rows of W, columns of Y.
    pub channels: u64,
    /// Reduction length K.
    pub columns: u64,
    pub output: MatrixOutput,
    /// X, W and Y bases and the X and W row strides are 32-byte multiples.
    pub aligned: bool,
    /// W lies in HBM rather than lead SCM.
    pub weights_in_hbm: bool,
    /// Y lies in HBM rather than lead SCM.
    pub output_in_hbm: bool,
}

/// The walk one call takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Form {
    /// K = 0, M = 0 or N = 0: zero rows, no products.
    Empty,
    /// Weight-stationary panels of `channels` per slice.
    Stationary { channels: u64 },
    /// One-row narrow slices of `channels` per slice.
    Narrow { channels: u64 },
    /// One input row in the TRF, the weights streamed through the DPE.
    Streamed,
    /// K split over the slices of a group; `parts` in slice order.
    Groups { parts: Vec<(u64, u64)> },
    /// The lead core's column loop.
    Core,
}

/// How the products of one output value add up.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Accumulation {
    /// MAC roots of `1 << depth` products, exponent-zero operands
    /// contributing nothing.
    Roots { depth: u8 },
    /// IEEE FP32 products added one at a time.
    Columns,
}

/// The accumulation order of one call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    /// `(first column, columns)` in fold order.
    pub parts: Vec<(u64, u64)>,
    pub accumulation: Accumulation,
}

fn element_bytes(output: MatrixOutput) -> u64 {
    match output {
        MatrixOutput::F32 => 4,
        MatrixOutput::Bf16 => 2,
    }
}

/// The form [`emit_callable_shared`] built with `plan` and the call's K among
/// its widths runs for `call`: its compile-time blocks and its run-time
/// admissions, in its own order.
pub fn form(call: &Call, plan: &MatmulPlan) -> Form {
    let (k, layout) = (call.columns, plan.stationary);
    if k == 0 || call.rows == 0 || call.channels == 0 {
        return Form::Empty;
    }
    let pes = forms::pes(plan);
    let one_row = plan.max_rows == Some(1);
    // One-row buckets stream the weights of K wider than a stationary panel;
    // a call the streamed walk declines continues at its width.
    let mut streamed_width = false;
    if one_row && k > forms::STATIONARY_MAX_K && forms::streamed_width(k) {
        if forms::streamed_accepts(
            k,
            call.rows,
            call.channels,
            element_bytes(call.output),
            pes,
            call.aligned,
            call.weights_in_hbm,
            call.output_in_hbm,
        ) {
            return Form::Streamed;
        }
        streamed_width = !plan.one_row_groups;
    }
    let stationary = [MatrixOutput::F32, MatrixOutput::Bf16]
        .map(|output| forms::stationary_channels(k, output, layout, None));
    let groups = (forms::groups_enabled(layout) && !streamed_width)
        .then(|| forms::group_parts(k, layout))
        .flatten();
    let narrow_groups = (forms::narrow_groups(layout)
        || (!one_row && forms::whole_groups(k)))
        && groups.is_some();
    if let [Some(_), Some(_)] = stationary
        && !narrow_groups
    {
        let mut slice = stationary
            [usize::from(call.output == MatrixOutput::Bf16)]
        .unwrap_or(0);
        let mut narrow = false;
        if one_row && plan.narrow_mac_rows > 0 {
            let narrow_blocks =
                [MatrixOutput::F32, MatrixOutput::Bf16].map(|output| {
                    forms::stationary_channels(
                        k,
                        output,
                        layout,
                        Some(plan.narrow_mac_rows),
                    )
                });
            if let [Some(f32_channels), Some(bf16_channels)] = narrow_blocks
                && call.channels <= 64 * pes * 2 * plan.narrow_mac_rows
            {
                slice = if call.output == MatrixOutput::Bf16 {
                    bf16_channels
                } else {
                    f32_channels
                };
                narrow = true;
            }
        }
        if slice == 0 || call.channels % slice != 0 || !call.aligned {
            return Form::Core;
        }
        return if narrow {
            Form::Narrow { channels: slice }
        } else {
            Form::Stationary { channels: slice }
        };
    }
    if let Some((parts, counts)) = groups {
        let admitted = call.aligned
            && counts
                .iter()
                .any(|&entries| call.channels % (8 * entries * pes) == 0);
        return if admitted {
            Form::Groups { parts }
        } else {
            Form::Core
        };
    }
    Form::Core
}

/// The accumulation of `form` over K = `columns`, the root depth read from
/// the Main image the form's block carries.
pub fn order(
    form: &Form,
    columns: u64,
    output: MatrixOutput,
    plan: &MatmulPlan,
) -> Order {
    let whole = vec![(0, columns)];
    let roots = |depth: Option<u8>| {
        depth.map_or(Accumulation::Columns, |depth| Accumulation::Roots {
            depth,
        })
    };
    match form {
        Form::Empty => Order {
            parts: Vec::new(),
            accumulation: Accumulation::Columns,
        },
        Form::Stationary { .. } => Order {
            parts: whole,
            accumulation: roots(forms::stationary_depth(columns, output, None)),
        },
        Form::Narrow { .. } => Order {
            parts: whole,
            accumulation: roots(forms::stationary_depth(
                columns,
                output,
                Some(plan.narrow_mac_rows),
            )),
        },
        Form::Streamed => Order {
            parts: whole,
            accumulation: roots(forms::streamed_depth(columns)),
        },
        Form::Groups { parts } => Order {
            parts: parts.clone(),
            accumulation: roots(forms::group_depth(
                columns,
                output,
                plan.stationary,
            )),
        },
        Form::Core => Order {
            parts: whole,
            accumulation: Accumulation::Columns,
        },
    }
}

fn bf16_value(bits: u16) -> f32 {
    f32::from_bits(u32::from(bits) << 16)
}

/// FP32 to BF16, nearest even; a NaN keeps its sign and becomes quiet.
pub(crate) fn to_bf16(value: f32) -> u16 {
    let bits = value.to_bits();
    if value.is_nan() {
        return ((bits >> 16) | 0x40) as u16;
    }
    ((bits + 0x7fff + ((bits >> 16) & 1)) >> 16) as u16
}

impl Order {
    /// One output value: `Σ_k x[k]·w[k]` over the order's parts.
    pub fn dot(&self, x: &[u16], w: &[u16]) -> f32 {
        let mut total: Option<f32> = None;
        for &(first, columns) in &self.parts {
            let (first, end) = (first as usize, (first + columns) as usize);
            let partial = match self.accumulation {
                Accumulation::Columns => {
                    let mut sum = 0.0_f32;
                    for index in first..end {
                        sum += bf16_value(x[index]) * bf16_value(w[index]);
                    }
                    sum
                }
                Accumulation::Roots { depth } => {
                    let width = 1_usize << depth;
                    let mut sum: Option<f32> = None;
                    let (mut xs, mut ws) = ([0_u32; 64], [0_u32; 64]);
                    let mut start = first;
                    while start < end {
                        let stop = (start + width).min(end);
                        for (slot, index) in (start..stop).enumerate() {
                            xs[slot] = u32::from(x[index]);
                            ws[slot] = u32::from(w[index]);
                        }
                        let value = root(
                            Format::BF16,
                            &xs[..stop - start],
                            &ws[..stop - start],
                        );
                        sum = Some(sum.map_or(value, |sum| sum + value));
                        start = stop;
                    }
                    sum.unwrap_or(0.0)
                }
            };
            total = Some(total.map_or(partial, |total| total + partial));
        }
        total.unwrap_or(0.0)
    }

    /// `Y[m, n]` as the output element's little-endian bytes, row-major,
    /// over X `[rows, columns]` and W `[channels, columns]` of BF16 bits.
    pub fn rows(
        &self,
        x: &[u16],
        w: &[u16],
        rows: usize,
        channels: usize,
        columns: usize,
        output: MatrixOutput,
    ) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            rows * channels * element_bytes(output) as usize,
        );
        for row in 0..rows {
            let input = &x[row * columns..(row + 1) * columns];
            for channel in 0..channels {
                let value = self
                    .dot(input, &w[channel * columns..(channel + 1) * columns]);
                match output {
                    MatrixOutput::F32 => {
                        bytes.extend_from_slice(&value.to_le_bytes())
                    }
                    MatrixOutput::Bf16 => {
                        bytes.extend_from_slice(&to_bf16(value).to_le_bytes())
                    }
                }
            }
        }
        bytes
    }
}

/// The matrix body of one stage over the reduction lengths `columns`; its
/// entry takes X, W, Y, M, N, K and the row strides in X10..X17 and the output
/// element in X9 (0 FP32, 1 BF16).
pub fn body(
    columns: &[u64],
    plan: MatmulPlan,
) -> Result<NativeDeviceTask, String> {
    emit_callable_shared(columns, plan)
}

pub(crate) fn convolve_program(
    form: &RowForm,
    unit: &mut rows::Unit,
) -> Result<bool, String> {
    if form.row != Opcode::Convolve {
        return Ok(false);
    }
    let pes = usize::from(unit.pes());
    let Ok(plan) = convolve(form, pes, &mut |bytes| unit.scratch(bytes)) else {
        return Ok(false);
    };
    plan.schedule.into_unit(unit)?;
    Ok(true)
}

pub(crate) fn grouped_program(
    form: &RowForm,
    unit: &mut rows::Unit,
) -> Result<bool, String> {
    if form.row != Opcode::GemmGrouped {
        return Ok(false);
    }
    let pes = usize::from(unit.pes());
    let Ok(plan) = gemm_grouped(form, pes, &mut |bytes| unit.scratch(bytes))
    else {
        return Ok(false);
    };
    plan.schedule.into_unit(unit)?;
    Ok(true)
}

pub(crate) fn gemm_program(form: &RowForm, unit: &mut rows::Unit) -> Result<bool, String> {
    if form.row != Opcode::Gemm {
        return Ok(false);
    }
    let pes = usize::from(unit.pes());
    let Ok(plan) = gemm(form, pes, &mut |bytes| unit.scratch(bytes)) else {
        return Ok(false);
    };
    plan.schedule.into_unit(unit)?;
    Ok(true)
}

pub(crate) fn attend_program(
    form: &RowForm,
    unit: &mut rows::Unit,
) -> Result<bool, String> {
    if form.row != Opcode::Attend {
        return Ok(false);
    }
    let pes = usize::from(unit.pes());
    let Ok(plan) = attend(form, pes, &mut |bytes| unit.scratch(bytes)) else {
        return Ok(false);
    };
    plan.schedule.into_unit(unit)?;
    Ok(true)
}

/// The form of one descriptor whose operands sit at their guest addresses
/// in linear memory.
pub(crate) fn linear_form(words: &[u64]) -> Option<RowForm> {
    let descriptor = Descriptor::read(words)?;
    let row = Opcode::from_tag(descriptor.head.tag)?;
    let operands = (0..usize::from(descriptor.head.operands))
        .map(|slot| {
            descriptor.operand(slot).map(|operand| {
                View::of(operand, Address::linear(operand.address))
            })
        })
        .collect();
    let attributes = (0..usize::from(descriptor.head.attributes))
        .map(|index| descriptor.attribute(index))
        .collect();
    Some(RowForm {
        row,
        operands,
        attributes,
    })
}

/// The static command schedule of one operator row and the walks it takes,
/// one label per product (`walk MxNxK`).
#[derive(Clone, Debug, Default)]
pub struct Plan {
    pub schedule: Schedule,
    pub walks: Vec<String>,
}

fn identity() -> Vec<u8> {
    let mut bytes = vec![0_u8; (IDENTITY * IDENTITY * 2) as usize];
    for row in 0..IDENTITY as usize {
        bytes[2 * (row * IDENTITY as usize + row)..][..2]
            .copy_from_slice(&0x3f80_u16.to_le_bytes());
    }
    bytes
}

/// A factor encoding's element bytes and the conversion that brings it to
/// BF16 rows; `None` outside the factors the DPE takes.
fn factor_of(encoding: Encoding) -> Option<(i64, Option<Factor>)> {
    Some(match encoding {
        Encoding::Bf16 => (2, None),
        Encoding::F32 => (4, Some(Factor::F32)),
        Encoding::F8E4m3 => (1, Some(Factor::E4m3)),
        Encoding::F8E5m2 => (1, Some(Factor::E5m2)),
        _ => return None,
    })
}

fn output_of(encoding: Encoding) -> Option<MatrixOutput> {
    match encoding {
        Encoding::F32 => Some(MatrixOutput::F32),
        Encoding::Bf16 => Some(MatrixOutput::Bf16),
        _ => None,
    }
}

/// The DPE walks of a product, by cost-model class.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Walk {
    Stationary,
    Groups,
}

impl Walk {
    fn class(self) -> &'static str {
        match self {
            Self::Stationary => "matrix.stationary",
            Self::Groups => "matrix.groups",
        }
    }
}

/// The walk of `product`: among the walks whose rules hold, the least
/// estimate of the target's calibrated cost model (classes
/// `matrix.stationary`, `matrix.groups`: work `M·N·K`, bytes of the three
/// matrices); without estimates, the K-group walk for K of whole
/// eight-slice groups over 16 rows or more, else the first that holds.
fn walk(product: &Product, pes: usize) -> Option<Walk> {
    let walks = [
        (Walk::Stationary, schedule::stationary_admits(product)),
        (Walk::Groups, schedule::groups_admits(product, pes)),
    ]
    .into_iter()
    .filter_map(|(walk, holds)| holds.then_some(walk))
    .collect::<Vec<_>>();
    if walks.len() < 2 {
        return walks.first().copied();
    }
    let target = crate::compiler::target::current();
    let element = if product.element == MatrixOutput::F32 {
        4.0
    } else {
        2.0
    };
    let (m, n, k) = (
        product.rows as f64,
        product.channels as f64,
        product.columns as f64,
    );
    let estimate = |walk: Walk| {
        target.costs.estimate(&crate::target::cost::Op {
            class: walk.class().to_owned(),
            dtype: String::from("bf16"),
            shape: vec![product.rows, product.channels, product.columns],
            work: m * n * k,
            bytes: 2.0 * (m + n) * k + element * m * n,
        })
    };
    let estimates = walks
        .iter()
        .map(|&walk| estimate(walk).map(|seconds| (walk, seconds)))
        .collect::<Option<Vec<_>>>();
    match estimates {
        Some(estimates) => estimates
            .into_iter()
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(walk, _)| walk),
        None => Some(if product.rows >= 16 {
            Walk::Groups
        } else {
            Walk::Stationary
        }),
    }
}

/// The products of one batch point: the walk that takes it, appended to
/// `plan`.
fn product(
    plan: &mut Plan,
    product: &Product,
    pes: usize,
) -> Result<(), String> {
    let label =
        format!("{}x{}x{}", product.rows, product.channels, product.columns);
    match walk(product, pes) {
        Some(Walk::Stationary) => {
            schedule::stationary(&mut plan.schedule, product, pes)?;
            plan.walks.push(format!("stationary {label}"));
        }
        Some(Walk::Groups) => {
            schedule::groups(&mut plan.schedule, product, pes)?;
            plan.walks.push(format!("groups {label}"));
        }
        None => return Err(format!("no DPE walk takes {label} on {pes} PEs")),
    }
    Ok(())
}

/// The MXFP4 exponent operand of a `Gemm` whose B holds E2M1 codes: the
/// first E8M0 operand past the row's own slots.
fn exponents(form: &RowForm) -> Option<View> {
    (4..form.operands.len())
        .find_map(|slot| {
            form.operand(slot)
                .filter(|view| view.encoding == Encoding::E8m0)
        })
        .copied()
}

/// Bytes of the scratch span [`gemm`] takes for `form`: `Bᵀ` of one batch
/// point when B walks N at unit stride, and the BF16 rows of converted
/// factors.
pub(crate) fn gemm_scratch(form: &RowForm) -> u64 {
    let (Some(a), Some(b), Some(y)) =
        (form.operand(0), form.operand(1), form.operand(2))
    else {
        return 0;
    };
    let rank = y.rank;
    if rank < 2 || a.rank != rank || b.rank != rank {
        return 0;
    }
    let (m, n, k) = (
        y.extents[rank - 2],
        y.extents[rank - 1],
        a.extents[rank - 1],
    );
    let rows = m * y.extents[..rank - 2].iter().product::<u64>();
    let pitch = |columns: u64| (2 * columns).next_multiple_of(32);
    // The FP32 sums of the K parts before the last ([`k_parts`] over the
    // fewest PEs it parts rows for).
    let sums = if k_parts(rows, n, k, 2).is_some() {
        (rows * n * 4).next_multiple_of(256)
    } else {
        0
    };
    let mut bytes = (n * pitch(k)).next_multiple_of(256) + sums;
    let converts = |encoding: Encoding| {
        factor_of(encoding).is_some_and(|(_, convert)| convert.is_some())
    };
    if converts(b.encoding) {
        bytes += (k.max(n) * pitch(k.max(n))).next_multiple_of(256);
    }
    if converts(a.encoding) {
        bytes += (rows * pitch(k)).next_multiple_of(256);
    }
    bytes
}

/// The K parts of a product whose K passes the stationary walk's
/// [`STATIONARY_K`] columns and whose rows the fused PEs part (64 rows per
/// PE or more, every channel in one PE's 64 slices): parts of
/// [`STATIONARY_K`] columns and the rest, `(first column, columns)`. Each
/// part runs the stationary walk; the vector units add each part's FP32
/// sums to the parts' before.
fn k_parts(
    rows: u64,
    channels: u64,
    columns: u64,
    pes: usize,
) -> Option<Vec<(u64, u64)>> {
    if columns <= STATIONARY_K
        || columns % 16 != 0
        || pes < 2
        || rows < 64 * pes as u64
        || channels % 16 != 0
        || channels.div_ceil(16) > 64
        || std::env::var("POLYTIME_K_PARTS").is_ok_and(|value| value == "0")
    {
        return None;
    }
    let mut parts = Vec::new();
    let mut first = 0;
    while first < columns {
        let width = STATIONARY_K.min(columns - first);
        parts.push((first, width));
        first += width;
    }
    Some(parts)
}

/// The static schedule of one `Gemm` row: `Y[.., m, n] = Σ_k A[.., m, k] ·
/// B[.., k, n]` on the DPE.
///
/// Rules (ranks, extents, strides and encodings alone): A unit stride along
/// K; Y unit stride along N, F32 or BF16; B unit stride along K (the
/// weights walk its rows of N), or unit stride along N, where an identity
/// product on the DPE writes `Bᵀ` into scratch in 64-column blocks first;
/// BF16 factors as they are, FP32 and FP8 (E4M3, E5M2) factors as BF16 rows
/// the vector units write into scratch first, E2M1 B codes with an E8M0
/// exponent operand (MXFP4) as BF16 rows of the vector units'
/// dequantization; alpha by the vector units after the sums, beta 0; a bias
/// of one run of N per batch point added by the vector units. Batch axes
/// that B broadcasts and A and Y walk as a continuation of M join M; every
/// other batch point is its own product. Rows, bases and strides on 32-byte
/// boundaries. `scratch` answers the address of a span of linear memory of
/// the bytes asked.
pub fn gemm(
    form: &RowForm,
    pes: usize,
    scratch: &mut dyn FnMut(u64) -> Address,
) -> Result<Plan, String> {
    if form.row != Opcode::Gemm {
        return Err(String::from("row other than Gemm"));
    }
    let operand = |slot: usize| {
        form.operand(slot)
            .copied()
            .ok_or_else(|| format!("Gemm operand {slot} absent"))
    };
    let (a, b, y) = (operand(0)?, operand(1)?, operand(2)?);
    let bias = form.operand(3).copied();
    let (alpha, beta) = (form.attribute(0), form.attribute(1));
    if f64::from_bits(beta) != 0.0 {
        return Err(String::from("Gemm beta"));
    }
    let alpha = (alpha != 0 && f64::from_bits(alpha) != 1.0)
        .then(|| f64::from_bits(alpha) as f32);
    let mxfp4 = if b.encoding == Encoding::E2m1 {
        Some(
            exponents(form)
                .ok_or("Gemm E2M1 codes without an E8M0 exponent operand")?,
        )
    } else {
        None
    };
    let (Some((a_bytes, a_convert)), Some((b_bytes, b_convert))) = (
        factor_of(a.encoding),
        if mxfp4.is_some() {
            Some((1, None))
        } else {
            factor_of(b.encoding)
        },
    ) else {
        return Err(format!(
            "Gemm factors {:?} x {:?}",
            a.encoding, b.encoding
        ));
    };
    let element = output_of(y.encoding)
        .ok_or_else(|| format!("Gemm output {:?}", y.encoding))?;
    let rank = y.rank;
    if rank < 2 || a.rank != rank || b.rank != rank {
        return Err(String::from("Gemm ranks"));
    }
    let (m, n, k) = (
        y.extents[rank - 2],
        y.extents[rank - 1],
        a.extents[rank - 1],
    );
    if a.extents[rank - 2] != m
        || b.extents[rank - 2] != k
        || b.extents[rank - 1] != n
    {
        return Err(String::from("Gemm extents"));
    }
    if m == 0 || n == 0 || k == 0 {
        return Err(String::from("Gemm of no elements"));
    }
    let y_bytes = if element == MatrixOutput::F32 { 4 } else { 2 };
    if (k > 1 && a.strides[rank - 1] != 1)
        || (n > 1 && y.strides[rank - 1] != 1)
    {
        return Err(String::from(
            "Gemm A along K or Y along N off unit stride",
        ));
    }
    let transposed = !(k == 1 || b.strides[rank - 2] == 1);
    if transposed && n > 1 && b.strides[rank - 1] != 1 {
        return Err(String::from("Gemm B off unit stride along K and N"));
    }
    if mxfp4.is_some() && transposed {
        return Err(String::from("Gemm MXFP4 codes off unit stride along K"));
    }
    // The bias: one run of N along its last axis, broadcast over M.
    let bias_bytes = match bias {
        None => 0,
        Some(bias) => {
            if bias.rank != rank
                || bias.extents[rank - 2] != 1
                || (n > 1 && bias.strides[rank - 1] != 1)
                || bias.extents[rank - 1] != n
            {
                return Err(String::from(
                    "Gemm bias off one run of N per batch point",
                ));
            }
            match bias.encoding {
                Encoding::F32 => 4_i64,
                Encoding::Bf16 => 2,
                other => return Err(format!("Gemm bias {other:?}")),
            }
        }
    };
    // Batch axes: the ones B broadcasts next to M join M while A and Y
    // continue their rows; the rest enumerate products.
    let broadcast = |view: &View, axis: usize| {
        view.extents[axis] == 1 || view.strides[axis] == 0
    };
    let (mut rows, mut a_row, mut y_row) =
        (m, a.strides[rank - 2], y.strides[rank - 2]);
    let mut outer = rank - 2;
    while outer > 0 {
        let axis = outer - 1;
        let extent = y.extents[axis];
        if extent > 1
            && (!broadcast(&b, axis)
                || bias.is_some_and(|bias| !broadcast(&bias, axis))
                || mxfp4.is_some())
        {
            break;
        }
        if extent > 1
            && (a.extents[axis] != extent
                || (rows > 1
                    && (a.strides[axis] != rows as i64 * a_row
                        || y.strides[axis] != rows as i64 * y_row)))
        {
            break;
        }
        if extent > 1 && rows == 1 {
            a_row = a.strides[axis];
            y_row = y.strides[axis];
        }
        rows *= extent;
        outer = axis;
    }
    // Scratch: Bᵀ (or B's BF16 rows), converted B rows before the
    // transposing product, A's BF16 rows.
    let pitch = |columns: u64| (2 * columns).next_multiple_of(32);
    // K past the stationary walk over rows the PEs part: the stationary
    // walk over K parts, FP32 sums of the parts before the last in scratch.
    let parted = (!transposed
        && a_convert.is_none()
        && b_convert.is_none()
        && mxfp4.is_none()
        && alpha.is_none())
    .then(|| {
        k_parts(m * y.extents[..rank - 2].iter().product::<u64>(), n, k, pes)
    })
    .flatten();
    let needs_scratch = transposed
        || a_convert.is_some()
        || b_convert.is_some()
        || mxfp4.is_some()
        || parted.is_some();
    let base = if needs_scratch {
        Some(scratch(gemm_scratch(form)))
    } else {
        None
    };
    let region = |offset: u64| base.map(|base| base.offset(offset as i64));
    let b_region = region(0);
    let b_narrow = region((n * pitch(k)).next_multiple_of(256));
    let a_region = region(
        (n * pitch(k)).next_multiple_of(256)
            + if b_convert.is_some() {
                (k.max(n) * pitch(k.max(n))).next_multiple_of(256)
            } else {
                0
            },
    );
    let mut plan = Plan::default();
    let identity_block = if transposed {
        Some(plan.schedule.place(&identity(), 256))
    } else {
        None
    };
    let points = y.extents[..outer].iter().product::<u64>();
    // The element offset of batch point `point` (row-major over the outer
    // axes) in `view`.
    let at_point = |view: &View, point: u64| -> i64 {
        let mut rest = point;
        let mut offset = 0_i64;
        for axis in (0..outer).rev() {
            let at = rest % y.extents[axis];
            rest /= y.extents[axis];
            if view.extents[axis] != 1 {
                offset += at as i64 * view.strides[axis];
            }
        }
        offset
    };
    let linear = |view: &View| {
        (0..points).all(|point| {
            at_point(view, point) == point as i64 * at_point(view, 1)
        })
    };
    let plain = a_convert.is_none()
        && b_convert.is_none()
        && mxfp4.is_none()
        && bias.is_none();
    // Batch points of few rows each over a B of their own whose channel
    // rows continue the point before: one product over the stacked rows
    // and channels, its diagonal blocks copied into Y.
    if points >= 2
        && plain
        && !transposed
        && rows * points <= DIAGONAL_ROWS
        && points * n * k * 2 <= DIAGONAL_WEIGHT_BYTES
        && linear(&a)
        && linear(&b)
        && linear(&y)
        && (rows == 1 || at_point(&a, 1) == rows as i64 * a_row)
        && (n == 1 || at_point(&b, 1) == n as i64 * b.strides[rank - 1])
    {
        let a_stride = if rows > 1 { a_row } else { at_point(&a, 1) };
        let b_stride = if n > 1 {
            b.strides[rank - 1]
        } else {
            at_point(&b, 1)
        };
        if a_stride > 0 && b_stride > 0 {
            let channels = n * points;
            let width = (channels * y_bytes as u64).next_multiple_of(32);
            let sums = scratch(rows * points * width);
            let fused = Product {
                rows: rows * points,
                channels,
                columns: k,
                input: Matrix::of(a.at, (a_stride * a_bytes) as u64),
                weights: Matrix::of(b.at, (b_stride * b_bytes) as u64),
                output: Matrix::of(sums, width),
                element,
                post: [
                    alpha.map(|alpha| Post::Mul(Run::Constant(alpha))),
                    None,
                    None,
                ],
            };
            product(&mut plan, &fused, pes)?;
            schedule::diagonal(
                &mut plan.schedule,
                sums,
                width,
                y.at,
                (y_row * y_bytes) as u64,
                (at_point(&y, 1) * y_bytes) as u64,
                points,
                rows,
                n * y_bytes as u64,
            )?;
            plan.walks.push(format!("diagonal {points}x{rows}"));
            return Ok(plan);
        }
    }
    // A transposed B whose rows over K continue across the batch points:
    // one transposing product per 64 columns writes every point's `Bᵀ`,
    // point p's K columns from column p·K.
    let joint = (points >= 2
        && transposed
        && plain
        && linear(&b)
        && k % 16 == 0
        && at_point(&b, 1) == k as i64 * b.strides[rank - 2])
        .then(|| (scratch(n * pitch(k * points)), pitch(k * points)));
    if let Some((joint_at, joint_pitch)) = joint {
        let identity = identity_block.ok_or("identity block")?;
        let rows_k = Matrix::of(
            b.at,
            if k > 1 {
                (b_bytes * b.strides[rank - 2]) as u64
            } else {
                0
            },
        );
        let mut block = 0;
        while block < n {
            let width = (n - block).min(IDENTITY);
            let t = Product {
                rows: width,
                channels: k * points,
                columns: width,
                input: Matrix {
                    at: Address::block(identity),
                    stride: 2 * IDENTITY,
                    align: 256,
                },
                weights: rows_k.offset(2 * block),
                output: Matrix::of(
                    joint_at.offset((block * joint_pitch) as i64),
                    joint_pitch,
                ),
                element: MatrixOutput::Bf16,
                post: [None; 3],
            };
            product(&mut plan, &t, pes)?;
            block += width;
        }
    }
    let mut index = vec![0_u64; outer];
    for point in 0..points {
        let offset = |view: &View| {
            index
                .iter()
                .enumerate()
                .map(|(axis, &at)| {
                    if view.extents[axis] == 1 {
                        0
                    } else {
                        at as i64 * view.strides[axis]
                    }
                })
                .sum::<i64>()
        };
        let (ea, eb, ey) = (offset(&a), offset(&b), offset(&y));
        let bias_run = bias.map(|view| {
            Post::Add(Run::Channels {
                at: view.at.offset(offset(&view) * bias_bytes),
                wide: bias_bytes == 4,
            })
        });
        let row_bytes = |stride: i64, bytes: i64| {
            if rows > 1 { (stride * bytes) as u64 } else { 0 }
        };
        let mut input =
            Matrix::of(a.at.offset(a_bytes * ea), row_bytes(a_row, a_bytes));
        if let Some(convert) = a_convert {
            let target = Matrix::of(a_region.ok_or("scratch")?, pitch(k));
            schedule::convert(
                &mut plan.schedule,
                convert,
                &input,
                rows,
                k,
                &target,
                pes,
            )?;
            plan.walks.push(format!("convert {convert:?} {rows}x{k}"));
            input = Matrix {
                stride: if rows > 1 { pitch(k) } else { 0 },
                ..target
            };
        }
        let output =
            Matrix::of(y.at.offset(ey * y_bytes), row_bytes(y_row, y_bytes));
        let qb = b.at.offset(b_bytes * eb);
        let weights = if let Some((joint_at, joint_pitch)) = joint {
            Matrix::of(joint_at.offset((point * k * 2) as i64), joint_pitch)
        } else if transposed {
            let scratch = b_region.ok_or("scratch")?;
            let identity = identity_block.ok_or("identity block")?;
            // B rows over K: N elements each.
            let mut rows_k = Matrix::of(
                qb,
                if k > 1 {
                    (b_bytes * b.strides[rank - 2]) as u64
                } else {
                    0
                },
            );
            if let Some(convert) = b_convert {
                let target = Matrix::of(b_narrow.ok_or("scratch")?, pitch(n));
                schedule::convert(
                    &mut plan.schedule,
                    convert,
                    &rows_k,
                    k,
                    n,
                    &target,
                    pes,
                )?;
                plan.walks.push(format!("convert {convert:?} {k}x{n}"));
                rows_k = Matrix {
                    stride: if k > 1 { pitch(n) } else { 0 },
                    ..target
                };
            }
            let mut block = 0;
            while block < n {
                let width = (n - block).min(IDENTITY);
                let t = Product {
                    rows: width,
                    channels: k,
                    columns: width,
                    input: Matrix {
                        at: Address::block(identity),
                        stride: 2 * IDENTITY,
                        align: 256,
                    },
                    weights: rows_k.offset(2 * block),
                    output: Matrix::of(
                        scratch.offset((block * pitch(k)) as i64),
                        pitch(k),
                    ),
                    element: MatrixOutput::Bf16,
                    post: [None; 3],
                };
                product(&mut plan, &t, pes)?;
                block += width;
            }
            Matrix::of(scratch, pitch(k))
        } else if let Some(scales) = mxfp4 {
            // Codes: two to a byte; exponents: one byte per 32 codes.
            let codes = Matrix::of(
                b.at.offset(eb / 2),
                (b.strides[rank - 1] / 2) as u64,
            );
            let exponents = Matrix::of(
                scales.at.offset(offset(&scales)),
                scales.strides[rank - 1] as u64,
            );
            let target = Matrix::of(b_region.ok_or("scratch")?, pitch(k));
            schedule::dequantize_mxfp4(
                &mut plan.schedule,
                &codes,
                &exponents,
                n,
                k,
                &target,
                pes,
            )?;
            plan.walks.push(format!("mxfp4 {n}x{k}"));
            Matrix {
                stride: if n > 1 { pitch(k) } else { 0 },
                ..target
            }
        } else {
            let weights = Matrix::of(
                qb,
                if n > 1 {
                    (b_bytes * b.strides[rank - 1]) as u64
                } else {
                    0
                },
            );
            if let Some(convert) = b_convert {
                let target = Matrix::of(b_region.ok_or("scratch")?, pitch(k));
                schedule::convert(
                    &mut plan.schedule,
                    convert,
                    &weights,
                    n,
                    k,
                    &target,
                    pes,
                )?;
                plan.walks.push(format!("convert {convert:?} {n}x{k}"));
                Matrix {
                    stride: if n > 1 { pitch(k) } else { 0 },
                    ..target
                }
            } else {
                weights
            }
        };
        let post = [
            alpha.map(|alpha| Post::Mul(Run::Constant(alpha))),
            bias_run,
            None,
        ];
        match parted
            .as_ref()
            .filter(|_| k_parts(rows, n, k, pes).is_some())
        {
            Some(parts) => {
                let sums = Matrix::of(
                    region((n * pitch(k)).next_multiple_of(256))
                        .ok_or("scratch")?,
                    4 * n,
                );
                for (index, &(first, columns)) in parts.iter().enumerate() {
                    let last = index + 1 == parts.len();
                    let earlier = (index > 0).then_some(Post::Add(Run::Rows {
                        at: sums.at,
                        stride: (4 * n) as i64,
                    }));
                    let part = Product {
                        rows,
                        channels: n,
                        columns,
                        input: input.offset(2 * first),
                        weights: weights.offset(2 * first),
                        output: if last {
                            output
                        } else {
                            Matrix {
                                stride: if rows > 1 { 4 * n } else { 0 },
                                ..sums
                            }
                        },
                        element: if last { element } else { MatrixOutput::F32 },
                        post: [
                            earlier,
                            if last { bias_run } else { None },
                            None,
                        ],
                    };
                    schedule::stationary(&mut plan.schedule, &part, pes)?;
                    plan.walks
                        .push(format!("stationary part {rows}x{n}x{columns}"));
                }
            }
            None => product(
                &mut plan,
                &Product {
                    rows,
                    channels: n,
                    columns: k,
                    input,
                    weights,
                    output,
                    element,
                    post,
                },
                pes,
            )?,
        }
        for axis in (0..outer).rev() {
            index[axis] += 1;
            if index[axis] < y.extents[axis] {
                break;
            }
            index[axis] = 0;
        }
    }
    Ok(plan)
}

/// Bytes of the scratch span [`gemm_grouped`] takes for `form`: one FP32
/// row per token and slot and one weight pattern per token and slot.
pub(crate) fn grouped_scratch(form: &RowForm) -> u64 {
    let (Some(x), Some(w), Some(route)) =
        (form.operand(0), form.operand(1), form.operand(2))
    else {
        return 0;
    };
    if x.rank != 2 || w.rank != 3 || route.rank != 2 {
        return 0;
    }
    let rows = route.extents[0] * route.extents[1];
    rows * (4 * w.extents[2]).next_multiple_of(256) + 256 * rows
}

/// The static schedule of one `GemmGrouped` row: per token t and slot s,
/// `x_t · W[route[t, s]]` on the DPE with the group's weights at the address
/// the route integer selects (an indexed descriptor field the stage entry
/// writes) into an FP32 row; then per token the vector units add each
/// slot's group bias (route-indexed), multiply by its route weight and sum
/// the slots in slot order ([`schedule::combine`]), or write each slot
/// (attribute 0 = 1).
///
/// Rules: X `[T, K]` BF16 with unit stride along K; W `[G, K, N]` BF16 with
/// unit stride along K; route `[T, S]` I32 or I64 at an invocation word,
/// its integers naming groups below G; weight `[T, S]` FP32; bias `[G, N]`
/// FP32 or BF16 with unit stride along N; Y `[T, N]` (or `[T, S, N]`) F32 or
/// BF16 with unit stride along N; N in whole flits up to 128 a slice.
pub fn gemm_grouped(
    form: &RowForm,
    pes: usize,
    scratch: &mut dyn FnMut(u64) -> Address,
) -> Result<Plan, String> {
    if form.row != Opcode::GemmGrouped {
        return Err(String::from("row other than GemmGrouped"));
    }
    let operand = |slot: usize| {
        form.operand(slot)
            .copied()
            .ok_or_else(|| format!("GemmGrouped operand {slot} absent"))
    };
    let (x, w, route, y) = (operand(0)?, operand(1)?, operand(2)?, operand(4)?);
    let (weight, bias) = (form.operand(3).copied(), form.operand(5).copied());
    let per_slot = form.attribute(0) == 1;
    if x.rank != 2 || w.rank != 3 || route.rank != 2 {
        return Err(String::from("GemmGrouped ranks"));
    }
    let (tokens, k) = (x.extents[0], x.extents[1]);
    let (groups, n) = (w.extents[0], w.extents[2]);
    let slots = route.extents[1];
    if w.extents[1] != k
        || route.extents[0] != tokens
        || tokens == 0
        || slots == 0
        || n == 0
        || k == 0
    {
        return Err(String::from("GemmGrouped extents"));
    }
    if x.encoding != Encoding::Bf16 || w.encoding != Encoding::Bf16 {
        return Err(format!(
            "GemmGrouped factors {:?} x {:?}",
            x.encoding, w.encoding
        ));
    }
    if (k > 1 && (x.strides[1] != 1 || w.strides[1] != 1))
        || (n > 1 && y.strides[y.rank - 1] != 1)
    {
        return Err(String::from("GemmGrouped rows off unit stride"));
    }
    let element = output_of(y.encoding)
        .ok_or_else(|| format!("GemmGrouped output {:?}", y.encoding))?;
    if y.rank != if per_slot { 3 } else { 2 } {
        return Err(String::from("GemmGrouped output rank"));
    }
    let index_bytes = match route.encoding {
        Encoding::I32 => 4_u8,
        Encoding::I64 => 8,
        other => return Err(format!("GemmGrouped route {other:?}")),
    };
    let rows::Base::Word(word) = route.at.base else {
        return Err(String::from(
            "GemmGrouped route outside the invocation words",
        ));
    };
    if weight.is_some_and(|weight| {
        weight.encoding != Encoding::F32 || weight.rank != 2
    }) {
        return Err(String::from("GemmGrouped route weights off FP32 [T, S]"));
    }
    let bias_bytes = match bias {
        None => 0,
        Some(bias)
            if bias.rank == 2
                && bias.extents == [groups, n, 1, 1, 1, 1]
                && (n == 1 || bias.strides[1] == 1) =>
        {
            match bias.encoding {
                Encoding::F32 => 4_i64,
                Encoding::Bf16 => 2,
                other => return Err(format!("GemmGrouped bias {other:?}")),
            }
        }
        Some(_) => return Err(String::from("GemmGrouped bias off [G, N]")),
    };
    let y_bytes = if element == MatrixOutput::F32 { 4 } else { 2 };
    // Each slot's product straight into Y when no step follows it.
    let direct = bias.is_none() && weight.is_none() && (per_slot || slots == 1);
    if !direct && (n % 16 != 0 || n.div_ceil(128) > 64 * pes as u64) {
        return Err(String::from(
            "GemmGrouped channels off the combining chunks",
        ));
    }
    let base = scratch(grouped_scratch(form));
    let row_bytes = (4 * n).next_multiple_of(256);
    let patterns = base.offset((tokens * slots * row_bytes) as i64);
    let mut plan = Plan::default();
    for t in 0..tokens {
        let mut combined = Vec::new();
        for s in 0..slots {
            let at = route.at.addend
                + i64::from(index_bytes)
                    * (t as i64 * route.strides[0]
                        + s as i64 * route.strides[1]);
            let select = |scale: i64| rows::Index {
                word,
                offset: at,
                bytes: index_bytes,
                scale,
            };
            let weights = Address {
                index: Some(select(2 * w.strides[0])),
                ..w.at
            };
            let row = base.offset(((t * slots + s) * row_bytes) as i64);
            let (output, out_element) = if direct {
                let offset = if per_slot {
                    t as i64 * y.strides[0] + s as i64 * y.strides[1]
                } else {
                    t as i64 * y.strides[0]
                };
                (y.at.offset(y_bytes * offset), element)
            } else {
                (row, MatrixOutput::F32)
            };
            let product_of = Product {
                rows: 1,
                channels: n,
                columns: k,
                input: Matrix::of(x.at.offset(2 * t as i64 * x.strides[0]), 0),
                weights: Matrix {
                    at: weights,
                    stride: 2 * w.strides[2] as u64,
                    align: weights.align(),
                },
                output: Matrix::of(output, 0),
                element: out_element,
                post: [None; 3],
            };
            product(&mut plan, &product_of, pes)?;
            let pattern = patterns.offset((256 * (t * slots + s)) as i64);
            if let Some(weight) = weight {
                schedule::scalar_pattern(
                    &mut plan.schedule,
                    weight.at.offset(
                        4 * (t as i64 * weight.strides[0]
                            + s as i64 * weight.strides[1]),
                    ),
                    pattern,
                )?;
            }
            combined.push(Slot {
                row,
                bias: bias.map(|bias| {
                    (
                        Address {
                            index: Some(select(bias_bytes * bias.strides[0])),
                            ..bias.at
                        },
                        bias_bytes == 4,
                    )
                }),
                weight: weight.map(|_| pattern),
            });
        }
        if !direct {
            let outputs = (0..if per_slot { slots } else { 1 })
                .map(|s| {
                    let offset = if per_slot {
                        t as i64 * y.strides[0] + s as i64 * y.strides[1]
                    } else {
                        t as i64 * y.strides[0]
                    };
                    y.at.offset(y_bytes * offset)
                })
                .collect::<Vec<_>>();
            schedule::combine(
                &mut plan.schedule,
                &combined,
                n,
                &outputs,
                !per_slot,
                element,
                pes,
            )?;
            plan.walks.push(format!("combine {slots}x{n}"));
        }
    }
    Ok(plan)
}

/// The spatial form of a `Convolve` row: (kernel, stride, pad, dilation)
/// per spatial axis, or `None` for a form these programs leave.
fn window(
    form: &RowForm,
    axes: usize,
    w: &View,
) -> Option<Vec<(u64, u64, u64, u64)>> {
    if form.attribute(0) != axes as u64 || form.attribute(10).max(1) != 1 {
        return None;
    }
    Some(
        (0..axes)
            .map(|axis| {
                (
                    w.extents[2 + axis],
                    form.attribute(1 + axis).max(1),
                    form.attribute(4 + axis),
                    form.attribute(7 + axis).max(1),
                )
            })
            .collect(),
    )
}

/// Bytes of the scratch span [`convolve`] takes for `form`.
pub(crate) fn convolve_scratch(form: &RowForm) -> u64 {
    let (Some(x), Some(w), Some(y)) =
        (form.operand(0), form.operand(1), form.operand(3))
    else {
        return 0;
    };
    if !(3..=4).contains(&x.rank) {
        return 0;
    }
    let positions: u64 = y.extents[2..y.rank].iter().product();
    let k: u64 = w.extents[1..w.rank].iter().product();
    let pitch = |columns: u64| (2 * columns).next_multiple_of(32);
    (positions * pitch(k))
        .max(positions * pitch(x.extents[1]))
        .next_multiple_of(256)
        + (positions * pitch(k)).next_multiple_of(256)
}

/// The static schedule of one `Convolve` row on the DPE, per batch point
/// `Y[o, p] = Σ_k W[o, k] · P[p, k]` over the patch rows P:
///
/// - pointwise kernels (every extent, stride and dilation 1, no padding): P is
///   X's `[C, positions]` read along positions, the transposing identity
///   product of [`gemm`] gives its rows;
/// - non-overlapping patches (stride = kernel, no padding, dilation 1): one
///   strided tensor DMA per batch point gathers the patch rows
///   ([`schedule::patches`]).
///
/// Rules: one or two spatial axes, one group, no bias; X `[B, C, ...]` and W
/// `[O, C, ...]` BF16 dense along their spatial axes, W dense over
/// `(c, ky, kx)`; Y `[B, O, ...]` F32 or BF16 dense along its spatial axes;
/// `C·kh·kw` and the output positions in whole flits.
pub fn convolve(
    form: &RowForm,
    pes: usize,
    scratch: &mut dyn FnMut(u64) -> Address,
) -> Result<Plan, String> {
    if form.row != Opcode::Convolve {
        return Err(String::from("row other than Convolve"));
    }
    let operand = |slot: usize| {
        form.operand(slot)
            .copied()
            .ok_or_else(|| format!("Convolve operand {slot} absent"))
    };
    let (x, w, y) = (operand(0)?, operand(1)?, operand(3)?);
    if form.operand(2).is_some() {
        return Err(String::from("Convolve bias"));
    }
    let axes = x.rank.saturating_sub(2);
    if !(1..=2).contains(&axes) || w.rank != x.rank || y.rank != x.rank {
        return Err(String::from("Convolve ranks"));
    }
    if x.encoding != Encoding::Bf16 || w.encoding != Encoding::Bf16 {
        return Err(format!(
            "Convolve factors {:?} x {:?}",
            x.encoding, w.encoding
        ));
    }
    let element = output_of(y.encoding)
        .ok_or_else(|| format!("Convolve output {:?}", y.encoding))?;
    let spatial = window(form, axes, &w)
        .ok_or("Convolve attributes outside one group")?;
    let (batch, channels, outputs) = (x.extents[0], x.extents[1], y.extents[1]);
    if w.extents[0] != outputs || w.extents[1] != channels {
        return Err(String::from("Convolve extents"));
    }
    // Dense spatial axes on every operand.
    let dense = |view: &View| {
        let mut step = 1_i64;
        (2..view.rank).rev().all(|axis| {
            let ok = view.extents[axis] == 1 || view.strides[axis] == step;
            step *= view.extents[axis] as i64;
            ok
        })
    };
    if !dense(&x)
        || !dense(&y)
        || !dense(&w)
        || w.strides[1] != w.extents[2..w.rank].iter().product::<u64>() as i64
    {
        return Err(String::from("Convolve operands off dense spatial axes"));
    }
    let positions: u64 = y.extents[2..y.rank].iter().product();
    let y_bytes = if element == MatrixOutput::F32 { 4 } else { 2 };
    let pointwise = spatial.iter().all(|&(kernel, stride, pad, dilation)| {
        (kernel, stride, pad, dilation) == (1, 1, 0, 1)
    });
    let patched = spatial.iter().enumerate().all(
        |(axis, &(kernel, stride, pad, dilation))| {
            stride == kernel
                && pad == 0
                && dilation == 1
                && y.extents[2 + axis] * kernel <= x.extents[2 + axis]
        },
    );
    let base = scratch(convolve_scratch(form));
    let mut plan = Plan::default();
    for b in 0..batch {
        let xb = x.at.offset(2 * b as i64 * x.strides[0]);
        let yb = y.at.offset(y_bytes * b as i64 * y.strides[0]);
        if pointwise {
            // A Gemm over the batch point: W [O, C] · X[b] [C, positions].
            let view = |at: Address,
                        encoding: Encoding,
                        extents: [u64; 2],
                        strides: [i64; 2],
                        role| {
                let mut v = View {
                    at,
                    encoding,
                    rank: 2,
                    extents: [1; 6],
                    strides: [0; 6],
                    role,
                };
                v.extents[..2].copy_from_slice(&extents);
                v.strides[..2].copy_from_slice(&strides);
                Some(v)
            };
            let gemm_form = RowForm {
                row: Opcode::Gemm,
                operands: vec![
                    view(
                        w.at,
                        w.encoding,
                        [outputs, channels],
                        [w.strides[0], w.strides[1]],
                        polyasm_format::operator::Role::Read,
                    ),
                    view(
                        xb,
                        x.encoding,
                        [channels, positions],
                        [x.strides[1], 1],
                        polyasm_format::operator::Role::Read,
                    ),
                    view(
                        yb,
                        y.encoding,
                        [outputs, positions],
                        [y.strides[1], 1],
                        polyasm_format::operator::Role::Write,
                    ),
                ],
                attributes: vec![0, 0],
            };
            let mut at_scratch = |_bytes: u64| base;
            let inner = gemm(&gemm_form, pes, &mut at_scratch)?;
            plan.schedule.append(&inner.schedule)?;
            plan.walks.extend(inner.walks);
        } else if patched {
            let (kh, kw) = if axes == 2 {
                (spatial[0].0, spatial[1].0)
            } else {
                (1, spatial[0].0)
            };
            let (oh, ow) = if axes == 2 {
                (y.extents[2], y.extents[3])
            } else {
                (1, y.extents[2])
            };
            let y_stride = if axes == 2 { x.strides[2] as u64 } else { 0 };
            let k = channels * kh * kw;
            let pitch = (2 * k).next_multiple_of(32);
            let rows = Matrix::of(base, pitch);
            schedule::patches(
                &mut plan.schedule,
                xb,
                channels,
                (x.strides[1] as u64, y_stride),
                (kh, kw),
                (oh, ow),
                &rows,
                pes,
            )?;
            plan.walks.push(format!("patches {positions}x{k}"));
            let product_of = Product {
                rows: outputs,
                channels: positions,
                columns: k,
                input: Matrix::of(w.at, (2 * w.strides[0]) as u64),
                weights: rows,
                output: Matrix::of(yb, (y_bytes * y.strides[1]) as u64),
                element,
                post: [None; 3],
            };
            product(&mut plan, &product_of, pes)?;
        } else {
            return Err(String::from(
                "Convolve window off pointwise and non-overlapping patches",
            ));
        }
    }
    Ok(plan)
}

/// The scratch layout of one `Attend` row: scores, `Vᵀ`, the length table
/// (`2A` entries), the position table (`L` entries; with several queries
/// eight phase tables of `periods` periods each) and the staged runs.
struct AttendSpace {
    transposed: u64,
    lengths: u64,
    positions: u64,
    /// Entries of one position period.
    period: u64,
    /// Periods of one phase table (1 with one query a product).
    periods: u64,
    staged: u64,
    bytes: u64,
}

impl AttendSpace {
    fn of(form: &RowForm) -> Option<Self> {
        let (q, k, v) = (form.operand(0)?, form.operand(1)?, form.operand(2)?);
        if q.rank != 4 || k.rank != 4 || v.rank != 4 {
            return None;
        }
        let [batch, queries, heads] =
            [q.extents[0], q.extents[1], q.extents[2]];
        let (keys, value_depth) = (k.extents[1], v.extents[3]);
        let per_query = queries == 1 || form.operand(6).is_some();
        let period = (POSITION_PAD + 2 * keys + 24).next_multiple_of(8);
        let (phases, periods) = if per_query {
            (1, 1)
        } else {
            (8, queries.div_ceil(8) + POSITION_PAD / 8 + 1)
        };
        let transposed =
            (batch * queries * heads * 2 * keys).next_multiple_of(256);
        let lengths =
            transposed + (value_depth * 2 * keys).next_multiple_of(256);
        let positions = lengths + (8 * keys).next_multiple_of(256);
        let staged =
            positions + (4 * period * periods * phases).next_multiple_of(256);
        // One staged run per image for the length, one per image and query
        // for the position.
        let bytes =
            staged + batch * (queries + 1) * (4 * keys).next_multiple_of(256);
        Some(Self {
            transposed,
            lengths,
            positions,
            period,
            periods,
            staged,
            bytes,
        })
    }
}

/// Bytes of the scratch span [`attend`] takes for `form`.
pub(crate) fn attend_scratch(form: &RowForm) -> u64 {
    AttendSpace::of(form).map_or(0, |space| space.bytes)
}

/// The address the stage entry forms from an integer operand element:
/// `at` plus `scale` times the integer, or `None` off an invocation word.
fn indexed(
    at: Address,
    view: &View,
    element: i64,
    scale: i64,
) -> Result<Address, String> {
    let bytes = match view.encoding {
        Encoding::I32 => 4_u8,
        Encoding::I64 => 8,
        other => return Err(format!("Attend integer operand {other:?}")),
    };
    let rows::Base::Word(word) = view.at.base else {
        return Err(String::from(
            "Attend integer operand outside the invocation words",
        ));
    };
    let index = rows::Index {
        word,
        offset: view.at.addend + i64::from(bytes) * element,
        bytes,
        scale,
    };
    Ok(Address {
        index: Some(index),
        ..at
    })
}

/// The static schedule of one `Attend` row on the tensor and vector units.
///
/// Scores `S = Q·Kᵀ` run on the DPE; the vector units scale them and add
/// the visibility runs, then round to BF16. A key past the image's length
/// or outside the query's causal and window range takes [`schedule::MASKED`]
/// from an FP32 table the schedule writes into scratch: the run of a query
/// at position `p` starts `p` entries before the table's origin, so the
/// stage entry turns the run-time length or position into the run's
/// address, and the run moves into aligned scratch by 4-byte fragments
/// (a run read straight into slice SRAM from 4 bytes past an 8-byte
/// boundary shifts). With several queries eight phase tables, each the
/// table shifted one entry on, repeat once per eight rows, so every row's
/// run sits on a 32-byte boundary. The softmax Mains turn every row into
/// BF16 probabilities in place; `Vᵀ` comes from the identity product;
/// `Y = P·V` on the DPE.
///
/// Products: one query (or a positions operand) takes the query heads of
/// one KV head as rows, one product per query; several queries without
/// positions take one head's queries as rows, the causal runs one entry
/// apart from row to row.
///
/// Rules: Q `[B, Q, H, D]`, K `[B, A, KV, D]`, V `[B, A, KV, DV]` BF16 with
/// unit stride along D and DV; Y `[B, Q, H, DV]` F32 or BF16, unit stride
/// along DV; A a multiple of 16 up to 4096; positions `[B, Q]` and lengths
/// `[B]` I32 or I64 at invocation words, lengths at most A and positions
/// below A (several queries take positions and lengths of their own one
/// query a product, or a causal or window bound from `A − Q` without
/// lengths); at most 16 query heads a KV head with one query, at most 16
/// queries with positions; an additive mask FP32 (or BF16 when its query
/// axis broadcasts) with unit stride along A; at most three steps of
/// scale, mask, position and length; no sinks or cap.
pub fn attend(
    form: &RowForm,
    pes: usize,
    scratch: &mut dyn FnMut(u64) -> Address,
) -> Result<Plan, String> {
    if form.row != Opcode::Attend {
        return Err(String::from("row other than Attend"));
    }
    let operand = |slot: usize| {
        form.operand(slot)
            .copied()
            .ok_or_else(|| format!("Attend operand {slot} absent"))
    };
    let (q, k, v, y) = (operand(0)?, operand(1)?, operand(2)?, operand(3)?);
    if form.operand(5).is_some() {
        return Err(String::from("Attend sinks"));
    }
    let mask = form.operand(4).copied();
    let (positions, lengths) =
        (form.operand(6).copied(), form.operand(7).copied());
    let scale = if form.attribute(0) == 0 {
        1.0
    } else {
        f64::from_bits(form.attribute(0))
    };
    if f64::from_bits(form.attribute(1)) != 0.0 {
        return Err(String::from("Attend cap"));
    }
    let (window, causal) = (form.attribute(2), form.attribute(3) == 1);
    if [q.encoding, k.encoding, v.encoding] != [Encoding::Bf16; 3] {
        return Err(format!(
            "Attend factors {:?} {:?} {:?}",
            q.encoding, k.encoding, v.encoding
        ));
    }
    let element = output_of(y.encoding)
        .ok_or_else(|| format!("Attend output {:?}", y.encoding))?;
    if q.rank != 4 || k.rank != 4 || v.rank != 4 || y.rank != 4 {
        return Err(String::from("Attend ranks"));
    }
    let [batch, queries, heads, depth] =
        [q.extents[0], q.extents[1], q.extents[2], q.extents[3]];
    let [keys, kv, value_depth] = [k.extents[1], k.extents[2], v.extents[3]];
    if kv == 0
        || heads % kv != 0
        || k.extents[3] != depth
        || v.extents[1] != keys
        || v.extents[2] != kv
        || y.extents[..4] != [batch, queries, heads, value_depth]
        || k.extents[0] != batch
        || v.extents[0] != batch
    {
        return Err(String::from("Attend extents"));
    }
    if positions
        .is_some_and(|p| p.rank != 2 || p.extents[..2] != [batch, queries])
        || lengths.is_some_and(|l| l.rank != 1 || l.extents[0] != batch)
    {
        return Err(String::from("Attend positions or lengths extents"));
    }
    let group = heads / kv;
    // One product per query: rows are the query heads of a KV head.
    let per_query = queries == 1 || positions.is_some();
    if keys % 16 != 0
        || keys > 4096
        || (per_query && (group > 16 || queries > 16))
    {
        return Err(format!(
            "Attend of {queries} queries, {group} heads a KV head, {keys} keys, window {window}"
        ));
    }
    if q.strides[3] != 1
        || k.strides[3] != 1
        || v.strides[3] != 1
        || y.strides[3] != 1
    {
        return Err(String::from("Attend rows off unit stride"));
    }
    // A causal bound the length leaves open; the position runs; the length
    // runs unless every causal run already stops below the length.
    let bound = causal && !(positions.is_none() && queries == 1);
    let by_position = bound || window != 0;
    let by_length = lengths.is_some() && !(positions.is_none() && bound);
    if !per_query && by_position && lengths.is_some() {
        return Err(String::from(
            "Attend of several queries with run-time lengths and a causal or window bound",
        ));
    }
    let space = AttendSpace::of(form).ok_or("Attend operands")?;
    let base = scratch(space.bytes);
    let pitch = 2 * keys;
    let scores = batch * queries * heads;
    let transposed = base.offset(space.transposed as i64);
    let length_table = base.offset(space.lengths as i64);
    let position_table = base.offset(space.positions as i64);
    let period = space.period;
    // Position `p` of the first query a product row takes: run-time per
    // query, else `A − Q` (several queries).
    let first_position = keys as i64 - queries as i64;
    // Position table: entry `origin + d` for key `c = p + d`; with several
    // queries `origin − (A − Q)` is a multiple of eight.
    let origin = {
        let least = POSITION_PAD + keys + 7;
        if per_query {
            least
        } else {
            least + (first_position - least as i64).rem_euclid(8) as u64
        }
    };
    let low = if window == 0 {
        0
    } else {
        (origin + 1).saturating_sub(window)
    };
    let high = if bound { origin + 1 } else { period };
    let mut plan = Plan::default();
    if by_length {
        schedule::mask_table(
            &mut plan.schedule,
            length_table,
            2 * keys,
            &[(0, keys)],
        )?;
    }
    let phase = 4 * period * space.periods;
    if by_position {
        if per_query {
            schedule::mask_table(
                &mut plan.schedule,
                position_table,
                period,
                &[(low, high - low)],
            )?;
        } else {
            // Phase table r: the table r entries on, one period a group of
            // eight rows; row `8j + r` reads phase r, period j, 8j entries
            // back (a step of `4·(L − 8)` bytes).
            for r in 0..8 {
                let table = position_table.offset((r * phase) as i64);
                let (first, end) =
                    ((low + r).min(period), (high + r).min(period));
                schedule::mask_table(
                    &mut plan.schedule,
                    table,
                    period,
                    &[(first, end - first)],
                )?;
                schedule::replicate(
                    &mut plan.schedule,
                    table,
                    4 * period,
                    space.periods - 1,
                )?;
            }
        }
    }
    // Runs at run-time or unaligned addresses move into aligned scratch
    // first (4-byte fragments keep their bytes from any offset).
    let staged = std::cell::Cell::new(0_u64);
    let settle = |plan: &mut Plan, at: Address| -> Result<Address, String> {
        if at.index.is_none() && at.align() >= 32 {
            return Ok(at);
        }
        let to = base.offset(
            (space.staged + staged.get() * (4 * keys).next_multiple_of(256))
                as i64,
        );
        staged.set(staged.get() + 1);
        schedule::stage_run(&mut plan.schedule, at, to, 4 * keys, pes)?;
        Ok(to)
    };
    // The run of keys a query at position `p` sees: `table + 4·(origin − p)`.
    let length_run = |b: u64| -> Result<Address, String> {
        match lengths {
            Some(l) => indexed(
                length_table.offset(4 * keys as i64),
                &l,
                b as i64 * l.strides[0],
                -4,
            ),
            None => Err(String::from("Attend lengths absent")),
        }
    };
    let position_run = |b: u64, query: u64| -> Result<Address, String> {
        let at = position_table.offset(4 * origin as i64);
        match (positions, lengths) {
            (Some(p), _) => indexed(
                at,
                &p,
                b as i64 * p.strides[0] + query as i64 * p.strides[1],
                -4,
            ),
            // Position `valid + query − Q` from the image's length.
            (None, Some(l)) => indexed(
                at.offset(4 * (queries as i64 - query as i64)),
                &l,
                b as i64 * l.strides[0],
                -4,
            ),
            (None, None) => Ok(at.offset(-4 * (first_position + query as i64))),
        }
    };
    // An additive mask (FP32 or BF16, broadcast from the right over
    // `[B, Q, A]`): the run of image `b` and query `query`, and its step
    // from query to query (0 when the query axis broadcasts).
    let mask_bytes = match mask.map(|m| m.encoding) {
        None => 0,
        Some(Encoding::F32) => 4_i64,
        Some(Encoding::Bf16) => 2,
        Some(other) => return Err(format!("Attend mask {other:?}")),
    };
    if let Some(m) = mask
        && (m.rank == 0
            || m.rank > 3
            || m.extents[m.rank - 1] != keys
            || (keys > 1 && m.strides[m.rank - 1] != 1))
    {
        return Err(String::from(
            "Attend mask off [B, Q, A] with unit stride along A",
        ));
    }
    let mask_axis = |m: &View, index: usize| -> i64 {
        // Mask axis of index `index` of (b, query, key), right-aligned.
        let axis = index as i64 + m.rank as i64 - 3;
        if axis < 0 || m.extents[axis as usize] == 1 {
            0
        } else {
            m.strides[axis as usize]
        }
    };
    let mask_run = |b: u64, query: u64| {
        mask.map(|m| {
            m.at.offset(
                mask_bytes
                    * (b as i64 * mask_axis(&m, 0)
                        + query as i64 * mask_axis(&m, 1)),
            )
        })
    };
    let posts = usize::from(scale != 1.0)
        + usize::from(by_position)
        + usize::from(by_length)
        + usize::from(mask.is_some());
    if posts > 3 {
        return Err(String::from(
            "Attend of more than three steps over its scores",
        ));
    }
    let steps = |position: Option<Run>,
                 masked: Option<Run>,
                 length: Option<Address>|
     -> [Option<Post>; 3] {
        let mut post = [None; 3];
        let mut at = 0;
        if scale != 1.0 {
            post[at] = Some(Post::Mul(Run::Constant(scale as f32)));
            at += 1;
        }
        if let Some(run) = masked {
            post[at] = Some(Post::Add(run));
            at += 1;
        }
        if let Some(run) = position {
            post[at] = Some(Post::Add(run));
            at += 1;
        }
        if let Some(length) = length {
            post[at] = Some(Post::Add(Run::Channels {
                at: length,
                wide: true,
            }));
        }
        post
    };
    let q_at = |b: u64, query: u64, head: u64| {
        q.at.offset(
            2 * (b as i64 * q.strides[0]
                + query as i64 * q.strides[1]
                + head as i64 * q.strides[2]),
        )
    };
    let y_bytes = if element == MatrixOutput::F32 { 4 } else { 2 };
    let y_at = |b: u64, query: u64, head: u64| {
        y.at.offset(
            y_bytes
                * (b as i64 * y.strides[0]
                    + query as i64 * y.strides[1]
                    + head as i64 * y.strides[2]),
        )
    };
    let k_at = |b: u64, g: u64| {
        k.at.offset(2 * (b as i64 * k.strides[0] + g as i64 * k.strides[2]))
    };
    // Score rows: (b, query, head) one query at a time, else (b, head, query).
    let row_of = |b: u64, query: u64, head: u64| {
        if per_query {
            (b * queries + query) * heads + head
        } else {
            (b * heads + head) * queries + query
        }
    };
    let s_at = |row: u64| base.offset((row * pitch) as i64);
    for b in 0..batch {
        // The image's runs move together, then one WAIT.
        let before = staged.get();
        let length = if by_length {
            Some(settle(&mut plan, length_run(b)?)?)
        } else {
            None
        };
        let mut placed = Vec::new();
        for query in 0..if per_query && by_position { queries } else { 0 } {
            placed.push(settle(&mut plan, position_run(b, query)?)?);
        }
        if staged.get() > before {
            plan.schedule.settle();
        }
        if per_query {
            for query in 0..queries {
                let position = placed
                    .get(query as usize)
                    .map(|&at| Run::Channels { at, wide: true });
                let masked = mask_run(b, query).map(|at| Run::Channels {
                    at,
                    wide: mask_bytes == 4,
                });
                for g in 0..kv {
                    let product_of = Product {
                        rows: group,
                        channels: keys,
                        columns: depth,
                        input: Matrix::of(
                            q_at(b, query, g * group),
                            if group > 1 {
                                (2 * q.strides[2]) as u64
                            } else {
                                0
                            },
                        ),
                        weights: Matrix::of(
                            k_at(b, g),
                            (2 * k.strides[1]) as u64,
                        ),
                        output: Matrix::of(
                            s_at(row_of(b, query, g * group)),
                            if group > 1 { pitch } else { 0 },
                        ),
                        element: MatrixOutput::Bf16,
                        post: steps(position, masked, length),
                    };
                    product(&mut plan, &product_of, pes)?;
                }
            }
        } else {
            let position = if by_position {
                Some(Run::Phased {
                    at: position_run(b, 0)?,
                    phase,
                    stride: 4 * (period as i64 - 8),
                })
            } else {
                None
            };
            let masked = match (mask, mask_run(b, 0)) {
                (Some(m), Some(at)) if mask_axis(&m, 1) != 0 => {
                    if mask_bytes != 4 {
                        return Err(String::from(
                            "Attend BF16 mask rows over several queries",
                        ));
                    }
                    Some(Run::Rows {
                        at,
                        stride: 4 * mask_axis(&m, 1),
                    })
                }
                (_, at) => at.map(|at| Run::Channels {
                    at,
                    wide: mask_bytes == 4,
                }),
            };
            for head in 0..heads {
                let product_of = Product {
                    rows: queries,
                    channels: keys,
                    columns: depth,
                    input: Matrix::of(
                        q_at(b, 0, head),
                        (2 * q.strides[1]) as u64,
                    ),
                    weights: Matrix::of(
                        k_at(b, head / group),
                        (2 * k.strides[1]) as u64,
                    ),
                    output: Matrix::of(s_at(row_of(b, 0, head)), pitch),
                    element: MatrixOutput::Bf16,
                    post: steps(position, masked, length),
                };
                product(&mut plan, &product_of, pes)?;
            }
        }
    }
    // Softmax blocks: the most rows up to the vector row Mains' limit that
    // divide the score rows.
    let block_rows = (1..=crate::compiler::native_softmax::VECTOR_HEADS
        .min(scores))
        .rev()
        .find(|rows| scores % rows == 0)
        .unwrap_or(1);
    schedule::softmax(
        &mut plan.schedule,
        &Matrix::of(base, pitch),
        block_rows,
        keys,
        scores / block_rows,
        block_rows * pitch,
        pes,
    )?;
    plan.walks.push(format!("softmax {scores}x{keys}"));
    let identity = plan.schedule.place(&identity(), 256);
    for b in 0..batch {
        for g in 0..kv {
            // Vᵀ of the KV head: DV rows of A, 64-column blocks.
            let va = v.at.offset(
                2 * (b as i64 * v.strides[0] + g as i64 * v.strides[2]),
            );
            let mut column = 0;
            while column < value_depth {
                let width = (value_depth - column).min(IDENTITY);
                let t = Product {
                    rows: width,
                    channels: keys,
                    columns: width,
                    input: Matrix {
                        at: Address::block(identity),
                        stride: 2 * IDENTITY,
                        align: 256,
                    },
                    weights: Matrix::of(
                        va.offset((2 * column) as i64),
                        (2 * v.strides[1]) as u64,
                    ),
                    output: Matrix::of(
                        transposed.offset((column * pitch) as i64),
                        pitch,
                    ),
                    element: MatrixOutput::Bf16,
                    post: [None; 3],
                };
                product(&mut plan, &t, pes)?;
                column += width;
            }
            let values = |rows: u64,
                          p: Address,
                          stride: u64,
                          out: Address,
                          out_stride: u64| Product {
                rows,
                channels: value_depth,
                columns: keys,
                input: Matrix::of(p, if rows > 1 { stride } else { 0 }),
                weights: Matrix::of(transposed, pitch),
                output: Matrix::of(out, if rows > 1 { out_stride } else { 0 }),
                element,
                post: [None; 3],
            };
            if per_query {
                for query in 0..queries {
                    let product_of = values(
                        group,
                        s_at(row_of(b, query, g * group)),
                        pitch,
                        y_at(b, query, g * group),
                        (y_bytes * y.strides[2]) as u64,
                    );
                    product(&mut plan, &product_of, pes)?;
                }
            } else {
                for head in g * group..(g + 1) * group {
                    let product_of = values(
                        queries,
                        s_at(row_of(b, 0, head)),
                        pitch,
                        y_at(b, 0, head),
                        (y_bytes * y.strides[1]) as u64,
                    );
                    product(&mut plan, &product_of, pes)?;
                }
            }
        }
    }
    Ok(plan)
}

/// The accumulation order of the static walk [`gemm`] takes for a product
/// of `rows` rows, `channels` channels and K = `columns` on `pes` fused
/// PEs: the stationary walk's roots in one part, the K-group parts in slice
/// order.
pub(crate) fn walk_order(
    rows: u64,
    channels: u64,
    columns: u64,
    output: MatrixOutput,
    pes: usize,
) -> Order {
    let plan = MatmulPlan::default();
    let shell = Matrix::of(Address::linear(0), 0);
    let shape = Product {
        rows,
        channels,
        columns,
        input: shell,
        weights: shell,
        output: shell,
        element: output,
        post: [None; 3],
    };
    match walk(&shape, pes) {
        Some(Walk::Groups) => {
            let parts = forms::group_parts(columns, 0)
                .map(|(parts, _)| parts)
                .unwrap_or_default();
            order(&Form::Groups { parts }, columns, output, &plan)
        }
        _ => order(&Form::Stationary { channels: 16 }, columns, output, &plan),
    }
}
