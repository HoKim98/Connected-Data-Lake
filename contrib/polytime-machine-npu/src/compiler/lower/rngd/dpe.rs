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

use polyasm_format::{
    executable::Opcode,
    operator::{self, Encoding, Role},
};

use crate::compiler::native_matmul::{
    MatrixOutput,
    schedule::{self, Factor, Matrix, Post, Product, Run, Schedule, Slot},
};

use super::rows::{self, Address, Base, Form as RowForm, View};
pub(crate) use crate::consts::compiler::lower::rngd::dpe::PROGRAMS;
pub(crate) use crate::consts::compiler::lower::rngd::dpe::TRANSPOSE_PROGRAMS;
use crate::consts::compiler::lower::rngd::dpe::{
    DIAGONAL_ROWS, DIAGONAL_WEIGHT_BYTES, IDENTITY, MAX_KEYS, POSITION_PAD,
    STATIONARY_K, TAIL_KEYS, TRANSPOSE_ELEMENTS, TRANSPOSE_PRODUCTS,
};
use crate::consts::compiler::lower::rngd::replay::{BINARY_ADD, BINARY_MUL};
use crate::consts::compiler::native_matmul::schedule::ZERO_BYTES;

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
    plan.schedule.write_into(unit)?;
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
    plan.schedule.write_into(unit)?;
    Ok(true)
}

pub(crate) fn gemm_program(
    form: &RowForm,
    unit: &mut rows::Unit,
) -> Result<bool, String> {
    if form.row != Opcode::Gemm {
        return Ok(false);
    }
    if fused_mxfp4(form, &[], unit)? || outer_program(form, unit)? {
        return Ok(true);
    }
    // The last program a `Gemm` meets: its reason names the form's stop.
    let pes = usize::from(unit.pes());
    let zero = unit.constant(&[0_u8; ZERO_BYTES as usize]);
    let plan = gemm(form, pes, Some(zero), &mut |bytes| unit.scratch(bytes))?;
    plan.schedule.write_into(unit)?;
    Ok(true)
}

/// A `Gemm` and the `Gemm` row of `rows` over the same A, each a K-group
/// product of one panel on one fused PE count, as one pass
/// ([`schedule::groups_of`]): the input rows move once, the two products'
/// weights take the two SRAM buffers, and each product's bias and Y stay
/// its own, as the supplied mid task runs its K and V projections as passes
/// of one task. Answers `Ok(false)` for any other rows, with nothing
/// written into `unit`.
pub(crate) fn paired_program(
    form: &RowForm,
    rows: &[RowForm],
    unit: &mut rows::Unit,
) -> Result<bool, String> {
    if rows.len() != 1
        || std::iter::once(form)
            .chain(rows)
            .any(|row| row.row != Opcode::Gemm || exponents(row).is_some())
    {
        return Ok(false);
    }
    let pes = usize::from(unit.pes());
    let zero = unit.constant(&[0_u8; ZERO_BYTES as usize]);
    let mut grouped = Vec::new();
    for form in std::iter::once(form).chain(rows) {
        let Ok(plan) =
            gemm(form, pes, Some(zero), &mut |bytes| unit.scratch(bytes))
        else {
            return Ok(false);
        };
        let ([walk], [held]) = (&plan.walks[..], &plan.grouped[..]) else {
            return Ok(false);
        };
        if !walk.starts_with("groups") {
            return Ok(false);
        }
        grouped.push(*held);
    }
    let Some(&(_, pes)) = grouped.first() else {
        return Ok(false);
    };
    if grouped.iter().any(|&(_, held)| held != pes) {
        return Ok(false);
    }
    let parts = grouped.iter().map(|&(part, _)| part).collect::<Vec<_>>();
    let mut plan = Plan::default();
    plan.schedule.zero = Some(zero);
    if schedule::groups_of(&mut plan.schedule, &parts, pes).is_err() {
        return Ok(false);
    }
    plan.schedule.write_into(unit)?;
    Ok(true)
}

/// A `Gemm` of one reduction column, `Y = A[.., m, 0] · B[.., 0, n]`, as the
/// vector units' broadcast product: A broadcast along N, B along M, one
/// `MapBinary` Mul over Y's index space. A sum of one product is the exact
/// FP32 product, so Y rounds it as the DPE pass does. Answers `Ok(false)`
/// for any other form, with nothing written into `unit`.
fn outer_program(
    form: &RowForm,
    unit: &mut rows::Unit,
) -> Result<bool, String> {
    let (Some(a), Some(b), Some(y)) =
        (form.operand(0), form.operand(1), form.operand(2))
    else {
        return Ok(false);
    };
    let rank = y.rank;
    let alpha = form.attribute(0);
    if form.operand(3).is_some()
        || exponents(form).is_some()
        || f64::from_bits(form.attribute(1)) != 0.0
        || (alpha != 0 && f64::from_bits(alpha) != 1.0)
        || rank < 2
        || a.rank != rank
        || b.rank != rank
        || a.extents[rank - 1] != 1
        || b.extents[rank - 2] != 1
        || !matches!(a.encoding, Encoding::Bf16 | Encoding::F32)
        || !matches!(b.encoding, Encoding::Bf16 | Encoding::F32)
    {
        return Ok(false);
    }
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let mut left = *a;
    left.extents[rank - 1] = n;
    left.strides[rank - 1] = 0;
    let mut right = *b;
    right.extents[rank - 2] = m;
    right.strides[rank - 2] = 0;
    let product = RowForm {
        row: Opcode::MapBinary,
        operands: vec![Some(left), Some(right), Some(*y)],
        attributes: vec![operator::Binary::Mul.word(), 0, 0],
    };
    super::vector::program(&product, unit)
}

/// A `Gemm` whose FP32 Y one `MapUnary` SiLU row (the one row of `rows`)
/// reads whole, as one product into the `MapUnary`'s Y: the stationary DPE
/// pass takes the SiLU on the arithmetic unit, as the supplied MLP Main
/// `0xfb50` does. Answers `Ok(false)` for any other pair, with nothing
/// written into `unit`.
pub(crate) fn activated_program(
    form: &RowForm,
    rows: &[RowForm],
    unit: &mut rows::Unit,
) -> Result<bool, String> {
    let [unary] = rows else {
        return Ok(false);
    };
    if form.row != Opcode::Gemm
        || unary.row != Opcode::MapUnary
        || operator::Unary::from_word(unary.attribute(0))
            != Some(operator::Unary::Silu)
    {
        return Ok(false);
    }
    let (Some(y), Some(x), Some(out)) =
        (form.operand(2), unary.operand(0), unary.operand(1))
    else {
        return Ok(false);
    };
    if y.encoding != Encoding::F32
        || !(y.at == x.at
            && y.encoding == x.encoding
            && y.rank == x.rank
            && y.extents[..y.rank] == x.extents[..x.rank]
            && y.strides[..y.rank] == x.strides[..x.rank])
        || out.rank != y.rank
        || out.extents[..out.rank] != y.extents[..y.rank]
    {
        return Ok(false);
    }
    // The product writes the `MapUnary`'s Y as it reads its factors: that Y
    // stays apart from every factor's bytes.
    let apart = |view: &View| match (out.span(), view.span()) {
        (Some((low, bytes)), Some((first, size))) => {
            out.at.base != view.at.base
                || out.at.index.is_some()
                || view.at.index.is_some()
                || out.at.addend + low + bytes as i64 <= view.at.addend + first
                || view.at.addend + first + size as i64 <= out.at.addend + low
        }
        _ => false,
    };
    if ![0, 1, 3]
        .into_iter()
        .filter_map(|slot| form.operand(slot))
        .all(apart)
    {
        return Ok(false);
    }
    let mut fused = form.clone();
    fused.operands[2] = Some(*out);
    let pes = usize::from(unit.pes());
    let zero = unit.constant(&[0_u8; ZERO_BYTES as usize]);
    let Ok(plan) =
        gemm_with(&fused, Some(Post::Silu), pes, Some(zero), &mut |bytes| {
            unit.scratch(bytes)
        })
    else {
        return Ok(false);
    };
    plan.schedule.write_into(unit)?;
    Ok(true)
}

/// A fused MXFP4 `Gemm` ([`fused_mxfp4`]) whose Y one `MapBinary` row reads
/// whole, each later row of `rows` a `Convert` of the row before it, as one
/// unit: the product, then its vector row and `rows` as one chain in slice
/// SRAM ([`super::vector::chain_program`]), each output but the last held
/// there, as the supplied down tail rounds the sums to BF16 (cast Main
/// 1447), adds the BF16 bias to them (alternating-run Main 1464) and moves
/// the row out by its task commit. Answers `Ok(false)` for any other rows,
/// with nothing written into `unit`.
pub(crate) fn summed_program(
    form: &RowForm,
    rows: &[RowForm],
    unit: &mut rows::Unit,
) -> Result<bool, String> {
    let Some((binary, converts)) = rows.split_first() else {
        return Ok(false);
    };
    if form.row != Opcode::Gemm
        || binary.row != Opcode::MapBinary
        || converts.iter().any(|row| row.row != Opcode::Convert)
    {
        return Ok(false);
    }
    fused_mxfp4(form, rows, unit)
}

/// The code rows, exponent spans, channels and columns of a fused MXFP4
/// `Gemm` ([`fused_mxfp4`]): `None` for any other form.
fn next_weights(form: &RowForm) -> Option<schedule::Next> {
    let (a, b, y) = (form.operand(0)?, form.operand(1)?, form.operand(2)?);
    let scales = exponents(form)?;
    let rank = y.rank;
    (form.row == Opcode::Gemm
        && b.encoding == Encoding::E2m1
        && a.encoding == Encoding::Bf16
        && rank >= 2
        && a.rank == rank
        && b.rank == rank
        && scales.rank == rank
        && b.strides[rank - 1] > 0
        && b.strides[rank - 1] % 2 == 0
        && scales.strides[rank - 1] > 0)
        .then(|| schedule::Next {
            codes: Matrix::of(b.at, (b.strides[rank - 1] / 2) as u64),
            scales: Matrix::of(scales.at, scales.strides[rank - 1] as u64),
            channels: y.extents[rank - 1],
            columns: a.extents[rank - 1],
        })
}

/// A `Gemm` of at most `GEMV_MAX_ROWS` BF16 rows A against MXFP4 codes B
/// (unit stride along K, an E8M0 exponent operand) and one batch point as
/// the fused MXFP4 GEMV ([`schedule::mxfp4_gemv`]): the weight rows
/// dequantize into slice SRAM and stay there for the grouped GEMV Main, the
/// FP32 sums land as eight-byte cells in scratch, and one vector row takes
/// the first word of each cell into Y with the bias (one run of N) or alpha
/// and the rounding to Y's encoding; with `then` (rows each of which reads
/// the output of the row before it whole and stays apart from its other
/// bytes) the vector row and `then` run as one chain, every output but the
/// last held in slice SRAM. Answers `Ok(false)` for any other form, with
/// nothing written into `unit`.
fn fused_mxfp4(
    form: &RowForm,
    then: &[RowForm],
    unit: &mut rows::Unit,
) -> Result<bool, String> {
    use crate::consts::compiler::native_mxfp4::GEMV_MAX_ROWS;
    let (Some(a), Some(b), Some(y)) =
        (form.operand(0), form.operand(1), form.operand(2))
    else {
        return Ok(false);
    };
    let (a, b, y) = (*a, *b, *y);
    let Some(scales) = exponents(form) else {
        return Ok(false);
    };
    let bias = form.operand(3).copied();
    let rank = y.rank;
    if b.encoding != Encoding::E2m1
        || a.encoding != Encoding::Bf16
        || rank < 2
        || a.rank != rank
        || b.rank != rank
        || scales.rank != rank
        || f64::from_bits(form.attribute(1)) != 0.0
    {
        return Ok(false);
    }
    let (m, n, k) = (
        y.extents[rank - 2],
        y.extents[rank - 1],
        a.extents[rank - 1],
    );
    let single = |view: &View| view.extents[..rank - 2].iter().all(|&e| e == 1);
    if m == 0
        || m > GEMV_MAX_ROWS
        || a.extents[rank - 2] != m
        || b.extents[rank - 2] != k
        || b.extents[rank - 1] != n
        || !single(&y)
        || !single(&a)
        || !single(&b)
        || !single(&scales)
        || (k > 1 && a.strides[rank - 1] != 1)
        || (k > 1 && b.strides[rank - 2] != 1)
        || b.strides[rank - 1] <= 0
        || b.strides[rank - 1] % 2 != 0
        || scales.strides[rank - 1] <= 0
    {
        return Ok(false);
    }
    let alpha = form.attribute(0);
    let alpha = if alpha == 0 {
        1.0
    } else {
        f64::from_bits(alpha)
    };
    // The vector row after the sums: cells [M, N] at stride two words.
    let cells_view = |at: Address| View {
        at,
        encoding: Encoding::F32,
        rank: 2,
        extents: {
            let mut extents = [1; operator::RANK];
            extents[..2].copy_from_slice(&[m, n]);
            extents
        },
        strides: {
            let mut strides = [0; operator::RANK];
            strides[..2].copy_from_slice(&[2 * n as i64, 2]);
            strides
        },
        role: Role::Read,
    };
    let narrowed = |view: &View, role: Role, rows: i64| View {
        rank: 2,
        extents: {
            let mut extents = [1; operator::RANK];
            extents[..2].copy_from_slice(&[m, n]);
            extents
        },
        strides: {
            let mut strides = [0; operator::RANK];
            strides[..2].copy_from_slice(&[rows, view.strides[rank - 1]]);
            strides
        },
        role,
        ..*view
    };
    let output = narrowed(&y, Role::Write, y.strides[rank - 2]);
    let epilogue = |at: Address, output: View| -> Option<RowForm> {
        Some(match bias {
            Some(bias) => {
                if alpha != 1.0
                    || bias.rank != rank
                    || bias.extents[rank - 2] != 1
                    || bias.extents[rank - 1] != n
                    || !single(&bias)
                {
                    return None;
                }
                RowForm {
                    row: Opcode::MapBinary,
                    operands: vec![
                        Some(cells_view(at)),
                        Some(narrowed(&bias, Role::Read, 0)),
                        Some(output),
                    ],
                    attributes: vec![BINARY_ADD, 0, 1.0_f64.to_bits()],
                }
            }
            None => RowForm {
                row: Opcode::MapBinary,
                operands: vec![Some(cells_view(at)), None, Some(output)],
                attributes: vec![BINARY_MUL, alpha.to_bits(), 0],
            },
        })
    };
    let pes = usize::from(unit.pes());
    let input = Matrix::of(
        a.at,
        if m > 1 {
            (2 * a.strides[rank - 2]) as u64
        } else {
            0
        },
    );
    let codes = Matrix::of(b.at, (b.strides[rank - 1] / 2) as u64);
    let exponents = Matrix::of(scales.at, scales.strides[rank - 1] as u64);
    // Every rule first: the geometry over a stand-in cell area (a scratch
    // address, aligned as the real one) and the vector row; then the
    // scratch, the product and the row.
    let probe = Address {
        base: Base::Scratch,
        addend: 0,
        index: None,
    };
    if epilogue(probe, output).is_none() {
        return Ok(false);
    }
    // Each row of `then` reads the output of the row before it through that
    // output's own view, its other inputs apart from those bytes.
    let held = |prior: &View, view: &View| {
        view.at == prior.at
            && view.encoding == prior.encoding
            && view.rank == prior.rank
            && view.extents[..view.rank] == prior.extents[..prior.rank]
            && view.strides[..view.rank] == prior.strides[..prior.rank]
    };
    let apart = |prior: &View, view: &View| match (prior.span(), view.span()) {
        (Some((low, bytes)), Some((first, size))) => {
            prior.at.base != view.at.base
                || prior.at.index.is_some()
                || view.at.index.is_some()
                || prior.at.addend + low + bytes as i64
                    <= view.at.addend + first
                || view.at.addend + first + size as i64 <= prior.at.addend + low
        }
        _ => false,
    };
    let mut prior = output;
    // A `Convert` of `then` that copies the row before it whole into its own
    // encoding folds into that row: the row writes the copy's bytes, as the
    // supplied down tail commits the output of its bias run (Main 1464).
    let mut folded = (output, Vec::<RowForm>::with_capacity(then.len()));
    for row in then {
        let views = row.operands.iter().flatten().collect::<Vec<_>>();
        let Some((last, inputs)) = views.split_last() else {
            return Ok(false);
        };
        if !inputs.iter().any(|view| held(&prior, view))
            || !inputs
                .iter()
                .all(|view| held(&prior, view) || apart(&prior, view))
        {
            return Ok(false);
        }
        match (row.row, inputs) {
            (Opcode::Convert, [source])
                if held(&prior, source)
                    && last.encoding == source.encoding
                    && last.rank == source.rank
                    && last.extents[..last.rank]
                        == source.extents[..source.rank] =>
            {
                match folded.1.last_mut().and_then(|row| {
                    row.operands.iter_mut().rev().find(|view| view.is_some())
                }) {
                    Some(written) => *written = Some(**last),
                    None => folded.0 = **last,
                }
            }
            _ => folded.1.push(row.clone()),
        }
        prior = **last;
    }
    // The chain's outputs: the last row's alone leaves slice SRAM.
    let live = |then: &[RowForm]| {
        (0..=then.len())
            .map(|at| at == then.len())
            .collect::<Vec<_>>()
    };
    let chain = |row: RowForm, then: &[RowForm]| {
        std::iter::once(row)
            .chain(then.iter().cloned())
            .collect::<Vec<_>>()
    };
    let admits = |output: View, then: &[RowForm]| {
        epilogue(probe, output).is_some_and(|row| {
            if then.is_empty() {
                super::vector::admits(&row, unit.pes())
            } else {
                super::vector::chain_admits(
                    &chain(row, then),
                    &live(then),
                    unit.pes(),
                )
            }
        })
    };
    let (output, then) = if admits(folded.0, &folded.1) {
        (folded.0, folded.1.as_slice())
    } else {
        (output, then)
    };
    let table = !unit.tabled();
    // The spans and rows: posted by the product before it, else its own
    // with the next product's behind its dequantization where that product
    // stages them.
    let next = unit.early().and_then(next_weights).filter(|next| {
        schedule::mxfp4_gemv(
            &mut schedule::Schedule::default(),
            &input,
            &next.codes,
            &next.scales,
            m,
            next.channels,
            next.columns,
            probe,
            pes,
            false,
            schedule::Staging::Stage,
        )
        .is_ok()
    });
    let staging = if unit.posted() {
        schedule::Staging::Posted(next)
    } else {
        schedule::Staging::Own(next)
    };
    if schedule::mxfp4_gemv(
        &mut schedule::Schedule::default(),
        &input,
        &codes,
        &exponents,
        m,
        n,
        k,
        probe,
        pes,
        table,
        staging,
    )
    .is_err()
        || !admits(output, then)
    {
        return Ok(false);
    }
    let cells = unit.scratch(8 * m * n);
    let mut product = schedule::Schedule::default();
    schedule::mxfp4_gemv(
        &mut product,
        &input,
        &codes,
        &exponents,
        m,
        n,
        k,
        cells,
        pes,
        table,
        staging,
    )?;
    product.write_into(unit)?;
    unit.table();
    if unit.posted() {
        unit.consume();
    }
    if next.is_some() {
        unit.stage();
    }
    let Some(row) = epilogue(cells, output) else {
        return Err(String::from("fused MXFP4 vector row"));
    };
    let done = if then.is_empty() {
        super::vector::program(&row, unit)?
    } else {
        super::vector::chain_program(&chain(row, then), &live(then), unit)?
    };
    if !done {
        return Err(String::from("fused MXFP4 vector row"));
    }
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
    plan.schedule.write_into(unit)?;
    Ok(true)
}

/// The static command schedule of one operator row and the walks it takes,
/// one label per product (`walk MxNxK`), with the products the K-group walk
/// took and their fused PEs.
#[derive(Clone, Debug, Default)]
pub(crate) struct Plan {
    pub(crate) schedule: Schedule,
    pub(crate) walks: Vec<String>,
    pub(crate) grouped: Vec<(Product, usize)>,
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
    Quads,
}

impl Walk {
    fn class(self) -> &'static str {
        match self {
            Self::Stationary => "matrix.stationary",
            Self::Groups => "matrix.groups",
            Self::Quads => "matrix.quads",
        }
    }
}

/// The walk of `product`: among the walks whose rules hold, the least
/// estimate of the target's calibrated cost model (classes
/// `matrix.stationary`, `matrix.groups`: work `M·N·K`, bytes of the three
/// matrices); without estimates, the K-group walk for K of whole
/// eight-slice groups over 16 rows or more, else the first that holds.
fn walk(product: &Product, pes: usize) -> Option<Walk> {
    // One quad of rows whose K and N the supplied MLP pass tiles takes its
    // fields (`schedule::quads`): roots of eight products in K order, a lone
    // SiLU past the group accumulator.
    if schedule::quads_admits(product, pes) {
        return Some(Walk::Quads);
    }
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
    // A lone channel bias or SiLU takes the K-group walk: its route-11 pass
    // carries the step past the group accumulator, as the supplied
    // projection and MLP Mains do.
    if product.lone_step() {
        return Some(Walk::Groups);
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
/// `plan`. Channels short of the fused PEs' tiles take the most fused PEs
/// (halving from `pes`) whose tiles they fill; the PEs past them keep empty
/// DMA slots.
fn product(
    plan: &mut Plan,
    product: &Product,
    pes: usize,
) -> Result<(), String> {
    let label =
        format!("{}x{}x{}", product.rows, product.channels, product.columns);
    let (pes, walk) = std::iter::successors(Some(pes), |&held| {
        (held > 1).then_some(held / 2)
    })
    .find_map(|held| walk(product, held).map(|walk| (held, walk)))
    .map_or((pes, None), |(held, walk)| (held, Some(walk)));
    match walk {
        Some(Walk::Stationary) => {
            schedule::stationary(&mut plan.schedule, product, pes)?;
            plan.walks.push(format!("stationary {label}"));
        }
        Some(Walk::Groups) => {
            schedule::groups(&mut plan.schedule, product, pes)?;
            plan.walks.push(format!("groups {label}"));
            plan.grouped.push((*product, pes));
        }
        Some(Walk::Quads) => {
            schedule::quads(&mut plan.schedule, product, pes)?;
            plan.walks.push(format!("quads {label}"));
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
        || !columns.is_multiple_of(16)
        || pes < 2
        || rows < 64 * pes as u64
        || !channels.is_multiple_of(16)
        || channels.div_ceil(16) > 64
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
/// the bytes asked. `zero` names [`ZERO_BYTES`] zero bytes of linear memory
/// the zero fills read, or `None` for a zero block of the plan's own.
pub(crate) fn gemm(
    form: &RowForm,
    pes: usize,
    zero: Option<Address>,
    scratch: &mut dyn FnMut(u64) -> Address,
) -> Result<Plan, String> {
    gemm_with(form, None, pes, zero, scratch)
}

/// [`gemm`] whose sums take `activation` as their last step.
fn gemm_with(
    form: &RowForm,
    activation: Option<Post>,
    pes: usize,
    zero: Option<Address>,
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
    plan.schedule.zero = zero;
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
                    activation,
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
            activation,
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
                            if last { activation } else { None },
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
pub(crate) fn gemm_grouped(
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
                word: Some(word),
                offset: at,
                bytes: index_bytes,
                scale,
                late: false,
                bounds: None,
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
pub(crate) fn convolve(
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
            let inner = gemm(&gemm_form, pes, None, &mut at_scratch)?;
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

/// The scratch layout of one `Attend` row: scores and `Vᵀ` over the row's
/// score columns, the length table (`2A` entries), the position table (`L`
/// entries; with several queries eight phase tables of `periods` periods
/// each), the staged runs and, for a tail flit, its staged keys and values
/// (zero rows past the keys), its additive runs and its sink runs.
struct AttendSpace {
    /// Score columns: the keys, or their whole flits and one tail flit.
    width: u64,
    transposed: u64,
    lengths: u64,
    positions: u64,
    /// Entries of one position period.
    period: u64,
    /// Periods of one phase table (1 with one query a product).
    periods: u64,
    staged: u64,
    /// Tail flit: the keys and values of each image and KV head, the FP32
    /// additive run of each image and query, the FP32 sink run of each head.
    tail_keys: u64,
    tail_values: u64,
    runs: u64,
    sinks: u64,
    /// Several queries a product: the queries of every head, head after
    /// head, so the heads of one KV head form one product's rows; and the
    /// FP32 additive rows of the queries once for every head of a KV head.
    gathered: u64,
    masks: u64,
    bytes: u64,
}

impl AttendSpace {
    /// The space of `form`; `stacked` names the score columns and `values`
    /// the `Vᵀ` columns of stacked KV heads in place of the width.
    fn of(
        form: &RowForm,
        stacked: Option<u64>,
        values: Option<u64>,
    ) -> Option<Self> {
        let (q, k, v) = (form.operand(0)?, form.operand(1)?, form.operand(2)?);
        if q.rank != 4 || k.rank != 4 || v.rank != 4 {
            return None;
        }
        let [batch, queries, heads, depth] =
            [q.extents[0], q.extents[1], q.extents[2], q.extents[3]];
        let (keys, kv, value_depth) =
            (k.extents[1], k.extents[2], v.extents[3]);
        let flit =
            if keys.is_multiple_of(TAIL_KEYS) && form.operand(5).is_none() {
                0
            } else {
                TAIL_KEYS
            };
        let width = keys - keys % TAIL_KEYS + flit;
        let per_query = queries == 1 || form.operand(6).is_some();
        let period = (POSITION_PAD + 2 * keys + 24).next_multiple_of(8);
        let (phases, periods) = if per_query {
            (1, 1)
        } else {
            (8, queries.div_ceil(8) + POSITION_PAD / 8 + 1)
        };
        let transposed =
            (batch * queries * heads * 2 * stacked.unwrap_or(width))
                .next_multiple_of(256);
        let lengths = transposed
            + (value_depth * 2 * values.unwrap_or(width)).next_multiple_of(256);
        let positions = lengths + (8 * keys).next_multiple_of(256);
        let staged =
            positions + (4 * period * periods * phases).next_multiple_of(256);
        // One staged run per image for the length, one per image and query
        // for the position.
        let tail_keys =
            staged + batch * (queries + 1) * (4 * keys).next_multiple_of(256);
        let tail_values =
            tail_keys + (batch * kv * flit * 2 * depth).next_multiple_of(256);
        let runs = tail_values
            + (batch * kv * flit * 2 * value_depth).next_multiple_of(256);
        let sinks = runs + (batch * queries * 4 * flit).next_multiple_of(256);
        let gathered = sinks + (heads * 4 * flit).next_multiple_of(256);
        let masks = gathered
            + (batch * heads * queries * 2 * depth).next_multiple_of(256);
        let group = heads.checked_div(kv).unwrap_or(1);
        let bytes = masks + (group * queries * 4 * keys).next_multiple_of(256);
        Some(Self {
            width,
            transposed,
            lengths,
            positions,
            period,
            periods,
            staged,
            tail_keys,
            tail_values,
            runs,
            sinks,
            gathered,
            masks,
            bytes,
        })
    }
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
        word: Some(word),
        offset: view.at.addend + i64::from(bytes) * element,
        bytes,
        scale,
        late: false,
        bounds: None,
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
/// apart from row to row. Stacked KV heads (one query of one image, V's KV
/// heads `cap` rows apart at one row stride, `cap` past the score columns
/// by at most one KV head's columns over the other KV heads): each score
/// row holds every KV head's columns, the head's own from column `g·cap`,
/// zeros elsewhere; one identity product writes `Vᵀ` of every KV head and
/// one product takes `Y = P·V` of every head. Several queries over V's KV
/// heads at one row stride take the one identity product of every KV head's
/// `Vᵀ` alike, each KV head's `P·V` from its own columns. One query whose
/// keys lie inside the tail flit stacks the staged tail flits of its KV
/// heads alike, `TAIL_KEYS` columns apart.
///
/// Tail flit: keys off whole flits of [`TAIL_KEYS`], or sinks, add one
/// flit of score columns past the keys' whole flits. Its keys and values
/// reach scratch first (the flit's keys, zero rows past them), so the
/// products read every row inside K and V; its FP32 additive run holds the
/// mask's entries over the flit's keys, +0 at the sink column and
/// [`schedule::MASKED`] past them, and each head's sink run holds the sink
/// at the sink column, so the softmax over the flit answers the sink's
/// share and `P·V` reads a zero value row there.
///
/// Rules: Q `[B, Q, H, D]`, K `[B, A, KV, D]`, V `[B, A, KV, DV]` BF16 with
/// unit stride along D and DV; Y `[B, Q, H, DV]` F32 or BF16, unit stride
/// along DV; score columns (A, or A's whole flits and the tail flit) up to
/// 4096; positions `[B, Q]` and lengths `[B]` I32 or I64 at invocation
/// words, lengths at most A and positions below A (several queries take
/// positions and lengths of their own one query a product, or a causal or
/// window bound from `A − Q` without lengths); at most 16 query heads a KV
/// head with one query, at most 16 queries with positions; an additive
/// mask FP32 (or BF16 when its query axis broadcasts) with unit stride
/// along A; sinks `[H]` BF16 or F32; a tail flit takes neither positions,
/// lengths nor a causal or window bound, D and DV in whole flits, and with
/// several queries whole flits of keys; at most three steps of scale,
/// mask, position and length; no cap.
pub(crate) fn attend(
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
    let sinks = form.operand(5).copied();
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
    // The keys' whole flits the products read in place, and the keys of
    // the tail flit.
    let full = keys - keys % TAIL_KEYS;
    let real = keys - full;
    // Keys off whole flits of one query read on into the next flit of rows
    // where every KV head's K and V rows run that far before the next KV
    // head's: the products take the padded keys whole, and an FP32 additive
    // run (the mask's entries, MASKED past the keys) stands in for the
    // tail flit's staged keys, values and products.
    let padded = full + TAIL_KEYS;
    let pad = real > 0
        && sinks.is_none()
        && queries == 1
        && batch == 1
        && kv > 1
        && positions.is_none()
        && lengths.is_none()
        && !causal
        && window == 0
        && [k, v].iter().all(|view| {
            view.strides[1] > 0
                && view.strides[2] >= padded as i64 * view.strides[1]
        });
    let (full, real) = if pad { (padded, 0) } else { (full, real) };
    let tail = real > 0 || sinks.is_some();
    let width = if pad {
        padded
    } else if tail {
        full + TAIL_KEYS
    } else {
        keys
    };
    if width > MAX_KEYS || (per_query && (group > 16 || queries > 16)) {
        return Err(format!(
            "Attend of {queries} queries, {group} heads a KV head, {keys} keys, window {window}"
        ));
    }
    if tail
        && (positions.is_some()
            || lengths.is_some()
            || causal
            || window != 0
            || !depth.is_multiple_of(TAIL_KEYS)
            || !value_depth.is_multiple_of(TAIL_KEYS)
            || (!per_query && real > 0))
    {
        return Err(format!(
            "Attend tail flit of {real} keys over {queries} queries with positions, lengths, a bound or depths off whole flits"
        ));
    }
    let sink_bytes = match sinks {
        None => 0,
        Some(s) if s.rank != 1 || s.extents[0] != heads => {
            return Err(String::from("Attend sinks off one per head"));
        }
        Some(s) => match s.encoding {
            Encoding::Bf16 => 2_u64,
            Encoding::F32 => 4,
            other => return Err(format!("Attend sinks {other:?}")),
        },
    };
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
    // Stacked KV heads: one query, V's KV heads `cap` rows apart at one row
    // stride. The score columns of KV head g start at column g·cap of one
    // score row over every KV head's columns, zeros off its own columns, so
    // `Vᵀ` of every KV head is one identity product and `Y = P·V` one
    // product over the stacked columns.
    // Stacked values (any queries): `Vᵀ` of every KV head of an image is one
    // identity product, KV head g's columns from column g·cap.
    // Stacked tail flits (one query, keys inside the tail flit): the staged
    // keys and values of KV head g lie `TAIL_KEYS` rows on from KV head
    // g − 1, so the KV heads stack with cap `TAIL_KEYS`.
    let tail_cap = (tail
        && full == 0
        && kv > 1
        && batch * queries == 1
        && group <= crate::compiler::native_softmax::VECTOR_HEADS
        && kv * TAIL_KEYS <= MAX_KEYS)
        .then_some(TAIL_KEYS);
    let value_cap = tail_cap.or_else(|| {
        (!tail
            && kv > 1
            && v.strides[1] > 0
            && v.strides[2] > 0
            && v.strides[2] % v.strides[1] == 0)
            .then(|| (v.strides[2] / v.strides[1]) as u64)
            .filter(|&cap| {
                cap >= width
                    && cap.is_multiple_of(TAIL_KEYS)
                    && (kv - 1) * cap + width <= MAX_KEYS
                    && (cap - width) * (kv - 1) <= width
            })
    });
    let stacked = value_cap.filter(|_| {
        batch * queries == 1
            && group <= crate::compiler::native_softmax::VECTOR_HEADS
    });
    let value_span = value_cap.map_or(width, |cap| (kv - 1) * cap + width);
    let span = if stacked.is_some() { value_span } else { width };
    let space = AttendSpace::of(
        form,
        stacked.map(|_| span),
        value_cap.map(|_| value_span),
    )
    .ok_or("Attend operands")?;
    if space.width != width {
        return Err(String::from("Attend score columns"));
    }
    let base = scratch(space.bytes);
    let pitch = 2 * span;
    let value_pitch = 2 * value_span;
    // The first score column and the first `Vᵀ` column of KV head g.
    let lane = |g: u64| stacked.map_or(0, |cap| g * cap);
    let value_lane = |g: u64| value_cap.map_or(0, |cap| g * cap);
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
        + usize::from(mask.is_some() || pad);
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
    let v_at = |b: u64, g: u64| {
        v.at.offset(2 * (b as i64 * v.strides[0] + g as i64 * v.strides[2]))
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
    // Tail flit: its keys and values (zero rows past the keys), its FP32
    // additive runs (+0 over its keys and the sink column, MASKED past
    // them, the mask's entries over its keys; one run a query, or one run
    // for every row with several queries) and each head's sink run.
    let tail_keys_at = |b: u64, g: u64| {
        base.offset(
            (space.tail_keys + (b * kv + g) * TAIL_KEYS * 2 * depth) as i64,
        )
    };
    let tail_values_at = |b: u64, g: u64| {
        base.offset(
            (space.tail_values + (b * kv + g) * TAIL_KEYS * 2 * value_depth)
                as i64,
        )
    };
    let run_at = |b: u64, query: u64| {
        base.offset((space.runs + (b * queries + query) * 4 * TAIL_KEYS) as i64)
    };
    let sink_at =
        |head: u64| base.offset((space.sinks + head * 4 * TAIL_KEYS) as i64);
    if tail {
        schedule::fill_run(
            &mut plan.schedule,
            [0; 32],
            base.offset(space.tail_keys as i64),
            space.runs - space.tail_keys,
        )?;
        // KV heads at a positive stride move as the planes of one copy.
        let planes = k.strides[2] > 0 && v.strides[2] > 0;
        for b in 0..batch {
            if planes {
                schedule::copy_planes(
                    &mut plan.schedule,
                    k_at(b, 0).offset(2 * full as i64 * k.strides[1]),
                    (2 * k.strides[1]) as u64,
                    (2 * k.strides[2]) as u64,
                    tail_keys_at(b, 0),
                    2 * depth,
                    TAIL_KEYS * 2 * depth,
                    real,
                    kv,
                    2 * depth,
                )?;
                schedule::copy_planes(
                    &mut plan.schedule,
                    v_at(b, 0).offset(2 * full as i64 * v.strides[1]),
                    (2 * v.strides[1]) as u64,
                    (2 * v.strides[2]) as u64,
                    tail_values_at(b, 0),
                    2 * value_depth,
                    TAIL_KEYS * 2 * value_depth,
                    real,
                    kv,
                    2 * value_depth,
                )?;
                continue;
            }
            for g in 0..kv {
                schedule::copy_runs(
                    &mut plan.schedule,
                    k_at(b, g).offset(2 * full as i64 * k.strides[1]),
                    (2 * k.strides[1]) as u64,
                    tail_keys_at(b, g),
                    2 * depth,
                    real,
                    2 * depth,
                )?;
                schedule::copy_runs(
                    &mut plan.schedule,
                    v_at(b, g).offset(2 * full as i64 * v.strides[1]),
                    (2 * v.strides[1]) as u64,
                    tail_values_at(b, g),
                    2 * value_depth,
                    real,
                    2 * value_depth,
                )?;
            }
        }
        let open = real + u64::from(sinks.is_some());
        schedule::mask_table(
            &mut plan.schedule,
            run_at(0, 0),
            TAIL_KEYS,
            &[(0, open)],
        )?;
        let runs = if per_query { batch * queries } else { 1 };
        if runs > 1 {
            schedule::replicate(
                &mut plan.schedule,
                run_at(0, 0),
                4 * TAIL_KEYS,
                runs - 1,
            )?;
        }
        // A BF16 entry is the high half of its FP32 entry.
        for b in 0..if per_query && real > 0 { batch } else { 0 } {
            for query in 0..queries {
                if let Some(at) = mask_run(b, query) {
                    schedule::copy_runs(
                        &mut plan.schedule,
                        at.offset(mask_bytes * full as i64),
                        mask_bytes as u64,
                        run_at(b, query).offset(4 - mask_bytes),
                        4,
                        real,
                        mask_bytes as u64,
                    )?;
                }
            }
        }
        if let Some(s) = sinks {
            schedule::fill_run(
                &mut plan.schedule,
                [0; 32],
                sink_at(0),
                heads * 4 * TAIL_KEYS,
            )?;
            schedule::copy_runs(
                &mut plan.schedule,
                s.at,
                sink_bytes * s.strides[0] as u64,
                sink_at(0).offset((4 * real + 4 - sink_bytes) as i64),
                4 * TAIL_KEYS,
                heads,
                sink_bytes,
            )?;
        }
    }
    // The tail flit's steps: the scale, its additive run, the sink run.
    let tail_post = |b: u64, query: u64, head: u64| -> [Option<Post>; 3] {
        let mut post = [None; 3];
        let mut at = 0;
        if scale != 1.0 {
            post[at] = Some(Post::Mul(Run::Constant(scale as f32)));
            at += 1;
        }
        post[at] = Some(Post::Add(Run::Channels {
            at: run_at(b, query),
            wide: true,
        }));
        at += 1;
        if sinks.is_some() {
            post[at] = Some(Post::Add(if per_query {
                Run::Rows {
                    at: sink_at(head),
                    stride: (4 * TAIL_KEYS) as i64,
                }
            } else {
                Run::Channels {
                    at: sink_at(head),
                    wide: true,
                }
            }));
        }
        post
    };
    // The padded keys' additive run: +0 over the keys (a BF16 mask entry
    // the high half of its FP32 entry), MASKED past them.
    let combined = pad.then(|| base.offset(space.masks as i64));
    if let Some(run) = combined {
        schedule::mask_table(&mut plan.schedule, run, padded, &[(0, keys)])?;
        if let Some(at) = mask_run(0, 0) {
            schedule::copy_runs(
                &mut plan.schedule,
                at,
                mask_bytes as u64,
                run.offset(4 - mask_bytes),
                4,
                keys,
                mask_bytes as u64,
            )?;
        }
    }
    // Stacked KV heads: every score row zero first, so `P·V` reads zero
    // probabilities off each head's own columns.
    if stacked.is_some() {
        schedule::fill_run(&mut plan.schedule, [0; 32], base, scores * pitch)?;
    }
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
                let masked = combined
                    .map(|at| (at, 4))
                    .or_else(|| mask_run(b, query).map(|at| (at, mask_bytes)))
                    .map(|(at, bytes)| Run::Channels {
                        at,
                        wide: bytes == 4,
                    });
                for g in 0..kv {
                    let input = Matrix::of(
                        q_at(b, query, g * group),
                        if group > 1 {
                            (2 * q.strides[2]) as u64
                        } else {
                            0
                        },
                    );
                    let output = |column: u64| {
                        Matrix::of(
                            s_at(row_of(b, query, g * group))
                                .offset(2 * (lane(g) + column) as i64),
                            if group > 1 { pitch } else { 0 },
                        )
                    };
                    if full > 0 {
                        let product_of = Product {
                            rows: group,
                            channels: full,
                            columns: depth,
                            input,
                            weights: Matrix::of(
                                k_at(b, g),
                                (2 * k.strides[1]) as u64,
                            ),
                            output: output(0),
                            element: MatrixOutput::Bf16,
                            post: steps(position, masked, length),
                        };
                        product(&mut plan, &product_of, pes)?;
                    }
                    if tail {
                        let product_of = Product {
                            rows: group,
                            channels: TAIL_KEYS,
                            columns: depth,
                            input,
                            weights: Matrix::of(tail_keys_at(b, g), 2 * depth),
                            output: output(full),
                            element: MatrixOutput::Bf16,
                            post: tail_post(b, query, g * group),
                        };
                        product(&mut plan, &product_of, pes)?;
                    }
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
            // The heads of one KV head form one product's rows: their
            // queries move head after head into scratch, and the FP32
            // additive rows repeat once for every head of the KV head.
            let merged = !tail
                && full > 0
                && group > 1
                && position.is_none()
                && length.is_none();
            if merged {
                let masked = match masked {
                    Some(Run::Rows { at, stride }) => {
                        let masks = base.offset(space.masks as i64);
                        schedule::copy_runs(
                            &mut plan.schedule,
                            at,
                            stride as u64,
                            masks,
                            4 * keys,
                            queries,
                            4 * keys,
                        )?;
                        schedule::replicate(
                            &mut plan.schedule,
                            masks,
                            queries * 4 * keys,
                            group - 1,
                        )?;
                        Some(Run::Rows {
                            at: masks,
                            stride: (4 * keys) as i64,
                        })
                    }
                    other => other,
                };
                for g in 0..kv {
                    let gathered = base.offset(
                        (space.gathered
                            + (b * heads + g * group) * queries * 2 * depth)
                            as i64,
                    );
                    schedule::copy_planes(
                        &mut plan.schedule,
                        q_at(b, 0, g * group),
                        (2 * q.strides[1]) as u64,
                        (2 * q.strides[2]) as u64,
                        gathered,
                        2 * depth,
                        queries * 2 * depth,
                        queries,
                        group,
                        2 * depth,
                    )?;
                    let product_of = Product {
                        rows: group * queries,
                        channels: full,
                        columns: depth,
                        input: Matrix::of(gathered, 2 * depth),
                        weights: Matrix::of(
                            k_at(b, g),
                            (2 * k.strides[1]) as u64,
                        ),
                        output: Matrix::of(
                            s_at(row_of(b, 0, g * group)),
                            pitch,
                        ),
                        element: MatrixOutput::Bf16,
                        post: steps(None, masked, None),
                    };
                    product(&mut plan, &product_of, pes)?;
                }
                continue;
            }
            for head in 0..heads {
                let input =
                    Matrix::of(q_at(b, 0, head), (2 * q.strides[1]) as u64);
                let output = |column: u64| {
                    Matrix::of(
                        s_at(row_of(b, 0, head)).offset(2 * column as i64),
                        pitch,
                    )
                };
                if full > 0 {
                    let product_of = Product {
                        rows: queries,
                        channels: full,
                        columns: depth,
                        input,
                        weights: Matrix::of(
                            k_at(b, head / group),
                            (2 * k.strides[1]) as u64,
                        ),
                        output: output(0),
                        element: MatrixOutput::Bf16,
                        post: steps(position, masked, length),
                    };
                    product(&mut plan, &product_of, pes)?;
                }
                if tail {
                    let product_of = Product {
                        rows: queries,
                        channels: TAIL_KEYS,
                        columns: depth,
                        input,
                        weights: Matrix::of(
                            tail_keys_at(b, head / group),
                            2 * depth,
                        ),
                        output: output(full),
                        element: MatrixOutput::Bf16,
                        post: tail_post(0, 0, head),
                    };
                    product(&mut plan, &product_of, pes)?;
                }
            }
        }
    }
    // Softmax blocks: the most rows up to the vector row Mains' limit that
    // divide the score rows; stacked KV heads take one block of each KV
    // head's rows over its own columns.
    let block_rows = (1..=crate::compiler::native_softmax::VECTOR_HEADS
        .min(scores))
        .rev()
        .find(|rows| scores % rows == 0)
        .unwrap_or(1);
    let (block_rows, block_stride) = match stacked {
        Some(cap) => (group, group * pitch + 2 * cap),
        None => (block_rows, block_rows * pitch),
    };
    schedule::softmax(
        &mut plan.schedule,
        &Matrix::of(base, pitch),
        block_rows,
        width,
        scores / block_rows,
        block_stride,
        pes,
    )?;
    plan.walks.push(format!("softmax {scores}x{width}"));
    let identity = plan.schedule.place(&identity(), 256);
    let unit = Matrix {
        at: Address::block(identity),
        stride: 2 * IDENTITY,
        align: 256,
    };
    if stacked.is_some() {
        // Vᵀ of every KV head: DV rows of the stacked columns, 64-column
        // blocks; then every head's row of `Y = P·V` over them. Stacked
        // tail flits read the staged values.
        let (values, value_stride) = if tail_cap.is_some() {
            (tail_values_at(0, 0), 2 * value_depth)
        } else {
            (v_at(0, 0), (2 * v.strides[1]) as u64)
        };
        let mut column = 0;
        while column < value_depth {
            let block = (value_depth - column).min(IDENTITY);
            let t = Product {
                rows: block,
                channels: span,
                columns: block,
                input: unit,
                weights: Matrix::of(
                    values.offset((2 * column) as i64),
                    value_stride,
                ),
                output: Matrix::of(
                    transposed.offset((column * pitch) as i64),
                    pitch,
                ),
                element: MatrixOutput::Bf16,
                post: [None; 3],
            };
            product(&mut plan, &t, pes)?;
            column += block;
        }
        let product_of = Product {
            rows: heads,
            channels: value_depth,
            columns: span,
            input: Matrix::of(s_at(row_of(0, 0, 0)), pitch),
            weights: Matrix::of(transposed, pitch),
            output: Matrix::of(y_at(0, 0, 0), (y_bytes * y.strides[2]) as u64),
            element,
            post: [None; 3],
        };
        product(&mut plan, &product_of, pes)?;
        return Ok(plan);
    }
    for b in 0..batch {
        // Stacked values: `Vᵀ` of every KV head of the image, DV rows of the
        // stacked columns, 64-column blocks.
        let mut column = 0;
        while value_cap.is_some() && column < value_depth {
            let block = (value_depth - column).min(IDENTITY);
            let t = Product {
                rows: block,
                channels: value_span,
                columns: block,
                input: unit,
                weights: Matrix::of(
                    v_at(b, 0).offset((2 * column) as i64),
                    (2 * v.strides[1]) as u64,
                ),
                output: Matrix::of(
                    transposed.offset((column * value_pitch) as i64),
                    value_pitch,
                ),
                element: MatrixOutput::Bf16,
                post: [None; 3],
            };
            product(&mut plan, &t, pes)?;
            column += block;
        }
        for g in 0..kv {
            // Vᵀ of the KV head: DV rows of the score columns, 64-column
            // blocks; the tail flit's columns from its staged values.
            let va = v_at(b, g);
            let mut column = 0;
            while value_cap.is_none() && column < value_depth {
                let block = (value_depth - column).min(IDENTITY);
                if full > 0 {
                    let t = Product {
                        rows: block,
                        channels: full,
                        columns: block,
                        input: unit,
                        weights: Matrix::of(
                            va.offset((2 * column) as i64),
                            (2 * v.strides[1]) as u64,
                        ),
                        output: Matrix::of(
                            transposed.offset((column * value_pitch) as i64),
                            value_pitch,
                        ),
                        element: MatrixOutput::Bf16,
                        post: [None; 3],
                    };
                    product(&mut plan, &t, pes)?;
                }
                if tail {
                    let t = Product {
                        rows: block,
                        channels: TAIL_KEYS,
                        columns: block,
                        input: unit,
                        weights: Matrix::of(
                            tail_values_at(b, g).offset((2 * column) as i64),
                            2 * value_depth,
                        ),
                        output: Matrix::of(
                            transposed.offset(
                                (column * value_pitch + 2 * full) as i64,
                            ),
                            value_pitch,
                        ),
                        element: MatrixOutput::Bf16,
                        post: [None; 3],
                    };
                    product(&mut plan, &t, pes)?;
                }
                column += block;
            }
            let values = |rows: u64,
                          p: Address,
                          stride: u64,
                          out: Address,
                          out_stride: u64| Product {
                rows,
                channels: value_depth,
                columns: width,
                input: Matrix::of(p, if rows > 1 { stride } else { 0 }),
                weights: Matrix::of(
                    transposed.offset((2 * value_lane(g)) as i64),
                    value_pitch,
                ),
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
            } else if group > 1 && y.strides[2] == queries as i64 * y.strides[1]
            {
                // Y walks the heads after the queries: the KV head's score
                // rows take one product into its rows.
                let product_of = values(
                    group * queries,
                    s_at(row_of(b, 0, g * group)),
                    pitch,
                    y_at(b, 0, g * group),
                    (y_bytes * y.strides[1]) as u64,
                );
                product(&mut plan, &product_of, pes)?;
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

pub(crate) fn transpose_program(
    form: &RowForm,
    unit: &mut rows::Unit,
) -> Result<bool, String> {
    if form.row != Opcode::Convert {
        return Ok(false);
    }
    let pes = usize::from(unit.pes());
    let Ok(plan) = transpose(form, pes, &mut |bytes| unit.constant(bytes))
    else {
        return Ok(false);
    };
    plan.schedule.write_into(unit)?;
    Ok(true)
}

/// The indices of `axes` (the first the fastest) at the flat point `point`.
fn digits(view: &View, axes: &[usize], point: u64) -> Vec<(usize, u64)> {
    let mut rest = point;
    axes.iter()
        .map(|&axis| {
            let index = rest % view.extents[axis];
            rest /= view.extents[axis];
            (axis, index)
        })
        .collect()
}

/// The element offset of `indices` in `view`.
fn offset_of(view: &View, indices: &[(usize, u64)]) -> i64 {
    indices
        .iter()
        .map(|&(axis, index)| index as i64 * view.strides[axis])
        .sum()
}

/// The static schedule of one element-transposing `Convert` row as
/// selection products on the DPE.
///
/// X (BF16) holds a dense block of K elements per row (its axes of the least
/// strides, K in whole flits up to [`STATIONARY_K`]) and Y (BF16 or FP32)
/// walks one of the block's axes at unit stride other than X's: the element
/// transpose a DMA moves one fragment per element. Y's dense axes inside the
/// block form the channels, the block's other axes and every row axis past
/// the one of X's least stride enumerate the products (at most
/// [`TRANSPOSE_PRODUCTS`]); each product reads its block rows against a BF16
/// selection matrix, one unit a channel at the block element it takes, a
/// stage constant. Every sum holds one product with 1, so each element lands
/// as it is (a −0 lands as +0) where the block holds finite values, the rule
/// of the identity products. Rows of 32-byte boundaries on both sides,
/// [`TRANSPOSE_ELEMENTS`] elements or more a product: each product stands in
/// for that many element fragments.
pub(crate) fn transpose(
    form: &RowForm,
    pes: usize,
    constant: &mut dyn FnMut(&[u8]) -> Address,
) -> Result<Plan, String> {
    let (Some(&x), Some(&y)) = (form.operand(0), form.operand(1)) else {
        return Err(String::from("Convert operands"));
    };
    if form.operand(2).is_some()
        || x.encoding != Encoding::Bf16
        || x.rank != y.rank
        || x.extents[..x.rank] != y.extents[..y.rank]
    {
        return Err(String::from("Convert off BF16 rows of one shape"));
    }
    let element = output_of(y.encoding)
        .ok_or_else(|| format!("Convert output {:?}", y.encoding))?;
    let y_bytes = if element == MatrixOutput::F32 { 4 } else { 2 };
    let axes = (0..x.rank)
        .filter(|&axis| x.extents[axis] > 1)
        .collect::<Vec<_>>();
    if axes
        .iter()
        .any(|&axis| x.strides[axis] <= 0 || y.strides[axis] <= 0)
    {
        return Err(String::from("Convert of broadcast or reversed axes"));
    }
    let mut by_x = axes.clone();
    by_x.sort_by_key(|&axis| x.strides[axis]);
    let mut by_y = axes.clone();
    by_y.sort_by_key(|&axis| y.strides[axis]);
    let lead = *by_y
        .first()
        .filter(|&&axis| y.strides[axis] == 1)
        .ok_or("Convert without a unit axis in Y")?;
    if by_x.first() == Some(&lead) {
        return Err(String::from("Convert along X's unit axis"));
    }
    // The block: X's dense axes from its unit axis, up to Y's unit axis and
    // whole flits.
    let (mut block, mut columns) = (Vec::new(), 1_u64);
    for &axis in &by_x {
        if x.strides[axis] as u64 != columns {
            break;
        }
        block.push(axis);
        columns *= x.extents[axis];
        if block.contains(&lead) && columns.is_multiple_of(16) {
            break;
        }
    }
    if !block.contains(&lead)
        || !columns.is_multiple_of(16)
        || columns > STATIONARY_K
    {
        return Err(String::from("Convert block off whole flits"));
    }
    // The channels: Y's dense axes inside the block from its unit axis.
    let (mut lanes, mut channels) = (Vec::new(), 1_u64);
    for &axis in &by_y {
        if y.strides[axis] as u64 != channels || !block.contains(&axis) {
            break;
        }
        lanes.push(axis);
        channels *= x.extents[axis];
    }
    let groups = block
        .iter()
        .copied()
        .filter(|axis| !lanes.contains(axis))
        .collect::<Vec<_>>();
    let row_axis = by_x.iter().copied().find(|axis| !block.contains(axis));
    let outer = by_x
        .iter()
        .copied()
        .filter(|&axis| !block.contains(&axis) && Some(axis) != row_axis)
        .collect::<Vec<_>>();
    let points = |list: &[usize]| {
        list.iter().map(|&axis| x.extents[axis]).product::<u64>()
    };
    let products = points(&groups) * points(&outer);
    if products > TRANSPOSE_PRODUCTS
        || x.elements() < products * TRANSPOSE_ELEMENTS
    {
        return Err(String::from("Convert off the transposing products"));
    }
    let (rows, x_row, y_row) = match row_axis {
        Some(axis) => (
            x.extents[axis],
            2 * x.strides[axis] as u64,
            y_bytes * y.strides[axis] as u64,
        ),
        None => (1, 0, 0),
    };
    let mut plan = Plan::default();
    for group in 0..points(&groups) {
        let at_group = digits(&x, &groups, group);
        let mut bytes = vec![0_u8; (2 * channels * columns) as usize];
        for lane in 0..channels {
            let mut indices = digits(&x, &lanes, lane);
            indices.extend_from_slice(&at_group);
            let column = offset_of(&x, &indices) as u64;
            bytes[(2 * (lane * columns + column)) as usize..][..2]
                .copy_from_slice(&0x3f80_u16.to_le_bytes());
        }
        let weights = Matrix::of(constant(&bytes), 2 * columns);
        for point in 0..points(&outer) {
            let at_outer = digits(&x, &outer, point);
            let product_of = Product {
                rows,
                channels,
                columns,
                input: Matrix::of(
                    x.at.offset(2 * offset_of(&x, &at_outer)),
                    x_row,
                ),
                weights,
                output: Matrix::of(
                    y.at.offset(
                        y_bytes as i64
                            * (offset_of(&y, &at_outer)
                                + offset_of(&y, &at_group)),
                    ),
                    y_row,
                ),
                element,
                post: [None; 3],
            };
            product(&mut plan, &product_of, pes)?;
        }
    }
    Ok(plan)
}
