//! BF16 matrix multiplication on the RNGD tensor unit.
//!
//! `Y[M,N] = X[M,K] · W[N,K]ᵀ` runs as 128-channel DPE tiles. The single-leaf
//! schedule keeps one weight panel per fused PE resident in SRAM, streams
//! four input rows per TUC submission, gathers each channel's committed value
//! as an 8-byte fragment into a task-SCM packet area, packs the rows densely
//! on the lead core and writes them to `Y` with one DMA per row batch. The
//! K-leaf schedule splits K into G leaves and folds their FP32 partials in
//! group order on the VPU.
//!
//! The lead PE of a fused group runs the task. Its TUC drives the tensor unit
//! of every fused PE; DMA_W operand slot p runs on fused PE p, which reaches
//! the lead's SCM through the lead PE window.

use crate::compiler::{
    device::{NativeDeviceTask, sram_page_table},
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width},
};

mod cross_slice;
mod device;
mod row_copies;
pub(crate) mod schedule;
mod select;
mod stationary;
mod streamed;

pub(crate) use crate::compiler::native_matrix::MatrixOutput;
use crate::consts::compiler::isa::{DC_CIVAC, DC_CVAC, DC_IVAC};
pub(crate) use crate::consts::compiler::native_matmul::STACK_BYTES;
use crate::consts::compiler::native_matmul::{
    BATCH, CUR_SET, CUR_SRC, EMPTY_SLOT, FRAME_BYTES, MAIN_BYTES, MAX_PES,
    NEXT_FRAG, NEXT_N, NEXT_ROWB, NEXT_SRC, OUT_ELEMENT, OUT_K, OUT_KIND,
    OUTPUTS, PANEL_NEXT, PANEL_OWN, PART_NEXT_BLOCK, PART_NEXT_W, PHASE_START,
    REGION, ROWS, SCALAR_BYTES, SLICE_WINDOW, SPLIT_RETURN, W_BASE, W_STRIDE,
    WEIGHT_PENDING, WEIGHT_ROWB, WEIGHT_SET, WINDOW, X_BASE, X_STRIDE, Y_BASE,
    Y_PITCH,
};
pub(crate) use crate::consts::compiler::native_matmul::{
    PASS_CHANNELS, PASS_COMMIT, PASS_INPUT, PASS_SLICE_STRIDE,
    PASS_SLICE_WINDOW,
};
pub(crate) use select::find_leaves;

/// K reduction schedule.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum KSplit {
    /// One DPE leaf covers K whenever its resident SRAM panel holds K; wider
    /// K takes the fewest full-root leaves that fit.
    Fit,
}

/// PEs of the fused group that `--devices` assigns to the stage.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Placement {
    pub(crate) fused_pes: u8,
}

impl Placement {
    /// The four fused PEs of one RNGD cluster.
    pub(crate) const CLUSTER: Self = Self { fused_pes: 4 };

    fn pes(self) -> Result<usize, String> {
        match self.fused_pes {
            1..=4 => Ok(usize::from(self.fused_pes)),
            other => Err(format!(
                "matrix placement names {other} fused PEs; a group holds 1..=4"
            )),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct MatmulPlan {
    pub(crate) k_split: KSplit,
    pub(crate) placement: Placement,
    /// Address of `{count, ticks}` pairs that accumulate the resident
    /// schedule's phases: weight panel, row batch, packing, call setup.
    pub(crate) phases: Option<u64>,
    /// Forms of the weight-stationary schedule: bit 0 wide FP32, bit 1
    /// wide BF16, bit 2 long K (four MAC rows, four K parts per entry),
    /// bit 3 wide K: eight-slice K groups summed by the vector route's group
    /// accumulator, bit 4 the split-K parts with a core partial fold in
    /// place of the group sum, bits 5..7 the group-sum Main variant.
    pub(crate) stationary: u8,
    /// Most rows any call of the stage passes; calls within one row block
    /// leave the row-copy form out of the body.
    pub(crate) max_rows: Option<u64>,
    /// One-row bodies keep the K-group form for the streamed widths' calls
    /// that the streamed form declines at run time; without it those calls
    /// run on the core and the body drops the K-group text.
    pub(crate) one_row_groups: bool,
    /// MAC rows (4; 0 keeps the eight-row shape) of the narrow stationary
    /// slices of one-row bodies: a call whose channels fit one panel of
    /// `2 · narrow_mac_rows` channels per slice takes that shape.
    pub(crate) narrow_mac_rows: u64,
}

impl Default for MatmulPlan {
    fn default() -> Self {
        Self {
            k_split: KSplit::Fit,
            placement: Placement::CLUSTER,
            phases: None,
            stationary: 11,
            max_rows: None,
            one_row_groups: true,
            narrow_mac_rows: 4,
        }
    }
}

fn phase_start(
    a: &mut RngdAssembler,
    phases: Option<u64>,
) -> Result<(), String> {
    if phases.is_none() {
        return Ok(());
    }
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    a.store(Width::Dword, 9, 31, PHASE_START)
}

/// Add the ticks since [`phase_start`] to phase `index`. Uses X9..X12.
fn phase_stop(
    a: &mut RngdAssembler,
    phases: Option<u64>,
    index: u64,
) -> Result<(), String> {
    let Some(base) = phases else { return Ok(()) };
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    a.load(Width::Dword, 10, 31, PHASE_START)?;
    a.sub_reg64(9, 9, 10)?;
    a.mov_imm64(10, base + 16 * index)?;
    a.emit_word(0xa940_314b); // ldp x11, x12, [x10]
    a.emit_word(0x9100_056b); // add x11, x11, #1
    a.emit_word(0x8b09_018c); // add x12, x12, x9
    a.emit_word(0xa900_314b); // stp x11, x12, [x10]
    a.dc_civac(10)
}

/// Integer-register slots for X[M,input_stride], W[N,weight_stride], Y[M,N],
/// M, N, and K. Optional row strides use BF16 elements and default to K.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct MatmulArguments {
    pub(crate) input: u32,
    pub(crate) weights: u32,
    pub(crate) output: u32,
    pub(crate) rows: u32,
    pub(crate) outputs: u32,
    pub(crate) columns: u32,
    pub(crate) input_stride: Option<u32>,
    pub(crate) weight_stride: Option<u32>,
}

/// Output element bytes of a schedule: fixed at emission, or the shared
/// body's frame word.
#[derive(Copy, Clone, Debug)]
pub(super) enum ElementSource {
    Frame,
}

impl ElementSource {
    /// X{register} = the element bytes.
    pub(super) fn load(
        self,
        a: &mut RngdAssembler,
        register: u8,
    ) -> Result<(), String> {
        match self {
            Self::Frame => a.load(Width::Dword, register, 31, OUT_ELEMENT),
        }
    }
}

/// The fewest leaves whose resident panel and TRF rows hold K. A width with
/// no such schedule keeps its calls on the dispatch's failure status.
fn fit_groups(columns: u64, output: MatrixOutput) -> Option<u16> {
    [1, 8, 64]
        .into_iter()
        .find(|&groups| device::Tile::new(columns, groups, output).is_ok())
}

fn schedule_groups(
    columns: u64,
    output: MatrixOutput,
    plan: MatmulPlan,
) -> Result<Vec<u16>, String> {
    Ok(match plan.k_split {
        KSplit::Fit => fit_groups(columns, output).into_iter().collect(),
    })
}

fn resident_workspace_bytes(
    columns: u64,
    output: MatrixOutput,
) -> Result<u64, String> {
    let tile = device::Tile::new(columns, 1, output)?;
    Ok(BATCH as u64 * tile.vector.input_bytes + tile.vector.weight_bytes + 256)
}

fn schedule_workspace_bytes(
    columns: u64,
    groups: u16,
    output: MatrixOutput,
) -> Result<u64, String> {
    if groups == 1 {
        resident_workspace_bytes(columns, output)
    } else {
        Ok(device::Tile::new(columns, groups, output)?.workspace_bytes())
    }
}

/// Linear-memory workspace for the default plan.
pub(crate) fn workspace_bytes(columns: &[u64]) -> Result<u64, String> {
    workspace_bytes_planned(columns, MatrixOutput::F32, MatmulPlan::default())
}

/// Input packing rows, one packed weight panel and a DMA pad per schedule.
pub(crate) fn workspace_bytes_planned(
    columns: &[u64],
    output: MatrixOutput,
    plan: MatmulPlan,
) -> Result<u64, String> {
    let mut largest = None;
    for &width in columns.iter().filter(|&&width| width > 0) {
        for groups in schedule_groups(width, output, plan)? {
            let bytes = schedule_workspace_bytes(width, groups, output)?;
            largest = Some(largest.map_or(bytes, |held: u64| held.max(bytes)));
        }
    }
    largest.ok_or_else(|| {
        "batched BF16 lowering needs an input width with a DPE schedule".into()
    })
}

/// The entry text of one matrix leaf into [`emit_callable_shared`]: its
/// argument slots into X10..X17 (input, weights, output, rows, outputs,
/// columns, input stride, weight stride; a leaf without strides passes its
/// columns), its output element into X9 (0 FP32, 1 BF16), then the `B` that
/// the image links to the shared body.
pub(crate) fn shared_entry(
    arguments: MatmulArguments,
    output: MatrixOutput,
) -> Vec<u8> {
    let load = |register: u32, slot: u32| 0xf940_0260 | (slot << 10) | register; // ldr xR, [x19, #8·slot]
    let mut words = [
        arguments.input,
        arguments.weights,
        arguments.output,
        arguments.rows,
        arguments.outputs,
        arguments.columns,
    ]
    .iter()
    .zip(10..)
    .map(|(&slot, register)| load(register, slot))
    .collect::<Vec<_>>();
    for (stride, register) in [
        (arguments.input_stride, 16_u32),
        (arguments.weight_stride, 17),
    ] {
        words.push(match stride {
            Some(slot) => load(register, slot),
            None => 0xaa0f_03e0 | register, // mov xR, x15
        });
    }
    let kind = match output {
        MatrixOutput::F32 => 0_u32,
        MatrixOutput::Bf16 => 1,
    };
    words.extend([0xd280_0009 | (kind << 5), 0x1400_0000]);
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// The forms [`emit_callable_shared`] holds, as its dispatch reads them:
/// the stationary block's channels per slice, the K-group parts and entry
/// counts, the streamed admission, and the layout bits that enable each.
pub(crate) mod forms {}

/// One matrix body for both output elements and every argument layout. The
/// leaf's [`shared_entry`] text passes its arguments in X10..X17 and its
/// output in X9: 0 writes FP32 rows, 1 BF16 rows rounded to nearest even.
/// Each K width takes the weight-stationary or K-group form with the data
/// block of the selected output; every other width, and every call outside
/// a form's shape or alignment, takes the core loop, which adds the column
/// products in column order as the source does.
pub(crate) fn emit_callable_shared(
    columns: &[u64],
    plan: MatmulPlan,
) -> Result<NativeDeviceTask, String> {
    let pes = plan.placement.pes()?;
    let mut a = RngdAssembler::new();
    let (done, core, returned) = (a.label(), a.label(), a.label());
    a.reserve_stack(FRAME_BYTES)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.store(Width::Dword, 9, 31, OUT_KIND)?;
    a.mov_imm64(1, 4)?;
    a.mov_imm64(2, 2)?;
    a.cmp_imm64(9, 0)?;
    a.csel64(1, 1, 2, Condition::Eq)?;
    a.store(Width::Dword, 1, 31, OUT_ELEMENT)?;
    for word in [SPLIT_RETURN, Y_PITCH, WEIGHT_PENDING, PART_NEXT_BLOCK] {
        a.store(Width::Dword, 31, 31, word)?;
    }
    for (register, local) in [(10_u8, X_BASE), (11, W_BASE), (12, Y_BASE)] {
        a.add_reg64(1, 20, register)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    for (register, local) in [(13_u8, ROWS), (14, OUTPUTS)] {
        a.cmp_imm64(register, 0)?;
        a.b_cond(Condition::Eq, done)?;
        a.store(Width::Dword, register, 31, local)?;
    }
    a.mov_reg64(1, 15)?;
    a.store(Width::Dword, 1, 31, OUT_K)?;
    for (register, local) in [(16_u8, X_STRIDE), (17, W_STRIDE)] {
        a.lsl_imm64(2, register, 1)?;
        a.store(Width::Dword, 2, 31, local)?;
    }
    // K = 0: zero rows of the selected element.
    let nonempty = a.label();
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, nonempty)?;
    a.load(Width::Dword, 2, 31, Y_BASE)?;
    a.load(Width::Dword, 3, 31, ROWS)?;
    a.load(Width::Dword, 4, 31, OUTPUTS)?;
    a.mul_reg64(3, 3, 4)?;
    a.load(Width::Dword, 4, 31, OUT_ELEMENT)?;
    a.mul_reg64(3, 3, 4)?;
    a.lsr_imm64(3, 3, 1)?;
    zero_halfwords(&mut a, 2, 3)?;
    a.b(done)?;
    a.bind(nonempty)?;
    a.store(Width::Dword, 31, 31, WINDOW)?;
    if pes > 1 {
        a.mov_imm64(3, 0xfffe0)?;
        a.load(Width::Dword, 2, 3, 0)?;
        a.load(Width::Dword, 4, 3, 8)?;
        a.add_imm64(2, 2, 0x80)?;
        a.lsl_imm64(2, 2, 3)?;
        a.mov_imm64(3, 3)?;
        a.and_reg64(4, 4, 3)?;
        a.add_reg64(2, 2, 4)?;
        a.lsl_imm64(2, 2, 29)?;
        a.store(Width::Dword, 2, 31, WINDOW)?;
    }
    let widths = columns
        .iter()
        .copied()
        .filter(|&columns| columns > 0)
        .collect::<std::collections::BTreeSet<_>>();
    let labels = widths
        .iter()
        .map(|&width| (width, a.label()))
        .collect::<Vec<_>>();
    for &(width, label) in &labels {
        a.mov_imm64(2, width)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Eq, label)?;
    }
    // A K that no width compiled takes the stationary form over a block
    // rewritten for that K, when the forms hold it. One-row buckets carry
    // the K of their compiled widths only.
    let templates = if plan.max_rows == Some(1) {
        None
    } else {
        match (
            stationary::block(
                &mut a,
                stationary::TEMPLATE_K,
                MatrixOutput::F32,
                plan.stationary,
            )?,
            stationary::block(
                &mut a,
                stationary::TEMPLATE_K,
                MatrixOutput::Bf16,
                plan.stationary,
            )?,
        ) {
            (Some(f32_block), Some(bf16_block)) => {
                Some((f32_block, bf16_block))
            }
            _ => None,
        }
    };
    let runtime_entry = a.label();
    a.b(if templates.is_some() {
        runtime_entry
    } else {
        core
    })?;
    // X22 = the block of the selected output.
    let select = |a: &mut RngdAssembler,
                  f32_block: Label,
                  bf16_block: Label|
     -> Result<(), String> {
        a.adr(22, f32_block)?;
        a.adr(1, bf16_block)?;
        a.load(Width::Dword, 2, 31, OUT_KIND)?;
        a.cmp_imm64(2, 0)?;
        a.csel64(22, 22, 1, Condition::Eq)
    };
    let wide = plan.stationary & stationary::SPLIT != 0;
    let cross = plan.stationary & cross_slice::FOLD == 0;
    let (stationary_entry, copies_entry, stationary_done) =
        (a.label(), a.label(), a.label());
    let mut stationary_widths = false;
    let mut cross_widths = Vec::new();
    // One-row buckets stream the weights of K wider than a stationary panel
    // through the DPE against the input row in the TRF; a call outside that
    // form continues at its width.
    let streamed_entry = a.label();
    let mut streamed_widths = false;
    for (width, label) in labels {
        a.bind(label)?;
        // Plan `one_row_groups` off: a one-row width the streamed form holds
        // continues on the core for the calls that form declines.
        let mut streamed_width = false;
        if plan.max_rows == Some(1)
            && width > stationary::MAX_K
            && let Some(block) = streamed::block(&mut a, width)?
        {
            let continued = a.label();
            a.adr(1, continued)?;
            a.store(Width::Dword, 1, 31, streamed::FALLBACK)?;
            a.adr(22, block)?;
            a.b(streamed_entry)?;
            a.bind(continued)?;
            streamed_widths = true;
            streamed_width = !plan.one_row_groups;
        }
        let stationary_blocks = (
            stationary::block(
                &mut a,
                width,
                MatrixOutput::F32,
                plan.stationary,
            )?,
            stationary::block(
                &mut a,
                width,
                MatrixOutput::Bf16,
                plan.stationary,
            )?,
        );
        let cross_blocks = if wide && cross && !streamed_width {
            (
                cross_slice::block(
                    &mut a,
                    width,
                    MatrixOutput::F32,
                    plan.stationary,
                )?,
                cross_slice::block(
                    &mut a,
                    width,
                    MatrixOutput::Bf16,
                    plan.stationary,
                )?,
            )
        } else {
            (None, None)
        };
        // Multi-row buckets take K groups for widths of whole eight-slice
        // groups: each slice then loads an eighth of every input row.
        let narrow = (cross_slice::narrow(plan.stationary)
            || (plan.max_rows != Some(1) && cross_slice::whole_groups(width)))
            && cross_blocks.0.is_some();
        // One-row calls whose channels fit one panel of narrow slices take
        // the narrow blocks.
        let narrow_blocks = if plan.max_rows == Some(1)
            && plan.narrow_mac_rows > 0
            && !narrow
        {
            (
                stationary::narrow_block(
                    &mut a,
                    width,
                    MatrixOutput::F32,
                    plan.stationary,
                    plan.narrow_mac_rows,
                )?,
                stationary::narrow_block(
                    &mut a,
                    width,
                    MatrixOutput::Bf16,
                    plan.stationary,
                    plan.narrow_mac_rows,
                )?,
            )
        } else {
            (None, None)
        };
        match (stationary_blocks, cross_blocks) {
            ((Some(f32_block), Some(bf16_block)), _) if !narrow => {
                select(&mut a, f32_block, bf16_block)?;
                if let (Some(f32_narrow), Some(bf16_narrow)) = narrow_blocks {
                    let wide_panel = a.label();
                    a.load(Width::Dword, 2, 31, OUTPUTS)?;
                    a.mov_imm64(3, 64 * pes as u64 * 2 * plan.narrow_mac_rows)?;
                    a.cmp_reg64(2, 3)?;
                    a.b_cond(Condition::Hi, wide_panel)?;
                    select(&mut a, f32_narrow, bf16_narrow)?;
                    a.bind(wide_panel)?;
                }
                a.b(copies_entry)?;
                stationary_widths = true;
            }
            (_, (Some(f32_block), Some(bf16_block))) => {
                let entry = a.label();
                select(&mut a, f32_block, bf16_block)?;
                a.b(entry)?;
                cross_widths.push((width, entry));
            }
            _ => a.b(core)?,
        }
    }
    if let Some(templates) = templates {
        a.bind(runtime_entry)?;
        stationary::runtime_block(&mut a, templates, OUT_K, OUT_KIND, core)?;
        a.b(copies_entry)?;
        stationary_widths = true;
    }
    let skip = a.label();
    a.b(skip)?;
    let fill = a.append_data_aligned(&sram_page_table(), 64)?;
    a.bind(skip)?;
    if streamed_widths {
        a.bind(streamed_entry)?;
        streamed::emit(&mut a, pes, fill, done, returned, plan.phases)?;
    }
    for (width, entry) in cross_widths {
        a.bind(entry)?;
        cross_slice::emit(
            &mut a,
            width,
            ElementSource::Frame,
            pes,
            plan.stationary,
            fill,
            core,
            done,
            returned,
            plan.phases,
        )?;
    }
    if stationary_widths {
        a.bind(copies_entry)?;
        if plan
            .max_rows
            .is_none_or(|rows| rows > stationary::MAX_BLOCK_ROWS)
        {
            row_copies::emit(
                &mut a,
                ElementSource::Frame,
                pes,
                fill,
                stationary_entry,
                stationary_done,
                returned,
                plan.phases,
            )?;
        }
        a.bind(stationary_entry)?;
        stationary::emit(
            &mut a,
            ElementSource::Frame,
            pes,
            fill,
            core,
            stationary_done,
            returned,
            plan.phases,
            plan.max_rows.is_none_or(|rows| rows > 64),
            plan.max_rows.is_none_or(|rows| {
                rows >= u64::from(stationary::PART_MIN_ROWS)
            }),
        )?;
        a.bind(stationary_done)?;
        a.b(done)?;
    }
    a.bind(core)?;
    emit_core_rows(&mut a)?;
    a.bind(done)?;
    a.dsb_sy();
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(FRAME_BYTES)?;
    a.ret(30)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// `Y[r, n] = sum_k W[n, k] · X[r, k]` on the core: one FP32 product and one
/// FP32 sum per column in column order, the sum written as FP32 or as BF16
/// rounded to nearest even (frame word OUT_KIND). Uses X0..X8, X21..X29.
fn emit_core_rows(a: &mut RngdAssembler) -> Result<(), String> {
    for (register, word) in [
        (21_u8, X_BASE),
        (22, W_BASE),
        (23, Y_BASE),
        (24, ROWS),
        (25, OUTPUTS),
        (26, OUT_K),
        (27, X_STRIDE),
        (28, W_STRIDE),
        (29, OUT_KIND),
    ] {
        a.load(Width::Dword, register, 31, word)?;
    }
    let (row, rows_done, channel, channels_done, column, columns_done) = (
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
    );
    a.mov_imm64(0, 0)?;
    a.bind(row)?;
    a.cmp_reg64(0, 24)?;
    a.b_cond(Condition::Cs, rows_done)?;
    a.mov_imm64(1, 0)?;
    a.mov_reg64(2, 22)?;
    a.bind(channel)?;
    a.cmp_reg64(1, 25)?;
    a.b_cond(Condition::Cs, channels_done)?;
    a.mul_reg64(3, 0, 27)?;
    a.add_reg64(3, 21, 3)?;
    a.mov_reg64(4, 2)?;
    a.mov_reg64(5, 26)?;
    a.emit_word(0x1e27_03e3); // fmov s3, wzr
    a.bind(column)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, columns_done)?;
    a.load(Width::Half, 6, 4, 0)?;
    a.load(Width::Half, 7, 3, 0)?;
    a.add_imm64(4, 4, 2)?;
    a.add_imm64(3, 3, 2)?;
    a.lsl_imm64(6, 6, 16)?;
    a.lsl_imm64(7, 7, 16)?;
    a.emit_word(0x1e27_00c0); // fmov s0, w6
    a.emit_word(0x1e27_00e1); // fmov s1, w7
    a.emit_word(0x1e21_0802); // fmul s2, s0, s1
    a.emit_word(0x1e22_2863); // fadd s3, s3, s2
    a.sub_imm64(5, 5, 1)?;
    a.b(column)?;
    a.bind(columns_done)?;
    // X8 = row · N + channel.
    a.mul_reg64(8, 0, 25)?;
    a.add_reg64(8, 8, 1)?;
    a.emit_word(0x1e26_0066); // fmov w6, s3
    let (half, stored) = (a.label(), a.label());
    a.cmp_imm64(29, 0)?;
    a.b_cond(Condition::Ne, half)?;
    a.lsl_imm64(8, 8, 2)?;
    a.add_reg64(8, 23, 8)?;
    a.store(Width::Word, 6, 8, 0)?;
    a.b(stored)?;
    a.bind(half)?;
    a.lsr_imm64(7, 6, 16)?;
    a.mov_imm64(5, 1)?;
    a.and_reg64(7, 7, 5)?;
    a.add_reg64(6, 6, 7)?;
    a.mov_imm64(5, 0x7fff)?;
    a.add_reg64(6, 6, 5)?;
    a.lsr_imm64(6, 6, 16)?;
    a.lsl_imm64(8, 8, 1)?;
    a.add_reg64(8, 23, 8)?;
    a.store(Width::Half, 6, 8, 0)?;
    a.bind(stored)?;
    a.add_imm64(1, 1, 1)?;
    a.add_reg64(2, 2, 28)?;
    a.b(channel)?;
    a.bind(channels_done)?;
    a.add_imm64(0, 0, 1)?;
    a.b(row)?;
    a.bind(rows_done)
}

/// Load X4..X9 with the page-table, TRF and Main LOADSFR operands for the
/// images at X29, X28 and X23.
fn sfr_operands(a: &mut RngdAssembler) -> Result<(), String> {
    a.mov_imm64(24, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 29, 24)?;
    for index in 0..4_u8 {
        a.add_imm64(5 + index, 28, u16::from(index) * 64)?;
        a.mov_imm64(
            24,
            0xff_0100_0800_0000 + u64::from(index) * 0x40_0000_0000,
        )?;
        a.orr_reg64(5 + index, 5 + index, 24)?;
    }
    a.mov_imm64(24, 0xff_1000_a500_0000)?;
    a.orr_reg64(9, 23, 24)
}

fn preamble() -> Result<Vec<(TucCommand, [TucOperand; 4])>, String> {
    let imm = TucOperand::Immediate;
    Ok(vec![
        (
            TucCommand::imm_to_sfr(0, 1)?,
            [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)],
        ),
        (
            TucCommand::registers(4, [0; 4], false)?,
            [TucOperand::Register(4), imm(0), imm(0), imm(0)],
        ),
        (
            TucCommand::imm_to_sfr(0, 128)?,
            [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)],
        ),
    ])
}

fn submit(
    a: &mut RngdAssembler,
    commands: &[(TucCommand, [TucOperand; 4])],
    returned: Label,
) -> Result<(), String> {
    sfr_operands(a)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(
        commands,
        11,
        [12, 13, 14, 15],
        Some(returned),
    )
}

/// [`submit`] that returns once the commands are posted; the next
/// submission waits for them to leave the queue.
fn submit_posted(
    a: &mut RngdAssembler,
    commands: &[(TucCommand, [TucOperand; 4])],
    returned: Label,
) -> Result<(), String> {
    sfr_operands(a)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_timeout(
        commands,
        11,
        [12, 13, 14, 15],
        Some(returned),
    )
}

/// DST = region base + OFFSET. X10 holds wide offsets.
fn region_address(
    a: &mut RngdAssembler,
    dst: u8,
    offset: u64,
) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, REGION)?;
    if offset == 0 {
        return Ok(());
    }
    if offset <= 4095 {
        return a.add_imm64(dst, dst, offset as u16);
    }
    a.mov_imm64(10, offset)?;
    a.add_reg64(dst, dst, 10)
}

/// Rebase a lead SCM address into the lead PE window for fused PE `pe`.
fn globalize(
    a: &mut RngdAssembler,
    register: u8,
    pe: usize,
) -> Result<(), String> {
    if pe == 0 {
        return Ok(());
    }
    let global = a.label();
    a.mov_imm64(10, SLICE_WINDOW)?;
    a.cmp_reg64(register, 10)?;
    a.b_cond(Condition::Cs, global)?;
    a.load(Width::Dword, 10, 31, WINDOW)?;
    a.add_reg64(register, register, 10)?;
    a.bind(global)
}

pub(crate) fn copy_halfwords(
    a: &mut RngdAssembler,
    source: u8,
    destination: u8,
    count: u8,
) -> Result<(), String> {
    let next = a.label();
    let done = a.label();
    a.bind(next)?;
    a.cmp_imm64(count, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.load(Width::Half, 4, source, 0)?;
    a.store(Width::Half, 4, destination, 0)?;
    a.add_imm64(source, source, 2)?;
    a.add_imm64(destination, destination, 2)?;
    a.sub_imm64(count, count, 1)?;
    a.b(next)?;
    a.bind(done)
}

pub(crate) fn zero_halfwords(
    a: &mut RngdAssembler,
    destination: u8,
    count: u8,
) -> Result<(), String> {
    let next = a.label();
    let done = a.label();
    a.bind(next)?;
    a.cmp_imm64(count, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.store(Width::Half, 31, destination, 0)?;
    a.add_imm64(destination, destination, 2)?;
    a.sub_imm64(count, count, 1)?;
    a.b(next)?;
    a.bind(done)
}

/// The firmware maps task SCM as Normal WB and advertises its cache-line size.
fn publish_span(
    a: &mut RngdAssembler,
    address: u8,
    bytes: u64,
) -> Result<(), String> {
    a.mov_imm64(9, bytes)?;
    cache_lines(a, address, CacheOperation::Clean)
}

fn publish_span_register(
    a: &mut RngdAssembler,
    address: u8,
    bytes: u8,
) -> Result<(), String> {
    a.mov_reg64(9, bytes)?;
    cache_lines(a, address, CacheOperation::Clean)
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum CacheOperation {
    Clean,
    Invalidate,
    CleanInvalidate,
}

/// Apply one maintenance operation to [ADDRESS, ADDRESS+X9). X8..X11 carry
/// the line walk; ADDRESS keeps its value.
fn cache_lines(
    a: &mut RngdAssembler,
    address: u8,
    operation: CacheOperation,
) -> Result<(), String> {
    a.cache_line_start(address)?;
    a.add_reg64(9, address, 9)?;
    a.cache_line_walk(match operation {
        CacheOperation::Clean => DC_CVAC,
        CacheOperation::Invalidate => DC_IVAC,
        CacheOperation::CleanInvalidate => DC_CIVAC,
    })
}

/// One stationary pass for LOADSFR: the Main image with its row fields set,
/// the TRF image and the SRAM page table.
pub(crate) type PassImages = (Vec<u8>, [u8; 256], [u8; 128]);

/// Images of one weight-stationary DPE pass of `rows` input rows of K =
/// `columns` against the 16 channel rows at [`PASS_CHANNELS`], FP32
/// Commit: the Main image with its row fields set, the TRF image, and the
/// SRAM page table, all for LOADSFR. Input row r reads `PASS_INPUT + r·2K`;
/// output row r lands at `PASS_COMMIT + 64·r` (channels 0..8, then 8..16).
/// `None` for K outside the stationary schedule.
pub(crate) fn stationary_pass_images(
    columns: u64,
    rows: u16,
) -> Result<Option<PassImages>, String> {
    stationary_pass_images_as(columns, rows, MatrixOutput::F32)
}

/// [`stationary_pass_images`] with the Commit in `output`: FP32 rows of 64
/// bytes, or BF16 rows of 32 bytes (channels 0..8, then 8..16, each sum
/// rounded to nearest even) at `PASS_COMMIT + 32·r`.
pub(crate) fn stationary_pass_images_as(
    columns: u64,
    rows: u16,
    output: MatrixOutput,
) -> Result<Option<PassImages>, String> {
    let Some(shape) = stationary::Shape::of(columns, output) else {
        return Ok(None);
    };
    if shape.feed_flits() * u64::from(rows) > u64::from(u32::MAX) {
        return Ok(None);
    }
    let mut main = stationary::main_template(shape, output)?;
    for offset in [
        stationary::FETCH_ROWS,
        stationary::ITER_ROWS,
        stationary::COMMIT_ROWS,
    ] {
        main.set_u16(offset as usize, rows)?;
    }
    main.set_u32(
        stationary::FETCH_FLITS as usize,
        (shape.feed_flits() * u64::from(rows)) as u32,
    )?;
    Ok(Some((
        main.bytes().to_vec(),
        stationary::trf_image(shape)?,
        sram_page_table(),
    )))
}
