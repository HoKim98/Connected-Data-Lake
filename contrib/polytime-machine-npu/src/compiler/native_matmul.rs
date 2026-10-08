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
    device::{NativeDeviceTask, NativeGroupedBf16Gemv, sram_page_table},
    isa::{
        Condition, DirectDmaDescriptor, Label, RngdAssembler,
        TUC_YIELD_STACK_BYTES, TucCommand, TucOperand, Width,
    },
};

mod cross_slice;
mod device;
mod group_sum;
mod row_copies;
pub mod schedule;
mod select;
mod stationary;
mod streamed;

pub use crate::compiler::native_matrix::{MatrixOutput, ReadOnlyInput};
use crate::consts::compiler::isa::{DC_CIVAC, DC_CVAC, DC_IVAC};
pub use crate::consts::compiler::native_matmul::STACK_BYTES;
use crate::consts::compiler::native_matmul::{
    ACTIVE, BATCH, BATCH_ROWS, BLOCK_BYTES, BLOCK_INPUT, BLOCK_MAIN,
    BLOCK_MAIN_ALT, BLOCK_SCALARS, BLOCK_TRF, BLOCK_TRF_ALT, BLOCK_WEIGHTS,
    CHUNK, CUR_SET, CUR_SRC, DENSE, DENSE_PITCH, DENSE_SLOT, DESC_DENSE,
    DESC_IDLE, DESC_IN, DESC_OUT, DESC_PULL, DESC_STAGE, DESC_W, DIRECT_ROWS,
    DIRECT_W, EMPTY_SLOT, FOLD_BYTES, FOLD_DESCRIPTORS, FOLD_IN_BYTES,
    FOLD_IN_STRIDE, FOLD_LEFT, FOLD_OFFSET, FOLD_OUT_BYTES, FOLD_OUT_STRIDE,
    FOLD_ROWS, FRAME_BYTES, GATHER_STAGE, GATHER_TAGS, GATHERED, GATHERED_ROW,
    HAS_PREV, IN_SLOTS, INPUT_BYTES, INPUT_TAG, INPUT_WS, K_COLUMNS, LEAF,
    MAIN_BYTES, MAX_PES, NEXT_FRAG, NEXT_N, NEXT_ROWB, NEXT_SRC, OUT_ELEMENT,
    OUT_K, OUT_KIND, OUT_SLOTS, OUTPUT_ALT, OUTPUT_WS, OUTPUTS, PACKET_ROW,
    PACKETS, PAD, PADDED, PANEL, PANEL_NEXT, PANEL_OWN, PANEL_ROWS,
    PANEL_ROWS_PER_PE, PART_NEXT_BLOCK, PART_NEXT_W, PENDING, PHASE_START,
    PREV_BATCH_ROWS, PREV_ROW, PULL_SLOTS, PULL_USE, READ_ONLY, REGION,
    REGION_BYTES, ROW, ROWS, SCALAR_BYTES, SCHEDULE, SHARED_INPUT,
    SLICE_WINDOW, SPLIT_RB, SPLIT_RB_MAX, SPLIT_RETURN, SPLIT_ROW0, SPLIT_ROWS,
    SPLIT_W, SPLIT_X, SPLIT_Y, STAGE_BASE, STAGE_SLOTS, SUB_ROWS, W_BASE,
    W_SLOTS, W_STRIDE, WEIGHT_BYTES, WEIGHT_PENDING, WEIGHT_ROWB, WEIGHT_SET,
    WEIGHT_WS, WIDE_BROADCAST, WINDOW, X_BASE, X_STRIDE, Y_BASE, Y_PITCH,
};
pub(crate) use crate::consts::compiler::native_matmul::{
    PASS_CHANNELS, PASS_COMMIT, PASS_INPUT, PASS_SLICE_STRIDE,
    PASS_SLICE_WINDOW,
};
pub use select::find_leaves;

/// K reduction schedule.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum KSplit {
    /// One DPE leaf covers K whenever its resident SRAM panel holds K; wider
    /// K takes the fewest full-root leaves that fit.
    Fit,
    /// The PE leaf counts of the official kernelwise artifacts, chosen by
    /// shape alone: G1 for one channel or dynamic weights, G16 for a
    /// read-only row stride above K, G4 for N>K, G64 for K>N and G8 for N=K.
    Reference,
}

/// PEs of the fused group that `--devices` assigns to the stage.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub fused_pes: u8,
}

impl Placement {
    /// The four fused PEs of one RNGD cluster.
    pub const CLUSTER: Self = Self { fused_pes: 4 };
    /// One PE.
    pub const SINGLE: Self = Self { fused_pes: 1 };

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
pub struct MatmulPlan {
    pub k_split: KSplit,
    pub placement: Placement,
    /// Address of `{count, ticks}` pairs that accumulate the resident
    /// schedule's phases: weight panel, row batch, packing, call setup.
    pub phases: Option<u64>,
    /// Forms of the weight-stationary schedule: bit 0 wide FP32, bit 1
    /// wide BF16, bit 2 long K (four MAC rows, four K parts per entry),
    /// bit 3 wide K: eight-slice K groups summed by the vector route's group
    /// accumulator, bit 4 the split-K parts with a core partial fold in
    /// place of the group sum, bits 5..7 the group-sum Main variant.
    pub stationary: u8,
    /// Most rows any call of the stage passes; calls within one row block
    /// leave the row-copy form out of the body.
    pub max_rows: Option<u64>,
    /// One-row bodies keep the K-group form for the streamed widths' calls
    /// that the streamed form declines at run time; without it those calls
    /// run on the core and the body drops the K-group text.
    pub one_row_groups: bool,
    /// MAC rows (4; 0 keeps the eight-row shape) of the narrow stationary
    /// slices of one-row bodies: a call whose channels fit one panel of
    /// `2 · narrow_mac_rows` channels per slice takes that shape.
    pub narrow_mac_rows: u64,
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
pub struct MatmulArguments {
    pub input: u32,
    pub weights: u32,
    pub output: u32,
    pub rows: u32,
    pub outputs: u32,
    pub columns: u32,
    pub input_stride: Option<u32>,
    pub weight_stride: Option<u32>,
}

/// Output element bytes of a schedule: fixed at emission, or the shared
/// body's frame word.
#[derive(Copy, Clone, Debug)]
pub(super) enum ElementSource {
    Fixed(u64),
    Frame,
}

impl ElementSource {
    fn of(output: MatrixOutput) -> Self {
        Self::Fixed(match output {
            MatrixOutput::F32 => 4,
            MatrixOutput::Bf16 => 2,
        })
    }

    /// X{register} = the element bytes.
    pub(super) fn load(
        self,
        a: &mut RngdAssembler,
        register: u8,
    ) -> Result<(), String> {
        match self {
            Self::Fixed(bytes) => a.mov_imm64(register, bytes),
            Self::Frame => a.load(Width::Dword, register, 31, OUT_ELEMENT),
        }
    }
}

fn slot(table: u32, row: usize, pe: usize) -> u32 {
    table + 8 * (MAX_PES * row + pe) as u32
}

fn descriptor(table: u64, row: usize, pe: usize) -> u64 {
    table + 256 * (MAX_PES * row + pe) as u64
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
        KSplit::Reference => device::GROUPS.to_vec(),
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
pub fn workspace_bytes(columns: &[u64]) -> Result<u64, String> {
    workspace_bytes_planned(columns, MatrixOutput::F32, MatmulPlan::default())
}

/// Input packing rows, one packed weight panel and a DMA pad per schedule.
pub fn workspace_bytes_planned(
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

/// X19 carries the guest register file and X20 the guest memory base.
/// Source input matrices retain their contents throughout the call, and Y
/// occupies its own allocation. The launch owns the Tensor Unit until return.
pub fn emit_callable(
    arguments: MatmulArguments,
    columns: &[u64],
    workspace: u64,
    read_only: &[ReadOnlyInput],
) -> Result<NativeDeviceTask, String> {
    emit_callable_output(
        arguments,
        columns,
        workspace,
        read_only,
        MatrixOutput::Bf16,
    )
}

/// Retain FP32 contraction results or round them to BF16 in Commit.
pub fn emit_callable_output(
    arguments: MatmulArguments,
    columns: &[u64],
    workspace: u64,
    read_only: &[ReadOnlyInput],
    output: MatrixOutput,
) -> Result<NativeDeviceTask, String> {
    emit_callable_planned(
        arguments,
        columns,
        workspace,
        read_only,
        output,
        MatmulPlan::default(),
    )
}

/// Emit one matrix leaf under an explicit K split and fused placement.
pub fn emit_callable_planned(
    arguments: MatmulArguments,
    columns: &[u64],
    workspace: u64,
    read_only: &[ReadOnlyInput],
    output: MatrixOutput,
    plan: MatmulPlan,
) -> Result<NativeDeviceTask, String> {
    let pes = plan.placement.pes()?;
    let mut a = RngdAssembler::new();
    let done = a.label();
    let failed = a.label();
    let returned = a.label();
    a.reserve_stack(FRAME_BYTES)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.store(Width::Dword, 31, 31, SPLIT_RETURN)?;
    a.store(Width::Dword, 31, 31, Y_PITCH)?;
    a.store(Width::Dword, 31, 31, WEIGHT_PENDING)?;
    a.store(Width::Dword, 31, 31, PART_NEXT_BLOCK)?;
    for (slot, local) in [
        (arguments.input, X_BASE),
        (arguments.weights, W_BASE),
        (arguments.output, Y_BASE),
    ] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.add_reg64(1, 20, 1)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    for (slot, local) in [(arguments.rows, ROWS), (arguments.outputs, OUTPUTS)]
    {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Eq, done)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 19, arguments.columns * 8)?;
    for (slot, local) in [
        (arguments.input_stride, X_STRIDE),
        (arguments.weight_stride, W_STRIDE),
    ] {
        if let Some(slot) = slot {
            a.load(Width::Dword, 2, 19, slot * 8)?;
        } else {
            a.mov_reg64(2, 1)?;
        }
        a.lsl_imm64(2, 2, 1)?;
        a.store(Width::Dword, 2, 31, local)?;
    }
    let nonempty = a.label();
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, nonempty)?;
    a.load(Width::Dword, 2, 31, Y_BASE)?;
    a.load(Width::Dword, 3, 31, ROWS)?;
    a.load(Width::Dword, 4, 31, OUTPUTS)?;
    a.mul_reg64(3, 3, 4)?;
    if output == MatrixOutput::F32 {
        a.lsl_imm64(3, 3, 1)?;
    }
    zero_halfwords(&mut a, 2, 3)?;
    a.b(done)?;
    a.bind(nonempty)?;
    // Fused PEs reach lead SCM through the lead window
    // ((([0xfffe0]+0x80)<<3) + ([0xfffe8]&3)) << 29: virtual NPU and physical
    // PE.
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
        .collect::<Vec<_>>();
    let mut schedules = Vec::new();
    for &width in &widths {
        for groups in schedule_groups(width, output, plan)? {
            schedules.push((width, groups, a.label()));
        }
    }
    let branch = |width: u64, groups: u16| {
        schedules
            .iter()
            .find(|&&(held, count, _)| held == width && count == groups)
            .map(|&(_, _, label)| label)
            .expect("compiled K-group branch")
    };
    match plan.k_split {
        KSplit::Fit => {
            for &width in &widths {
                let Some(groups) = fit_groups(width, output) else {
                    continue;
                };
                a.mov_imm64(2, width)?;
                a.cmp_reg64(1, 2)?;
                a.b_cond(Condition::Eq, branch(width, groups))?;
            }
            a.b(failed)?;
        }
        KSplit::Reference => {
            a.store(Width::Dword, 31, 31, READ_ONLY)?;
            let weight_selected = a.label();
            for input in read_only {
                let next = a.label();
                a.load(Width::Dword, 2, 31, W_BASE)?;
                a.mov_imm64(3, input.invocation_word)?;
                a.add_reg64(3, 20, 3)?;
                a.load(Width::Dword, 3, 3, 0)?;
                a.add_reg64(3, 20, 3)?;
                a.cmp_reg64(2, 3)?;
                a.b_cond(Condition::Ne, next)?;
                a.load(Width::Dword, 3, 31, OUTPUTS)?;
                a.load(Width::Dword, 4, 31, W_STRIDE)?;
                a.mul_reg64(3, 3, 4)?;
                a.mov_imm64(4, input.bytes)?;
                a.cmp_reg64(3, 4)?;
                a.b_cond(Condition::Hi, next)?;
                a.mov_imm64(2, 1)?;
                a.store(Width::Dword, 2, 31, READ_ONLY)?;
                a.b(weight_selected)?;
                a.bind(next)?;
            }
            a.bind(weight_selected)?;
            let dispatch = widths
                .iter()
                .map(|&width| (width, a.label()))
                .collect::<Vec<_>>();
            for &(width, label) in &dispatch {
                a.mov_imm64(2, width)?;
                a.cmp_reg64(1, 2)?;
                a.b_cond(Condition::Eq, label)?;
            }
            a.b(failed)?;
            for (width, label) in dispatch {
                a.bind(label)?;
                a.load(Width::Dword, 2, 31, OUTPUTS)?;
                a.cmp_imm64(2, 1)?;
                a.b_cond(Condition::Eq, branch(width, 1))?;
                a.load(Width::Dword, 2, 31, READ_ONLY)?;
                a.cmp_imm64(2, 0)?;
                a.b_cond(Condition::Eq, branch(width, 1))?;
                a.load(Width::Dword, 2, 31, W_STRIDE)?;
                a.mov_imm64(3, width * 2)?;
                a.cmp_reg64(2, 3)?;
                a.b_cond(Condition::Hi, branch(width, 16))?;
                a.load(Width::Dword, 2, 31, OUTPUTS)?;
                a.mov_imm64(3, width)?;
                a.cmp_reg64(2, 3)?;
                a.b_cond(Condition::Hi, branch(width, 4))?;
                a.b_cond(Condition::Cc, branch(width, 64))?;
                a.b(branch(width, 8))?;
            }
        }
    }
    // Single-leaf widths share one resident body and carry a data block each;
    // widths of the weight-stationary schedule enter it first.
    let resident = schedules.iter().any(|&(_, groups, _)| groups == 1);
    let resident_entry = a.label();
    let stationary_entry = a.label();
    let copies_entry = a.label();
    let stationary_done = a.label();
    let mut stationary_widths = false;
    let mut cross_widths = Vec::new();
    let wide = plan.stationary & stationary::SPLIT != 0;
    let cross = plan.stationary & cross_slice::FOLD == 0;
    for &(width, groups, label) in &schedules {
        a.bind(label)?;
        if groups == 1 {
            let block = resident_block(&mut a, width, output)?;
            let stationary_block =
                stationary::block(&mut a, width, output, plan.stationary)?;
            a.adr(21, block)?;
            let cross_block = if wide && cross {
                cross_slice::block(&mut a, width, output, plan.stationary)?
            } else {
                None
            };
            let split = (output == MatrixOutput::F32 && wide)
                .then(|| stationary::split_parts(width))
                .flatten();
            // K groups take the narrow widths too under cross_slice::NARROW.
            let narrow =
                cross_slice::narrow(plan.stationary) && cross_block.is_some();
            if let (Some(stationary_block), false) = (stationary_block, narrow)
            {
                a.adr(22, stationary_block)?;
                a.b(copies_entry)?;
                stationary_widths = true;
            } else if let Some(cross_block) = cross_block {
                let entry = a.label();
                a.adr(22, cross_block)?;
                a.b(entry)?;
                cross_widths.push((width, entry));
            } else if let Some(parts) = split {
                // Every distinct part width carries its own stationary block.
                let mut blocks: Vec<(u64, Label)> = Vec::new();
                let mut labelled = Vec::new();
                for (offset, part) in parts {
                    let block =
                        match blocks.iter().find(|(held, _)| *held == part) {
                            Some(&(_, block)) => block,
                            None => {
                                let block = stationary::block(
                                &mut a, part, output, 1,
                            )?
                            .ok_or(
                                "split-K part outside the stationary schedule",
                            )?;
                                blocks.push((part, block));
                                block
                            }
                        };
                    labelled.push((offset, block));
                }
                stationary::emit_split(
                    &mut a,
                    &labelled,
                    pes,
                    stationary_entry,
                    resident_entry,
                    done,
                    workspace,
                    resident_workspace_bytes(width, output)?,
                    plan.phases,
                    returned,
                )?;
                stationary_widths = true;
            } else {
                a.b(resident_entry)?;
            }
        } else {
            emit_leaves(
                &mut a, width, groups, output, workspace, failed, done,
                returned,
            )?;
        }
    }
    if resident {
        let shared = resident_shared(&mut a, output)?;
        for (width, entry) in cross_widths {
            a.bind(entry)?;
            cross_slice::emit(
                &mut a,
                width,
                ElementSource::of(output),
                pes,
                plan.stationary,
                shared.fill,
                resident_entry,
                done,
                returned,
                plan.phases,
            )?;
        }
        if stationary_widths {
            // Narrow outputs over many rows take row copies of the panel.
            a.bind(copies_entry)?;
            row_copies::emit(
                &mut a,
                ElementSource::of(output),
                pes,
                shared.fill,
                stationary_entry,
                stationary_done,
                returned,
                plan.phases,
            )?;
            a.bind(stationary_entry)?;
            stationary::emit(
                &mut a,
                ElementSource::of(output),
                pes,
                shared.fill,
                resident_entry,
                stationary_done,
                returned,
                plan.phases,
                true,
                false,
            )?;
            // A split part returns to its driver; a whole call finishes.
            a.bind(stationary_done)?;
            a.load(Width::Dword, 1, 31, SPLIT_RETURN)?;
            a.cmp_imm64(1, 0)?;
            a.b_cond(Condition::Eq, done)?;
            a.br(1)?;
        }
        a.bind(resident_entry)?;
        emit_resident(
            &mut a,
            &shared,
            output,
            pes,
            workspace,
            failed,
            done,
            returned,
            plan.phases,
        )?;
    }
    a.bind(failed)?;
    a.mov_imm64(0, 3)?;
    a.b(returned)?;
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

/// The entry text of one matrix leaf into [`emit_callable_shared`]: its
/// argument slots into X10..X17 (input, weights, output, rows, outputs,
/// columns, input stride, weight stride; a leaf without strides passes its
/// columns), its output element into X9 (0 FP32, 1 BF16), then the `B` that
/// the image links to the shared body.
pub fn shared_entry(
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
pub(crate) mod forms {
    use super::{MatmulPlan, MatrixOutput, cross_slice, stationary, streamed};
    pub(crate) use crate::consts::compiler::native_matmul::forms::STATIONARY_MAX_K;

    pub(crate) fn pes(plan: &MatmulPlan) -> u64 {
        plan.placement.pes().map_or(0, |pes| pes as u64)
    }

    pub(crate) fn stationary_channels(
        columns: u64,
        output: MatrixOutput,
        forms: u8,
        narrow: Option<u64>,
    ) -> Option<u64> {
        stationary::slice_channels(columns, output, forms, narrow)
    }

    pub(crate) fn group_parts(
        columns: u64,
        forms: u8,
    ) -> Option<(Vec<(u64, u64)>, Vec<u64>)> {
        cross_slice::parts(columns, forms)
    }

    /// K groups are compiled for a width: the split bit on, the core fold off.
    pub(crate) fn groups_enabled(forms: u8) -> bool {
        forms & stationary::SPLIT != 0 && forms & cross_slice::FOLD == 0
    }

    pub(crate) fn narrow_groups(forms: u8) -> bool {
        cross_slice::narrow(forms)
    }

    pub(crate) fn whole_groups(columns: u64) -> bool {
        cross_slice::whole_groups(columns)
    }

    pub(crate) fn streamed_width(columns: u64) -> bool {
        streamed::admits(columns)
    }

    pub(crate) fn stationary_depth(
        columns: u64,
        output: MatrixOutput,
        narrow: Option<u64>,
    ) -> Option<u8> {
        stationary::depth(columns, output, narrow)
    }

    pub(crate) fn group_depth(
        columns: u64,
        output: MatrixOutput,
        forms: u8,
    ) -> Option<u8> {
        cross_slice::depth(columns, output, forms)
    }

    pub(crate) fn streamed_depth(columns: u64) -> Option<u8> {
        streamed::depth(columns)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is one independent input of this step, and a \
                  bundle of them would only rename them"
    )]
    pub(crate) fn streamed_accepts(
        columns: u64,
        rows: u64,
        outputs: u64,
        element: u64,
        pes: u64,
        aligned: bool,
        weights_in_hbm: bool,
        output_in_hbm: bool,
    ) -> bool {
        streamed::accepts(
            columns,
            rows,
            outputs,
            element,
            pes,
            aligned,
            weights_in_hbm,
            output_in_hbm,
        )
    }
}

/// One matrix body for both output elements and every argument layout. The
/// leaf's [`shared_entry`] text passes its arguments in X10..X17 and its
/// output in X9: 0 writes FP32 rows, 1 BF16 rows rounded to nearest even.
/// Each K width takes the weight-stationary or K-group form with the data
/// block of the selected output; every other width, and every call outside
/// a form's shape or alignment, takes the core loop, which adds the column
/// products in column order as the source does.
pub fn emit_callable_shared(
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
        if plan.max_rows == Some(1) && width > stationary::MAX_K {
            if let Some(block) = streamed::block(&mut a, width)? {
                let continued = a.label();
                a.adr(1, continued)?;
                a.store(Width::Dword, 1, 31, streamed::FALLBACK)?;
                a.adr(22, block)?;
                a.b(streamed_entry)?;
                a.bind(continued)?;
                streamed_widths = true;
                streamed_width = !plan.one_row_groups;
            }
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

fn fused_slots(table: u32, row: usize, pes: usize) -> [TucOperand; 4] {
    std::array::from_fn(|pe| {
        if pe < pes {
            TucOperand::Stack(slot(table, row, pe))
        } else {
            TucOperand::Immediate(EMPTY_SLOT)
        }
    })
}

fn lead_slot(offset: u32) -> [TucOperand; 4] {
    let empty = TucOperand::Immediate(EMPTY_SLOT);
    [TucOperand::Stack(offset), empty, empty, empty]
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

/// X3: the TRF image chunk of the second input buffer; X2: the Main image of
/// the second commit output buffer.
fn alternate_operands(a: &mut RngdAssembler) -> Result<(), String> {
    a.add_imm64(3, 28, (BLOCK_TRF_ALT - BLOCK_TRF) as u16)?;
    a.mov_imm64(24, 0xff_0100_0800_0000)?;
    a.orr_reg64(3, 3, 24)?;
    a.add_imm64(2, 23, (BLOCK_MAIN_ALT - BLOCK_MAIN) as u16)?;
    a.mov_imm64(24, 0xff_1000_a500_0000)?;
    a.orr_reg64(2, 2, 24)
}

/// [`submit`] with the [`alternate_operands`].
fn submit_rows(
    a: &mut RngdAssembler,
    commands: &[(TucCommand, [TucOperand; 4])],
    returned: Label,
) -> Result<(), String> {
    sfr_operands(a)?;
    alternate_operands(a)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(
        commands,
        11,
        [12, 13, 14, 15],
        Some(returned),
    )
}

/// [`submit_rows`] that returns once the commands are posted; the next
/// submission waits for them.
fn submit_rows_posted(
    a: &mut RngdAssembler,
    commands: &[(TucCommand, [TucOperand; 4])],
    returned: Label,
) -> Result<(), String> {
    sfr_operands(a)?;
    alternate_operands(a)?;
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

fn copy_dwords(
    a: &mut RngdAssembler,
    source: u8,
    destination: u8,
    count: u64,
) -> Result<(), String> {
    let next = a.label();
    a.mov_imm64(3, count)?;
    a.bind(next)?;
    a.load(Width::Dword, 2, source, 0)?;
    a.store(Width::Dword, 2, destination, 0)?;
    a.add_imm64(source, source, 8)?;
    a.add_imm64(destination, destination, 8)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, next)
}

/// Fill DESCRIPTOR's axis-1 and axis-2 limits on both endpoints.
fn store_limits(
    a: &mut RngdAssembler,
    descriptor: u8,
    axis1: u8,
    axis2: u8,
) -> Result<(), String> {
    for (register, offset) in [(axis1, 0x22), (axis2, 0x24)] {
        a.store(Width::Half, register, descriptor, offset)?;
        a.store(Width::Half, register, descriptor, offset + 0x30)?;
    }
    Ok(())
}

/// Input and weight descriptor templates, Main and TRF images, and K, padded
/// K, padded row bytes and panel bytes for one K width.
fn resident_block(
    a: &mut RngdAssembler,
    columns: u64,
    output: MatrixOutput,
) -> Result<Label, String> {
    let tile = device::Tile::new(columns, 1, output)?;
    let geometry = tile.vector;
    let mut configuration = tile.configuration(output)?;
    // The broadcast reads the staged row from slice-0 SRAM; rows of whole
    // 256-byte fragments move eight packets per fragment.
    if geometry.input_bytes % 256 == 0 && WIDE_BROADCAST {
        let broadcast = &mut configuration.dma[0];
        let fragments = u16::try_from(geometry.input_bytes / 256)
            .map_err(|_| "matrix broadcast fragment count exceeds u16")?;
        broadcast.source_limits[3] = fragments;
        broadcast.destination_limits[3] = fragments;
        broadcast.source_strides[0] = 256;
        broadcast.source_strides[3] = 256;
        broadcast.destination_strides[0] = 256;
        broadcast.destination_strides[3] = 256;
    }
    // Both channel groups read one broadcast copy: the TRF fetch walks the
    // row's words twice over a zero-stride group axis.
    if SHARED_INPUT {
        let trf = &mut configuration.trf_sfr;
        let words = u16::from_le_bytes([trf[0x10], trf[0x11]]);
        trf[0x10..0x12].copy_from_slice(&(words / 2).to_le_bytes());
        trf[0x12..0x14].copy_from_slice(&2_u16.to_le_bytes());
        configuration.dma[0].source_limits[2] = 1;
        configuration.dma[0].destination_limits[2] = 1;
    }
    let mut block = vec![0_u8; BLOCK_BYTES];
    block[BLOCK_INPUT as usize..][..256]
        .copy_from_slice(&configuration.dma[0].encode());
    block[BLOCK_WEIGHTS as usize..][..256]
        .copy_from_slice(&configuration.dma[1].encode());
    block[BLOCK_MAIN as usize..][..MAIN_BYTES]
        .copy_from_slice(configuration.main_sfr.bytes());
    let mut alternate_main = configuration.main_sfr.bytes().to_vec();
    alternate_main[0x108..0x10c].copy_from_slice(&OUTPUT_ALT.to_le_bytes());
    block[BLOCK_MAIN_ALT as usize..][..MAIN_BYTES]
        .copy_from_slice(&alternate_main);
    block[BLOCK_TRF as usize..][..256].copy_from_slice(&configuration.trf_sfr);
    let mut alternate = [0_u8; 64];
    alternate.copy_from_slice(&configuration.trf_sfr[..64]);
    let base = u32::try_from(geometry.input_bytes)
        .map_err(|_| "matrix input buffer offset exceeds u32")?;
    alternate[..4].copy_from_slice(&base.to_le_bytes());
    block[BLOCK_TRF_ALT as usize..][..64].copy_from_slice(&alternate);
    for (index, value) in [
        columns,
        geometry.padded_columns,
        geometry.input_bytes,
        geometry.weight_bytes,
    ]
    .into_iter()
    .enumerate()
    {
        block[BLOCK_SCALARS as usize + 8 * index..][..8]
            .copy_from_slice(&value.to_le_bytes());
    }
    let entry = a.label();
    a.b(entry)?;
    let label = a.append_data_aligned(&block, 256)?;
    a.bind(entry)?;
    Ok(label)
}

/// Templates shared by every K width of one leaf.
struct ResidentShared {
    gather: Label,
    dense: Label,
    idle: Label,
    fill: Label,
}

fn resident_shared(
    a: &mut RngdAssembler,
    output: MatrixOutput,
) -> Result<ResidentShared, String> {
    let configuration =
        device::Tile::new(NativeGroupedBf16Gemv::BF16_PER_FLIT, 1, output)?
            .configuration(output)?;
    // Each channel's committed value moves as one 8-byte fragment: channel
    // c = s + 64t lands at byte 8c of the gather row.
    let fragment = GATHERED as i32;
    let mut gather = configuration.dma[2].clone();
    gather.source_strides[0] = fragment;
    gather.destination_base = 0;
    gather.destination_strides[..3].copy_from_slice(&[
        fragment,
        fragment,
        64 * fragment,
    ]);
    let dense = DirectDmaDescriptor {
        source_base: 0,
        destination_base: 0,
        source_limits: [1; 8],
        source_strides: [32, 32, DENSE_PITCH as i32, 0, 0, 0, 0, 0],
        destination_limits: [1; 8],
        destination_strides: [32, 32, 0, 0, 0, 0, 0, 0],
    };
    let idle = DirectDmaDescriptor {
        source_base: 0,
        destination_base: 0,
        source_limits: [1; 8],
        source_strides: [32, 32, 32, 0, 0, 0, 0, 0],
        destination_limits: [1; 8],
        destination_strides: [32, 32, 32, 0, 0, 0, 0, 0],
    };
    let entry = a.label();
    a.b(entry)?;
    let gather = a.append_data_aligned(&gather.encode(), 256)?;
    let dense = a.append_data_aligned(&dense.encode(), 256)?;
    let idle = a.append_data_aligned(&idle.encode(), 256)?;
    let fill = a.append_data_aligned(&sram_page_table(), 64)?;
    a.bind(entry)?;
    Ok(ResidentShared {
        gather,
        dense,
        idle,
        fill,
    })
}

/// X1 walks a K-element source row and X2 its padded destination.
fn pack_row(a: &mut RngdAssembler) -> Result<(), String> {
    a.load(Width::Dword, 3, 31, K_COLUMNS)?;
    copy_halfwords(a, 1, 2, 3)?;
    a.load(Width::Dword, 3, 31, PADDED)?;
    a.load(Width::Dword, 4, 31, K_COLUMNS)?;
    a.sub_reg64(3, 3, 4)?;
    zero_halfwords(a, 2, 3)
}

/// The single-leaf schedule for the K width whose block X21 names.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
fn emit_resident(
    a: &mut RngdAssembler,
    shared: &ResidentShared,
    output: MatrixOutput,
    pes: usize,
    workspace: u64,
    failed: Label,
    done: Label,
    returned: Label,
    phases: Option<u64>,
) -> Result<(), String> {
    let (element, element_shift, element_width) = match output {
        MatrixOutput::Bf16 => (2_u64, 1_u8, Width::Half),
        MatrixOutput::F32 => (4, 2, Width::Word),
    };
    phase_start(a, phases)?;
    a.store(Width::Dword, 21, 31, SCHEDULE)?;
    for (index, local) in [K_COLUMNS, PADDED, INPUT_BYTES, WEIGHT_BYTES]
        .into_iter()
        .enumerate()
    {
        a.load(Width::Dword, 1, 21, BLOCK_SCALARS as u32 + 8 * index as u32)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    // Linear-memory workspace: packed input rows, one packed panel, DMA pad.
    a.mov_imm64(1, workspace)?;
    a.add_reg64(1, 20, 1)?;
    a.store(Width::Dword, 1, 31, INPUT_WS)?;
    a.load(Width::Dword, 2, 31, INPUT_BYTES)?;
    a.lsl_imm64(2, 2, BATCH.trailing_zeros() as u8)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, WEIGHT_WS)?;
    a.load(Width::Dword, 2, 31, WEIGHT_BYTES)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, PAD)?;
    a.add_imm64(19, 31, SCALAR_BYTES as u16)?;
    a.add_imm64(19, 19, 255)?;
    a.lsr_imm64(19, 19, 8)?;
    a.lsl_imm64(19, 19, 8)?;
    a.store(Width::Dword, 19, 31, REGION)?;
    a.add_imm64(23, 21, BLOCK_MAIN as u16)?;
    a.add_imm64(28, 21, BLOCK_TRF as u16)?;
    a.adr(29, shared.fill)?;
    a.mov_imm64(24, 0xff_ffff)?;
    for register in [23, 28, 29] {
        a.cmp_reg64(register, 24)?;
        a.b_cond(Condition::Hi, failed)?;
    }
    publish_span(a, 23, 1320)?;
    publish_span(a, 28, 256)?;
    a.add_imm64(3, 28, (BLOCK_TRF_ALT - BLOCK_TRF) as u16)?;
    publish_span(a, 3, 64)?;
    a.add_imm64(3, 23, (BLOCK_MAIN_ALT - BLOCK_MAIN) as u16)?;
    a.mov_imm64(24, 0xff_ffff)?;
    a.cmp_reg64(3, 24)?;
    a.b_cond(Condition::Hi, failed)?;
    publish_span(a, 3, MAIN_BYTES as u64)?;
    publish_span(a, 29, 128)?;

    // Per-call descriptor copies in SCM; fused PEs fetch theirs through the
    // lead window, and gather into lead SCM packet rows.
    for pe in 0..pes {
        a.load(Width::Dword, 21, 31, SCHEDULE)?;
        a.add_imm64(21, 21, BLOCK_WEIGHTS as u16)?;
        region_address(a, 22, DESC_W + 256 * pe as u64)?;
        copy_dwords(a, 21, 22, 32)?;
    }
    for row in 0..BATCH {
        for pe in 0..pes {
            a.load(Width::Dword, 21, 31, SCHEDULE)?;
            region_address(a, 22, descriptor(DESC_IN, row, pe))?;
            copy_dwords(a, 21, 22, 32)?;
            a.adr(21, shared.gather)?;
            region_address(a, 22, descriptor(DESC_OUT, row, pe))?;
            copy_dwords(a, 21, 22, 32)?;
            region_address(a, 22, descriptor(DESC_OUT, row, pe))?;
            a.mov_imm64(1, GATHER_STAGE + PACKET_ROW * row as u64)?;
            a.store(Width::Dword, 1, 22, 0x18)?;
            if row % 2 == 1 {
                a.mov_imm64(1, 0x1000_0000 + u64::from(OUTPUT_ALT))?;
                a.store(Width::Dword, 1, 22, 0x10)?;
            }
        }
    }
    // Pull p: fused PE p's gathered rows into its lead SCM block.
    for pe in 0..pes {
        region_address(a, 22, DESC_PULL + 256 * pe as u64)?;
        for offset in (0..256).step_by(8) {
            a.store(Width::Dword, 31, 22, offset)?;
        }
        a.mov_imm64(1, GATHER_STAGE)?;
        a.store(Width::Dword, 1, 22, 0x10)?;
        region_address(a, 1, PACKETS + GATHERED_ROW * (BATCH * pe) as u64)?;
        globalize(a, 1, pe)?;
        a.store(Width::Dword, 1, 22, 0x18)?;
        a.mov_imm64(1, 1)?;
        a.mov_imm64(2, GATHERED_ROW / 256)?;
        a.mov_imm64(3, BATCH as u64)?;
        a.mov_imm64(4, 256)?;
        for (limits, strides, pitch) in
            [(0x20_u32, 0x30_u32, PACKET_ROW), (0x50, 0x60, GATHERED_ROW)]
        {
            a.store(Width::Half, 1, 22, limits)?;
            a.store(Width::Half, 2, 22, limits + 2)?;
            a.store(Width::Half, 3, 22, limits + 4)?;
            for axis in 3..8 {
                a.store(Width::Half, 1, 22, limits + 2 * axis)?;
            }
            a.store(Width::Word, 4, 22, strides)?;
            a.store(Width::Word, 4, 22, strides + 4)?;
            a.mov_imm64(5, pitch)?;
            a.store(Width::Word, 5, 22, strides + 8)?;
        }
    }
    region_address(a, 22, DESC_PULL)?;
    publish_span(a, 22, (MAX_PES * 256) as u64)?;
    // Broadcast sources read the staged rows in slice 0 of the executing PE.
    for row in 0..BATCH {
        a.load(Width::Dword, 1, 31, INPUT_BYTES)?;
        a.mov_imm64(2, row as u64)?;
        a.mul_reg64(1, 1, 2)?;
        a.mov_imm64(2, STAGE_BASE)?;
        a.add_reg64(1, 1, 2)?;
        // Odd rows land in the second input buffer, one row above the first.
        if row % 2 == 1 {
            a.load(Width::Dword, 3, 31, INPUT_BYTES)?;
            a.mov_imm64(2, 0x1000_0000)?;
            a.add_reg64(3, 3, 2)?;
        }
        for pe in 0..pes {
            region_address(a, 22, descriptor(DESC_IN, row, pe))?;
            a.store(Width::Dword, 1, 22, 0x10)?;
            if row % 2 == 1 {
                a.store(Width::Dword, 3, 22, 0x18)?;
            }
        }
    }
    // Stage descriptor p: [1, P/16, rows] 32-byte fragments from the batch's
    // rows into STAGE_BASE rows of INPUT_BYTES.
    for pe in 0..pes {
        region_address(a, 22, DESC_STAGE + 256 * pe as u64)?;
        for offset in (0..256).step_by(8) {
            a.store(Width::Dword, 31, 22, offset)?;
        }
        a.mov_imm64(1, STAGE_BASE)?;
        a.store(Width::Dword, 1, 22, 0x18)?;
        a.load(Width::Dword, 2, 31, PADDED)?;
        a.lsr_imm64(2, 2, 4)?;
        a.mov_imm64(3, 1)?;
        a.mov_imm64(4, 32)?;
        a.load(Width::Dword, 5, 31, INPUT_BYTES)?;
        for (limits, strides) in [(0x20_u32, 0x30_u32), (0x50, 0x60)] {
            a.store(Width::Half, 3, 22, limits)?;
            a.store(Width::Half, 2, 22, limits + 2)?;
            for axis in 2..8 {
                a.store(Width::Half, 3, 22, limits + 2 * axis)?;
            }
            a.store(Width::Word, 4, 22, strides)?;
            a.store(Width::Word, 4, 22, strides + 4)?;
        }
        a.store(Width::Word, 5, 22, 0x68)?;
    }
    for pe in pes..MAX_PES {
        a.mov_imm64(1, EMPTY_SLOT)?;
        a.store(Width::Dword, 1, 31, slot(STAGE_SLOTS, 0, pe))?;
    }
    for (template, offset) in
        [(shared.dense, DESC_DENSE), (shared.idle, DESC_IDLE)]
    {
        a.adr(21, template)?;
        region_address(a, 22, offset)?;
        copy_dwords(a, 21, 22, 32)?;
        region_address(a, 22, offset)?;
        region_address(a, 1, DENSE)?;
        a.store(Width::Dword, 1, 22, 0x10)?;
    }
    region_address(a, 22, DESC_IDLE)?;
    a.load(Width::Dword, 1, 31, PAD)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.store(Width::Dword, 22, 31, DENSE_SLOT)?;
    a.store(Width::Dword, 31, 31, PENDING)?;
    publish_span(a, 19, PACKETS)?;
    // Earlier stack users may hold dirty lines over the gathered rows; retire
    // them before the pulls write memory underneath.
    region_address(a, 22, PACKETS)?;
    a.mov_imm64(9, (BATCH * MAX_PES) as u64 * GATHERED_ROW)?;
    cache_lines(a, 22, CacheOperation::CleanInvalidate)?;

    // Rows stream in place when K fills whole packets and each row starts on
    // a 32-byte boundary; weight sub-panels also need a 32-byte row stride.
    let packets_filled = a.label();
    a.store(Width::Dword, 31, 31, DIRECT_ROWS)?;
    a.store(Width::Dword, 31, 31, DIRECT_W)?;
    a.load(Width::Dword, 1, 31, K_COLUMNS)?;
    a.load(Width::Dword, 2, 31, PADDED)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Ne, packets_filled)?;
    let aligned_rows = a.label();
    a.load(Width::Dword, 1, 31, X_BASE)?;
    a.load(Width::Dword, 2, 31, X_STRIDE)?;
    a.orr_reg64(1, 1, 2)?;
    a.mov_imm64(2, 31)?;
    a.and_reg64(1, 1, 2)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, aligned_rows)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, DIRECT_ROWS)?;
    a.bind(aligned_rows)?;
    a.load(Width::Dword, 1, 31, W_BASE)?;
    a.load(Width::Dword, 2, 31, W_STRIDE)?;
    a.orr_reg64(1, 1, 2)?;
    a.mov_imm64(2, 31)?;
    a.and_reg64(1, 1, 2)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, packets_filled)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, DIRECT_W)?;
    a.bind(packets_filled)?;

    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait_dma = TucCommand::wait(false, 1, 0);
    let mut weight_batch = preamble()?;
    weight_batch.extend([(dma, lead_slot(DENSE_SLOT)), (wait_dma, empty)]);
    weight_batch
        .extend([(dma, fused_slots(W_SLOTS, 0, pes)), (wait_dma, empty)]);
    // The batch runs as two submissions: each stays within the ring's 64
    // operand cells.
    // Row r's broadcast fills input buffer r % 2 under tag INPUT_TAG while
    // row r - 1 loads the TRF, runs the DPE pass and gathers.
    let wait_input = TucCommand::wait(false, 1, INPUT_TAG as u16);
    let trf =
        |row: usize| TucOperand::Register(if row % 2 == 1 { 3 } else { 5 });
    // Row r's DPE pass commits to output buffer r % 2 once row r - 2's gather
    // from it completes; its gather runs during row r + 1's TRF load and DPE.
    let main =
        |row: usize| TucOperand::Register(if row % 2 == 1 { 2 } else { 9 });
    let wait_gather =
        |row: usize| TucCommand::wait(false, 1, GATHER_TAGS[row % 2] as u16);
    let mut row_batch = preamble()?;
    row_batch.extend([(dma, lead_slot(DENSE_SLOT)), (wait_dma, empty)]);
    row_batch.extend([(dma, fused_slots(PULL_USE, 0, pes)), (wait_dma, empty)]);
    row_batch
        .extend([(dma, fused_slots(STAGE_SLOTS, 0, pes)), (wait_dma, empty)]);
    row_batch.push((dma, fused_slots(IN_SLOTS, 0, pes)));
    let mut row_batch_tail = Vec::new();
    for row in 0..BATCH {
        let part = if row == 0 {
            &mut row_batch
        } else {
            &mut row_batch_tail
        };
        part.push((wait_input, empty));
        if row + 1 < BATCH {
            part.push((dma, fused_slots(IN_SLOTS, row + 1, pes)));
        }
        part.extend([
            (op4, [trf(row), imm(0), imm(0), imm(0)]),
            (op4, [TucOperand::Register(6), imm(0), imm(0), imm(0)]),
            (op4, [TucOperand::Register(7), imm(0), imm(0), imm(0)]),
            (op4, [TucOperand::Register(8), imm(0), imm(0), imm(0)]),
            (TucCommand::execute(true, 0, 0x141), empty),
            (TucCommand::wait(true, 0, 0), empty),
        ]);
        if row >= 2 {
            part.push((wait_gather(row), empty));
        }
        part.extend([
            (op4, [main(row), imm(0), imm(0), imm(0)]),
            (TucCommand::execute(false, 0, 0x27), empty),
            (TucCommand::wait(false, 0, 0), empty),
            (dma, fused_slots(OUT_SLOTS, row, pes)),
        ]);
    }
    row_batch_tail.extend([(wait_gather(0), empty), (wait_gather(1), empty)]);
    let mut pull_batch = preamble()?;
    pull_batch.extend([(dma, lead_slot(DENSE_SLOT)), (wait_dma, empty)]);
    pull_batch
        .extend([(dma, fused_slots(PULL_SLOTS, 0, pes)), (wait_dma, empty)]);
    let mut flush_batch = preamble()?;
    flush_batch.extend([(dma, lead_slot(DENSE_SLOT)), (wait_dma, empty)]);

    let next_panel = a.label();
    let finish = a.label();
    let partial = a.label();
    let copy_plan = a.label();
    let direct_setup = a.label();
    let weights_ready = a.label();
    phase_stop(a, phases, 3)?;
    a.store(Width::Dword, 31, 31, PANEL)?;
    a.bind(next_panel)?;
    a.load(Width::Dword, 1, 31, PANEL)?;
    a.load(Width::Dword, 2, 31, OUTPUTS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, finish)?;
    a.sub_reg64(2, 2, 1)?;
    for pe in 0..MAX_PES {
        a.store(Width::Dword, 31, 31, SUB_ROWS + 8 * pe as u32)?;
    }
    a.load(Width::Dword, 3, 31, DIRECT_W)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, copy_plan)?;
    // Whole 128-row sub-panels first, one per fused PE.
    a.lsr_imm64(3, 2, 7)?;
    a.mov_imm64(4, pes as u64)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, partial)?;
    a.mov_imm64(4, PANEL_ROWS_PER_PE)?;
    for pe in 0..pes {
        let skip = a.label();
        a.cmp_imm64(3, pe as u16)?;
        a.b_cond(Condition::Ls, skip)?;
        a.store(Width::Dword, 4, 31, SUB_ROWS + 8 * pe as u32)?;
        a.bind(skip)?;
    }
    a.store(Width::Dword, 3, 31, ACTIVE)?;
    a.lsl_imm64(3, 3, 7)?;
    a.store(Width::Dword, 3, 31, PANEL_ROWS)?;
    a.b(direct_setup)?;
    // A tail of at most 64 channels occupies the first channel group only.
    a.bind(partial)?;
    a.cmp_imm64(2, 64)?;
    a.b_cond(Condition::Hi, copy_plan)?;
    a.store(Width::Dword, 2, 31, SUB_ROWS)?;
    a.store(Width::Dword, 2, 31, PANEL_ROWS)?;
    a.mov_imm64(3, 1)?;
    a.store(Width::Dword, 3, 31, ACTIVE)?;
    a.b(direct_setup)?;

    // Lead-only panel packed into the linear-memory panel workspace.
    a.bind(copy_plan)?;
    a.mov_imm64(3, PANEL_ROWS_PER_PE)?;
    a.cmp_reg64(2, 3)?;
    a.csel64(2, 2, 3, Condition::Cc)?;
    a.store(Width::Dword, 2, 31, SUB_ROWS)?;
    a.store(Width::Dword, 2, 31, PANEL_ROWS)?;
    a.mov_imm64(3, 1)?;
    a.store(Width::Dword, 3, 31, ACTIVE)?;
    a.load(Width::Dword, 1, 31, PANEL)?;
    a.load(Width::Dword, 3, 31, W_STRIDE)?;
    a.mul_reg64(5, 1, 3)?;
    a.load(Width::Dword, 3, 31, W_BASE)?;
    a.add_reg64(5, 3, 5)?;
    a.load(Width::Dword, 6, 31, WEIGHT_WS)?;
    a.mov_reg64(7, 2)?;
    let copy_row = a.label();
    let copied_rows = a.label();
    a.bind(copy_row)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Eq, copied_rows)?;
    a.mov_reg64(1, 5)?;
    a.mov_reg64(2, 6)?;
    pack_row(a)?;
    a.load(Width::Dword, 3, 31, W_STRIDE)?;
    a.add_reg64(5, 5, 3)?;
    a.mov_reg64(6, 2)?;
    a.sub_imm64(7, 7, 1)?;
    a.b(copy_row)?;
    a.bind(copied_rows)?;
    a.load(Width::Dword, 1, 31, PANEL_ROWS)?;
    a.mov_imm64(3, PANEL_ROWS_PER_PE)?;
    a.sub_reg64(3, 3, 1)?;
    a.load(Width::Dword, 4, 31, PADDED)?;
    a.mul_reg64(3, 3, 4)?;
    a.mov_reg64(2, 6)?;
    zero_halfwords(a, 2, 3)?;
    region_address(a, 22, DESC_W)?;
    a.load(Width::Dword, 1, 31, WEIGHT_WS)?;
    a.store(Width::Dword, 1, 22, 0x10)?;
    a.load(Width::Dword, 1, 31, INPUT_BYTES)?;
    a.store(Width::Word, 1, 22, 0x34)?;
    a.lsl_imm64(
        1,
        1,
        NativeGroupedBf16Gemv::PHYSICAL_SLICES.trailing_zeros() as u8,
    )?;
    a.store(Width::Word, 1, 22, 0x38)?;
    a.mov_imm64(1, 64)?;
    a.mov_imm64(2, 2)?;
    store_limits(a, 22, 1, 2)?;
    publish_span(a, 22, 256)?;
    a.store(Width::Dword, 22, 31, W_SLOTS)?;
    a.mov_imm64(1, EMPTY_SLOT)?;
    for pe in 1..MAX_PES {
        a.store(Width::Dword, 1, 31, W_SLOTS + 8 * pe as u32)?;
    }
    a.b(weights_ready)?;

    // Sub-panel p of fused PE p reads its rows in place.
    a.bind(direct_setup)?;
    for pe in 0..pes {
        let unused = a.label();
        let next = a.label();
        let two_groups = a.label();
        let limited = a.label();
        a.load(Width::Dword, 1, 31, SUB_ROWS + 8 * pe as u32)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Eq, unused)?;
        region_address(a, 22, DESC_W + 256 * pe as u64)?;
        a.load(Width::Dword, 2, 31, PANEL)?;
        if pe > 0 {
            a.add_imm64(2, 2, (PANEL_ROWS_PER_PE * pe as u64) as u16)?;
        }
        a.load(Width::Dword, 3, 31, W_STRIDE)?;
        a.mul_reg64(2, 2, 3)?;
        a.load(Width::Dword, 4, 31, W_BASE)?;
        a.add_reg64(2, 4, 2)?;
        globalize(a, 2, pe)?;
        a.store(Width::Dword, 2, 22, 0x10)?;
        a.store(Width::Word, 3, 22, 0x34)?;
        a.lsl_imm64(
            3,
            3,
            NativeGroupedBf16Gemv::PHYSICAL_SLICES.trailing_zeros() as u8,
        )?;
        a.store(Width::Word, 3, 22, 0x38)?;
        a.cmp_imm64(1, 64)?;
        a.b_cond(Condition::Hi, two_groups)?;
        a.mov_imm64(2, 1)?;
        store_limits(a, 22, 1, 2)?;
        a.b(limited)?;
        a.bind(two_groups)?;
        a.mov_imm64(1, 64)?;
        a.mov_imm64(2, 2)?;
        store_limits(a, 22, 1, 2)?;
        a.bind(limited)?;
        publish_span(a, 22, 256)?;
        a.mov_reg64(1, 22)?;
        globalize(a, 1, pe)?;
        a.store(Width::Dword, 1, 31, W_SLOTS + 8 * pe as u32)?;
        a.b(next)?;
        a.bind(unused)?;
        a.mov_imm64(1, EMPTY_SLOT)?;
        a.store(Width::Dword, 1, 31, W_SLOTS + 8 * pe as u32)?;
        a.bind(next)?;
    }

    a.bind(weights_ready)?;
    phase_start(a, phases)?;
    submit(a, &weight_batch, returned)?;
    phase_stop(a, phases, 0)?;
    idle_dense(a)?;

    // Four input rows per submission against the resident panel. Batch k's
    // gathered rows move to SCM at the start of batch k + 1's submission, and
    // the core packs them while batch k + 1's rows 1..3 run.
    let next_batch = a.label();
    let panel_done = a.label();
    a.store(Width::Dword, 31, 31, ROW)?;
    a.store(Width::Dword, 31, 31, HAS_PREV)?;
    a.bind(next_batch)?;
    a.load(Width::Dword, 1, 31, ROW)?;
    a.load(Width::Dword, 2, 31, ROWS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, panel_done)?;
    a.sub_reg64(2, 2, 1)?;
    a.mov_imm64(3, BATCH as u64)?;
    a.cmp_reg64(2, 3)?;
    a.csel64(2, 2, 3, Condition::Cc)?;
    a.store(Width::Dword, 2, 31, BATCH_ROWS)?;
    for row in 0..BATCH {
        let vacant = a.label();
        let bound = a.label();
        let packed = a.label();
        let ready = a.label();
        let inactive = a.label();
        if row > 0 {
            a.load(Width::Dword, 2, 31, BATCH_ROWS)?;
            a.cmp_imm64(2, row as u16)?;
            a.b_cond(Condition::Ls, vacant)?;
        }
        a.load(Width::Dword, 1, 31, ROW)?;
        if row > 0 {
            a.add_imm64(1, 1, row as u16)?;
        }
        a.load(Width::Dword, 3, 31, X_STRIDE)?;
        a.mul_reg64(1, 1, 3)?;
        a.load(Width::Dword, 3, 31, X_BASE)?;
        a.add_reg64(1, 3, 1)?;
        a.load(Width::Dword, 3, 31, DIRECT_ROWS)?;
        a.cmp_imm64(3, 0)?;
        a.b_cond(Condition::Eq, packed)?;
        a.mov_imm64(3, SLICE_WINDOW)?;
        a.cmp_reg64(1, 3)?;
        a.b_cond(Condition::Cs, ready)?;
        // Rows in SCM reach the DMA engines through a cache clean.
        a.load(Width::Dword, 2, 31, INPUT_BYTES)?;
        publish_span_register(a, 1, 2)?;
        a.b(ready)?;
        a.bind(packed)?;
        a.load(Width::Dword, 2, 31, INPUT_WS)?;
        if row > 0 {
            a.load(Width::Dword, 3, 31, INPUT_BYTES)?;
            a.mov_imm64(4, row as u64)?;
            a.mul_reg64(3, 3, 4)?;
            a.add_reg64(2, 2, 3)?;
        }
        a.mov_reg64(24, 2)?;
        pack_row(a)?;
        a.mov_reg64(1, 24)?;
        a.bind(ready)?;
        for pe in 0..pes {
            if pe > 0 {
                a.load(Width::Dword, 2, 31, ACTIVE)?;
                a.cmp_imm64(2, pe as u16)?;
                a.b_cond(Condition::Ls, inactive)?;
            }
            region_address(a, 22, descriptor(DESC_IN, row, pe))?;
            globalize(a, 22, pe)?;
            a.mov_imm64(3, INPUT_TAG << 40)?;
            a.orr_reg64(22, 22, 3)?;
            a.store(Width::Dword, 22, 31, slot(IN_SLOTS, row, pe))?;
            region_address(a, 22, descriptor(DESC_OUT, row, pe))?;
            globalize(a, 22, pe)?;
            a.mov_imm64(3, GATHER_TAGS[row % 2] << 40)?;
            a.orr_reg64(22, 22, 3)?;
            a.store(Width::Dword, 22, 31, slot(OUT_SLOTS, row, pe))?;
        }
        a.b(bound)?;
        a.bind(inactive)?;
        a.bind(vacant)?;
        // Vacant rows and idle PEs keep empty DMA slots; their EXEC results
        // stay in unread SRAM.
        a.mov_imm64(3, EMPTY_SLOT)?;
        for pe in 0..pes {
            let filled = a.label();
            let clear = a.label();
            a.load(Width::Dword, 2, 31, BATCH_ROWS)?;
            a.cmp_imm64(2, row as u16)?;
            a.b_cond(Condition::Ls, clear)?;
            a.load(Width::Dword, 2, 31, ACTIVE)?;
            a.cmp_imm64(2, pe as u16)?;
            a.b_cond(Condition::Hi, filled)?;
            a.bind(clear)?;
            a.store(Width::Dword, 3, 31, slot(IN_SLOTS, row, pe))?;
            a.store(Width::Dword, 3, 31, slot(OUT_SLOTS, row, pe))?;
            a.bind(filled)?;
        }
        a.bind(bound)?;
    }
    // The batch's rows: in place from X, or the packed rows in INPUT_WS.
    let staged_packed = a.label();
    let staged = a.label();
    a.load(Width::Dword, 3, 31, DIRECT_ROWS)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, staged_packed)?;
    a.load(Width::Dword, 1, 31, ROW)?;
    a.load(Width::Dword, 3, 31, X_STRIDE)?;
    a.mul_reg64(1, 1, 3)?;
    a.load(Width::Dword, 2, 31, X_BASE)?;
    a.add_reg64(1, 2, 1)?;
    a.b(staged)?;
    a.bind(staged_packed)?;
    a.load(Width::Dword, 1, 31, INPUT_WS)?;
    a.load(Width::Dword, 3, 31, INPUT_BYTES)?;
    a.bind(staged)?;
    a.load(Width::Dword, 4, 31, BATCH_ROWS)?;
    for pe in 0..pes {
        let skipped = a.label();
        let next = a.label();
        if pe > 0 {
            a.load(Width::Dword, 2, 31, ACTIVE)?;
            a.cmp_imm64(2, pe as u16)?;
            a.b_cond(Condition::Ls, skipped)?;
        }
        region_address(a, 22, DESC_STAGE + 256 * pe as u64)?;
        a.mov_reg64(2, 1)?;
        globalize(a, 2, pe)?;
        a.store(Width::Dword, 2, 22, 0x10)?;
        a.store(Width::Half, 4, 22, 0x24)?;
        a.store(Width::Half, 4, 22, 0x54)?;
        a.store(Width::Word, 3, 22, 0x38)?;
        globalize(a, 22, pe)?;
        a.store(Width::Dword, 22, 31, slot(STAGE_SLOTS, 0, pe))?;
        region_address(a, 22, DESC_PULL + 256 * pe as u64)?;
        globalize(a, 22, pe)?;
        a.store(Width::Dword, 22, 31, slot(PULL_SLOTS, 0, pe))?;
        a.b(next)?;
        a.bind(skipped)?;
        a.mov_imm64(2, EMPTY_SLOT)?;
        a.store(Width::Dword, 2, 31, slot(STAGE_SLOTS, 0, pe))?;
        a.store(Width::Dword, 2, 31, slot(PULL_SLOTS, 0, pe))?;
        a.bind(next)?;
    }
    region_address(a, 22, DESC_STAGE)?;
    publish_span(a, 22, (MAX_PES * 256) as u64)?;
    region_address(a, 22, DESC_IN)?;
    publish_span(a, 22, (BATCH * MAX_PES) as u64 * 256)?;
    // The previous batch's pull slots, or empty slots.
    let (no_previous, pulls_set) = (a.label(), a.label());
    a.load(Width::Dword, 1, 31, HAS_PREV)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, no_previous)?;
    for pe in 0..MAX_PES {
        a.load(Width::Dword, 2, 31, slot(PULL_SLOTS, 0, pe))?;
        a.store(Width::Dword, 2, 31, PULL_USE + 8 * pe as u32)?;
    }
    a.b(pulls_set)?;
    a.bind(no_previous)?;
    a.mov_imm64(2, EMPTY_SLOT)?;
    for pe in 0..MAX_PES {
        a.store(Width::Dword, 2, 31, PULL_USE + 8 * pe as u32)?;
    }
    a.bind(pulls_set)?;
    phase_start(a, phases)?;
    submit_rows(a, &row_batch, returned)?;
    idle_dense(a)?;
    submit_rows_posted(a, &row_batch_tail, returned)?;
    phase_stop(a, phases, 1)?;
    phase_start(a, phases)?;

    // Pack the previous batch while rows 1..3 run.
    let packed = a.label();
    a.load(Width::Dword, 1, 31, HAS_PREV)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, packed)?;
    pack_rows(a, pes, output, element, element_shift, element_width)?;
    a.bind(packed)?;
    phase_stop(a, phases, 2)?;
    a.load(Width::Dword, 1, 31, ROW)?;
    a.store(Width::Dword, 1, 31, PREV_ROW)?;
    a.load(Width::Dword, 2, 31, BATCH_ROWS)?;
    a.store(Width::Dword, 2, 31, PREV_BATCH_ROWS)?;
    a.mov_imm64(2, 1)?;
    a.store(Width::Dword, 2, 31, HAS_PREV)?;
    a.add_imm64(1, 1, BATCH as u16)?;
    a.store(Width::Dword, 1, 31, ROW)?;
    a.b(next_batch)?;

    // The panel's last batch: pull, pack, and leave its rows pending.
    a.bind(panel_done)?;
    let flushed = a.label();
    a.load(Width::Dword, 1, 31, HAS_PREV)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, flushed)?;
    submit(a, &pull_batch, returned)?;
    idle_dense(a)?;
    pack_rows(a, pes, output, element, element_shift, element_width)?;
    a.store(Width::Dword, 31, 31, HAS_PREV)?;
    a.bind(flushed)?;
    a.load(Width::Dword, 1, 31, PANEL)?;
    a.load(Width::Dword, 2, 31, PANEL_ROWS)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, PANEL)?;
    a.b(next_panel)?;

    a.bind(finish)?;
    a.load(Width::Dword, 1, 31, PENDING)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, done)?;
    submit(a, &flush_batch, returned)?;
    a.b(done)
}

/// The dense slot names the idle 32-byte transfer until the next rows pack.
fn idle_dense(a: &mut RngdAssembler) -> Result<(), String> {
    region_address(a, 1, DESC_IDLE)?;
    a.store(Width::Dword, 1, 31, DENSE_SLOT)?;
    a.store(Width::Dword, 31, 31, PENDING)
}

/// Pack the previous batch's gathered channel values densely in SCM, point
/// the dense slot at their writeback and store the rows' sub-fragment tails.
fn pack_rows(
    a: &mut RngdAssembler,
    pes: usize,
    output: MatrixOutput,
    element: u64,
    element_shift: u8,
    element_width: Width,
) -> Result<(), String> {
    region_address(a, 22, PACKETS)?;
    invalidate_span(a, 22, (BATCH * MAX_PES) as u64 * GATHERED_ROW)?;
    let compacted = a.label();
    for row in 0..BATCH {
        if row > 0 {
            a.load(Width::Dword, 2, 31, PREV_BATCH_ROWS)?;
            a.cmp_imm64(2, row as u16)?;
            a.b_cond(Condition::Ls, compacted)?;
        }
        let row_done = a.label();
        for pe in 0..pes {
            if pe > 0 {
                a.load(Width::Dword, 2, 31, ACTIVE)?;
                a.cmp_imm64(2, pe as u16)?;
                a.b_cond(Condition::Ls, row_done)?;
            }
            region_address(
                a,
                5,
                PACKETS + GATHERED_ROW * (BATCH * pe + row) as u64,
            )?;
            region_address(
                a,
                6,
                DENSE
                    + DENSE_PITCH * row as u64
                    + PANEL_ROWS_PER_PE * element * pe as u64,
            )?;
            a.load(Width::Dword, 7, 31, SUB_ROWS + 8 * pe as u32)?;
            // Four channels per step: LD2/LD4 keep the first element of each
            // 8-byte value.
            let four = a.label();
            let next = a.label();
            let finished = a.label();
            a.bind(four)?;
            a.cmp_imm64(7, 4)?;
            a.b_cond(Condition::Cc, next)?;
            match output {
                MatrixOutput::F32 => {
                    a.emit_word(0x4cdf_88a0); // ld2 {v0.4s, v1.4s}, [x5], #32
                    a.emit_word(0x3c81_04c0); // str q0, [x6], #16
                }
                MatrixOutput::Bf16 => {
                    a.emit_word(0x0cdf_04a0); // ld4 {v0.4h-v3.4h}, [x5], #32
                    a.emit_word(0xfc00_84c0); // str d0, [x6], #8
                }
            }
            a.sub_imm64(7, 7, 4)?;
            a.b(four)?;
            a.bind(next)?;
            a.cmp_imm64(7, 0)?;
            a.b_cond(Condition::Eq, finished)?;
            a.load(element_width, 4, 5, 0)?;
            a.store(element_width, 4, 6, 0)?;
            a.add_imm64(5, 5, GATHERED as u16)?;
            a.add_imm64(6, 6, element as u16)?;
            a.sub_imm64(7, 7, 1)?;
            a.b(next)?;
            a.bind(finished)?;
        }
        a.bind(row_done)?;
    }
    a.bind(compacted)?;

    // One DMA carries the batch rows' 32-byte prefix; the core stores tails.
    let tail = a.label();
    let rows_written = a.label();
    a.load(Width::Dword, 1, 31, PANEL_ROWS)?;
    a.lsl_imm64(1, 1, element_shift)?;
    a.lsr_imm64(2, 1, 5)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Eq, tail)?;
    region_address(a, 22, DESC_DENSE)?;
    a.load(Width::Dword, 3, 31, PREV_BATCH_ROWS)?;
    store_limits(a, 22, 2, 3)?;
    a.load(Width::Dword, 3, 31, OUTPUTS)?;
    a.lsl_imm64(3, 3, element_shift)?;
    a.store(Width::Word, 3, 22, 0x68)?;
    a.load(Width::Dword, 4, 31, PREV_ROW)?;
    a.mul_reg64(4, 4, 3)?;
    a.load(Width::Dword, 5, 31, PANEL)?;
    a.lsl_imm64(5, 5, element_shift)?;
    a.add_reg64(4, 4, 5)?;
    a.load(Width::Dword, 5, 31, Y_BASE)?;
    a.add_reg64(4, 5, 4)?;
    a.store(Width::Dword, 4, 22, 0x18)?;
    // Rows of whole 256-byte fragments on 256-byte rows of Y move in
    // 256-byte fragments; other rows keep 32-byte fragments.
    let narrow = a.label();
    a.orr_reg64(6, 1, 3)?;
    a.orr_reg64(6, 6, 4)?;
    a.mov_imm64(7, 255)?;
    a.and_reg64(6, 6, 7)?;
    a.mov_imm64(5, 32)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, narrow)?;
    a.mov_imm64(5, 256)?;
    a.lsr_imm64(2, 1, 8)?;
    a.bind(narrow)?;
    for offset in [0x30, 0x34, 0x60, 0x64] {
        a.store(Width::Word, 5, 22, offset)?;
    }
    a.load(Width::Dword, 3, 31, PREV_BATCH_ROWS)?;
    store_limits(a, 22, 2, 3)?;
    publish_span(a, 22, 256)?;
    a.store(Width::Dword, 22, 31, DENSE_SLOT)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, PENDING)?;
    region_address(a, 21, DENSE)?;
    a.load(Width::Dword, 2, 31, PREV_BATCH_ROWS)?;
    a.lsl_imm64(2, 2, DENSE_PITCH.trailing_zeros() as u8)?;
    publish_span_register(a, 21, 2)?;
    a.bind(tail)?;
    a.load(Width::Dword, 1, 31, PANEL_ROWS)?;
    a.lsl_imm64(1, 1, element_shift)?;
    a.mov_imm64(2, 31)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Eq, rows_written)?;
    a.sub_reg64(24, 1, 2)?;
    a.lsr_imm64(25, 2, element_shift)?;
    a.mov_imm64(26, 0)?;
    let tail_row = a.label();
    a.bind(tail_row)?;
    a.load(Width::Dword, 2, 31, PREV_BATCH_ROWS)?;
    a.cmp_reg64(26, 2)?;
    a.b_cond(Condition::Cs, rows_written)?;
    region_address(a, 5, DENSE)?;
    a.lsl_imm64(2, 26, DENSE_PITCH.trailing_zeros() as u8)?;
    a.add_reg64(5, 5, 2)?;
    a.add_reg64(5, 5, 24)?;
    a.load(Width::Dword, 6, 31, PREV_ROW)?;
    a.add_reg64(6, 6, 26)?;
    a.load(Width::Dword, 3, 31, OUTPUTS)?;
    a.mul_reg64(6, 6, 3)?;
    a.load(Width::Dword, 3, 31, PANEL)?;
    a.add_reg64(6, 6, 3)?;
    a.lsl_imm64(6, 6, element_shift)?;
    a.load(Width::Dword, 3, 31, Y_BASE)?;
    a.add_reg64(6, 3, 6)?;
    a.add_reg64(6, 6, 24)?;
    a.mov_reg64(7, 25)?;
    let tail_element = a.label();
    let tail_done = a.label();
    a.bind(tail_element)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Eq, tail_done)?;
    a.load(element_width, 4, 5, 0)?;
    a.store(element_width, 4, 6, 0)?;
    a.add_imm64(5, 5, element as u16)?;
    a.add_imm64(6, 6, element as u16)?;
    a.sub_imm64(7, 7, 1)?;
    a.b(tail_element)?;
    a.bind(tail_done)?;
    a.add_imm64(26, 26, 1)?;
    a.b(tail_row)?;
    a.bind(rows_written)?;
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
fn emit_leaves(
    a: &mut RngdAssembler,
    columns: u64,
    groups: u16,
    output: MatrixOutput,
    workspace: u64,
    failed: Label,
    done: Label,
    returned: Label,
) -> Result<(), String> {
    let (output_width, output_bytes, output_shift) = match output {
        MatrixOutput::Bf16 => (Width::Half, 2, 1),
        MatrixOutput::F32 => (Width::Word, 4, 2),
    };
    let tile = device::Tile::new(columns, groups, output)?;
    let geometry = tile.vector;
    for (local, offset) in [
        (INPUT_WS, 0),
        (WEIGHT_WS, tile.input_bytes),
        (OUTPUT_WS, tile.input_bytes + tile.weight_scratch_bytes),
    ] {
        a.mov_imm64(1, workspace + offset)?;
        a.add_reg64(1, 20, 1)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    let data = append_schedule_data(a, tile, output)?;
    for (descriptor, register, local, field) in [
        (data.input, 25, INPUT_WS, 16),
        (data.output, 27, OUTPUT_WS, 24),
    ] {
        a.adr(register, descriptor)?;
        a.load(Width::Dword, 1, 31, local)?;
        a.store(Width::Dword, 1, register, field)?;
        publish_record(a, register)?;
    }
    a.adr(26, data.weights)?;
    a.adr(23, data.main)?;
    a.adr(28, data.trf)?;
    a.adr(29, data.fill)?;
    a.mov_imm64(24, 0xff_ffff)?;
    for register in [23, 28, 29] {
        a.cmp_reg64(register, 24)?;
        a.b_cond(Condition::Hi, failed)?;
    }
    a.store(Width::Dword, 31, 31, PANEL)?;
    let next_panel = a.label();
    let next_input = a.label();
    let panel_done = a.label();
    a.bind(next_panel)?;
    a.load(Width::Dword, 1, 31, PANEL)?;
    a.load(Width::Dword, 2, 31, OUTPUTS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(2, 2, 1)?;
    a.mov_imm64(3, PANEL_ROWS_PER_PE)?;
    a.cmp_reg64(2, 3)?;
    a.csel64(2, 2, 3, Condition::Cc)?;
    a.store(Width::Dword, 2, 31, PANEL_ROWS)?;
    a.load(Width::Dword, 3, 31, W_STRIDE)?;
    a.mul_reg64(1, 1, 3)?;
    a.load(Width::Dword, 3, 31, W_BASE)?;
    a.add_reg64(1, 3, 1)?;
    let packed = a.label();
    let copy_panel = a.label();
    if columns == geometry.padded_columns {
        a.load(Width::Dword, 3, 31, W_STRIDE)?;
        a.mov_imm64(4, geometry.logical_input_bytes)?;
        a.cmp_reg64(3, 4)?;
        a.b_cond(Condition::Ne, copy_panel)?;
        a.cmp_imm64(2, PANEL_ROWS_PER_PE as u16)?;
        a.b_cond(Condition::Ne, copy_panel)?;
        a.mov_imm64(3, 31)?;
        a.and_reg64(3, 1, 3)?;
        a.cmp_imm64(3, 0)?;
        a.b_cond(Condition::Ne, copy_panel)?;
        // HBM uses the firmware's Device mapping; SCM uses Normal WB.
        let published = a.label();
        a.mov_imm64(3, 0xc000_000000)?;
        a.cmp_reg64(1, 3)?;
        a.b_cond(Condition::Cs, published)?;
        a.load(Width::Dword, 2, 31, PANEL_ROWS)?;
        a.mov_imm64(3, geometry.input_bytes)?;
        a.mul_reg64(2, 2, 3)?;
        publish_span_register(a, 1, 2)?;
        a.bind(published)?;
        a.b(packed)?;
    }
    a.bind(copy_panel)?;
    a.mov_reg64(5, 1)?;
    a.load(Width::Dword, 6, 31, WEIGHT_WS)?;
    a.mov_reg64(7, 2)?;
    let copy_row = a.label();
    let copied_rows = a.label();
    a.bind(copy_row)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Eq, copied_rows)?;
    a.mov_reg64(1, 5)?;
    a.mov_reg64(2, 6)?;
    pack_k_leaves(a, tile)?;
    a.load(Width::Dword, 3, 31, W_STRIDE)?;
    a.add_reg64(5, 5, 3)?;
    a.mov_reg64(6, 2)?;
    a.sub_imm64(7, 7, 1)?;
    a.b(copy_row)?;
    a.bind(copied_rows)?;
    a.load(Width::Dword, 1, 31, PANEL_ROWS)?;
    a.mov_imm64(3, PANEL_ROWS_PER_PE)?;
    a.sub_reg64(3, 3, 1)?;
    a.mov_imm64(4, geometry.padded_columns)?;
    a.mul_reg64(3, 3, 4)?;
    a.mov_reg64(2, 6)?;
    zero_halfwords(a, 2, 3)?;
    a.load(Width::Dword, 1, 31, WEIGHT_WS)?;
    a.bind(packed)?;
    a.mov_reg64(21, 1)?;
    a.store(Width::Dword, 1, 26, 16)?;
    publish_record(a, 26)?;
    // A whole-K panel remains resident. K leaves reload their own SRAM
    // panel while the packed HBM weights serve successive input vectors.
    if tile.groups == 1 {
        submit_weights(a, returned)?;
    }
    a.store(Width::Dword, 31, 31, ROW)?;
    a.bind(next_input)?;
    a.load(Width::Dword, 1, 31, ROW)?;
    a.load(Width::Dword, 2, 31, ROWS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, panel_done)?;
    a.sub_reg64(2, 2, 1)?;
    a.mov_imm64(3, u64::from(tile.rows))?;
    a.cmp_reg64(2, 3)?;
    a.csel64(2, 2, 3, Condition::Cc)?;
    a.store(Width::Dword, 2, 31, CHUNK)?;
    a.load(Width::Dword, 3, 31, X_STRIDE)?;
    a.mul_reg64(1, 1, 3)?;
    a.load(Width::Dword, 3, 31, X_BASE)?;
    a.add_reg64(1, 3, 1)?;
    let copy_input = a.label();
    let input_ready = a.label();
    if geometry.padded_columns == columns {
        a.load(Width::Dword, 3, 31, X_STRIDE)?;
        a.mov_imm64(4, geometry.logical_input_bytes)?;
        a.cmp_reg64(3, 4)?;
        a.b_cond(Condition::Ne, copy_input)?;
        a.mov_imm64(3, 31)?;
        a.and_reg64(3, 1, 3)?;
        a.cmp_imm64(3, 0)?;
        a.b_cond(Condition::Ne, copy_input)?;
        // Aligned dense rows retain their source allocation. SCM rows reach
        // the DMA engines through a cache clean; HBM rows use the Device
        // mapping directly.
        a.mov_imm64(3, SLICE_WINDOW)?;
        a.cmp_reg64(1, 3)?;
        a.b_cond(Condition::Cs, input_ready)?;
        a.load(Width::Dword, 2, 31, CHUNK)?;
        a.mov_imm64(3, geometry.input_bytes)?;
        a.mul_reg64(2, 2, 3)?;
        publish_span_register(a, 1, 2)?;
        a.b(input_ready)?;
    }
    a.bind(copy_input)?;
    a.mov_reg64(5, 1)?;
    a.load(Width::Dword, 6, 31, INPUT_WS)?;
    a.load(Width::Dword, 7, 31, CHUNK)?;
    let pack_row = a.label();
    a.bind(pack_row)?;
    a.mov_reg64(1, 5)?;
    a.mov_reg64(2, 6)?;
    pack_k_leaves(a, tile)?;
    a.load(Width::Dword, 3, 31, X_STRIDE)?;
    a.add_reg64(5, 5, 3)?;
    a.mov_reg64(6, 2)?;
    a.sub_imm64(7, 7, 1)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Ne, pack_row)?;
    a.load(Width::Dword, 1, 31, INPUT_WS)?;
    a.bind(input_ready)?;
    if tile.groups > 1 {
        a.mov_reg64(22, 1)?;
        a.store(Width::Dword, 31, 31, LEAF)?;
        let next_leaf = a.label();
        a.bind(next_leaf)?;
        a.load(Width::Dword, 1, 31, LEAF)?;
        a.mov_imm64(2, tile.leaf_columns * 2)?;
        a.mul_reg64(2, 1, 2)?;
        a.add_reg64(3, 21, 2)?;
        a.store(Width::Dword, 3, 26, 16)?;
        a.add_reg64(3, 22, 2)?;
        a.store(Width::Dword, 3, 25, 16)?;
        a.mov_imm64(2, geometry.output_packet_bytes)?;
        a.mul_reg64(1, 1, 2)?;
        a.load(Width::Dword, 2, 31, OUTPUT_WS)?;
        a.add_reg64(1, 2, 1)?;
        a.store(Width::Dword, 1, 27, 24)?;
        publish_record(a, 26)?;
        publish_record(a, 27)?;
        publish_tile(a)?;
        a.dsb_sy();
        submit_weights(a, returned)?;
        submit_input(a, returned)?;
        a.load(Width::Dword, 1, 31, LEAF)?;
        a.add_imm64(1, 1, 1)?;
        a.store(Width::Dword, 1, 31, LEAF)?;
        a.cmp_imm64(1, tile.groups)?;
        a.b_cond(Condition::Cc, next_leaf)?;
        a.load(Width::Dword, 1, 31, OUTPUT_WS)?;
        a.load(Width::Dword, 2, 31, WEIGHT_WS)?;
        a.mov_imm64(3, geometry.weight_bytes)?;
        a.add_reg64(2, 2, 3)?;
        group_sum::emit(a, tile.groups, 1, 2, output, returned)?;
    } else {
        a.store(Width::Dword, 1, 25, 16)?;
        publish_tile(a)?;
        a.dsb_sy();
        submit_input(a, returned)?;
    }
    a.load(Width::Dword, 6, 31, OUTPUT_WS)?;
    a.load(Width::Dword, 2, 31, ROW)?;
    a.load(Width::Dword, 3, 31, OUTPUTS)?;
    a.mul_reg64(2, 2, 3)?;
    a.load(Width::Dword, 3, 31, PANEL)?;
    a.add_reg64(2, 2, 3)?;
    a.lsl_imm64(2, 2, output_shift)?;
    a.load(Width::Dword, 3, 31, Y_BASE)?;
    a.add_reg64(5, 3, 2)?;
    a.load(Width::Dword, 7, 31, CHUNK)?;
    let next_result_row = a.label();
    a.bind(next_result_row)?;
    a.mov_reg64(1, 6)?;
    a.mov_reg64(2, 5)?;
    a.load(Width::Dword, 3, 31, PANEL_ROWS)?;
    let next_result = a.label();
    let results_done = a.label();
    a.bind(next_result)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, results_done)?;
    a.load(output_width, 4, 1, 0)?;
    a.store(output_width, 4, 2, 0)?;
    a.add_imm64(1, 1, 32)?;
    a.add_imm64(2, 2, output_bytes)?;
    a.sub_imm64(3, 3, 1)?;
    a.b(next_result)?;
    a.bind(results_done)?;
    a.add_imm64(6, 6, output_bytes)?;
    a.load(Width::Dword, 3, 31, OUTPUTS)?;
    a.lsl_imm64(3, 3, output_shift)?;
    a.add_reg64(5, 5, 3)?;
    a.sub_imm64(7, 7, 1)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Ne, next_result_row)?;
    a.load(Width::Dword, 1, 31, ROW)?;
    a.load(Width::Dword, 2, 31, CHUNK)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, ROW)?;
    a.b(next_input)?;
    a.bind(panel_done)?;
    a.load(Width::Dword, 1, 31, PANEL)?;
    a.add_imm64(1, 1, PANEL_ROWS_PER_PE as u16)?;
    a.store(Width::Dword, 1, 31, PANEL)?;
    a.b(next_panel)
}

struct ScheduleData {
    input: Label,
    weights: Label,
    output: Label,
    main: Label,
    trf: Label,
    fill: Label,
}

fn append_schedule_data(
    a: &mut RngdAssembler,
    tile: device::Tile,
    output: MatrixOutput,
) -> Result<ScheduleData, String> {
    let configuration = tile.configuration(output)?;
    let entry = a.label();
    a.b(entry)?;
    let input = a.append_data_aligned(&configuration.dma[0].encode(), 256)?;
    let weights = a.append_data_aligned(&configuration.dma[1].encode(), 256)?;
    let output = a.append_data_aligned(&configuration.dma[2].encode(), 256)?;
    let main = a.append_data_aligned(configuration.main_sfr.bytes(), 16)?;
    let trf = a.append_data_aligned(&configuration.trf_sfr, 64)?;
    let fill = a.append_data_aligned(&sram_page_table(), 64)?;
    a.bind(entry)?;
    Ok(ScheduleData {
        input,
        weights,
        output,
        main,
        trf,
        fill,
    })
}

fn submit_weights(
    a: &mut RngdAssembler,
    returned: Label,
) -> Result<(), String> {
    a.mov_imm64(24, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 29, 24)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    let imm = TucOperand::Immediate;
    let commands = [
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
        (
            TucCommand::dma_w([0, 1, 2, 3])?,
            [
                TucOperand::Register(26),
                imm(EMPTY_SLOT),
                imm(EMPTY_SLOT),
                imm(EMPTY_SLOT),
            ],
        ),
        (TucCommand::wait(false, 1, 0), [imm(0); 4]),
    ];
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(
        &commands,
        11,
        [12, 13, 14, 15],
        Some(returned),
    )
}

fn submit_input(a: &mut RngdAssembler, returned: Label) -> Result<(), String> {
    sfr_operands(a)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    let imm = TucOperand::Immediate;
    let reg = TucOperand::Register;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait = TucCommand::wait(false, 1, 0);
    let dma_args =
        |r| [reg(r), imm(EMPTY_SLOT), imm(EMPTY_SLOT), imm(EMPTY_SLOT)];
    let mut commands = preamble()?;
    commands.extend([
        (dma, dma_args(25)),
        (wait, empty),
        (op4, [reg(5), imm(0), imm(0), imm(0)]),
        (op4, [reg(6), imm(0), imm(0), imm(0)]),
        (op4, [reg(7), imm(0), imm(0), imm(0)]),
        (op4, [reg(8), imm(0), imm(0), imm(0)]),
        (TucCommand::execute(true, 0, 0x141), empty),
        (TucCommand::wait(true, 0, 0), empty),
        (op4, [reg(9), imm(0), imm(0), imm(0)]),
        (TucCommand::execute(false, 0, 0x27), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(27)),
        (wait, empty),
    ]);
    a.submit_tuc_batch_with_completion(
        &commands,
        11,
        [12, 13, 14, 15],
        Some(returned),
    )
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

/// Pack each logical K leaf at its product-group rounding boundary.
/// X1 walks the source row and X2 the packed destination.
fn pack_k_leaves(
    a: &mut RngdAssembler,
    tile: device::Tile,
) -> Result<(), String> {
    for group in 0..u64::from(tile.groups) {
        let start = group * tile.logical_leaf;
        let count = tile
            .vector
            .input_columns
            .saturating_sub(start)
            .min(tile.logical_leaf);
        let physical = NativeGroupedBf16Gemv::BF16_PER_FLIT;
        let packed = if tile.products_per_root < physical {
            let blocks = count / tile.products_per_root;
            if blocks > 0 {
                a.mov_imm64(8, blocks)?;
                let next_block = a.label();
                a.bind(next_block)?;
                a.mov_imm64(3, tile.products_per_root)?;
                copy_halfwords(a, 1, 2, 3)?;
                a.mov_imm64(3, physical - tile.products_per_root)?;
                zero_halfwords(a, 2, 3)?;
                a.sub_imm64(8, 8, 1)?;
                a.cmp_imm64(8, 0)?;
                a.b_cond(Condition::Ne, next_block)?;
            }
            let tail = count % tile.products_per_root;
            if tail > 0 {
                a.mov_imm64(3, tail)?;
                copy_halfwords(a, 1, 2, 3)?;
                a.mov_imm64(3, physical - tail)?;
                zero_halfwords(a, 2, 3)?;
            }
            count.div_ceil(tile.products_per_root) * physical
        } else {
            if count > 0 {
                a.mov_imm64(3, count)?;
                copy_halfwords(a, 1, 2, 3)?;
            }
            count
        };
        let padding = tile.leaf_columns - packed;
        if padding > 0 {
            a.mov_imm64(3, padding)?;
            zero_halfwords(a, 2, 3)?;
        }
    }
    Ok(())
}

fn publish_tile(a: &mut RngdAssembler) -> Result<(), String> {
    publish_record(a, 25)?;
    publish_span(a, 23, 1320)?;
    publish_span(a, 28, 256)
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

fn publish_record(a: &mut RngdAssembler, address: u8) -> Result<(), String> {
    publish_span(a, address, 256)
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

/// Drop SCM lines that a tensor DMA rewrote before the core reads them.
fn invalidate_span(
    a: &mut RngdAssembler,
    address: u8,
    bytes: u64,
) -> Result<(), String> {
    a.mov_imm64(9, bytes)?;
    cache_lines(a, address, CacheOperation::Invalidate)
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

/// Images of one weight-stationary DPE pass of `rows` input rows of K =
/// `columns` against the 16 channel rows at [`PASS_CHANNELS`], FP32
/// Commit: the Main image with its row fields set, the TRF image, and the
/// SRAM page table, all for LOADSFR. Input row r reads `PASS_INPUT + r·2K`;
/// output row r lands at `PASS_COMMIT + 64·r` (channels 0..8, then 8..16).
/// `None` for K outside the stationary schedule.
pub(crate) fn stationary_pass_images(
    columns: u64,
    rows: u16,
) -> Result<Option<(Vec<u8>, [u8; 256], [u8; 128])>, String> {
    stationary_pass_images_as(columns, rows, MatrixOutput::F32)
}

/// [`stationary_pass_images`] with the Commit in `output`: FP32 rows of 64
/// bytes, or BF16 rows of 32 bytes (channels 0..8, then 8..16, each sum
/// rounded to nearest even) at `PASS_COMMIT + 32·r`.
pub(crate) fn stationary_pass_images_as(
    columns: u64,
    rows: u16,
    output: MatrixOutput,
) -> Result<Option<(Vec<u8>, [u8; 256], [u8; 128])>, String> {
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
