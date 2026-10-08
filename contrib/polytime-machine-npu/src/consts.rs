//! Every constant this crate defines.

pub(crate) mod arch {

    pub(crate) mod furiosa {

        /// PCI vendor ID of every Furiosa card.
        pub const PCI_VENDOR_ID: u16 = 0x1ed2;

        pub(crate) mod rngd {

            pub const MANAGEMENT_CLASS: &str = "rngd_mgmt";

            pub const HEALTH_ATTRIBUTE: &str = "device_state";

            /// The reading of [`HEALTH_ATTRIBUTE`] on a healthy card.
            pub const HEALTHY: &str = "0";

            /// PCI device id of an RNGD physical function.
            pub const PCI_DEVICE_ID: u16 = 0x0001;

            /// The kernel module and driver name that serves RNGD functions.
            pub const MODULE: &str = "furiosa_rngd";

            /// The parameter only the own build of [`MODULE`] carries.
            pub const OWN_PARAMETER: &str = "io_metrics";

            /// The management-device attribute listing one line per processing
            /// element, `0` for an idle one.
            pub const OCCUPANCY: &str = "pe_occupancy";

            /// The management-device attribute naming the PCI function behind
            /// it.
            pub const BUSNAME: &str = "busname";

            /// Processing elements of one hardware cluster; PE groups follow
            /// it.
            pub const CLUSTER_PES: u32 = 4;

            /// Tensor slices of one processing element, each with its matrix
            /// (DPE) and vector unit.
            pub const SLICES: u32 = 64;

            /// PE-local scratch memory (SCM) bytes of one processing element.
            pub const SCM_BYTES: u64 = 0x10_0000;

            /// Ticks per second of the PE's CNTVCT counter; CNTFRQ reads 0 on
            /// the PE.
            pub const COUNTER_HZ: u64 = 25_000_000;

            /// Page of the PE task ABI cells: the firmware, or the own PE
            /// runtime, keeps one service pointer or value in each
            /// cell (PE_CALLBACK_ABI.md).
            pub const TASK_CELL_PAGE: u64 = 0xf_b000;

            /// Name and page offset of each task ABI cell.
            pub const TASK_CELLS: [(&str, u64); 10] = [
                ("peers", 0x4f80),
                ("clock_ready", 0x4f88),
                ("peer_dma", 0x4f90),
                ("profile_event", 0x4f98),
                ("profile_level", 0x4fa0),
                ("task_error", 0x4fb8),
                ("yield", 0x4fc0),
                ("profile_begin", 0x4fc8),
                ("profile_mark", 0x4fd0),
                ("tuc_hook", 0x4ff8),
            ];

            /// The task ABI the cells belong to; a firmware release that moves
            /// a cell publishes its own table in the device record.
            pub const TASK_ABI: &str = "pe-task";

            /// The `boot_layout` descriptors of the management firmware
            /// releases whose PE control tables the architecture
            /// knows: where each release keeps the silicon word,
            /// the NEC, PE state, reserved-slice, PEC, core and SRAM
            /// resource tables, and the PEC enable word. A card of another
            /// release takes its descriptor from the store
            /// ([`BOOT_LAYOUT_OBJECT`]).
            pub const BOOT_LAYOUTS: [&str; 2] = [
                "release=2026.2.2 silicon=0x834250 nec=0x834268 state=0x838178 reserved=0x836f80 pec=0x836d70 core=0x836db8 \
                 sram_resource=0x836e00 pec_enable=0xc0000f",
                "release=2026.3.0 silicon=0x833250 nec=0x833268 state=0x8370d0 reserved=0x835ed8 pec=0x835cb8 core=0x835d00 \
                 sram_resource=0x835d58 pec_enable=0xc00007",
            ];

            /// The store file a release's `boot_layout` descriptor lives in,
            /// with `{release}` standing for the firmware release.
            pub const BOOT_LAYOUT_OBJECT: &str =
                "firmware/rngd/{release}/boot_layout";
        }

        pub(crate) mod warboy {

            pub const MANAGEMENT_CLASS: &str = "npu_mgmt";

            pub const HEALTH_ATTRIBUTE: &str = "alive";
        }
    }
}

#[cfg(feature = "std")]
pub(crate) mod compiler {

    pub(crate) mod constants {

        /// Bytes one copy moves at a time.
        pub(crate) const PART: u64 = 1 << 20;
    }

    pub(crate) mod descriptor {

        /// Lead-PE counters of profiled stages in the IPC queues 32..63, which
        /// the host reads through its PE window: 1 KiB per stage
        /// ordinal, 62 pairs each.
        pub(crate) const PROFILE_BASE: u64 = 0x40_8000;

        /// Profile pairs per stage: the stage, up to 30 bodies and the bulk
        /// copies.
        pub(crate) const PROFILE_STRIDE: u64 = 512;

        /// Stage pairs end where the device-body phase counters begin.
        pub(crate) const PROFILE_END: u64 = 0x40_e000;

        /// Phase counters shared by every profiled stage's matrix bodies (queue
        /// 56).
        pub(crate) const PROFILE_PHASES: u64 = 0x40_e000;

        /// Phase pairs of a profiled stage's leaf lowerings: the stage block's
        /// pairs from [`LEAF_PHASE_SLOT`] on, past the body pairs.
        pub const LEAF_PHASES: u64 = 13;

        pub(crate) const LEAF_PHASE_SLOT: u64 = 16;

        /// Placement-word offsets relative to [`ChipPlacement::words`].
        pub const PLACEMENT_CHIP: u64 = 0;

        pub const PLACEMENT_SHARED: u64 = 8;

        pub const PLACEMENT_SEQUENCE: u64 = 16;

        pub const PLACEMENT_OUTBOX: u64 = 64;

        /// Linear-memory bytes of the placement words.
        pub const PLACEMENT_BYTES: u64 = 256;

        /// PEs of one RNGD cluster, the fused group one stage image drives.
        pub(crate) const CLUSTER_PES: u64 = 4;
    }

    pub(crate) mod device {

        pub(crate) mod source_attention {

            pub(crate) mod separate {

                /// Native status of a trapped source body.
                pub(crate) const TRAPPED: u64 = 1;

                pub(crate) const SAVED: u32 = 96;

                pub(crate) const LOCALS: u32 = 160;

                /// Sixty-four 8-byte locals ([`Local`]) sit between LOCALS and
                /// VECTORS.
                pub(crate) const VECTORS: u32 = LOCALS + 64 * 8;

                pub(crate) const EM: u32 = VECTORS;

                pub(crate) const PM: u32 = VECTORS + 32;

                pub(crate) const LANES: u32 = VECTORS + 64;

                pub(crate) const QT: u32 = VECTORS + 96;

                /// Head width limit of the transposed query block and the
                /// uniform row.
                pub(crate) const WIDTH_LIMIT: u16 = 64;

                /// Query heads per KV head held in two FP32 lane vectors.
                pub(crate) const GROUP_LIMIT: u16 = 8;

                /// Value rows of up to this many PV pairs move to SCM before
                /// the products.
                pub(crate) const STAGED_ROWS: u64 = 128;

                /// Leading slot runs of at least this many entries stage as two
                /// spans ahead of the indexed gather of the
                /// remaining entries.
                pub(crate) const RUN_ROWS: u16 = 32;

                pub(crate) const STAGE: u32 = QT + WIDTH_LIMIT as u32 * 32;

                /// Enabled-position arrays of up to this many bytes live in the
                /// frame's SCM.
                pub(crate) const LOCAL_WORK: u32 = 96 * 1024;

                pub(crate) const WORK: u32 =
                    STAGE + STAGED_ROWS as u32 * WIDTH_LIMIT as u32 * 2;

                /// A batch's current key rows and value rows move to SCM
                /// windows of `KV_WINDOW` bytes each; runs of
                /// consecutive mask rows and query rows move to
                /// windows of `ROW_WINDOW` bytes. The windows start 256-byte
                /// aligned above the work area, 1 KiB off each
                /// other's data-cache sets.
                pub(crate) const KV_WINDOW: u32 = 16 * 1024;

                pub(crate) const ROW_WINDOW: u32 = 32 * 1024;

                pub(crate) const WINDOWS: u32 = WORK + LOCAL_WORK;

                pub(crate) const MASK_WINDOW: u32 = 2 * KV_WINDOW + 1024;

                pub(crate) const QUERY_WINDOW: u32 =
                    MASK_WINDOW + ROW_WINDOW + 1024;

                /// The tensor-unit score pass ([`tensor_scores`]): its four DMA
                /// descriptors and its FP32 output rows sit past the windows.
                pub(crate) const TENSOR_REGION: u32 =
                    WINDOWS + 256 + QUERY_WINDOW + ROW_WINDOW;

                /// Key rows per slice, positions, head width and KV heads of
                /// the pass.
                pub(crate) const TENSOR_ROWS: u64 = 32;

                pub(crate) const TENSOR_POSITIONS: u16 = 128;

                pub(crate) const TENSOR_WIDTH: u16 = 64;

                pub(crate) const TENSOR_KV: u16 = 2;

                /// One 64-byte output row per position and KV head.
                pub(crate) const TENSOR_OUT: u32 =
                    TENSOR_KV as u32 * TENSOR_POSITIONS as u32 * 64;

                /// Key rows copied into position order: one cache row (KV heads
                /// × head width BF16) per position.
                pub(crate) const TENSOR_KEYS: u32 = TENSOR_POSITIONS as u32
                    * TENSOR_KV as u32
                    * TENSOR_WIDTH as u32
                    * 2;

                /// Row-path frames without and with the tensor-unit score pass.
                pub(crate) const FRAME: u32 = TENSOR_REGION;

                pub(crate) const TENSOR_FRAME: u32 =
                    TENSOR_REGION + 256 + 1024 + TENSOR_OUT + TENSOR_KEYS;

                /// First of the pass's four DMA tags.
                pub(crate) const TENSOR_TAG: u16 = 24;

                /// Frame word of the score pass: 1 when its output rows run
                /// from the last position (the query-transpose
                /// area, free in the pass).
                pub(crate) const REVERSED: u32 = QT + 1024;

                /// Image offsets in the pass's data block: DPE Main, TRF image,
                /// page table.
                pub(crate) const TENSOR_TRF: u32 = 1536;

                pub(crate) const TENSOR_PAGES: u32 = 1792;

                /// The tensor-unit value products ([`tensor_values`]): each KV
                /// head's BF16 probability rows stream as
                /// `VALUE_ROWS` input rows (the group's heads
                /// first) against the transposed value rows, the channel rows
                /// of `VALUE_SLICES` slices of 16 output
                /// columns per KV head.
                pub(crate) const VALUE_ROWS: u16 = 8;

                pub(crate) const VALUE_SLICES: u64 = 4;

                /// Position widths K' of the pass's images: the enabled
                /// positions fill the first width that holds
                /// them and +0 fills the rest.
                pub(crate) const VALUE_WIDTHS: [u64; 2] = [64, 128];

                /// Fewest enabled positions of the pass: below them the core's
                /// value products take less time than the
                /// transposition and the batch (17 positions:
                /// 26.4 µs core, 28.7 µs pass; 49 positions: 44.8 µs core, 41.3
                /// µs pass, `benchmarks/rngd-attention-values-*`).
                pub(crate) const VALUE_MIN: u16 = 32;

                /// The pass's image blocks in the data block, one per width:
                /// the BF16-Commit Main, then its TRF image at
                /// `TENSOR_TRF`; the page table is the score
                /// pass's.
                pub(crate) const VALUE_IMAGES: u32 = 2048;

                pub(crate) const VALUE_BLOCK: u32 = 2048;

                /// Areas past `PassBase`, the staging area's first 256-byte
                /// boundary: the probability rows
                /// `[KV][VALUE_ROWS][K']` at 0, one +0 value row, and the
                /// descriptors of the value rows' moves into the transposing
                /// slice.
                pub(crate) const VALUE_ZERO: u32 = 4096;

                pub(crate) const VALUE_DESCRIPTORS: u32 = 8192;

                /// The vector unit's transposition of the value rows: rows of
                /// `TRANSPOSE_ROW` bytes (two KV heads of head width 64) enter
                /// lead slice `TRANSPOSE_SLICE` at
                /// `TRANSPOSE_IN`; its transpose engine writes
                /// `Vᵀ[c][i]` at `TRANSPOSE_OUT`, rows of 2K' bytes. Its Main
                /// images (one per width) follow the value
                /// pass's blocks in the data block.
                pub(crate) const TRANSPOSE_SLICE: u64 = 63;

                pub(crate) const TRANSPOSE_ROW: u64 = 256;

                pub(crate) const TRANSPOSE_IN: u32 = 0x4_0000;

                pub(crate) const TRANSPOSE_OUT: u32 = 0x5_0000;

                pub(crate) const TRANSPOSE_IMAGES: u32 =
                    VALUE_IMAGES + 2 * VALUE_BLOCK;

                pub(crate) const TRANSPOSE_STEP: u32 = 1536;

                /// The vector unit's probabilities of the value pass: each
                /// group's score rows ([`score_rows`],
                /// `VALUE_ROWS` rows of K' BF16 positions) enter lead
                /// slice g at `SOFT_AREA`; the maximum, exponential-sum and
                /// probability Mains of `native_softmax` leave
                /// `bf16(exp(x - max) / sum)` in place, and the
                /// value pass reads them from there. Their images (one block
                /// per width) follow the transposition images
                /// in the data block.
                pub(crate) const SOFT_AREA: u32 = 0x6_0000;

                pub(crate) const SOFT_IMAGES: u32 =
                    TRANSPOSE_IMAGES + 2 * TRANSPOSE_STEP;

                pub(crate) const SOFT_STEP: u32 =
                    crate::compiler::native_softmax::DECODE_IMAGE_BYTES as u32;

                pub(crate) const SCATTER_FRAME: u32 = SAVED;

                pub(crate) const BF16_FLOOR: u64 = 0xff7f_0000;

                /// Exponential registers: constants and temporaries outside the
                /// score vectors v0/v1 and the lane maxima
                /// v20/v21.
                pub(crate) const EXP_REGISTERS:
                    crate::compiler::native_core::ExpRegisters =
                    crate::compiler::native_core::ExpRegisters {
                        constants: [22, 23, 24, 25, 26, 27, 28],
                        temporaries: [[5, 6, 7, 16], [17, 18, 19, 29]],
                    };

                pub(crate) const NEGATIVE_INFINITY: u64 = 0xff80_0000;

                // Tensor-unit path of a call with prefix 0 or a prefix covering
                // all A positions.
                //
                // Scores of every query row against every key row come from one
                // FP32 product `S[Q·QH, w] = Q[Q·QH, H] · K[w,
                // H]ᵀ` over the keys staged as `[KV, A', H]`
                // rows (`w = KV · A'`, A' the key positions padded to whole
                // 32-position blocks, 64-position blocks past 32 positions), so
                // each KV head's scores of a row lie back to
                // back. The probabilities body of
                // `native_softmax` turns them into BF16
                // probabilities in the row's KV block (+0 elsewhere) on the
                // slices: per token a weight row (the scale at
                // an enabled position, +0 at a masked or padded
                // one) and an offset row (+0 or the BF16 mask floor) give the
                // masked score `bf16(s · weight + offset)`. One
                // BF16 product `out[Q·QH, H] = P[Q·QH, w] ·
                // Vᵀ[H, w]` over the transposed values (+0 at the
                // padded positions) writes the output rows. These are the
                // source rounding points for every finite
                // score: FP32 scores, BF16 scaled score, mask floor,
                // FP32 exponentials and sum, BF16 probability, FP32 PV sum and
                // BF16 result. A token with zero enabled
                // positions takes the source's uniform row
                // BF16(1/A) over A positions.

                /// K widths the embedded matrix body compiles: QK sums
                /// over the head width, PV over `w = KV · A'`.
                /// Every other K of whole 16-element units up
                /// to [`PRODUCT_LIMIT`] runs the body's runtime-K stationary
                /// block.
                pub const DENSE_WIDTHS: [u64; 3] = [64, 128, 256];

                /// `w = KV · A'` bound: the runtime-K bound of the shared
                /// matrix body.
                pub(crate) const PRODUCT_LIMIT: u16 = 1024;

                /// Padded key positions A' the probabilities body holds per KV
                /// block.
                pub(crate) const PADDED_POSITIONS: u16 = 256;

                /// Linear-memory workspace of the dense path: staged keys,
                /// transposed values, weight and offset rows,
                /// FP32 scores and BF16 probabilities (11.6 MiB
                /// at 256 positions, 2 KV heads, 14 query heads).
                pub const DENSE_WORKSPACE: u64 = 16 << 20;

                /// Query rows of one call the dense path holds: one flag byte
                /// each.
                pub(crate) const DENSE_ROWS: u64 = 1024;

                /// Key positions from which the dense path runs: 5 positions
                /// took 61 µs dense and 50 µs on the row path,
                /// 17 positions 98 µs and 230 µs.
                pub(crate) const DENSE_POSITIONS: u16 = 8;

                /// Key positions from which a call with current rows past its
                /// cache prefix (a decode step) takes the dense
                /// path. The row path keeps the source's
                /// arithmetic bit for bit; the tensor unit's sums move a near
                /// tie of the logits by one BF16 step (85-token
                /// chat request, second token: the row
                /// path keeps the official choice, the dense path from 48
                /// positions takes the other token,
                /// `benchmarks/rngd-qwen-gateway-lengths-20261003T072954`).
                /// From 128 positions the row path falls behind: one decode row
                /// took 91 µs dense against 135 µs, 132 µs
                /// against 1643 µs at 200 (`benchmarks/
                /// rngd-attention-repeat-20261003T060555`).
                pub(crate) const DECODE_POSITIONS: u16 = 128;

                /// Query rows from which A' rounds past 32 positions to 64.
                pub(crate) const FEW_QUERIES: u16 = 8;

                pub(crate) const D_LOCALS: u32 = 640;

                /// Register file of the embedded probabilities body: eight
                /// slots.
                pub(crate) const D_FILE: u32 = 1024;

                pub(crate) const D_FLAGS: u32 = 1088;

                /// Key positions of a call whose keys come through the gather
                /// lists.
                pub(crate) const GATHERED_POSITIONS: u64 =
                    PADDED_POSITIONS as u64;

                /// One availability byte per padded key position: 0xff below A
                /// where the gathered key and value slots are
                /// both present (every position of a call
                /// with prefix 0), 0 elsewhere.
                pub(crate) const D_AVAIL: u32 = D_FLAGS + DENSE_ROWS as u32;

                /// The key and value gather lists of a gathered call, each as
                /// the 32-byte aligned superset of its entries.
                pub(crate) const D_GATHER: u32 =
                    D_AVAIL + PADDED_POSITIONS as u32;

                pub(crate) const GATHER_STAGE: u32 =
                    GATHERED_POSITIONS as u32 * 4 + 64;

                pub(crate) const D_REGION: u32 = D_GATHER + 2 * GATHER_STAGE;

                /// SCM areas above the 256-byte aligned region base: mask
                /// bytes, value rows and the transposed values.
                /// The key rows and one KV head's gathered key
                /// rows use the transposed and value areas first, then the
                /// weight and offset rows of a mask chunk use
                /// the halves of the transposed area, and
                /// the uniform probability block the value area.
                pub(crate) const MASK_STAGE: u64 = 8192;

                pub(crate) const R_MASK_IN: u64 = 1024;

                pub(crate) const VALUE_STAGE: u64 = 32768;

                pub(crate) const R_VALUES: u64 = R_MASK_IN + MASK_STAGE + 1024;

                pub(crate) const TRANSPOSED_STAGE: u64 = 65536;

                pub(crate) const R_TRANSPOSED: u64 =
                    R_VALUES + VALUE_STAGE + 1024;

                /// Bytes of the weight rows of one mask chunk; the offset rows
                /// follow.
                pub(crate) const WEIGHT_STAGE: u64 = TRANSPOSED_STAGE / 2;

                pub(crate) const DENSE_FRAME: u32 =
                    D_REGION + 256 + (R_TRANSPOSED + TRANSPOSED_STAGE) as u32;

                pub(crate) const BF16_FLOOR_BITS: u64 = 0xff7f_0000;

                /// Offsets in the staging batch's data: the SRAM page table,
                /// then one transposition Main per
                /// [`VALUE_WIDTHS`] width.
                pub(crate) const STAGE_MAINS: usize = 128;

                pub(crate) const STAGE_MAIN_STEP: usize = 1536;

                /// Descriptors and first DMA tag of [`dense_stage`]'s batch.
                pub(crate) const STAGE_DESCRIPTORS: u32 = 11;

                pub(crate) const STAGE_TAG: u16 = 20;
            }
        }
    }

    pub(crate) mod device_argmax {
        use crate::compiler::{
            device_reduce,
            isa::{DirectDmaDescriptor, MainSfrImage},
        };

        pub const CANDIDATES: u64 =
            device_reduce::PACKETS * device_reduce::PACKET_ELEMENTS;

        pub const INPUT_BYTES: u64 = device_reduce::INPUT_BYTES;

        pub const OUTPUT_BYTES: u64 = device_reduce::OUTPUT_BYTES;
    }

    pub(crate) mod device_compare {

        /// The caller publishes the right FP32 operand in this scalar SFR word.
        pub const THRESHOLD_OFFSET: u32 = 0x238;
    }

    pub(crate) mod device_pairwise {

        pub const PACKET_SPAN: u64 =
            device_vector::PHYSICAL_SLICES * device_vector::PACKET_BYTES;

        pub const BATCH_PAIRS: u64 = device_vector::PHYSICAL_SLICES
            * device_vector::FP32_LANES_PER_PACKET
            / 2;

        pub const WORKSPACE_BYTES: u64 = PACKET_SPAN * 6;
    }

    pub(crate) mod device_reduce {

        pub const PACKET_ELEMENTS: u64 = 4;

        pub const PACKETS: u64 = 64;

        pub const INPUT_BYTES: u64 = PACKET_ELEMENTS * PACKETS * 4;

        pub const OUTPUT_BYTES: u64 = 32;

        /// Contiguous FP32 packets fitting below the SRAM result at byte
        /// 0x1000.
        pub const MAX_PACKETS: u16 = 0x1000 / (PACKET_ELEMENTS as u16 * 4);
    }

    pub(crate) mod device_vector {

        pub const PHYSICAL_SLICES: u64 = 64;

        pub const FP32_LANES_PER_PACKET: u64 = 4;

        pub const PACKET_BYTES: u64 = 32;
    }

    pub(crate) mod isa {

        /// `dc civac` with its register field clear: clean and invalidate a
        /// data-cache line to the point of coherency.
        pub(crate) const DC_CIVAC: u32 = 0xd50b_7e20;

        /// `dc cvac` with its register field clear: clean a data-cache line to
        /// the point of coherency.
        pub(crate) const DC_CVAC: u32 = 0xd50b_7a20;

        /// `dc ivac` with its register field clear: invalidate a data-cache
        /// line.
        pub(crate) const DC_IVAC: u32 = 0xd508_7620;

        pub(crate) const TUC_POLL_LIMIT: u64 = 0x100000;

        pub(crate) const TUC_TIMEOUT_STATUS: u8 = 37;

        /// Batches of at least this many commands publish from a table in the
        /// text.
        pub(crate) const TABLE_BATCH_COMMANDS: usize = 4;

        /// X0..X18 and LR retained while the serving firmware schedules another
        /// task.
        pub const TUC_YIELD_STACK_BYTES: usize = 160;
    }

    pub(crate) mod linear {

        /// The code a host-service stub stores into guest R0.
        pub const HOST_STUB_CODE: u64 = 0xD0;

        /// Native status a lowered body returns after a trap.
        pub const STATUS_TRAPPED: u64 = 1;

        /// `ic iallu` on entry (a new text).
        pub const FLAG_IC_IALLU: u64 = 1;

        /// `dc ivac` over the upload list on entry.
        pub const FLAG_DISCARD_UPLOADS: u64 = 2;

        /// Skip the body.
        pub const FLAG_SKIP_BODY: u64 = 4;

        /// `dc civac` over every written granule after the body.
        pub const FLAG_CLEAN_WRITTEN: u64 = 8;

        /// Call block bytes the launcher writes: native status, R0, R1, granule
        /// count.
        pub const CALL_BLOCK_BYTES: usize = 32;

        /// Words of [`launcher`] before its exit; the words at
        /// [`LAUNCHER_CALLS`] call the cache-maintenance routine
        /// [`LAUNCHER_ROUTINE`].
        pub(crate) const LAUNCHER_HEAD: [u32; 105] = [
            0xaa0003f3, 0x910003f4, 0xd51b441f, 0xf9402666, 0x36000086,
            0xd508751f, 0xd5033f9f, 0xd5033fdf, 0x360801e6, 0xf9402a67,
            0xf9402e68, 0xb4000168, 0xa8c10ce2, 0x8b030043, 0x927ae442,
            0xeb03005f, 0x54000082, 0xd5087622, 0x91010042, 0x17fffffc,
            0xd1000508, 0x17fffff6, 0xd5033f9f, 0x37100a06, 0xf9400e60,
            0xf9401262, 0xaa0003e3, 0x8b020004, 0xeb04007f, 0x54000062,
            0xf800847f, 0x17fffffd, 0xf940366a, 0x9101c26b, 0xaa0003ec,
            0xb40000aa, 0xf840856d, 0xf800858d, 0xd100054a, 0x17fffffc,
            0xf940326d, 0xf900780d, 0xf9401a77, 0xf9401663, 0x927cec63,
            0x9100007f, 0xf9400261, 0xf9400670, 0xf9400a62, 0xa9bf03f3,
            0xd63f0200, 0xa8c157f3, 0x9100029f, 0xf940226a, 0xf94002ab,
            0xf94006ac, 0xf9000140, 0xf900054b, 0xf900094c, 0xf9402666,
            0xf9401a67, 0xf9401e68, 0xf940026f, 0xd2800009, 0xd280000e,
            0xd2a00031, 0xeb1101df, 0x54000322, 0xf86e68e2, 0xb100045f,
            0x54000280, 0x910021c4, 0x386e68e5, 0x350001a5, 0xb829790e,
            0x91000529, 0x52801fe5, 0x382e68e5, 0x36180106, 0xd370bdc2,
            0x8b0201e2, 0x91404043, 0xd50b7e22, 0x91010042, 0xeb03005f,
            0x54ffffa3, 0x910005ce, 0xeb0401df, 0x54fffe03, 0x17ffffe9,
            0x910021ce, 0x17ffffe7, 0xf9000d49, 0xd5033f9f, 0xaa0703e2,
            0xaa1103e3, 0x9400000d, 0xaa0803e2, 0xd37ef523, 0x9400000a,
            0xaa0a03e2, 0xd2800803, 0x94000007, 0x9100029f, 0xd2800000,
        ];

        /// Indices in [`LAUNCHER_HEAD`] of the calls to [`LAUNCHER_ROUTINE`].
        pub(crate) const LAUNCHER_CALLS: [usize; 3] = [96, 99, 102];

        /// `dc civac` over `[x2, x2 + x3)` in 64-byte lines, then `dsb sy`.
        pub(crate) const LAUNCHER_ROUTINE: [u32; 10] = [
            0xb4000103, 0x8b030043, 0x927ae442, 0xeb03005f, 0x54000082,
            0xd50b7e22, 0x91010042, 0x17fffffc, 0xd5033f9f, 0xd65f03c0,
        ];

        pub(crate) const MAGIC: &[u8; 8] = b"PTLINLF1";

        /// Steps one reference call may take.
        pub(crate) const REFERENCE_STEPS: u64 = 1 << 40;

        /// Guest page bytes of a reference copy.
        pub(crate) const REFERENCE_PAGE: u64 = 4096;

        /// Launch word slots (u64 index) of the
        /// [`launcher`](crate::compiler::linear::launcher).
        pub mod word {
            /// Guest linear block VA (write-back alias): X1 of the entry.
            pub const LINEAR: usize = 0;
            /// Text VA (write-back alias); the entry stub sits at byte 0.
            pub const TEXT: usize = 1;
            /// Text offset of the record to enter: X2 of the entry.
            pub const RECORD: usize = 2;
            pub const REGISTER_FILE: usize = 3;
            pub const REGISTER_BYTES: usize = 4;
            pub const STACK_TOP: usize = 5;
            /// Page log VA:
            /// [`PAGE_LOG_BYTES`](crate::compiler::linear::PAGE_LOG_BYTES)
            /// bytes, 0xff where unwritten.
            pub const LOG: usize = 6;
            /// Written-granule list VA: one u32 granule index per written
            /// granule.
            pub const LIST: usize = 7;
            /// Call block VA: native status, R0, R1, written granule count.
            pub const CALL_BLOCK: usize = 8;
            pub const FLAGS: usize = 9;
            /// Upload list VA: (start VA, bytes) pairs the launcher discards
            /// from its caches before the body runs.
            pub const UPLOADS: usize = 10;
            pub const UPLOAD_COUNT: usize = 11;
            /// Guest R30 at entry: the caller's guest stack pointer.
            pub const STACK_POINTER: usize = 12;
            pub const ARGC: usize = 13;
            /// R0, R1, ... of the entry.
            pub const ARGS: usize = 14;
        }
    }

    pub(crate) mod lower {

        pub(crate) mod rngd {

            pub(crate) mod clusters {

                /// Output elements from which an elementwise or row-wise form
                /// parts.
                pub(crate) const PART_ELEMENTS: u64 = 1 << 16;

                /// Gemm rows M from which the rows part.
                pub(crate) const PART_ROWS: u64 = 32;

                /// Gemm channels N from which the channels part, and their run.
                pub(crate) const PART_CHANNELS: u64 = 256;

                pub(crate) const CHANNEL_RUN: u64 = 64;

                /// Gemm channels per row and B bytes from which the channels
                /// part ahead of the rows.
                pub(crate) const CHANNEL_WEIGHT: u64 = 4;

                pub(crate) const CHANNEL_BYTES: u64 = 64 << 20;
            }

            pub(crate) mod dma {

                /// The widest fragment one descriptor axis 0 moves.
                pub const MAX_FRAGMENT: u64 = 8192;

                /// The bytes of one descriptor.
                pub const DESCRIPTOR_BYTES: usize = 256;

                /// `DMA_W` steps between WAIT groups: 32 operand cells, half
                /// the ring's.
                pub const GROUP_STEPS: usize = 8;

                /// The fused engines one `DMA_W` drives.
                pub const ENGINES: u8 = 4;

                /// A transfer of at least this many bytes, or of at least this
                /// many seconds of narrow fragments, splits
                /// over the engines.
                pub(crate) const ENGINE_BYTES: u64 = 16 << 10;

                pub(crate) const ENGINE_SECONDS: f64 = 2.0e-6;

                /// Loop axes past the fragment axis.
                pub(crate) const LOOP_AXES: usize = 7;

                /// The widest descriptor limit.
                pub(crate) const LIMIT: u64 = 0xffff;

                /// Inline deltas one descriptor holds.
                pub const TAIL: u64 = 32;

                /// Transfers one row takes at most.
                pub(crate) const MAX_TRANSFERS: usize = 4096;

                /// Outer points of a take, each its own descriptor per index
                /// group.
                pub(crate) const MAX_OUTER: u64 = 64;

                /// Indices one take carries.
                pub(crate) const MAX_INDICES: u64 = 8192;

                /// The bytes of one fill pattern constant.
                pub(crate) const PATTERN_BYTES: u64 = 4096;

                /// The scale table's row pitch: the shift by one byte.
                pub(crate) const SCALE_PITCH: u64 = 256;

                /// Indices the shift step carries: three bytes, the delta a
                /// positive i32.
                pub(crate) const MAX_INDEX: u64 = 1 << 23;

                /// The unit programs of this module, for [`rows::programs`].
                pub const PROGRAMS: &[(&str, rows::Program)] =
                    &[("dma", program)];

                /// Element fragments past which a `Convert` (an element
                /// transpose) leaves the row to the programs
                /// after this one: the tensor unit's identity
                /// product and the vector transpose engine move elements
                /// faster.
                pub const ELEMENT_FRAGMENTS: u64 = 4096;

                /// The element transposes every other program leaves, as
                /// element fragments: the last entry of
                /// [`rows::programs`].
                pub const ELEMENT_PROGRAMS: &[(&str, rows::Program)] =
                    &[("dma-elements", elements)];
            }

            pub(crate) mod dpe {

                /// The unit programs of this module, for
                /// [`super::rows::programs`]: the `Gemm` and
                /// `Attend` rows on the DPE ([`gemm`], [`attend`]).
                pub const PROGRAMS: &[(&str, rows::Program)] = &[
                    ("dpe gemm", gemm_program),
                    ("dpe grouped", grouped_program),
                    ("dpe convolve", convolve_program),
                    ("dpe attend", attend_program),
                ];

                /// BF16 identity rows of the transposing product: `IDENTITY`
                /// rows of `IDENTITY` columns, one unit on the
                /// diagonal.
                pub(crate) const IDENTITY: u64 = 64;

                /// Widest K of the stationary walk.
                pub(crate) const STATIONARY_K: u64 = 1024;

                /// Stacked rows and B bytes up to which batch points over B of
                /// their own run as one product of their
                /// diagonal blocks.
                pub(crate) const DIAGONAL_ROWS: u64 = 64;

                pub(crate) const DIAGONAL_WEIGHT_BYTES: u64 = 8 << 20;

                /// Keys of padding ahead of the position table: the rows past a
                /// product's last row in its final block read
                /// this far below the first row's run.
                pub(crate) const POSITION_PAD: u64 = 128;
            }

            pub(crate) mod fresh {

                /// Header bytes before the arena: bump, count and base words.
                pub(crate) const HEADER: u64 = 64;

                /// Bytes past the traced arena every call may take.
                pub(crate) const SLACK: u64 = 4096;

                /// Start alignment of arena allocations of at least this many
                /// bytes.
                pub const DEVICE_ALIGNMENT: u64 = 256;

                /// Bytes of the zero block a zeroed allocation copies from.
                pub(crate) const ZERO_BYTES: u64 = 64 * 1024;
            }

            pub(crate) mod reduce {
                use crate::compiler::lower::rngd::rows::{
                    Address, Cell, Dma, EMPTY_DMA, Form, Program, Unit, View,
                };

                /// Slices of one PE.
                pub const SLICES: u64 = 64;

                /// Slice SRAM as the DMA engines and the Mains address it.
                pub(crate) const SLICE_WINDOW: u64 = 0x1000_0000;

                pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

                /// SRAM bytes of one slice the schedules place regions in.
                pub const SRAM_BYTES: u64 = 0x7_0000;

                /// The widest fragment one descriptor axis moves.
                pub(crate) const MAX_FRAGMENT: u64 = 8192;

                /// The widest descriptor and Main limit.
                pub(crate) const LIMIT: u64 = 0xffff;

                /// Main context 0, the Sub piece holding the register-file row
                /// fields, the SRAM page table.
                pub(crate) const MAIN: u64 = 0xff_1000;

                pub(crate) const SUB: u64 = 0xff_0100;

                pub(crate) const PAGE_TABLE: u64 = 0xff_0200;

                /// Vector register-file rows the statistics take; the
                /// alternating-run Mains keep their chunk in
                /// the 16 rows past them.
                pub(crate) const FILE_ROWS: u64 = 240;

                pub(crate) const PAIR_ROWS: u64 = FILE_ROWS;

                /// Flits of one alternating-run chunk, and the branch word that
                /// switches runs every chunk.
                pub(crate) const CHUNK: u64 = 16;

                pub(crate) const BRANCH_COUNT16: u64 = 0x1000_0002;

                /// EXEC unit masks: fetch, vector, commit; fetch, vector,
                /// register-file rows.
                pub(crate) const VECTOR: u16 = 0x2b;

                pub(crate) const VECTOR_FILE: u16 = 0x20b;

                // FP cluster units in route order, and their mode words'
                // offsets.
                pub(crate) const FMA: usize = 0;

                pub(crate) const FPU: usize = 1;

                pub(crate) const EXP: usize = 2;

                pub(crate) const MUL0: usize = 3;

                pub(crate) const MUL1: usize = 4;

                pub(crate) const AT_FMA: usize = 0x340;

                pub(crate) const AT_FPU: usize = 0x360;

                pub(crate) const AT_EXP: usize = 0x378;

                pub(crate) const AT_MUL0: usize = 0x380;

                pub(crate) const AT_MUL1: usize = 0x398;

                pub(crate) const AT_DIV: usize = 0x3d8;

                pub(crate) const AT_FXP_ADD: usize = 0x2d8;

                pub(crate) const AT_FXP_MUL: usize = 0x308;

                // Unit operations.
                pub(crate) const ADD: u64 = 1;

                pub(crate) const SUB_OP: u64 = 2;

                pub(crate) const MUL: u64 = 1;

                pub(crate) const DIV: u64 = 1;

                pub(crate) const SQRT: u64 = 2;

                pub(crate) const SIGMOID: u64 = 6;

                pub(crate) const LN: u64 = 8;

                pub(crate) const EXP_OP: u64 = 1;

                pub(crate) const FXP_ADD_WRAP: u64 = 2;

                pub(crate) const FXP_MUL_OP: u64 = 2;

                // Reduce row operations.
                pub(crate) const INT_MAX: u32 = 1;

                pub(crate) const INT_MIN: u32 = 2;

                pub(crate) const FLOAT_ADD: u32 = 3;

                pub(crate) const FLOAT_MAX: u32 = 4;

                pub(crate) const FLOAT_MIN: u32 = 5;

                // Register-file reader modules and operations.
                pub(crate) const READ_FMA: u8 = 0x0a;

                pub(crate) const READ_FPU: u8 = 0x0b;

                pub(crate) const READ_MUL0: u8 = 0x0d;

                pub(crate) const READ_MUL1: u8 = 0x0e;

                pub(crate) const READ_OR: u8 = 0x02;

                // Logic cluster units: AND, OR.
                pub(crate) const AND: usize = 0;

                pub(crate) const OR: usize = 1;

                pub(crate) const AT_AND: usize = 0x258;

                pub(crate) const AT_OR: usize = 0x270;

                /// Branch unit: condition enable, FP32 compare, Greater than
                /// the scalar.
                pub(crate) const BRANCH_GREATER: u64 = 0x311;

                pub(crate) const BROADCAST: u8 = 0x25;

                pub(crate) const CONTIGUOUS: u8 = 0x26;

                pub(crate) const NEG_INFINITY: u32 = 0xff80_0000;

                pub(crate) const POS_INFINITY: u32 = 0x7f80_0000;

                /// The removed cell: the lowest finite FP32.
                pub(crate) const FLOOR: u32 = 0xff7f_ffff;

                /// Chunks one alternating-run Main takes.
                pub(crate) const PAIR_CHUNKS: u64 = 64;

                /// The vector-unit row programs, in the order a stage asks
                /// them.
                pub const PROGRAMS: &[(&str, Program)] = &[
                    ("vector-softmax", softmax_program),
                    ("vector-normalize", normalize_program),
                    ("vector-reduce", reduce_program),
                    ("vector-rotate", rotate_program),
                    ("vector-scan", scan_program),
                    ("vector-topk", top_k_program),
                ];
            }

            pub(crate) mod replay {
                use crate::compiler::lower::rngd::rows;

                /// Arena allocations start on this boundary.
                pub(crate) const ALIGNMENT: u64 = 256;

                pub(crate) const F32: u64 = 1;

                pub(crate) const F64: u64 = 2;

                pub(crate) const BF16: u64 = 3;

                pub(crate) const F16: u64 = 4;

                pub(crate) const BOOL8: u64 = 12;

                pub(crate) const ROLE_READ: u64 = 1;

                pub(crate) const ROLE_WRITE: u64 = 2;

                /// Widest K of one part of a split matrix row: the matrix
                /// body's stationary width (`native_matmul`
                /// `stationary::MAX_K`).
                pub(crate) const DEPTH_PART: u64 = 1024;

                /// Most outputs per row of a matrix row whose K splits: wider
                /// rows take the matrix body's K-group form
                /// whole.
                pub(crate) const NARROW_OUTPUTS: u64 = 128;
            }

            pub(crate) mod rows {
                use crate::compiler::{
                    native_stream::{self, Stream},
                    native_vector,
                };

                /// Alignment of the linear base, every port, the scratch span
                /// and the constants on the device.
                pub const BASE_ALIGN: u64 = 256;

                /// The engine's own programs: the stores of a stage's code take
                /// [`store`] directly.
                pub(crate) const ENGINE_PROGRAMS: &[(&str, Program)] = &[];

                /// An empty DMA_W slot.
                pub const EMPTY_DMA: u64 = 0xffff_ffff;

                /// Stage text bytes one PE task program holds beside its entry
                /// services: the task program spans at most 1
                /// MiB of PE SPM
                /// (`crate::runtime::wire::load`).
                pub const TEXT_BYTES: usize = 0xe_0000;

                /// Window bytes of a segmented stage text.
                pub(crate) const WINDOW_BYTES: u64 = 0x8_0000;

                /// The widest window one PE task program holds beside its entry
                /// and loads (a segmented entry and its load
                /// descriptors take some 16 KiB).
                pub(crate) const WINDOW_LIMIT: u64 =
                    TEXT_BYTES as u64 - 0x1_0000;

                /// Fragment bytes of a segment load.
                pub(crate) const LOAD_RUN: u64 = 0x2000;

                /// The DMA tag of a segment load: every row leaves its tags
                /// waited.
                pub(crate) const LOAD_TAG: u64 = 1;

                /// Bytes ahead of a segmented text's area: its coherence word.
                pub(crate) const AREA_HEADER: u64 = 256;

                /// The coherence word of an area whose cached lines are
                /// current.
                pub(crate) const COHERENT: u64 = 1;

                /// Relocation group kinds of the entry table.
                pub(crate) const GROUP_LINEAR: u64 = 1;

                pub(crate) const GROUP_WORD: u64 = 2;

                pub(crate) const GROUP_VALUE: u64 = 3;

                pub(crate) const GROUP_BLOCK: u64 = 4;

                pub(crate) const GROUP_GLOBAL: u64 = 5;

                pub(crate) const GROUP_ZERO: u64 = 6;

                /// The base a group holds before its first patching: no base
                /// takes it.
                pub(crate) const UNPATCHED: u64 = 0x8000_0000_0000_0001;

                /// Batch header flag: drain the queue and time step `header >>
                /// 32`.
                pub(crate) const MARK: u64 = 1 << 24;

                /// Batch header flag: drain the queue and meet the other
                /// clusters ([`Sync`]).
                pub(crate) const BARRIER: u64 = 1 << 25;

                /// Commands and cells of one batch: two batches fill at most 62
                /// ring entries and the two halves of the 64
                /// operand cells.
                pub(crate) const BATCH_COMMANDS: usize = 31;

                pub(crate) const BATCH_CELLS: usize = 32;

                /// Saved registers of the entry frame: X19..X30.
                pub(crate) const ENTRY_FRAME: u32 = 96 + 16;

                /// Polls of the command head before a wait reports a stalled
                /// queue.
                pub(crate) const POLL_LIMIT: u64 = 0x100_0000;

                /// The status a stalled queue answers.
                pub(crate) const STALLED: u64 = 37;

                /// Lead PE IPC word the stall record takes: `{count, head |
                /// tail << 8}`.
                pub(crate) const STALL_RECORD: u64 = 0x40_ffe0;

                /// Guest bytes [`Forms::workspace`] spans.
                pub const WORKSPACE_BYTES: u64 =
                    native_vector::VECTOR_WORKSPACE_BYTES;

                /// The native status a body answers when the call belongs to
                /// the CPU: the raw lowering's trapped status.
                pub const TRAPPED: u64 = 1;

                /// The write-back alias the own bootstrap maps beside every HBM
                /// GiB: VA `PA + HBM_WRITE_BACK_ALIAS` reaches
                /// HBM through the PE caches
                /// (`crate::runtime::pe_bootstrap::HBM_WRITE_BACK_ALIAS`).
                pub const HBM_WRITE_BACK_ALIAS: u64 = 0x10_0000_0000;

                /// Status a declined row leaves in X0: the row executes the
                /// call it carries.
                pub const DECLINED: u64 =
                    polytime_machine_host::raw::OPERATOR_DECLINED;
            }

            pub(crate) mod vector {
                use crate::compiler::lower::rngd::rows::{
                    Address, BlockId, Cell, Dma, Form, Program,
                    Unit as Schedule,
                };
                use crate::compiler::{
                    device::sram_page_table,
                    isa::{DirectDmaDescriptor, TucCommand},
                    native_stream::{
                        Lane, LaneMain, Operand, Unit, UnitOp, choose_mode,
                        compare_word, lane_main, ring_mode, runs_mode,
                        scalar_mode, when_mode,
                    },
                };

                pub(crate) const SLICES: u64 = 64;

                pub(crate) const MAX_PES: usize = 4;

                pub(crate) const SLICE_WINDOW: u64 = 0x1000_0000;

                pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

                /// SRAM bytes of one slice the runs take.
                pub(crate) const SLICE_BYTES: u32 = 0x8_0000;

                /// Widest fragment of one DMA access.
                pub(crate) const FRAGMENT_MAX: u64 = 8192;

                /// Most elements of one slice's block: eight FP32 runs of 64
                /// KiB fit.
                pub(crate) const BLOCK_MAX: u64 = 16384;

                /// Splits one row tries, cheapest first.
                pub(crate) const SPLIT_TRIES: usize = 8;

                /// Flits of one alternating chunk.
                pub(crate) const CHUNK: u32 = 16;

                pub(crate) const EMPTY_SLOT: u64 = 0xffff_ffff;

                /// Scratch span of a chunk: whole flits.
                pub(crate) const FLIT: u64 = 32;

                /// Fragments narrower than this into slice SRAM clear the rest
                /// of their word.
                pub(crate) const WORD_PAIR: i64 = 8;

                /// Operand order of an operation word: stream ∘ operand,
                /// operand ∘ stream.
                pub(crate) const STREAM_FIRST: u64 = 0;

                pub(crate) const OPERAND_FIRST: u64 = 2;

                /// The converters' field: integer lanes to FP32, FP32 to
                /// integer lanes (half away from zero,
                /// saturating), each at scale one.
                pub(crate) const WHOLE: u8 = 63;

                pub(crate) const NONE: Scalar = Scalar::Bits(0);

                /// 1.5 · 2^23: adding and taking it back rounds an FP32 below
                /// 2^23 in magnitude to the nearest even
                /// integer.
                pub(crate) const ROUNDING_MAGIC: f32 = 12_582_912.0;

                /// The high 12 significant bits of an FP32 (Veltkamp split).
                pub(crate) const VELTKAMP_HIGH: u32 = 0xffff_f000;

                /// tan(π/8), the bound past which atan2 reduces its ratio.
                pub(crate) const TAN_PI_8: f32 = 0.414_213_57;

                /// LOADSFR operand bits of a 1320-byte Main0 image and of the
                /// 128-byte page table.
                pub(crate) const LOAD_MAIN: u64 = 0xff_1000_a500_0000;

                pub(crate) const LOAD_PAGES: u64 = 0xff_0200_1000_0000;

                /// SETSFR address word of Main0's branch word: 8 bytes at
                /// `0xff1230`.
                pub(crate) const BRANCH_SFR: u64 = 0x0000_0008_00ff_1230;

                /// EXEC mask of a vector pass: fetch, vector unit, commit.
                pub(crate) const EXEC_VECTOR: u16 = 0x2b;

                // ---------------------------------------------------------------------------
                // The stage engine's program.
                // ---------------------------------------------------------------------------

                /// The vector programs the stage engine asks, in order.
                pub const PROGRAMS: &[(&str, Program)] =
                    &[("vector-maps", program)];

                /// Most pieces one row takes.
                pub(crate) const PIECES_MAX: u64 = 64;

                /// Operation codes of the units
                /// (`benchmarks/rngd-vector-decode-*`).
                pub(crate) mod code {
                    /// FMA: `x + s`, `x - s` (operand first: `s - x`), `x · s`.
                    pub const FMA_ADD: u64 = 1;
                    pub const FMA_SUB: u64 = 2;
                    pub const FMA_MUL: u64 = 3;
                    /// FPU: `x / s` (operand first: `s / x`), the square root,
                    /// the exponential, tanh, the sigmoid,
                    /// erf, the natural logarithm, and sine
                    /// and cosine over `|x| <= 2π`.
                    pub const FPU_DIV: u64 = 1;
                    pub const FPU_SQRT: u64 = 2;
                    pub const FPU_TANH: u64 = 5;
                    pub const FPU_SIGMOID: u64 = 6;
                    pub const FPU_ERF: u64 = 7;
                    pub const FPU_LOG: u64 = 8;
                    pub const FPU_SIN: u64 = 9;
                    pub const FPU_COS: u64 = 10;
                    /// Exp unit: `exp(x)` (2: `exp(-x)`).
                    pub const EXP: u64 = 1;
                    /// Mul0, Mul1: the product.
                    pub const MUL: u64 = 1;
                    /// Divider: the quotient.
                    pub const DIV: u64 = 1;
                    /// Clip Add: the FP32 sum. Clip Max, Min: the maximum, the
                    /// minimum, each NaN where an operand
                    /// is NaN.
                    pub const CLIP_ADD: u64 = 3;
                    pub const CLIP_MAX: u64 = 3;
                    pub const CLIP_MIN: u64 = 3;
                    /// Logic AND, OR, XOR, left shift: the operation of the
                    /// unit.
                    pub const LOGIC: u64 = 1;
                }
            }
        }
    }

    pub(crate) mod matrix_idiom {
        use polyasm_format::{
            executable::{Opcode, OperandLayout, ScalarType},
            ir::Site,
            operands::OpCode,
        };

        /// Capture variables describe dataflow and retain their register
        /// identities across the loop backedges, optional bias diamond,
        /// and BF16 rounding sequence.
        pub(crate) const MATRIX_VECTOR: &[Pattern] = {
            use Capture::*;
            use Label::*;
            use Opcode::*;
            &[
                p(Xzero, &[RowCounter]),
                p(BrIfXult64, &[RowCounter, Rows])
                    .label(RowLoop)
                    .target(RowStart),
                p(Ret, &[]),
                p(FConst32, &[Accumulator]).immediate(0).label(RowStart),
                p(Xzero, &[ColumnIndex]),
                p(Xmov, &[RowIndex, RowCounter]),
                p(BrIfXult64, &[ColumnIndex, Columns])
                    .label(ColumnLoop)
                    .target(DotLoop),
                p(BrIfXneq64I8, &[Bias]).immediate(0).target(BiasLoad),
                p(FConst32, &[BiasFloat]).immediate(0),
                p(Jump, &[]).target(OutputStore),
                p(Xadd64, &[ColumnIndex, RowIndex, RowIndex]).label(BiasLoad),
                p(Xadd64, &[ColumnIndex, Bias, ColumnIndex]),
                p(XLoad16LeU32O64, &[ColumnIndex, ColumnIndex]).immediate(0),
                p(Zext16, &[ColumnIndex, ColumnIndex]),
                p(Xshl32U6, &[ColumnIndex, ColumnIndex]).immediate(16),
                p(BitcastFloatFromInt32, &[BiasFloat, ColumnIndex]),
                p(Fadd32, &[Product, Accumulator, BiasFloat])
                    .label(OutputStore),
                p(BitcastIntFromFloat32, &[ColumnIndex, Product]),
                p(Xshr32UU6, &[Temporary, ColumnIndex]).immediate(16),
                p(Xband32S8, &[Temporary, Temporary]).immediate(1),
                p(Xadd32U32, &[Temporary, Temporary]).immediate(0x7fff),
                p(Xadd32, &[ColumnIndex, ColumnIndex, Temporary]),
                p(Xshr32UU6, &[ColumnIndex, ColumnIndex]).immediate(16),
                p(Xadd64, &[RowIndex, RowIndex, RowIndex]),
                p(Xadd64, &[RowIndex, Output, RowIndex]),
                p(XStore16LeO64, &[ColumnIndex, RowIndex]).immediate(0),
                p(Xadd64U8, &[RowCounter, RowCounter]).immediate(1),
                p(Jump, &[]).target(RowLoop),
                p(Xmadd64, &[Temporary, RowIndex, Columns, ColumnIndex])
                    .label(DotLoop),
                p(Xshl64U6, &[Temporary, Temporary]).immediate(1),
                p(Xadd64, &[Temporary, Weights, Temporary]),
                p(XLoad16LeU32O64, &[Temporary, Temporary]).immediate(0),
                p(Xadd64, &[InputTemporary, ColumnIndex, ColumnIndex]),
                p(Xadd64, &[InputTemporary, Input, InputTemporary]),
                p(XLoad16LeU32O64, &[InputTemporary, InputTemporary])
                    .immediate(0),
                p(Zext16, &[Temporary, Temporary]),
                p(Xshl32U6, &[Temporary, Temporary]).immediate(16),
                p(BitcastFloatFromInt32, &[Product, Temporary]),
                p(Zext16, &[Temporary, InputTemporary]),
                p(Xshl32U6, &[Temporary, Temporary]).immediate(16),
                p(BitcastFloatFromInt32, &[InputFloat, Temporary]),
                p(Fmul32, &[Product, Product, InputFloat]),
                p(Fadd32, &[Accumulator, Accumulator, Product]),
                p(Xadd64U8, &[ColumnIndex, ColumnIndex]).immediate(1),
                p(Jump, &[]).target(ColumnLoop),
            ]
        };

        pub(crate) const FLOAT_BITS: u8 = 1;

        pub(crate) const HIGH_HALF: u8 = 2;

        pub(crate) const EVEN_BIT: u8 = 4;

        pub(crate) const ROUND_OFFSET: u8 = 8;

        pub(crate) const ROUNDED: u8 = 16;
    }

    pub(crate) mod native_argmax {
        use crate::compiler::{
            device::NativeDeviceTask,
            device_argmax,
            isa::{
                Condition, Label, RngdAssembler, TUC_YIELD_STACK_BYTES,
                TucCommand, TucOperand, Width,
            },
        };

        pub(crate) const FRAME_BYTES: usize = 144;

        pub const STACK_BYTES: usize = FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        pub const WORKSPACE_BYTES: u64 =
            device_argmax::INPUT_BYTES + device_argmax::OUTPUT_BYTES;

        pub(crate) const FRESH_ELEMENTS: u64 = device_argmax::CANDIDATES - 1;
    }

    pub(crate) mod native_binary {
        use crate::compiler::{
            device::NativeDeviceTask,
            device_vector,
            isa::{
                Condition, Label, RngdAssembler, TUC_YIELD_STACK_BYTES,
                TucCommand, TucOperand, Width,
            },
        };

        pub(crate) const PACKET_SPAN: u64 =
            device_vector::PHYSICAL_SLICES * device_vector::PACKET_BYTES;

        pub(crate) const LOCALS: u32 = 160;

        /// Saved registers, locals, 256-byte alignment slack and three packet
        /// spans.
        pub(crate) const FRAME_BYTES: u32 =
            LOCALS + 256 + 3 * PACKET_SPAN as u32;

        pub const STACK_BYTES: usize =
            FRAME_BYTES as usize + TUC_YIELD_STACK_BYTES;

        /// Linear-memory bytes; the packets sit in the native frame.
        pub const WORKSPACE_BYTES: u64 = 0;

        pub(crate) const BATCH_ELEMENTS: u64 = device_vector::PHYSICAL_SLICES
            * device_vector::FP32_LANES_PER_PACKET;

        pub(crate) const LOCAL_WINDOW: u64 = 0x1000_0000;

        // Frame locals.
        pub(crate) const LHS: u32 = 96;

        pub(crate) const RHS: u32 = 104;

        pub(crate) const OUTPUT: u32 = 112;

        pub(crate) const REMAINING: u32 = 120;

        pub(crate) const COUNT: u32 = 128;

        pub(crate) const LIMIT: u32 = 136;
    }

    pub(crate) mod native_codegen {

        pub(crate) mod composite {

            pub(crate) const MAX_TERMS: usize = 64;
        }

        pub(crate) mod kernel {

            pub(crate) const ONE: u32 = 0x3f80_0000;

            pub(crate) const NEGATIVE_INFINITY: u32 = 0xff80_0000;

            pub(crate) const MAX_KERNEL_STEPS: u32 = 1024;

            /// Floating register the reduction result occupies inside a reduced
            /// expression.
            pub(crate) const REDUCED_REGISTER: u8 = 0;

            /// Floating register an integer argument converts into.
            pub(crate) const CONVERTED_REGISTER: u8 = 1;

            /// First floating register the floating arguments move to.
            pub(crate) const MOVED_REGISTERS: u8 = 8;
        }

        pub(crate) mod structure {

            pub(crate) const REGISTERS: usize = 32;

            pub(crate) const STACK_REGISTER: usize = 30;

            pub(crate) const CALLER_SAVED: usize = 16;

            pub(crate) const MAX_STEPS: u32 = 1024;

            pub(crate) const MAX_INLINE_STEPS: u32 = 160;

            pub(crate) const MAX_INLINE_DEPTH: u8 = 3;

            pub(crate) const MAX_CARRIED_ROUNDS: usize = 8;
        }
    }

    pub(crate) mod native_compare {
        use crate::compiler::{
            device::NativeDeviceTask,
            device_compare, device_vector,
            isa::{
                Condition, Label, RngdAssembler, TUC_YIELD_STACK_BYTES,
                TucCommand, TucOperand, Width,
            },
        };

        pub(crate) const FRAME_BYTES: usize = 96;

        pub(crate) const ARRAY_FRAME_BYTES: usize = 128;

        pub const STACK_BYTES: usize = FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        pub const ARRAY_STACK_BYTES: usize =
            ARRAY_FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        pub const WORKSPACE_BYTES: u64 = 64;

        pub const ARRAY_WORKSPACE_BYTES: u64 =
            2 * device_vector::PHYSICAL_SLICES * device_vector::PACKET_BYTES;

        pub(crate) const BATCH_ELEMENTS: u64 = device_vector::PHYSICAL_SLICES
            * device_vector::FP32_LANES_PER_PACKET;

        pub(crate) const OUTPUT_OFFSET: u64 = ARRAY_WORKSPACE_BYTES / 2;
    }

    pub(crate) mod native_copy {

        /// Copies from this many bytes enter the routine.
        pub const THRESHOLD: u64 = 256;

        pub(crate) const SAVED: u32 = 29 * 8;

        pub(crate) const FRAME: u32 = 1024;

        /// Native stack the routine claims below its caller's SP.
        pub const STACK_BYTES: usize = FRAME as usize;

        pub(crate) const DESCRIPTOR_AREA: u16 = 256;

        pub(crate) const WIDE_ROWS: u64 = 256;

        pub(crate) const LOCAL_WINDOW: u64 = 0x1000_0000;

        /// HBM as the PE maps it (`crate::runtime::driver::HBM_BASE`).
        pub(crate) const HBM_BASE: u64 = 0xc0_0000_0000;

        /// First VA of the write-back alias of HBM.
        pub const ALIAS_START: u64 =
            HBM_BASE + crate::compiler::lower::rngd::rows::HBM_WRITE_BACK_ALIAS;
    }

    pub(crate) mod native_core {

        pub(crate) use crate::consts::compiler::isa::{DC_CVAC, DC_IVAC};

        /// Elements per chunk; every staged chunk holds at most 16 KiB.
        pub(crate) const CHUNK: u64 = 4096;

        pub(crate) const CHUNK_BYTES: u32 = CHUNK as u32 * 4;

        pub(crate) const LOCAL_WINDOW: u64 = 0x1000_0000;

        pub(crate) const SAVED: u32 = 96;

        // Frame locals.
        pub(crate) const A_PTR: u32 = 96;

        pub(crate) const B_PTR: u32 = 104;

        pub(crate) const O_PTR: u32 = 112;

        pub(crate) const LEFT: u32 = 120;

        pub(crate) const COUNT: u32 = 128;

        pub(crate) const SCALAR: u32 = 136;

        pub(crate) const A_USE: u32 = 144;

        pub(crate) const B_USE: u32 = 152;

        pub(crate) const O_USE: u32 = 160;

        // Pipelined HBM path: elements in whole 128-element units, chunk count
        // and the current chunk.
        pub(crate) const PIPE_TOTAL: u32 = 176;

        pub(crate) const PIPE_CHUNKS: u32 = 184;

        pub(crate) const PIPE_INDEX: u32 = 192;

        pub(crate) const LOCALS: u32 = 256;

        /// Saved registers, locals, alignment slack, six chunk buffers (two
        /// sets of left, right and output) and three DMA descriptors.
        /// Chunk buffers sit `BUFFER_STRIDE` apart: the extra kilobyte
        /// keeps the streams of one step on different data-cache sets.
        pub(crate) const BUFFER_STRIDE: u32 = CHUNK_BYTES + 1024;

        pub(crate) const DESCRIPTORS: u32 = 6 * BUFFER_STRIDE;

        pub(crate) const FRAME: u32 = LOCALS + 256 + DESCRIPTORS + 3 * 256;

        /// Native stack of an elementwise body and its embedded copy routine.
        pub const STACK_BYTES: usize =
            FRAME as usize + crate::compiler::native_copy::STACK_BYTES + 16;

        /// Vector register numbers: v16 splat 1, v17 splat 0x7fff, v18 scalar.
        pub(crate) const ONE: u8 = 16;

        pub(crate) const HALF: u8 = 17;

        pub(crate) const SPLAT: u8 = 18;

        /// v30 = splat(0x10000): the BF16 LSB of an FP32 bit pattern.
        pub(crate) const LSB: u8 = 30;

        /// Lane constants of the exponential: `K0 = [log2(e), ln(2) high, ln(2)
        /// low, 1.0]`, `K1 = [1/7!, 1/6!, 1/5!, 1/4!]`, `K2 = [1/3!,
        /// 1/2!, 0, 0]`.
        pub(crate) const EXP_LANES: [[u32; 4]; 3] = [
            [0x3fb8_aa3b, 0x3f31_7200, 0x35bf_be8e, 0x3f80_0000],
            [0x3950_0d01, 0x3ab6_0b61, 0x3c08_8889, 0x3d2a_aaab],
            [0x3e2a_aaab, 0x3f00_0000, 0, 0],
        ];

        /// Splatted constants: the argument bounds -104 and 89, the binary32
        /// exponent bias and 1.0.
        pub(crate) const EXP_SPLATS: [u32; 4] =
            [0xc2d0_0000, 0x42b2_0000, 127, 0x3f80_0000];

        /// The elementwise bodies' assignment: constants in v19..v25,
        /// temporaries v4..v7 and v26..v29; the SiLU arguments sit in
        /// v0 and v1.
        pub(crate) const ELEMENTWISE_EXP: ExpRegisters = ExpRegisters {
            constants: [19, 20, 21, 22, 23, 24, 25],
            temporaries: [[4, 5, 6, 7], [26, 27, 28, 29]],
        };

        // Matrix-vector frame locals.
        pub(crate) const X_PTR: u32 = 96;

        pub(crate) const W_PTR: u32 = 104;

        pub(crate) const BIAS_PTR: u32 = 112;

        pub(crate) const Y_PTR: u32 = 120;

        pub(crate) const ROWS: u32 = 128;

        pub(crate) const COLUMNS: u32 = 136;

        pub(crate) const X_USE: u32 = 144;

        /// Widest row of the vector path: the staged gamma row fills 8 KiB.
        pub(crate) const NORM_MAX_WIDTH: u64 = 4096;

        pub(crate) const NORM_LOCALS: u32 = 96;

        pub(crate) const NORM_FRAME: u32 =
            NORM_LOCALS + 64 + 256 + NORM_MAX_WIDTH as u32 * 2;

        /// Native stack of the RMSNorm body and its embedded copy routine.
        pub const NORM_STACK_BYTES: usize = NORM_FRAME as usize
            + crate::compiler::native_copy::STACK_BYTES
            + 16;

        /// Range sums of the ranged RMSNorm's lane path: `RANGE_UNITS`
        /// four-range units of a row block, plus three units of the
        /// last batch's spill.
        pub(crate) const RANGE_UNITS: u64 = 64;

        pub(crate) const RANGE_SUMS: u32 = NORM_FRAME;

        pub(crate) const RANGED_FRAME: u32 =
            NORM_FRAME + (RANGE_UNITS as u32 + 4) * 16;

        /// Native stack of the ranged RMSNorm body and its embedded copy
        /// routine.
        pub const RANGED_STACK_BYTES: usize = RANGED_FRAME as usize
            + crate::compiler::native_copy::STACK_BYTES
            + 16;

        /// Per row: input pointer, output pointer, raw, low, high, round
        /// scratch.
        pub(crate) const SCALE_SLOTS: [(u8, u8, u8, u8, u8, u8); 2] =
            [(10, 12, 0, 2, 3, 4), (13, 14, 26, 24, 25, 27)];

        /// Bytes between the inverse runs of consecutive rows.
        pub const INVERSE_RUN_BYTES: u64 = 256;

        /// Halves (x, gamma, low, high, gamma low, gamma high, packed,
        /// scratch).
        pub(crate) const SCALE_HALVES: [[u8; 8]; 2] =
            [[0, 1, 2, 3, 4, 5, 6, 24], [8, 9, 10, 11, 12, 13, 14, 25]];
    }

    pub(crate) mod native_gpt_rows {

        /// Bytes of one SCM buffer: four BF16 rows of up to 3072 elements.
        pub(crate) const BUFFER: u64 = 24 * 1024;

        pub(crate) const L_ARENA: u32 = 96;

        pub(crate) const L_A: u32 = 104;

        pub(crate) const L_B: u32 = 112;

        pub(crate) const L_C: u32 = 120;

        pub(crate) const L_N: u32 = 128;

        pub(crate) const L_W: u32 = 136;

        pub(crate) const L_EPS: u32 = 144;

        pub(crate) const L_I: u32 = 152;

        pub(crate) const L_K: u32 = 160;

        pub(crate) const L_S: u32 = 168;

        /// FP32 square sums of the rows of one chunk.
        pub(crate) const L_SUMS: u32 = 176;

        pub(crate) const SUM_ROWS: u64 = 16;

        pub(crate) const LOCALS: u32 = 256;

        pub(crate) const FRAME: u32 = LOCALS + 256 + 3 * BUFFER as u32;

        /// Native stack of every row body here.
        pub const STACK_BYTES: usize =
            FRAME as usize + crate::compiler::native_copy::STACK_BYTES + 64;

        /// The vector register that holds zero in [`column_square_sums`].
        pub(crate) const SQUARE_SUM_ZERO: u8 = 16;
    }

    pub(crate) mod native_matmul {
        use crate::compiler::{
            device::{
                NativeDeviceTask, NativeGroupedBf16Gemv, sram_page_table,
            },
            isa::{
                Condition, DirectDmaDescriptor, Label, RngdAssembler,
                TUC_YIELD_STACK_BYTES, TucCommand, TucOperand, Width,
            },
        };

        pub(crate) const PHASE_START: u32 = 656;

        pub(crate) const PANEL_ROWS_PER_PE: u64 =
            NativeGroupedBf16Gemv::OUTPUT_ROWS;

        pub(crate) const BATCH: usize = 4;

        pub(crate) const MAX_PES: usize = 4;

        pub(crate) const EMPTY_SLOT: u64 = 0xffff_ffff;

        /// PE-local addresses below the slice window name SCM.
        pub(crate) const SLICE_WINDOW: u64 = 0x1000_0000;

        // Frame words above SP. 0..96 hold X19..X30.
        pub(crate) const X_BASE: u32 = 96;

        pub(crate) const W_BASE: u32 = 104;

        pub(crate) const Y_BASE: u32 = 112;

        pub(crate) const ROWS: u32 = 120;

        pub(crate) const OUTPUTS: u32 = 128;

        pub(crate) const PANEL: u32 = 136;

        pub(crate) const ROW: u32 = 144;

        pub(crate) const PANEL_ROWS: u32 = 152;

        pub(crate) const INPUT_WS: u32 = 160;

        pub(crate) const WEIGHT_WS: u32 = 168;

        pub(crate) const OUTPUT_WS: u32 = 176;

        pub(crate) const CHUNK: u32 = 184;

        pub(crate) const X_STRIDE: u32 = 192;

        pub(crate) const W_STRIDE: u32 = 200;

        pub(crate) const READ_ONLY: u32 = 208;

        pub(crate) const LEAF: u32 = 216;

        pub(crate) const WINDOW: u32 = 224;

        pub(crate) const ACTIVE: u32 = 232;

        pub(crate) const REGION: u32 = 240;

        pub(crate) const PENDING: u32 = 248;

        pub(crate) const BATCH_ROWS: u32 = 256;

        pub(crate) const DIRECT_W: u32 = 264;

        pub(crate) const PAD: u32 = 272;

        pub(crate) const DENSE_SLOT: u32 = 280;

        pub(crate) const SUB_ROWS: u32 = 288;

        pub(crate) const W_SLOTS: u32 = 320;

        pub(crate) const IN_SLOTS: u32 = 352;

        pub(crate) const OUT_SLOTS: u32 = 480;

        pub(crate) const SCHEDULE: u32 = 608;

        pub(crate) const K_COLUMNS: u32 = 616;

        pub(crate) const PADDED: u32 = 624;

        pub(crate) const INPUT_BYTES: u32 = 632;

        pub(crate) const WEIGHT_BYTES: u32 = 640;

        pub(crate) const DIRECT_ROWS: u32 = 648;

        pub(crate) const STAGE_SLOTS: u32 = 704;

        pub(crate) const PULL_SLOTS: u32 = 736;

        pub(crate) const PREV_ROW: u32 = 680;

        pub(crate) const PREV_BATCH_ROWS: u32 = 688;

        pub(crate) const HAS_PREV: u32 = 696;

        pub(crate) const PULL_USE: u32 = 768;

        /// Split-K state: the stationary body returns through `SPLIT_RETURN`
        /// (zero outside a split), the call's operands and the current
        /// row block.
        pub(crate) const SPLIT_RETURN: u32 = 800;

        pub(crate) const SPLIT_X: u32 = 808;

        pub(crate) const SPLIT_W: u32 = 816;

        pub(crate) const SPLIT_Y: u32 = 824;

        pub(crate) const SPLIT_ROWS: u32 = 832;

        pub(crate) const SPLIT_ROW0: u32 = 840;

        pub(crate) const SPLIT_RB: u32 = 848;

        pub(crate) const SPLIT_RB_MAX: u32 = 856;

        pub(crate) const FOLD_LEFT: u32 = 864;

        pub(crate) const FOLD_OFFSET: u32 = 872;

        /// Nonzero: the stationary body writes Y rows this many bytes apart.
        pub(crate) const Y_PITCH: u32 = 880;

        pub(crate) const FOLD_ROWS: u32 = 888;

        /// The stationary weight transfer that a panel started for a later
        /// panel: its first weight row address (0: none), buffer (0 or
        /// 1) and row bytes.
        pub(crate) const WEIGHT_PENDING: u32 = 896;

        pub(crate) const WEIGHT_SET: u32 = 904;

        pub(crate) const WEIGHT_ROWB: u32 = 912;

        /// Split-K driver: the next part's weight base and stationary block (0
        /// for the last part).
        pub(crate) const PART_NEXT_W: u32 = 920;

        pub(crate) const PART_NEXT_BLOCK: u32 = 928;

        /// Stationary panel words: the next transfer's rows, channels per PE,
        /// row bytes and fragment; this panel's first row, buffer, own
        /// and next flags.
        pub(crate) const NEXT_SRC: u32 = 936;

        pub(crate) const NEXT_N: u32 = 944;

        pub(crate) const NEXT_ROWB: u32 = 952;

        pub(crate) const NEXT_FRAG: u32 = 960;

        pub(crate) const CUR_SRC: u32 = 968;

        pub(crate) const CUR_SET: u32 = 976;

        pub(crate) const PANEL_OWN: u32 = 984;

        pub(crate) const PANEL_NEXT: u32 = 992;

        /// Shared-body frame words: the output kind at entry (0 FP32, 1 BF16),
        /// its element bytes and K.
        pub(crate) const OUT_KIND: u32 = 1000;

        pub(crate) const OUT_ELEMENT: u32 = 1008;

        pub(crate) const OUT_K: u32 = 1016;

        pub(crate) const SCALAR_BYTES: u32 = 1280;

        // Region offsets from the 256-byte aligned base above the scalar words.
        pub(crate) const DESC_W: u64 = 0;

        pub(crate) const DESC_IN: u64 = 1024;

        pub(crate) const DESC_OUT: u64 = 5120;

        pub(crate) const DESC_DENSE: u64 = 9216;

        pub(crate) const DESC_IDLE: u64 = 9472;

        pub(crate) const PACKETS: u64 = 9728;

        /// Slice-0 SRAM spacing of one row's gathered channel values.
        pub(crate) const PACKET_ROW: u64 = 4096;

        /// Bytes per gathered channel value: an 8-byte fragment whose first
        /// bytes hold the committed value.
        pub(crate) const GATHERED: u64 = 8;

        /// One row's gathered values in lead SCM: 128 channels of 8 bytes.
        pub(crate) const GATHERED_ROW: u64 = PANEL_ROWS_PER_PE * GATHERED;

        pub(crate) const DENSE: u64 =
            PACKETS + BATCH as u64 * MAX_PES as u64 * GATHERED_ROW;

        pub(crate) const DENSE_PITCH: u64 = 2048;

        pub(crate) const DESC_STAGE: u64 = DENSE + BATCH as u64 * DENSE_PITCH;

        pub(crate) const DESC_PULL: u64 = DESC_STAGE + MAX_PES as u64 * 256;

        pub(crate) const REGION_BYTES: u32 =
            DESC_PULL as u32 + (MAX_PES as u32) * 256;

        /// Slice-0 SRAM where each fused PE gathers its batch's Commit packets;
        /// one pull per batch then moves the PE's rows to lead SCM in
        /// 256-byte pieces.
        pub(crate) const GATHER_STAGE: u64 = 0x1003_a000;

        /// Slice-0 SRAM rows that each fused PE fills from the batch's input
        /// rows once; the broadcast DMA then replicates them into every
        /// slice.
        pub(crate) const STAGE_BASE: u64 = 0x1003_0000;

        pub(crate) const WIDE_BROADCAST: bool = true;

        pub(crate) const SHARED_INPUT: bool = true;

        /// DMA tag of the input broadcasts; stages and pulls use tag 0.
        pub(crate) const INPUT_TAG: u64 = 1;

        /// DMA tags of the gathers from the two commit output buffers.
        pub(crate) const GATHER_TAGS: [u64; 2] = [2, 3];

        /// SCM buffers of the split-K partial fold above the region: two sets
        /// of one partial block (rows × parts × N FP32) and one folded
        /// block, then two DMA descriptors. The extra kilobyte keeps
        /// the buffers on different data-cache sets.
        pub(crate) const FOLD_IN_BYTES: u64 = 20 * 1024;

        pub(crate) const FOLD_OUT_BYTES: u64 = FOLD_IN_BYTES / 2;

        pub(crate) const FOLD_IN_STRIDE: u64 = FOLD_IN_BYTES + 1024;

        pub(crate) const FOLD_OUT_STRIDE: u64 = FOLD_OUT_BYTES + 1024;

        pub(crate) const FOLD_DESCRIPTORS: u64 =
            2 * FOLD_IN_STRIDE + 2 * FOLD_OUT_STRIDE;

        pub(crate) const FOLD_BYTES: u32 = (FOLD_DESCRIPTORS + 512) as u32;

        pub(crate) const FRAME_BYTES: u32 =
            SCALAR_BYTES + 256 + REGION_BYTES + FOLD_BYTES;

        pub const STACK_BYTES: usize = FRAME_BYTES as usize
            + group_sum::STACK_BYTES
            + crate::compiler::native_copy::STACK_BYTES
            + TUC_YIELD_STACK_BYTES;

        /// Byte offsets inside one K width's resident data block.
        pub(crate) const BLOCK_INPUT: u64 = 0;

        pub(crate) const BLOCK_WEIGHTS: u64 = 256;

        pub(crate) const BLOCK_MAIN: u64 = 512;

        pub(crate) const BLOCK_TRF: u64 = 1856;

        pub(crate) const BLOCK_SCALARS: u64 = 2112;

        /// First 64 bytes of the TRF image with the fetch base at the second
        /// input buffer.
        pub(crate) const BLOCK_TRF_ALT: u64 = 2176;

        /// Main image whose commit writes the second output buffer.
        pub(crate) const BLOCK_MAIN_ALT: u64 = 2240;

        pub(crate) const MAIN_BYTES: usize = 1320;

        pub(crate) const BLOCK_BYTES: usize =
            BLOCK_MAIN_ALT as usize + MAIN_BYTES;

        /// SRAM offset of the second commit output buffer; the first sits at
        /// 0x20000.
        pub(crate) const OUTPUT_ALT: u32 = 0x2_8000;

        /// Slice SRAM areas of the weight-stationary DPE pass that
        /// [`stationary_pass_images`] describes: channel rows, input rows and
        /// Commit output, as offsets within one slice.
        pub(crate) const PASS_CHANNELS: u32 = 0x0_0000;

        pub(crate) const PASS_INPUT: u32 = 0x2_8000;

        pub(crate) const PASS_COMMIT: u32 = 0x2_0000;

        /// Lead PE window of slice 0; slice s sits `PASS_SLICE_STRIDE · s`
        /// further.
        pub(crate) const PASS_SLICE_WINDOW: u64 = SLICE_WINDOW;

        pub(crate) const PASS_SLICE_STRIDE: u64 = 0x40_0000;

        pub(crate) mod cross_slice {
            use crate::compiler::native_matmul::stationary::{
                self, Shape, clear_descriptor, destination_stride, fragment,
                fused, limit, slots, source_stride, tagged_slots,
            };
            use crate::compiler::native_matmul::{
                CacheOperation, OUTPUTS, REGION, ROWS, SCALAR_BYTES,
                SLICE_WINDOW, W_BASE, W_STRIDE, X_BASE, X_STRIDE, Y_BASE,
                cache_lines, globalize, phase_start, phase_stop, preamble,
                publish_span, publish_span_register, region_address, submit,
                submit_posted,
            };

            /// Columns per 256-byte K unit.
            pub(crate) const UNIT: u64 = 128;

            pub(crate) const MAX_BLOCK_ROWS: u64 = 128;

            /// Accumulator entries per slice at most.
            pub(crate) const MAX_ENTRIES: u64 = 8;

            /// Slice SRAM offsets.
            pub(crate) const WEIGHTS: u64 = 0x0_0000;

            pub(crate) const GATHER: u64 = 0x1_0000;

            pub(crate) const COMMIT: u64 = 0x2_0000;

            pub(crate) const INPUT: u64 = 0x2_8000;

            pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

            // Frame words in the resident schedule's scalar area (exclusive per
            // call).
            pub(crate) const ROW0: u32 = 256;

            pub(crate) const BLOCK_ROWS: u32 = 264;

            pub(crate) const PANEL_BASE: u32 = 272;

            pub(crate) const PE_CHANNELS: u32 = 280;

            pub(crate) const GATHER_ROW: u32 = 288;

            pub(crate) const Y_ROW: u32 = 296;

            pub(crate) const FRAG_X: u32 = 304;

            pub(crate) const FRAG_W: u32 = 312;

            pub(crate) const ROW_GROUPS: u32 = 320;

            pub(crate) const MAIN_COPY: u32 = 328;

            pub(crate) const FINAL_A: u32 = 336;

            pub(crate) const FINAL_D: u32 = 344;

            pub(crate) const FINAL_SPLIT: u32 = 352;

            pub(crate) const PANEL_GROUPS: u32 = 360;

            /// Source step of one weight channel group: channels · W_STRIDE.
            pub(crate) const W_GROUP_STEP: u32 = 368;

            /// Address of the zero fragment.
            pub(crate) const ZERO_ADDRESS: u32 = 376;

            /// Channels per slice (8E) and the gathered piece of one slice row.
            pub(crate) const SLICE_CHANNELS: u32 = 640;

            pub(crate) const PIECE: u32 = 648;

            pub(crate) const SL_IN_A: u32 = 384;

            pub(crate) const SL_IN_B: u32 = 416;

            pub(crate) const SL_W_A: u32 = 448;

            pub(crate) const SL_W_B: u32 = 480;

            pub(crate) const SL_W_Z: u32 = 512;

            pub(crate) const SL_GATHER: u32 = 544;

            pub(crate) const SL_FIN_A: u32 = 576;

            pub(crate) const SL_FIN_B: u32 = 608;

            pub(crate) const SL_IN_Z: u32 = 672;

            /// Weight slot tables of the second SRAM weight buffer.
            pub(crate) const SL_W2_A: u32 = 704;

            pub(crate) const SL_W2_B: u32 = 736;

            pub(crate) const SL_W2_Z: u32 = 768;

            /// Weight buffer of the current panel (0 or 1) and the next panel
            /// of the block: its first channel, channels per PE and
            /// channel groups.
            pub(crate) const CUR_SET: u32 = 800;

            pub(crate) const NEXT_BASE: u32 = 808;

            pub(crate) const NEXT_CHANNELS: u32 = 816;

            pub(crate) const NEXT_GROUPS: u32 = 824;

            /// The chosen entry count's Main and TRF images in the block.
            pub(crate) const IMAGES: u32 = 832;

            /// Nonzero when the block's first batch already started the next
            /// panel's weights; the panel batch's own flag for
            /// posting the next weights.
            pub(crate) const NEXT_POSTED: u32 = 840;

            pub(crate) const POST_NEXT: u32 = 848;

            // Region offsets: one 256-byte descriptor per fused PE and kind.
            pub(crate) const R_IN_A: u64 = 0x0000;

            pub(crate) const R_IN_B: u64 = 0x0400;

            pub(crate) const R_W_A: u64 = 0x0800;

            pub(crate) const R_W_B: u64 = 0x0c00;

            pub(crate) const R_W_Z: u64 = 0x1000;

            pub(crate) const R_GATHER: u64 = 0x1400;

            pub(crate) const R_FIN_A: u64 = 0x1800;

            pub(crate) const R_FIN_B: u64 = 0x1c00;

            pub(crate) const R_IN_Z: u64 = 0x2000;

            pub(crate) const R_MAIN: u64 = 0x2400;

            pub(crate) const R_ZERO: u64 = 0x2a00;

            /// Weight descriptors of the second SRAM weight buffer: R_W_A,
            /// R_W_B and R_W_Z each `R_W2_A - R_W_A` bytes further.
            pub(crate) const R_W2_A: u64 = 0x2c00;

            /// SRAM weight buffers: panels alternate; the next panel's weights
            /// load while the current panel computes.
            pub(crate) const WEIGHTS_B: u64 = 0x0_8000;

            /// Weight transfers carry tags 3..5 (buffer A) and 6..8 (buffer B):
            /// they stay outstanding across batch boundaries while
            /// tags 0..2 serve the input and the batch's own
            /// transfers.
            pub(crate) const WEIGHT_TAG: u64 = 3;

            pub(crate) const MAIN_BYTES: u64 = 1320;

            /// Block data: per entry count a Main image and the TRF images of
            /// the two SRAM weight buffers.
            pub(crate) const B_MAIN_STEP: u64 = 2048;

            pub(crate) const B_TRF: u64 = 1536;

            pub(crate) const B_TRF_B: u64 = 1792;

            /// Main image patch offsets for the padded block row count.
            pub(crate) const FETCH_ROWS: u32 = 0x26;

            pub(crate) const FETCH_FLITS: u32 = 0x50;

            pub(crate) const ITER_ROWS: u32 = 0xa6;

            pub(crate) const COMMIT_ROWS: u32 = 0x112;

            pub(crate) const ROUTE_ROWS: u32 = 0x16c;

            /// Layout `stationary_forms` bit that runs wide K as split-K parts
            /// with the core fold in place of this form.
            pub(crate) const FOLD: u8 = 16;

            /// Layout `stationary_forms` variant (bits 5..7) under which K
            /// groups also take widths of 256..1024 columns.
            pub(crate) const NARROW: u8 = 7;

            /// Columns of one 32-byte DPE flit.
            pub(crate) const FLIT_COLUMNS: u64 = 16;

            /// Short chunk columns below which the rest of a K lands in one
            /// slice ([`Chunks::of_tail`]).
            pub(crate) const TAIL_COLUMNS: u64 = 64;

            /// Frame words of the weight descriptor routine: the buffer set's
            /// SRAM offset, region table offset, slot word offset
            /// and DMA tag bits, then the panel's first channel,
            /// channels per PE and channel groups.
            pub(crate) const WD_BUFFER: u32 = 936;

            pub(crate) const WD_TABLE: u32 = 944;

            pub(crate) const WD_SLOTS: u32 = 952;

            pub(crate) const WD_TAG: u32 = 960;

            pub(crate) const WD_BASE: u32 = 968;

            pub(crate) const WD_CHANNELS: u32 = 976;

            pub(crate) const WD_GROUPS: u32 = 984;

            /// Buffer B's offsets from buffer A: SRAM, descriptor tables and
            /// slot words.
            pub(crate) const SET_BUFFER: u64 = WEIGHTS_B - WEIGHTS;

            pub(crate) const SET_TABLE: u64 = R_W2_A - R_W_A;

            pub(crate) const SET_SLOTS: u64 = (SL_W2_A - SL_W_A) as u64;
        }

        pub(crate) mod device {

            pub(crate) const GROUPS: [u16; 5] = [16, 4, 64, 8, 1];
        }

        pub(crate) mod forms {

            pub(crate) const STATIONARY_MAX_K: u64 = super::stationary::MAX_K;
        }

        pub(crate) mod group_sum {

            pub(crate) const STACK_BYTES: usize = 112;
        }

        pub(crate) mod row_copies {
            use crate::compiler::native_matmul::stationary::{
                B_MAIN, B_SCALARS, B_TRF, clear_descriptor, destination_stride,
                fragment, fused, limit, run_fragment, slots, source_stride,
                tagged_slots,
            };

            /// Slice SRAM offsets of the stationary block's images.
            pub(crate) const WEIGHTS: u64 = 0x0_0000;

            pub(crate) const GATHER: u64 = 0x1_0000;

            pub(crate) const COMMIT: u64 = 0x2_0000;

            pub(crate) const INPUT: u64 = 0x2_8000;

            pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

            /// Copies run when each PE's channels fill at most this many
            /// slices.
            pub(crate) const MAX_SLICES: u64 = 32;

            // Frame words in the resident schedule's scalar area (exclusive per
            // call).
            pub(crate) const ROW0: u32 = 256;

            pub(crate) const PASS_ROWS: u32 = 264;

            pub(crate) const COPY_ROWS: u32 = 272;

            pub(crate) const FULL_COPIES: u32 = 280;

            pub(crate) const TAIL_ROWS: u32 = 288;

            pub(crate) const SLICES: u32 = 296;

            pub(crate) const COPIES: u32 = 304;

            pub(crate) const PE_CHANNELS: u32 = 312;

            pub(crate) const ROW_BYTES: u32 = 320;

            pub(crate) const MAIN_COPY: u32 = 328;

            pub(crate) const FRAG_X: u32 = 336;

            pub(crate) const FRAG_W: u32 = 344;

            pub(crate) const Y_ROW: u32 = 352;

            pub(crate) const PIECE: u32 = 360;

            pub(crate) const GATHER_ROW: u32 = 368;

            pub(crate) const BLOCK: u32 = 376;

            pub(crate) const SL_WEIGHT: u32 = 384;

            pub(crate) const SL_IN: u32 = 416;

            pub(crate) const SL_IN_TAIL: u32 = 448;

            pub(crate) const SL_GATHER: u32 = 480;

            pub(crate) const SL_OUT: u32 = 512;

            pub(crate) const SL_OUT_TAIL: u32 = 544;

            pub(crate) const COPY_STRIDE: u32 = 576;

            pub(crate) const MAX_COPY_ROWS: u32 = 584;

            pub(crate) const ELEMENT: u32 = 592;

            /// 1 when the PEs split the rows (every PE holds all channels), 0
            /// when they split the channels.
            pub(crate) const PE_ROWS: u32 = 600;

            /// Per fused PE: its full copies of the pass and whether it holds
            /// the short last copy.
            pub(crate) const PE_FULL: u32 = 608;

            pub(crate) const PE_TAIL: u32 = 664;

            /// Per-PE steps: first row (rows split), weight row bytes and Y
            /// bytes (channels split).
            pub(crate) const ROW_STEP: u32 = 696;

            pub(crate) const W_PE_STEP: u32 = 704;

            pub(crate) const Y_PE_STEP: u32 = 712;

            // Region offsets: one 256-byte descriptor per fused PE and kind.
            pub(crate) const R_WEIGHT: u64 = 0x0000;

            pub(crate) const R_IN: u64 = 0x0400;

            pub(crate) const R_IN_TAIL: u64 = 0x0800;

            pub(crate) const R_GATHER: u64 = 0x0c00;

            pub(crate) const R_OUT: u64 = 0x1000;

            pub(crate) const R_OUT_TAIL: u64 = 0x1400;

            pub(crate) const R_MAIN: u64 = 0x1800;

            /// Main image patch offsets for the copy row count.
            pub(crate) const FETCH_ROWS: u32 = 0x26;

            pub(crate) const FETCH_FLITS: u32 = 0x50;

            pub(crate) const ITER_ROWS: u32 = 0xa6;

            pub(crate) const COMMIT_ROWS: u32 = 0x112;
        }

        pub(crate) mod schedule {
            use crate::compiler::lower::rngd::rows::{
                self, Address, Base, BlockId, Cell,
            };

            /// Byte distance between two slices' SRAM.
            pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

            /// Commands and operand cells of one ring batch: two batches fill
            /// the ring and its cells, so the core writes batch k+1
            /// while batch k runs.
            pub const BATCH_COMMANDS: usize = 31;

            pub const BATCH_CELLS: usize = 32;

            /// Zero bytes one zero-fill fragment reads at most.
            pub(crate) const ZERO_BYTES: u64 = 8192;

            /// Rows of one stationary or K-group row block.
            pub(crate) const MAX_BLOCK_ROWS: u64 = 128;

            pub(crate) const MAIN_BYTES: usize = 1320;

            /// Slice SRAM of the epilogue: the step's FP32 run, its staging
            /// (BF16 runs, scalar patterns) and the two result
            /// areas, 32 KiB each, past the input rows
            /// ([`EPILOGUE_INPUT_END`]).
            pub(crate) const EPILOGUE_RUN: u64 = 0x6_0000;

            /// Weight ring of the K-group walk: slots of one TRF panel per
            /// slice, the two weight buffers and the slots from
            /// [`RING_HIGH`] up to the input end; slot `s` carries
            /// DMA tag [`RING_TAG`] + s (its short chunks the tags past
            /// the slots).
            pub(crate) const RING_SLOT: u64 = 0x8000;

            pub(crate) const RING_HIGH: u64 = 0x3_0000;

            pub(crate) const RING_TAG: u64 = 13;

            pub(crate) const EPILOGUE_STAGE: u64 = 0x6_8000;

            pub(crate) const EPILOGUE_SUMS: [u64; 2] = [0x7_0000, 0x7_8000];

            /// Input rows of a product with an epilogue end here.
            pub(crate) const EPILOGUE_INPUT_END: u64 = 0x6_0000;

            /// FP32 bits of a key outside the visible range: -2^120, far below
            /// every score (its probability is +0) and finite when
            /// two of them add.
            pub const MASKED: u32 = 0xfb80_0000;

            /// Whether [`stationary`] takes `product`'s shape.
            /// Accumulator entries of the stationary walk over K up to
            /// [`WIDE_ENTRY_COLUMNS`] for products of [`WIDE_ENTRY_ROWS`] rows
            /// or more.
            pub(crate) const WIDE_ENTRIES: u64 = 8;

            /// Rows per fused PE from which the stationary and K-group walks
            /// part the rows over the PEs.
            pub(crate) const ROW_SPLIT_ROWS: u64 = 64;

            pub(crate) const WIDE_ENTRY_COLUMNS: u64 = 256;

            pub(crate) const WIDE_ENTRY_ROWS: u64 = 64;

            /// Slice SRAM of the conversion pass: source rows from 0, BF16 rows
            /// from [`NARROW_TARGET`].
            pub(crate) const NARROW_TARGET: u64 = 0x5_0000;

            /// Slice SRAM of the combining passes, 4 KiB apart: the slot's row
            /// chunk, its bias (and BF16 staging), its weight
            /// pattern, two step areas, two running sums and the
            /// rounded output.
            pub(crate) const COMBINE_ROW: u64 = 0x0;

            pub(crate) const COMBINE_BIAS: u64 = 0x1000;

            pub(crate) const COMBINE_STAGE: u64 = 0x2000;

            pub(crate) const COMBINE_WEIGHT: u64 = 0x3000;

            pub(crate) const COMBINE_STEPS: [u64; 2] = [0x4000, 0x5000];

            pub(crate) const COMBINE_SUMS: [u64; 2] = [0x6000, 0x7000];

            pub(crate) const COMBINE_OUT: u64 = 0x8000;

            /// Cell kinds of the ring table: the value, plus the data block,
            /// plus the data block through the lead PE window, plus
            /// the linear base.
            pub(crate) const KIND_VALUE: u64 = 0;

            pub(crate) const KIND_LOCAL: u64 = 1;

            pub(crate) const KIND_GLOBAL: u64 = 2;

            pub(crate) const KIND_LINEAR: u64 = 3;

            /// Polls of one ring wait (about 3 s).
            pub(crate) const POLL_LIMIT: u64 = 0x10_0000;

            /// Status of an expired ring wait.
            pub const TIMEOUT_STATUS: u64 = 37;

            pub(crate) const FRAME_BYTES: u32 = 128;

            /// Frame words: the four cell bases (0, data, data through the
            /// window, the linear base).
            pub(crate) const BASES: u32 = 96;
        }

        pub(crate) mod select {

            pub(crate) const FLOAT_BITS: u8 = 1;

            pub(crate) const HIGH_HALF: u8 = 2;

            pub(crate) const EVEN_BIT: u8 = 4;

            pub(crate) const ROUND_OFFSET: u8 = 8;

            pub(crate) const ROUNDED: u8 = 16;

            pub(crate) const PARAMETERS: usize = 8;
        }

        pub(crate) mod stationary {

            use crate::compiler::isa::{
                Condition, Label, MainSfrImage, RngdAssembler, TucCommand,
                TucOperand, Width,
            };
            pub(crate) use crate::consts::compiler::isa::{DC_CVAC, DC_IVAC};

            /// Layout `stationary_forms` bit of the split-K FP32 schedule.
            pub(crate) const SPLIT: u8 = 8;

            /// Slice SRAM offsets: weight panel, commit packets, resident input
            /// rows.
            pub(crate) const WEIGHTS: u32 = 0x0_0000;

            /// Second weight buffer: panels alternate between WEIGHTS and
            /// WEIGHTS_B.
            pub(crate) const WEIGHTS_B: u32 = 0x0_8000;

            pub(crate) const GATHER: u32 = 0x1_0000;

            pub(crate) const COMMIT: u32 = 0x2_0000;

            pub(crate) const INPUT: u32 = 0x2_8000;

            pub(crate) const SRAM_END: u64 = 0x8_0000;

            pub(crate) const SLICE_STRIDE: i32 = 0x40_0000;

            pub(crate) const MAX_BLOCK_ROWS: u64 = 128;

            /// Widest K of the wide forms: the slice TRF serves 32 KiB of
            /// channel rows (16 channels × 64 flits); wider K reads
            /// wrong rows on hardware.
            pub(crate) const MAX_K: u64 = 1024;

            // Frame words (the resident schedule's scalar area; the two
            // schedules are exclusive within one call).
            pub(crate) const ROW0: u32 = 256;

            pub(crate) const BLOCK_ROWS: u32 = 264;

            pub(crate) const PANEL_BASE: u32 = 272;

            /// Four per-PE channel counts, clear of the scalar words that
            /// follow.
            pub(crate) const PE_OUTPUTS: u32 = 384;

            pub(crate) const Y_ROW: u32 = 288;

            pub(crate) const ROW_BYTES: u32 = 296;

            pub(crate) const FRAG_X: u32 = 304;

            pub(crate) const FRAG_W: u32 = 312;

            pub(crate) const MAX_ROWS: u32 = 320;

            pub(crate) const BLOCK: u32 = 328;

            pub(crate) const CHANNELS: u32 = 336;

            pub(crate) const SL_STAGE: u32 = 352;

            pub(crate) const SL_WEIGHT: u32 = 416;

            pub(crate) const SL_OUT: u32 = 448;

            pub(crate) const MAIN_COPY: u32 = 480;

            pub(crate) const ELEMENT: u32 = 488;

            pub(crate) const PE_BASE: u32 = 496;

            pub(crate) const GATHER_ROW: u32 = 504;

            pub(crate) const SL_FINAL: u32 = 512;

            pub(crate) const SL_FINAL_HIGH: u32 = 544;

            /// Slot table of the next panel's weight DMA (the own panel's table
            /// is SL_WEIGHT).
            pub(crate) const SL_NEXT: u32 = 576;

            /// Channels per PE of the current panel: the first channel of PE p
            /// is `PANEL_BASE + p·PANEL_N`; PE_OUTPUTS holds each
            /// PE's own count.
            pub(crate) const PANEL_N: u32 = 280;

            /// Per-PE channel counts of the next panel's weights.
            pub(crate) const NEXT_COUNTS: u32 = 608;

            /// Row parts of a block's input: the first panel's DPE runs part i
            /// once its rows land while the later parts stream in.
            pub(crate) const PARTS: usize = 4;

            /// Blocks of fewer rows load whole.
            pub(crate) const PART_MIN_ROWS: u16 = 16;

            /// Frame words past the shared scalar words: 1 when the block loads
            /// in parts; per part the fetch and commit bases; the
            /// LOADSFR operands of the part and last-part Main
            /// copies; per part the PEs' DMA slots.
            pub(crate) const PARTED: u32 = 1024;

            pub(crate) const PART_FETCH: u32 = 1032;

            pub(crate) const PART_COMMIT: u32 = 1064;

            pub(crate) const MAIN_PART_OP: u32 = 1096;

            pub(crate) const MAIN_LAST_OP: u32 = 1104;

            pub(crate) const SL_PART: u32 = 1112;

            /// The call's input group G and the row bytes each slice holds (2K
            /// / G).
            pub(crate) const GROUP: u32 = 1248;

            pub(crate) const ROW_CHUNK: u32 = 1256;

            /// 1 while a panel's Y rows are in flight: the next panel's DPE
            /// step waits for them (tag FINAL_TAG) before its
            /// Commit rewrites the packets.
            pub(crate) const FINAL_PENDING: u32 = 1240;

            /// DMA tags of a panel's gather, its rows past 64 and its Y rows,
            /// posted in that order: a PE's transfers complete in
            /// posting order, so the wait for the Y rows covers the
            /// other two.
            pub(crate) const GATHER_TAG: u16 = 3;

            pub(crate) const HIGH_TAG: u16 = 6;

            pub(crate) const FINAL_TAG: u16 = 5;

            /// The third panel descriptor block: a panel's block returns two
            /// panels later, once the waits for the panel's
            /// transfers retired.
            pub(crate) const P_THIRD: u64 = 0x6000;

            // Region offsets.
            pub(crate) const D_STAGE: u64 = 0x0000;

            pub(crate) const D_STAGE_END: u64 = 0x0400;

            /// Weight descriptors of buffer B; buffer A's sit at D_WEIGHT.
            pub(crate) const D_WEIGHT_B: u64 = 0x0400;

            pub(crate) const D_WEIGHT: u64 = 0x0800;

            pub(crate) const D_OUT: u64 = 0x0c00;

            /// Panel tables in two parity blocks: a panel's batch reads the
            /// block its parity names while the core writes the
            /// next panel's into the other. Each block holds the
            /// gather, final and own-weight descriptors.
            pub(crate) const P_BASE: u64 = 0x2000;

            pub(crate) const P_STRIDE: u64 = 0x1000;

            pub(crate) const P_OUT: u64 = 0x000;

            pub(crate) const P_FINAL: u64 = 0x400;

            pub(crate) const P_FINAL_HIGH: u64 = 0x800;

            pub(crate) const P_OWN: u64 = 0xc00;

            /// Frame word: the region offset of the current panel's parity
            /// block.
            pub(crate) const PARITY: u32 = 344;

            pub(crate) const D_MAIN: u64 = 0x1000;

            /// Part input descriptors (one 1 KiB set per part) and the part and
            /// last-part Main copies.
            pub(crate) const D_PART: u64 = 0x4000;

            pub(crate) const D_MAIN_PART: u64 = 0x5000;

            pub(crate) const D_MAIN_LAST: u64 = 0x5600;

            // Data block offsets.
            pub(crate) const B_MAIN: u64 = 0;

            pub(crate) const B_TRF: u64 = 1536;

            /// Block scalars: row bytes, flits per input row, block rows,
            /// channels per slice, its log2 and the paired-buffer
            /// flag, 8 bytes each.
            pub(crate) const B_SCALARS: u64 = 1792;

            /// TRF image over WEIGHTS_B.
            pub(crate) const B_TRF_ALT: u64 = 2048;

            pub(crate) const B_BYTES: usize = 2304;

            /// Scalar 5: 1 when a panel's weights fit one buffer of the pair.
            pub(crate) const B_PAIRED: u32 = B_SCALARS as u32 + 40;

            /// Scalars 6..8: the input group G, its fetch network geometry and
            /// words per packet ([`input_group`]).
            pub(crate) const B_GROUP: u32 = B_SCALARS as u32 + 48;

            pub(crate) const B_NETWORK: u32 = B_SCALARS as u32 + 56;

            pub(crate) const B_WORDS: u32 = B_SCALARS as u32 + 64;

            pub(crate) const MAIN_BYTES: u64 = 1320;

            /// Main image patch offsets for the block row count.
            pub(crate) const FETCH_ROWS: u32 = 0x26;

            pub(crate) const FETCH_FLITS: u32 = 0x50;

            pub(crate) const ITER_ROWS: u32 = 0xa6;

            pub(crate) const COMMIT_ROWS: u32 = 0x112;

            /// Largest input group: G consecutive slices hold one copy of a row
            /// block.
            pub(crate) const MAX_GROUP: u64 = 8;

            /// Smallest row chunk of a group member, in bytes.
            pub(crate) const MIN_CHUNK: u64 = 128;

            pub(crate) const NETWORK_WORDS: u64 = 4;

            /// Region offset of the block that [`runtime_block`] builds: clear
            /// of the stationary and row-copy tables below 0x4000.
            pub(crate) const RUNTIME_BLOCK: u64 = 0x8000;

            /// Width of the template blocks that [`runtime_block`] rewrites.
            pub(crate) const TEMPLATE_K: u64 = MAX_K;

            /// Largest DMA fragment: a longer run moves only its first part.
            pub(crate) const MAX_FRAGMENT: u64 = 8192;
        }

        pub(crate) mod streamed {
            use crate::compiler::native_matmul::stationary::{
                clear_descriptor, destination_stride, fragment, limit,
                run_fragment, source_stride,
            };
            use crate::compiler::native_matmul::{
                CacheOperation, FOLD_BYTES, OUT_ELEMENT, OUT_K, OUT_KIND,
                OUTPUTS, REGION, REGION_BYTES, ROWS, SCALAR_BYTES,
                SLICE_WINDOW, W_BASE, W_STRIDE, WINDOW, X_BASE, Y_BASE,
                cache_lines, globalize, phase_start, phase_stop,
                publish_span_register, region_address,
            };

            /// Slice SRAM: the input row, the committed sums and the weight
            /// rows.
            pub(crate) const INPUT: u64 = 0x0_0000;

            pub(crate) const COMMIT: u64 = 0x0_4000;

            pub(crate) const WEIGHTS: u64 = 0x0_8000;

            pub(crate) const SRAM_END: u64 = 0x8_0000;

            pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

            /// Widest K: one input row in the TRF.
            pub(crate) const MAX_K: u64 = 8192;

            /// Rows per slice: their sums (eight bytes each, an odd last row's
            /// pair partner included) stay below the weight rows
            /// and form one gather fragment of at most 8 KiB.
            pub(crate) const MAX_SLICE_ROWS: u16 = 1022;

            /// Weight chunks of one call; each carries its own DMA tag.
            pub(crate) const MAX_CHUNKS: u64 = 8;

            /// Rows of one chunk: its EXECs fit one batch table.
            pub(crate) const MAX_CHUNK_ROWS: u16 = 24;

            /// Tensor DMA bytes per ns of one PE; one EXEC of two rows takes
            /// `EXEC_NS + EXEC_PS_PER_K · K / 1000` ns.
            pub(crate) const DMA_BYTES_PER_NS: u64 = 102;

            pub(crate) const EXEC_NS: u64 = 250;

            pub(crate) const EXEC_PS_PER_K: u64 = 206;

            /// SCM past the descriptor region: the gathered sums (eight bytes
            /// per channel), then the packed copy of an HBM Y.
            pub(crate) const RING_BASE: u64 =
                (REGION_BYTES as u64).next_multiple_of(256);

            pub(crate) const RING_BYTES: u64 = FOLD_BYTES as u64 - 256;

            /// Batch table limits: command words and operand cells of one
            /// batch.
            pub(crate) const BATCH_WORDS: u16 = 60;

            pub(crate) const BATCH_CELLS: u16 = 60;

            // Region offsets: 256-byte descriptors, four per set (one per fused
            // PE).
            pub(crate) const D_IN: u64 = 0x0000;

            /// Weight chunk c: set c from D_W.
            pub(crate) const D_W: u64 = 0x0400;

            pub(crate) const D_G: u64 = 0x2400;

            pub(crate) const D_Y: u64 = 0x2800;

            /// The batch table: operand cells, then command words.
            pub(crate) const T_CELLS: u64 = 0x2c00;

            pub(crate) const T_WORDS: u64 = 0x2e00;

            // Frame words in the schedule-exclusive scalar area.
            /// Text address where a call outside this form continues.
            pub(crate) const FALLBACK: u32 = 256;

            pub(crate) const BLOCK: u32 = 264;

            pub(crate) const PE_ROWS: u32 = 272;

            pub(crate) const SLICES: u32 = 280;

            pub(crate) const SLICE_ROWS: u32 = 288;

            pub(crate) const CHUNK_ROWS: u32 = 296;

            pub(crate) const CHUNKS: u32 = 304;

            pub(crate) const ROW_BYTES: u32 = 312;

            pub(crate) const FRAG_X: u32 = 320;

            pub(crate) const FRAG_W: u32 = 328;

            pub(crate) const STAGE: u32 = 336;

            /// Packed rows: Y in lead SCM, or the SCM copy of an HBM Y.
            pub(crate) const TARGET: u32 = 352;

            pub(crate) const Y_HBM: u32 = 360;

            /// The next chunk whose EXECs a batch takes.
            pub(crate) const ITER: u32 = 368;

            pub(crate) const FRAG_Y: u32 = 408;

            // Block data of one K width: FP32 and BF16 Main images, the TRF
            // image and the least slice count.
            pub(crate) const B_MAIN: u64 = 0;

            pub(crate) const B_MAIN_BF16: u64 = 1536;

            pub(crate) const B_TRF: u64 = 3072;

            pub(crate) const B_SCALARS: u64 = 3328;

            pub(crate) const B_BYTES: usize = 3584;

            /// DMA tags: the input row, weight chunk c at `TAG_W + c`, the
            /// gather and the packed rows.
            pub(crate) const TAG_IN: u64 = 0;

            pub(crate) const TAG_W: u64 = 1;

            pub(crate) const TAG_G: u64 = 13;

            pub(crate) const TAG_Y: u64 = 14;

            pub(crate) const EMPTY_SLOT: u64 = 0xffff_ffff;
        }
    }

    pub(crate) mod native_matrix {

        /// Callee-saved registers and tile locals shared with native stack
        /// planning.
        pub(crate) const FRAME_BYTES: usize = 224;

        pub const STACK_BYTES: usize = FRAME_BYTES + native_binary::STACK_BYTES;

        pub(crate) const BIAS_VALUES_BYTES: u64 = 128 * 4;

        pub(crate) const BIAS_WORKSPACE_BYTES: u64 =
            2 * BIAS_VALUES_BYTES + native_binary::WORKSPACE_BYTES;
    }

    pub(crate) mod native_moe {

        /// Phases of a phased mixture body.
        /// With the fused expert GEMV, `expert matrix` holds its calls.
        pub const PHASE_NAMES: [&str;
            crate::compiler::descriptor::LEAF_PHASES as usize] = [
            "output projection",
            "output exchange",
            "residual norm",
            "router matrix",
            "route",
            "gather",
            "dequantize",
            "expert matrix",
            "swiglu",
            "stash",
            "stash exchange",
            "combine",
            "setup",
        ];

        /// PE runtime slot of `peer_dma(source, destination, bytes)`, which
        /// answers a request identity, and of `yield_task(code, 0, 0)`,
        /// which with code `0x300 | identity` returns once that request
        /// completes. The supplied GPT
        /// mid image (`mid_tokenwise_moe_tw4` PE text `0x1aa40..0x1aa64`)
        /// issues the same yield and proceeds at its return.
        pub(crate) const PEER_DMA_SLOT: u32 = 0x4f90;

        pub(crate) const YIELD_SLOT: u32 = 0x4fc0;

        pub(crate) const CALLBACK_PAGE: u64 = 0xfb000;

        /// PE address of local HBM and of the peer windows: chip `v` of `n`
        /// chips appears at `(REMOTE_WINDOWS + n + v·((16 − n)/n)) <<
        /// 32`, plus the 32-bit task offset of a shared block.
        pub(crate) const LOCAL_HBM: u64 = 0xc0_0000_0000;

        pub(crate) const REMOTE_WINDOWS: u64 = 0x80;

        pub(crate) const WINDOW_SLOTS: u64 = 16;

        /// Flag polls before a missing peer token reports a stall.
        pub(crate) const FLAG_POLLS: u64 = 1 << 26;

        pub(crate) const F_TOKENS: usize = 0;

        pub(crate) const F_HIDDEN: usize = 1;

        pub(crate) const F_INTERMEDIATE: usize = 2;

        pub(crate) const F_QUERY_HEADS: usize = 3;

        pub(crate) const F_HEAD_WIDTH: usize = 5;

        pub(crate) const F_EXPERTS: usize = 6;

        pub(crate) const F_ACTIVE: usize = 7;

        pub(crate) const F_EPSILON: usize = 8;

        pub(crate) const F_ALPHA: usize = 9;

        pub(crate) const F_LIMIT: usize = 10;

        pub(crate) const F_PITCH: usize = 11;

        /// FP32 fields of the record; the others are 64-bit integers.
        pub(crate) const FLOAT_FIELDS: [usize; 3] =
            [F_EPSILON, F_ALPHA, F_LIMIT];

        /// Rows of one SCM stage group.
        pub(crate) const GROUP: u64 = 2;

        pub(crate) const EMPTY_SLOT: u64 = 0xffff_ffff;

        /// Most active experts a token takes in one body.
        pub(crate) const MAX_ACTIVE: u64 = 8;

        // Frame: X19..X30 at 0, q8..q15 at 96, then the locals.
        pub(crate) const QSAVE: u32 = 96;

        pub(crate) const L_WORDS: u32 = 224;

        pub(crate) const L_OUTPUT: u32 = 232;

        pub(crate) const L_SHAPE: u32 = 240;

        pub(crate) const L_T: u32 = 248;

        pub(crate) const L_EPS: u32 = 256;

        pub(crate) const L_ALPHA: u32 = 264;

        pub(crate) const L_LIMIT: u32 = 272;

        pub(crate) const L_PITCH: u32 = 280;

        pub(crate) const L_T0: u32 = 288;

        pub(crate) const L_TB: u32 = 296;

        pub(crate) const L_E: u32 = 304;

        pub(crate) const L_COUNT: u32 = 312;

        pub(crate) const L_FIRST: u32 = 320;

        pub(crate) const L_J: u32 = 328;

        /// First and end expert of this chip.
        pub(crate) const L_LO: u32 = 336;

        pub(crate) const L_ARENA: u32 = 344;

        pub(crate) const L_TOKEN: u32 = 352;

        pub(crate) const L_STATUS: u32 = 360;

        pub(crate) const L_HI: u32 = 368;

        /// Token of the current exchange.
        pub(crate) const L_EXCHANGE: u32 = 376;

        /// Guest offsets of the sixteen mixture operands (words 0..15).
        pub(crate) const PORTS: u32 = 384;

        /// Register file of the embedded matrix body: X, W, Y, M, N, K.
        pub(crate) const RF: u32 = 512;

        /// Register file of the embedded dequantization.
        pub(crate) const DQ: u32 = 560;

        /// CNTVCT of the last phase mark of a phased body.
        pub(crate) const L_PHASE: u32 = 616;

        /// Register file of the embedded fused expert GEMV.
        pub(crate) const GV: u32 = 624;

        /// FP32 square sums of one norm group's rows.
        pub(crate) const L_SUMS: u32 = 704;

        /// Two-cluster plans: experts with rows seen so far, this call's count,
        /// and whether the lead posted.
        pub(crate) const L_RANK: u32 = 720;

        pub(crate) const L_CALL: u32 = 728;

        pub(crate) const L_POSTED: u32 = 736;

        /// Request identities of one exchange round, a word per peer chip.
        pub(crate) const L_REQUESTS: u32 = 752;

        pub(crate) const LOCALS: u32 = 816;

        /// Rows of one RMSNorm group: the lanes of
        /// [`crate::compiler::native_gpt_rows::column_square_sums`].
        pub(crate) const NORM_ROWS: u64 = 4;

        /// Score rows of one router batch.
        pub(crate) const ROUTE_ROWS: u64 = 32;

        /// Mailbox of a two-cluster mixture in linear memory: the lead's and
        /// the worker's call counts (each side counts its own calls),
        /// the lead's post `count << 8 | state` (1 experts posted, 2
        /// the lead runs every expert), the worker's done `count << 8 |
        /// 1`, the published frame locals [`STATE_FIRST`]..
        /// [`STATE_END`], then the published arena span.
        pub(crate) const MB_LEAD: u64 = 0;

        pub(crate) const MB_WORKER: u64 = 64;

        pub(crate) const MB_GO: u64 = 128;

        pub(crate) const MB_DONE: u64 = 192;

        pub(crate) const MB_FRAME: u64 = 256;

        pub(crate) const STATE_FIRST: u32 = L_WORDS;

        pub(crate) const STATE_END: u32 = PORTS + 128;

        pub(crate) const MAILBOX_STATE: u64 = 1024;

        pub(crate) const GO_EXPERTS: u64 = 1;

        pub(crate) const GO_SOLO: u64 = 2;

        /// Mailbox polls before a missing post or done reports a stall.
        pub(crate) const MAILBOX_POLLS: u64 = 1 << 18;

        // Vector registers: v17 splat 0x7fff, v30 splat 0x10000, v31 splat
        // 0xffff0000, v19..v25 the exponential constants (v25 = 1.0), v8 limit,
        // v9 −limit, v10 −alpha, v11 the route weight, v12 the inverse RMS.
        pub(crate) const MASK: u8 = 31;

        pub(crate) const LIMIT: u8 = 8;

        pub(crate) const NEG_LIMIT: u8 = 9;

        pub(crate) const NEG_ALPHA: u8 = 10;

        pub(crate) const WEIGHT: u8 = 11;

        pub(crate) const INVERSE: u8 = 12;

        pub(crate) const ONE: u8 = 25;

        /// The vector register of [`route`] that holds the exponent mask.
        pub(crate) const ROUTE_EXPONENT: u8 = 13;

        /// The vector register of [`route`] that holds the sign mask.
        pub(crate) const ROUTE_SIGN: u8 = 14;

        /// The vector register of [`route`] that holds the non-finite flag.
        pub(crate) const ROUTE_NONFINITE: u8 = 15;

        /// The first word value [`reader_layout`] hands the reader record.
        pub(crate) const READER_FIRST: u64 = 20;
    }

    pub(crate) mod native_mxfp4 {

        /// Values one MXFP4 block carries.
        pub const BLOCK: u64 = 32;

        /// FP32 entries of the source table: 256 exponents × 16 codes.
        pub const TABLE_ENTRIES: usize = 256 * 16;

        pub(crate) const SLICES: u64 = 64;

        pub(crate) const MAX_PES: usize = 4;

        pub(crate) const SLICE_WINDOW: u64 = 0x1000_0000;

        pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

        pub(crate) const HBM_FLOOR: u64 = 0x1_0000_0000;

        pub(crate) const EMPTY_SLOT: u64 = 0xffff_ffff;

        /// Slice SRAM areas: pair table, exponent span, exponent words, code
        /// rows, BF16 rows.
        pub(crate) const TABLE_SRAM: u64 = 0x6000;

        pub(crate) const SCALE_SRAM: u64 = 0x8000;

        pub(crate) const SCALE_BYTES: u64 = 0x2000;

        pub(crate) const WORD_SRAM: u64 = 0xa000;

        pub(crate) const CODE_SRAM: u64 = 0x1_0000;

        pub(crate) const CODE_BYTES: u64 = 0x1_0000;

        pub(crate) const ROW_SRAM: u64 = 0x2_0000;

        pub(crate) const ROW_BYTES: u64 = 0x2_0000;

        /// Exponent words a pass loads into the vector register file: 192 rows
        /// of eight 32-bit words from row 0, as the supplied
        /// dequantization keeps 96-row loads within rows 64..255.
        pub(crate) const VRF_WORDS: u64 = 1536;

        /// Widest fragment of one tensor DMA axis-0 run.
        pub(crate) const FRAGMENT_BYTES: u64 = 0x2000;

        /// Table command operands of the supplied dequantization batch: the
        /// pair table sits at slice SRAM `TABLE_SRAM`, eight bytes in
        /// each slice.
        pub(crate) const TABLE_OPERANDS: [u64; 2] =
            [0x0024_0000_0800_6000, 0x0408_0008_0200_9000];

        /// Fetch mode word of the supplied dequantization Main.
        pub(crate) const TABLE_FETCH_MODE: u64 = 0x0000_9000_4200_0002;

        // Dequantization frame: X19..X30 at 0..96, then the locals. Addresses
        // held here are PE addresses (guest offset plus X20).
        pub(crate) const L_BLOCKS: u32 = 96;

        pub(crate) const L_SCALES: u32 = 104;

        pub(crate) const L_N: u32 = 112;

        pub(crate) const L_K: u32 = 120;

        pub(crate) const L_PITCH: u32 = 128;

        pub(crate) const L_W: u32 = 136;

        pub(crate) const L_KP: u32 = 144;

        pub(crate) const L_KP2: u32 = 152;

        pub(crate) const L_RB: u32 = 160;

        pub(crate) const L_B: u32 = 168;

        pub(crate) const L_ROW: u32 = 176;

        pub(crate) const L_LEFT: u32 = 184;

        pub(crate) const L_R: u32 = 192;

        pub(crate) const L_S: u32 = 200;

        pub(crate) const L_WINDOW: u32 = 208;

        pub(crate) const L_REGION: u32 = 216;

        pub(crate) const L_RMAX: u32 = 224;

        pub(crate) const L_SPAN: u32 = 232;

        pub(crate) const SL_CODES: u32 = 256;

        pub(crate) const SL_SCALES: u32 = 288;

        pub(crate) const SL_OUT: u32 = 320;

        pub(crate) const SL_TABLE: u32 = 352;

        pub(crate) const SL_PAD: u32 = 384;

        pub(crate) const OP_PAGE: u32 = 392;

        pub(crate) const OP_VRF_SOURCE: u32 = 400;

        pub(crate) const OP_VRF_ROWS: u32 = 408;

        pub(crate) const OP_SCALE_MAIN: u32 = 432;

        pub(crate) const OP_DEQUANT_MAIN: u32 = 440;

        pub(crate) const LOCALS: u32 = 448;

        // Region (256-byte aligned) offsets.
        pub(crate) const R_CODES: u64 = 0;

        pub(crate) const R_SCALES: u64 = 4 * 256;

        pub(crate) const R_OUT: u64 = 8 * 256;

        pub(crate) const R_TABLE: u64 = 12 * 256;

        pub(crate) const R_PAD: u64 = 16 * 256;

        pub(crate) const R_MAIN: u64 = 17 * 256;

        pub(crate) const MAIN_STEP: u64 = 1344;

        pub(crate) const R_SUB: u64 = R_MAIN + 2 * MAIN_STEP;

        pub(crate) const R_ZERO: u64 = R_SUB + 512;

        pub(crate) const REGION_BYTES: u32 = (R_ZERO + 256) as u32;

        pub(crate) const FRAME: u32 = LOCALS + 256 + REGION_BYTES;

        /// Native stack of the dequantization callable (either form and the
        /// dispatch frame).
        pub const DEQUANTIZE_STACK_BYTES: usize = 16
            + if (FRAME as usize) > CORE_FRAME as usize {
                FRAME as usize
            } else {
                CORE_FRAME as usize
            };

        // Core dequantization frame: X19..X30 at 0, the locals, then the staged
        // code and exponent rows and the BF16 rows of one batch.
        pub(crate) const C_BLOCKS: u32 = 96;

        pub(crate) const C_SCALES: u32 = 104;

        pub(crate) const C_N: u32 = 112;

        pub(crate) const C_K: u32 = 120;

        pub(crate) const C_PITCH: u32 = 128;

        pub(crate) const C_W: u32 = 136;

        pub(crate) const C_KP2: u32 = 144;

        pub(crate) const C_RB: u32 = 152;

        pub(crate) const C_B: u32 = 160;

        pub(crate) const C_ROW: u32 = 168;

        pub(crate) const C_ROWS: u32 = 176;

        /// Rows of one staged batch and the widest K the frame stages.
        pub(crate) const CORE_ROWS: u64 = 8;

        pub(crate) const CORE_MAX_K: u64 = 3072;

        /// v16..v29 of the caller, saved for the call.
        pub(crate) const C_VECTORS: u32 = 192;

        pub(crate) const C_CODES: u32 = 512;

        pub(crate) const C_EXPONENTS: u32 =
            C_CODES + (CORE_ROWS * CORE_MAX_K / 2) as u32;

        pub(crate) const C_OUT: u32 =
            C_EXPONENTS + (CORE_ROWS * CORE_MAX_K / 32) as u32;

        pub(crate) const CORE_FRAME: u32 =
            C_OUT + (CORE_ROWS * (CORE_MAX_K + 128) * 2) as u32;

        // Projection frame.
        pub(crate) const P_INPUT: u32 = 96;

        pub(crate) const P_BLOCKS: u32 = 104;

        pub(crate) const P_SCALES: u32 = 112;

        pub(crate) const P_TABLE: u32 = 120;

        pub(crate) const P_OUTPUT: u32 = 128;

        pub(crate) const P_N: u32 = 136;

        pub(crate) const P_K: u32 = 144;

        pub(crate) const P_PITCH: u32 = 152;

        pub(crate) const P_KP: u32 = 160;

        pub(crate) const P_CHUNK0: u32 = 168;

        pub(crate) const P_CHUNK_ROWS: u32 = 176;

        pub(crate) const P_OUT_GUEST: u32 = 184;

        pub(crate) const P_BLOCKS_GUEST: u32 = 192;

        pub(crate) const P_SCALES_GUEST: u32 = 200;

        /// Register file of the embedded matrix call: X', W', Y, M, N, Kp.
        pub(crate) const RF: u32 = 208;

        /// Register file of the embedded dequantization call.
        pub(crate) const DQ: u32 = 256;

        pub(crate) const PROJECT_FRAME: u32 = 320;

        pub(crate) const TABLE_FRAME: u32 = 112;

        /// Register-file slots of the dequantization callable: code plane,
        /// exponent plane, rows N, columns K, row pitch, W' and its row
        /// width Kp. Plane and W' entries are guest offsets.
        pub const DEQUANTIZE_SLOTS: usize = 7;

        /// E4M3 bytes of the E2M1 magnitudes 0, 0.5, 1, 1.5, 2, 3, 4, 6.
        pub(crate) const E2M1_MAGNITUDE: [u8; 8] =
            [0x00, 0x30, 0x38, 0x3c, 0x40, 0x44, 0x48, 0x4c];

        /// BF16 bits of the 16 E2M1 codes (sign bit 3).
        pub(crate) const E2M1_BF16: [u16; 16] = [
            0x0000, 0x3f00, 0x3f80, 0x3fc0, 0x4000, 0x4040, 0x4080, 0x40c0,
            0x8000, 0xbf00, 0xbf80, 0xbfc0, 0xc000, 0xc040, 0xc080, 0xc0c0,
        ];

        // Fused expert GEMV: the vector dequantization writes the BF16 weight
        // rows into slice SRAM and the grouped GEMV Main streams them
        // against the input row in the TRF.

        /// Slice SRAM of the fused GEMV beside the dequantization areas: the
        /// input row and the sums (one eight-byte cell a row: Commit
        /// addresses advance in eight-byte steps); the weight rows take
        /// the BF16 row area from `ROW_SRAM` up to `G_SRAM_END`.
        pub(crate) const G_INPUT_SRAM: u64 = 0x0;

        pub(crate) const G_COMMIT_SRAM: u64 = 0x2000;

        pub(crate) const G_COMMIT_BYTES: u64 = 0x1000;

        pub(crate) const G_SRAM_END: u64 = 0x8_0000;

        /// Input rows of one fused call at most.
        pub const GEMV_MAX_ROWS: u64 = 16;

        /// EXEC pairs (two weight rows each) of one batch.
        pub(crate) const G_PAIRS: u64 = 8;

        /// Integer register slots of [`emit_gemv`]: X, code plane, exponent
        /// plane, Y, M, N, K, pitch, X row stride in elements. X, the
        /// planes and Y are guest offsets.
        pub const GEMV_SLOTS: usize = 9;

        // Frame words past the dequantization frame's words (which the shared
        // descriptor helpers address).
        pub(crate) const G_INPUT: u32 = 448;

        pub(crate) const G_OUTPUT: u32 = 456;

        pub(crate) const G_M: u32 = 464;

        pub(crate) const G_ISTRIDE: u32 = 472;

        pub(crate) const G_P: u32 = 480;

        pub(crate) const G_SPE: u32 = 488;

        pub(crate) const G_RS: u32 = 496;

        pub(crate) const G_R0: u32 = 504;

        pub(crate) const G_ROW: u32 = 512;

        pub(crate) const G_PAIR: u32 = 520;

        pub(crate) const G_BLOCK: u32 = 528;

        pub(crate) const GO_GEMV: [u32; 2] = [536, 544];

        pub(crate) const GO_TRF: u32 = 552;

        /// Fetch and commit base of each EXEC pair of a batch.
        pub(crate) const GO_EXEC: u32 = 584;

        pub(crate) const GS_INPUT: u32 = 712;

        pub(crate) const GS_Y: u32 = 744;

        pub(crate) const GS_GATHER: u32 = 776;

        pub(crate) const G_LOCALS: u32 = 816;

        /// Descriptor sets (one 256-byte descriptor a PE) on 256-byte
        /// boundaries, then the SCM stage of one input row: the
        /// gathered cells (8N bytes) and the packed FP32 row (4N
        /// bytes).
        pub(crate) const R_INPUT: u64 = (R_ZERO + 256).next_multiple_of(256);

        pub(crate) const R_Y: u64 = R_INPUT + 1024;

        pub(crate) const R_GATHER: u64 = R_Y + 1024;

        pub(crate) const R_STAGE: u64 = R_GATHER + 1024;

        /// Widest N of the SCM stage.
        pub(crate) const G_MAX_OUTPUTS: u64 = 3072;

        pub(crate) const G_REGION_BYTES: u32 =
            (R_STAGE + 12 * G_MAX_OUTPUTS) as u32;

        pub(crate) const G_FRAME: u32 = G_LOCALS + 256 + G_REGION_BYTES;

        /// Native stack of [`emit_gemv`].
        pub const GEMV_STACK_BYTES: usize = G_FRAME as usize;

        /// Block data of one K: the GEMV Main image, then the TRF image.
        pub(crate) const G_BLOCK_TRF: u64 = 1344;

        pub(crate) const G_BLOCK_BYTES: usize = 1600;
    }

    pub(crate) mod native_pairwise {
        use crate::compiler::{
            device::NativeDeviceTask,
            device_pairwise,
            device_vector::NativeBinaryConfiguration,
            isa::{
                Condition, Label, RngdAssembler, TUC_YIELD_STACK_BYTES,
                TucCommand, TucOperand, Width,
            },
        };

        pub(crate) const FRAME_BYTES: usize = 208;

        pub const STACK_BYTES: usize = FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        pub const WORKSPACE_BYTES: u64 = device_pairwise::WORKSPACE_BYTES;
    }

    pub(crate) mod native_probe {

        /// Probe limit of one case.
        pub const CASE_LIMIT: std::time::Duration =
            std::time::Duration::from_secs(20);
    }

    pub(crate) mod native_reduce {
        use crate::compiler::{
            device::{NativeDeviceTask, sram_page_table},
            device_reduce,
            isa::{
                Condition, Label, RngdAssembler, TUC_YIELD_STACK_BYTES,
                TucCommand, TucOperand, Width,
            },
        };

        pub(crate) const FRAME_BYTES: usize = 128;

        pub const STACK_BYTES: usize = FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        pub(crate) const BATCH_PACKETS: u16 = device_reduce::PACKETS as u16;

        pub(crate) const INPUT_BYTES: u64 =
            BATCH_PACKETS as u64 * device_reduce::PACKET_ELEMENTS * 8;

        pub const WORKSPACE_BYTES: u64 =
            INPUT_BYTES + device_reduce::OUTPUT_BYTES;

        pub(crate) const FRESH_ELEMENTS: u64 =
            BATCH_PACKETS as u64 * device_reduce::PACKET_ELEMENTS;
    }

    pub(crate) mod native_rows {

        pub(crate) use crate::consts::compiler::isa::{
            DC_CIVAC, DC_CVAC, DC_IVAC,
        };

        /// TUC commands per batch: a DMA_W and a WAIT each in the 64-entry
        /// ring.
        pub(crate) const COMMANDS: u64 = 30;

        /// Frame: 96 bytes of saved registers, then the 256-byte aligned zero
        /// block and descriptors, each with its alignment room.
        pub(crate) const ZERO: u32 = 96;

        pub(crate) const DESCRIPTORS: u32 = ZERO + 512;

        pub(crate) const LOCAL_WINDOW: u64 = 0x1000_0000;

        pub(crate) const TUC: u64 = 0x0c00_0000;

        pub(crate) const POLL_LIMIT: u64 = 0x10_0000;

        pub(crate) const TIMEOUT_STATUS: u64 = 37;

        /// Operand cell holding the empty DMA_W slot value.
        pub(crate) const EMPTY_CELL: u32 = 63;

        /// Rows of one indirect transfer: the descriptor tail holds 32 byte
        /// deltas.
        pub(crate) const INDIRECT_ROWS: u64 = 32;
    }

    pub(crate) mod native_scalar {
        use crate::compiler::{
            device::NativeDeviceTask,
            device_vector::{
                self, BinaryFormat, BinaryOperation, UnaryOperation,
            },
            isa::{
                Condition, Label, RngdAssembler, TUC_YIELD_STACK_BYTES,
                TucCommand, TucOperand, Width,
            },
            native_reduce::{self, ReduceArguments, ReduceOperation},
        };

        pub(crate) const FRAME_BYTES: usize = 96;

        /// The composite frame keeps the link register while one part body
        /// runs.
        pub(crate) const COMPOSITE_FRAME_BYTES: usize = 16;

        pub(crate) const PART_STACK_BYTES: usize = if native_reduce::STACK_BYTES
            > FRAME_BYTES + TUC_YIELD_STACK_BYTES
        {
            native_reduce::STACK_BYTES
        } else {
            FRAME_BYTES + TUC_YIELD_STACK_BYTES
        };

        pub const STACK_BYTES: usize = COMPOSITE_FRAME_BYTES + PART_STACK_BYTES;
    }

    pub(crate) mod native_scan {

        /// Native stack of the body: twelve saved registers.
        pub const STACK_BYTES: usize = 112;

        pub(crate) const FRAME: u32 = 112;

        /// One bit per row: the low bit of each row's nibble in the shifted
        /// mask.
        pub(crate) const ROW_BITS: u64 = 0x1111_1111_1111_1111;

        /// Registers of the body.
        pub(crate) const DATES: u8 = 21;

        pub(crate) const DISCOUNTS: u8 = 22;

        pub(crate) const QUANTITIES: u8 = 25;

        pub(crate) const PRICES: u8 = 26;

        pub(crate) const ROWS: u8 = 27;

        pub(crate) const ROW: u8 = 28;

        pub(crate) const START: u8 = 5;

        pub(crate) const DAYS: u8 = 6;

        pub(crate) const DISCOUNT_LOW: u8 = 7;

        pub(crate) const SPAN: u8 = 8;

        pub(crate) const LIMIT: u8 = 9;

        pub(crate) const REVENUE_LOW: u8 = 10;

        pub(crate) const REVENUE_HIGH: u8 = 11;

        pub(crate) const OVERFLOW: u8 = 12;

        pub(crate) const MASK: u8 = 13;

        pub(crate) const TOTAL: u8 = 14;

        pub(crate) const AHEAD: u8 = 15;

        /// Rows the prefetches run ahead of the step.
        pub(crate) const PREFETCH_ROWS: u32 = 64;

        /// v28 = splat(start day), v29 = splat(days).
        pub(crate) const START_LANES: u8 = 28;

        pub(crate) const DAY_LANES: u8 = 29;

        pub(crate) mod q6 {

            use crate::compiler::native_scan::q6::Draw;

            /// Argument words of one call.
            pub const WORDS: usize = 10;

            /// Bytes of the bounds a scan reads: start day and end day (`i32`),
            /// the lowest and highest discount and the quantity
            /// limit (`i64`), C layout.
            pub const BOUNDS_BYTES: usize = 32;

            /// Bytes of the total a scan writes: the revenue (`i128`, offset 0)
            /// and whether its sum left the `i128` range (one byte,
            /// offset 16).
            pub const TOTAL_BYTES: usize = 17;

            /// Column lengths (ship dates, discounts, quantities, prices) of
            /// the probe calls one admission runs, and the values
            /// each probe draws.
            pub(crate) const PROBES: [([usize; 4], Draw); 8] = [
                ([0, 0, 0, 0], Draw::Near),
                ([1, 1, 1, 1], Draw::Near),
                ([3, 3, 3, 3], Draw::Edge),
                ([7, 7, 7, 7], Draw::Wide),
                ([9, 9, 9, 9], Draw::Wide),
                ([64, 64, 64, 64], Draw::Near),
                ([257, 300, 260, 258], Draw::Near),
                ([1024, 1024, 1024, 1024], Draw::Near),
            ];
        }
    }

    pub(crate) mod native_scan_vector {

        pub(crate) use crate::consts::compiler::isa::{
            DC_CIVAC, DC_CVAC, DC_IVAC,
        };

        /// SCM scratch of the body: the task ABI's Normal write-back window
        /// below the incoming task stack, which the linear launcher
        /// leaves to its body.
        pub(crate) const SCM: u64 = 0x31_4000;

        pub(crate) const SCM_PAGES: u64 = SCM;

        /// What the scratch holds between calls: the stamp of its templates,
        /// the rows a slice their counts name, and the call constants
        /// in their fields.
        pub(crate) const SCM_STATE: u64 = SCM + 0xc0;

        pub(crate) const SCM_DESCRIPTORS: u64 = SCM + 0x100;

        pub(crate) const SCM_MAINS: u64 = SCM + 0x1000;

        /// Byte step between two Main images in the scratch.
        pub(crate) const MAIN_STEP: u64 = 1344;

        /// Rows of one column block a slice takes in a pass, at most.
        pub const MAX_ROWS: u64 = 2048;

        /// A pass's rows a slice: a multiple of this, so that each alternating
        /// run holds whole chunks and each date block whole 32-byte
        /// flits.
        pub(crate) const GRAIN: u64 = if 4 * CHUNK as u64 > 8 {
            4 * CHUNK as u64
        } else {
            8
        };

        pub(crate) const SLICES: u64 = 64;

        pub(crate) const SLICE_WINDOW: u64 = 0x1000_0000;

        pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

        pub(crate) const EMPTY_SLOT: u64 = 0xffff_ffff;

        // Slice SRAM, for `MAX_ROWS` rows a slice.
        pub(crate) const S_DATES: u32 = 0x0_0000;

        pub(crate) const S_DISCOUNTS: u32 = 0x0_2000;

        pub(crate) const S_QUANTITIES: u32 = 0x0_6000;

        pub(crate) const S_PRICES: u32 = 0x0_a000;

        pub(crate) const S_DATE_SHIFT: u32 = 0x0_e000;

        pub(crate) const S_DATE_MASK: u32 = 0x1_0000;

        pub(crate) const S_DATE_WIDE: u32 = 0x1_2000;

        pub(crate) const S_DISCOUNT_SHIFT: u32 = 0x1_6000;

        pub(crate) const S_DISCOUNT_MASK: u32 = 0x1_a000;

        pub(crate) const S_QUANTITY_SHIFT: u32 = 0x1_e000;

        pub(crate) const S_QUANTITY_MASK: u32 = 0x2_2000;

        pub(crate) const S_MASK: u32 = 0x2_6000;

        pub(crate) const S_MASK2: u32 = 0x2_a000;

        pub(crate) const S_SELECTED: u32 = 0x2_e000;

        pub(crate) const S_PRODUCT: u32 = 0x3_2000;

        /// Result flits of a slice: product sums mod 2^32, high-half sums, and
        /// the unsigned maxima of the discounts, quantities and prices
        /// (sign-flipped).
        pub(crate) const S_RESULTS: u32 = 0x3_6000;

        pub(crate) const RESULT_BYTES: u64 = 160;

        /// Result bytes of one slice in the frame.
        pub(crate) const RESULT_STRIDE: u64 = 256;

        /// The second input set: the next pass's columns arrive there while the
        /// Mains read the current pass's.
        pub(crate) const SET_STRIDE: u32 = 0x4_0000;

        /// The four columns: argument slot of the base, row bytes, slice SRAM.
        pub(crate) const COLUMNS: [(u32, u64, u32); 4] = [
            (0, 4, S_DATES),
            (2, 8, S_DISCOUNTS),
            (4, 8, S_QUANTITIES),
            (6, 8, S_PRICES),
        ];

        // Unit offsets of the Main image.
        pub(crate) const LOGIC_AND: usize = 0x258;

        pub(crate) const LOGIC_XOR: usize = 0x288;

        pub(crate) const FXP_ADD: usize = 0x2d8;

        pub(crate) const FXP_MUL: usize = 0x308;

        pub(crate) const FXP_RSHIFT: usize = 0x320;

        // Operation codes.
        pub(crate) const ADD_WRAP: u64 = 2;

        pub(crate) const SUB_SAT: u64 = 4;

        pub(crate) const SHIFT: u64 = 1;

        pub(crate) const LOGIC_OP: u64 = 1;

        pub(crate) const MUL: u64 = 2;

        pub(crate) const INT_ADD: u32 = 0;

        pub(crate) const INT_MAX: u32 = 1;

        /// Alternating-run chunk: flits of one run before the other's.
        pub(crate) const CHUNK: u16 = 16;

        /// The constant slots of a call: the ring compare's shift and limit of
        /// the ship dates, discounts and quantities.
        pub(crate) const C_DATE: u8 = 0;

        pub(crate) const C_DISCOUNT: u8 = 2;

        pub(crate) const C_QUANTITY: u8 = 4;

        /// The shift that turns R date rows into a flit count.
        pub(crate) const DATE_FLITS: u8 = 3;

        /// The shift that turns R wide rows into a flit count.
        pub(crate) const WIDE_FLITS: u8 = 2;

        // Frame of the body (native stack, write-back alias).
        pub(crate) const SAVED: u32 = 96;

        pub(crate) const L_ROWS: u32 = SAVED;

        pub(crate) const L_DONE: u32 = SAVED + 8;

        pub(crate) const L_R: u32 = SAVED + 16;

        /// The rows a slice each input set's counts name.
        pub(crate) const L_PATCHED: u32 = SAVED + 24;

        pub(crate) const L_BASE: u32 = SAVED + 40;

        pub(crate) const L_TOTAL: u32 = SAVED + 48;

        pub(crate) const L_LOW: u32 = SAVED + 56;

        pub(crate) const L_HIGH: u32 = SAVED + 64;

        pub(crate) const L_OVERFLOW: u32 = SAVED + 72;

        pub(crate) const L_START: u32 = SAVED + 80;

        pub(crate) const L_DAYS: u32 = SAVED + 88;

        pub(crate) const L_DISCOUNT_LOW: u32 = SAVED + 96;

        pub(crate) const L_SPAN: u32 = SAVED + 104;

        pub(crate) const L_LIMIT: u32 = SAVED + 112;

        pub(crate) const L_RESULTS: u32 = SAVED + 120;

        pub(crate) const L_RESULTS_PA: u32 = SAVED + 128;

        /// Column bases (guest offsets), then the call constants (u32 each).
        pub(crate) const L_COLUMNS: u32 = SAVED + 136;

        pub(crate) const L_CONSTANTS: u32 = SAVED + 168;

        /// Nonzero while the scratch holds Main bytes its caches still have to
        /// clean.
        pub(crate) const L_DIRTY: u32 = SAVED + 192;

        /// The input set of the current pass, and the next pass's start and
        /// rows.
        pub(crate) const L_SET: u32 = SAVED + 200;

        pub(crate) const L_NEXT_DONE: u32 = SAVED + 208;

        pub(crate) const L_NEXT_R: u32 = SAVED + 216;

        pub(crate) const LOCALS_END: u32 = SAVED + 224;

        pub(crate) const FRAME: u32 =
            LOCALS_END + 256 + (SLICES * RESULT_STRIDE) as u32;

        /// Native stack of the body.
        pub const STACK_BYTES: usize = FRAME as usize + 16;
    }

    pub(crate) mod native_sink_attention {

        /// Mask columns of one chunk.
        pub const CHUNK: u64 = 256;

        /// Widest mask (and most query rows) of the tensor-unit path.
        pub(crate) const TENSOR_COLUMNS: u64 = 256;

        /// Calls with fewer query rows take the line path (the plan's default).
        pub(crate) const TENSOR_MIN_ROWS: u64 = 16;

        /// Query tokens of one softmax batch of the tensor-unit path.
        pub(crate) const TOKEN_BATCH: u64 = 4;

        /// Phase buffers of the tensor-unit path in the arena's union region:
        /// staging (V rows, the built K or Vᵀ block), softmax (score columns,
        /// probability rows, mask rows) and output (FP32 sums, BF16 rows).
        pub(crate) const U_VSTAGE: u64 = 0;

        pub(crate) const U_BUILD: u64 = 32 * 1024;

        pub(crate) const U_SCORES: u64 = 0;

        pub(crate) const U_PROBABILITIES: u64 = 32 * 1024;

        pub(crate) const U_MASK: u64 = 48 * 1024;

        pub(crate) const U_SUMS: u64 = 0;

        pub(crate) const U_ROWS: u64 = 8 * 1024;

        pub(crate) const UNION_BYTES: u64 = 64 * 1024;

        /// Query heads of one KV head, at most eight: they share the FP32
        /// lanes.
        pub(crate) const LANES: u64 = 8;

        /// Largest head width.
        pub(crate) const MAX_WIDTH: u64 = 64;

        /// Query heads and query-row bytes (Qh·D·2) of the one-chunk line path.
        pub(crate) const MAX_HEADS: u64 = 64;

        pub(crate) const LINE_BYTES: u64 = 2 * MAX_HEADS * MAX_WIDTH;

        pub(crate) const EMPTY_SLOT: u64 = 0xffff_ffff;

        /// Phases of a phased attention body.
        pub const PHASE_NAMES: [&str; 6] =
            ["setup", "operands", "scores", "softmax", "values", "output"];

        // Frame: X19..X30 at 0, q8..q15 at 96, then the locals.
        pub(crate) const QSAVE: u32 = 96;

        pub(crate) const L_QUERY: u32 = 224;

        pub(crate) const L_GATHER: u32 = 232;

        pub(crate) const L_KEYS: u32 = 240;

        pub(crate) const L_VALUES: u32 = 248;

        pub(crate) const L_MASK: u32 = 256;

        pub(crate) const L_SINKS: u32 = 264;

        pub(crate) const L_OUTPUT: u32 = 272;

        pub(crate) const L_B: u32 = 280;

        pub(crate) const L_QN: u32 = 288;

        pub(crate) const L_G: u32 = 296;

        pub(crate) const L_M: u32 = 304;

        pub(crate) const L_QH: u32 = 312;

        pub(crate) const L_KVH: u32 = 320;

        pub(crate) const L_D: u32 = 328;

        pub(crate) const L_SCALE: u32 = 336;

        pub(crate) const L_W: u32 = 344;

        pub(crate) const L_GROUP: u32 = 352;

        pub(crate) const L_LINE: u32 = 360;

        pub(crate) const L_KV: u32 = 368;

        pub(crate) const L_ORIGIN: u32 = 376;

        pub(crate) const L_SEQ: u32 = 384;

        pub(crate) const L_CHUNKS: u32 = 392;

        pub(crate) const L_ROW_BYTES: u32 = 400;

        pub(crate) const L_QUERY_BYTES: u32 = 408;

        pub(crate) const L_ARENA: u32 = 416;

        pub(crate) const L_SINGLE: u32 = 424;

        pub(crate) const L_WORKSPACE: u32 = 432;

        pub(crate) const L_K: u32 = 440;

        pub(crate) const L_NSEL: u32 = 448;

        pub(crate) const L_LOW: u32 = 456;

        pub(crate) const L_SLICE: u32 = 472;

        pub(crate) const L_QUARTER: u32 = 488;

        pub(crate) const L_HIGH: u32 = 464;

        /// One-chunk line path: staged mask, gather list and its count, chunk
        /// width, staged query row and sinks, and the path flag.
        pub(crate) const L_MPTR: u32 = 496;

        pub(crate) const L_GPTR: u32 = 504;

        pub(crate) const L_GCOUNT: u32 = 512;

        pub(crate) const L_CW: u32 = 520;

        pub(crate) const L_QPTR: u32 = 528;

        pub(crate) const L_SPTR: u32 = 536;

        pub(crate) const L_FAST: u32 = 544;

        /// Tensor-unit path: the matrix register file (X, W, Y, M, N, K), the
        /// available rows, the token batch, the token, the mask batch, and the
        /// staged sinks.
        pub(crate) const L_T_RF: u32 = 576;

        pub(crate) const L_T_ROWS: u32 = 632;

        pub(crate) const L_T_T0: u32 = 640;

        pub(crate) const L_T_TOKEN: u32 = 648;

        pub(crate) const L_T_MASK: u32 = 656;

        pub(crate) const L_T_SINKS: u32 = 664;

        /// CNTVCT of the last phase mark.
        pub(crate) const L_T_PHASE: u32 = 672;

        pub(crate) const LOCALS: u32 = 704;

        // Vector registers held across the passes.
        /// The value sums of the eight heads in the value pass.
        pub(crate) const ACC: [u8; 16] =
            [0, 1, 2, 3, 4, 5, 6, 7, 17, 18, 19, 20, 21, 22, 23, 28];

        pub(crate) const PEAK: [u8; 2] = [8, 9];

        pub(crate) const DEN: [u8; 2] = [10, 11];

        pub(crate) const SCALE: u8 = 12;

        pub(crate) const SINK: [u8; 2] = [13, 14];

        /// Pointer registers, key loads, widened keys and the two accumulators
        /// of the four slots of a [`chunk_scores`] step. The
        /// exponential constants (v19..v25) are free here: the weight
        /// pass loads them again.
        pub(crate) const QUAD_POINTERS: [u8; 4] = [1, 4, 5, 6];

        pub(crate) const QUAD_LOADS: [u8; 4] = [16, 28, 29, 15];

        pub(crate) const QUAD_KEYS: [[u8; 2]; 4] =
            [[4, 5], [6, 7], [24, 25], [26, 27]];

        pub(crate) const QUAD_ACC: [[u8; 2]; 4] =
            [[0, 1], [18, 19], [20, 21], [22, 23]];
    }

    pub(crate) mod native_softmax {

        use crate::compiler::{
            device::NativeDeviceTask,
            isa::{
                Condition, Label, RngdAssembler, TucCommand, TucOperand, Width,
            },
            native_core::{
                ELEMENTWISE_EXP, HALF, LSB, exp_constants, exp8, narrow8, three,
            },
        };
        pub(crate) use crate::consts::compiler::isa::{
            DC_CIVAC, DC_CVAC, DC_IVAC,
        };

        pub(crate) const LOCAL_WINDOW: u64 = 0x1000_0000;

        /// Widest key range: the per-head value buffer holds 4096 FP32.
        pub(crate) const MAX_POSITIONS: u64 = 4096;

        pub(crate) const IN_BYTES: u64 = 16 * 1024;

        pub(crate) const OUT_BYTES: u64 = 8 * 1024;

        pub(crate) const MASK_BYTES: u64 = 256;

        /// Pipelined-path limits of one token: FP32 score bytes (`heads · kv ·
        /// positions · 4`) and mask positions. Wider tokens take the direct
        /// path.
        pub const TOKEN_SCORE_BYTES: u64 = IN_BYTES;

        pub const TOKEN_POSITIONS: u64 = MASK_BYTES;

        // Frame locals after the saved X19..X30.
        pub(crate) const S_PTR: u32 = 96;

        pub(crate) const M_PTR: u32 = 104;

        pub(crate) const P_PTR: u32 = 112;

        pub(crate) const ROWS: u32 = 120;

        pub(crate) const HEADS: u32 = 128;

        pub(crate) const KV: u32 = 136;

        pub(crate) const POSITIONS: u32 = 144;

        pub(crate) const S_BYTES: u32 = 152;

        pub(crate) const P_BYTES: u32 = 160;

        pub(crate) const TOKEN: u32 = 168;

        pub(crate) const GROUP: u32 = 176;

        pub(crate) const SCALE: u32 = 184;

        /// Nonzero when the probabilities come from the vector units.
        pub(crate) const VECTOR: u32 = 192;

        /// LOADSFR operand words of the vector-unit batch.
        pub(crate) const OPERANDS: u32 = 200;

        /// Positions of one head row in a slice on the vector-unit path.
        pub(crate) const RUN: u32 = 272;

        /// Nonzero when the bounded vector-unit path runs.
        pub(crate) const BOUNDED: u32 = 280;

        /// Bounded path token batches: start, count and largest bound of each
        /// of the two buffer sets, the next batch's start and the batch
        /// index.
        pub(crate) const SET_T0: u32 = 288;

        pub(crate) const SET_COUNT: u32 = 304;

        pub(crate) const SET_NB: u32 = 320;

        pub(crate) const NEXT_T0: u32 = 336;

        pub(crate) const BATCH: u32 = 344;

        /// Tokens of one bounded-path batch at most.
        pub(crate) const BATCH_TOKENS: u64 = 8;

        /// Bounded path chunks: rows left after the current chunk's first row
        /// and the rows of one chunk at most.
        pub(crate) const ROWS_LEFT: u32 = 352;

        pub(crate) const CHUNK_ROWS: u32 = 360;

        /// Counter of the last phase mark on the bounded path.
        pub(crate) const PHASE_TICKS: u32 = 368;

        pub(crate) const LOCALS: u32 = 384;

        // Buffer offsets from the 256-byte aligned base above the locals.
        pub(crate) const T_OFFSET: u64 = 0;

        pub(crate) const IN_OFFSET: u64 = MAX_POSITIONS * 4;

        pub(crate) const IN_STRIDE: u64 = IN_BYTES + 1024;

        pub(crate) const MASK_OFFSET: u64 = IN_OFFSET + 2 * IN_STRIDE;

        pub(crate) const OUT_OFFSET: u64 = MASK_OFFSET + 2 * MASK_BYTES;

        pub(crate) const OUT_STRIDE: u64 = OUT_BYTES + 512;

        pub(crate) const DESCRIPTOR_OFFSET: u64 = OUT_OFFSET + 2 * OUT_STRIDE;

        /// Descriptors 0, 1 load a token, 2, 3 store it (probability rows and
        /// the slice run), 4 moves the vector-unit probabilities.
        pub(crate) const DESCRIPTORS: u64 = 5;

        pub(crate) const MAINS_OFFSET: u64 =
            DESCRIPTOR_OFFSET + DESCRIPTORS * 256;

        pub(crate) const MAIN_STEP: u64 = 1344;

        pub(crate) const PIECES_OFFSET: u64 = MAINS_OFFSET + 3 * MAIN_STEP;

        pub(crate) const FRAME: u32 =
            LOCALS + 256 + (PIECES_OFFSET + 3 * 64) as u32;

        /// Bounded path buffers in the core path's T area: every token's mask
        /// row, a zero fragment and each token's eight-position bound.
        pub(crate) const MASKS_OFFSET: u64 = T_OFFSET;

        pub(crate) const MASKS_BYTES: u64 = 8192;

        pub(crate) const ZERO_OFFSET: u64 = MASKS_OFFSET + MASKS_BYTES;

        pub(crate) const BOUNDS_OFFSET: u64 = ZERO_OFFSET + 256;

        /// One token's lane masks: four bytes per position.
        pub(crate) const LANES_OFFSET: u64 = BOUNDS_OFFSET + 512;

        pub(crate) const LANES_BYTES: u64 = 4096;

        /// Native stack of the softmax body.
        pub const STACK_BYTES: usize = FRAME as usize + 16;

        pub(crate) const FLOOR: u32 = 0xff7f_0000;

        // Vector-unit probabilities. Slice t of the lead PE holds token t's
        // head rows (BF16 masked scores, `positions` each); three
        // route-10 Mains reduce each row's maximum into vector register
        // file row 0, its exponential sum into row `count`, and write
        // `bf16(exp(x - max) / sum)` in place.
        pub(crate) const SLICE_WINDOW: u64 = 0x1000_0000;

        pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

        pub(crate) const VECTOR_TOKENS: u64 = 64;

        /// Heads of one token the vector-unit probabilities hold.
        pub const VECTOR_HEADS: u64 = 16;

        /// Bytes of one [`decode_probability_images`] block: the maximum, sum
        /// and probability Mains `MAIN_STEP` apart and their three Sub
        /// pieces.
        pub(crate) const DECODE_IMAGE_BYTES: u64 = 3 * MAIN_STEP + 3 * 64;

        /// Offsets of the Mains and the Sub pieces within that block.
        pub(crate) const DECODE_MAIN_STEP: u64 = MAIN_STEP;

        pub(crate) const DECODE_PIECES: u64 = 3 * MAIN_STEP;

        // Probabilities of the dense attention path on the slices of the fused
        // PEs. A chunk of at most VECTOR_TOKENS tokens per fused PE
        // spreads over the PEs in runs of ceil(n / PEs) tokens, the
        // lead's run the longest; slice t of a PE holds its run's token
        // t's head rows: the FP32 scores of the head's own KV block
        // (`positions` each, read from rows of `kv · positions` scores
        // whose KV blocks lie back to back), and the token's weight and
        // offset rows repeated for every head. The FMA multiplies
        // each score by its weight (the scale at an enabled position, +0 at a
        // masked one) and Clip Add adds the offset (+0 or the BF16 mask
        // floor) before the BF16 rounding: `bf16(s · scale)` and the
        // floor, the source's masked score, for every finite score. The
        // three Mains of [`vector_mains`] then write `bf16(exp(x - max)
        // / sum)` in place, and one transfer moves the rows into
        // the heads' KV blocks of the probability rows, whose other blocks one
        // transfer of +0 fills first.
        pub(crate) const DS: u32 = 0x1_0000;

        pub(crate) const DMW: u32 = 0x2_0000;

        pub(crate) const DMC: u32 = 0x3_0000;

        pub(crate) const DV: u32 = 0x4_0000;

        pub(crate) const DZERO: u32 = 0x5_0000;

        // Frame words.
        pub(crate) const E_S: u32 = 96;

        pub(crate) const E_MW: u32 = 104;

        pub(crate) const E_MC: u32 = 112;

        pub(crate) const E_P: u32 = 120;

        pub(crate) const E_LEFT: u32 = 128;

        pub(crate) const E_HEADS: u32 = 136;

        pub(crate) const E_KV: u32 = 144;

        pub(crate) const E_POS: u32 = 152;

        pub(crate) const E_GROUP: u32 = 160;

        pub(crate) const E_UNITS: u32 = 168;

        pub(crate) const E_W2: u32 = 176;

        pub(crate) const E_N: u32 = 184;

        pub(crate) const E_REGION: u32 = 192;

        pub(crate) const E_OPS: u32 = 200;

        /// Per-PE DMA_W slot words of a chunk's transfers (scores, weight rows,
        /// offset rows, probabilities), 32 bytes each.
        pub(crate) const E_SLOTS: u32 = 288;

        /// The lead PE window and the chunk's tokens per PE.
        pub(crate) const E_WINDOW: u32 = 416;

        pub(crate) const E_SHARE: u32 = 424;

        /// Counter of the last phase mark ([`phase_base`]).
        pub(crate) const E_TICKS: u32 = 480;

        pub(crate) const E_LOCALS: u32 = 512;

        /// Fused PEs a chunk spreads over.
        pub(crate) const E_PES: u64 = 4;

        // Region: two pair Mains, the vector Mains and their pieces, a zero
        // fragment, then one descriptor per fused PE for each of a chunk's four
        // transfers (the +0 fill's two transfers take the first two).
        pub(crate) const ER_PAIR: u64 = 0;

        pub(crate) const ER_VECTOR: u64 = ER_PAIR + 2 * MAIN_STEP;

        pub(crate) const ER_ZERO: u64 =
            (ER_VECTOR + 3 * MAIN_STEP + 3 * 64 + 255) / 256 * 256;

        pub(crate) const ER_CHUNK: u64 = ER_ZERO + 256;

        pub(crate) const E_FRAME: u32 =
            E_LOCALS + 256 + (ER_CHUNK + 4 * E_PES * 256) as u32;

        /// Native stack of the dense probabilities body.
        pub const DENSE_STACK_BYTES: usize = E_FRAME as usize + 16;
    }

    pub(crate) mod native_stream {

        pub(crate) use crate::consts::compiler::isa::{
            DC_CIVAC, DC_CVAC, DC_IVAC,
        };

        /// Every stream, in engine order.
        pub const STREAMS: [Stream; 15] = [
            Stream::SiluF32ToBf16,
            Stream::MulBf16,
            Stream::AddF32Bf16ToBf16,
            Stream::AddBf16,
            Stream::SiluProductRoundedF32,
            Stream::SiluProductBf16,
            Stream::AddF32,
            Stream::MulF32,
            Stream::AddF32ToBf16,
            Stream::MulF32ToBf16,
            Stream::WidenBf16,
            Stream::NarrowF32,
            Stream::AddF32Bf16ToF32,
            Stream::SigmoidF32,
            Stream::ExpF32,
        ];

        /// Branch unit count mode: the branch ID advances every 16 operands.
        pub(crate) const BRANCH_COUNT16: u64 = 0x1000_0002;

        /// Flits of one 128-element BF16 chunk.
        pub(crate) const CHUNK_FLITS: u16 = 16;

        pub(crate) const SLICES: u64 = 64;

        pub(crate) const MAX_PES: usize = 4;

        pub(crate) const SLICE_WINDOW: u64 = 0x1000_0000;

        pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

        pub(crate) const EMPTY_SLOT: u64 = 0xffff_ffff;

        pub(crate) const FRAGMENT: u64 = 256;

        /// SiLU register-file ring: 64 entries of four FP32 lanes.
        pub(crate) const RING: u64 = 64;

        // Frame words after the saved X19..X30.
        pub(crate) const INPUTS: [u32; 2] = [96, 104];

        pub(crate) const OUT: u32 = 112;

        pub(crate) const LEFT: u32 = 120;

        pub(crate) const WINDOW: u32 = 128;

        pub(crate) const UNITS: u32 = 136;

        pub(crate) const REGION: u32 = 152;

        pub(crate) const SL_IN: [u32; 2] = [160, 192];

        pub(crate) const SL_OUT: u32 = 224;

        /// Slices of the PE whose run descriptors the engine writes.
        pub(crate) const PASS_SLICES: u32 = 256;

        pub(crate) const LOCALS: u32 = 272;

        // Region offsets (256-byte aligned region).
        pub(crate) const R_IN: [u64; 2] = [0, 1024];

        pub(crate) const R_OUT: u64 = 2048;

        pub(crate) const R_MAIN: u64 = 3072;

        /// Byte step between the Main copies of one pass.
        pub(crate) const MAIN_STEP: u64 = 1344;

        pub(crate) const R_ARGS: u64 = 7168;

        pub(crate) const REGION_BYTES: u32 = 7680;

        pub(crate) const MAIN_BYTES: u64 = 1320;

        /// The core body reads its FP32 scalar word at byte 256 of the table.
        pub(crate) const ARG_SCALAR: u32 = 256;

        /// Stall record in the lead PE's IPC queue area that the host reads.
        pub(crate) const STALL_RECORD: u64 = 0x40_ffe0;

        /// Frame words of the shared elementwise engine past the common words.
        pub(crate) const OP: u32 = 272;

        pub(crate) const P_INPUTS: u32 = 280;

        pub(crate) const P_ELEMENT: [u32; 2] = [288, 296];

        pub(crate) const P_SRAM: [u32; 2] = [304, 312];

        pub(crate) const P_OUT_SRAM: u32 = 320;

        pub(crate) const P_MAX_UNITS: u32 = 328;

        /// Slices of the pass over every PE, and the element offset of the PE's
        /// run.
        pub(crate) const SLICES_TOTAL: u32 = 336;

        pub(crate) const OFFSET: u32 = 344;

        /// PEs of the pass.
        pub(crate) const ACTIVE: u32 = 352;

        /// Element bytes of the stream's output.
        pub(crate) const P_OUT_ELEMENT: u32 = 360;

        pub(crate) const S_LOCALS: u32 = 384;

        pub(crate) const S_FRAME: u32 = S_LOCALS + 256 + REGION_BYTES;

        /// Parameter row of one stream: inputs, element bytes of each input,
        /// the SRAM offsets of the inputs and the output, units per
        /// slice, the byte offset of the stream's Main images in the
        /// Main data and their word count.
        pub(crate) const PARAM_SHIFT: u8 = 7;

        /// DMA tags of the first input, the second input and the output.
        pub(crate) const TAGS: [u64; 3] = [1, 2, 3];

        /// Widest search past the least unit count for a count that divides the
        /// units.
        pub(crate) const UNIT_SEARCH: u16 = 31;

        pub const STACK_BYTES: usize =
            S_FRAME as usize + crate::compiler::native_core::STACK_BYTES + 64;

        // RMSNorm rows on the lead PE's 64 slices: the core keeps the source's
        // lane-order FP32 square sums and `1 / sqrt(sum / width + epsilon)`;
        // the vector units compute `y = bf16(x · inverse)` and `bf16(y
        // · gamma)`. Slice r holds row r of a group of at most
        // NORM_GROUP rows: the BF16 row, its FP32 widening, a run of
        // the row's inverse and the gamma row.
        pub(crate) const NX: u32 = 0;

        pub(crate) const NXW: u32 = 0x1_0000;

        pub(crate) const NI: u32 = 0x2_0000;

        pub(crate) const NY: u32 = 0x3_0000;

        pub(crate) const NG: u32 = 0x3_8000;

        pub(crate) const NZ: u32 = 0x4_0000;

        /// Widest normalized row: 32 units of 128 elements.
        pub(crate) const NORM_MAX_WIDTH: u64 = 4096;

        pub(crate) const LOCAL_WINDOW: u64 = 0x1000_0000;

        // Frame words after the saved X19..X30.
        pub(crate) const N_IN: u32 = 96;

        pub(crate) const N_GAMMA: u32 = 104;

        pub(crate) const N_OUT: u32 = 112;

        pub(crate) const N_LEFT: u32 = 120;

        pub(crate) const N_WIDTH: u32 = 128;

        pub(crate) const N_UNITS: u32 = 136;

        pub(crate) const N_ROWB: u32 = 144;

        pub(crate) const N_GROUP: u32 = 152;

        pub(crate) const N_REGION: u32 = 160;

        // Region: four descriptors, three Mains, NORM_GROUP inverse patterns of
        // 256 bytes.
        pub(crate) const N_DESCRIPTORS: u64 = 0;

        pub(crate) const N_MAINS: u64 = 1024;

        pub(crate) const N_PATTERNS: u64 = 5120;

        /// Rows per batch: one row per slice of the lead PE.
        pub(crate) const NORM_GROUP: u64 = 32;

        /// Calls of at most this many rows run the core body: about 4 µs per
        /// row against a slice batch of about 12 µs plus 1.6 µs per
        /// row.
        pub const CORE_NORM_ROWS: u64 = 4;

        pub(crate) const N_REGION_BYTES: u32 = 5120 + NORM_GROUP as u32 * 256;

        pub(crate) const N_FRAME: u32 = LOCALS + 256 + N_REGION_BYTES;

        /// Native stack of the RMSNorm body and its core fallback.
        pub const NORM_STACK_BYTES: usize = N_FRAME as usize
            + crate::compiler::native_core::NORM_STACK_BYTES
            + 64;

        // Ranged RMSNorm on the slices: the core's inverse runs feed an FP32
        // scale product, whose FP32 rows multiply the widened gamma
        // before one BF16 rounding. Slice r also holds the FP32
        // products (NY, 16 KiB) and the widened gamma (NGW).
        pub(crate) const NGW: u32 = 0x5_0000;

        pub(crate) const R_DESCRIPTORS: u64 = 0;

        pub(crate) const R_MAINS: u64 = 1024;

        /// Four Main images.
        pub(crate) const R_RUN_ARGS: u64 = R_MAINS + 4 * MAIN_STEP;

        /// The inverse routine's argument table: seven slots and epsilon at
        /// byte 256.
        pub(crate) const RUN_ARG_EPSILON: u32 = 256;

        pub(crate) const R_RUNS: u64 = R_RUN_ARGS + 512;

        /// Bytes of one of the two inverse run sets.
        pub(crate) const RUN_SET: u64 =
            NORM_GROUP * crate::compiler::native_core::INVERSE_RUN_BYTES;

        pub(crate) const R_REGION_BYTES: u32 = (R_RUNS + 2 * RUN_SET) as u32;

        // Frame words beyond the shared norm words.
        pub(crate) const N_PARTIALS: u32 = 168;

        pub(crate) const N_MIRRORED: u32 = 176;

        pub(crate) const N_EPSILON: u32 = 184;

        /// CNTVCT of the last phase mark ([`norm_phase_base`]).
        pub(crate) const N_TICKS: u32 = 192;

        /// The run set of the group being prepared, 1 while a batch is in
        /// flight, and that batch's output span.
        pub(crate) const N_PARITY: u32 = 200;

        pub(crate) const N_PENDING: u32 = 208;

        pub(crate) const N_PREV_OUT: u32 = 216;

        pub(crate) const N_PREV_BYTES: u32 = 224;

        pub(crate) const R_FRAME: u32 = LOCALS + 256 + R_REGION_BYTES;

        pub const RANGED_NORM_STACK_BYTES: usize = max_usize(
            R_FRAME as usize + crate::compiler::native_core::RANGED_STACK_BYTES,
            V_FRAME as usize,
        ) + 64;

        // Vector-unit square sums: eight rows per even lead slice, its odd
        // partner slice zero (the reduce adds slice pairs). A batch of
        // up to V_BATCH rows moves into VX; the square-sum Mains commit
        // each row's range partials `fp32(sum / width)` (mirrored:
        // four-column blocks folded (s0 + s3) + (s1 + s2), added in
        // block order; sequential: the transpose engine turns the rows
        // into column entries of eight rows and each lane adds
        // its row's squares in column order) and the partials move to the
        // frame; the core adds `epsilon / partials` to each partial,
        // folds them in range order and writes each row's `1 /
        // sqrt(total)` as a 256-byte run; the scale Mains then compute
        // `bf16((x · inverse) · gamma)` over the rows in place in the
        // slices.
        pub(crate) const VX: u32 = 0x0_0000;

        pub(crate) const VT: u32 = 0x0_8000;

        pub(crate) const VP: u32 = 0x1_0000;

        pub(crate) const VXW: u32 = 0x1_8000;

        pub(crate) const VI: u32 = 0x2_0000;

        pub(crate) const VY: u32 = 0x2_8000;

        pub(crate) const VG: u32 = 0x3_0000;

        pub(crate) const VGW: u32 = 0x3_8000;

        pub(crate) const VZ: u32 = 0x4_0000;

        /// Rows of one slice and of one batch; widest row (each region holds
        /// eight FP32 rows in 32 KiB).
        pub(crate) const V_SLICE_ROWS: u64 = 8;

        pub(crate) const V_BATCH: u64 = 128;

        pub(crate) const V_MAX_WIDTH: u64 = 1024;

        // Frame words after the saved X19..X30.
        pub(crate) const V_IN: u32 = 96;

        pub(crate) const V_GAMMA: u32 = 104;

        pub(crate) const V_OUT: u32 = 112;

        pub(crate) const V_LEFT: u32 = 120;

        pub(crate) const V_WIDTH: u32 = 128;

        pub(crate) const V_ROWB: u32 = 136;

        pub(crate) const V_PARTS: u32 = 144;

        pub(crate) const V_MIRROR: u32 = 152;

        pub(crate) const V_EPS: u32 = 160;

        pub(crate) const V_REGION: u32 = 168;

        pub(crate) const V_ROWS: u32 = 176;

        pub(crate) const V_PBYTES: u32 = 184;

        pub(crate) const V_ROW_STRIDE: u32 = 192;

        pub(crate) const V_PART_STRIDE: u32 = 200;

        /// CNTVCT of the last phase mark ([`norm_phase_base`]).
        pub(crate) const V_TICKS: u32 = 208;

        /// The lead PE window and the spread scale pass's rows per PE.
        pub(crate) const V_WINDOW: u32 = 216;

        pub(crate) const V_SHARE: u32 = 224;

        /// The square-sum batch's queue tail while the scale descriptors take
        /// shape.
        pub(crate) const V_TAIL: u32 = 232;

        /// Per-PE DMA_W slot words of the spread scale pass, 32 bytes each.
        pub(crate) const V_SL_X: u32 = 272;

        pub(crate) const V_SL_R: u32 = 304;

        pub(crate) const V_SL_G: u32 = 336;

        pub(crate) const V_SL_O: u32 = 368;

        // Region: eight descriptors, seven Main images, a zero block, the
        // partials of a batch (16 slices of at most 1 KiB) and its
        // inverse runs.
        pub(crate) const VR_DESC: u64 = 0;

        pub(crate) const V_MAINS: usize = 7;

        pub(crate) const VR_MAINS: u64 = 2048;

        pub(crate) const VR_ZERO: u64 =
            (VR_MAINS + V_MAINS as u64 * MAIN_STEP).next_multiple_of(256);

        pub(crate) const VR_PARTIALS: u64 = VR_ZERO + 256;

        pub(crate) const VR_RUNS: u64 =
            VR_PARTIALS + V_BATCH / V_SLICE_ROWS * 1024;

        /// The spread scale pass's descriptors: x rows, inverse runs, gamma and
        /// results, one per fused PE each.
        pub(crate) const VR_SPREAD: u64 = VR_RUNS + V_BATCH * 256;

        pub(crate) const VR_BYTES: u32 =
            (VR_SPREAD + 4 * MAX_PES as u64 * 256) as u32;

        /// Scalar words of the partials path below its region.
        pub(crate) const V_LOCALS: u32 = 512;

        pub(crate) const V_FRAME: u32 = V_LOCALS + 256 + VR_BYTES;

        // Pair rotations (RoPE) of row groups on the lead PE's slices. Slice r
        // holds row r of a batch of at most PAIR_ROWS rows: the BF16
        // row X, the row with the halves of every group swapped (Xs)
        // and two coefficient rows, each pair's (a, d) and (b, c)
        // repeated for every group (K1, K2). The FMA multiplies X·K1
        // and Xs·K2 into FP32 runs; Clip Add sums them and Commit
        // rounds once to BF16, the source's `bf16(l·a + r·b)` and `bf16(l·c +
        // r·d)`: a BF16 product is exact in FP32, so the sum is the
        // only rounding before the BF16 one.
        pub(crate) const PX: u32 = 0;

        pub(crate) const PXS: u32 = 0x8000;

        pub(crate) const PK1: u32 = 0x1_0000;

        pub(crate) const PK2: u32 = 0x1_8000;

        pub(crate) const PP1: u32 = 0x2_0000;

        pub(crate) const PP2: u32 = 0x3_0000;

        pub(crate) const POUT: u32 = 0x4_0000;

        /// Rows of one PE in a batch: one slice each.
        pub(crate) const PAIR_ROWS: u64 = 64;

        /// Fused PEs of a batch; each takes a run of the batch's rows on its
        /// own slices.
        pub(crate) const PAIR_PES: u64 = 4;

        /// Rows of one batch over every PE.
        pub(crate) const PAIR_BATCH: u64 = 128;

        /// Elements below which a call keeps the core body: 8 rows of 896 took
        /// 15.6 µs on the slices and 14.3 µs on the core, 64 rows of 128 17.5
        /// µs and 21.4 µs (`benchmarks/
        /// rngd-rope-vector-20261003T010100`).
        pub const CORE_PAIR_ELEMENTS: u64 = 8192;

        /// Units of 128 elements a row holds at most (the FP32 runs' SRAM
        /// areas).
        pub(crate) const PAIR_UNITS: u64 = 16;

        /// Widest row the vector pair body admits, in elements.
        pub const PAIR_ROW_ELEMENTS: u64 = PAIR_UNITS * 128;

        // Frame words.
        pub(crate) const Q_IN: u32 = 96;

        pub(crate) const Q_COEF: u32 = 104;

        pub(crate) const Q_OUT: u32 = 112;

        pub(crate) const Q_PAIRS: u32 = 120;

        pub(crate) const Q_GROUPS: u32 = 128;

        pub(crate) const Q_LEFT: u32 = 136;

        pub(crate) const Q_ROWB: u32 = 144;

        pub(crate) const Q_UNITS: u32 = 152;

        pub(crate) const Q_BATCH: u32 = 160;

        pub(crate) const Q_REGION: u32 = 168;

        pub(crate) const Q_KB: u32 = 176;

        /// The lead PE window and the batch rows of each PE.
        pub(crate) const Q_WINDOW: u32 = 184;

        pub(crate) const Q_PE_ROWS: u32 = 192;

        /// Slot tables of the six transfers (X, Xs right halves, Xs left
        /// halves, K1, K2, out), one 8-byte slot per PE.
        pub(crate) const Q_SLOTS: u32 = 200;

        pub(crate) const Q_LOCALS: u32 =
            (Q_SLOTS + 6 * 8 * PAIR_PES as u32).next_multiple_of(16);

        // Region: six descriptors per PE, three Main images, the K1 and K2
        // staging rows.
        pub(crate) const QR_DESCRIPTORS: u64 = 0;

        pub(crate) const QR_MAINS: u64 = 6 * 256 * PAIR_PES;

        pub(crate) const QR_K1: u64 =
            QR_MAINS + 3 * MAIN_STEP + 256 - (QR_MAINS + 3 * MAIN_STEP) % 256;

        pub(crate) const PAIR_KB: u64 = 256;

        pub(crate) const QR_K2: u64 = QR_K1 + PAIR_BATCH * PAIR_KB;

        pub(crate) const QR_BYTES: u32 = (QR_K2 + PAIR_BATCH * PAIR_KB) as u32;

        pub(crate) const Q_FRAME: u32 = Q_LOCALS + 256 + QR_BYTES;

        /// Native stack of the pair-rotation body and its core fallback.
        pub const PAIR_STACK_BYTES: usize = Q_FRAME as usize + 160;
    }

    pub(crate) mod native_task {

        pub(crate) const SAVED_CONTEXT_BYTES: u16 = 112;

        /// Lowest SCM byte of the serving firmware's Normal WB task window,
        /// which ends at the incoming task stack 0x360000.
        pub(crate) const SCM_STACK_FLOOR: u64 = 0x31_4000;

        /// Counters of the memory probe: one `{count, ticks}` pair per access
        /// kind.
        pub(crate) const PROBE_COUNTERS: u64 = 0x40_f800;

        /// Scratch of the probe's IPC-window accesses (queue 60).
        pub(crate) const PROBE_IPC: u64 = 0x40_f000;
    }

    pub(crate) mod native_vector {
        use crate::compiler::{
            device::NativeDeviceTask,
            device_vector,
            isa::{
                Condition, Label, RngdAssembler, TUC_YIELD_STACK_BYTES,
                TucCommand, TucOperand, Width,
            },
        };

        pub(crate) const FRAME_BYTES: usize = 96;

        pub const STACK_BYTES: usize = FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        /// Two 32-byte DMA packets, beginning at a 32-byte-aligned guest
        /// address.
        pub const WORKSPACE_BYTES: u64 = 64;

        /// One input and one output packet for each physical vector slice.
        pub const VECTOR_WORKSPACE_BYTES: u64 =
            2 * device_vector::PHYSICAL_SLICES * device_vector::PACKET_BYTES;

        pub(crate) const VECTOR_BATCH_ELEMENTS: u64 =
            device_vector::PHYSICAL_SLICES
                * device_vector::FP32_LANES_PER_PACKET;

        pub(crate) const VECTOR_OUTPUT_OFFSET: u64 = VECTOR_WORKSPACE_BYTES / 2;

        /// Callee-saved registers, current array pointers, and packet counters.
        pub(crate) const VECTOR_FRAME_BYTES: usize = 128;

        pub const VECTOR_STACK_BYTES: usize =
            VECTOR_FRAME_BYTES + TUC_YIELD_STACK_BYTES;
    }

    pub(crate) mod source {
        pub(crate) mod differential {

            use crate::compiler::source::differential::{
                CaseStyle, DifferentialCase,
            };

            /// Random rows, edge values, then a second random draw that the
            /// runtime writes over the first draw's host buffers
            /// and tensor identities.
            pub const DIFFERENTIAL_CASES: [DifferentialCase; 3] = [
                DifferentialCase {
                    seed: 0x9e37_79b9_7f4a_7c15,
                    style: CaseStyle::Random,
                    distinct_rows: 2,
                },
                DifferentialCase {
                    seed: 0xd1b5_4a32_d192_ed03,
                    style: CaseStyle::Edge,
                    distinct_rows: 2,
                },
                DifferentialCase {
                    seed: 0x8cb9_2ba7_2f3d_8dd7,
                    style: CaseStyle::Random,
                    distinct_rows: 1,
                },
            ];

            /// Finite values whose reductions stay finite over every Qwen-sized
            /// contraction: signed zeros, unit values, binade edges and
            /// subnormals.
            pub(crate) const EDGE_VALUES: [f64; 12] = [
                0.0,
                -0.0,
                1.0,
                -1.0,
                0.5,
                -2.0,
                1.0e-30,
                -1.0e-30,
                64.0,
                -64.0,
                1.1754942e-38,
                3.0,
            ];

            /// Rows of a stage the agreement bounds hold for unwidened.
            pub const DEPTH_ROWS: usize = 128;
        }
    }

    pub(crate) mod telemetry {

        /// Counter area: the phase pairs past the matrix bodies' sixteen in IPC
        /// queue 56, up to the end of the queues.
        pub(crate) const AREA_START: u64 = 0x40_e100;

        pub(crate) const AREA_END: u64 = 0x41_0000;
    }

    pub(crate) mod trace {

        /// Argument words a words-protocol trace reads from the array register
        /// 0 names.
        pub const MAX_WORDS: usize = 48;

        pub(crate) const PAGE: u64 = 4096;

        /// Private stack window of a words-protocol call: register 0 names its
        /// argument array, so its frame stands outside guest memory.
        pub(crate) const STACK_TOP: u64 = 1 << 39;

        /// Statements one trace evaluates before it stops.
        pub(crate) const TRACE_STATEMENTS: u64 = 1 << 30;

        /// Iterations one stood-in loop may count.
        pub(crate) const TRIP_LIMIT: i128 = 1 << 40;

        /// Calls nested inside one trace.
        pub(crate) const DEPTH: u32 = 4096;

        /// Lane of a value that addresses no argument word.
        pub(crate) const NONE: u32 = u32::MAX;

        /// Lane of the argument array of a words-protocol call.
        pub(crate) const ARRAY: u32 = u32::MAX - 1;

        /// Lane of the call's own frame.
        pub(crate) const STACK: u32 = u32::MAX - 2;

        /// Lanes of fresh allocations start here.
        pub(crate) const FRESH: u32 = 1 << 30;

        /// Bytes of the fresh window a 32-bit image whose memory spans its
        /// whole address space keeps below its private stack.
        pub(crate) const FRESH_BELOW_STACK: u64 = 1 << 28;

        /// Bytes of one frame operand a replay carries as a constant at most.
        pub(crate) const FRAME_CONSTANT_BYTES: u64 = 1 << 16;

        /// Bytes past which a bulk copy keeps no cell origins: a copy of
        /// argument structures stays below it.
        pub(crate) const ORIGIN_BYTES: u64 = 1 << 16;

        /// Statements one guest allocation may take.
        pub(crate) const ALLOCATION_STATEMENTS: u64 = 1 << 24;

        /// The bytes [`identity_backing`] compares before it reads a whole
        /// span.
        pub(crate) const BACKING_PROBE: u64 = 64;

        /// The bytes [`identity_backing`] reads at a time.
        pub(crate) const BACKING_CHUNK: u64 = 64 << 20;
    }
}

#[cfg(feature = "std")]
pub(crate) mod lift {

    pub(crate) mod access {

        /// How deep one affine reading looks through operations.
        pub(crate) const DEPTH: u32 = 64;
    }

    pub(crate) mod elemental {

        /// The top of the scratch stack an elemental record runs on.
        pub(crate) const SCRATCH_STACK: u64 = 0x7000_0000;
    }

    pub(crate) mod eval {

        pub(crate) const NARROW_SIGN: u64 = 0x8000_0000;

        pub(crate) const WIDE_SIGN: u64 = 1 << 63;

        pub(crate) const DEPTH: u32 = 4096;
    }

    pub(crate) mod format {

        /// Every format the lift reads.
        pub const FORMATS: &[Format] = &[
            float("f64", 11, 52, true, NanForm::Ieee, None),
            float("f32", 8, 23, true, NanForm::Ieee, None),
            float("bf16", 8, 7, true, NanForm::Ieee, None),
            float("f16", 5, 10, true, NanForm::Ieee, None),
            float("f8e4m3", 4, 3, false, NanForm::AllOnes, None),
            float("f8e5m2", 5, 2, true, NanForm::Ieee, None),
            Format {
                name: "e8m0",
                bits: 8,
                exponent: 8,
                mantissa: 0,
                bias: 127,
                signed: false,
                infinity: false,
                nan: NanForm::AllOnes,
                block: None,
            },
            float(
                "mxfp4",
                2,
                1,
                false,
                NanForm::Absent,
                Some(Block {
                    elements: 32,
                    scale: "e8m0",
                }),
            ),
            float(
                "mxfp6e2m3",
                2,
                3,
                false,
                NanForm::Absent,
                Some(Block {
                    elements: 32,
                    scale: "e8m0",
                }),
            ),
            float(
                "mxfp6e3m2",
                3,
                2,
                false,
                NanForm::Absent,
                Some(Block {
                    elements: 32,
                    scale: "e8m0",
                }),
            ),
            float(
                "mxfp8e4m3",
                4,
                3,
                false,
                NanForm::AllOnes,
                Some(Block {
                    elements: 32,
                    scale: "e8m0",
                }),
            ),
            integer(
                "mxint8",
                8,
                true,
                Some(Block {
                    elements: 32,
                    scale: "e8m0",
                }),
            ),
            float(
                "nvfp4",
                2,
                1,
                false,
                NanForm::Absent,
                Some(Block {
                    elements: 16,
                    scale: "f8e4m3",
                }),
            ),
            integer("i4", 4, true, None),
            integer("u4", 4, false, None),
            integer("i8", 8, true, None),
            integer("u8", 8, false, None),
            integer("i16", 16, true, None),
            integer("u16", 16, false, None),
            integer("i32", 32, true, None),
            integer("u32", 32, false, None),
            integer("i64", 64, true, None),
            integer("u64", 64, false, None),
            integer("bool", 1, false, None),
        ];
    }

    pub(crate) mod ir {

        /// Registers per file.
        pub const REGISTERS: usize = 32;

        /// The stack pointer's integer register.
        pub const STACK: u8 = 30;

        /// Registers a call hands over and answers, in one order: integers,
        /// floats, vectors.
        pub const FILE: usize = 3 * REGISTERS;
    }

    pub(crate) mod observe {

        /// Bytes of one capture page.
        pub const PAGE: u64 = 4096;

        pub(crate) const WORDS: usize = (PAGE / 64) as usize;

        /// Pages one capture may touch before it is given up.
        pub(crate) const CAPTURE_PAGES: usize = 1 << 16;

        /// Steps one capture may span before it is given up.
        pub(crate) const CAPTURE_STEPS: u64 = 400_000_000;

        /// Captures kept per record.
        pub(crate) const CAPTURES_PER_RECORD: u32 = 4;

        /// Steps between two flushes of the profile while the run stands
        /// between two invocations.
        pub(crate) const FLUSH_STEPS: u64 = 1 << 31;

        pub(crate) const MAGIC: &[u8; 8] = b"PLCAP\0\0\x01";
    }

    pub(crate) mod ssa {
        use crate::lift::{
            ir::{
                Bank, Bin, Callee, Element, FILE, Kind, Loop, LoopExit, Mem,
                Node, REGISTERS, Region, STACK, Stmt, Un, V, Wide, register_at,
                slot,
            },
            loops::{Edge, End, Shape, Unshaped},
        };

        /// The location a dispatch block chooses its successor by, past every
        /// register.
        pub(crate) const ROUTE: usize = FILE;

        /// Every location of a state: the registers and the route.
        pub(crate) const LOCATIONS: usize = FILE + 1;

        pub(crate) const RETURN: u32 = u32::MAX;
    }
}

#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) mod runtime {

    pub(crate) mod backend {
        use crate::{
            arch::furiosa::{Architecture, rngd},
            pci::Address,
            stage::{DeviceStage, PublicPort},
        };
        use std::{
            any::Any,
            fs, io,
            path::{Path, PathBuf},
            sync::{Arc, OnceLock},
            thread,
            time::{Duration, Instant},
        };

        /// The runtime target the RNGD class names.
        pub const TARGET: &str = "rngd";

        /// The longest a leased function takes to show a healthy management
        /// device of the own module.
        pub(crate) const READY_WAIT: Duration = Duration::from_secs(60);
    }

    pub(crate) mod claim {
        use crate::arch::furiosa::{Architecture, PCI_VENDOR_ID, rngd};
        use std::{
            fs,
            future::Future,
            io,
            path::{Path, PathBuf},
            thread,
            time::Duration,
        };

        /// The resource name of the class.
        pub const CLASS_NAME: &str = "furiosa.ai/rngd";

        pub(crate) const MODULE_FILE: &str = "furiosa_rngd.ko";

        pub(crate) const MODULE_AUTHOR: &[u8] = b"author=Connected Data Lake\0";

        /// A resident stage task holds its PE for as long as its bucket's work
        /// takes: the long-context attention buckets run for minutes on
        /// the PE cores, so the module's per-request deadline is one
        /// hour.
        pub(crate) const MODULE_PARAMETERS: &str = "ipc_timeout_ms=3600000";

        pub(crate) const READY_WAIT: Duration = Duration::from_secs(60);

        /// The device record the own module publishes under each management
        /// device.
        pub(crate) const RECORD_ATTRIBUTES: [&str; 5] = [
            "hbm_bytes",
            "pe_count",
            "firmware_slots",
            "peer_windows",
            "atu_state",
        ];
    }

    pub(crate) mod driver {
        use std::{
            collections::BTreeMap,
            fs::{File, OpenOptions},
            io::{self, Read, Seek, SeekFrom, Write},
            os::fd::{AsRawFd, RawFd},
            path::{Path, PathBuf},
            time::{Duration, Instant},
        };

        /// Remote members one peer-group request carries beside the local card.
        pub const PEER_REMOTES: usize = 7;

        pub const HBM_BASE: u64 = 0xc0_0000_0000;

        pub const PE_MEMORY_BASE: u64 = HBM_BASE + (512 << 20);

        pub const PF_HBM_OFFSET: u64 = 256 << 20;

        pub const HBM_USABLE: u64 = (48 << 30) - (512 << 20);

        pub const MAX_PE_REQUEST: usize = 1000;

        pub const MAX_PE_REPLY: usize = 2032;

        /// How long a caller spins on the completion queue before it sleeps in
        /// the kernel. Queued PE work of one decode step and every DMA
        /// finish within it, so a waiting caller resumes on the
        /// completion itself instead of after the wake-up of a sleeping
        /// thread and its halted vCPU.
        pub(crate) const COMPLETION_SPIN: Duration = Duration::from_millis(50);

        /// Device-to-host spans of at least this many bytes land in the
        /// session's staging pages first.
        pub(crate) const STAGE_MIN: u64 = 16 << 10;

        /// Staging bytes: four 2 MiB pages.
        pub(crate) const STAGE_BYTES: usize = 8 << 20;

        pub(crate) const HUGE_PAGE: usize = 2 << 20;

        /// PE frequency limit while the core's clocks and resets are released.
        pub(crate) const PE_RELEASE_FREQUENCY: u32 = 500_000_000;
    }

    pub(crate) mod linear {

        /// The PE group the launcher runs on.
        pub(crate) const GROUP: usize = 0;

        /// Region alignment: one HBM GiB keeps the guest block inside one alias
        /// block.
        pub(crate) const REGION_ALIGNMENT: u64 = 1 << 30;

        /// Resident load alignment of the launcher program.
        pub(crate) const LOAD_ALIGNMENT: u64 = 256;

        /// Zero bytes one upload moves while the region clears.
        pub(crate) const ZERO_CHUNK: usize = 32 << 20;

        /// Transfers one scatter submission carries.
        pub(crate) const SCATTER_BATCH: usize = 512;
    }

    pub(crate) mod pe_bootstrap {
        use crate::runtime::wire;

        pub(crate) const BASE: u64 = 0x20_0000;

        pub(crate) const CONFIG: usize = 0x400;

        /// Identity translation tables the PE builds in its own SPM before
        /// enabling the MMU.
        pub(crate) const TABLES: u64 = 0x21_0000;

        pub(crate) const INPUT: u64 = 0x2a_0000;

        pub(crate) const STATE: u64 = 0x2b_0000;

        pub(crate) const TASKS: u64 = 0x2c_0000;

        pub(crate) const STACK: u64 = 0x2f_0000;

        pub(crate) const PROGRAM_CACHE: u64 = 0x10_0000;

        /// Task images past the first cache region live above the task stack
        /// window.
        pub(crate) const PROGRAM_CACHE_EXTRA: u64 = 0x36_0000;

        pub(crate) const PROGRAM_CACHE_LIMIT: u64 = 0x38_0000;

        /// The two PE SPM regions that keep task programs between runs,
        /// `[start, end)`. A task outside them streams its program to
        /// PE address 0 before each run.
        pub const PROGRAM_CACHE_REGIONS: [(u32, u32); 2] = [
            (PROGRAM_CACHE as u32, BASE as u32),
            (PROGRAM_CACHE_EXTRA as u32, PROGRAM_CACHE_LIMIT as u32),
        ];

        /// The task stack pointer at entry: the serving firmware's task ABI,
        /// whose Normal write-back window `[0x314000, 0x360000)` holds
        /// compiled frames and the SPM images their tensor-unit
        /// commands load.
        pub(crate) const TASK_STACK: u64 = 0x36_0000;

        pub(crate) const CACHED_TASKS: u64 = TASKS + 0x1_0000;

        pub(crate) const COMMAND_CACHE: u64 =
            INPUT - wire::COMMAND_CACHE_BYTES as u64;

        /// RUN_BATCH state words, relative to STATE: active flag, entry count,
        /// next entry, summed program copy ticks, summed task ticks,
        /// and the batch frame's queue header word for its single
        /// reply.
        pub(crate) const BATCH_ACTIVE: u32 = 0x100;

        pub(crate) const BATCH_COUNT: u32 = 0x108;

        pub(crate) const BATCH_NEXT: u32 = 0x110;

        pub(crate) const BATCH_COPY: u32 = 0x118;

        pub(crate) const BATCH_RUN: u32 = 0x120;

        pub(crate) const BATCH_HEADER: u32 = 0x128;

        /// The batch entries (task | slot << 32) leave the input frame here:
        /// each entry restores its remembered frame into the input
        /// frame.
        pub(crate) const BATCH_ENTRIES: u64 = STATE + 0x2000;

        pub(crate) const CQ: u64 = 0x50_0020_0000;

        /// HBM as the PE sees it: 48 GiB from [`super::driver::HBM_BASE`].
        pub(crate) const HBM_GIB: u64 = 48;

        /// Offset of the write-back cacheable HBM alias: the translation tables
        /// map VA `PA + HBM_WRITE_BACK_ALIAS` to every HBM GiB with
        /// MAIR index 1 (Normal write-back), beside the identity Device
        /// map every GiB keeps. A task reads and writes HBM through its
        /// PE caches at the alias.
        pub const HBM_WRITE_BACK_ALIAS: u64 = 0x10_0000_0000;

        pub(crate) const TUC: u64 = 0x0c00_0000;

        pub(crate) const SLICES: u64 = 0x0e00_0000;

        pub(crate) const SLICE_CONTROL: u64 = 0x0eff_0000;

        /// Boot stage and exception words in the PE's IPC tail, readable
        /// through BAR2.
        pub const BOOT_REPORT: u64 = 0x40_ffc0;

        /// TUC command cells (64 u32) then operand cells (64 u64) of the last
        /// failed command, in the lead PE's IPC range.
        pub const TUC_RING_REPORT: u64 = 0x40_f800;

        pub(crate) const EVENTS: u64 = TUC + 0x50;
    }

    pub(crate) mod pe_window {

        pub(crate) const PE_STRIDE: u64 = 0x2000_0000;

        pub(crate) const SPM_BYTES: u64 = 0x38_0000;

        pub(crate) const PEC_DOORBELL: u64 = 0x0080_0800;

        pub(crate) const PAGE: u64 = 4096;
    }

    pub(crate) mod sfr {

        pub(crate) const IMAGE_BASE: u64 = 0xffff_ffc0_1000_0000;

        pub(crate) const FIELDS_2026_2: FirmwareFields = FirmwareFields {
            mailbox: 0x834260,
            silicon: 0x834250,
            pe_config: 0x834210,
            nec: 0x834268,
            state: 0x838178,
            spm: 0x836e00,
            pec: 0x836d70,
            tdma: 0x838120,
        };

        pub(crate) const FIELDS_2026_3: FirmwareFields = FirmwareFields {
            mailbox: 0x833260,
            silicon: 0x833250,
            pe_config: 0x833210,
            nec: 0x833268,
            state: 0x8370d0,
            spm: 0x835d58,
            pec: 0x835cb8,
            tdma: 0x837078,
        };
    }

    pub(crate) mod target {

        /// The attribute the image loader writes the installed PE task cells
        /// into.
        pub const FIRMWARE_SLOTS: &str = "firmware_slots";
    }

    pub(crate) mod wire {

        pub const MAGIC: u32 = 0x304e_5450;

        pub const HEADER_BYTES: usize = 16;

        pub const REPLY_BYTES: usize = 16;

        pub const INIT: u16 = 1;

        pub const LOAD: u16 = 2;

        pub const RUN: u16 = 3;

        pub const COPY: u16 = 4;

        pub const RUN_COPIES: u16 = 5;

        pub const RUN_CACHED: u16 = 6;

        /// Runs remembered RUN frames one after another and answers once.
        pub const RUN_BATCH: u16 = 7;

        /// Entries one RUN_BATCH frame holds: 24 header bytes and one u64 per
        /// entry.
        pub const BATCH_LIMIT: usize = (1000 - 24) / 8;

        /// Names the PE program cache address of each listed task: the PE keeps
        /// the task's program there, and a task listed at address 0
        /// streams its program before each run. From the first PLACE
        /// on, the host owns every placement.
        pub const PLACE: u16 = 8;

        pub const COMMAND_CACHE_BYTES: usize = 256 * 1024;

        /// Argument words one RUN frame carries in place.
        pub const FRAME_ARGV: usize = 122;

        /// A RUN frame whose two argument words are `[ARGV_MARKER, count]`
        /// hands the task `count` words at [`ARGV_AREA`]: the frame's
        /// copy records write them there before the task enters.
        pub const ARGV_MARKER: u64 = 0x5344_524f_5756_4752;

        /// PE SPM bytes past the reply frame that hold a task's argument words.
        pub const ARGV_AREA: u64 = 0x2a_1000;

        /// Argument words [`ARGV_AREA`] holds.
        pub const ARGV_LIMIT: usize = (0x2b_0000 - 0x2a_1000) / 8;

        pub const TASK_LIMIT: u32 = 4096;
    }

    pub(crate) mod write_watch {

        pub(crate) const PAGE: u64 = 4096;

        pub(crate) const UFFD_API: u64 = 0xaa;

        pub(crate) const UFFD_USER_MODE_ONLY: libc::c_int = 1;

        pub(crate) const UFFDIO_API: libc::c_ulong = 0xc018_aa3f;

        pub(crate) const UFFDIO_REGISTER: libc::c_ulong = 0xc020_aa00;

        pub(crate) const UFFDIO_WRITEPROTECT: libc::c_ulong = 0xc018_aa06;

        pub(crate) const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;

        pub(crate) const UFFDIO_WRITEPROTECT_MODE_WP: u64 = 1 << 0;

        pub(crate) const UFFD_FEATURE_WP_UNPOPULATED: u64 = 1 << 13;

        pub(crate) const UFFD_FEATURE_WP_ASYNC: u64 = 1 << 15;

        pub(crate) const PAGEMAP_SCAN: libc::c_ulong = 0xc060_6610;

        pub(crate) const PM_SCAN_WP_MATCHING: u64 = 1 << 0;

        pub(crate) const PM_SCAN_CHECK_WPASYNC: u64 = 1 << 1;

        pub(crate) const PAGE_IS_WRITTEN: u64 = 1 << 1;

        pub(crate) const REGIONS: usize = 64;

        pub(crate) const HUGE: u64 = 2 << 20;

        pub(crate) const MADV_COLLAPSE: libc::c_int = 25;
    }
}

#[cfg(feature = "std")]
pub(crate) mod schedule {

    pub(crate) mod domain {

        /// Guest address of the block's first byte: clear of zero, 4 KiB
        /// aligned.
        pub(crate) const BLOCK_BASE: u64 = 0x10_0000;

        /// Object alignment in the block.
        pub(crate) const ALIGN: u64 = 256;

        /// Bytes of an object holding pointers and scalars.
        pub(crate) const CELLS: u64 = 4096;

        /// Largest block a call places.
        pub(crate) const MAX_BLOCK: u64 = 1 << 30;
    }

    pub(crate) mod eval {

        /// Points one evaluation runs at most.
        pub const MAX_POINTS: u64 = 1 << 28;
    }
}

#[cfg(feature = "std")]
pub(crate) mod target {

    /// The cell a program yields and leaves through.
    pub const YIELD: &str = "yield";

    /// The cell a program starts a peer transfer through.
    pub const PEER_DMA: &str = "peer_dma";

    pub(crate) mod cost {

        /// Band of a fit over every band of its class and element type.
        pub const ALL_BANDS: i32 = i32::MAX;
    }

    pub(crate) mod numerics {

        /// Guard bits of the root alignment (MAC_FP32.md).
        pub(crate) const GUARD: u32 = 14;
    }
}
