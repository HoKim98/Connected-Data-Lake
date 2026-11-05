//! Every constant this crate defines.

pub(crate) mod arch {
    pub(crate) mod furiosa {
        /// PCI vendor ID of every Furiosa card.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const PCI_VENDOR_ID: u16 = 0x1ed2;

        pub(crate) mod rngd {
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const MANAGEMENT_CLASS: &str = "rngd_mgmt";

            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const HEALTH_ATTRIBUTE: &str = "device_state";

            /// The reading of [`HEALTH_ATTRIBUTE`] on a healthy card.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const HEALTHY: &str = "0";

            /// PCI device id of an RNGD physical function.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const PCI_DEVICE_ID: u16 = 0x0001;

            /// The kernel module and driver name that serves RNGD functions.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const MODULE: &str = "furiosa_rngd";

            /// The parameter only the own build of [`MODULE`] carries.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const OWN_PARAMETER: &str = "io_metrics";

            /// The management-device attribute listing one line per processing
            /// element, `0` for an idle one.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const OCCUPANCY: &str = "pe_occupancy";

            /// The management-device attribute naming the PCI function behind
            /// it.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const BUSNAME: &str = "busname";

            /// Processing elements of one hardware cluster; PE groups follow
            /// it.
            pub(crate) const CLUSTER_PES: u32 = 4;

            /// Tensor slices of one processing element, each with its matrix
            /// (DPE) and vector unit.
            pub(crate) const SLICES: u32 = 64;

            /// PE-local scratch memory (SCM) bytes of one processing element.
            pub(crate) const SCM_BYTES: u64 = 0x10_0000;

            /// Ticks per second of the PE's CNTVCT counter; CNTFRQ reads 0 on
            /// the PE.
            pub(crate) const COUNTER_HZ: u64 = 25_000_000;

            /// Page of the PE task ABI cells: the firmware, or the own PE
            /// runtime, keeps one service pointer or value in each
            /// cell (PE_CALLBACK_ABI.md).
            pub(crate) const TASK_CELL_PAGE: u64 = 0xf_b000;

            /// Name and page offset of each task ABI cell.
            pub(crate) const TASK_CELLS: [(&str, u64); 10] = [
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
            pub(crate) const TASK_ABI: &str = "pe-task";

            /// The `boot_layout` descriptors of the management firmware
            /// releases whose PE control tables the architecture
            /// knows: where each release keeps the silicon word,
            /// the NEC, PE state, reserved-slice, PEC, core and SRAM
            /// resource tables, and the PEC enable word. A card of another
            /// release takes its descriptor from the store
            /// ([`BOOT_LAYOUT_OBJECT`]).
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const BOOT_LAYOUTS: [&str; 2] = [
                "release=2026.2.2 silicon=0x834250 nec=0x834268 state=0x838178 reserved=0x836f80 pec=0x836d70 core=0x836db8 \
                 sram_resource=0x836e00 pec_enable=0xc0000f",
                "release=2026.3.0 silicon=0x833250 nec=0x833268 state=0x8370d0 reserved=0x835ed8 pec=0x835cb8 core=0x835d00 \
                 sram_resource=0x835d58 pec_enable=0xc00007",
            ];

            /// The store file a release's `boot_layout` descriptor lives in,
            /// with `{release}` standing for the firmware release.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const BOOT_LAYOUT_OBJECT: &str =
                "firmware/rngd/{release}/boot_layout";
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

        pub(crate) const LEAF_PHASE_SLOT: u64 = 16;

        /// Placement-word offsets relative to [`ChipPlacement::words`].
        pub(crate) const PLACEMENT_CHIP: u64 = 0;

        pub(crate) const PLACEMENT_SHARED: u64 = 8;

        /// Linear-memory bytes of the placement words.
        pub(crate) const PLACEMENT_BYTES: u64 = 256;

        /// PEs of one RNGD cluster, the fused group one stage image drives.
        pub(crate) const CLUSTER_PES: u64 = 4;

        /// A stage linear memory of at least `PARTED_LINEAR` bytes whose
        /// data image and tail each take at most one `PARTED_SHARE`-th of it
        /// carries those two parts alone.
        pub(crate) const PARTED_LINEAR: u64 = 1 << 30;

        pub(crate) const PARTED_SHARE: u64 = 4;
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
                pub(crate) const DENSE_WIDTHS: [u64; 3] = [64, 128, 256];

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
                pub(crate) const DENSE_WORKSPACE: u64 = 16 << 20;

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
                /// `benchmarks/rngd-*-gateway-lengths-*`).
                /// From 128 positions the row path falls behind: one decode row
                /// took 91 µs dense against 135 µs, 132 µs
                /// against 1643 µs at 200 (`benchmarks/
                /// rngd-attention-repeat-*`).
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
        use crate::compiler::device_reduce;

        pub(crate) const CANDIDATES: u64 =
            device_reduce::PACKETS * device_reduce::PACKET_ELEMENTS;

        pub(crate) const INPUT_BYTES: u64 = device_reduce::INPUT_BYTES;

        pub(crate) const OUTPUT_BYTES: u64 = device_reduce::OUTPUT_BYTES;
    }

    pub(crate) mod device_compare {
        /// The caller publishes the right FP32 operand in this scalar SFR word.
        pub(crate) const THRESHOLD_OFFSET: u32 = 0x238;
    }

    pub(crate) mod device_pairwise {
        use super::device_vector;

        pub(crate) const PACKET_SPAN: u64 =
            device_vector::PHYSICAL_SLICES * device_vector::PACKET_BYTES;

        pub(crate) const BATCH_PAIRS: u64 = device_vector::PHYSICAL_SLICES
            * device_vector::FP32_LANES_PER_PACKET
            / 2;

        pub(crate) const WORKSPACE_BYTES: u64 = PACKET_SPAN * 6;
    }

    pub(crate) mod device_reduce {
        pub(crate) const PACKET_ELEMENTS: u64 = 4;

        pub(crate) const PACKETS: u64 = 64;

        pub(crate) const INPUT_BYTES: u64 = PACKET_ELEMENTS * PACKETS * 4;

        pub(crate) const OUTPUT_BYTES: u64 = 32;
    }

    pub(crate) mod device_vector {
        pub(crate) const PHYSICAL_SLICES: u64 = 64;

        pub(crate) const FP32_LANES_PER_PACKET: u64 = 4;

        pub(crate) const PACKET_BYTES: u64 = 32;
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
        pub(crate) const TUC_YIELD_STACK_BYTES: usize = 160;
    }

    pub(crate) mod linear {
        /// The code a host-service stub stores into guest R0.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const HOST_STUB_CODE: u64 = 0xD0;

        /// Native status a lowered body returns after a trap.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const STATUS_TRAPPED: u64 = 1;

        /// `ic iallu` on entry (a new text).
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const FLAG_IC_IALLU: u64 = 1;

        /// `dc ivac` over the upload list on entry.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const FLAG_DISCARD_UPLOADS: u64 = 2;

        /// `dc civac` over every written granule after the body.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const FLAG_CLEAN_WRITTEN: u64 = 8;

        /// Call block bytes the launcher writes: native status, R0, R1, granule
        /// count.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const CALL_BLOCK_BYTES: usize = 32;

        /// Words of [`launcher`] before its exit; the words at
        /// [`LAUNCHER_CALLS`] call the cache-maintenance routine
        /// [`LAUNCHER_ROUTINE`].
        #[cfg(all(feature = "linux", target_os = "linux"))]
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
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const LAUNCHER_CALLS: [usize; 3] = [96, 99, 102];

        /// `dc civac` over `[x2, x2 + x3)` in 64-byte lines, then `dsb sy`.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const LAUNCHER_ROUTINE: [u32; 10] = [
            0xb4000103, 0x8b030043, 0x927ae442, 0xeb03005f, 0x54000082,
            0xd50b7e22, 0x91010042, 0x17fffffc, 0xd5033f9f, 0xd65f03c0,
        ];

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const MAGIC: &[u8; 8] = b"PTLINLF1";

        /// Most steps one reference call takes.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const REFERENCE_STEPS: u64 = 1 << 40;

        /// Guest page bytes of a reference copy.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const REFERENCE_PAGE: u64 = 4096;

        /// Launch word slots (u64 index) of the
        /// [`launcher`](crate::compiler::linear::launcher).
        pub(crate) mod word {
            /// Guest linear block VA (write-back alias): X1 of the entry.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const LINEAR: usize = 0;
            /// Text VA (write-back alias); the entry stub sits at byte 0.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const TEXT: usize = 1;
            /// Text offset of the record to enter: X2 of the entry.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const RECORD: usize = 2;
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const REGISTER_FILE: usize = 3;
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const REGISTER_BYTES: usize = 4;
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const STACK_TOP: usize = 5;
            /// Page log VA:
            /// [`PAGE_LOG_BYTES`](crate::compiler::linear::PAGE_LOG_BYTES)
            /// bytes, 0xff where unwritten.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const LOG: usize = 6;
            /// Written-granule list VA: one u32 granule index per written
            /// granule.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const LIST: usize = 7;
            /// Call block VA: native status, R0, R1, written granule count.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const CALL_BLOCK: usize = 8;
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const FLAGS: usize = 9;
            /// Upload list VA: (start VA, bytes) pairs the launcher discards
            /// from its caches before the body runs.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const UPLOADS: usize = 10;
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const UPLOAD_COUNT: usize = 11;
            /// Guest R30 at entry: the caller's guest stack pointer.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const STACK_POINTER: usize = 12;
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const ARGC: usize = 13;
            /// R0, R1, ... of the entry.
            #[cfg(all(feature = "linux", target_os = "linux"))]
            pub(crate) const ARGS: usize = 14;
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

                /// Bytes one whole step weighs beside the bytes its operands
                /// span, when a cluster takes it (`clusters::split`).
                pub(crate) const STEP_WEIGHT: u64 = 1 << 14;

                /// Bytes one step and one barrier weigh in a dealing's path
                /// (`clusters::split`): a step's transfers and Mains and a
                /// barrier's meeting take about the time an engine moves
                /// this many bytes in.
                pub(crate) const PATH_STEP: u64 = 1 << 20;

                pub(crate) const PATH_BARRIER: u64 = 1 << 20;

                /// Written operands of parted rows an elementwise row follows
                /// (`clusters::follow`), latest first.
                pub(crate) const PARTED_KEPT: usize = 16;

                /// Steps before a whole elementwise row whose whole
                /// elementwise writers of its inputs join its group
                /// (`clusters::gathered`).
                pub(crate) const GATHER_WINDOW: usize = 32;
            }

            pub(crate) mod dma {
                use crate::compiler::lower::rngd::{
                    dma::{elements, program},
                    rows,
                };

                /// The widest fragment one descriptor axis 0 moves.
                pub(crate) const MAX_FRAGMENT: u64 = 8192;

                /// The bytes of one descriptor.
                pub(crate) const DESCRIPTOR_BYTES: usize = 256;

                /// `DMA_W` steps between WAIT groups: 32 operand cells, half
                /// the ring's.
                pub(crate) const GROUP_STEPS: usize = 8;

                /// The fused engines one `DMA_W` drives.
                pub(crate) const ENGINES: u8 = 4;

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
                pub(crate) const TAIL: u64 = 32;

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
                pub(crate) const PROGRAMS: &[(&str, rows::Program)] =
                    &[("dma", program)];

                /// Element fragments past which a `Convert` (an element
                /// transpose) leaves the row to the programs
                /// after this one: the tensor unit's identity
                /// product and the vector transpose engine move elements
                /// faster.
                pub(crate) const ELEMENT_FRAGMENTS: u64 = 4096;

                /// The element transposes every other program leaves, as
                /// element fragments: the last entry of
                /// [`rows::programs`].
                pub(crate) const ELEMENT_PROGRAMS: &[(&str, rows::Program)] =
                    &[("dma-elements", elements)];
            }

            pub(crate) mod dpe {
                use crate::compiler::lower::rngd::{
                    dpe::{
                        attend_program, convolve_program, gemm_program,
                        grouped_program, transpose_program,
                    },
                    rows,
                };

                /// The unit programs of this module, for
                /// [`super::rows::programs`]: the `Gemm` and
                /// `Attend` rows on the DPE ([`gemm`], [`attend`]).
                pub(crate) const PROGRAMS: &[(&str, rows::Program)] = &[
                    ("dpe gemm", gemm_program),
                    ("dpe grouped", grouped_program),
                    ("dpe convolve", convolve_program),
                    ("dpe attend", attend_program),
                ];

                /// The element-transposing `Convert` rows on the DPE
                /// ([`transpose`]), for [`super::rows::programs`] past the
                /// DMA program and ahead of the vector maps.
                pub(crate) const TRANSPOSE_PROGRAMS: &[(
                    &str,
                    rows::Program,
                )] = &[("dpe transpose", transpose_program)];

                /// Selection products one transposing `Convert` takes at
                /// most.
                pub(crate) const TRANSPOSE_PRODUCTS: u64 = 16;

                /// Elements a selection product of a transposing `Convert`
                /// takes at least: the element fragments of 50-310 ns each
                /// it stands in for pass one product's run.
                pub(crate) const TRANSPOSE_ELEMENTS: u64 = 128;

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

                /// Keys of one flit: an `Attend` row's products take whole
                /// flits of keys, and keys off whole flits or sinks take one
                /// tail flit of score columns.
                pub(crate) const TAIL_KEYS: u64 = 16;

                /// Most score columns of one `Attend` row: the softmax row
                /// Mains' widest run.
                pub(crate) const MAX_KEYS: u64 = 4096;
            }

            pub(crate) mod fresh {
                /// Header bytes before the arena: bump, count and base words.
                pub(crate) const HEADER: u64 = 64;

                /// Bytes past the traced arena every call takes at most.
                pub(crate) const SLACK: u64 = 4096;

                /// Start alignment of arena allocations of at least this many
                /// bytes.
                pub(crate) const DEVICE_ALIGNMENT: u64 = 256;

                /// Bytes of the zero block a zeroed allocation copies from.
                pub(crate) const ZERO_BYTES: u64 = 64 * 1024;
            }

            pub(crate) mod reduce {
                use crate::compiler::lower::rngd::reduce::{
                    normalize_program, reduce_program, rotate_program,
                    scan_program, softmax_program, top_k_program,
                };
                use crate::compiler::lower::rngd::rows::Program;

                /// Slices of one PE.
                pub(crate) const SLICES: u64 = 64;

                /// Slice SRAM as the DMA engines and the Mains address it.
                pub(crate) const SLICE_WINDOW: u64 = 0x1000_0000;

                pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

                /// SRAM bytes of one slice the schedules place regions in.
                pub(crate) const SRAM_BYTES: u64 = 0x7_0000;

                /// Rows of at most this many columns take `LANE_ROWS` rows a
                /// slice.
                pub(crate) const NARROW_WIDTH: u64 = 64;

                /// Rows a slice whose FP32 statistics fill one flit: the
                /// slice's statistics leave as one 32-byte run (fragments
                /// below 32 bytes into HBM cost 50-310 ns each).
                pub(crate) const LANE_ROWS: u64 = 8;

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

                /// `TopK` rows the rank composition takes: at most
                /// `TOPK_WIDTH` columns (a lane a bit of the supplied
                /// 16-byte tag slot; a row's pairwise differences, 4·W²
                /// bytes, in one slice) and at most `TOPK_KEPT` values a row
                /// (the kept words in one flit).
                pub(crate) const TOPK_WIDTH: u64 = 128;

                pub(crate) const TOPK_KEPT: u64 = 8;

                /// Logic cluster unit XOR and its mode word's offset.
                pub(crate) const XOR: usize = 2;

                pub(crate) const AT_XOR: usize = 0x288;

                /// The supplied flip's XOR mode: scalar 0 where the lane's
                /// tag is clear, scalar 1 where it is set.
                pub(crate) const FLIP_MODE: u64 = 0x0000_0011_1000_0a01;

                /// The supplied rank count's AND mode (scalar 0 where the
                /// lane's tag is clear, scalar 1 where it is set) and its
                /// tensor-unit word (`+0xf8`).
                pub(crate) const COUNT_MODE: u64 = 0x0000_0011_1000_0a31;

                pub(crate) const COUNT_TENSOR: u32 = 0x0301_0208;

                /// FXP Add operation 4, the saturating difference, and the
                /// register-file reader modules FxpAdd and FxpMul.
                pub(crate) const SATURATING_SUB: u64 = 4;

                pub(crate) const READ_FXP_ADD: u8 = 0x06;

                pub(crate) const READ_FXP_MUL: u8 = 0x08;

                /// Compaction modes: the tag pass (mode 2, comparator 1)
                /// writes each lane's tag into the SRF slot `TAG_WRITE`
                /// names (`+0x248`); the keep pass (mode 1, comparator
                /// equal, ID 1, mask 1) reads them (`TAG_READ`, Branch
                /// `+0x230`) and moves the tagged lanes on, packed.
                pub(crate) const TAG: u16 = 0x0012;

                pub(crate) const KEEP: u16 = 0x1121;

                pub(crate) const TAG_WRITE: u64 = 0x0000_0010_0a40_0001;

                pub(crate) const TAG_READ: u64 = 0x0010_0a40_0000_0003;

                /// EXEC unit masks: fetch and vector units alone (the tag
                /// pass); fetch, vector, tensor and commit (the rank
                /// count).
                pub(crate) const VECTOR_TAGS: u16 = 0x0b;

                pub(crate) const VECTOR_TENSOR: u16 = 0x3b;

                /// The vector-unit row programs, in the order a stage asks
                /// them.
                pub(crate) const PROGRAMS: &[(&str, Program)] = &[
                    ("vector-softmax", softmax_program),
                    ("vector-normalize", normalize_program),
                    ("vector-reduce", reduce_program),
                    ("vector-rotate", rotate_program),
                    ("vector-scan", scan_program),
                    ("vector-topk", top_k_program),
                ];
            }

            pub(crate) mod replay {
                /// Arena allocations start on this boundary.
                pub(crate) const ALIGNMENT: u64 = 256;

                /// Elements one span of a two-level position `Reduce` folds
                /// (`Planned::split_positions`): a row wider than this folds
                /// span by span, then over the spans' extremes.
                pub(crate) const POSITION_SPAN: u64 = 4096;

                /// Elements of the widest temporary whose copy moves into its
                /// writers (`Planned::destinations`): the writers' coverage
                /// of it is counted element by element.
                pub(crate) const DESTINATION_ELEMENTS: u64 = 1 << 24;

                pub(crate) const F32: u64 = 1;

                pub(crate) const F64: u64 = 2;

                pub(crate) const BF16: u64 = 3;

                pub(crate) const F16: u64 = 4;

                pub(crate) const F8_E4M3: u64 = 5;

                pub(crate) const F8_E5M2: u64 = 6;

                pub(crate) const BOOL8: u64 = 12;

                /// The encoding of E2M1 codes (an MXFP4 factor's blocks).
                pub(crate) const E2M1: u64 = 13;

                pub(crate) const ROLE_READ: u64 = 1;

                pub(crate) const ROLE_WRITE: u64 = 2;

                /// Widest K of one part of a split matrix row: the matrix
                /// body's stationary width (`native_matmul`
                /// `stationary::MAX_K`).
                pub(crate) const DEPTH_PART: u64 = 1024;

                /// Deepest BF16 matrix row of one A row whose B walks N at
                /// unit stride that takes its FP32 products on the vector
                /// units (`Planned::small_depth_products`): the matrix body
                /// reads such a B as Bᵀ, one identity product per 64 columns.
                pub(crate) const SMALL_DEPTH: u64 = 8;

                /// Fewest elements a BF16 source walks at unit stride along
                /// an elementwise reader's innermost output axis for the
                /// reader to fetch it in place of its exact FP32 widening
                /// (64 bytes, a quarter flit row).
                pub(crate) const DIRECT_RUN: u64 = 32;

                /// Most outputs per row of a matrix row whose K splits: wider
                /// rows take the matrix body's K-group form
                /// whole.
                pub(crate) const NARROW_OUTPUTS: u64 = 128;

                /// Columns of one flit of a BF16 matrix row: the window of a
                /// selection product (`Planned::selection`) spans whole
                /// flits, and its output columns whole slices of them.
                pub(crate) const SELECTION_FLIT: u64 = 16;

                /// The boundary each window row of a selection product
                /// starts on: the matrix body's narrowest fragment.
                pub(crate) const SELECTION_ROW_ALIGN: u64 = 32;

                pub(crate) const I32: u64 = 10;

                pub(crate) const I64: u64 = 11;

                /// The integers FP32 holds exactly: a sum or a running count
                /// of integers stays below it in magnitude.
                pub(crate) const EXACT_INTEGERS: f64 = 16_777_216.0;

                /// The most points an integer sum over axes that stride past
                /// its kept unit-stride axis adds as element-wise runs.
                pub(crate) const SUMMED_POINTS: u64 = 16;

                /// Most elements one compaction ranks through FP32 positions
                /// and one indirect take (`dma` `MAX_INDICES`).
                pub(crate) const COMPACT_ELEMENTS: u64 = 8192;

                /// Attribute words of the rows the rewrites write.
                pub(crate) const BINARY_ADD: u64 = 0;

                pub(crate) const BINARY_SUB: u64 = 1;

                pub(crate) const BINARY_MUL: u64 = 2;

                pub(crate) const BINARY_DIV: u64 = 3;

                pub(crate) const BINARY_MIN: u64 = 5;

                pub(crate) const BINARY_NE: u64 = 11;

                pub(crate) const FOLD_SUM: u64 = 0;

                pub(crate) const FOLD_MAX: u64 = 2;

                pub(crate) const RUNNING_SUM: u64 = 0;

                pub(crate) const OUTSIDE_FAULT: u64 = 2;

                pub(crate) const COMBINE_ASSIGN: u64 = 0;

                pub(crate) const COMBINE_ADD: u64 = 1;

                pub(crate) const INDEXING_TAKE: u64 = 0;

                pub(crate) const INDEXING_ELEMENTWISE: u64 = 1;

                pub(crate) const FILL_CONSTANT: u64 = 0;

                pub(crate) const SELECTING_COORDINATES: u64 = 1;

                pub(crate) const SELECTING_POSITIONS: u64 = 2;

                /// The most guarded counts a `Compact` takes by ranks: the
                /// output's rows past them as sums over every element.
                pub(crate) const RANKED_COUNT: u64 = 16;

                /// Values of the runtime word one class stage spans at most:
                /// the class pass follows the call at each.
                pub(crate) const CLASS_VALUES: u64 = 1 << 16;

                /// The `MapBinary` comparisons and conjunction of a class
                /// stage's masks.
                pub(crate) const CLASS_BINARY_LT: u64 = 12;

                pub(crate) const CLASS_BINARY_GT: u64 = 14;

                pub(crate) const CLASS_BINARY_AND: u64 = 16;

                /// The `Reduce` folds whose identity a class stage's mask
                /// writes.
                pub(crate) const CLASS_FOLD_SUM: u64 = 0;

                pub(crate) const CLASS_FOLD_MAX: u64 = 2;

                pub(crate) const CLASS_FOLD_MIN: u64 = 3;

                pub(crate) const CLASS_FOLD_PROD: u64 = 4;

                pub(crate) const CLASS_FOLD_SUM_SQUARES: u64 = 5;

                pub(crate) const CLASS_FOLD_ANY: u64 = 6;

                pub(crate) const CLASS_FOLD_ALL: u64 = 7;

                pub(crate) const CLASS_FOLD_ARG_MAX: u64 = 8;

                pub(crate) const CLASS_FOLD_ARG_MIN: u64 = 9;

                pub(crate) const CLASS_FOLD_LOG_SUM_EXP: u64 = 10;

                /// Rows of the extent one block of a loop iteration at
                /// capacity runs: the rows the fused MXFP4 GEMV takes
                /// (`native_mxfp4::GEMV_MAX_ROWS`).
                pub(crate) const LIVE_BLOCK: u64 =
                    crate::consts::compiler::native_mxfp4::GEMV_MAX_ROWS;

                /// Blocks of `LIVE_BLOCK` rows a live iteration over a
                /// block-encoded matrix factor runs before its blocks double:
                /// the fused GEMV reads the factor's half byte per weight once
                /// per block, a dequantizing pass reads it, writes two BF16
                /// bytes and reads them again (four and a half bytes), so
                /// eight fused blocks stay below one dequantizing pass.
                pub(crate) const LIVE_FUSED_BLOCKS: u32 = 8;

                /// The list lengths an adding scatter's one-hot contraction
                /// takes are multiples of this: one flit of BF16 depth of the
                /// matrix body.
                pub(crate) const ONEHOT_DEPTH: u64 = 16;

                /// The `MapBinary` equality.
                pub(crate) const BINARY_EQ: u64 = 10;

                /// The `MapBinary` greater-or-equal: the comparisons hold the
                /// words from `BINARY_EQ` through it.
                pub(crate) const BINARY_GE: u64 = 15;
            }

            pub(crate) mod rows {
                use crate::compiler::lower::rngd::rows::Program;

                /// Alignment of the linear base, every port, the scratch span
                /// and the constants on the device.
                pub(crate) const BASE_ALIGN: u64 = 256;

                /// The engine's own programs: the stores of a stage's code take
                /// [`store`] directly.
                pub(crate) const ENGINE_PROGRAMS: &[(&str, Program)] = &[];

                /// Elementwise rows one vector chain takes at most
                /// (`vector::chain_program`).
                pub(crate) const CHAIN_ROWS: usize = 16;

                /// Steps past a chain the stage order looks through for a row
                /// that extends it (`rows::chained_order`), and rows past an
                /// elementwise row a replay looks through for its reader
                /// (`replay::Planned::chained_rows`).
                pub(crate) const CHAIN_LOOKAHEAD: usize = 8;

                /// Steps past a fused MXFP4 product the stage order looks
                /// through for the next one, and the bytes an elementwise row
                /// between them spans at most (`rows::early_product`).
                pub(crate) const EARLY_STEPS: usize = 4;

                pub(crate) const EARLY_ROW_BYTES: u64 = 64 << 10;

                /// Steps past the row that posts a layer's first fused MXFP4
                /// product's spans and rows the stage order looks through for
                /// that product (`rows::first_product`): none, so each fused
                /// product moves its own spans and rows (a post ahead of it
                /// stopped the second served call of the GPT-OSS-120B
                /// DecoderLayer prefill stage at its first Normalize).
                pub(crate) const FIRST_STEPS: usize = 0;

                /// Steps past a BF16 `Gemm` the stage order looks through for
                /// the fused MXFP4 product whose pair table it posts
                /// (`rows::table_product`): none, so each fused product
                /// moves its own pair table.
                pub(crate) const TABLE_STEPS: usize = 0;

                /// Steps past the row that posts a BF16 product's first panel
                /// the stage order looks through for that product
                /// (`rows::panel_product`).
                pub(crate) const PANEL_STEPS: usize = 16;

                /// Keys of the one-query kept `Attend` a posted first panel
                /// rides past (`rows::kept_attend`): the kept softmax pass
                /// takes at most 64 flits of 16 keys.
                pub(crate) const PASSED_ATTEND_KEYS: u64 = 1024;

                /// An empty DMA_W slot.
                pub(crate) const EMPTY_DMA: u64 = 0xffff_ffff;

                /// Main context 0's SFR image; context `c` sits `c <<
                /// MAIN_SHIFT` bytes past it, up to `MAIN_END`.
                pub(crate) const MAIN_SFR: u64 = 0xff_1000;

                pub(crate) const MAIN_SHIFT: u32 = 11;

                pub(crate) const MAIN_END: u64 = 0xff_2000;

                /// The TUC opcodes the turns of the Main contexts read:
                /// SETSFR, LOADSFR, EXEC.
                pub(crate) const OPCODE_SET: u32 = 2;

                pub(crate) const OPCODE_LOAD: u32 = 4;

                pub(crate) const OPCODE_EXEC: u32 = 16;

                /// The TUC opcode of WAIT and its DMA kind: a posted first
                /// panel stands right before the poster's first WAIT of that
                /// kind (`rows::compile`).
                pub(crate) const OPCODE_WAIT: u32 = 17;

                pub(crate) const WAIT_DMA: u32 = 1;

                /// Stage text bytes one PE task program holds beside its entry
                /// services: the task program spans at most 1
                /// MiB of PE SPM
                /// (`crate::runtime::wire::load`).
                pub(crate) const TEXT_BYTES: usize = 0xe_0000;

                /// Window bytes of a segmented stage text.
                pub(crate) const WINDOW_BYTES: u64 = 0x8_0000;

                /// The PE address of the window every segmented stage text
                /// loads its segments into: inside the stream area, past the
                /// entry services (some 140 KiB) and a segmented text of
                /// [`SEGMENTED_TEXT_LIMIT`] bytes, below the fixed words at
                /// 0xfffa0..0xffff0.
                pub(crate) const WINDOW_AT: u64 = 0x5_0000;

                /// The widest window: the room from [`WINDOW_AT`] up to
                /// 0xf_0000.
                pub(crate) const WINDOW_LIMIT: u64 = 0xf_0000 - WINDOW_AT;

                /// Stage text bytes of a segmented text: its task image
                /// streamed to PE address 0, services and entry beside it,
                /// ends below [`WINDOW_AT`].
                pub(crate) const SEGMENTED_TEXT_LIMIT: usize = 0x2_0000;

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

                /// A block in the segment window as the fused PEs read it:
                /// the lead PE's global window (X27) plus its PE address.
                pub(crate) const GROUP_FAR: u64 = 7;

                /// The base a group holds before its first patching: no base
                /// takes it.
                pub(crate) const UNPATCHED: u64 = 0x8000_0000_0000_0001;

                /// Registers a relocation signature holds ahead of the
                /// invocation words its groups read: X20, X26 and X27.
                pub(crate) const SIGNATURE_REGISTERS: usize = 3;

                /// Batch header flag: drain the queue and time step `header >>
                /// 32`.
                pub(crate) const MARK: u64 = 1 << 24;

                /// Batch header flag: drain the queue and meet the other
                /// clusters ([`Sync`]).
                pub(crate) const BARRIER: u64 = 1 << 25;

                /// Batch header flag: drain the queue, check the guards and
                /// resolve the late fields whose records start at text byte
                /// `header >> 32`.
                pub(crate) const GATE: u64 = 1 << 26;

                /// Batch header flag: drain the queue and read the integer of
                /// the skip record at text byte `header >> 32`; outside its
                /// range the table cursor moves to the record's landing.
                pub(crate) const SKIP: u64 = 1 << 27;

                /// Batch header flag: the table cursor moves to the byte
                /// `header >> 32` names past the table's base register (a
                /// trampoline's jump to its landing).
                pub(crate) const JUMP: u64 = 1 << 28;

                /// Batch header flag: drain the queue and read the integer of
                /// the record at text byte `header >> 32` (a skip record);
                /// inside its range the table cursor moves back to the
                /// record's landing (the end of a loop pass).
                pub(crate) const AGAIN: u64 = 1 << 29;

                /// Gate and skip header flag: every integer the header reads
                /// holds the value a drain before it saw, since no step after
                /// that drain writes it; the header reads at once.
                pub(crate) const SETTLED: u64 = 1 << 30;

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

                /// The native status a body answers when the call belongs to
                /// the CPU: the raw lowering's trapped status.
                pub(crate) const TRAPPED: u64 = 1;

                /// The write-back alias the own bootstrap maps beside every HBM
                /// GiB: VA `PA + HBM_WRITE_BACK_ALIAS` reaches
                /// HBM through the PE caches
                /// (`crate::runtime::pe_bootstrap::HBM_WRITE_BACK_ALIAS`).
                pub(crate) const HBM_WRITE_BACK_ALIAS: u64 = 0x10_0000_0000;
            }

            pub(crate) mod vector {
                use crate::compiler::lower::rngd::rows::Program;
                use crate::compiler::lower::rngd::vector::{Scalar, program};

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

                /// The half naming both 32-bit halves of a 64-bit element: a
                /// joined run moves its elements whole.
                pub(crate) const BOTH_HALVES: u32 = 2;

                /// Elements of an I64 output a PE writes from which its halves
                /// join in slice SRAM: each half alone writes four-byte
                /// fragments into HBM at 50-310 ns each.
                pub(crate) const JOINED_ELEMENTS: u64 = 16;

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
                pub(crate) const PROGRAMS: &[(&str, Program)] =
                    &[("vector-maps", program)];

                /// Most pieces one row takes.
                pub(crate) const PIECES_MAX: u64 = 64;

                /// Operation codes of the units
                /// (`benchmarks/rngd-vector-decode-*`).
                pub(crate) mod code {
                    /// FMA: `x + s`, `x - s` (operand first: `s - x`), `x · s`.
                    pub(crate) const FMA_ADD: u64 = 1;
                    pub(crate) const FMA_SUB: u64 = 2;
                    pub(crate) const FMA_MUL: u64 = 3;
                    /// FPU: `x / s` (operand first: `s / x`), the square root,
                    /// the exponential, tanh, the sigmoid,
                    /// erf, the natural logarithm, and sine
                    /// and cosine over `|x| <= 2π`.
                    pub(crate) const FPU_DIV: u64 = 1;
                    pub(crate) const FPU_SQRT: u64 = 2;
                    pub(crate) const FPU_TANH: u64 = 5;
                    pub(crate) const FPU_SIGMOID: u64 = 6;
                    pub(crate) const FPU_ERF: u64 = 7;
                    pub(crate) const FPU_LOG: u64 = 8;
                    pub(crate) const FPU_SIN: u64 = 9;
                    pub(crate) const FPU_COS: u64 = 10;
                    /// Exp unit: `exp(x)` (2: `exp(-x)`).
                    pub(crate) const EXP: u64 = 1;
                    /// Mul0, Mul1: the product.
                    pub(crate) const MUL: u64 = 1;
                    /// Divider: the quotient.
                    pub(crate) const DIV: u64 = 1;
                    /// Clip Add: the FP32 sum. Clip Max, Min: the maximum, the
                    /// minimum, each NaN where an operand
                    /// is NaN.
                    pub(crate) const CLIP_ADD: u64 = 3;
                    pub(crate) const CLIP_MAX: u64 = 3;
                    pub(crate) const CLIP_MIN: u64 = 3;
                    /// Logic AND, OR, XOR, left shift: the operation of the
                    /// unit.
                    pub(crate) const LOGIC: u64 = 1;
                }
            }
        }
    }

    pub(crate) mod matrix_idiom {
        use crate::compiler::matrix_idiom::{Capture, Label, Pattern, p};
        use polyasm_format::executable::Opcode;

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
        use crate::compiler::{device_argmax, isa::TUC_YIELD_STACK_BYTES};

        pub(crate) const FRAME_BYTES: usize = 144;

        pub(crate) const STACK_BYTES: usize =
            FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        pub(crate) const WORKSPACE_BYTES: u64 =
            device_argmax::INPUT_BYTES + device_argmax::OUTPUT_BYTES;

        pub(crate) const FRESH_ELEMENTS: u64 = device_argmax::CANDIDATES - 1;
    }

    pub(crate) mod native_binary {
        use crate::compiler::{device_vector, isa::TUC_YIELD_STACK_BYTES};

        pub(crate) const PACKET_SPAN: u64 =
            device_vector::PHYSICAL_SLICES * device_vector::PACKET_BYTES;

        pub(crate) const LOCALS: u32 = 160;

        /// Saved registers, locals, 256-byte alignment slack and three packet
        /// spans.
        pub(crate) const FRAME_BYTES: u32 =
            LOCALS + 256 + 3 * PACKET_SPAN as u32;

        pub(crate) const STACK_BYTES: usize =
            FRAME_BYTES as usize + TUC_YIELD_STACK_BYTES;

        /// Linear-memory bytes; the packets sit in the native frame.
        pub(crate) const WORKSPACE_BYTES: u64 = 0;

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
        use crate::compiler::{device_vector, isa::TUC_YIELD_STACK_BYTES};

        pub(crate) const FRAME_BYTES: usize = 96;

        pub(crate) const ARRAY_FRAME_BYTES: usize = 128;

        pub(crate) const STACK_BYTES: usize =
            FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        pub(crate) const ARRAY_STACK_BYTES: usize =
            ARRAY_FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        pub(crate) const WORKSPACE_BYTES: u64 = 64;

        pub(crate) const ARRAY_WORKSPACE_BYTES: u64 =
            2 * device_vector::PHYSICAL_SLICES * device_vector::PACKET_BYTES;

        pub(crate) const BATCH_ELEMENTS: u64 = device_vector::PHYSICAL_SLICES
            * device_vector::FP32_LANES_PER_PACKET;

        pub(crate) const OUTPUT_OFFSET: u64 = ARRAY_WORKSPACE_BYTES / 2;
    }

    pub(crate) mod native_copy {
        /// Copies from this many bytes enter the routine.
        pub(crate) const THRESHOLD: u64 = 256;

        pub(crate) const SAVED: u32 = 29 * 8;

        pub(crate) const FRAME: u32 = 1024;

        /// Native stack the routine claims below its caller's SP.
        pub(crate) const STACK_BYTES: usize = FRAME as usize;

        pub(crate) const DESCRIPTOR_AREA: u16 = 256;

        pub(crate) const WIDE_ROWS: u64 = 256;

        pub(crate) const LOCAL_WINDOW: u64 = 0x1000_0000;

        /// HBM as the PE maps it (`crate::runtime::driver::HBM_BASE`).
        pub(crate) const HBM_BASE: u64 = 0xc0_0000_0000;

        /// First VA of the write-back alias of HBM.
        pub(crate) const ALIAS_START: u64 =
            HBM_BASE + crate::compiler::lower::rngd::rows::HBM_WRITE_BACK_ALIAS;
    }

    pub(crate) mod native_core {
        use crate::compiler::native_core::ExpRegisters;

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
        pub(crate) const STACK_BYTES: usize =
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
        pub(crate) const NORM_STACK_BYTES: usize = NORM_FRAME as usize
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
        pub(crate) const RANGED_STACK_BYTES: usize = RANGED_FRAME as usize
            + crate::compiler::native_copy::STACK_BYTES
            + 16;

        /// Per row: input pointer, output pointer, raw, low, high, round
        /// scratch.
        pub(crate) const SCALE_SLOTS: [(u8, u8, u8, u8, u8, u8); 2] =
            [(10, 12, 0, 2, 3, 4), (13, 14, 26, 24, 25, 27)];

        /// Bytes between the inverse runs of consecutive rows.
        pub(crate) const INVERSE_RUN_BYTES: u64 = 256;

        /// Halves (x, gamma, low, high, gamma low, gamma high, packed,
        /// scratch).
        pub(crate) const SCALE_HALVES: [[u8; 8]; 2] =
            [[0, 1, 2, 3, 4, 5, 6, 24], [8, 9, 10, 11, 12, 13, 14, 25]];
    }

    pub(crate) mod native_matmul {
        use crate::compiler::{
            device::NativeGroupedBf16Gemv, isa::TUC_YIELD_STACK_BYTES,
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

        pub(crate) const X_STRIDE: u32 = 192;

        pub(crate) const W_STRIDE: u32 = 200;

        pub(crate) const WINDOW: u32 = 224;

        pub(crate) const REGION: u32 = 240;

        /// Split-K state: the stationary body returns through `SPLIT_RETURN`
        /// (zero outside a split), the call's operands and the current
        /// row block.
        pub(crate) const SPLIT_RETURN: u32 = 800;

        /// Nonzero: the stationary body writes Y rows this many bytes apart.
        pub(crate) const Y_PITCH: u32 = 880;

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

        pub(crate) const PACKETS: u64 = 9728;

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

        pub(crate) const STACK_BYTES: usize = FRAME_BYTES as usize
            + group_sum::STACK_BYTES
            + crate::compiler::native_copy::STACK_BYTES
            + TUC_YIELD_STACK_BYTES;

        pub(crate) const MAIN_BYTES: usize = 1320;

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

            /// Register-file byte of the SiLU operand ring past the group
            /// accumulator, and the ring's turns: the reader 4 and writer 5
            /// fields of the supplied MLP Main `0xfb50`.
            pub(crate) const RING_BASE: u16 = 0x480;

            pub(crate) const RING_TURNS: u16 = 10;

            /// Slices of one K group of the quads pass and its log2: the
            /// group of the supplied MLP Mains `0xef00` and `0xfb50`
            /// (VRU route mask 3, `+0x165 = 2`).
            pub(crate) const QUAD_GROUP: u64 = 4;

            pub(crate) const QUAD_LOG: u8 = 2;

            /// Channels a slice of the quads pass holds in its TRF: eight
            /// accumulator entries of eight MAC rows.
            pub(crate) const QUAD_CHANNELS: u64 = 64;

            /// Input rows of one fetch input: four 16-byte vectors, two
            /// 32-byte flits.
            pub(crate) const QUAD_ROWS: u64 = 4;

            /// Columns of one 16-byte vector.
            pub(crate) const QUAD_FLIT_COLUMNS: u64 = 8;

            /// Widest K chunk: 64 channel rows of 256 columns fill the 32 KiB
            /// of a slice's TRF.
            pub(crate) const QUAD_MAX_COLUMNS: u64 = 256;

            /// DPE feed of `0xfb50`: flits per input 2, initial shift 8,
            /// shift stride 1, pop and shift at the second iteration axis,
            /// feed type 3.
            pub(crate) const QUAD_FEED: [u8; 8] = [2, 0, 8, 1, 2, 2, 0, 3];

            /// Register indexer strides of `0xfb50` (eight elements a read):
            /// entry slot `2·i0 + i1` at `8·slot`, register block `4·i2 + i3`
            /// at `64·block`.
            pub(crate) const QUAD_REGISTERS: [i32; 4] = [16, 8, 256, 64];

            /// Accumulator indexer strides of `0xfb50`: entry `2·i0 + i1`.
            pub(crate) const QUAD_ACCUMULATORS: [u16; 2] = [2, 1];

            /// Channel steps of the TRF Sub between the two halves of a
            /// register-file row and between its four rows of one register
            /// block: entry slot `2h + p` holds channel block `h + 4p`, so
            /// the block the pass flushes k-th holds channels `8k..8k + 8`
            /// (entries flush in the order their last accumulation runs,
            /// slot `2h + p` as the `(h + 4p)`-th).
            pub(crate) const QUAD_HALF_CHANNELS: u64 = 32;

            pub(crate) const QUAD_ROW_CHANNELS: u64 = 8;
        }

        pub(crate) mod group_sum {
            pub(crate) const STACK_BYTES: usize = 112;
        }

        pub(crate) mod row_copies {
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
            /// Byte distance between two slices' SRAM.
            pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

            /// Zero bytes one zero-fill fragment reads at most.
            pub(crate) const ZERO_BYTES: u64 = 8192;

            /// The widest fragment of a copied run: one descriptor axis moves
            /// at most this many contiguous bytes.
            pub(crate) const WIDEST_FRAGMENT: u64 = 8192;

            /// Walk axes of a weight stream that walk first, right inside its
            /// fragment axis: the axes with the widest destination strides,
            /// so consecutive fragments land in distant slices and leave
            /// distant source bytes, as the supplied tasks' weight transfers
            /// do.
            pub(crate) const SPREAD_AXES: usize = 1;

            /// Bytes from which a weight stream spreads its fragments.
            pub(crate) const SPREAD_BYTES: u64 = 64 << 10;

            /// Fragment and pattern block of a filled run: one PE-local block
            /// of this many bytes serves every fragment.
            pub(crate) const FILL_FRAGMENT: u64 = 256;

            /// Rows of one stationary or K-group row block.
            pub(crate) const MAX_BLOCK_ROWS: u64 = 128;

            /// The TUC opcodes of immediate-to-SFR, WAIT and DMA_W the command
            /// order reads.
            pub(crate) const OPCODE_IMM: u32 = 1;

            pub(crate) const OPCODE_WAIT: u32 = 17;

            pub(crate) const OPCODE_DMA: u32 = 22;

            /// The TRF and Sub images' SFRs: LOADSFR from `SUB_SFR` up to
            /// `SUB_END`.
            pub(crate) const SUB_SFR: u64 = 0xff_0100;

            pub(crate) const SUB_END: u64 = 0xff_0200;

            /// DMA tag of the `P·V` weight rows a kept softmax pass posts
            /// past its transposition: the tag its transposition's rows
            /// leave free.
            pub(crate) const HANDED_TAG: u64 = 4;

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

            /// First DMA tag of a K-group product's first panel that a step
            /// ahead of it posts into the upper weight buffer
            /// ([`RING_HIGH`]): whole chunks, short chunks, zero columns.
            pub(crate) const PANEL_TAG: u64 = 27;

            /// Far weight buffers of a K-group product whose every panel the
            /// fused MXFP4 product ahead of it posts beside its first input
            /// row, past the rows that product dequantizes and below the
            /// next product's area: one panel a buffer, panel `p` on DMA
            /// tags from [`FAR_TAG`] + 3p (whole chunks, short chunks, zero
            /// columns).
            pub(crate) const FAR_PANELS: [u64; 2] = [0x4_8000, 0x5_0000];

            pub(crate) const FAR_TAG: u64 = 16;

            pub(crate) const EPILOGUE_STAGE: u64 = 0x6_8000;

            pub(crate) const EPILOGUE_SUMS: [u64; 2] = [0x7_0000, 0x7_8000];

            /// Input rows of a product with an epilogue end here.
            pub(crate) const EPILOGUE_INPUT_END: u64 = 0x6_0000;

            /// FP32 bits of a key outside the visible range: -2^120, far below
            /// every score (its probability is +0) and finite when
            /// two of them add.
            pub(crate) const MASKED: u32 = 0xfb80_0000;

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
            use super::{FOLD_BYTES, REGION_BYTES};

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
        use super::native_binary;

        /// Callee-saved registers and tile locals shared with native stack
        /// planning.
        pub(crate) const FRAME_BYTES: usize = 224;

        pub(crate) const STACK_BYTES: usize =
            FRAME_BYTES + native_binary::STACK_BYTES;

        pub(crate) const BIAS_VALUES_BYTES: u64 = 128 * 4;

        pub(crate) const BIAS_WORKSPACE_BYTES: u64 =
            2 * BIAS_VALUES_BYTES + native_binary::WORKSPACE_BYTES;
    }

    pub(crate) mod native_mxfp4 {
        pub(crate) const SLICES: u64 = 64;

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

        /// E4M3 bytes of the E2M1 magnitudes 0, 0.5, 1, 1.5, 2, 3, 4, 6.
        pub(crate) const E2M1_MAGNITUDE: [u8; 8] =
            [0x00, 0x30, 0x38, 0x3c, 0x40, 0x44, 0x48, 0x4c];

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
        pub(crate) const GEMV_MAX_ROWS: u64 = 16;

        /// EXEC pairs (two weight rows each) of one batch.
        pub(crate) const G_PAIRS: u64 = 8;

        /// Dequantization passes of one fused product whose exponent spans
        /// and code rows land at once, two DMA tags a pass past the pair
        /// table's tag 0 and the first input row's tag past them.
        pub(crate) const G_STAGED_PASSES: usize = 8;

        /// The first DMA tag of the exponent spans and code rows a fused
        /// product posts for the next one (two a pass), and the passes of a
        /// next product those tags take.
        pub(crate) const G_EARLY_TAG: u64 = 28;

        /// The other bank of early tags: a product whose own spans and rows
        /// stand on [`G_EARLY_TAG`] posts the next product's beside them on
        /// these, and the other way round.
        pub(crate) const G_BESIDE_TAG: u64 = 24;

        /// The DMA tag of the pair table a step ahead of the product posts
        /// (`schedule::mxfp4_table`).
        pub(crate) const G_TABLE_TAG: u64 = 23;

        /// The upper area of slice SRAM where the next product's code rows
        /// (from `G_FAR_SRAM`) and exponent spans (from `G_FAR_SPANS`) ride
        /// beside a product whose own stand in `CODE_SRAM` and `SCALE_SRAM`,
        /// past every row the two products dequantize.
        pub(crate) const G_FAR_SRAM: u64 = 0x6_0000;

        pub(crate) const G_FAR_SPANS: u64 = 0x7_8000;

        pub(crate) const G_EARLY_PASSES: usize = 2;

        /// Bytes each staged pass's exponent span starts on in `SCALE_SRAM`.
        pub(crate) const G_SPAN_ALIGN: u64 = 64;

        /// Block data of one K: the GEMV Main image, then the TRF image.
        pub(crate) const G_BLOCK_TRF: u64 = 1344;

        pub(crate) const G_BLOCK_BYTES: usize = 1600;
    }

    pub(crate) mod native_pairwise {
        use crate::compiler::{device_pairwise, isa::TUC_YIELD_STACK_BYTES};

        pub(crate) const FRAME_BYTES: usize = 208;

        pub(crate) const STACK_BYTES: usize =
            FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        pub(crate) const WORKSPACE_BYTES: u64 =
            device_pairwise::WORKSPACE_BYTES;
    }

    pub(crate) mod native_reduce {
        use crate::compiler::{device_reduce, isa::TUC_YIELD_STACK_BYTES};

        pub(crate) const FRAME_BYTES: usize = 128;

        pub(crate) const STACK_BYTES: usize =
            FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        pub(crate) const BATCH_PACKETS: u16 = device_reduce::PACKETS as u16;

        pub(crate) const INPUT_BYTES: u64 =
            BATCH_PACKETS as u64 * device_reduce::PACKET_ELEMENTS * 8;

        pub(crate) const WORKSPACE_BYTES: u64 =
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
            isa::TUC_YIELD_STACK_BYTES,
            native_reduce::{self},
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

        pub(crate) const STACK_BYTES: usize =
            COMPOSITE_FRAME_BYTES + PART_STACK_BYTES;
    }

    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) mod native_scan {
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
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) use crate::consts::compiler::isa::{
            DC_CIVAC, DC_CVAC, DC_IVAC,
        };

        /// SCM scratch of the body: the task ABI's Normal write-back window
        /// below the incoming task stack, which the linear launcher
        /// leaves to its body.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SCM: u64 = 0x31_4000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SCM_PAGES: u64 = SCM;

        /// What the scratch holds between calls: the stamp of its templates,
        /// the rows a slice their counts name, and the call constants
        /// in their fields.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SCM_STATE: u64 = SCM + 0xc0;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SCM_DESCRIPTORS: u64 = SCM + 0x100;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SCM_MAINS: u64 = SCM + 0x1000;

        /// Byte step between two Main images in the scratch.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const MAIN_STEP: u64 = 1344;

        /// Rows of one column block a slice takes in a pass, at most.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const MAX_ROWS: u64 = 2048;

        /// A pass's rows a slice: a multiple of this, so that each alternating
        /// run holds whole chunks and each date block whole 32-byte
        /// flits.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const GRAIN: u64 = if 4 * CHUNK as u64 > 8 {
            4 * CHUNK as u64
        } else {
            8
        };

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SLICES: u64 = 64;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SLICE_WINDOW: u64 = 0x1000_0000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const EMPTY_SLOT: u64 = 0xffff_ffff;

        // Slice SRAM, for `MAX_ROWS` rows a slice.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_DATES: u32 = 0x0_0000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_DISCOUNTS: u32 = 0x0_2000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_QUANTITIES: u32 = 0x0_6000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_PRICES: u32 = 0x0_a000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_DATE_SHIFT: u32 = 0x0_e000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_DATE_MASK: u32 = 0x1_0000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_DATE_WIDE: u32 = 0x1_2000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_DISCOUNT_SHIFT: u32 = 0x1_6000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_DISCOUNT_MASK: u32 = 0x1_a000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_QUANTITY_SHIFT: u32 = 0x1_e000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_QUANTITY_MASK: u32 = 0x2_2000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_MASK: u32 = 0x2_6000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_MASK2: u32 = 0x2_a000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_SELECTED: u32 = 0x2_e000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_PRODUCT: u32 = 0x3_2000;

        /// Result flits of a slice: product sums mod 2^32, high-half sums, and
        /// the unsigned maxima of the discounts, quantities and prices
        /// (sign-flipped).
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const S_RESULTS: u32 = 0x3_6000;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const RESULT_BYTES: u64 = 160;

        /// Result bytes of one slice in the frame.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const RESULT_STRIDE: u64 = 256;

        /// The second input set: the next pass's columns arrive there while the
        /// Mains read the current pass's.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SET_STRIDE: u32 = 0x4_0000;

        /// The four columns: argument slot of the base, row bytes, slice SRAM.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const COLUMNS: [(u32, u64, u32); 4] = [
            (0, 4, S_DATES),
            (2, 8, S_DISCOUNTS),
            (4, 8, S_QUANTITIES),
            (6, 8, S_PRICES),
        ];

        // Unit offsets of the Main image.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const LOGIC_AND: usize = 0x258;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const LOGIC_XOR: usize = 0x288;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const FXP_ADD: usize = 0x2d8;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const FXP_MUL: usize = 0x308;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const FXP_RSHIFT: usize = 0x320;

        // Operation codes.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const ADD_WRAP: u64 = 2;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SUB_SAT: u64 = 4;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SHIFT: u64 = 1;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const LOGIC_OP: u64 = 1;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const MUL: u64 = 2;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const INT_ADD: u32 = 0;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const INT_MAX: u32 = 1;

        /// Alternating-run chunk: flits of one run before the other's.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const CHUNK: u16 = 16;

        /// The constant slots of a call: the ring compare's shift and limit of
        /// the ship dates, discounts and quantities.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const C_DATE: u8 = 0;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const C_DISCOUNT: u8 = 2;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const C_QUANTITY: u8 = 4;

        /// The shift that turns R date rows into a flit count.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const DATE_FLITS: u8 = 3;

        /// The shift that turns R wide rows into a flit count.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const WIDE_FLITS: u8 = 2;

        // Frame of the body (native stack, write-back alias).
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const SAVED: u32 = 96;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_ROWS: u32 = SAVED;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_DONE: u32 = SAVED + 8;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_R: u32 = SAVED + 16;

        /// The rows a slice each input set's counts name.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_PATCHED: u32 = SAVED + 24;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_BASE: u32 = SAVED + 40;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_TOTAL: u32 = SAVED + 48;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_LOW: u32 = SAVED + 56;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_HIGH: u32 = SAVED + 64;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_OVERFLOW: u32 = SAVED + 72;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_START: u32 = SAVED + 80;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_DAYS: u32 = SAVED + 88;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_DISCOUNT_LOW: u32 = SAVED + 96;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_SPAN: u32 = SAVED + 104;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_LIMIT: u32 = SAVED + 112;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_RESULTS: u32 = SAVED + 120;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_RESULTS_PA: u32 = SAVED + 128;

        /// Column bases (guest offsets), then the call constants (u32 each).
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_COLUMNS: u32 = SAVED + 136;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_CONSTANTS: u32 = SAVED + 168;

        /// Nonzero while the scratch holds Main bytes its caches still have to
        /// clean.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_DIRTY: u32 = SAVED + 192;

        /// The input set of the current pass, and the next pass's start and
        /// rows.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_SET: u32 = SAVED + 200;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_NEXT_DONE: u32 = SAVED + 208;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const L_NEXT_R: u32 = SAVED + 216;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const LOCALS_END: u32 = SAVED + 224;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const FRAME: u32 =
            LOCALS_END + 256 + (SLICES * RESULT_STRIDE) as u32;

        /// Native stack of the body.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const STACK_BYTES: usize = FRAME as usize + 16;
    }

    pub(crate) mod native_softmax {
        pub(crate) use crate::consts::compiler::isa::{
            DC_CIVAC, DC_CVAC, DC_IVAC,
        };

        pub(crate) const LOCAL_WINDOW: u64 = 0x1000_0000;

        /// Widest key range: the per-head value buffer holds 4096 FP32.
        pub(crate) const MAX_POSITIONS: u64 = 4096;

        pub(crate) const IN_BYTES: u64 = 16 * 1024;

        pub(crate) const OUT_BYTES: u64 = 8 * 1024;

        pub(crate) const MASK_BYTES: u64 = 256;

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
        pub(crate) const STACK_BYTES: usize = FRAME as usize + 16;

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
        pub(crate) const VECTOR_HEADS: u64 = 16;

        /// Bytes of one [`decode_probability_images`] block: the maximum, sum
        /// and probability Mains `MAIN_STEP` apart and their three Sub
        /// pieces.
        pub(crate) const DECODE_IMAGE_BYTES: u64 = 3 * MAIN_STEP + 3 * 64;

        /// Offsets of the Mains and the Sub pieces within that block.
        pub(crate) const DECODE_MAIN_STEP: u64 = MAIN_STEP;

        pub(crate) const DECODE_PIECES: u64 = 3 * MAIN_STEP;

        /// The vector unit's transposition of BF16 rows
        /// ([`transpose_images`]): the rows enter a slice at
        /// `TRANSPOSE_IN`, its transpose engine writes their transpose at
        /// `TRANSPOSE_OUT`; each area holds `TRANSPOSE_BYTES`.
        pub(crate) const TRANSPOSE_IN: u32 = 0x4_0000;

        pub(crate) const TRANSPOSE_OUT: u32 = 0x5_0000;

        pub(crate) const TRANSPOSE_BYTES: u64 = 0x1_0000;

        /// The softmax pass's added run (`schedule::Added`): the score rows
        /// enter a slice at `ADDED_SCORES`, the run's rows at
        /// `ADDED_TABLE`; each area holds `ADDED_BYTES`.
        pub(crate) const ADDED_SCORES: u32 = 0x1_0000;

        pub(crate) const ADDED_TABLE: u32 = 0x2_0000;

        pub(crate) const ADDED_BYTES: u64 = 0x8000;

        /// The probability rows a softmax pass keeps in slice SRAM for the
        /// `P·V` product past it (`schedule::softmax` with `keep`): past
        /// that product's input rows and the upper weight buffer's slot
        /// (`RING_HIGH`, where a later product's first panel lands while
        /// the Attend runs), ahead of the transposition's areas.
        pub(crate) const KEPT: u32 = 0x3_8000;

        /// The added run's rows a kept softmax pass adds (`schedule::softmax`
        /// with `keep`): past the transposition's areas, apart from the
        /// commit area the gather of the kept score rows reads.
        pub(crate) const KEPT_TABLE: u32 = 0x6_0000;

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
            (ER_VECTOR + 3 * MAIN_STEP + 3 * 64).div_ceil(256) * 256;

        pub(crate) const ER_CHUNK: u64 = ER_ZERO + 256;

        pub(crate) const E_FRAME: u32 =
            E_LOCALS + 256 + (ER_CHUNK + 4 * E_PES * 256) as u32;

        /// Native stack of the dense probabilities body.
        pub(crate) const DENSE_STACK_BYTES: usize = E_FRAME as usize + 16;
    }

    pub(crate) mod native_stream {
        use crate::compiler::native_stream::max_usize;

        pub(crate) use crate::consts::compiler::isa::{
            DC_CIVAC, DC_CVAC, DC_IVAC,
        };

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

        pub(crate) const STACK_BYTES: usize =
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
        pub(crate) const CORE_NORM_ROWS: u64 = 4;

        pub(crate) const N_REGION_BYTES: u32 = 5120 + NORM_GROUP as u32 * 256;

        pub(crate) const N_FRAME: u32 = LOCALS + 256 + N_REGION_BYTES;

        /// Native stack of the RMSNorm body and its core fallback.
        pub(crate) const NORM_STACK_BYTES: usize = N_FRAME as usize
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

        pub(crate) const RANGED_NORM_STACK_BYTES: usize = max_usize(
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
        /// rngd-rope-vector-*`).
        pub(crate) const CORE_PAIR_ELEMENTS: u64 = 8192;

        /// Units of 128 elements a row holds at most (the FP32 runs' SRAM
        /// areas).
        pub(crate) const PAIR_UNITS: u64 = 16;

        /// Widest row the vector pair body admits, in elements.
        pub(crate) const PAIR_ROW_ELEMENTS: u64 = PAIR_UNITS * 128;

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
        pub(crate) const PAIR_STACK_BYTES: usize = Q_FRAME as usize + 160;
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
        use crate::compiler::{device_vector, isa::TUC_YIELD_STACK_BYTES};

        pub(crate) const FRAME_BYTES: usize = 96;

        pub(crate) const STACK_BYTES: usize =
            FRAME_BYTES + TUC_YIELD_STACK_BYTES;

        /// Two 32-byte DMA packets, beginning at a 32-byte-aligned guest
        /// address.
        pub(crate) const WORKSPACE_BYTES: u64 = 64;

        /// One input and one output packet for each physical vector slice.
        pub(crate) const VECTOR_WORKSPACE_BYTES: u64 =
            2 * device_vector::PHYSICAL_SLICES * device_vector::PACKET_BYTES;

        pub(crate) const VECTOR_BATCH_ELEMENTS: u64 =
            device_vector::PHYSICAL_SLICES
                * device_vector::FP32_LANES_PER_PACKET;

        pub(crate) const VECTOR_OUTPUT_OFFSET: u64 = VECTOR_WORKSPACE_BYTES / 2;

        /// Callee-saved registers, current array pointers, and packet counters.
        pub(crate) const VECTOR_FRAME_BYTES: usize = 128;

        pub(crate) const VECTOR_STACK_BYTES: usize =
            VECTOR_FRAME_BYTES + TUC_YIELD_STACK_BYTES;
    }

    pub(crate) mod source {
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) mod differential {
            /// The reference image's heap ceiling as a share of the 32-bit
            /// guest stack base: the guest allocator owns the low quarter.
            pub(crate) const REFERENCE_HEAP_SHARE: u64 = 4;

            /// Bytes of the stack every reference call steps on.
            pub(crate) const REFERENCE_STACK_BYTES: u64 = 8 << 20;

            /// Alignment of the reference stack's base.
            pub(crate) const REFERENCE_STACK_ALIGN: u64 = 4096;
        }
    }

    pub(crate) mod telemetry {
        /// Counter area: the phase pairs past the matrix bodies' sixteen in IPC
        /// queue 56, up to the end of the queues.
        pub(crate) const AREA_START: u64 = 0x40_e100;

        pub(crate) const AREA_END: u64 = 0x41_0000;
    }

    pub(crate) mod trace {
        /// Operand levels a stop names below the condition whose form the
        /// walk holds none of.
        pub(crate) const EXPLAIN_DEPTH: u32 = 5;

        /// Fewest multiply-adds of a `Gemm` an evaluating walk parts over the
        /// host's threads.
        pub(crate) const PARTED_MACS: u64 = 1 << 24;

        /// Field-deriving walks a data walk takes to settle the fields it
        /// keys.
        pub(crate) const DATA_ROUNDS: usize = 4;

        /// Value words a finished trace names in its log line.
        pub(crate) const LOGGED_VALUE_WORDS: usize = 16;

        /// Argument words a words-protocol trace reads from the array register
        /// 0 names.
        pub(crate) const MAX_WORDS: usize = 48;

        pub(crate) const PAGE: u64 = 4096;

        /// Ranges one truth value of row-written integers reads
        /// (`Derived::Ranges`).
        pub(crate) const RANGE_PARTS: usize = 8;

        /// Runs of written bytes one traced buffer keeps: a buffer written in
        /// more runs keeps its written span alone.
        pub(crate) const WRITTEN_RUNS: usize = 64;

        /// Private stack window of a words-protocol call: register 0 names its
        /// argument array, so its frame stands outside guest memory.
        pub(crate) const STACK_TOP: u64 = 1 << 39;

        /// Statements one trace evaluates before it stops.
        pub(crate) const TRACE_STATEMENTS: u64 = 1 << 30;

        /// Most iterations one stood-in loop counts.
        pub(crate) const TRIP_LIMIT: i128 = 1 << 40;

        /// Least step in bytes of an element of an array of structures: a
        /// floating load past one base and steps this wide or wider reads a
        /// field of one element.
        pub(crate) const STRUCTURE_STRIDE: u64 = 16;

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

        /// Most statements one guest allocation takes.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const ALLOCATION_STATEMENTS: u64 = 1 << 24;

        /// Distinct values of the runtime word whose replays a class's laws
        /// fit over at least: a law of degree two over one residue and one
        /// point that holds it.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const CLASS_REPLAY_POINTS: usize = 4;

        /// The magnitude below which a binary64 descriptor value reads as an
        /// integer law: every integer below it is exact.
        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const CLASS_REPLAY_FLOAT_LIMIT: f64 =
            9.007_199_254_740_992e15;

        /// Most capacity copies of one loop whose trip a row-written integer
        /// decides: the iterations its control leaves that integer stay
        /// within them.
        pub(crate) const TRIP_COPIES: usize = 4096;

        /// The widest extent a loop's capacity copies take: an allocation of
        /// the loop or ahead of it bounds the extent below it.
        pub(crate) const LIVE_LIMIT: u64 = 1 << 24;
    }
}

#[cfg(feature = "std")]
pub(crate) mod lift {
    pub(crate) mod access {
        /// How deep one affine reading looks through operations.
        pub(crate) const DEPTH: u32 = 64;
    }

    pub(crate) mod eval {
        pub(crate) const NARROW_SIGN: u64 = 0x8000_0000;

        pub(crate) const WIDE_SIGN: u64 = 1 << 63;

        #[cfg(all(feature = "linux", target_os = "linux"))]
        pub(crate) const DEPTH: u32 = 4096;
    }

    pub(crate) mod ir {
        /// Registers per file.
        pub(crate) const REGISTERS: usize = 32;

        /// The stack pointer's integer register.
        pub(crate) const STACK: u8 = 30;

        /// Registers a call hands over and answers, in one order: integers,
        /// floats, vectors.
        pub(crate) const FILE: usize = 3 * REGISTERS;
    }

    pub(crate) mod observe {
        /// Bytes of one capture page.
        pub(crate) const PAGE: u64 = 4096;

        pub(crate) const WORDS: usize = (PAGE / 64) as usize;

        /// Most pages one capture touches; a capture past them ends.
        pub(crate) const CAPTURE_PAGES: usize = 1 << 16;

        /// Most steps one capture spans; a capture past them ends.
        pub(crate) const CAPTURE_STEPS: u64 = 400_000_000;

        /// Captures kept per record.
        pub(crate) const CAPTURES_PER_RECORD: u32 = 4;

        /// Steps between two flushes of the profile while the run stands
        /// between two invocations.
        pub(crate) const FLUSH_STEPS: u64 = 1 << 31;

        pub(crate) const MAGIC: &[u8; 8] = b"PLCAP\0\0\x01";
    }

    pub(crate) mod ssa {
        use crate::lift::ir::FILE;

        /// The location a dispatch block chooses its successor by, past every
        /// register.
        pub(crate) const ROUTE: usize = FILE;

        /// Every location of a state: the registers and the route.
        pub(crate) const LOCATIONS: usize = FILE + 1;

        pub(crate) const RETURN: u32 = u32::MAX;
    }
}

#[cfg(feature = "std")]
pub(crate) mod machine {
    /// The directory of the stage sets under the stage root, one
    /// subdirectory per record, a deployment names no other.
    pub(crate) const DIRECTORY: &str = "stages";

    /// The PEs each device stage spans, a deployment names no other: the
    /// eight PEs of one card, both fused clusters.
    pub(crate) const PES: u32 = 8;

    /// The share of the outer time a stored profile ranks a candidate by:
    /// a candidate whose inclusive time reaches one part in this many.
    pub(crate) const PROFILE_SHARE: u64 = 100;

    /// The register file the RNGD machine holds: the specification's width.
    pub(crate) const REGISTERS: usize =
        polyasm_format::register::Register::WIDTH;
}

#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) mod offload {
    /// Bytes of one guest page the host protects and opens as a unit.
    pub(crate) const PAGE: u64 = 4096;
    /// Bytes of the guest allocator's chunk header beside each allocation:
    /// the boundary words a free reads and writes below the allocation it
    /// takes back and at the start of the chunk after it.
    pub(crate) const ALLOCATOR_HEADER: u64 = 16;
    /// Bytes each of the start, middle and end probes of a file-backed
    /// region compares with the file.
    pub(crate) const FILE_PROBE_BYTES: u64 = 64;

    /// Pages the fault handler opens for one runtime operation before
    /// `Execution::settle` closes them again; more fall back to every record
    /// page.
    pub(crate) const OPENED_SLOTS: usize = 64;

    /// Pages the guest touched beside device bytes whose record pieces ride
    /// along with every D2H.
    pub(crate) const HOT_PAGES: usize = 256;

    /// Stepped guest accesses the host-visibility trace reports.
    pub(crate) const TRACED_STEPS: u64 = 4000;

    /// Answered works the observation spans at most.
    pub(crate) const OBSERVE_WORKS: usize = 8;

    /// Served works from which the phase record follows at every
    /// power-of-two answer: the record writes through the fs root on the
    /// serving thread, so the first works of a deployment answer without it.
    pub(crate) const SERVED_RECORD_ANSWERS: u64 = 64;

    /// Amounts the changed value words of a bucket move by from every held
    /// bucket of its variant once its key carries call data: a class reads
    /// one runtime word (a position) at run time, and the words one position
    /// sets move by one amount, so a callee whose calls vary by two amounts,
    /// such as a token id beside the position, carries call data in its key.
    pub(crate) const CALL_DATA_WORDS: usize = 2;

    /// Shape families a callee holds before a call that differs from every
    /// held bucket in [`CALL_DATA_WORDS`] or more value words reads as call
    /// data: a callee takes the calls of a prefill and of a decode, each with
    /// its own position and extent words, and a family varies in one runtime
    /// word within itself, while a token id beside the position starts a
    /// family at every call.
    pub(crate) const CALL_DATA_FAMILIES: usize = 2;

    /// Calls in a row of one callee whose stage answers with the CPU body,
    /// after which the callee's calls run their CPU bodies at once.
    pub(crate) const ANSWERED_CALLS: usize = 4;

    /// Words of a stop verdict whose cause lies in the rows the stopped
    /// call computes itself (bytes a row wrote, a row the units leave
    /// unlowered): every candidate enclosing that call meets the same stop
    /// and takes the verdict without a trace of its own.
    pub(crate) const ENCLOSED_STOPS: [&str; 2] =
        ["row-written", "no unit program"];

    /// Host-held inputs up to this size renew their watch at every call; wider
    /// ones keep the seal epoch of their sealed pages.
    pub(crate) const WATCH_RENEW_BYTES: u64 = 64 << 10;

    /// Fresh ports from this size on take whole guest pages of their own.
    pub(crate) const OWN_PAGES_BYTES: u64 = 64 << 10;

    /// Fresh ports from [`OWN_PAGES_BYTES`] on align to their size's power of
    /// two up to this, so each lies inside one 2 MiB host page.
    pub(crate) const OWN_PAGES_ALIGN: u64 = 2 << 20;

    /// Outputs from this size on, apart from the call's other ports, take
    /// their device bytes into their guest bytes in place.
    pub(crate) const DIRECT_OUTPUT_BYTES: u64 = 4 << 10;

    /// Host-updated inputs from this size on compare the pages opened since
    /// their last call alone.
    pub(crate) const CHANGED_PAGES_BYTES: usize = 1 << 20;

    /// Bytes one guest access to device-held output bytes brings back at least:
    /// the aligned span around the access, within the dirty record.
    pub(crate) const GUEST_READ_SPAN: usize = 64 << 10;

    /// The deployment lifecycle of one image: PROFILING → OBSERVING → PLANNING
    /// → DEPLOYING → ADMITTING → SERVING, or CPU_ONLY from any of them. Calls
    /// run their CPU bodies in every phase but SERVING.
    pub(crate) const OBSERVING: u8 = 0;

    /// The plan groups are held and their stages load.
    pub(crate) const DEPLOYING: u8 = 1;

    /// Admitted stages serve their calls on the device.
    pub(crate) const SERVING: u8 = 2;

    /// Every call runs its CPU body for the rest of the process.
    pub(crate) const CPU_ONLY: u8 = 3;

    /// The first warm-up work ranks the candidates before any is traced.
    pub(crate) const PROFILING: u8 = 4;

    /// Stages derive from the observed buckets and compile.
    pub(crate) const PLANNING: u8 = 5;

    /// Every captured call runs on the device against its CPU result.
    pub(crate) const ADMITTING: u8 = 6;

    /// Stopped roots discovery reports, the widest closures first.
    pub(crate) const RETAINED_SHOWN: usize = 16;

    /// Characters of a deployment stop the stored outcome keeps.
    pub(crate) const OUTCOME_REASON: usize = 400;

    /// What a lowering stop writes before the record of the device callable
    /// whose emission stopped: every stage entered at that record keeps its
    /// CPU body.
    pub(crate) const DEVICE_CALLABLE: &str = "device callable ";

    /// Words of the host file a call site fills: the argument registers of the
    /// register protocol, the array address of the words protocol.
    pub(crate) const FILE_WORDS: usize =
        polytime_machine_host::consts::HOST_CALL_WIDTH;

    /// Inputs from this size on share their captured bytes.
    pub(crate) const SHARED_CAPTURE: usize = 1 << 20;

    /// Seal losses kept for the inputs' write checks.
    pub(crate) const SEAL_LOG: usize = 256;

    /// Host-updated inputs from this size on seal once their bytes hold still.
    pub(crate) const STABLE_INPUT_BYTES: u64 = 1 << 16;

    pub(crate) mod admission {
        /// Inputs from this size on take the live-bytes comparison of
        /// [`live_constants`].
        pub(crate) const STABLE_BYTES: u64 = 1 << 16;

        /// The words a device error carries where a card's PE queue stopped
        /// (the driver's PE report): the deployment opens its cards again
        /// before the next replay.
        pub(crate) const STOPPED_QUEUE: &str = "PE report: ";
    }

    pub(crate) mod cache {
        /// Where the compiled artifacts of this process live.
        pub(crate) const AREA: &str = "artifacts/stages";
    }

    pub(crate) mod classes {
        pub(crate) use crate::consts::offload::PAGE;

        /// Guard bytes between the regions of one replica.
        pub(crate) const GAP: u64 = 1 << 20;

        /// Interpreter steps one fitting trace set takes at most before it
        /// thins out.
        pub(crate) const DENSE_STEPS: u64 = 400_000_000;

        /// Identity base of the runtime ports: above every host address.
        pub(crate) const RUNTIME_PORT: u64 = 1 << 62;

        /// Bytes of the private stack a register-protocol copy enters with.
        pub(crate) const STACK_BYTES: u64 = 8 << 20;

        /// Exact buckets one callee takes at most: every exact bucket compiles
        /// and loads a stage of its own, and a callee whose calls
        /// spread over more buckets keeps its CPU body.
        pub(crate) const EXACT_BUCKETS: usize = 64;
    }

    pub(crate) mod linear {
        use crate::compiler::linear as program;

        pub(crate) use crate::consts::offload::PAGE;

        /// Pages of the scratch mapping one write-fault timing protects.
        pub(crate) const FAULT_PROBE_PAGES: u64 = 256;

        /// Pagemap entries one read of `/proc/self/pagemap` takes.
        pub(crate) const PAGEMAP_BATCH: u64 = 1 << 16;

        /// The linear program compiles and loads on its PE.
        pub(crate) const DEPLOYING: u8 = 0;

        /// The loaded linear program serves its callees.
        pub(crate) const SERVING: u8 = 1;

        /// Every callee runs its CPU body for the rest of the process.
        pub(crate) const CPU_ONLY: u8 = 2;

        /// Bytes one entry of the page log covers.
        pub(crate) const GRANULE: u64 = 1 << program::PAGE_LOG_GRANULE_SHIFT;

        /// The 32-bit guest address space.
        pub(crate) const GUEST_BLOCK: u64 = 1 << 32;

        /// A 32-bit guest's addresses and counts fill the low half of a
        /// register.
        pub(crate) const GUEST_MASK: u64 = GUEST_BLOCK - 1;

        /// Register file and native stack.
        pub(crate) const LOCAL_BYTES: u64 = 8 << 20;

        /// Region bytes between the guest block and the local area: a store
        /// through a native address marks the granule `(address -
        /// linear) mod 2^32`, and this gap puts every such granule in
        /// the middle of the guest address space, far from data, heap
        /// and stack.
        pub(crate) const LOCAL_GAP: u64 = 2 << 30;

        /// Bytes of the local area the register file takes at most; the
        /// native stack takes the rest.
        pub(crate) const REGISTER_FILE_LIMIT: u64 = 64 << 10;

        /// (start, bytes) pairs the launcher discards from the PE caches.
        pub(crate) const UPLOAD_ENTRIES: u64 = 1 << 16;

        /// Argument registers one call hands the device: every register the
        /// linear call protocol stores into the host file.
        pub(crate) const ARGUMENTS: usize =
            polytime_machine_host::consts::HOST_CALL_WIDTH;

        /// Objects a mirror tracks at most; the least recently read leave
        /// first.
        pub(crate) const OBJECT_LIMIT: usize = 1 << 16;
    }

    pub(crate) mod protect {
        pub(crate) use crate::consts::offload::PAGE;

        /// A guest page readable and writable.
        pub(crate) const OPEN: u8 = 0;

        /// A guest page whose bytes live on the device: every access faults.
        pub(crate) const CLOSED: u8 = 1;

        /// A guest page readable alone: a write faults.
        pub(crate) const SEALED: u8 = 2;

        /// The protection site that materializes device bytes.
        pub(crate) const MATERIALIZE: usize = 0;

        /// The protection site of an input edge.
        pub(crate) const EDGE: usize = 1;

        /// The protection site of a copy-back.
        pub(crate) const COPY_BACK: usize = 2;

        /// The protection site of a bulk change.
        pub(crate) const BULK: usize = 3;

        /// The protection site that closes settled pages.
        pub(crate) const SETTLE_CLOSE: usize = 4;

        /// The protection site that opens settled pages.
        pub(crate) const SETTLE_OPEN: usize = 5;

        /// The protection site of a single step.
        pub(crate) const STEP: usize = 6;

        /// The protection site of a guest fault.
        pub(crate) const FAULT: usize = 7;

        /// The protection site that seals pages.
        pub(crate) const SEAL: usize = 8;

        /// Faults in a row one thread takes at one address of a page the table
        /// holds open, before the fault goes to the handler this one replaced:
        /// the table holds a page open only while the kernel does, so a
        /// second fault there comes from elsewhere.
        pub(crate) const REOPEN_LIMIT: u32 = 2;

        /// Single steps one page takes between two device calls.
        pub(crate) const STEP_BUDGET: u8 = 8;
    }
}

#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) mod runtime {
    pub(crate) mod backend {
        use std::time::Duration;

        /// The runtime target the RNGD class names.
        pub(crate) const TARGET: &str = "rngd";

        /// The longest a leased function takes to show a healthy management
        /// device of the own module.
        pub(crate) const READY_WAIT: Duration = Duration::from_secs(60);
    }

    pub(crate) mod claim {
        use std::time::Duration;

        /// The resource name of the class.
        pub(crate) const CLASS_NAME: &str = "furiosa.ai/rngd";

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
        use std::time::Duration;

        /// Remote members one peer-group request carries beside the local card.
        pub(crate) const PEER_REMOTES: usize = 7;

        pub(crate) const HBM_BASE: u64 = 0xc0_0000_0000;

        pub(crate) const PE_MEMORY_BASE: u64 = HBM_BASE + (512 << 20);

        pub(crate) const HBM_USABLE: u64 = (48 << 30) - (512 << 20);

        pub(crate) const MAX_PE_REQUEST: usize = 1000;

        pub(crate) const MAX_PE_REPLY: usize = 2032;

        /// How long a caller spins on the completion queue before it sleeps in
        /// the kernel. Queued PE work of one decode step and every DMA
        /// finish within it, so a waiting caller resumes on the
        /// completion itself instead of after the wake-up of a sleeping
        /// thread and its halted vCPU.
        pub(crate) const COMPLETION_SPIN: Duration = Duration::from_millis(50);

        /// How long a caller waits for one PE request's completion: a PE
        /// that answers none within it stands stalled, and the request
        /// answers its PE report.
        pub(crate) const COMPLETION_LIMIT: Duration = Duration::from_secs(120);

        /// Device-to-host spans of at least this many bytes land in the
        /// session's staging pages first.
        pub(crate) const STAGE_MIN: u64 = 16 << 10;

        /// Device-to-host spans whose device ranges follow one another
        /// within this many bytes land in the staging pages as one run.
        pub(crate) const STAGE_GAP: u64 = 4 << 10;

        /// Bytes one direct scatter carries at most: the staged runs keep
        /// a call inside them.
        pub(crate) const STAGE_TOTAL: u64 = 4 << 20;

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
        pub(crate) const PROGRAM_CACHE_REGIONS: [(u32, u32); 2] = [
            (PROGRAM_CACHE as u32, BASE as u32),
            (PROGRAM_CACHE_EXTRA as u32, PROGRAM_CACHE_LIMIT as u32),
        ];

        /// The task stack pointer at entry: the serving firmware's task ABI,
        /// whose Normal write-back window `[0x314000, 0x360000)` holds
        /// compiled frames and the SPM images their tensor-unit
        /// commands load.
        pub(crate) const TASK_STACK: u64 = 0x36_0000;

        pub(crate) const CACHED_TASKS: u64 = TASKS + 0x1_0000;

        /// Per task, u32: the runs whose streamed program bytes went back to
        /// the task's HBM image.
        pub(crate) const PATCHED_TASKS: u64 =
            CACHED_TASKS + wire::TASK_LIMIT as u64 * 4;

        /// Runs of a streamed task whose program bytes go back to its HBM
        /// image: the relocation groups of later streams hold the bases of
        /// the last of them.
        pub(crate) const PATCHED_RUNS: u64 = 8;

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
        pub(crate) const HBM_WRITE_BACK_ALIAS: u64 = 0x10_0000_0000;

        pub(crate) const TUC: u64 = 0x0c00_0000;

        pub(crate) const SLICES: u64 = 0x0e00_0000;

        pub(crate) const SLICE_CONTROL: u64 = 0x0eff_0000;

        /// Boot stage and exception words in the PE's IPC tail, readable
        /// through BAR2.
        pub(crate) const BOOT_REPORT: u64 = 0x40_ffc0;

        /// TUC command cells (64 u32) then operand cells (64 u64) of the last
        /// failed command, in the lead PE's IPC range.
        pub(crate) const TUC_RING_REPORT: u64 = 0x40_f800;

        pub(crate) const EVENTS: u64 = TUC + 0x50;
    }

    pub(crate) mod pe_window {
        pub(crate) const PE_STRIDE: u64 = 0x2000_0000;

        pub(crate) const SPM_BYTES: u64 = 0x38_0000;

        pub(crate) const PEC_DOORBELL: u64 = 0x0080_0800;

        pub(crate) const PAGE: u64 = 4096;
    }

    pub(crate) mod sfr {
        use crate::runtime::sfr::FirmwareFields;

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
        pub(crate) const FIRMWARE_SLOTS: &str = "firmware_slots";
    }

    pub(crate) mod wire {
        pub(crate) const MAGIC: u32 = 0x304e_5450;

        pub(crate) const HEADER_BYTES: usize = 16;

        pub(crate) const REPLY_BYTES: usize = 16;

        pub(crate) const INIT: u16 = 1;

        pub(crate) const LOAD: u16 = 2;

        pub(crate) const RUN: u16 = 3;

        pub(crate) const COPY: u16 = 4;

        pub(crate) const RUN_COPIES: u16 = 5;

        pub(crate) const RUN_CACHED: u16 = 6;

        /// Runs remembered RUN frames one after another and answers once.
        pub(crate) const RUN_BATCH: u16 = 7;

        /// Entries one RUN_BATCH frame holds: 24 header bytes and one u64 per
        /// entry.
        pub(crate) const BATCH_LIMIT: usize = (1000 - 24) / 8;

        /// Names the PE program cache address of each listed task: the PE keeps
        /// the task's program there, and a task listed at address 0
        /// streams its program before each run. From the first PLACE
        /// on, the host owns every placement.
        pub(crate) const PLACE: u16 = 8;

        pub(crate) const COMMAND_CACHE_BYTES: usize = 256 * 1024;

        /// Argument words one RUN frame carries in place.
        pub(crate) const FRAME_ARGV: usize = 122;

        /// A RUN frame whose two argument words are `[ARGV_MARKER, count]`
        /// hands the task `count` words at [`ARGV_AREA`]: the frame's
        /// copy records write them there before the task enters.
        pub(crate) const ARGV_MARKER: u64 = 0x5344_524f_5756_4752;

        /// PE SPM bytes past the reply frame that hold a task's argument words.
        pub(crate) const ARGV_AREA: u64 = 0x2a_1000;

        /// Argument words [`ARGV_AREA`] holds.
        pub(crate) const ARGV_LIMIT: usize = (0x2b_0000 - 0x2a_1000) / 8;

        pub(crate) const TASK_LIMIT: u32 = 4096;
    }

    pub(crate) mod resident {
        /// Calls between two readouts of the lead PEs' stage profile pairs.
        pub(crate) const PROFILE_CALLS: u64 = 64;
    }

    pub(crate) mod write_watch {
        pub(crate) const PAGE: u64 = 4096;

        pub(crate) const UFFD_API: u64 = 0xaa;

        pub(crate) const UFFD_USER_MODE_ONLY: polytime_core::linux_abi::c_int =
            1;

        pub(crate) const UFFDIO_API: polytime_core::linux_abi::c_ulong =
            0xc018_aa3f;

        pub(crate) const UFFDIO_REGISTER: polytime_core::linux_abi::c_ulong =
            0xc020_aa00;

        pub(crate) const UFFDIO_WRITEPROTECT:
            polytime_core::linux_abi::c_ulong = 0xc018_aa06;

        pub(crate) const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;

        pub(crate) const UFFDIO_WRITEPROTECT_MODE_WP: u64 = 1 << 0;

        pub(crate) const UFFD_FEATURE_WP_UNPOPULATED: u64 = 1 << 13;

        pub(crate) const UFFD_FEATURE_WP_ASYNC: u64 = 1 << 15;

        pub(crate) const UFFD_FEATURE_EVENT_REMAP: u64 = 1 << 2;

        pub(crate) const UFFD_FEATURE_EVENT_REMOVE: u64 = 1 << 3;

        pub(crate) const UFFD_FEATURE_EVENT_UNMAP: u64 = 1 << 6;

        pub(crate) const UFFDIO_WAKE: polytime_core::linux_abi::c_ulong =
            0x8010_aa02;

        pub(crate) const UFFD_EVENT_PAGEFAULT: u8 = 0x12;

        pub(crate) const UFFD_EVENT_REMAP: u8 = 0x14;

        pub(crate) const UFFD_EVENT_REMOVE: u8 = 0x15;

        pub(crate) const UFFD_EVENT_UNMAP: u8 = 0x16;

        /// Messages one read of a notified watch takes.
        pub(crate) const MESSAGES: usize = 64;

        /// Stamped page runs a notified watch keeps for the stages that ask
        /// what reached their pages since an epoch.
        pub(crate) const STAMPS: usize = 4096;

        /// Runs since a stage's last call up to which the stage takes the
        /// ranges they reach alone.
        pub(crate) const QUIET_RUNS: usize = 4096;

        /// A read-only input range of at most [`HOT_BYTES`] the watch meets
        /// written at this many calls in a row leaves the watch: its pages
        /// stay writable and every later call compares its bytes.
        pub(crate) const HOT_CALLS: u32 = 3;

        /// The widest read-only input range that leaves the watch: a call
        /// compares its bytes in less time than a write fault takes.
        pub(crate) const HOT_BYTES: u64 = 1 << 20;

        /// Takes at which the notified watch meets a watched page written
        /// before the page leaves the watch for good: it stays writable and
        /// every range on it compares its bytes there at each call.
        pub(crate) const HOT_FAULTS: u32 = 4;

        pub(crate) const PAGEMAP_SCAN: polytime_core::linux_abi::c_ulong =
            0xc060_6610;

        pub(crate) const PM_SCAN_WP_MATCHING: u64 = 1 << 0;

        pub(crate) const PM_SCAN_CHECK_WPASYNC: u64 = 1 << 1;

        pub(crate) const PAGE_IS_WRITTEN: u64 = 1 << 1;

        pub(crate) const REGIONS: usize = 64;

        pub(crate) const HUGE: u64 = 2 << 20;

        pub(crate) const MADV_COLLAPSE: polytime_core::linux_abi::c_int = 25;
    }
}

#[cfg(feature = "std")]
pub(crate) mod target {
    /// The cell a program yields and leaves through.
    pub(crate) const YIELD: &str = "yield";

    pub(crate) mod cost {
        /// Band of a fit over every band of its class and element type.
        pub(crate) const ALL_BANDS: i32 = i32::MAX;
    }
}
