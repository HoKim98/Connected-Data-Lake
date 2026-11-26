//! Every constant of this crate.

#[cfg(feature = "linux")]
use ::core::{
    ffi::{CStr, c_int, c_long, c_ulong},
    ops::Range,
    time::Duration,
};

use ::polyasm_plugin_lane as lane;
use ::polyasm_plugin_math as math;
use ::polyasm_plugin_matrix as matrix;
use ::polyasm_plugin_memory as memory;
use ::polyasm_plugin_tensor as tensor;
use ::polyasm_plugin_transfer as transfer;
use ::polyasm_plugin_vector as vector;
use ::polytime_core::ir::{Attributes, Families};

#[cfg(feature = "linux")]
use crate::schedule::Code;
#[cfg(feature = "linux")]
use crate::session::sfr::FirmwareFields;

/// The families the device engines carry: bulk memory on the transfer engine.
pub(crate) const ACCELERATES: Families = Families::MEMORY;

/// The argument word of a stage task that holds the linear base of the
/// call: the Constant Block Address of its Block Address List.
pub(crate) const ARGUMENT_LINEAR: u32 = 0;

/// The argument word of a stage task that holds the first invocation word
/// of the call: the first Input and Output Block Address of its Block
/// Address List.
pub(crate) const ARGUMENT_WORDS: u32 = 2;

/// The PE local area of the argument words a Run frame carries past its
/// frame.
#[cfg(feature = "linux")]
pub(crate) const ARGV_AREA: u64 = 0x2a_1000;

/// The first argument word of a Run frame whose words lie in the argument
/// area.
#[cfg(feature = "linux")]
pub(crate) const ARGV_MARKER: u64 = 0x5344_524f_5756_4752;

/// The cached keys of the scores of one query an Attend text takes at most:
/// the score row of a slice as 16-flit chunks of the register file (64
/// chunks of 128 keys).
#[cfg(feature = "linux")]
pub(crate) const ATTEND_KEYS: u64 = 8_192;

/// The finite BF16 minimum the official attention task selects for a hidden
/// key (`0xff7f0000` expanded to FP32), the score each hidden key of an
/// Attend row takes ahead of its softmax.
#[cfg(feature = "linux")]
pub(crate) const ATTEND_FLOOR: u16 = 0xff7f;

/// The attribute words of one row plan.
#[cfg(feature = "linux")]
pub(crate) const ATTRIBUTES: usize = 16;

/// The axes of each shape of a direct memory access descriptor.
pub(crate) const AXES: usize = 8;

/// The PE local address of the resident image and its EL1 entry.
#[cfg(feature = "linux")]
pub(crate) const BASE: u64 = 0x20_0000;

/// The alphabet of the base64 text a program reaches the management core
/// in.
#[cfg(feature = "linux")]
pub(crate) const BASE64: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The offset of the active flag of a Run Batch in the resident state.
#[cfg(feature = "linux")]
pub(crate) const BATCH_ACTIVE: u32 = 0x100;

/// The operand cells one batch of a schedule holds at most: a half of the
/// operand cells of the ring.
pub(crate) const BATCH_CELLS: usize = 32;

/// The shift of the Cell Count field of a batch header.
pub(crate) const BATCH_CELL_SHIFT: u32 = 8;

/// The command words one batch of a schedule holds at most.
pub(crate) const BATCH_COMMANDS: usize = 31;

/// The offset of the copy cursor of a Run Batch in the resident state.
#[cfg(feature = "linux")]
pub(crate) const BATCH_COPY: u32 = 0x118;

/// The offset of the entry count of a Run Batch in the resident state.
#[cfg(feature = "linux")]
pub(crate) const BATCH_COUNT: u32 = 0x108;

/// The PE local area of the entries of a Run Batch.
#[cfg(feature = "linux")]
pub(crate) const BATCH_ENTRIES: u64 = STATE + 0x2000;

/// The shift of the Half bit of a batch header.
pub(crate) const BATCH_HALF_SHIFT: u32 = 16;

/// The offset of the frame header of a Run Batch in the resident state.
#[cfg(feature = "linux")]
pub(crate) const BATCH_HEADER: u32 = 0x128;

/// The entries one Run Batch frame carries at most.
#[cfg(feature = "linux")]
pub(crate) const BATCH_LIMIT: usize = (FRAME_LIMIT - 24) / 8;

/// The offset of the next entry of a Run Batch in the resident state.
#[cfg(feature = "linux")]
pub(crate) const BATCH_NEXT: u32 = 0x110;

/// The offset of the running entry of a Run Batch in the resident state.
#[cfg(feature = "linux")]
pub(crate) const BATCH_RUN: u32 = 0x120;

/// The BF16 bits of 1.
#[cfg(feature = "linux")]
pub(crate) const BF16_ONE: u16 = 0x3f80;

/// The alignment of each data block of a stage text and of the text itself.
pub(crate) const BLOCK_ALIGN: usize = 256;

/// The descriptor of the PE control tables of each firmware release the own
/// driver opens the processing elements by, its `boot_layout` record.
#[cfg(feature = "linux")]
pub(crate) const BOOT_LAYOUTS: [&str; 2] = [
    "release=2026.2.2 silicon=0x834250 nec=0x834268 state=0x838178 \
     reserved=0x836f80 pec=0x836d70 core=0x836db8 sram_resource=0x836e00 \
     pec_enable=0xc0000f",
    "release=2026.3.0 silicon=0x833250 nec=0x833268 state=0x8370d0 \
     reserved=0x835ed8 pec=0x835cb8 core=0x835d00 sram_resource=0x835d58 \
     pec_enable=0xc00007",
];

/// The flag of the boot request of the own driver that prepares the cores
/// of a mask.
#[cfg(feature = "linux")]
pub(crate) const BOOT_PREPARE: u32 = 0xc000_0000;

/// The PE local address of the eight boot report words of a PE.
#[cfg(feature = "linux")]
pub(crate) const BOOT_REPORT: u64 = 0x40_ffc0;

/// The flag of the boot request of the own driver that stages the image of
/// one PE.
#[cfg(feature = "linux")]
pub(crate) const BOOT_STAGE: u32 = 0x8000_0000;

/// The PE local table of the task identifiers whose programs the program
/// cache holds.
#[cfg(feature = "linux")]
pub(crate) const CACHED_TASKS: u64 = TASK_TABLE + 0x1_0000;

/// The operand cells of the command ring.
pub(crate) const CELLS: u8 = 64;

/// The operand slots of a `Direct Memory Access` command, one an engine of
/// the fused PEs.
pub(crate) const CELLS_DMA: usize = 4;

/// The shift of the first operand cell field of a command word; the fields
/// of the second, the third and the fourth cells follow six bits apart.
pub(crate) const CELL_SHIFTS: [u32; 4] = [19, 13, 7, 1];

/// The local channel devices of a card.
#[cfg(feature = "linux")]
pub(crate) const CHANNELS: u8 = 8;

/// The bytes of a channel command body at byte 48 of a submission entry.
#[cfg(feature = "linux")]
pub(crate) const CHANNEL_BODY: usize = 16;

/// The channel operation code of a Card Copy command.
#[cfg(feature = "linux")]
pub(crate) const CHANNEL_CARD_COPY: u32 = 2;

/// The channel operation code of a Card to Node command.
#[cfg(feature = "linux")]
pub(crate) const CHANNEL_CARD_TO_NODE: u32 = 0;

/// The bytes of one channel descriptor.
#[cfg(feature = "linux")]
pub(crate) const CHANNEL_DESCRIPTOR: usize = 24;

/// The channel operation code of an Exported Buffer command, first
/// direction.
#[cfg(feature = "linux")]
pub(crate) const CHANNEL_EXPORTED_FIRST: u32 = 3;

/// The channel operation code of an Exported Buffer command, second
/// direction.
#[cfg(feature = "linux")]
pub(crate) const CHANNEL_EXPORTED_SECOND: u32 = 4;

/// The channel operation code of a Node to Card command.
#[cfg(feature = "linux")]
pub(crate) const CHANNEL_NODE_TO_CARD: u32 = 1;

/// The bytes one channel descriptor moves at most.
#[cfg(feature = "linux")]
pub(crate) const CHANNEL_PART: u64 = 16_777_215;

/// The control request number of a Boot Image Upload command.
#[cfg(feature = "linux")]
pub(crate) const CHANNEL_REQUEST_BOOT: u32 = 4;

/// The control request number of a Card to Node Copy command.
#[cfg(feature = "linux")]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) const CHANNEL_REQUEST_CARD_TO_NODE: u32 = 3;

/// The control request number of a Node to Card Copy command.
#[cfg(feature = "linux")]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) const CHANNEL_REQUEST_NODE_TO_CARD: u32 = 2;

/// The control request number of a Translation Select command.
#[cfg(feature = "linux")]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) const CHANNEL_REQUEST_TRANSLATION: u32 = 1;

/// The accumulator entries of one slice of the K-group walk at most.
#[cfg(feature = "linux")]
pub(crate) const CHUNK_ENTRIES: u64 = 8;

/// The slices of one K group of the K-group walk and their log2, the
/// narrower group first: eight-slice groups wherever their chunks fit a
/// slice, sixteen past them.
#[cfg(feature = "linux")]
pub(crate) const CHUNK_GROUPS: [(u64, u8); 2] = [(8, 3), (16, 4)];

/// The columns of one 256-byte K unit of the K-group walk.
#[cfg(feature = "linux")]
pub(crate) const CHUNK_UNIT: u64 = 128;

/// The PCI device identifiers of the RNGD class.
#[cfg(feature = "linux")]
pub(crate) const CLASS_DEVICES: [u16; 1] = [1];

/// The management attribute that names the PCI function of a card.
#[cfg(feature = "linux")]
pub(crate) const CLASS_FUNCTION: &str = "busname";

/// The management attribute of the health of a card, and its healthy value.
#[cfg(feature = "linux")]
pub(crate) const CLASS_HEALTH: [&str; 2] = ["device_state", "0"];

/// The class of the management devices of the own driver.
#[cfg(feature = "linux")]
pub(crate) const CLASS_MANAGEMENT: &str = "rngd_mgmt";

/// The kernel module of the own driver, which serves the cards of the class.
#[cfg(feature = "linux")]
pub(crate) const CLASS_MODULE: &str = "furiosa_rngd";

/// The name of the accelerator class of the RNGD card.
#[cfg(feature = "linux")]
pub(crate) const CLASS_NAME: &str = "furiosa.ai/rngd";

/// The management attribute of the PEs a card holds busy.
#[cfg(feature = "linux")]
pub(crate) const CLASS_OCCUPANCY: &str = "pe_occupancy";

/// The PCI vendor identifier of the RNGD class.
#[cfg(feature = "linux")]
pub(crate) const CLASS_VENDOR: u16 = 0x1ed2;

/// The PEs of the cluster the session runs: the first cluster of four
/// fused PEs.
#[cfg(feature = "linux")]
pub(crate) const CLUSTER_MASK: u8 = 0x0f;

/// The suffix of the node of the PE group of the cluster the session runs.
#[cfg(feature = "linux")]
pub(crate) const CLUSTER_NODE: &str = "pe0-3";

/// The PE local area of the frame cache.
#[cfg(feature = "linux")]
pub(crate) const COMMAND_CACHE: u64 = INPUT - (256 << 10);

/// The offset of the Commit row count in a Main image of the stationary
/// walk.
#[cfg(feature = "linux")]
pub(crate) const COMMIT_ROWS: usize = 0x112;

/// The bytes of the answer cell of a Compact row whose count answers the
/// call: one flit of the scratch of its run.
#[cfg(feature = "linux")]
pub(crate) const COMPACT_ANSWER: u64 = 32;

/// The fewest mask elements of a Compact row on the card: the masks of 4096
/// elements answer on the card as their bodies answer, the served router
/// masks of 32 elements hold the command ring past its entry budget, and a
/// smaller mask runs its portable body, which costs less than one card call.
#[cfg(feature = "linux")]
pub(crate) const COMPACT_LEAST: u64 = 4096;

/// The fewest output elements of a row the broadcast, scaled and statistic
/// compositions take on the card: a smaller row (a decode step of one
/// position) runs its portable body, which costs less than one card call.
#[cfg(feature = "linux")]
pub(crate) const COMPOSED_LEAST: u64 = 1 << 16;

/// The fewest channels of each head of a dense cache write on the card: a
/// narrower head (64 channels) runs its portable body: its two copies on the
/// card cost more than the body at 128 positions and hold the card at 1024.
#[cfg(feature = "linux")]
pub(crate) const DENSE_CACHE_CHANNELS: u64 = 128;

/// The fewest output elements of a dense map, fill or take and the fewest
/// source elements of a dense put on the card:
/// a smaller one (a decode step of one position) runs its portable body.
#[cfg(feature = "linux")]
pub(crate) const DENSE_LEAST: u64 = 1 << 12;

/// The fewest output elements of a dense zip on the card: a smaller one (the
/// residual sum of a decode step, which the host norm reads next) runs its
/// portable body, which costs less than one card call and its return.
#[cfg(feature = "linux")]
pub(crate) const DENSE_ZIP_LEAST: u64 = 1 << 14;

/// The offset of the group words inside the resident image.
#[cfg(feature = "linux")]
pub(crate) const CONFIG: usize = 0x400;

/// The shift of the Context bit of a Start or a Wait command word.
pub(crate) const CONTEXT_SHIFT: u32 = 24;

/// The shift of the size field of a control request of the own driver.
#[cfg(feature = "linux")]
pub(crate) const CONTROL_SIZE_SHIFT: u32 = 16;

/// The address of the completion ring of the PE queue.
#[cfg(feature = "linux")]
pub(crate) const CQ: u64 = 0x50_0020_0000;

/// The slices of a group dealt over the fused PEs of a cluster: the 64 of
/// each PE, each PE's engine moving the rows of its own slices.
#[cfg(feature = "linux")]
pub(crate) const DEALT_SLICES: u64 = SLICES_PE * CELLS_DMA as u64;

/// The encodings of the dense set: the encoding byte of an operand holds
/// its place among them, and an absent operand holds this count, the first
/// niche of the byte.
#[cfg(feature = "linux")]
pub(crate) const DENSE_CODES: u64 = 18;

/// The encodings of the dense set the operand records of the rows read,
/// from binary32 to E8M0 in their declared order; the 4-bit integers and
/// the block encodings past them keep the fallback body.
#[cfg(feature = "linux")]
pub(crate) const DENSE_RECORDED: u64 = 14;

/// The channels a product holds from which the session deals its channels
/// over the two clusters of a card, each cluster whole runs of [`DEAL_RUN`]
/// channels.
#[cfg(feature = "linux")]
pub(crate) const DEAL_CHANNELS: u64 = 256;

/// The channels of one run of an MXFP4 product dealt over the two clusters
/// of a card: one flit of 16 channels, four dequantization groups of four.
#[cfg(feature = "linux")]
pub(crate) const DEAL_MXFP4_RUN: u64 = 16;

/// The rows a product of undealt channels holds from which the session
/// deals its rows over the two clusters of a card.
#[cfg(feature = "linux")]
pub(crate) const DEAL_ROWS: u64 = 32;

/// The channels of one run of a product dealt over the two clusters of a
/// card.
#[cfg(feature = "linux")]
pub(crate) const DEAL_RUN: u64 = 64;

/// The attributes the machine demands of every record: a stage reaches linear
/// memory with zero bound guards, and a task holds the card until its loops
/// end.
pub(crate) const DEMANDS: Attributes =
    Attributes::BOUNDED_MEMORY.union(Attributes::BOUNDED_LOOPS);

/// The calls a run nests at most before it stops.
pub(crate) const DEPTH: u32 = 256;

/// The byte offset of the Access Count field of a descriptor.
pub(crate) const DESCRIPTOR_ACCESSES: usize = 12;

/// The bits of the Descriptor Address field of a descriptor pointer.
pub(crate) const DESCRIPTOR_ADDRESS: u64 = (1 << 40) - 1;

/// The bytes of one direct memory access descriptor.
pub(crate) const DESCRIPTOR_BYTES: usize = 256;

/// The byte offset of the Destination Address field of a descriptor.
pub(crate) const DESCRIPTOR_DESTINATION: usize = 24;

/// The byte offset of the Destination Limits field of a descriptor.
pub(crate) const DESCRIPTOR_DESTINATION_LIMITS: usize = 80;

/// The byte offset of the Destination Strides field of a descriptor.
pub(crate) const DESCRIPTOR_DESTINATION_STRIDES: usize = 96;

/// The byte offset of the Index Entries field of a descriptor.
pub(crate) const DESCRIPTOR_ENTRIES: usize = 128;

/// The byte offset of the Index Selector field of a descriptor.
pub(crate) const DESCRIPTOR_SELECTOR: usize = 8;

/// The byte offset of the Source Address field of a descriptor.
pub(crate) const DESCRIPTOR_SOURCE: usize = 16;

/// The byte offset of the Source Limits field of a descriptor.
pub(crate) const DESCRIPTOR_SOURCE_LIMITS: usize = 32;

/// The byte offset of the Source Strides field of a descriptor.
pub(crate) const DESCRIPTOR_SOURCE_STRIDES: usize = 48;

/// The words of a strided copy of the transfer set: its fragment, then the
/// extents, the source strides and the destination strides of its loop axes.
pub(crate) const DESCRIPTOR_WORDS: usize = 1 + 3 * transfer::consts::AXES;

/// The Mode of an offset transfer whose index entries offset each fragment
/// of the destination.
pub(crate) const DMA_DESTINATION_OFFSET: u8 = 2;

/// The Mode of a direct transfer: the shape alone places every fragment.
pub(crate) const DMA_DIRECT: u8 = 0;

/// The operand cell of an idle slot of a Direct Memory Access command: `1`
/// in bits 31:00 and `0` in bits 63:32.
pub(crate) const DMA_IDLE: u64 = 0xffff_ffff;

/// The Mode of an offset transfer whose index entries offset each fragment
/// of the source.
pub(crate) const DMA_SOURCE_OFFSET: u8 = 1;

/// The error number of a busy resource.
#[cfg(feature = "linux")]
pub(crate) const EBUSY: c_int = 16;

/// The error number of an argument outside its encoding.
#[cfg(feature = "linux")]
pub(crate) const EINVAL: c_int = 22;

/// The error number of an input and output error.
#[cfg(feature = "linux")]
pub(crate) const EIO: c_int = 5;

/// The element encoding code of a truth value in a byte (PolyASM book,
/// Element Encodings).
#[cfg(feature = "linux")]
pub(crate) const ENCODING_TRUTH: u64 = 12;

/// The bytes from which one transfer spreads over the engines of the fused
/// PEs.
#[cfg(feature = "linux")]
pub(crate) const ENGINE_BYTES: u64 = 16 << 10;

/// The bytes one engine moves each second in fragments of `FRAGMENT_FULL`
/// bytes and more.
#[cfg(feature = "linux")]
pub(crate) const ENGINE_RATE: f64 = 102.0e9;

/// The engine seconds from which one transfer spreads over the engines of
/// the fused PEs.
#[cfg(feature = "linux")]
pub(crate) const ENGINE_SECONDS: f64 = 2.0e-6;

/// The index entries of a direct memory access descriptor.
pub(crate) const ENTRIES: usize = 32;

/// The polls of the command head the entry of a stage spends on one batch,
/// about 5 s of polls: the longest batch of the engines (a strided copy of
/// millions of element fragments at 170 ns each) completes inside it.
pub(crate) const ENTRY_BUDGET: u64 = 0x1000_0000;

/// The status of a stage task whose batch keeps the ring past its budget.
pub(crate) const ENTRY_EXHAUSTED: u64 = 37;

/// The PE local address of the event head and tail of the TUC.
#[cfg(feature = "linux")]
pub(crate) const EVENTS: u64 = TUC + 0x50;

/// The namespaces of the extension sets whose engines the card runs: the
/// math set on the vector unit, the matrix set on the DPE and the vector
/// unit, the memory set on the transfer engines, and the vector set on the
/// vector unit; the lane set on the vector unit and the transfer engines, the
/// tensor set on the DPE, and the transfer set on the transfer engines.
pub(crate) const EXTENSIONS: &[&str] = &[
    lane::consts::NAMESPACE,
    math::consts::NAMESPACE,
    matrix::consts::NAMESPACE,
    memory::consts::NAMESPACE,
    tensor::consts::NAMESPACE,
    transfer::consts::NAMESPACE,
    vector::consts::NAMESPACE,
];

/// The offset of the fetch flit count in a Main image of the stationary
/// walk.
#[cfg(feature = "linux")]
pub(crate) const FETCH_FLITS: usize = 0x50;

/// The offset of the fetch row count in a Main image of the stationary walk.
#[cfg(feature = "linux")]
pub(crate) const FETCH_ROWS: usize = 0x26;

/// The image fields of each firmware release the session reads, by the
/// release text the card answers.
#[cfg(feature = "linux")]
pub(crate) const FIRMWARE_FIELDS: [(&[u8], FirmwareFields); 2] = [
    (
        b"2026.2.2",
        FirmwareFields {
            mailbox: 0x83_4260,
            silicon: 0x83_4250,
            pe_config: 0x83_4210,
            nec: 0x83_4268,
            state: 0x83_8178,
            spm: 0x83_6e00,
            pec: 0x83_6d70,
            tdma: 0x83_8120,
        },
    ),
    (
        b"2026.3.0",
        FirmwareFields {
            mailbox: 0x83_3260,
            silicon: 0x83_3250,
            pe_config: 0x83_3210,
            nec: 0x83_3268,
            state: 0x83_70d0,
            spm: 0x83_5d58,
            pec: 0x83_5cb8,
            tdma: 0x83_7078,
        },
    ),
];

/// The bytes of one fragment of a transfer at most.
#[cfg(feature = "linux")]
pub(crate) const FRAGMENT_BYTES: u64 = 8192;

/// The engine seconds of one fragment from `FRAGMENT_LINE` bytes at least.
#[cfg(feature = "linux")]
pub(crate) const FRAGMENT_FLOOR: f64 = 5.5e-9;

/// The bytes from which a fragment moves at the rate of the engine.
#[cfg(feature = "linux")]
pub(crate) const FRAGMENT_FULL: u64 = 1024;

/// The bytes of a line of a fragment: the unit of a fragment split over the
/// engines, and the bytes below which each fragment into HBM takes
/// `FRAGMENT_NARROW`.
#[cfg(feature = "linux")]
pub(crate) const FRAGMENT_LINE: u64 = 32;

/// The engine seconds of one fragment below `FRAGMENT_LINE` bytes into HBM.
#[cfg(feature = "linux")]
pub(crate) const FRAGMENT_NARROW: f64 = 170.0e-9;

/// The bytes of a stage task frame header.
#[cfg(feature = "linux")]
pub(crate) const FRAME_HEADER: usize = 16;

/// The bytes one stage task frame spans at most.
#[cfg(feature = "linux")]
pub(crate) const FRAME_LIMIT: usize = 1000;

/// The argument words one Run frame carries in place.
#[cfg(feature = "linux")]
pub(crate) const FRAME_WORDS: usize = 122;

/// The most elements a slice of the Gated row takes in one run of its text
/// that deals its slices past the lead PE, the segment the card answers for a
/// part of a prefill of 1024 positions over 14336 channels; a call past it
/// takes the row in parts of whole rows.
#[cfg(feature = "linux")]
pub(crate) const GATED_SEGMENT: u64 = 14_336;

/// The group kind of a field of the address of the data of the text.
pub(crate) const GROUP_BLOCK: u8 = 4;

/// The capability bit of a PE group node that takes stage task frames.
#[cfg(feature = "linux")]
pub(crate) const GROUP_FRAMES: c_int = 2;

/// The group kind of a field of the address of the data of the text in the
/// window of the lead PE, which the engines of its fused PEs read through.
pub(crate) const GROUP_GLOBAL: u8 = 5;

/// The Resolved Base of a relocation group ahead of its first resolution:
/// `1` in the highest bit and in the lowest bit.
pub(crate) const GROUP_UNRESOLVED: u64 = (1 << 63) | 1;

/// The group kind of a field of the value of an invocation word.
#[cfg(feature = "linux")]
pub(crate) const GROUP_VALUE: u8 = 3;

/// The group kind of a field of the guest address in an invocation word.
pub(crate) const GROUP_WORD: u8 = 2;

/// The shift of the Invocation Word field of a relocation group header.
pub(crate) const GROUP_WORD_SHIFT: u32 = 8;

/// The base of card memory in the address space of the processing elements.
#[cfg(feature = "linux")]
pub(crate) const HBM_BASE: u64 = 0xc0_0000_0000;

/// The gibibytes of card memory the page tables of the resident image map.
#[cfg(feature = "linux")]
pub(crate) const HBM_GIB: u64 = 48;

/// The offset of the write-back alias of card memory in the address space of
/// the processing elements.
#[cfg(feature = "linux")]
pub(crate) const HBM_WRITE_BACK_ALIAS: u64 = 0x10_0000_0000;

/// The shift of the Start Identifier, Selector and Identifier fields.
pub(crate) const IDENTIFIER_SHIFT: u32 = 16;

/// The address of the firmware image in the address space of the
/// management core.
#[cfg(feature = "linux")]
pub(crate) const IMAGE_BASE: u64 = 0xffff_ffc0_1000_0000;

/// The bits of the Immediate Value field of a Set Register Immediate
/// command.
pub(crate) const IMMEDIATE: u32 = (1 << 19) - 1;

/// The program cache word of the Initialize frame: its high half selects
/// the program cache of the resident loop, so each task copies its text
/// into a cache slot of PE memory at its first Run and runs it there from
/// then on, as the official runtime keeps its task images in instruction
/// memory.
#[cfg(feature = "linux")]
pub(crate) const INITIALIZE_CACHE: u64 = 1 << 32;

/// The poll budget of the Initialize frame, in milliseconds.
#[cfg(feature = "linux")]
pub(crate) const INITIALIZE_TICKS: u64 = 60_000;

/// The PE local area of the frame a request carries and of its reply.
#[cfg(feature = "linux")]
pub(crate) const INPUT: u64 = 0x2a_0000;

/// The offset of the iteration row count in a Main image of the stationary
/// walk.
#[cfg(feature = "linux")]
pub(crate) const ITER_ROWS: usize = 0xa6;

/// The slice SRAM offset of the BF16 score rows of an Attend text whose
/// rows stay in slice SRAM, row r in slice r, as the official attention task
/// keeps them between its DPE and vector Mains.
#[cfg(feature = "linux")]
pub(crate) const KEPT_SCORES: u64 = 0x1_0000;

/// The slice SRAM offset of the BF16 visibility row of each kept score row.
#[cfg(feature = "linux")]
pub(crate) const KEPT_TABLE: u64 = 0x4_0000;

/// The slice SRAM offset of the BF16 score rows past their visibility.
#[cfg(feature = "linux")]
pub(crate) const KEPT_MASKED: u64 = 0x4_8000;

/// The slice SRAM offset of the BF16 probability rows of the kept rows.
#[cfg(feature = "linux")]
pub(crate) const KEPT_PROBABILITIES: u64 = 0x6_0000;

/// The shift of the Length field of a Register Block operand.
pub(crate) const LENGTH_SHIFT: u32 = 24;

/// The bytes of one line of linear memory, the boundary the channels move
/// regions whole and at full rate from.
pub(crate) const LINE: usize = 64;

/// The bytes of card memory the session places past linear memory, which
/// linear memory grows into in place (the cache and the activations of a
/// serving guest past its resident checkpoint).
#[cfg(feature = "linux")]
pub(crate) const LINEAR_ROOM: u64 = 1 << 30;

/// The bits of the Local Memory Address field of a Register Block operand.
pub(crate) const LOCAL_ADDRESS: u64 = (1 << 24) - 1;

/// The advice that gathers the pages of a span into transparent huge pages
/// of the host in place.
#[cfg(feature = "linux")]
pub(crate) const MADV_COLLAPSE: c_int = 25;

/// The kind of the shared region of the control words of the mailbox.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_CONTROL: u32 = 4;

/// The bytes of the shared region of the control words, at least.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_CONTROL_BYTES: u32 = 0x6_2000;

/// The kind of the shared region of the output of the mailbox.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_DATA: u32 = 5;

/// The bytes of the shared region of the output, at least, and of one
/// output at most.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_DATA_BYTES: u32 = 0x1000;

/// The entries of the command ring and of the completion ring of the
/// mailbox.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_INDICES: u32 = 1024;

/// The kind of a shell command packet of the mailbox.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_KIND: u32 = 12;

/// The bytes of one shell command of the mailbox, past the last.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_LIMIT: usize = 256;

/// The bytes ahead of the text of an output of the mailbox.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_OUTPUT: u32 = 320;

/// The offset of the command packet in the control region.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_PACKET: u64 = 0x1000;

/// The bytes of one command packet of the mailbox.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_PACKET_BYTES: usize = 264;

/// The base64 characters one command of an upload carries.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_PART: usize = 160;

/// The pause between two reads of the indices of the mailbox.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_POLL: Duration = Duration::from_millis(1);

/// The signature of an output of the mailbox.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_SIGNATURE: u32 = 0xf254_2022;

/// The offset of the status of a command in the control region.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_STATUS: u64 = 0x6_1008;

/// The wait of the mailbox for a free ring and for a completion.
#[cfg(feature = "linux")]
pub(crate) const MAILBOX_WAIT: Duration = Duration::from_secs(15);

/// The bytes of one Main image.
#[cfg(feature = "linux")]
pub(crate) const MAIN_BYTES: usize = 1320;

/// The register span between two Main contexts: context c from
/// `MAIN_SFR + c · MAIN_CONTEXT` (Main1 from `0xff1800`).
#[cfg(feature = "linux")]
pub(crate) const MAIN_CONTEXT: u32 = 0x800;

/// The register address of the first Main context.
#[cfg(feature = "linux")]
pub(crate) const MAIN_SFR: u32 = 0xff_1000;

/// The addresses of the mappings of the management core.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_ADDRESSES: Range<u64> =
    0xffff_ff80_0000_0000..0xffff_ffff_ffff_f000;

/// The management command identifier of Get Element Configuration.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_CONFIGURATION: u16 = 120;

/// The control request of the management device without its number and
/// its size: both directions of the type `N`.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_CONTROL: u32 = 0xc000_4e00;

/// The management command identifier of Set Default Window.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_DEFAULT: u16 = 6;

/// The double words of a management command entry and of its completion
/// entry, side by side in one control request of the management device.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_ENTRY: usize = 31;

/// The management command identifier of Get Frequency Limit.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_GET_LIMIT: u16 = 211;

/// The management command identifier of Get Element Governor.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_GOVERNOR: u16 = 231;

/// The management command identifier of Get Card Health.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_HEALTH: u16 = 108;

/// The management command identifier of Identify Card.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_IDENTIFY: u16 = 112;

/// The management command identifier of Identify Card Number.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_NUMBER: u16 = 116;

/// The payload double words one management entry carries at most.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_PAYLOAD: usize = 29;

/// The management command identifier of Set Peer Window.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_PEER_WINDOW: u16 = 5;

/// The management command identifier of Read Word.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_READ: u16 = 100;

/// The management command identifier of Get Shared Region.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_REGION: u16 = 128;

/// The management command identifier of Register Completion Queue.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_REGISTER: u16 = 1;

/// The management command identifier of Identify Firmware Release.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_RELEASE: u16 = 113;

/// The number of the control request of a management command entry.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_REQUEST: u32 = 2;

/// The management command identifier of Set Frequency Limit.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_SET_LIMIT: u16 = 210;

/// The management command identifier of Start Group.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_START: u16 = 102;

/// The shift of the Status field of a management completion word.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_STATUS_SHIFT: u32 = 16;

/// The management command identifier of Stop Group.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_STOP: u16 = 103;

/// The management command identifier of Set Element Window.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_WINDOW: u16 = 0;

/// The bytes of the window descriptor of a Set Element Window request.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_WINDOW_BYTES: usize = 18;

/// The number of the control request of a window descriptor.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_WINDOW_REQUEST: u32 = 3;

/// The management command identifier of Write Word.
#[cfg(feature = "linux")]
pub(crate) const MANAGEMENT_WRITE: u16 = 101;

/// The mapping flag of a shared mapping.
#[cfg(feature = "linux")]
pub(crate) const MAP_SHARED: c_int = 1;

/// The unit mask of a Start of the Combined form.
pub(crate) const MASK_COMBINED: u16 = 63;

/// The unit mask of a Start of the Product form: Main fetch, the dot product
/// engines and Main commit.
pub(crate) const MASK_PRODUCT: u16 = 39;

/// The unit mask of a Start of the Product with Epilogue form.
pub(crate) const MASK_PRODUCT_EPILOGUE: u16 = 47;

/// The unit mask of a Start of the Product with Route form.
pub(crate) const MASK_PRODUCT_ROUTE: u16 = 55;

/// The unit mask of a Start of the Register File Load form.
pub(crate) const MASK_REGISTER_FILE_LOAD: u16 = 577;

/// The unit mask of a Start of the Register Load form.
pub(crate) const MASK_REGISTER_LOAD: u16 = 321;

/// The unit mask of a Start of the Regrouping form.
pub(crate) const MASK_REGROUPING: u16 = 35;

/// The unit mask of a Start of the Route form.
pub(crate) const MASK_ROUTE: u16 = 51;

/// The unit mask of a Start of the Statistic form.
pub(crate) const MASK_STATISTIC: u16 = 523;

/// The unit mask of a Start of the Vector form: Main fetch, the vector unit
/// and Main commit.
pub(crate) const MASK_VECTOR: u16 = 43;

/// The encoding word of the MXFP4 weight codes of a scaled General Matrix
/// Multiply row: E2M1 codes in bits 7:0 under the E8M0 block exponents of
/// the fifth operand, its slot plus one in bits 15:8 as served operands
/// name their scales.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_CODE: u64 = Code::E2m1.word() | (4 + 1) << 8;

/// The slice SRAM bytes of the code rows of one MXFP4 dequantization pass.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_CODE_BYTES: u64 = 0x1_0000;

/// The slice SRAM offset of the code rows of an MXFP4 dequantization pass.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_CODE_SRAM: u64 = 0x1_0000;

/// The first and the last E8M0 block exponent of the standalone MXFP4
/// dequantization the card answers bit for bit with the body of the lane
/// set: the exponents of served weights (field 0 of the card read); a block
/// past them leaves the call to the body.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_EXPONENTS: [u8; 2] = [112, 142];

/// The fetch mode word of the MXFP4 dequantization Main of the official
/// mid_tokenwise_moe tasks: the table fetch of each code byte.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_FETCH: u64 = 0x0000_9000_4200_0002;

/// The widest fragment of one MXFP4 code row transfer.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_FRAGMENT: u64 = 0x2000;

/// The E4M3 bytes of the E2M1 magnitudes 0, 0.5, 1, 1.5, 2, 3, 4 and 6.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_MAGNITUDE: [u8; 8] =
    [0x00, 0x30, 0x38, 0x3c, 0x40, 0x44, 0x48, 0x4c];

/// The slice SRAM bytes of the BF16 rows of one MXFP4 dequantization pass.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_ROW_BYTES: u64 = 0x2_0000;

/// The slice SRAM offset of the BF16 rows of an MXFP4 dequantization pass.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_ROW_SRAM: u64 = 0x2_0000;

/// The slice SRAM bytes of the exponent span of one MXFP4 dequantization
/// pass.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_SCALE_BYTES: u64 = 0x2000;

/// The slice SRAM offset of the exponent span of an MXFP4 dequantization
/// pass.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_SCALE_SRAM: u64 = 0x8000;

/// The branch word of the exponent Main the official mid_tokenwise_moe
/// tasks set after its image: the signed byte ranges (mxfp4.py:717,753).
#[cfg(feature = "linux")]
pub(crate) const MXFP4_SIGNED: u32 = 0x201;

/// The table operands of the official mid_tokenwise_moe tasks: the pair
/// table at slice SRAM `MXFP4_TABLE_SRAM`, eight bytes in each slice.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_TABLE: [u64; 2] =
    [0x0024_0000_0800_6000, 0x0408_0008_0200_9000];

/// The slice SRAM offset of the eight bytes of the pair table each slice
/// holds.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_TABLE_SRAM: u64 = 0x6000;

/// The branch word of the dequantization Main the official
/// mid_tokenwise_moe tasks set after its image: the zero and sign tags of
/// the vector units.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_TAGS: u32 = 0x2111;

/// The exponent words one pass loads into the vector register file: 192
/// rows of eight 32-bit words from row 0.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_WORDS: u64 = 1536;

/// The slice SRAM offset of the exponent words of an MXFP4 dequantization
/// pass.
#[cfg(feature = "linux")]
pub(crate) const MXFP4_WORD_SRAM: u64 = 0xa000;

/// The head width of the prompt P x V batches that run their portable body:
/// the card sums of strong cancellation there keep less than binary32
/// precision and part the official tokens of a served prompt.
#[cfg(feature = "linux")]
pub(crate) const NARROW_HEADS: u64 = 64;

/// The slice SRAM offset the conversion of FP32 rows writes its BF16 rows at.
#[cfg(feature = "linux")]
pub(crate) const NARROW_TARGET: u64 = 0x5_0000;

/// The NEC windows of the mode-one transfer engines, by the cluster
/// selector.
#[cfg(feature = "linux")]
pub(crate) const NEC_WINDOWS: [u32; 2] = [0x2040, 0x2440];

/// The directory of the nodes of the own driver.
#[cfg(feature = "linux")]
pub(crate) const NODES: &str = "/dev/rngd";

/// The TUC opcode of Direct Memory Access.
pub(crate) const OPCODE_DMA: u32 = 22;

/// The TUC opcode of the register file load of the official
/// mid_tokenwise_moe tasks.
pub(crate) const OPCODE_FILE: u32 = 13;

/// The TUC opcode of Set Register Immediate.
pub(crate) const OPCODE_IMMEDIATE: u32 = 1;

/// The TUC opcode of Interrupt.
pub(crate) const OPCODE_INTERRUPT: u32 = 18;

/// The TUC opcode of Load Registers.
pub(crate) const OPCODE_LOAD: u32 = 4;

/// The TUC opcode of Set Register.
pub(crate) const OPCODE_SET: u32 = 2;

/// The shift of the Opcode field of a command word.
pub(crate) const OPCODE_SHIFT: u32 = 25;

/// The TUC opcode of Start.
pub(crate) const OPCODE_START: u32 = 16;

/// The TUC opcode of the table load of the official mid_tokenwise_moe tasks.
pub(crate) const OPCODE_TABLE: u32 = 11;

/// The TUC opcode of Wait.
pub(crate) const OPCODE_WAIT: u32 = 17;

/// The words of one operand record of a row plan.
#[cfg(feature = "linux")]
pub(crate) const OPERAND_WORDS: usize = 16;

/// The operand records of one row plan.
#[cfg(feature = "linux")]
pub(crate) const OPERANDS: usize = 8;

/// The open flag that closes a descriptor across an exec.
#[cfg(feature = "linux")]
pub(crate) const O_CLOEXEC: c_int = 0o2_000_000;

/// The open flag of reads alone.
#[cfg(feature = "linux")]
pub(crate) const O_RDONLY: c_int = 0;

/// The open flag of reads and writes.
#[cfg(feature = "linux")]
pub(crate) const O_RDWR: c_int = 2;

/// The page map node of the process, which the write watch scans.
#[cfg(feature = "linux")]
pub(crate) const PAGEMAP: &CStr = c"/proc/self/pagemap";

/// The control request of the page map node that scans a span of pages.
#[cfg(feature = "linux")]
pub(crate) const PAGEMAP_SCAN: c_ulong = 0xc060_6610;

/// The entries of the SRAM page table.
#[cfg(feature = "linux")]
pub(crate) const PAGES: usize = 128;

/// The register that turns the SRAM page table on.
#[cfg(feature = "linux")]
pub(crate) const PAGES_ENABLE: u32 = 0xff_0030;

/// The physical pages of slice SRAM.
#[cfg(feature = "linux")]
pub(crate) const PAGES_PHYSICAL: usize = 16;

/// The registers of the SRAM page table.
#[cfg(feature = "linux")]
pub(crate) const PAGES_SFR: u32 = 0xff_0200;

/// The page category of a page written since its write protection.
#[cfg(feature = "linux")]
pub(crate) const PAGE_IS_WRITTEN: u64 = 1 << 1;

/// The bytes of the pattern block every fragment of a fill reads.
pub(crate) const PATTERN_BYTES: u64 = 4096;

/// The runs of each task whose argument words the frame cache patches.
#[cfg(feature = "linux")]
pub(crate) const PATCHED_RUNS: u64 = 8;

/// The PE local table of the patched argument words of each task.
#[cfg(feature = "linux")]
pub(crate) const PATCHED_TASKS: u64 = CACHED_TASKS + TASKS as u64 * 4;

/// The PE local address of the PEC doorbells of the PE queue.
#[cfg(feature = "linux")]
pub(crate) const PEC_DOORBELL: u64 = 0x0080_0800;

/// The PEs of the second cluster of the card, which runs its share of each
/// product dealt over both clusters.
#[cfg(feature = "linux")]
pub(crate) const PEER_MASK: u8 = 0xf0;

/// The suffix of the node of the PE group of the second cluster.
#[cfg(feature = "linux")]
pub(crate) const PEER_NODE: &str = "pe4-7";

/// The address of the card memory the session places in the window.
#[cfg(feature = "linux")]
pub(crate) const PE_MEMORY_BASE: u64 = HBM_BASE + (512 << 20);

/// The PE frequency limit while the cores of a mask leave their resets.
#[cfg(feature = "linux")]
pub(crate) const PE_RELEASE_FREQUENCY: u32 = 500_000_000;

/// The stride of the address spaces of the PEs of a card.
#[cfg(feature = "linux")]
pub(crate) const PE_STRIDE: u64 = 0x2000_0000;

/// The page map scan flag that ends the scan at a page outside the
/// asynchronous write protection.
#[cfg(feature = "linux")]
pub(crate) const PM_SCAN_CHECK_WPASYNC: u64 = 1 << 1;

/// The page map scan flag that write-protects the pages it answers.
#[cfg(feature = "linux")]
pub(crate) const PM_SCAN_WP_MATCHING: u64 = 1 << 0;

/// The bytes from the first weight buffer of the stationary walk to the
/// second: the panels and the parts of K take the two buffers in turn.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_BUFFER: u32 = 0x8000;

/// The slice SRAM offset the stationary walk commits its packets at.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_COMMIT: u32 = 0x2_0000;

/// The slice SRAM offset of the second running sum of the parts of K: the
/// pair Add of the vector unit folds each part into the other sum.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_FOLD: u32 = 0x1_4000;

/// The slice SRAM offset the gather of the stationary walk writes its rows at.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_GATHER: u32 = 0x1_0000;

/// The slice SRAM offset of the input rows of the stationary walk.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_INPUT: u32 = 0x2_8000;

/// The widest K of the stationary walk.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_K: u64 = 1024;

/// The slice SRAM offset of the BF16 rows the vector unit narrows from the
/// running sum of the parts of K.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_NARROW: u32 = 0x1_c000;

/// The slice SRAM offset the gather of a part of K past the first writes its
/// rows at.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_PART: u32 = 0x1_8000;

/// The rows of one block of the stationary walk at most.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_ROWS: u64 = 128;

/// The tag of the stores of the first 64 rows of a block of the stationary
/// walk; each 64 rows past them take the next tag.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_STORE_TAG: u8 = 12;

/// The slice SRAM offset of the weight buffer of the stationary walk.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_WEIGHTS: u32 = 0;

/// The tag of the first half of the weights of the first buffer of the
/// stationary walk: buffer b and half h take this tag plus 2b + h.
#[cfg(feature = "linux")]
pub(crate) const PRODUCT_WEIGHT_TAG: u8 = 8;

/// The PE local area of the first region of the program cache.
#[cfg(feature = "linux")]
pub(crate) const PROGRAM_CACHE: u64 = 0x10_0000;

/// The PE local area of the second region of the program cache.
#[cfg(feature = "linux")]
pub(crate) const PROGRAM_CACHE_EXTRA: u64 = 0x36_0000;

/// The end of the second region of the program cache.
#[cfg(feature = "linux")]
pub(crate) const PROGRAM_CACHE_LIMIT: u64 = 0x38_0000;

/// The bytes of one page of the program cache: each text takes whole pages
/// of it from a page boundary.
#[cfg(feature = "linux")]
pub(crate) const PROGRAM_PAGE: u64 = 4096;

/// The protection flag of a readable mapping.
#[cfg(feature = "linux")]
pub(crate) const PROT_READ: c_int = 1;

/// The protection flag of a writable mapping.
#[cfg(feature = "linux")]
pub(crate) const PROT_WRITE: c_int = 2;

/// The PE queue record header opcode of a Command Request.
#[cfg(feature = "linux")]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) const QUEUE_COMMAND: u8 = 1;

/// The stage task frame operation of Copy.
#[cfg(feature = "linux")]
pub(crate) const QUEUE_COPY: u16 = 4;

/// The bytes of the command descriptor of the file of a group.
#[cfg(feature = "linux")]
pub(crate) const QUEUE_DESCRIPTOR: usize = 16;

/// The stage task frame operation of Initialize.
#[cfg(feature = "linux")]
pub(crate) const QUEUE_INITIALIZE: u16 = 1;

/// The stage task frame operation of Load.
#[cfg(feature = "linux")]
pub(crate) const QUEUE_LOAD: u16 = 2;

/// The shift of the Opcode field of a PE queue record header.
#[cfg(feature = "linux")]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) const QUEUE_OPCODE_SHIFT: u32 = 56;

/// The stage task frame operation of Place.
#[cfg(feature = "linux")]
pub(crate) const QUEUE_PLACE: u16 = 8;

/// The shift of the Payload Count field of a PE queue record header.
#[cfg(feature = "linux")]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) const QUEUE_RECORDS_SHIFT: u32 = 48;

/// The stage task frame operation of Run.
#[cfg(feature = "linux")]
pub(crate) const QUEUE_RUN: u16 = 3;

/// The stage task frame operation of Run Batch.
#[cfg(feature = "linux")]
pub(crate) const QUEUE_RUN_BATCH: u16 = 7;

/// The stage task frame operation of Run Cached.
#[cfg(feature = "linux")]
pub(crate) const QUEUE_RUN_CACHED: u16 = 6;

/// The stage task frame operation of Run with Copies.
#[cfg(feature = "linux")]
pub(crate) const QUEUE_RUN_COPIES: u16 = 5;

/// The PE queue record header opcode of an Element Transfer.
#[cfg(feature = "linux")]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) const QUEUE_TRANSFER: u8 = 128;

/// The PE queue record header opcode of a Write Request.
#[cfg(feature = "linux")]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) const QUEUE_WRITE: u8 = 0;

/// The axes of one operand record of a row plan.
#[cfg(feature = "linux")]
pub(crate) const RANK: usize = 6;

/// The bytes a reply frame of the PE queue spans at most.
#[cfg(feature = "linux")]
pub(crate) const REPLY_LIMIT: usize = 2032;

/// The offset of the CNT ticks of the task in a Run reply frame, past the
/// signature, the operation, the task and the Status.
#[cfg(feature = "linux")]
pub(crate) const REPLY_TICKS: usize = 16;

/// The bytes of the spare slice list of the boot request.
#[cfg(feature = "linux")]
pub(crate) const RESERVED_BYTES: u32 = 32;

/// The submission entries of the ring of a card session.
#[cfg(feature = "linux")]
pub(crate) const RING_ENTRIES: u32 = 64;

/// The answer word of a call the rows of the card ran to its end.
#[cfg(feature = "linux")]
pub(crate) const ROW_DONE: u64 = 0;

/// The columns of one row the statistics Mains of a slice fold: a wider row
/// spreads over a group of slices whose VRU folds the statistics, as the
/// supplied RMS Main `0x8e40` spreads 896 columns over 16 slices.
#[cfg(feature = "linux")]
pub(crate) const ROW_COLUMNS: u64 = 2_048;

/// The slice SRAM of the first slot run of a Scan row: the first 2 KiB
/// boundary past the answer cells and the zero flit.
#[cfg(feature = "linux")]
pub(crate) const SCAN_BASE: u64 = 0x1000;

/// The bytes of the widest slot of a Scan row: a shifted copy that reads
/// from 4 bytes past an 8-byte word arrives whole inside one 2 KiB block of
/// slice SRAM.
#[cfg(feature = "linux")]
pub(crate) const SCAN_SLOT: u64 = 2048;

/// The configuration name of the page size of the host.
#[cfg(feature = "linux")]
pub(crate) const SC_PAGESIZE: c_int = 30;

/// The Selector of a Wait command on a start identifier.
pub(crate) const SELECTOR_START: u8 = 0;

/// The Selector of a Wait command on a transfer tag.
pub(crate) const SELECTOR_TAG: u8 = 1;

/// The operation word of the addition of the vector set (Binary Add).
#[cfg(feature = "linux")]
pub(crate) const SET_ADD: u64 = 0;

/// The operation word of the larger of two elements of the vector set
/// (Binary Max).
#[cfg(feature = "linux")]
pub(crate) const SET_LARGER: u64 = 5;

/// The MapUnary code of each run of the function set the Exp unit and the
/// FPU compose, in order (exp, log, tanh, sigmoid, erf, sin, cos, exp2,
/// log2, rsqrt, silu, gelu): the Map Single codes of the operator rows, the
/// codes of the FPU Sin and Cos functions ([`UNARY_SIN`], [`UNARY_COS`]),
/// and past them the Map Single codes of the composed runs.
#[cfg(feature = "linux")]
pub(crate) const SET_FUNCTION: [u64; 12] =
    [3, 6, 14, 12, 15, UNARY_SIN, UNARY_COS, 4, 7, 10, 13, 16];

/// The MapUnary code of each Unary operation of the vector set in order
/// (Abs, Neg, Sqrt, Ceil, Floor, Trunc, Nearest), 0 for an operation the
/// vector unit leaves to the fallback body.
#[cfg(feature = "linux")]
pub(crate) const SET_UNARY: [u64; 7] = [2, 1, 9, 0, 0, 0, 0];

/// The MapBinary code of each Binary operation of the vector set in order
/// (Add, Sub, Mul, Div, Min, Max, Copysign), 6 for an operation the vector
/// unit leaves to the fallback body.
#[cfg(feature = "linux")]
pub(crate) const SET_BINARY: [u64; 7] = [0, 1, 2, 3, 5, 4, 6];

/// The sign bit of an FP32 element.
#[cfg(feature = "linux")]
pub(crate) const SIGN_BIT: u32 = 0x8000_0000;

/// The signature of a stage task frame: the bytes 80, 84, 78 and 48.
#[cfg(feature = "linux")]
pub(crate) const SIGNATURE: u32 = 0x304e_5450;

/// The PE local address of the slice registers.
#[cfg(feature = "linux")]
pub(crate) const SLICES: u64 = 0x0e00_0000;

/// The slices of one PE.
#[cfg(feature = "linux")]
pub(crate) const SLICES_PE: u64 = 64;

/// The PE local address of the slice control block.
#[cfg(feature = "linux")]
pub(crate) const SLICE_CONTROL: u64 = 0x0eff_0000;

/// The bytes from the SRAM of one slice to the next in the slice window.
#[cfg(feature = "linux")]
pub(crate) const SLICE_STRIDE: u64 = 0x40_0000;

/// The address of the SRAM of the first slice to the transfer engine of a PE.
#[cfg(feature = "linux")]
pub(crate) const SLICE_WINDOW: u64 = 0x1000_0000;

/// The invocation words of the parameters of one function the card spells
/// as rows.
pub(crate) const SPELLED_WORDS: usize = 14;

/// The families the machine spells beside the integer base: float arithmetic,
/// integer division, the size of linear memory and bulk memory. The card
/// serves zero imports, reaches zero records through a register, grows linear
/// memory by zero pages and holds no atomics.
pub(crate) const SPELLS: Families = Families::FLOAT
    .union(Families::DIVIDE)
    .union(Families::GROW)
    .union(Families::MEMORY);

/// The physical base of the local memory of the first PE.
#[cfg(feature = "linux")]
pub(crate) const SPM_BASE: u64 = 0x1_0000_0000;

/// The bytes of the local memory of one PE.
#[cfg(feature = "linux")]
pub(crate) const SPM_BYTES: u64 = 0x38_0000;

/// The end of the SRAM of a slice.
#[cfg(feature = "linux")]
pub(crate) const SRAM_END: u64 = 0x8_0000;

/// The PE local top of the stack of the resident loop.
#[cfg(feature = "linux")]
pub(crate) const STACK: u64 = 0x2f_0000;

/// The PE local area of the resident state: the task, the transfer and the
/// queue words.
#[cfg(feature = "linux")]
pub(crate) const STATE: u64 = 0x2b_0000;

/// The system call that opens a userfaultfd.
#[cfg(feature = "linux")]
pub(crate) const SYS_USERFAULTFD: c_long = cfg_select! {
    any(target_arch = "aarch64", target_arch = "riscv64") => 282,
    _ => 323,
};

/// The PE local area of the page tables of the resident image.
#[cfg(feature = "linux")]
pub(crate) const TABLES: u64 = 0x21_0000;

/// The tags of one direct memory access engine.
pub(crate) const TAGS: u8 = 32;

/// The shift of the Tag field of a descriptor pointer.
pub(crate) const TAG_SHIFT: u32 = 40;

/// The extent of the take axis of a Gather or a Scatter on the transfer
/// engines at most: the rows of the scale table, a constant of the text.
#[cfg(feature = "linux")]
pub(crate) const TAKE_EXTENT: u64 = 1 << 16;

/// The indices of one Gather or Scatter on the transfer engines at most.
#[cfg(feature = "linux")]
pub(crate) const TAKE_INDICES: u64 = 8192;

/// The outer points of one Gather or Scatter on the transfer engines at
/// most, each its own take descriptor of each group of index entries.
#[cfg(feature = "linux")]
pub(crate) const TAKE_OUTER: u64 = 64;

/// The row pitch of the scale table of a take: the shift of one byte.
#[cfg(feature = "linux")]
pub(crate) const TAKE_PITCH: u64 = 256;

/// The bytes of each index the shift moves into bytes 3:1 of an index
/// entry: indices below 2^23.
#[cfg(feature = "linux")]
pub(crate) const TAKE_SHIFT: u64 = 3;

/// The `Direct Memory Access` commands of one step of a take in flight
/// ahead of their `Wait` commands, each on a tag of its own.
#[cfg(feature = "linux")]
pub(crate) const TAKE_TAGS: u8 = 16;

/// The task identifiers of one resident cluster, from 1 upward.
#[cfg(feature = "linux")]
pub(crate) const TASKS: u32 = 4096;

/// The CNT ticks of the PE a second (CNTFRQ 25 MHz).
#[cfg(feature = "linux")]
pub(crate) const TICKS_SECOND: u64 = 25_000_000;

/// The PE local top of the stack a task runs on.
#[cfg(feature = "linux")]
pub(crate) const TASK_STACK: u64 = 0x36_0000;

/// The PE local table of the 16-byte `{address, bytes, entry}` of each task.
#[cfg(feature = "linux")]
pub(crate) const TASK_TABLE: u64 = 0x2c_0000;

/// The address of the transfer engine of a PE on silicon bank 0.
#[cfg(feature = "linux")]
pub(crate) const TENSOR_DMA_LOCAL: u64 = 0x00c0_0000;

/// The base of the transfer engine endpoints on silicon bank 1.
#[cfg(feature = "linux")]
pub(crate) const TENSOR_DMA_REMOTE: u64 = 0x1_00c0_0000;

/// The bytes of the longest text the Load of the PE queue takes: one program
/// cache region.
#[cfg(feature = "linux")]
pub(crate) const TEXT_BYTES: u64 = 0x10_0000;

/// The elements from which the Top K row selects on the card: the served
/// router of one token (32 experts, 4 ranks) traps its guest after the row,
/// while its body answers, and a smaller selection runs its portable body,
/// which costs less than one card call.
#[cfg(feature = "linux")]
pub(crate) const TOP_LEAST: u64 = 4096;

/// The passes of one Top K row on the vector unit at most, each pass the
/// value and the position of one rank.
#[cfg(feature = "linux")]
pub(crate) const TOP_ROUNDS: u64 = 32;

/// The bytes each area of the transpose engine holds in a slice.
#[cfg(feature = "linux")]
pub(crate) const TRANSPOSE_BYTES: u64 = 0x1_0000;

/// The slice SRAM offset the rows of the transpose engine enter at.
#[cfg(feature = "linux")]
pub(crate) const TRANSPOSE_IN: u64 = 0x4_0000;

/// The slice SRAM offset the transpose engine writes the transpose at.
#[cfg(feature = "linux")]
pub(crate) const TRANSPOSE_OUT: u64 = 0x5_0000;

/// The bytes of a Sub image of the TRF.
#[cfg(feature = "linux")]
pub(crate) const TRF_BYTES: usize = 256;

/// The bytes of one Load Registers of a Sub image of the TRF.
#[cfg(feature = "linux")]
pub(crate) const TRF_PIECE: usize = 64;

/// The registers of the Sub image of the TRF.
#[cfg(feature = "linux")]
pub(crate) const TRF_SFR: u32 = 0xff_0100;

/// The PE local address of the Tensor Unit Controller.
pub(crate) const TUC: u64 = 0x0c00_0000;

/// The offset of the operand cells of the TUC ring.
pub(crate) const TUC_CELLS: u32 = 0x200;

/// The offset of the command cells of the TUC ring.
pub(crate) const TUC_COMMANDS: u32 = 0x100;

/// The offset of the command head of the TUC ring.
pub(crate) const TUC_HEAD: u32 = 0x20;

/// The PE local area of the TUC ring report a failed reply leaves.
#[cfg(feature = "linux")]
pub(crate) const TUC_RING_REPORT: u64 = 0x40_f800;

/// The mask of the cyclic slot index of the TUC ring.
pub(crate) const TUC_SLOTS: u64 = 63;

/// The offset of the command tail of the TUC ring.
pub(crate) const TUC_TAIL: u32 = 0x28;

/// The control request of a userfaultfd that settles its features.
#[cfg(feature = "linux")]
pub(crate) const UFFDIO_API: c_ulong = 0xc018_aa3f;

/// The control request of a userfaultfd that registers a span of pages.
#[cfg(feature = "linux")]
pub(crate) const UFFDIO_REGISTER: c_ulong = 0xc020_aa00;

/// The registration mode of the write protection.
#[cfg(feature = "linux")]
pub(crate) const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;

/// The API number of a userfaultfd.
#[cfg(feature = "linux")]
pub(crate) const UFFD_API: u64 = 0xaa;

/// The userfaultfd feature of the asynchronous write protection: a write to
/// a protected page lifts its protection with zero faults delivered.
#[cfg(feature = "linux")]
pub(crate) const UFFD_FEATURE_WP_ASYNC: u64 = 1 << 15;

/// The userfaultfd feature of the write protection of shared memory and huge
/// pages.
#[cfg(feature = "linux")]
pub(crate) const UFFD_FEATURE_WP_HUGETLBFS_SHMEM: u64 = 1 << 12;

/// The userfaultfd flag of faults from user mode alone.
#[cfg(feature = "linux")]
pub(crate) const UFFD_USER_MODE_ONLY: c_int = 1;

/// The MapUnary code past the Map Single codes of the operator rows that
/// names the FPU Cos function over one run of the function set.
#[cfg(feature = "linux")]
pub(crate) const UNARY_COS: u64 = 0x100 | 10;

/// The MapUnary code past the Map Single codes of the operator rows that
/// names the FPU Sin function over one run of the function set.
#[cfg(feature = "linux")]
pub(crate) const UNARY_SIN: u64 = 0x100 | 9;

/// The offset of the operation word of the Logic AND unit in a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_AND: usize = 0x258;

/// The bytes of the answer cells of a call of the vector unit in the scratch
/// of the call: one 32-byte flit a value.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_ANSWER: u64 = 256;

/// The offsets of the operation words of the Clip Add, Max and Min units in
/// a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_CLIP_ADD: usize = 0x400;

#[cfg(feature = "linux")]
pub(crate) const VECTOR_CLIP_MAX: usize = 0x418;

#[cfg(feature = "linux")]
pub(crate) const VECTOR_CLIP_MIN: usize = 0x430;

/// The flits of one chunk of an alternating-run Main.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_CHUNK: u64 = 16;

/// The branch word of an alternating-run Main: the runs switch every chunk.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_COUNT16: u64 = 0x1000_0002;

/// The offset of the operation word of the FP divider in a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_DIV: usize = 0x3d8;

/// The offset of the mode word of the Exp unit in a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_EXP: usize = 0x378;

/// The offset of the mode word of the FMA unit in a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_FMA: usize = 0x340;

/// The lowest finite FP32 value, the term the removal of a Top K pass adds
/// at the selected cell.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_FLOOR: u32 = 0xff7f_ffff;

/// The register-file row of the first run a row of the operator set holds
/// in the register file (a gain, a shift), past the row statistics.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_FILE_RUNS: u64 = 8;

/// The offset of the mode word of the FPU in a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_FPU: usize = 0x360;

/// The offset of the mode word of the FXP Add unit in a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_FXP_ADD: usize = 0x2d8;

/// The offset of the operation word of the FXP left shift unit in a Main
/// image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_FXP_LSHIFT: usize = 0x2f0;

/// The offset of the mode word of the FXP Mul unit in a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_FXP_MUL: usize = 0x308;

/// The widest limit of a Main axis.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_LIMIT: u64 = 0xffff;

/// The offset of the operation word of the Logic left shift unit in a Main
/// image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_LSHIFT: usize = 0x2a0;

/// The Logic unit mode word that writes the scalar into each lane whose
/// branch tag bit 0 is set and passes every other lane: the sentinel of the
/// label keys and the term of the removal of a Top K pass.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_MARK: u64 = 0x1100_0231;

/// The offset of the mode word of the Mul0 unit in a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_MUL0: usize = 0x380;

/// The offset of the mode word of the Mul1 unit in a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_MUL1: usize = 0x398;

/// The operand order of an operation word: the operand (scalar or register
/// file) first.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_OPERAND_FIRST: u64 = 2;

/// The offset of the operation word of the Logic OR unit in a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_OR: usize = 0x270;

/// The chunks one alternating-run Main takes.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_PAIR_CHUNKS: u64 = 64;

/// The register-file row of the chunk of an alternating-run Main, past
/// every statistic.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_PAIR_ROWS: u64 = 240;

/// The accesses of the register-file ring a Main of the ring of the stream's
/// own flits reads back in order.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_RING: u64 = 64;

/// The registers of the Sub piece that holds the register-file row and row
/// count a route-2 Main writes.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_ROWS: u32 = 0xff_0180;

/// The offset of the operation word of the Logic right shift unit in a Main
/// image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_RSHIFT: usize = 0x2b8;

/// The SRAM bytes of one slice a call of the vector unit places its regions
/// in.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_SRAM: u64 = 0x7_0000;

/// The operand order of an operation word: the stream on both sides, the
/// square of each lane by the Mul units.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_STREAM_BOTH: u64 = 1;

/// The operand order of an operation word: the stream first.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_STREAM_FIRST: u64 = 0;

/// The FP32 bits of 2π with its low 12 bits clear, and of the rest of 2π:
/// `q · 2π` of a whole `q` below 2^12 subtracts exactly in two products.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_TURN: [u32; 2] = [0x40c9_0000, 0x3afd_aa22];

/// The FP32 bits of 1 / 2π.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_TURNS: u32 = 0x3e22_f983;

/// The converter field of the integers and FP32 at scale one: integer lanes
/// to FP32, and FP32 to integer lanes half away from zero, saturating.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_WHOLE: u8 = 63;

/// The offset of the operation word of the Logic XOR unit in a Main image.
#[cfg(feature = "linux")]
pub(crate) const VECTOR_XOR: usize = 0x288;

/// The virtual identifier of the card in its peer group of one card.
#[cfg(feature = "linux")]
pub(crate) const VIRTUAL_ID: u32 = 0;

/// The page runs one page map scan of the write watch answers at most.
#[cfg(feature = "linux")]
pub(crate) const WATCH_RUNS: usize = 1024;

/// The words of one window of the lane set: three axes of each of its six
/// fields.
pub(crate) const WINDOW_FIELDS: usize = 18;

/// The bias the virtual identifier takes in the window of a PE: the window of
/// PE `p` of virtual NPU `v` starts at `(((v + 0x80) << 3) + (p & 3)) << 29`.
pub(crate) const WINDOW_BIAS: u32 = 0x80;

/// The bytes of card memory the window of the processing elements spans:
/// the usable card memory past the firmware span and the PE memory base.
#[cfg(feature = "linux")]
pub(crate) const WINDOW_BYTES: u64 = (48 << 30) - (1 << 30);

/// The kind of the window descriptor of the processing elements.
#[cfg(feature = "linux")]
pub(crate) const WINDOW_ELEMENT: u8 = 0;

/// The page of the mappings of the BAR2 window.
#[cfg(feature = "linux")]
pub(crate) const WINDOW_PAGE: u64 = 4096;

/// The PE local word that holds the physical number of the PE.
pub(crate) const WINDOW_PE: u64 = 0xf_ffe8;

/// The bits of the physical number of a PE that place it in its group of
/// four.
pub(crate) const WINDOW_PES: u64 = 3;

/// The shift of the window of a PE.
pub(crate) const WINDOW_SHIFT: u32 = 29;

/// The PE local word that holds the virtual NPU identifier.
pub(crate) const WINDOW_VIRTUAL: u64 = 0xf_ffe0;

#[cfg(feature = "linux")]
const _: () = const {
    assert!(EBUSY == ::libc::EBUSY);
    assert!(EINVAL == ::libc::EINVAL);
    assert!(EIO == ::libc::EIO);
    assert!(MADV_COLLAPSE == ::libc::MADV_COLLAPSE);
    assert!(MAP_SHARED == ::libc::MAP_SHARED);
    assert!(O_CLOEXEC == ::libc::O_CLOEXEC);
    assert!(O_RDONLY == ::libc::O_RDONLY);
    assert!(O_RDWR == ::libc::O_RDWR);
    assert!(PROT_READ == ::libc::PROT_READ);
    assert!(PROT_WRITE == ::libc::PROT_WRITE);
    assert!(SC_PAGESIZE == ::libc::_SC_PAGESIZE);
    assert!(SYS_USERFAULTFD == ::libc::SYS_userfaultfd);
};
