//! Every constant this crate defines.

/// Constants of [`crate::benchmarker`].
#[cfg(feature = "std")]
pub(crate) mod benchmarker {
    /// The namespace pattern of every work a benchmarker runs.
    pub(crate) const NAMESPACE: &str = "^placement$";

    /// The observation file inside one benchmark directory.
    pub(crate) const OBSERVATIONS: &str = "observations.jsonl";

    /// The benchmarker output inside one benchmark directory.
    pub(crate) const BENCHMARKER_OUTPUT: &str = "wasm-direct.out";
}

/// Constants of [`crate::disk_store`].
#[cfg(feature = "std")]
pub(crate) mod disk_store {
    /// The largest delta one disk store commits, in bytes.
    pub(crate) const DELTA_LIMIT: usize = 16 << 20;

    /// The most changes one disk store commits in one delta.
    pub(crate) const CHANGE_LIMIT: usize = 500_000;
}

/// Constants of [`crate::durable`].
#[cfg(feature = "std")]
pub(crate) mod durable {
    /// Magic bytes opening one journal segment.
    pub(crate) const JOURNAL_MAGIC: [u8; 4] = *b"PCJ1";

    /// Bytes of one segment header: magic, payload length and CRC-32.
    pub(crate) const JOURNAL_HEADER_BYTES: usize = 16;

    /// The largest segment or snapshot file one replica reads.
    pub(crate) const SEGMENT_LIMIT: u64 = 512 << 20;

    /// The smallest byte budget that holds one empty segment.
    pub(crate) const MINIMUM_RETAINED_BYTES: u64 = 52;

    /// The CRC-32 lookup table of the reflected polynomial `0xedb88320`.
    pub(crate) const CRC_TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut index = 0;
        let mut seed: u32 = 0;
        while index < 256 {
            let mut crc = seed;
            let mut bit = 0;
            while bit < 8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
                bit += 1;
            }
            table[index] = crc;
            index += 1;
            seed += 1;
        }
        table
    };

    /// Segments a journal retains by default before it folds into a snapshot.
    pub(crate) const DEFAULT_RETAINED_SEGMENTS: usize = 4;

    /// Bytes a journal retains by default before it folds into a snapshot.
    pub(crate) const DEFAULT_RETAINED_BYTES: u64 = 16 << 20;
}

/// Constants of [`crate::engine`]: the PCD1 wire encoding.
pub(crate) mod engine {
    /// Magic bytes opening one encoded delta or snapshot.
    pub(crate) const MAGIC: [u8; 4] = *b"PCD1";

    /// Bytes of one header: magic, sequence, pipeline, minimum and count.
    pub(crate) const HEADER_BYTES: usize = 36;

    /// Offset of the change count inside one header.
    pub(crate) const COUNT_OFFSET: usize = 28;

    /// Bytes of one encoded upsert: tag, identity, null flag, key and value.
    pub(crate) const UPSERT_BYTES: usize = 26;

    /// Bytes of one encoded delete: tag and identity.
    pub(crate) const DELETE_BYTES: usize = 9;

    /// Bytes of one encoded joined row: two identities, key and value.
    pub(crate) const JOINED_BYTES: usize = 32;

    /// Tag of an upsert into the left relation.
    pub(crate) const TAG_LEFT_UPSERT: u8 = 0;

    /// Tag of an upsert into the right relation.
    pub(crate) const TAG_RIGHT_UPSERT: u8 = 1;

    /// Tag of a delete from the left relation.
    pub(crate) const TAG_LEFT_DELETE: u8 = 2;

    /// Tag of a delete from the right relation.
    pub(crate) const TAG_RIGHT_DELETE: u8 = 3;
}

/// Constants of [`crate::files`] and the durable stores.
#[cfg(feature = "std")]
pub(crate) mod files {
    /// Suffix of a file whose publication has yet to happen.
    pub(crate) const PENDING_SUFFIX: &str = ".pending";

    /// Suffix of one committed journal segment.
    pub(crate) const DELTA_SUFFIX: &str = ".delta";

    /// The lock file one writer holds for its whole life.
    pub(crate) const LOCK_FILE: &str = "writer.lock";

    /// The committed snapshot of a durable replica.
    pub(crate) const DURABLE_SNAPSHOT: &str = "snapshot.bin";

    /// The committed snapshot of a disk store.
    pub(crate) const DISK_SNAPSHOT: &str = "snapshot.pcd";

    /// The marker naming the sequence of a snapshot being installed.
    pub(crate) const INSTALL_MARKER: &str = "install-sequence";

    /// Buffer bytes of one streamed snapshot reader or writer.
    pub(crate) const STREAM_BUFFER: usize = 1 << 16;
}

/// Constants of [`crate::link`] and [`crate::service`].
#[cfg(feature = "std")]
pub(crate) mod link {
    use std::time::Duration;

    /// The largest frame one link carries.
    pub(crate) const FRAME_LIMIT: usize = 512 << 20;

    /// Bytes of the length prefix of one frame.
    pub(crate) const PREFIX_BYTES: u64 = 8;

    /// Bytes of one streamed snapshot chunk.
    pub(crate) const CHUNK_BYTES: usize = 1 << 16;

    /// How long one socket waits on a read or a write.
    pub(crate) const SOCKET_TIMEOUT: Duration = Duration::from_secs(60);

    /// The most joined rows one result frame carries.
    pub(crate) const BATCH_LIMIT: usize = 1 << 16;

    /// The address a measurement source listens on.
    pub(crate) const LOOPBACK: &str = "127.0.0.1:0";

    /// Request: the full committed snapshot.
    pub(crate) const OP_SNAPSHOT: u8 = 0;

    /// Request: commit one delta.
    pub(crate) const OP_COMMIT: u8 = 1;

    /// Request: every delta after one cursor, or a snapshot past retention.
    pub(crate) const OP_SYNC: u8 = 2;

    /// Request: run the join at the source and return its rows.
    pub(crate) const OP_QUERY: u8 = 3;

    /// Request: stop serving.
    pub(crate) const OP_STOP: u8 = 4;

    /// Response: one delta, joined-row batch or acknowledgement.
    pub(crate) const TAG_DATA: u8 = 0;

    /// Response: the failure message of the request.
    pub(crate) const TAG_FAILURE: u8 = 1;

    /// Response: the end of a response, with its trailing counter.
    pub(crate) const TAG_DONE: u8 = 2;

    /// Response: a snapshot of the declared length follows.
    pub(crate) const TAG_BEGIN: u8 = 3;

    /// Response: one chunk of a snapshot.
    pub(crate) const TAG_CHUNK: u8 = 4;

    /// Response: the end of a snapshot, with its sequence.
    pub(crate) const TAG_END: u8 = 5;
}

/// Constants of [`crate::spill`].
#[cfg(feature = "std")]
pub(crate) mod spill {
    /// Key-spread partitions of each relation.
    pub(crate) const PARTITIONS: usize = 16;

    /// Buffer bytes of one partition reader or writer.
    pub(crate) const BUFFER: usize = 4096;

    /// Bytes the operator keeps for parsing and control.
    pub(crate) const CONTROL_BYTES: usize = 4096;

    /// Bytes of one partitioned row: identity, key and value.
    pub(crate) const ROW_BYTES: usize = 24;

    /// The multiplier spreading keys over partitions.
    pub(crate) const SPREAD: u64 = 0x9e37_79b9_7f4a_7c15;

    /// Bits the spread key shifts right to name its partition.
    pub(crate) const PARTITION_SHIFT: u32 = 60;
}

/// Constants of [`crate::stdio`].
#[cfg(feature = "stdio")]
pub(crate) mod stdio {
    /// Bytes one read of standard input asks for.
    pub(crate) const INPUT_CHUNK: u64 = 1 << 16;
}

/// Constants of [`crate::workload`]: the generated relations and mutations.
pub(crate) mod workload {
    /// Left rows of [`crate::workload::Dimensions::STANDARD`].
    pub(crate) const STANDARD_LEFT: u64 = 10_000;

    /// Right rows of [`crate::workload::Dimensions::STANDARD`].
    pub(crate) const STANDARD_RIGHT: u64 = 2_000;

    /// Distinct join keys of [`crate::workload::Dimensions::STANDARD`].
    pub(crate) const STANDARD_KEYS: u64 = 1_000;

    /// Every left row whose identity is a multiple of this carries a NULL key.
    pub(crate) const NULL_KEY_EVERY: u64 = 97;

    /// Left values cycle through this many integers.
    pub(crate) const LEFT_VALUE_MODULUS: u64 = 1000;

    /// Right values cycle through this many integers above one.
    pub(crate) const RIGHT_VALUE_MODULUS: u64 = 7;

    /// Every changed left row whose position is a multiple of this is deleted.
    pub(crate) const DELETE_EVERY: u64 = 11;

    /// Every cycle that is a multiple of this changes the predicate.
    pub(crate) const TRANSITION_EVERY: u64 = 3;

    /// The predicate minimum an even transition cycle selects.
    pub(crate) const EVEN_MINIMUM: i64 = 400;

    /// The predicate minimum an odd transition cycle selects.
    pub(crate) const ODD_MINIMUM: i64 = 100;

    /// The value of the right row one spread cycle moves to a new key.
    pub(crate) const MOVED_RIGHT_VALUE: i64 = 2;

    /// The value of the left row one spread cycle inserts.
    pub(crate) const INSERTED_LEFT_VALUE: i64 = 500;

    /// The key the point cycles move right row zero and the inserted rows to.
    pub(crate) const POINT_KEY: u64 = 1;

    /// The key an even point cycle gives left row zero.
    pub(crate) const POINT_EVEN_KEY: u64 = 2;

    /// The base of the value right row zero takes in a point cycle.
    pub(crate) const POINT_RIGHT_VALUE: i64 = 200;

    /// The base of the value a point cycle inserts.
    pub(crate) const POINT_INSERTED_VALUE: i64 = 3333;

    /// The base of the value left row zero takes in a point cycle.
    pub(crate) const POINT_UPDATED_VALUE: i64 = 54321;

    /// The predicate minimum of every third point cycle.
    pub(crate) const POINT_SELECTIVE_MINIMUM: i64 = 1_000_000;

    /// The predicate minimum of the other point cycles.
    pub(crate) const POINT_OPEN_MINIMUM: i64 = 0;
}
