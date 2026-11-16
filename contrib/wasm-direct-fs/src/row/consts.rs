/// The text of the single defined algorithm of the object key: the 256-bit
/// algorithm of Request for Comments 6234.
pub(super) const ALGORITHM: &[u8] = b"sha256";

/// The Byte Array physical kind, 6, in the zigzag form of the compact
/// protocol.
pub(super) const BYTE_ARRAY: u8 = 0x0c;

/// The Carried Contents Limit: a row carries contents of up to 4,096 bytes.
pub(super) const CARRIED_LIMIT: u64 = 4_096;

/// The column chunk metadata after the file offset: the metadata structure,
/// then the head of its physical kind.
pub(super) const CHUNK: &[u8] = &[0x1c, 0x15];

/// The metadata after the path of a column: the compression value of zero,
/// a single value, then the head of the uncompressed size.
pub(super) const CODEC: &[u8] = &[0x15, 0x00, 0x16, 0x02, 0x16];

/// The columns of a row in order: the name, the physical kind and the
/// annotation of the schema element of each column.
pub(super) const COLUMNS: [(&[u8], u8, &[u8]); 7] = [
    (b"name", BYTE_ARRAY, STRING),
    (b"algorithm", BYTE_ARRAY, STRING),
    (b"object", BYTE_ARRAY, STRING),
    (b"size", INT64, &[]),
    (b"created", INT64, TIMESTAMP),
    (b"modified", INT64, TIMESTAMP),
    (b"contents", BYTE_ARRAY, &[]),
];

/// The end of the row group, then the writer of the file and the end of the
/// file metadata.
pub(super) const CREATED_BY: &[u8] = b"\0\x28\x0ewasm-direct-fs\0";

/// The data page header of a page: a single value in the plain encoding, the
/// level encodings, and the end of the page header.
pub(super) const DATA_PAGE: &[u8] = &[
    0x2c, 0x15, 0x02, 0x15, 0x00, 0x15, 0x06, 0x15, 0x06, 0x00, 0x00,
];

/// The list of the two encodings of a column, then the head of its path.
pub(super) const ENCODINGS: &[u8] = &[0x19, 0x25, 0x00, 0x06, 0x19, 0x18];

/// The row group after its byte count: a single row, the file offset of the
/// first column chunk, then the head of the compressed size.
pub(super) const GROUP: &[u8] = &[0x16, 0x02, 0x26, 0x08, 0x16];

/// The head of the next field, a 32-bit integer, in the compact protocol.
pub(super) const I32: u8 = 0x15;

/// The head of the next field, a 64-bit integer, in the compact protocol.
pub(super) const I64: u8 = 0x16;

/// The 64-bit Integer physical kind, 2, in the zigzag form of the compact
/// protocol.
pub(super) const INT64: u8 = 0x04;

/// The count of hexadecimal digits of an object key.
pub(super) const KEY_DIGITS: usize = 64;

/// The schema element of a column after its kind: the required repetition,
/// then the head of its name.
pub(super) const LEAF: &[u8] = &[0x25, 0x00, 0x18];

/// The shift of the element count in the head of a list.
pub(super) const LIST_SHIFT: u32 = 4;

/// The low seven bits of each byte of a variable length value.
pub(super) const LOW: u8 = 0x7f;

/// The Opening Mark and the Closing Mark of a Parquet file.
pub(super) const MARK: &[u8] = b"PAR1";

/// The bit marking a following byte of a variable length value.
pub(super) const MORE: u8 = 0x80;

/// The head of the file offset field of a column chunk, a 64-bit integer two
/// fields on.
pub(super) const OFFSET: u8 = 0x26;

/// The page header up to the uncompressed size: the data page kind, then the
/// head of the uncompressed size.
pub(super) const PAGE: &[u8] = &[0x15, 0x00, 0x15];

/// The root schema element up to its child count.
pub(super) const ROOT: &[u8] = b"\x48\x06schema\x15";

/// The file metadata after the schema: a single row, then the list of a single
/// row group and the head of its list of column chunks.
pub(super) const ROW_GROUP: &[u8] = &[0x16, 0x02, 0x19, 0x1c, 0x19];

/// The shift of each byte of a variable length value.
pub(super) const SHIFT: u32 = 7;

/// The sign bit of a value in the zigzag form of the compact protocol, and
/// the shift of its magnitude.
pub(super) const SIGN: usize = 1;

/// The end of a structure in the compact protocol.
pub(super) const STOP: u8 = 0x00;

/// The string annotation of a schema element.
pub(super) const STRING: &[u8] = &[0x25, 0x00, 0x4c, 0x1c, 0x00, 0x00];

/// The structure element kind of a list in the compact protocol.
pub(super) const STRUCT: u8 = 0x0c;

/// The timestamp annotation in milliseconds of a schema element, adjusted to
/// Coordinated Universal Time.
pub(super) const TIMESTAMP: &[u8] = &[
    0x25, 0x12, 0x4c, 0x8c, 0x11, 0x1c, 0x1c, 0x00, 0x00, 0x00, 0x00,
];

/// The file metadata up to the schema: the version of one, then the head of
/// the schema list.
pub(super) const VERSION: &[u8] = &[0x15, 0x02, 0x19];

/// The count of bytes of a 32-bit length: the text length and the footer
/// length.
pub(super) const WORD: usize = 4;
