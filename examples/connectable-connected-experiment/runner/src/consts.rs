//! Every constant this crate defines.

/// Tag of the acknowledgement a client returns to the gateway.
pub(crate) const ACK_MAGIC: &[u8; 8] = b"CCLACK01";

/// Tag of the request a client sends to the gateway.
pub(crate) const CLIENT_MAGIC: &[u8; 8] = b"CCLCLI01";

/// Seconds a role waits for its peer to connect unless an option names
/// another count.
pub(crate) const DEFAULT_ACCEPT_DEADLINE_SECONDS: u64 = 300;

/// Bytes of one transfer frame unless `--chunk-bytes` names another count.
pub(crate) const DEFAULT_CHUNK_BYTES: usize = 64 * 1024;

/// Seconds a role waits to connect unless an option names another count.
pub(crate) const DEFAULT_CONNECT_TIMEOUT_SECONDS: u64 = 60;

/// Every `N`th generated record, from the first on, carries the `ERROR`
/// level unless `--error-every` names another count.
pub(crate) const DEFAULT_ERROR_EVERY: usize = 17;

/// Label prefix of the loopback nodes unless `--node-label` names another.
pub(crate) const DEFAULT_NODE_LABEL: &str = "loopback";

/// Payload letters one generated record carries unless `--payload-bytes`
/// names another count.
pub(crate) const DEFAULT_PAYLOAD_BYTES: usize = 64;

/// Seconds a socket read or write waits unless an option names another
/// count.
pub(crate) const DEFAULT_SOCKET_TIMEOUT_SECONDS: u64 = 1800;

/// Blocks a campaign runs unless `--trials` names another count.
pub(crate) const DEFAULT_TRIALS: usize = 1;

/// Names the built-in demo tries for its fresh work directory.
pub(crate) const DEMO_DIRECTORY_ATTEMPTS: usize = 1000;

/// Records the built-in demo's generated dataset carries.
pub(crate) const DEMO_RECORDS: usize = 100;

/// Tag of the request a gateway sends to the data holder.
pub(crate) const HOLDER_MAGIC: &[u8; 8] = b"CCLHLD01";

/// Letters a generated dataset record carries in its payload.
pub(crate) const LETTERS: &[u8; 26] = b"abcdefghijklmnopqrstuvwxyz";

/// Most bytes one transfer frame carries.
pub(crate) const MAX_CHUNK_BYTES: usize = 16 * 1024 * 1024;

/// Most bytes one dataset line carries.
pub(crate) const MAX_LINE_BYTES: usize = 64 * 1024 * 1024;

/// Most bytes one protocol string carries.
pub(crate) const MAX_STRING_BYTES: usize = 16 * 1024;

/// Version every protocol message carries.
pub(crate) const PROTOCOL_VERSION: u32 = 3;

/// Tag of the response a gateway or a data holder returns.
pub(crate) const RESPONSE_MAGIC: &[u8; 8] = b"CCLRSP01";

/// Schema every output row and every placement record carries.
pub(crate) const SCHEMA: &str = "connectable-connected-placement-v2";

/// Tag of the terminal message closing one transfer.
pub(crate) const TERMINAL_MAGIC: &[u8; 8] = b"CCLTRM01";
