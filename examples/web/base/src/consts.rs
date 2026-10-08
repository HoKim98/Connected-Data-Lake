//! Every constant this crate defines.

/// The GUID RFC 6455 appends to a WebSocket handshake key.
pub(crate) const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Constants of the demo backend.
pub(crate) mod demo {
    use std::time::Duration;

    /// Interval between two looks for the listening record.
    pub(crate) const ANNOUNCE_POLL: Duration = Duration::from_millis(50);

    /// Longest wait for the backend's listening record.
    pub(crate) const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(30);
}

/// Constants of the example workspace.
pub(crate) mod workspace {
    /// Directory names one runner tries before it reports exhaustion.
    pub(crate) const WORK_DIR_ATTEMPTS: u32 = 1000;
}
