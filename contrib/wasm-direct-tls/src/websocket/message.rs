//! A WebSocket (RFC 6455) message of an upgraded server connection.

use alloc::vec::Vec;

// 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
// 재정립한다."
/// A text or binary WebSocket message of the client with its unmasked payload
/// bytes.
pub struct Message {
    /// The unmasked payload bytes of the message.
    pub bytes: Vec<u8>,
    /// The kind of the message: `true` for text, `false` for binary.
    pub text: bool,
}
