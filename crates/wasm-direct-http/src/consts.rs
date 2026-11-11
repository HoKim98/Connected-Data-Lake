//! The bounds and names of the HTTP wire, the XML codec, GraphQL documents and
//! WebSocket frames.

#[cfg(all(feature = "serde-xml", not(feature = "std")))]
use wasm_direct_core::primitive::ShortPrimitive;

pub(crate) const BODY_MAX: usize = 16 << 20;
pub(crate) const CHUNK_SIZE: usize = 1 << 16; // 65536
pub(crate) const DEFAULT_HOST: &str = "localhost";
pub(crate) const HEAD_MAX: usize = 64 << 10;
#[cfg(feature = "graphql")]
pub(crate) const MAX_DEPTH: usize = 64;
#[cfg(feature = "graphql")]
pub(crate) const MAX_FIELDS: usize = 4096;
pub(crate) const MAX_HEADERS: usize = 128;
#[cfg(feature = "graphql")]
pub(crate) const MAX_QUERY_BYTES: usize = 1 << 20;
#[cfg(feature = "serde-xml")]
pub(crate) const MAX_XML_DEPTH: usize = 256;
/// The largest XML document body this decoder will parse.
///
/// A Rust allocation cannot exceed [`isize::MAX`] bytes, so this is the widest
/// slice that can be handed here at all rather than a policy chosen for XML.
#[cfg(all(feature = "serde-xml", not(feature = "std")))]
pub(crate) const MAX_XML_DOCUMENT_BYTES: usize = isize::MAX.to_usize();
#[cfg(feature = "serde-xml")]
pub(crate) const TEXT_KEY: &str = "$text";
#[cfg(feature = "graphql")]
pub(crate) const TYPE_CONDITION: &str = "on";
#[cfg(feature = "graphql")]
pub(crate) const TYPENAME: &str = "__typename";
#[cfg(feature = "serde-xml")]
pub(crate) const VALUE_KEY: &str = "$value";
/// The seven-bit length RFC 6455 reserves to mean "a sixteen-bit length
/// follows".
///
/// The header's length field is seven bits, so the two values it cannot spend
/// on a real length are the two escapes. This is the lower one, and writing it
/// says the extended field is two bytes rather than eight.
pub(crate) const WEBSOCKET_LENGTH_IS_SIXTEEN_BIT: u8 = 0x7E;
/// The seven-bit length RFC 6455 reserves to mean "a sixty-four-bit length
/// follows".
///
/// The upper of the two escapes, one above [`WEBSOCKET_LENGTH_IS_SIXTEEN_BIT`],
/// and the only spelling for a payload no shorter field can name.
pub(crate) const WEBSOCKET_LENGTH_IS_SIXTY_FOUR_BIT: u8 = 0x7F;
pub(crate) const WEBSOCKET_MASK_SIZE: usize = 4;
