// Handle ABI
mod abi;
pub use self::abi::{EPipeEntry, EPipeSize};

// Anonymous Nodes
pub mod anonymous;
pub use self::anonymous::AnonymousNodeInstance;

// Builtins
#[cfg(feature = "epipe-runtime")]
pub mod builtins;

// Buffer
mod buf;
pub use self::buf::{EPipeBuf, EPipeBufMut, EPipeBufQueue, RawEPipeBufQueue};

// Element
mod element;
#[cfg(feature = "epipe-runtime")]
pub use wasm_direct_bindgen::attribute_static_element as static_element;

pub use self::element::{
    DynElement, DynElementList, Element, ElementBuilder, ElementContext,
    ElementFeedResult, ElementList, ElementResult, ElementState, NopHandler,
    StaticElement, Value, from_value, to_value,
};

// Graph
mod graph;
pub(crate) use self::graph::ElementSrc;
pub use self::graph::{
    AsGraph, ElementGraph, ElementNode, ElementSink, Graph, LazyGraph,
    LazyNode, Node, RawElementGraph, RawGraph, RawLazyGraph,
};

// Handle
#[cfg(feature = "builtins-epipe")]
mod handle;
#[cfg(all(feature = "builtins-epipe", feature = "epipe-parser"))]
pub use self::handle::EPipeCommand;
#[cfg(feature = "builtins-epipe")]
pub use self::handle::{EPipeHandle, spawn_unchecked};

// Module
#[cfg(all(
    feature = "builtins-epipe",
    feature = "epipe-parser",
    feature = "runtime"
))]
mod module;
#[cfg(all(
    feature = "builtins-epipe",
    feature = "epipe-parser",
    feature = "runtime"
))]
pub use self::module::EPipeModule;

// Parser
#[cfg(feature = "epipe-parser")]
mod parser;
#[cfg(feature = "epipe-parser")]
pub use self::parser::{ArgsParser, SeqParser};

// Runtime
mod runtime;
#[cfg(feature = "epipe-parser")]
pub use self::runtime::EPipeInterpreter;
#[cfg(feature = "epipe-runtime")]
pub use self::runtime::{DynEPipe, EPipe, EPipeBuilder};
