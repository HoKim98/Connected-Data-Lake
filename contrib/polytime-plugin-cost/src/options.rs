//! What one body is charged, and how much it can be charged.
//!
//! Every price is a tuning choice, so every price is an option: nothing in
//! this crate reads a number that is not named here first. The defaults are
//! named once, so the value a flag falls back to and the value
//! [`Default`] answers cannot drift apart.

use alloc::string::String;

use ::wasm_direct_core::primitive::U64Primitive;

use crate::class::CostClass;
pub use crate::consts::{
    DEFAULT_ACCESS_BYTE_PRICE, DEFAULT_ATOMIC_PRICE, DEFAULT_CALL_PRICE,
    DEFAULT_OPERATOR_PRICE,
    DEFAULT_CONTROL_PRICE, DEFAULT_DEPTH_PRICE, DEFAULT_DIVISION_PRICE,
    DEFAULT_ENTRY_PRICE, DEFAULT_FLOAT_PRICE, DEFAULT_MEMORY_PRICE,
    DEFAULT_SCALAR_PRICE, DEFAULT_UNMETERED, DEFAULT_VECTOR_PRICE,
    DEFAULT_WRITE_PRICE,
};

/// Every price one body can be charged, and the budget it is charged
/// against.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ::clap::Parser)]
#[command(next_help_heading = "PolyASM cost")]
pub struct CostOptions {
    /// The price of entering one body, charged once per record.
    #[arg(
        long = "cost-entry",
        env = "POLYTIME_COST_ENTRY",
        default_value_t = DEFAULT_ENTRY_PRICE,
    )]
    pub entry_price: u64,

    /// The price of one integer operation on registers alone.
    #[arg(
        long = "cost-scalar",
        env = "POLYTIME_COST_SCALAR",
        default_value_t = DEFAULT_SCALAR_PRICE,
    )]
    pub scalar_price: u64,

    /// The price of one touch of linear memory or of the frame.
    #[arg(
        long = "cost-memory",
        env = "POLYTIME_COST_MEMORY",
        default_value_t = DEFAULT_MEMORY_PRICE,
    )]
    pub memory_price: u64,

    /// The price of one floating-point operation.
    #[arg(
        long = "cost-float",
        env = "POLYTIME_COST_FLOAT",
        default_value_t = DEFAULT_FLOAT_PRICE,
    )]
    pub float_price: u64,

    /// The price of one quotient or remainder.
    #[arg(
        long = "cost-division",
        env = "POLYTIME_COST_DIVISION",
        default_value_t = DEFAULT_DIVISION_PRICE,
    )]
    pub division_price: u64,

    /// The price of one atomic read-modify-write or fence.
    #[arg(
        long = "cost-atomic",
        env = "POLYTIME_COST_ATOMIC",
        default_value_t = DEFAULT_ATOMIC_PRICE,
    )]
    pub atomic_price: u64,

    /// The price of one lane-parallel operation.
    #[arg(
        long = "cost-vector",
        env = "POLYTIME_COST_VECTOR",
        default_value_t = DEFAULT_VECTOR_PRICE,
    )]
    pub vector_price: u64,

    /// The price of one transfer into another body.
    #[arg(
        long = "cost-call",
        env = "POLYTIME_COST_CALL",
        default_value_t = DEFAULT_CALL_PRICE,
    )]
    pub call_price: u64,

    /// The price of one operator row: the call of its portable body.
    #[arg(
        long = "cost-operator",
        env = "POLYTIME_COST_OPERATOR",
        default_value_t = DEFAULT_OPERATOR_PRICE,
    )]
    pub operator_price: u64,

    /// The price of one transfer inside a body.
    #[arg(
        long = "cost-control",
        env = "POLYTIME_COST_CONTROL",
        default_value_t = DEFAULT_CONTROL_PRICE,
    )]
    pub control_price: u64,

    /// The price of one byte an access names.
    #[arg(
        long = "cost-access-byte",
        env = "POLYTIME_COST_ACCESS_BYTE",
        default_value_t = DEFAULT_ACCESS_BYTE_PRICE,
    )]
    pub access_byte_price: u64,

    /// The price a store pays on top of the bytes it names.
    #[arg(
        long = "cost-write",
        env = "POLYTIME_COST_WRITE",
        default_value_t = DEFAULT_WRITE_PRICE,
    )]
    pub write_price: u64,

    /// The price one frame of call depth is charged.
    #[arg(
        long = "cost-depth",
        env = "POLYTIME_COST_DEPTH",
        default_value_t = DEFAULT_DEPTH_PRICE,
    )]
    pub depth_price: u64,

    /// The price one body may accrue before it is refused, where a caller
    /// names a ceiling.
    ///
    /// Absent by default. 2^20 units stood here, which is a magnitude this
    /// crate picked and not a threshold anything measured, and a body priced
    /// under it and a body priced under no ceiling at all are different runs:
    /// one is refused at a number nobody chose for this body, and the other
    /// is priced and never refused for the price. Assembling this plugin says
    /// the caller wants a body priced; it does not say what the caller will
    /// do with the price, so the ceiling is its own answer and starts unsaid.
    ///
    /// Every other option here is a price and not a ceiling, and a price is a
    /// number by nature: what one instruction costs is the answer itself, so
    /// those stay plain and carry their defaults.
    #[arg(long = "cost-budget", env = "POLYTIME_COST_BUDGET")]
    pub budget: Option<u64>,

    /// Whether a body may run without being charged for its turn.
    #[arg(
        long = "cost-unmetered",
        env = "POLYTIME_COST_UNMETERED",
        default_value_t = DEFAULT_UNMETERED,
        action = ::clap::ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = ::clap::builder::BoolishValueParser::new(),
    )]
    pub unmetered: bool,
}

impl Default for CostOptions {
    #[inline]
    fn default() -> Self {
        Self {
            entry_price: DEFAULT_ENTRY_PRICE,
            scalar_price: DEFAULT_SCALAR_PRICE,
            memory_price: DEFAULT_MEMORY_PRICE,
            float_price: DEFAULT_FLOAT_PRICE,
            division_price: DEFAULT_DIVISION_PRICE,
            atomic_price: DEFAULT_ATOMIC_PRICE,
            vector_price: DEFAULT_VECTOR_PRICE,
            call_price: DEFAULT_CALL_PRICE,
            operator_price: DEFAULT_OPERATOR_PRICE,
            control_price: DEFAULT_CONTROL_PRICE,
            access_byte_price: DEFAULT_ACCESS_BYTE_PRICE,
            write_price: DEFAULT_WRITE_PRICE,
            depth_price: DEFAULT_DEPTH_PRICE,
            budget: None,
            unmetered: DEFAULT_UNMETERED,
        }
    }
}

impl CostOptions {
    /// Reads every price from the environment alone.
    #[inline]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "cost_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub fn from_env() -> Self {
        <Self as ::clap::Parser>::parse_from([env!("CARGO_PKG_NAME")])
    }

    /// Answers what one instruction of `class` is charged.
    #[inline]
    pub const fn price(&self, class: CostClass) -> u64 {
        match class {
            CostClass::Scalar => self.scalar_price,
            CostClass::Memory => self.memory_price,
            CostClass::Float => self.float_price,
            CostClass::Division => self.division_price,
            CostClass::Atomic => self.atomic_price,
            CostClass::Vector => self.vector_price,
            CostClass::Call => self.call_price,
            CostClass::Operator => self.operator_price,
            CostClass::Control => self.control_price,
        }
    }

    /// Answers what an access of `width` bytes is charged.
    #[inline]
    pub const fn access_price(&self, width: u32) -> u64 {
        self.access_byte_price.saturating_mul(width.to_u64())
    }

    /// Answers what a store of `width` bytes is charged.
    #[inline]
    pub const fn store_price(&self, width: u32) -> u64 {
        self.write_price.saturating_add(self.access_price(width))
    }

    /// Answers what a call entered at `depth` is charged.
    #[inline]
    pub const fn frame_price(&self, depth: u32) -> u64 {
        self.depth_price.saturating_mul(depth.to_u64())
    }
}
