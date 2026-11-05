//! RNGD lowering: a replayed stage is one static TUC command schedule
//! ([`rows`]: the unit-program interface, the engine that compiles a stage's
//! steps and the stage text that submits them) over the stage's planned rows
//! ([`replay`]). The unit programs: sums of products on the tensor unit
//! ([`dpe`]), the elementwise rows on the vector units ([`vector`]), the row
//! reductions on the vector units ([`reduce`]), and the data movement rows as
//! tensor DMA command schedules ([`dma`]). [`clusters`] deals a stage over
//! several PE clusters of one chip. [`fresh`] holds the allocator entry
//! points of a stage that runs its own code.

pub(crate) mod clusters;
pub(crate) mod dma;
pub(crate) mod dpe;
pub(crate) mod fresh;
pub(crate) mod reduce;
pub(crate) mod replay;
pub(crate) mod rows;
pub(crate) mod vector;
