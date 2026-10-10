//! Number formats and the conversions a guest spells out in bit arithmetic.
//!
//! [`FORMATS`] describes every format by its fields: sign, exponent and
//! mantissa widths, bias, whether it has infinities, how it spells NaN, and
//! the block scale a micro-scaled format carries. [`encode`] and [`decode`]
//! read any of them generically, rounding to nearest with ties to even.
//!
//! [`recognize`] reads one scalar cone of a lifted record — a value computed
//! from a single input by pure operations — as a conversion when it answers
//! what a descriptor pair answers: exhaustively for an input of 16 bits or
//! fewer, and over probes at every exponent, at every rounding boundary of
//! the narrow format and at the special values for a binary32 input.
