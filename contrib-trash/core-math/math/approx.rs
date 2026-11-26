//! How the tests beside each module judge a numeric answer.
//!
//! Every numeric test here compares an answer against a value computed
//! somewhere else, so what a test needs is a distance. The distance that
//! means something for binary32 is the count of representable values between
//! the two answers, because that count is what "one unit in the last place"
//! names and it stays meaningful across the whole range, where an absolute
//! difference does not.

/// The order this value stands at among the binary32 values.
///
/// Mapping the bits this way makes the representable values consecutive
/// integers across the sign change, so two answers on opposite sides of zero
/// are counted the way the numbers between them are counted, and the two
/// zeros stand at the same place.
fn ordered(value: f32) -> i64 {
    let bits = i64::from(value.to_bits());
    if bits & 0x8000_0000 == 0 {
        bits
    } else {
        0x8000_0000 - bits
    }
}

/// How many representable binary32 values separate `left` and `right`.
///
/// Answers `None` when either side is not a number, because no count of
/// representable values stands between a number and one that is not.
pub fn ulps(left: f32, right: f32) -> Option<u64> {
    if left.is_nan() || right.is_nan() {
        return None;
    }
    Some(ordered(left).abs_diff(ordered(right)))
}

/// Whether two answers sit within `allowed` representable values of one
/// another. A side that is not a number is never near anything.
pub fn near(left: f32, right: f32, allowed: u64) -> bool {
    ulps(left, right).is_some_and(|distance| distance <= allowed)
}
