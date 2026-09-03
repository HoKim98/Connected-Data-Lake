//! A test target names tracing with no cfg because the manifest gates the
//! whole target through a dev-dependency, so no cfg can stand in the source.
//! The census reports the line in a bucket of its own rather than calling it
//! ungated, and the bucket is what says the distinction is being drawn.

use ::tracing::debug;

#[test]
fn says_what_it_did() {
    debug!("a test target says what it did");
    assert_eq!(1_u32.wrapping_add(1), 2);
}
