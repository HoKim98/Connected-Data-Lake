//! The selection of works `wasm-direct bench` times.

/// Answers the name pattern that selects exactly `works`.
pub(crate) fn pattern(works: &[String]) -> String {
    format!("^(?:{})$", works.join("|"))
}
