//! Reading a work's name back out of the record the compiler named after it.
//!
//! # Why a name is read off a record and not off a manifest
//!
//! A work's numeric identity is a hash of its namespace and its name, so the
//! pair cannot be recovered from the table. It was once recovered from the
//! manifest, which held the two joined for want of anywhere else to put them.
//! A manifest is what the guest declares about a work — a route pattern, for
//! the works a gateway serves — so as soon as a guest declared one, the name
//! was gone and every reader that wanted it read a route instead.
//!
//! The compiler names the five records a lifecycle points at after the work
//! itself, `wasm-direct::guest::<namespace>::<name>::<role>`, and the linker
//! keeps a body's name beside its bytes. That name is therefore the one
//! spelling of the pair that survives into a loaded image, and this is the
//! inverse of [`::wasm_direct_core::dylib::get_symbol`], which writes it.

extern crate alloc;

use ::polyasm_format::work::{Role, Work};

use crate::consts::{GUEST_SYMBOL_PREFIX, SYMBOL_SEPARATOR};

/// Answers the namespace and the name one lifecycle record is named after.
///
/// `role` is the role that record is entered as, because the record's name
/// ends with it and the two halves stand in front of it.
///
/// Answers nothing for a record named under another prefix, entered as
/// another role, or leaving either half of the pair empty. Each of those is a
/// record this cannot name a work by, and a half-read name would select a work
/// the image does not publish.
#[must_use]
pub(crate) fn work_label(record: &str, role: Role) -> Option<(&str, &str)> {
    let label = record.strip_prefix(GUEST_SYMBOL_PREFIX)?;
    let (label, held) = label.rsplit_once(SYMBOL_SEPARATOR)?;
    if held != Work::kind(role) {
        return None;
    }
    let (namespace, name) = label.split_once(SYMBOL_SEPARATOR)?;
    if namespace.is_empty() || name.is_empty() {
        return None;
    }
    Some((namespace, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lifecycle_record_names_the_work_it_belongs_to() {
        assert_eq!(
            work_label("wasm-direct::guest::rpc::http::start", Role::Start),
            Some(("rpc", "http"))
        );
        assert_eq!(
            work_label(
                "wasm-direct::guest::yield::empty_body::dealloc",
                Role::Dealloc
            ),
            Some(("yield", "empty_body"))
        );
    }

    #[test]
    fn a_record_of_another_role_names_no_work() {
        assert_eq!(
            work_label("wasm-direct::guest::rpc::http::poll", Role::Start),
            None
        );
        assert_eq!(
            work_label(
                "wasm-direct::guest::rpc::http::manifest-ptr",
                Role::Start
            ),
            None
        );
    }

    #[test]
    fn a_record_outside_the_guest_prefix_names_no_work() {
        assert_eq!(work_label("wasm-direct::alloc::alloc", Role::Start), None);
        assert_eq!(work_label("start", Role::Start), None);
    }

    #[test]
    fn a_record_leaving_half_the_pair_empty_names_no_work() {
        assert_eq!(
            work_label("wasm-direct::guest::rpc::::start", Role::Start),
            None
        );
        assert_eq!(
            work_label("wasm-direct::guest::::http::start", Role::Start),
            None
        );
    }
}
