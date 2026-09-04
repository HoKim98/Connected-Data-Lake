//! Every reserved wire spelling, named through the public path a consumer has.
//!
//! A reserved spelling a producer cannot name is a spelling a producer writes
//! by accident. That is not hypothetical here: the compiler-private surface
//! once re-exported two of these absent-index spellings and not the third, and
//! the linker that could not name the third wrote a bare `u32::MAX` into an
//! image's entry field, which the verifier then read as a function index and
//! refused.
//!
//! The rule this pins is one line. **A reserved spelling is public, and it is
//! re-exported from the module that owns the field carrying it.** A test is
//! what keeps that true, because nothing else fails when a name stops being
//! reachable: this crate still compiles, and only a consumer outside it finds
//! out.

/// Names every reserved spelling through the module owning its field.
///
/// Written as a use declaration rather than only as assertions because the
/// thing under test is reachability: if a path stops resolving, this test
/// stops compiling, which is the failure that matters. The values are checked
/// in the same place so a spelling that quietly changed its number is caught
/// here too.
#[test]
fn every_reserved_spelling_is_reachable_from_the_module_that_owns_its_field() {
    use polyasm_format::{
        container::NO_ENTRY,
        executable::{
            NO_ENTRY as EXECUTABLE_NO_ENTRY, NO_STRUCT_SIZE, NO_SYSCALL_ID,
            NO_TARGET_INDEX,
        },
        record::{
            NO_PARENT_SCOPE, NO_REGISTER, NO_RESULT_TYPE, NO_SCOPE_SITE,
            NO_SOURCE, UNUSED_REGISTER,
        },
        work::NO_FUNCTION,
    };

    assert_eq!(NO_ENTRY, u32::MAX);
    assert_eq!(EXECUTABLE_NO_ENTRY, u32::MAX);
    assert_eq!(NO_FUNCTION, u32::MAX);
    assert_eq!(NO_PARENT_SCOPE, u32::MAX);
    assert_eq!(NO_SCOPE_SITE, u32::MAX);
    assert_eq!(NO_SOURCE, u32::MAX);
    assert_eq!(NO_TARGET_INDEX, u32::MAX);
    assert_eq!(NO_REGISTER, u16::MAX);
    assert_eq!(NO_SYSCALL_ID, u16::MAX);
    assert_eq!(UNUSED_REGISTER, u16::MAX);
    assert_eq!(NO_RESULT_TYPE, u8::MAX);
    assert_eq!(NO_STRUCT_SIZE, 0);
}

/// Holds the one spelling that is refused rather than decoded to an absence.
///
/// Every other reserved spelling here is a value a decoder turns into `None`.
/// This one is not: all five lifecycle roles are required, so an image naming
/// it is refused outright. That distinction is the whole reason the constant
/// is public, and a change that started accepting it would otherwise pass
/// every test this crate has.
#[test]
fn a_work_role_that_names_the_reserved_index_is_refused() {
    use polyasm_format::work::{
        NO_FUNCTION, Table, Work, verify,
    };

    let mut table = Table { heap_alloc: 0, heap_dealloc: 1, works: Vec::new() };
    table.works.push(Work {
        id: 7,
        alloc: 2,
        start: 3,
        poll: 4,
        drop: 5,
        dealloc: NO_FUNCTION,
        manifest: Vec::new(),
    });

    assert!(verify(&table).is_err());
}
