//! Negative test for the fixed-VA collision guard that `EdmaMmap::from_cxl_at`
//! relies on: `addr_noreplace` (`MAP_FIXED_NOREPLACE`) must FAIL cleanly when
//! the target virtual address is already mapped (rather than silently
//! clobbering it), and must SUCCEED at a free, aligned address. This is the
//! mechanism that turns a VA collision into a clean error instead of a
//! wrong-absolute-pointer hazard.

use core::ffi::c_void;

use wasm_direct_core::mmap::Mmap;

const ALIGN: usize = 2 * 1024 * 1024;

#[test]
fn addr_noreplace_fails_clean_on_collision_succeeds_when_free() {
    // A high, canonical, 2 MiB-aligned test VA, distinct from CXL_FIXED_ADDR.
    const ADDR: usize = 0x0000_5200_0000_0000;
    const FREE: usize = 0x0000_5300_0000_0000;

    // Occupy ADDR (held for the duration of the test). Whether this reservation
    // wins or something is already there, ADDR ends up occupied.
    let _occupied = Mmap::anonymous()
        .addr_noreplace(::core::ptr::without_provenance_mut::<c_void>(ADDR))
        .capacity(ALIGN)
        .private()
        .build();

    // A second NOREPLACE reservation at the SAME VA MUST fail (EEXIST), never
    // clobber — this is the guard that protects the shared slab's absolute
    // pointers from a colliding peer mapping.
    let collide = Mmap::anonymous()
        .addr_noreplace(::core::ptr::without_provenance_mut::<c_void>(ADDR))
        .capacity(ALIGN)
        .private()
        .build();
    assert!(
        collide.is_err(),
        "addr_noreplace must FAIL clean on a colliding VA, not clobber",
    );

    // At a free, aligned VA it MUST succeed (the normal `from_cxl` path).
    let free = Mmap::anonymous()
        .addr_noreplace(::core::ptr::without_provenance_mut::<c_void>(FREE))
        .capacity(ALIGN)
        .private()
        .build();
    assert!(
        free.is_ok(),
        "addr_noreplace must succeed at a free, aligned VA"
    );
}
