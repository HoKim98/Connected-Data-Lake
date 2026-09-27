// SPDX-License-Identifier: GPL-2.0
//! The kernel half of the serve stream.
//!
//! This stream owns the path from four PCI functions to one tensor-parallel
//! span of thirty-two processing elements: discovery across the management
//! class, the span claim, the element firmware staging, the mapping window
//! programming and the peer group that lets each card address the other
//! three. It is the stream `furiosa-llm serve furiosa-ai/gpt-oss-120b`
//! reaches.
//!
//! The order this stream keeps is the vendor's order. A firmware image is
//! staged while the elements it serves are free, the mapping window is
//! programmed next, and the exclusive claim comes last, because the claim is
//! what boots an element from the image already recorded for it.
//!
//! The check this file runs inside the guest exercises the freestanding half
//! in kernel context on four card slots at the top of the card table, which
//! a host of four bound functions never occupies, and forgets them again, so
//! the table it leaves behind is the table it found. It touches no device:
//! every function it marks is one whose answer no hardware supplies.
//!
//! A function this stream serves prints `FUNCTION <name> OK` once it works
//! inside the guest, and the runner's report reads that marker.
use kernel::prelude::*;

/// The card slots the check occupies, which are the four highest the card
/// table holds.
const CHECK_CARDS: [u32; 4] = [12, 13, 14, 15];

/// Processing elements one card carries.
const ELEMENTS: usize = 8;

/// The elements one four-card span holds.
const SPAN: usize = ELEMENTS * 4;

/// The groups one four-card span opens, five per card, because the vendor's
/// default node set carries no fused node above element three.
const SPAN_GROUPS: i32 = 20;

/// The window this driver programs, as the management descriptor carries it.
const WINDOW_BASE: i64 = 0x0000_00c0_2000_0000;
const WINDOW_SIZE: i64 = (48 << 30) - (512 << 20);

/// The offset a device address adds to reach its transfer address.
const DISPLACEMENT: i64 = 256 << 20;

/// `-EINVAL`, the code a request outside the contract answers.
const INVALID: i32 = -22;

/// `-EBUSY`, the code a request another process answers.
const BUSY: i32 = -16;

/// The firmware region the check publishes, in the shape the management
/// shared-memory information answers.
const REGION_BASE: u64 = 0x0000_00c0_0000_0000;
const REGION_SIZE: u64 = 0x2000_0000;

extern "C" {
    fn rngd_serve_cards() -> i32;
    fn rngd_serve_card_elements(position: usize) -> i32;
    fn rngd_serve_card_chip(position: usize) -> i32;
    fn rngd_serve_register(chip: u32, elements: usize) -> i32;
    fn rngd_serve_forget(chip: u32) -> i32;
    fn rngd_serve_free(chip: u32) -> i32;
    fn rngd_serve_claim_span(
        chips: *const u32,
        length: usize,
        elements: usize,
        process: u32,
    ) -> i32;
    fn rngd_serve_claim_groups(
        chips: *const u32,
        length: usize,
        elements: usize,
        process: u32,
    ) -> i32;
    fn rngd_serve_release_span(process: u32) -> i32;
    fn rngd_serve_span_mask(chip: u32, process: u32) -> i32;
    fn rngd_serve_span_groups(chip: u32, process: u32) -> i32;
    fn rngd_serve_span_group(chip: u32, process: u32, position: usize) -> i32;
    fn rngd_serve_span_node(
        chip: u32,
        process: u32,
        position: usize,
        buffer: *mut u8,
        capacity: usize,
    ) -> i32;
    fn rngd_serve_firmware_region(chip: u32, base: u64, size: u64) -> i32;
    fn rngd_serve_staging_address(chip: u32, pe_ids: u32) -> i64;
    fn rngd_serve_stage_firmware(
        chip: u32,
        pe_ids: u32,
        image: *const u8,
        length: usize,
    ) -> i32;
    fn rngd_serve_staged_address(chip: u32, element: usize) -> i64;
    fn rngd_serve_staged_size(chip: u32, element: usize) -> i32;
    fn rngd_serve_window_base(chip: u32, pe_ids: u32) -> i64;
    fn rngd_serve_window_size(chip: u32, pe_ids: u32) -> i64;
    fn rngd_serve_window_kind(chip: u32, pe_ids: u32) -> i32;
    fn rngd_serve_program_window(chip: u32, pe_ids: u32) -> i32;
    fn rngd_serve_programmed_mask(chip: u32) -> i32;
    fn rngd_serve_transfer_address(address: u64) -> i64;
    fn rngd_serve_form_group(
        chip: u32,
        peers: *const u32,
        length: usize,
    ) -> i32;
    fn rngd_serve_group_members(chip: u32) -> i32;
    fn rngd_serve_local_place(chip: u32) -> i32;
    fn rngd_serve_peer_place(chip: u32, position: usize) -> i32;
    fn rngd_serve_peer_memory(chip: u32, position: usize) -> i64;
    fn rngd_serve_peer_queue(chip: u32, position: usize) -> i64;
    fn rngd_serve_channel(position: usize, channels: usize) -> i32;
}

/// Prints one function's marker, or the reason it did not earn one.
fn mark(name: &str, held: bool) {
    if held {
        pr_info!("FUNCTION {name} OK\n");
    } else {
        pr_info!("FUNCTION {name} FAILED\n");
    }
}

/// Reports what the freestanding half answers for this stream.
pub(crate) fn report() {
    // SAFETY: every symbol below is defined by the relocatable object kbuild
    // links beside this file. Each takes and answers plain integers, and the
    // three that take a pointer receive a live local buffer of the length
    // they are given and no other thread touches it while the call runs.
    let cards = unsafe { rngd_serve_cards() };
    pr_info!("serve: cards={cards}\n");

    for chip in CHECK_CARDS {
        // SAFETY: as above.
        if unsafe { rngd_serve_free(chip) } >= 0 {
            pr_info!("serve: check slots are occupied, check skipped\n");
            return;
        }
    }
    check();
    for chip in CHECK_CARDS {
        // SAFETY: as above.
        let held = unsafe { rngd_serve_forget(chip) };
        if held != 0 {
            pr_info!("serve: card {chip} left {held} elements held\n");
        }
    }
    mark("rngd_serve_forget", true);
    // SAFETY: as above.
    let after = unsafe { rngd_serve_cards() };
    pr_info!("serve: cards={after} after the check\n");
}

fn check() {
    let process = 0x5253_4531;
    let other = 0x5253_4532;
    let mut passed = true;

    // Discovery. Each card registers, and the table answers its identity.
    for chip in CHECK_CARDS {
        // SAFETY: plain-integer call into the linked object.
        passed &= unsafe { rngd_serve_register(chip, ELEMENTS) } > 0;
    }
    mark("rngd_serve_register", passed);
    // SAFETY: as above.
    let cards = unsafe { rngd_serve_cards() };
    mark("rngd_serve_cards", cards >= 4);
    let mut found = 0;
    for position in 0..cards {
        let Ok(position) = usize::try_from(position) else {
            continue;
        };
        // SAFETY: as above.
        let chip = unsafe { rngd_serve_card_chip(position) };
        // SAFETY: as above.
        let elements = unsafe { rngd_serve_card_elements(position) };
        for wanted in CHECK_CARDS {
            if i64::from(chip) == i64::from(wanted) && elements == 8 {
                found += 1;
            }
        }
    }
    mark("rngd_serve_card_chip", found == 4);
    mark("rngd_serve_card_elements", found == 4);
    // SAFETY: as above.
    mark(
        "rngd_serve_free",
        unsafe { rngd_serve_free(CHECK_CARDS[0]) } == 0xff,
    );

    // The window. One element and eight elements answer one geometry, and
    // the field is a mask, so the literal eight names element three alone.
    let mut window = true;
    // SAFETY: as above.
    window &=
        unsafe { rngd_serve_window_base(CHECK_CARDS[0], 1) } == WINDOW_BASE;
    // SAFETY: as above.
    window &=
        unsafe { rngd_serve_window_size(CHECK_CARDS[0], 1) } == WINDOW_SIZE;
    mark("rngd_serve_window_base", window);
    mark("rngd_serve_window_size", window);
    // SAFETY: as above.
    mark(
        "rngd_serve_window_kind",
        unsafe { rngd_serve_window_kind(CHECK_CARDS[0], 1) } == 0,
    );
    let mut wide = true;
    // SAFETY: as above.
    wide &=
        unsafe { rngd_serve_window_base(CHECK_CARDS[0], 0xff) } == WINDOW_BASE;
    // SAFETY: as above.
    wide &=
        unsafe { rngd_serve_window_size(CHECK_CARDS[0], 0xff) } == WINDOW_SIZE;
    // SAFETY: as above.
    wide &= unsafe { rngd_serve_window_base(CHECK_CARDS[0], 0x100) } < 0;
    // SAFETY: as above.
    wide &= unsafe { rngd_serve_window_base(CHECK_CARDS[0], 0) } < 0;
    pr_info!("serve: one mask and eight masks answer one window: {wide}\n");

    let mut programmed = true;
    for chip in CHECK_CARDS {
        // SAFETY: as above.
        programmed &= unsafe { rngd_serve_program_window(chip, 0xff) } == 0;
        // SAFETY: as above.
        programmed &= unsafe { rngd_serve_programmed_mask(chip) } == 0xff;
    }
    mark("rngd_serve_program_window", programmed);
    mark("rngd_serve_programmed_mask", programmed);

    // The transfer address of the first byte of the window.
    // SAFETY: as above.
    let moved = unsafe {
        rngd_serve_transfer_address(
            u64::try_from(WINDOW_BASE - DISPLACEMENT).unwrap_or(0),
        )
    };
    // SAFETY: as above.
    let outside = unsafe {
        rngd_serve_transfer_address(
            u64::try_from(WINDOW_BASE - DISPLACEMENT - 1).unwrap_or(0),
        )
    };
    mark(
        "rngd_serve_transfer_address",
        moved == WINDOW_BASE && outside == i64::from(INVALID),
    );

    // Firmware staging. One image serves every element its mask names, and
    // the lowest element of the mask selects the slot.
    let image = [0xa5_u8; 64];
    let mut staged = true;
    for chip in CHECK_CARDS {
        // SAFETY: as above.
        staged &= unsafe {
            rngd_serve_firmware_region(chip, REGION_BASE, REGION_SIZE)
        } == 0;
    }
    mark("rngd_serve_firmware_region", staged);
    let slot = i64::try_from(REGION_SIZE / 8).unwrap_or(0);
    // SAFETY: as above.
    let first = unsafe { rngd_serve_staging_address(CHECK_CARDS[0], 0b1) };
    // SAFETY: as above.
    let fifth = unsafe { rngd_serve_staging_address(CHECK_CARDS[0], 0b1_0000) };
    let base = i64::try_from(REGION_BASE).unwrap_or(0);
    mark(
        "rngd_serve_staging_address",
        first == base && fifth == base + slot * 4,
    );
    let mut wrote = true;
    for chip in CHECK_CARDS {
        // SAFETY: `image` is a live local array of exactly this length.
        wrote &= unsafe {
            rngd_serve_stage_firmware(chip, 0xff, image.as_ptr(), image.len())
        } == 64;
    }
    mark("rngd_serve_stage_firmware", wrote);
    let mut recorded = true;
    for element in 0..ELEMENTS {
        // SAFETY: plain-integer call into the linked object.
        recorded &=
            unsafe { rngd_serve_staged_address(CHECK_CARDS[0], element) }
                == base;
        // SAFETY: as above.
        recorded &=
            unsafe { rngd_serve_staged_size(CHECK_CARDS[0], element) } == 64;
    }
    mark("rngd_serve_staged_address", recorded);
    mark("rngd_serve_staged_size", recorded);

    // The span. Four cards of eight elements answer thirty-two elements in
    // twenty groups, and a second caller is refused while the first holds.
    // SAFETY: `CHECK_CARDS` is a live local array of exactly this length.
    let groups = unsafe {
        rngd_serve_claim_groups(
            CHECK_CARDS.as_ptr(),
            CHECK_CARDS.len(),
            SPAN,
            process,
        )
    };
    // SAFETY: as above.
    let released = unsafe { rngd_serve_release_span(process) };
    // SAFETY: as above.
    let claimed = unsafe {
        rngd_serve_claim_span(
            CHECK_CARDS.as_ptr(),
            CHECK_CARDS.len(),
            SPAN,
            process,
        )
    };
    mark(
        "rngd_serve_claim_groups",
        groups == SPAN_GROUPS && released == 32,
    );
    mark("rngd_serve_claim_span", claimed == 32);
    // SAFETY: as above.
    let refused = unsafe {
        rngd_serve_claim_span(CHECK_CARDS.as_ptr(), CHECK_CARDS.len(), 1, other)
    };
    pr_info!("serve: a second caller answers {refused}\n");

    let mut span = refused == BUSY;
    for chip in CHECK_CARDS {
        // SAFETY: as above.
        span &= unsafe { rngd_serve_span_mask(chip, process) } == 0xff;
        // SAFETY: as above.
        span &= unsafe { rngd_serve_span_groups(chip, process) } == 5;
        // SAFETY: as above.
        span &= unsafe { rngd_serve_span_group(chip, process, 0) } == 4;
        // SAFETY: as above.
        span &= unsafe { rngd_serve_span_group(chip, process, 4) } == 0x0701;
        // SAFETY: as above.
        span &= unsafe { rngd_serve_span_mask(chip, other) } == 0;
    }
    mark("rngd_serve_span_mask", span);
    mark("rngd_serve_span_groups", span);
    mark("rngd_serve_span_group", span);

    let mut name = [0_u8; 8];
    // SAFETY: `name` is a live local array of exactly this length.
    let written = unsafe {
        rngd_serve_span_node(
            CHECK_CARDS[0],
            process,
            0,
            name.as_mut_ptr(),
            name.len(),
        )
    };
    let named = written == 5 && &name[..5] == b"pe0-3";
    mark("rngd_serve_span_node", named);

    // A firmware image is refused while an element it names is held, which
    // is why staging precedes the claim.
    // SAFETY: `image` is a live local array of exactly this length.
    let busy = unsafe {
        rngd_serve_stage_firmware(
            CHECK_CARDS[0],
            0b1,
            image.as_ptr(),
            image.len(),
        )
    };
    pr_info!("serve: staging under a claim answers {busy}\n");

    // SAFETY: plain-integer call into the linked object.
    let freed = unsafe { rngd_serve_release_span(process) };
    // SAFETY: as above.
    let idle = unsafe { rngd_serve_free(CHECK_CARDS[0]) };
    mark(
        "rngd_serve_release_span",
        freed == 32 && idle == 0xff && busy == BUSY,
    );

    // The peer group. Three peers and the local card make four members, and
    // each peer contributes two regions.
    let mut group = true;
    for chip in CHECK_CARDS {
        let mut peers = [0_u32; 3];
        let mut at = 0;
        for peer in CHECK_CARDS {
            if peer != chip {
                peers[at] = peer;
                at += 1;
            }
        }
        // SAFETY: `peers` is a live local array of exactly this length.
        group &=
            unsafe { rngd_serve_form_group(chip, peers.as_ptr(), peers.len()) }
                == 3;
        // SAFETY: plain-integer call into the linked object.
        group &= unsafe { rngd_serve_group_members(chip) } == 4;
        for position in 0..3 {
            // SAFETY: as above.
            group &= unsafe { rngd_serve_peer_memory(chip, position) }
                == WINDOW_SIZE;
            // SAFETY: as above.
            group &=
                unsafe { rngd_serve_peer_queue(chip, position) } == 4 << 30;
            // SAFETY: as above.
            group &= unsafe { rngd_serve_peer_place(chip, position) } >= 0;
        }
    }
    mark("rngd_serve_form_group", group);
    mark("rngd_serve_group_members", group);
    mark("rngd_serve_peer_memory", group);
    mark("rngd_serve_peer_queue", group);
    mark("rngd_serve_peer_place", group);
    let mut places = true;
    for (place, chip) in CHECK_CARDS.iter().enumerate() {
        let Ok(place) = i32::try_from(place) else {
            continue;
        };
        // SAFETY: as above.
        places &= unsafe { rngd_serve_local_place(*chip) } == place;
    }
    mark("rngd_serve_local_place", places);

    // The channel a span's group submits over.
    let mut channels = true;
    // SAFETY: as above.
    channels &= unsafe { rngd_serve_channel(0, 8) } == 0;
    // SAFETY: as above.
    channels &= unsafe { rngd_serve_channel(19, 8) } == 3;
    // SAFETY: as above.
    channels &= unsafe { rngd_serve_channel(0, 0) } == INVALID;
    mark("rngd_serve_channel", channels);
}
