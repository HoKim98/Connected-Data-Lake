//! Behavioral inputs shared by native and compiled guest validation.

use core::sync::atomic::{AtomicU64, Ordering};
use polyasm_examples::{
    atomic::increment,
    checksum::checksum,
    xdp::{Action, filter},
};

#[test]
fn xdp_drops_every_truncated_ethernet_header() {
    for length in 0..14 {
        assert_eq!(filter(&[0; 14][..length]), Action::Drop);
    }
}

#[test]
fn xdp_filters_network_order_ethertypes() {
    for (ethertype, expected) in [
        (0x0800_u16, Action::Drop),
        (0x0806, Action::Pass),
        (0x86dd, Action::Pass),
        (0x8100, Action::Pass),
        (0x0008, Action::Pass),
    ] {
        let mut packet = [0_u8; 64];
        packet[12..14].copy_from_slice(&ethertype.to_be_bytes());
        assert_eq!(filter(&packet), expected);
    }
}

#[test]
fn atomic_counter_returns_the_old_value_and_wraps() {
    for initial in [0_u64, 41, u64::MAX] {
        let counter = AtomicU64::new(initial);
        assert_eq!(increment(&counter), initial);
        assert_eq!(counter.load(Ordering::SeqCst), initial.wrapping_add(1));
    }
}

#[test]
fn checksum_handles_empty_and_nonempty_inputs() {
    let input = [0_u8, 1, 127, 128, 255];
    let expected = [0, 0, 1, 128, 256, 511];
    for length in 0..=input.len() {
        assert_eq!(checksum(&input[..length]), expected[length]);
    }
}
