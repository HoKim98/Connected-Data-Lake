use polytime_machine_npu::arch::furiosa::rngd::{dot, model};

fn network() -> model::Mlp16x8x8 {
    model::Mlp16x8x8 {
        input: 0xc010300000,
        output: 0xc010400000,
        preactivation: 0xc010500000,
        hidden: 0xc010500020,
        first_weights: 0xc010600000,
        second_weights: 0xc010700000,
    }
}

#[test]
fn weight_packing_preserves_every_row_column_and_zeroes_inactive_slices() {
    let weights = std::array::from_fn(|r| {
        std::array::from_fn(|c| u16::try_from(r * 16 + c + 1).unwrap())
    });
    let bytes = dot::pack_weights(&weights);
    for slice in 0..64 {
        let values: Vec<_> = bytes[slice * 32..slice * 32 + 32]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect();
        if slice % 2 == 1 {
            assert_eq!(values, [0; 16]);
        } else {
            let row = (slice / 2) % 8;
            assert_eq!(
                values.iter().step_by(2).copied().collect::<Vec<_>>(),
                weights[row][..8]
            );
            assert_eq!(
                values
                    .iter()
                    .skip(1)
                    .step_by(2)
                    .copied()
                    .collect::<Vec<_>>(),
                weights[row][8..]
            );
        }
    }
}

#[test]
fn neural_windows_reject_aliases_partial_overlap_alignment_and_wrap() {
    assert!(network().encode().is_ok());
    for address in [0xc010300000, 0xc010300001, 0xc010600020, u64::MAX - 31] {
        let mut net = network();
        net.hidden = address;
        assert!(net.encode().is_err(), "{address:x}");
    }
    assert!(dot::task(0xc0106007e0, 0xc010600000, 0xc010400000).is_err());
    assert!(dot::task(0xc010600800, 0xc010600000, 0xc010400000).is_ok());
    assert!(dot::configuration(0x400000 - 16, 0x1000).is_err());
}

#[test]
fn mixed_task_chain_has_distinct_device_intermediates_and_bounded_error_exits()
{
    let bytes = network().encode().unwrap();
    assert_eq!(bytes.len(), 8960);
    for (base, exit, next) in [(0, 0x27c, 3584), (3584, 0x1e0, 5376)] {
        let word =
            |off| u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        assert_eq!(word(base + exit), 0xb5000040); // nonzero status returns to firmware
        assert_eq!(word(base + exit + 8), 0xd61f0120);
        let displacement =
            usize::try_from(word(base + exit + 4) & 0x03ffffff).unwrap() * 4;
        assert_eq!(base + exit + 4 + displacement, next);
    }
    let address =
        |off| u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
    assert_eq!(address(1280 + 24), network().preactivation);
    assert_eq!(address(3584 + 512 + 16), network().preactivation);
    assert_eq!(address(3584 + 768 + 24), network().hidden);
    assert_eq!(address(5376 + 1024 + 16), network().hidden);
    assert_eq!(address(5376 + 1280 + 24), network().output);
}
