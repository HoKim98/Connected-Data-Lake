use polytime_machine_npu::{
    Error,
    arch::furiosa::rngd::{image::*, transport::*},
};

#[test]
fn cluster_routes_stay_within_driver_mappings() {
    use polytime_machine_npu::arch::furiosa::rngd::queue::*;
    for rank in 0..8 {
        for lead in 0..8 {
            let range = PeRange::new(lead, 1).unwrap();
            let registers = range.registers(rank).unwrap();
            assert_eq!(
                registers.entries,
                (usize::from(rank) * 8 + usize::from(lead)) * 1024
            );
            assert!(registers.entries + 127 * 8 <= BAR_BYTES);
            assert!(registers.head + 4 <= BAR_BYTES);
            assert!(registers.tail + 4 <= BAR_BYTES);
        }
    }
    assert_eq!(PeRange::new(4, 4).unwrap().mask(), 0xf0);
    assert_eq!(PeRange::new(4, 4).unwrap().bar_offset(), 0x8040_0000);
    for (lead, count) in
        [(0, 0), (1, 2), (2, 4), (6, 4), (8, 1), (255, 1), (0, 8)]
    {
        assert!(PeRange::new(lead, count).is_err());
    }
    assert!(PeRange::new(0, 4).unwrap().registers(8).is_err());
}

#[test]
fn image_matches_independent_upstream_serializer() {
    let chunks = [
        Chunk {
            clusters: &[b"one", b"two", b"three", b"four"],
        },
        Chunk {
            clusters: &[b"five", b"six", b"seven", b"eight"],
        },
    ];
    let image = Image {
        chips: 2,
        pes: 8,
        chunks: &chunks,
        weight: Some(Weight {
            memory: Memory::Dram,
            bytes: b"weights",
        }),
        stacks: &[Slot {
            memory: Memory::Sram,
            bytes: 4096,
        }],
        slots: &[
            Slot {
                memory: Memory::Dram,
                bytes: 64,
            },
            Slot {
                memory: Memory::Sram,
                bytes: 128,
            },
        ],
        inputs: &[0],
        outputs: &[1],
    };
    let hex = include_str!("reference/rngd-image.hex").trim();
    let expected: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect();
    let mut output = vec![0xa5; image.encoded_len().unwrap() + 13];
    let size = image.encode(&mut output).unwrap();
    assert_eq!(&output[..size], expected);
    assert_eq!(&output[size..], &[0xa5; 13]);
    let mut short = vec![0xa5; size - 1];
    assert!(matches!(
        image.encode(&mut short),
        Err(Error::BufferTooSmall { .. })
    ));
    assert!(short.iter().all(|&byte| byte == 0xa5));
}

#[test]
fn malformed_images_fail_before_writing() {
    let mut image = Image {
        chips: 1,
        pes: 1,
        chunks: &[Chunk {
            clusters: &[b"task"],
        }],
        weight: None,
        stacks: &[],
        slots: &[],
        inputs: &[],
        outputs: &[],
    };
    let mut output = [0xa5; 1024];
    image.chips = 0;
    assert!(image.encode(&mut output).is_err());
    image.chips = 1;
    image.pes = 9;
    assert!(image.encode(&mut output).is_err());
    image.pes = 8; // two cluster columns required
    assert!(image.encode(&mut output).is_err());
    image.pes = 1;
    image.inputs = &[0];
    assert!(image.encode(&mut output).is_err());
    image.inputs = &[];
    let oversized = vec![0; TASK_LIMIT + 1];
    let columns = [oversized.as_slice()];
    let chunks = [Chunk { clusters: &columns }];
    image.chunks = &chunks;
    assert!(image.encode(&mut output).is_err());
    image.chunks = &[];
    assert!(image.encode(&mut output).is_err());
    assert_eq!(output, [0xa5; 1024]);
}

#[test]
fn ring_headers_match_published_bitfields_and_reject_corruption() {
    assert_eq!(
        Entry {
            id: 0x12345678,
            words: 125
        }
        .submission()
        .unwrap(),
        [0x78, 0x56, 0x34, 0x12, 0, 0, 125, 1]
    );
    assert!(Entry { id: 0, words: 126 }.submission().is_err());
    let valid = [0x78, 0x56, 0x34, 0x12, 0, 0, 3, 1];
    assert_eq!(Entry::completion(valid, 0x12345678).unwrap().id, 0x12345678);
    assert!(Entry::completion(valid, 0).is_err());
    for byte in 4..8 {
        let mut invalid = valid;
        invalid[byte] ^= 2;
        assert!(Entry::completion(invalid, 0x12345678).is_err());
    }
}

#[test]
fn pdma_commands_match_driver_wire_layout() {
    for (host, prefix, read, write) in [
        (HostMemory::Pageable, [2, 0, 0, 0, 0, 0, 0, 0], 0, 1),
        (HostMemory::DmaBuf(7), [7, 0, 0, 0, 2, 0, 0, 0], 3, 4),
    ] {
        for (direction, expected) in [
            (Direction::DeviceToHost, read),
            (Direction::HostToDevice, write),
        ] {
            let (opcode, payload) =
                dma_command(direction, host, 2, 0x12345678).unwrap();
            assert_eq!(opcode, expected);
            assert_eq!(&payload[..8], &prefix);
            assert_eq!(&payload[8..], &[0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0]);
        }
    }
    for (host, count, address) in [
        (HostMemory::Pageable, 0, 8),
        (HostMemory::Pageable, 1, 0),
        (HostMemory::Pageable, 1, 7),
        (HostMemory::DmaBuf(u32::MAX), 1, 8),
    ] {
        assert!(
            dma_command(Direction::HostToDevice, host, count, address).is_err()
        );
    }
    assert_eq!(
        Segment {
            source: 1,
            destination: 2,
            bytes: 3
        }
        .encode()
        .unwrap(),
        [
            1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0,
            0, 0
        ]
    );
    for segment in [
        Segment {
            source: 1,
            destination: 2,
            bytes: 0,
        },
        Segment {
            source: u64::MAX,
            destination: 2,
            bytes: 1,
        },
        Segment {
            source: 1,
            destination: u64::MAX,
            bytes: 1,
        },
    ] {
        assert!(segment.encode().is_err());
    }
}
