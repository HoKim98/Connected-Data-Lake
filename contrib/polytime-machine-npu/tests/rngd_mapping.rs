#![cfg(all(feature = "linux", target_os = "linux", target_endian = "little"))]

use polytime_machine_npu::arch::furiosa::rngd::{mapping::*, queue::*};
use std::{fs::File, os::unix::fs::FileExt};

fn write32(file: &File, offset: u64, value: u32) {
    file.write_all_at(&value.to_le_bytes(), offset).unwrap();
}
fn read32(file: &File, offset: u64) -> u32 {
    let mut bytes = [0; 4];
    file.read_exact_at(&mut bytes, offset).unwrap();
    u32::from_le_bytes(bytes)
}
fn files() -> (File, File) {
    let bar = tempfile::tempfile().unwrap();
    bar.set_len(QUEUE_BASE + u64::try_from(BAR_BYTES).unwrap())
        .unwrap();
    let completion = tempfile::tempfile().unwrap();
    completion
        .set_len(
            u64::try_from(COMPLETION_OFFSET).unwrap()
                + u64::try_from(COMPLETION_BYTES).unwrap(),
        )
        .unwrap();
    (bar, completion)
}
fn map(bar: &File, completion: &File) -> Rings {
    // SAFETY: dedicated files of the required lengths model initialized device
    // queues. All peer writes below obey the single-producer/consumer protocol.
    unsafe {
        Rings::map(
            bar.try_clone().unwrap(),
            completion.try_clone().unwrap(),
            PeRange::new(0, 4).unwrap(),
            0,
        )
    }
    .unwrap()
}

#[test]
fn submission_wraps_at_127_and_preserves_full_ring() {
    let (bar, completion) = files();
    let regs = PeRange::new(0, 4).unwrap().registers(0).unwrap();
    let tail = QUEUE_BASE + u64::try_from(regs.tail).unwrap();
    let head = QUEUE_BASE + u64::try_from(regs.head).unwrap();
    write32(&bar, tail, 125);
    write32(&bar, head, 125);
    let mut rings = map(&bar, &completion);
    assert!(rings.submit(42, &[11, 22, 33]).unwrap());
    assert_eq!(read32(&bar, tail), 2);
    for (slot, expected) in [
        (125, 0x0103_0000_0000_002a_u64),
        (126, 11),
        (0, 22),
        (1, 33),
    ] {
        let mut bytes = [0; 8];
        bar.read_exact_at(&mut bytes, QUEUE_BASE + slot * 8)
            .unwrap();
        assert_eq!(u64::from_le_bytes(bytes), expected);
    }
    // 122 usable words remain. A 126-word frame must not change the queue.
    let mut before = vec![0; 1024];
    bar.read_exact_at(&mut before, QUEUE_BASE).unwrap();
    assert!(!rings.submit(43, &[99; 125]).unwrap());
    let mut after = vec![0; 1024];
    bar.read_exact_at(&mut after, QUEUE_BASE).unwrap();
    assert_eq!(before, after);
    assert_eq!(read32(&bar, tail), 2);
    write32(&bar, head, 2); // device consumes the earlier frame
    assert!(rings.submit(43, &[99; 125]).unwrap());
    assert_eq!(read32(&bar, tail), 1);
    write32(&bar, head, 127); // corrupt device index
    assert!(rings.submit(44, &[]).is_err());
    assert_eq!(read32(&bar, tail), 1);
}

#[test]
fn completion_wraps_at_255_and_waits_for_whole_frame() {
    let (bar, completion) = files();
    let base = u64::try_from(COMPLETION_OFFSET).unwrap();
    write32(&completion, base + 4, 253);
    write32(&completion, base, 253);
    let mut rings = map(&bar, &completion);
    assert_eq!(rings.take().unwrap(), None);
    for (slot, value) in
        [(253, 0x0103_0000_0000_0042_u64), (254, 7), (0, 8), (1, 9)]
    {
        completion
            .write_all_at(&value.to_le_bytes(), base + 8 + slot * 8)
            .unwrap();
    }
    write32(&completion, base, 1); // only three published words
    assert_eq!(rings.take().unwrap(), None);
    assert_eq!(read32(&completion, base + 4), 253);
    write32(&completion, base, 2);
    assert_eq!(
        rings.take().unwrap(),
        Some(Completion {
            id: 0x42,
            words: [7, 8, 9]
        })
    );
    assert_eq!(read32(&completion, base + 4), 2);
    assert_eq!(rings.take().unwrap(), None);
    write32(&completion, base, 255);
    assert!(rings.take().is_err());
}

#[test]
fn malformed_completion_is_not_acknowledged() {
    let (bar, completion) = files();
    let mut rings = map(&bar, &completion);
    let base = u64::try_from(COMPLETION_OFFSET).unwrap();
    write32(&completion, base, 4); // zero header has wrong opcode/length
    assert!(rings.take().is_err());
    assert_eq!(read32(&completion, base + 4), 0);
}
