use furiosa_opt_abi::image as reference;
use polytime_machine_npu::arch::furiosa::rngd::image as ours;
fn main() {
    let columns0: &[&[u8]] = &[b"one", b"two", b"three", b"four"];
    let columns1: &[&[u8]] = &[b"five", b"six", b"seven", b"eight"];
    let chunks = [ours::Chunk { clusters: columns0 }, ours::Chunk { clusters: columns1 }];
    let stack = [ours::Slot { memory: ours::Memory::Sram, bytes: 4096 }];
    let slots = [ours::Slot { memory: ours::Memory::Dram, bytes: 64 }, ours::Slot { memory: ours::Memory::Sram, bytes: 128 }];
    let image = ours::Image {chips:2,pes:8,chunks:&chunks,weight:Some(ours::Weight{memory:ours::Memory::Dram,bytes:b"weights"}),stacks:&stack,slots:&slots,inputs:&[0],outputs:&[1]};
    let mut bytes=vec![0;image.encoded_len().unwrap()];image.encode(&mut bytes).unwrap();
    let expected=reference::Image::new(reference::Parts {
        chips:2,pes:8,tasks:vec![columns0.to_vec(),columns1.to_vec()],
        weight:Some(reference::Weight{kind:reference::Memory::Dram,bytes:b"weights"}),
        stacks:vec![reference::Stack{kind:reference::Memory::Sram,size:4096}],
        slots:vec![reference::Slot{kind:reference::Memory::Dram,size:64},reference::Slot{kind:reference::Memory::Sram,size:128}],
        inputs:vec![0],outputs:vec![1],profile:reference::Profile{depth:0,spans:vec![vec![],vec![]]},
    }).unwrap();
    assert_eq!(bytes,expected.encode().unwrap());
    assert_eq!(reference::Image::parse(&bytes).unwrap(),expected);
    for byte in bytes { print!("{byte:02x}"); }println!();
}
