use crate::{
    ErrorKind, LinearMemory, RegionContext, UnsupportedHost,
    ebpf::ebpf_machine::{
        BPF_CALL, BPF_JMP, Instruction, Machine, USER_EBPF_LOAD_BIG_HELPER,
        USER_EBPF_LOAD_HELPER, USER_EBPF_STORE_BIG_HELPER,
        USER_EBPF_STORE_HELPER,
    },
};

#[test]
fn exposes_only_the_exact_fixed_input_length() {
    let code = [
        0xbf, 0x20, 0, 0, 0, 0, 0, 0, // mov r0, r2
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    let mut memory = LinearMemory::new(1).unwrap();
    let mut host = UnsupportedHost;
    let result = Machine::conformance(
        &code,
        RegionContext {
            function: 0,
            host: &mut host,
            memory: &mut memory,
        },
        0,
        9,
    )
    .unwrap()
    .run();
    assert_eq!(result, Ok(9));
}

#[test]
fn rejects_access_past_the_fixed_input_window() {
    let code = [
        0x71, 0x10, 1, 0, 0, 0, 0, 0, // ldx byte r0, [r1 + 1]
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    let mut memory = LinearMemory::new(1).unwrap();
    let mut host = UnsupportedHost;
    let error = Machine::conformance(
        &code,
        RegionContext {
            function: 0,
            host: &mut host,
            memory: &mut memory,
        },
        0,
        1,
    )
    .unwrap()
    .run()
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::MemoryOutOfBounds);
}

#[test]
fn conformance_dispatch_rejects_every_private_memory_helper_shape() {
    let code = [
        0xb7, 0, 0, 0, 0, 0, 0, 0, // mov r0, 0
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    let mut cases = 0;
    for (load, store) in [
        (USER_EBPF_LOAD_HELPER, USER_EBPF_STORE_HELPER),
        (USER_EBPF_LOAD_BIG_HELPER, USER_EBPF_STORE_BIG_HELPER),
    ] {
        for width in [1_i16, 2, 4, 8] {
            for (helper, src) in [(load, 0), (store, 1)] {
                let mut memory = LinearMemory::new(1).unwrap();
                let mut host = UnsupportedHost;
                let mut machine = Machine::conformance(
                    &code,
                    RegionContext {
                        function: 0,
                        host: &mut host,
                        memory: &mut memory,
                    },
                    0,
                    width as usize - 1,
                )
                .unwrap();
                machine.registers[0] = 0;
                machine.initialized[0] = true;
                let error = machine
                    .helper(
                        Instruction {
                            code: BPF_JMP | BPF_CALL,
                            dst: 0,
                            immediate: helper,
                            offset: width,
                            src,
                        },
                        7,
                    )
                    .unwrap_err();
                assert_eq!(error.kind(), ErrorKind::UnsupportedInstruction);
                assert_eq!(error.pc(), 7);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 16);
}
