//! Linux's verifier-positive socket programs executed by the Rust uBPF VM.

use ::polytime_machine_ubpf::{
    Environment, HelperCalling, Result, UbpfMachine, UbpfMachineOptions,
};

#[path = "../../polytime-machine-ebpf/tests/support/linux.rs"]
mod fixture;

fn helper(calling: HelperCalling<'_>) -> Result<u64> {
    if calling.ordinal == 7 {
        return Ok(0x7654_3210);
    }
    Err(::wasm_direct_core::error::ErrorKind::Unsupported.into())
}

#[test]
fn linux_verifier_positive_programs_answer_in_the_independent_runtime() {
    let mut failed = Vec::new();
    let mut packet_instructions = Vec::new();
    let mut executed = 0;
    for case in fixture::cases().into_iter().filter(|case| case.accepted) {
        assert_eq!(case.flags & !7, 0);
        assert!(case.error.is_empty());
        let mut memory = [0; 65536];
        // The Linux runner presents __sk_buff in r1. Its first field is
        // skb->len after the Ethernet header has been consumed by the hook.
        memory[..4]
            .copy_from_slice(&((case.memory.len() - 14) as u32).to_le_bytes());
        let mut machine = UbpfMachine::<10, 128, 32>::new(
            &mut memory,
            UbpfMachineOptions {
                frame_bytes: 512,
                ..UbpfMachineOptions::default()
            },
        );
        machine.serve_helpers(helper);
        if let Err(error) = machine.adopt(0, &case.instructions) {
            if case.index == 443 {
                // LD_ABS is a Linux packet-context operation. A plain uBPF
                // linear memory view cannot supply skb MAC/network headers.
                packet_instructions.push(case.index);
                continue;
            }
            failed.push(format!(
                "#{} {} adoption: {error}",
                case.index, case.description
            ));
            continue;
        }
        match machine.enter(0) {
            Ok(result) if result == case.result || case.result == 0xcafe4a => {
                executed += 1
            }
            result => failed.push(format!(
                "#{} {}: {result:?}, expected {}",
                case.index, case.description, case.result
            )),
        }
    }
    assert!(failed.is_empty(), "Linux cases differ: {failed:#?}");
    assert_eq!(executed, 126);
    assert_eq!(packet_instructions, [443]);
}
