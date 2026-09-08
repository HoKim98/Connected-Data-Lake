//! Linux's verifier-positive socket programs executed by the Rust uBPF VM.

use ::polytime_machine_ubpf::{
    Environment, HelperCalling, Packets, Result, UbpfMachine,
    UbpfMachineOptions,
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
    let mut executed = 0;
    for case in fixture::cases().into_iter().filter(|case| case.accepted) {
        assert_eq!(case.flags & !7, 0);
        assert!(case.error.is_empty());
        let mut memory = [0; 65536];
        // The Linux runner presents __sk_buff in r1. Its first field is
        // skb->len after the Ethernet header has been consumed by the hook.
        memory[..4]
            .copy_from_slice(&((case.memory.len() - 14) as u32).to_le_bytes());
        let contexts = [::polytime_core::packet::Context {
            identity: ::polytime_core::packet::Identity {
                value: case.index as u64,
            },
            address: ::polytime_core::packet::ContextAddress { value: 0 },
            storage: ::polytime_core::packet::Storage {
                address: ::polytime_core::packet::StorageAddress {
                    value: 0x1_0000_0000,
                },
                bytes: &case.memory,
            },
            data_start: ::polytime_core::packet::StorageOffset { bytes: 14 },
            network_start: ::polytime_core::packet::StorageOffset { bytes: 14 },
            mac_start: Some(::polytime_core::packet::StorageOffset {
                bytes: 0,
            }),
            fragments: &[],
        }];
        let mut machine = UbpfMachine::<10, 128, 32>::new(
            &mut memory,
            UbpfMachineOptions {
                frame_bytes: 512,
                ..UbpfMachineOptions::default()
            },
        );
        machine.serve_helpers(helper);
        machine
            .bind_packets(Packets {
                contexts: &contexts,
            })
            .unwrap();
        if let Err(error) = machine.adopt(0, &case.instructions) {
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
    assert_eq!(executed, 127);
}
