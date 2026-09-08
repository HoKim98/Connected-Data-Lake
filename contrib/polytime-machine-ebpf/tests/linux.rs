//! The Linux v7.0 verifier corpus checked against the running Linux kernel.

#![cfg(target_os = "linux")]

use ::std::{collections::BTreeSet, process::Command};

#[path = "support/linux.rs"]
mod fixture;

#[test]
fn the_linux_socket_filter_corpus_is_complete_within_its_declared_boundary() {
    let cases = fixture::cases();
    assert_eq!(cases.len(), 212);
    assert_eq!(cases.iter().filter(|case| case.accepted).count(), 127);
    assert_eq!(cases.iter().filter(|case| !case.accepted).count(), 85);
    assert_eq!(
        cases
            .iter()
            .map(|case| case.index)
            .collect::<BTreeSet<_>>()
            .len(),
        cases.len()
    );
}

#[test]
fn linux_verifies_and_runs_every_socket_filter_fixture() {
    const CHILD: &str = "POLYTIME_LINUX7_VERIFIER_CHILD";
    const TEST: &str = "linux_verifies_and_runs_every_socket_filter_fixture";
    if ::std::env::var_os(CHILD).is_none() {
        let output = Command::new("sudo")
            .args(["-n", "env"])
            .arg(format!("{CHILD}=1"))
            .arg(::std::env::current_exe().unwrap())
            .args([TEST, "--exact", "--nocapture"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("1 passed; 0 failed")
        );
        return;
    }
    for case in fixture::cases() {
        let mut attribute = [0_u8; 160];
        let code: Vec<_> = case
            .instructions
            .iter()
            .flat_map(|instruction| instruction.bytes())
            .collect();
        let mut log = vec![0_u8; 1 << 20];
        attribute[0..4].copy_from_slice(&1_u32.to_ne_bytes());
        attribute[4..8]
            .copy_from_slice(&(case.instructions.len() as u32).to_ne_bytes());
        attribute[8..16]
            .copy_from_slice(&(code.as_ptr().addr() as u64).to_ne_bytes());
        attribute[16..24]
            .copy_from_slice(&(c"GPL".as_ptr().addr() as u64).to_ne_bytes());
        attribute[24..28].copy_from_slice(&1_u32.to_ne_bytes());
        attribute[28..32].copy_from_slice(&(log.len() as u32).to_ne_bytes());
        attribute[32..40]
            .copy_from_slice(&(log.as_mut_ptr().addr() as u64).to_ne_bytes());
        let flags = 4
            | if case.flags & 2 != 0 { 1 } else { 0 }
            | if case.flags & 1 != 0 { 2 } else { 0 }
            | (case.flags & !3);
        attribute[44..48].copy_from_slice(&flags.to_ne_bytes());
        // SAFETY: every bpf_attr pointer refers to its live bounded buffer.
        let descriptor = unsafe {
            libc::syscall(libc::SYS_bpf, 5, attribute.as_ptr(), attribute.len())
        };
        let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
        let log = String::from_utf8_lossy(&log[..end]);
        assert_eq!(
            descriptor >= 0,
            case.accepted,
            "#{} {}: {log}",
            case.index,
            case.description
        );
        if descriptor < 0 {
            let mut remaining = log.as_ref();
            for expected in
                case.error.split('\t').filter(|text| !text.is_empty())
            {
                let offset = remaining.find(expected).unwrap_or_else(|| {
                    panic!(
                        "#{} {} misses {expected:?}: {log}",
                        case.index, case.description
                    )
                });
                remaining = &remaining[offset + expected.len()..];
            }
            continue;
        }
        let mut run = [0_u8; 80];
        let mut output = [0_u8; 256];
        run[0..4].copy_from_slice(&(descriptor as u32).to_ne_bytes());
        run[8..12].copy_from_slice(&(case.memory.len() as u32).to_ne_bytes());
        run[12..16].copy_from_slice(&(output.len() as u32).to_ne_bytes());
        run[16..24].copy_from_slice(
            &(case.memory.as_ptr().addr() as u64).to_ne_bytes(),
        );
        run[24..32].copy_from_slice(
            &(output.as_mut_ptr().addr() as u64).to_ne_bytes(),
        );
        run[32..36].copy_from_slice(&1_u32.to_ne_bytes());
        // SAFETY: this synchronous test-run holds the program and all packet
        // buffers alive.
        let status = unsafe {
            libc::syscall(libc::SYS_bpf, 10, run.as_mut_ptr(), run.len())
        };
        // SAFETY: the descriptor belongs exclusively to this completed
        // iteration.
        assert_eq!(unsafe { libc::close(descriptor as libc::c_int) }, 0);
        assert_eq!(
            status,
            0,
            "#{} {}: {}",
            case.index,
            case.description,
            ::std::io::Error::last_os_error()
        );
        if case.result != 0xcafe4a {
            assert_eq!(
                u32::from_ne_bytes(run[4..8].try_into().unwrap()),
                case.result,
                "#{} {}",
                case.index,
                case.description
            );
        }
    }
}
