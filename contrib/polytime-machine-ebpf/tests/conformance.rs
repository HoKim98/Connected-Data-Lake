//! The uBPF project's official assembly fixtures held against their raw words.
//!
//! The root-level suite vendors six files with both forms. They are an
//! independent spelling authority for every core eBPF family: arithmetic at
//! both widths, jumps and calls, loads, and both immediate and register stores.
//! This test deliberately compares fields only after both sides have become
//! [`Insn`], then compares bytes as well so neither the field layout nor the
//! wire layout can hide a disagreement in the other.

use ::std::{
    collections::BTreeSet, process::Command, string::String, vec::Vec,
};

use ::polytime_machine_ebpf::Insn;

#[path = "support/ubpf.rs"]
mod fixture;

const CASES: usize = 48;
const RAW_CASES: usize = 6;
const EXECUTABLE_CASES: usize = 41;
const MEMORY_CASES: usize = 7;
const RELOAD_CASES: usize = 1;
const UNLOAD_CASES: usize = 1;
const NEGATIVE_CASES: usize = 45;
const NEGATIVE_SOURCE_CASES: usize = 15;

#[test]
fn the_complete_official_root_suite_is_present_once() {
    let cases = fixture::cases();
    assert_eq!(
        cases.len(),
        CASES,
        "the vendored uBPF suite changed size without this judge noticing",
    );
    assert_eq!(
        cases
            .iter()
            .map(|case| case.id.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        CASES,
        "two official fixtures have the same identity",
    );
    assert!(
        cases.iter().all(|case| !case.words.is_empty()),
        "an official fixture assembled to no instructions",
    );
    assert_eq!(
        cases.iter().filter(|case| case.expected.is_some()).count(),
        EXECUTABLE_CASES,
        "the official executable suite changed size",
    );
    assert_eq!(
        cases.iter().filter(|case| !case.memory.is_empty()).count(),
        MEMORY_CASES,
        "the official memory-bearing suite changed size",
    );
    assert_eq!(
        cases.iter().filter(|case| case.reload).count(),
        RELOAD_CASES,
        "the official refused-reload suite changed size",
    );
    assert_eq!(
        cases.iter().filter(|case| case.unload).count(),
        UNLOAD_CASES,
        "the official unload-and-reload suite changed size",
    );
}

#[test]
fn every_official_raw_word_matches_its_assembly() {
    let cases = fixture::cases();
    let compared: Vec<(&str, &[Insn], &[Insn])> = cases
        .iter()
        .filter_map(|case| {
            case.raw
                .as_deref()
                .map(|raw| (case.id.as_str(), case.words.as_slice(), raw))
        })
        .collect();
    assert_eq!(
        compared.len(),
        RAW_CASES,
        "the official raw-word authority changed size",
    );
    for (id, assembled, raw) in compared {
        assert_eq!(
            assembled, raw,
            "{id} assembles to different instruction fields than upstream's raw words",
        );
        let assembled: Vec<[u8; 8]> =
            assembled.iter().map(Insn::bytes).collect();
        let raw: Vec<[u8; 8]> = raw.iter().map(Insn::bytes).collect();
        assert_eq!(
            assembled, raw,
            "{id} assembles to different wire bytes than upstream's raw words",
        );
    }
}

#[test]
fn every_source_negative_reaches_its_stated_reader_boundary() {
    let cases = fixture::negative_source_cases();
    assert_eq!(
        cases.len(),
        NEGATIVE_SOURCE_CASES,
        "the authoritative source-only negative corpus changed size",
    );
    assert_eq!(
        cases
            .iter()
            .map(|case| case.id.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        cases.len(),
        "the authoritative source-only negative corpus names one case twice",
    );
    assert_eq!(
        cases.iter().filter(|case| !case.memory.is_empty()).count(),
        1,
        "the source-only corpus changed its memory-bearing inventory",
    );
    for case in cases {
        let assembled = fixture::assemble_text(&case.assembly);
        match case.outcome {
            fixture::SourceOutcome::Reject => assert!(
                assembled.is_err(),
                "{} is an authoritative reader rejection this assembler accepted",
                case.id,
            ),
            fixture::SourceOutcome::Empty => assert!(
                assembled.is_ok_and(|words| words.is_empty()),
                "{} no longer assembles to the empty program",
                case.id,
            ),
            fixture::SourceOutcome::VerifierReject
            | fixture::SourceOutcome::ResultMismatch(_) => assert!(
                assembled.is_ok_and(|words| !words.is_empty()),
                "{} is valid source which no longer assembles",
                case.id,
            ),
        }
    }
}

/// The Linux verifier is the authoritative structural judge for eBPF words.
///
/// The ordinary test process remains unprivileged. It invokes this single
/// test again through passwordless `sudo`, and the child performs only
/// `BPF_PROG_LOAD` plus `close`: no program is attached and no kernel object
/// survives the assertion.
#[cfg(target_os = "linux")]
#[test]
fn official_linux_verifier_rejects_every_raw_negative() {
    const CHILD: &str = "POLYTIME_EBPF_KERNEL_CONFORMANCE_CHILD";
    const NAME: &str = "official_linux_verifier_rejects_every_raw_negative";
    if ::std::env::var_os(CHILD).is_none() {
        let output = Command::new("sudo")
            .args(["-n", "env"])
            .arg(format!("{CHILD}=1"))
            .arg(
                ::std::env::current_exe()
                    .expect("the test executable has a path"),
            )
            .arg(NAME)
            .args(["--exact", "--nocapture"])
            .output()
            .expect("the privileged Linux verifier test starts");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed; 0 failed"),
            "the privileged Linux verifier test failed: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    let control = [
        Insn {
            opcode: 0xb7,
            registers: 0,
            offset: 0,
            immediate: 42,
        },
        Insn {
            opcode: 0x95,
            registers: 0,
            offset: 0,
            immediate: 0,
        },
    ];
    kernel_load(&control).unwrap_or_else(|log| {
        panic!("the Linux verifier rejected the control program: {log}")
    });

    let cases = fixture::negative_cases();
    assert_eq!(
        cases.len(),
        NEGATIVE_CASES,
        "the authoritative raw negative corpus changed size",
    );
    assert_eq!(
        cases
            .iter()
            .map(|case| case.id.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        cases.len(),
        "the authoritative raw negative corpus names one case twice",
    );
    for case in cases {
        assert!(
            kernel_load(&case.words).is_err(),
            "the Linux verifier accepted authoritative negative {}",
            case.id,
        );
    }

    let sources = fixture::negative_source_cases();
    assert_eq!(sources.len(), NEGATIVE_SOURCE_CASES);
    for case in sources {
        let assembled = fixture::assemble_text(&case.assembly);
        match case.outcome {
            fixture::SourceOutcome::Reject => assert!(
                assembled.is_err(),
                "the Linux-negative reader case {} assembled",
                case.id,
            ),
            fixture::SourceOutcome::Empty => assert!(
                kernel_load(&assembled.expect("the empty case assembles"))
                    .is_err(),
                "the Linux verifier accepted empty case {}",
                case.id,
            ),
            fixture::SourceOutcome::VerifierReject => assert!(
                kernel_load(&assembled.expect("the verifier case assembles"))
                    .is_err(),
                "the Linux verifier accepted {}",
                case.id,
            ),
            fixture::SourceOutcome::ResultMismatch(expected) => {
                assert_eq!(
                    expected, 0x8977_6655_4433_2211,
                    "{} changed",
                    case.id
                );
                assert!(
                    assembled.is_ok_and(|words| !words.is_empty()),
                    "the result-mismatch case {} no longer assembles",
                    case.id,
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn kernel_load(words: &[Insn]) -> Result<(), String> {
    const BPF_PROG_LOAD: libc::c_uint = 5;
    const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;
    const ATTRIBUTE_BYTES: usize = 160;
    const LOG_BYTES: usize = 64 * 1024;

    let code: Vec<u8> = words.iter().flat_map(Insn::bytes).collect();
    let mut attribute = [0_u8; ATTRIBUTE_BYTES];
    let mut log = [0_u8; LOG_BYTES];
    write_u32(&mut attribute, 0, BPF_PROG_TYPE_SOCKET_FILTER);
    write_u32(
        &mut attribute,
        4,
        u32::try_from(words.len())
            .expect("the test program count fits one word"),
    );
    write_u64(
        &mut attribute,
        8,
        u64::try_from(code.as_ptr().addr())
            .expect("a host pointer fits one eBPF address"),
    );
    write_u64(
        &mut attribute,
        16,
        u64::try_from(c"GPL".as_ptr().addr())
            .expect("a host pointer fits one eBPF address"),
    );
    write_u32(&mut attribute, 24, 1);
    write_u32(
        &mut attribute,
        28,
        u32::try_from(LOG_BYTES)
            .expect("the verifier log length fits one word"),
    );
    write_u64(
        &mut attribute,
        32,
        u64::try_from(log.as_mut_ptr().addr())
            .expect("a host pointer fits one eBPF address"),
    );

    // SAFETY: `attribute` has the kernel's `bpf_attr` prefix layout for
    // `BPF_PROG_LOAD`; every pointer remains live for the duration of the
    // call, and the byte lengths written beside them bound both buffers.
    let descriptor = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            libc::c_long::from(BPF_PROG_LOAD),
            attribute.as_ptr(),
            attribute.len(),
        )
    };
    if descriptor >= 0 {
        let descriptor = libc::c_int::try_from(descriptor)
            .expect("a successful Linux descriptor fits c_int");
        // SAFETY: the descriptor came from the successful `BPF_PROG_LOAD`
        // immediately above and has not been transferred or closed.
        let closed = unsafe { libc::close(descriptor) };
        assert_eq!(closed, 0, "the loaded verifier-test program closes");
        Ok(())
    } else {
        let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
        Err(String::from_utf8_lossy(&log[..end]).into_owned())
    }
}

#[cfg(target_os = "linux")]
fn write_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer
        .get_mut(offset..offset + size_of::<u32>())
        .expect("the bpf_attr buffer holds this u32 field")
        .copy_from_slice(&value.to_ne_bytes());
}

#[cfg(target_os = "linux")]
fn write_u64(buffer: &mut [u8], offset: usize, value: u64) {
    buffer
        .get_mut(offset..offset + size_of::<u64>())
        .expect("the bpf_attr buffer holds this u64 field")
        .copy_from_slice(&value.to_ne_bytes());
}
