//! A real Linux XDP attachment made from this machine's emitted words.
//!
//! Loading a socket filter proves only that the verifier can decode eBPF.
//! This test instead emits a program which reads the `data` and `data_end`
//! fields of `xdp_md`, loads it as `BPF_PROG_TYPE_XDP`, and attaches it to a
//! fresh veth through `BPF_LINK_CREATE`. Closing the link descriptor is the
//! kernel's atomic detach operation, and the veth pair is removed afterwards.

#![cfg(target_os = "linux")]

use ::std::{
    ffi::CString,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::{Command, Output},
    string::String,
    vec::Vec,
};

use ::polyasm_format::{
    bank::IntegerFile,
    operands,
    register::{Banked, Register},
};
use ::polytime_core::machine::Emitter;
use ::polytime_machine_ebpf::{
    BpfMachine, BpfMachineOptions, INSTRUCTION_BYTES, Insn,
};

const BPF_OBJ_GET_INFO_BY_FD: libc::c_uint = 15;
const BPF_LINK_CREATE: libc::c_uint = 28;
const BPF_PROG_LOAD: libc::c_uint = 5;
const BPF_PROG_TEST_RUN: libc::c_uint = 10;
const BPF_PROG_TYPE_XDP: u32 = 6;
const BPF_ATTACH_TYPE_XDP: u32 = 37;
const BPF_LINK_TYPE_XDP: u32 = 6;
const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;
const XDP_PASS: i32 = 2;
const ATTRIBUTE_BYTES: usize = 160;
const LOG_BYTES: usize = 64 * 1024;

type CanaryMachine = BpfMachine<10, 8>;

#[inline]
const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn xdp_pass_canary() -> Vec<Insn> {
    let mut machine = CanaryMachine::new(BpfMachineOptions::default());
    Emitter::open(&mut machine, 0).expect("the XDP canary record opens");
    machine
        .emit(&operands::OpCode::PacketDataStart(
            operands::PacketDataStart {
                answer: integer(Register::R2),
                context: integer(Register::R1),
            },
        ))
        .expect("the XDP canary obtains the full packet start pointer");
    machine
        .emit(&operands::OpCode::PacketDataEnd(operands::PacketDataEnd {
            answer: integer(Register::R3),
            context: integer(Register::R1),
        }))
        .expect("the XDP canary obtains the matching packet end pointer");
    machine
        .emit(&operands::OpCode::Xconst32(operands::Xconst32 {
            into: integer(Register::R0),
            immediate: XDP_PASS,
        }))
        .expect("the XDP canary selects XDP_PASS");
    machine
        .emit(&operands::OpCode::Ret(operands::Ret {}))
        .expect("the XDP canary exits");
    let written = Emitter::close(&mut machine).expect("the XDP canary closes");
    assert_eq!(
        written,
        5 * INSTRUCTION_BYTES,
        "the canary has four operations and a native return-register move"
    );
    machine.instructions().to_vec()
}

struct TestLink {
    name: String,
    present: bool,
}

impl TestLink {
    fn create() -> Self {
        let suffix = format!("{:x}", ::std::process::id());
        let name = format!("pxdp{suffix}");
        let peer = format!("pxdq{suffix}");
        assert!(name.len() < libc::IF_NAMESIZE);
        assert!(peer.len() < libc::IF_NAMESIZE);
        command(
            "create the temporary XDP veth",
            &[
                "link", "add", "dev", &name, "type", "veth", "peer", "name",
                &peer,
            ],
        );
        let link = Self {
            name,
            present: true,
        };
        command(
            "raise the temporary XDP endpoint",
            &["link", "set", "dev", &link.name, "up"],
        );
        command(
            "raise the temporary XDP peer",
            &["link", "set", "dev", &peer, "up"],
        );
        link
    }

    fn ifindex(&self) -> u32 {
        let name = CString::new(self.name.as_str())
            .expect("a generated interface name has no NUL");
        // SAFETY: `name` is a live NUL-terminated string for this call.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        assert_ne!(index, 0, "the temporary XDP endpoint has an ifindex");
        index
    }

    fn remove(mut self) {
        command(
            "remove the temporary XDP veth",
            &["link", "delete", "dev", &self.name],
        );
        self.present = false;
        assert_eq!(interface_index(&self.name), 0, "the XDP endpoint is gone");
    }
}

impl Drop for TestLink {
    fn drop(&mut self) {
        if self.present {
            let _ = Command::new("ip")
                .args(["link", "delete", "dev", &self.name])
                .output();
        }
    }
}

fn command(action: &str, arguments: &[&str]) -> Output {
    let output = Command::new("ip")
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("failed to {action}: {error}"));
    assert!(
        output.status.success(),
        "failed to {action}: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

fn link_details(name: &str) -> String {
    let output = command(
        "read the temporary endpoint through rtnetlink",
        &["-details", "link", "show", "dev", name],
    );
    String::from_utf8(output.stdout).expect("ip link details are UTF-8")
}

fn interface_index(name: &str) -> u32 {
    let name = CString::new(name).expect("an interface name has no NUL");
    // SAFETY: `name` is a live NUL-terminated string for this call.
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

fn load_xdp(words: &[Insn]) -> Result<OwnedFd, String> {
    let code: Vec<u8> = words.iter().flat_map(Insn::bytes).collect();
    let mut attribute = [0_u8; ATTRIBUTE_BYTES];
    let mut log = [0_u8; LOG_BYTES];
    write_u32(&mut attribute, 0, BPF_PROG_TYPE_XDP);
    write_u32(
        &mut attribute,
        4,
        u32::try_from(words.len()).expect("the XDP instruction count fits u32"),
    );
    write_pointer(&mut attribute, 8, code.as_ptr().addr());
    write_pointer(&mut attribute, 16, c"GPL".as_ptr().addr());
    write_u32(&mut attribute, 24, 1);
    write_u32(
        &mut attribute,
        28,
        u32::try_from(LOG_BYTES).expect("the verifier log size fits u32"),
    );
    write_pointer(&mut attribute, 32, log.as_mut_ptr().addr());

    // SAFETY: the attribute prefix is the documented `BPF_PROG_LOAD` layout,
    // and all referenced buffers remain live and correctly sized for the call.
    let descriptor = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            libc::c_long::from(BPF_PROG_LOAD),
            attribute.as_ptr(),
            attribute.len(),
        )
    };
    if descriptor < 0 {
        let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
        return Err(format!(
            "{}: {}",
            io::Error::last_os_error(),
            String::from_utf8_lossy(&log[..end]),
        ));
    }
    let descriptor = libc::c_int::try_from(descriptor)
        .expect("a successful BPF descriptor fits c_int");
    // SAFETY: a successful `BPF_PROG_LOAD` returns a new owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

fn attach_xdp(program: &OwnedFd, ifindex: u32) -> OwnedFd {
    let mut attribute = [0_u8; ATTRIBUTE_BYTES];
    write_u32(
        &mut attribute,
        0,
        u32::try_from(program.as_raw_fd()).expect("the program fd fits u32"),
    );
    write_u32(&mut attribute, 4, ifindex);
    write_u32(&mut attribute, 8, BPF_ATTACH_TYPE_XDP);
    write_u32(&mut attribute, 12, XDP_FLAGS_DRV_MODE);
    // SAFETY: the attribute prefix is the documented `BPF_LINK_CREATE`
    // layout and contains only scalar descriptors, indices, and flags.
    let descriptor = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            libc::c_long::from(BPF_LINK_CREATE),
            attribute.as_ptr(),
            attribute.len(),
        )
    };
    assert!(
        descriptor >= 0,
        "BPF_LINK_CREATE XDP attach failed: {}",
        io::Error::last_os_error(),
    );
    let descriptor = libc::c_int::try_from(descriptor)
        .expect("a successful BPF link descriptor fits c_int");
    // SAFETY: a successful `BPF_LINK_CREATE` returns a new owned descriptor.
    unsafe { OwnedFd::from_raw_fd(descriptor) }
}

fn run_xdp(program: &OwnedFd) -> u32 {
    let packet = [0_u8; 64];
    let mut output = [0_u8; 128];
    let mut attribute = [0_u8; ATTRIBUTE_BYTES];
    write_u32(
        &mut attribute,
        0,
        u32::try_from(program.as_raw_fd()).expect("the program fd fits u32"),
    );
    write_u32(
        &mut attribute,
        8,
        u32::try_from(packet.len()).expect("the packet length fits u32"),
    );
    write_u32(
        &mut attribute,
        12,
        u32::try_from(output.len()).expect("the output capacity fits u32"),
    );
    write_pointer(&mut attribute, 16, packet.as_ptr().addr());
    write_pointer(&mut attribute, 24, output.as_mut_ptr().addr());
    write_u32(&mut attribute, 32, 1);
    // SAFETY: the attribute is the documented `BPF_PROG_TEST_RUN` layout;
    // both packet buffers remain live for the call and carry their lengths.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            libc::c_long::from(BPF_PROG_TEST_RUN),
            attribute.as_ptr(),
            attribute.len(),
        )
    };
    assert_eq!(
        result,
        0,
        "BPF_PROG_TEST_RUN for XDP failed: {}",
        io::Error::last_os_error(),
    );
    read_u32(&attribute, 4)
}

fn assert_xdp_link(link: &OwnedFd, ifindex: u32) {
    let mut information = [0_u8; 64];
    let mut attribute = [0_u8; ATTRIBUTE_BYTES];
    write_u32(
        &mut attribute,
        0,
        u32::try_from(link.as_raw_fd()).expect("the link fd fits u32"),
    );
    write_u32(
        &mut attribute,
        4,
        u32::try_from(information.len()).expect("link information fits u32"),
    );
    write_pointer(&mut attribute, 8, information.as_mut_ptr().addr());
    // SAFETY: the attribute is the documented info-by-fd layout and points at
    // a writable buffer whose length is supplied beside it.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            libc::c_long::from(BPF_OBJ_GET_INFO_BY_FD),
            attribute.as_ptr(),
            attribute.len(),
        )
    };
    assert_eq!(
        result,
        0,
        "the kernel describes the XDP link: {}",
        io::Error::last_os_error(),
    );
    assert_eq!(read_u32(&information, 0), BPF_LINK_TYPE_XDP);
    assert_ne!(read_u32(&information, 8), 0, "the link names a program");
    assert_eq!(read_u32(&information, 16), ifindex);
}

fn write_pointer(buffer: &mut [u8], offset: usize, address: usize) {
    write_u64(
        buffer,
        offset,
        u64::try_from(address).expect("a host pointer fits one BPF address"),
    );
}

fn write_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + size_of::<u32>()]
        .copy_from_slice(&value.to_ne_bytes());
}

fn write_u64(buffer: &mut [u8], offset: usize, value: u64) {
    buffer[offset..offset + size_of::<u64>()]
        .copy_from_slice(&value.to_ne_bytes());
}

fn read_u32(buffer: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(
        buffer[offset..offset + size_of::<u32>()]
            .try_into()
            .expect("the buffer contains this u32"),
    )
}

#[test]
fn emitted_xdp_pass_canary_attaches_and_detaches_through_bpf_link() {
    const CHILD: &str = "POLYTIME_EBPF_XDP_ATTACH_CHILD";
    const NAME: &str =
        "emitted_xdp_pass_canary_attaches_and_detaches_through_bpf_link";
    if ::std::env::var_os(CHILD).is_none() {
        let output = Command::new("sudo")
            .args(["-n", "env"])
            .arg(format!("{CHILD}=1"))
            .arg(
                ::std::env::current_exe()
                    .expect("the XDP test executable has a path"),
            )
            .arg(NAME)
            .args(["--exact", "--nocapture"])
            .output()
            .expect("the privileged XDP attach test starts");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed; 0 failed"),
            "the privileged XDP attach test failed: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    let endpoint = TestLink::create();
    let ifindex = endpoint.ifindex();
    assert!(!link_details(&endpoint.name).contains("prog/xdp id"));
    let program = load_xdp(&xdp_pass_canary()).unwrap_or_else(|log| {
        panic!("the kernel rejected the XDP canary: {log}")
    });
    assert_eq!(
        run_xdp(&program),
        u32::try_from(XDP_PASS).expect("XDP_PASS is nonnegative")
    );
    let link = attach_xdp(&program, ifindex);
    assert_xdp_link(&link, ifindex);
    assert!(link_details(&endpoint.name).contains("prog/xdp id"));
    drop(link);
    assert!(!link_details(&endpoint.name).contains("prog/xdp id"));
    drop(program);
    endpoint.remove();
}
