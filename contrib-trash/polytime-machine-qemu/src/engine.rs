use crate::{Command, Output, Result, System, User};

/// Moves a process request across a host boundary.
///
/// QEMU stays apart from the Linux system-call implementation. A different
/// host provides this small boundary and keeps user-mode and system-mode
/// command construction as they are.
pub trait Transport {
    /// Executes one completely constructed process request.
    fn execute(&self, command: &Command) -> Result<Output>;
}

/// Runs a typed request with a particular virtual-machine implementation.
///
/// This trait stands apart from host processes and from QEMU. A native
/// Polytime VM takes its own bytecode request and implements `Engine`
/// directly, and the QEMU implementation below stays a process-backed engine
/// over [`Transport`].
pub trait Engine<Request: ?Sized> {
    type Output;

    fn run(&self, request: &Request) -> Result<Self::Output>;
}

/// Raw Linux process transport used by the built-in launcher.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxTransport;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    ),
))]
impl Transport for LinuxTransport {
    #[inline]
    fn execute(&self, command: &Command) -> Result<Output> {
        crate::sys::linux::run(command)
    }
}

/// QEMU execution over an explicitly selected host transport.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Qemu<T> {
    transport: T,
}

impl<T> Qemu<T> {
    #[inline]
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }

    #[inline]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    #[inline]
    pub fn into_transport(self) -> T {
        self.transport
    }
}

impl<T: Transport> Engine<User<'_>> for Qemu<T> {
    type Output = Output;

    #[inline]
    fn run(&self, request: &User<'_>) -> Result<Self::Output> {
        self.transport.execute(&request.command())
    }
}

impl<T: Transport> Engine<System<'_>> for Qemu<T> {
    type Output = Output;

    #[inline]
    fn run(&self, request: &System<'_>) -> Result<Self::Output> {
        self.transport.execute(&request.command()?)
    }
}
