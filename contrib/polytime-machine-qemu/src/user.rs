use ::alloc::{ffi::CString, vec::Vec};
use ::core::ffi::CStr;

use crate::{Architecture, Command, Limits};

/// A Linux executable entered through instruction and syscall emulation.
#[derive(Clone, Debug)]
pub struct User<'a> {
    pub architecture: Architecture,
    /// An absolute path override, for a custom QEMU installation.
    pub executable: Option<&'a CStr>,
    pub image: &'a CStr,
    pub arguments: &'a [&'a CStr],
    pub environment: &'a [&'a CStr],
    pub input: &'a [u8],
    /// Dynamic loader and library root (`qemu-ARCH -L`).
    pub sysroot: Option<&'a CStr>,
    pub cpu: Option<&'a CStr>,
    pub limits: Limits,
}

impl User<'_> {
    /// Builds a command whose guest arguments retain their byte boundaries.
    #[inline]
    pub fn command(&self) -> Command {
        let mut arguments = Vec::new();
        if let Some(sysroot) = self.sysroot {
            arguments.extend([CString::from(c"-L"), sysroot.into()]);
        }
        if let Some(cpu) = self.cpu {
            arguments.extend([CString::from(c"-cpu"), cpu.into()]);
        }
        arguments.push(CString::from(c"--"));
        arguments.push(self.image.into());
        arguments.extend(
            self.arguments
                .iter()
                .map(|argument| CString::from(*argument)),
        );
        Command {
            executable: self
                .executable
                .unwrap_or(self.architecture.user_executable())
                .into(),
            arguments,
            environment: self
                .environment
                .iter()
                .map(|entry| CString::from(*entry))
                .collect(),
            input: self.input.into(),
            limits: self.limits,
        }
    }
}
