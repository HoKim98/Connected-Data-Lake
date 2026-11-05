//! Linux process transport. Everything after `clone` in the child is a raw
//! system call or stack-only arithmetic, so the fork leaves every other
//! thread's allocator lock behind and an emulator launch stays deadlock-free.

use ::alloc::{vec, vec::Vec};
use ::core::{ffi::c_char, ptr, time::Duration};

use ::wasm_direct_core::{
    error::{Error, ErrorKind},
    primitive::SignedPrimitive,
};

use crate::{Command, Output, Result, Status};

cfg_select! {
    target_arch = "aarch64" => {
        mod aarch64;
        use self::aarch64::{Number, call};
    }
    target_arch = "riscv64" => {
        mod riscv64;
        use self::riscv64::{Number, call};
    }
    target_arch = "x86_64" => {
        mod x86_64;
        use self::x86_64::{Number, call};
    }
}

/// The six word slots specified by the Linux system-call ABI.
struct Invocation {
    number: Number,
    arguments: [usize; 6],
}

/// An owned descriptor above standard input, output and error.
struct Descriptor(usize);

impl Descriptor {
    fn create() -> Result<Self> {
        // SAFETY: The name is NUL-terminated and MFD_CLOEXEC is a valid flag.
        let original = Self(decode(unsafe {
            call(Invocation {
                number: Number::MemfdCreate,
                arguments: [c"polytime-qemu".as_ptr().addr(), 1, 0, 0, 0, 0],
            })
        })?);
        // F_DUPFD_CLOEXEC keeps all owned descriptors above 2 even when the
        // caller entered with a closed standard stream.
        let descriptor = decode(unsafe {
            call(Invocation {
                number: Number::Fcntl,
                arguments: [original.0, 1030, 3, 0, 0, 0],
            })
        })?;
        Ok(Self(descriptor))
    }

    fn length(&self) -> Result<usize> {
        // SAFETY: This descriptor owns a seekable anonymous file.
        decode(unsafe {
            call(Invocation {
                number: Number::Lseek,
                arguments: [self.0, 0, 2, 0, 0, 0],
            })
        })
    }

    fn read(&self, limit: usize) -> Result<Vec<u8>> {
        let length = self.length()?.min(limit);
        let mut bytes = vec![0; length];
        let mut offset = 0;
        while offset < bytes.len() {
            // SAFETY: The output is writable for the supplied length and
            // pread's explicit offset leaves the child's cursor in place.
            let answer = unsafe {
                call(Invocation {
                    number: Number::Pread,
                    arguments: [
                        self.0,
                        bytes[offset..].as_mut_ptr().addr(),
                        bytes.len() - offset,
                        offset,
                        0,
                        0,
                    ],
                })
            };
            if answer == -4 {
                continue;
            }
            let read = decode(answer)?;
            if read == 0 {
                bytes.truncate(offset);
                break;
            }
            offset += read;
        }
        Ok(bytes)
    }

    fn write(&self, input: &[u8]) -> Result<()> {
        let mut offset = 0;
        while offset < input.len() {
            // SAFETY: The input remains readable until this write returns.
            let answer = unsafe {
                call(Invocation {
                    number: Number::Write,
                    arguments: [
                        self.0,
                        input[offset..].as_ptr().addr(),
                        input.len() - offset,
                        0,
                        0,
                        0,
                    ],
                })
            };
            if answer == -4 {
                continue;
            }
            let written = decode(answer)?;
            if written == 0 {
                return Err(Error::from_kind(ErrorKind::WriteZero));
            }
            offset += written;
        }
        // SAFETY: The descriptor is a seekable file and zero is a valid offset.
        decode(unsafe {
            call(Invocation {
                number: Number::Lseek,
                arguments: [self.0, 0, 0, 0, 0, 0],
            })
        })?;
        Ok(())
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: This value exclusively owns the descriptor. Linux closes it
        // even when interrupted, so one call closes it; a retry would close
        // another thread's new fd.
        unsafe {
            call(Invocation {
                number: Number::Close,
                arguments: [self.0, 0, 0, 0, 0, 0],
            });
        }
    }
}

/// The child is always reaped, including an error while checking its deadline.
struct Child {
    process: usize,
    reaped: bool,
}

impl Child {
    fn stop(&self) {
        if self.reaped {
            return;
        }
        // SAFETY: The child enters its own process group before executing.
        // Kill the individual pid too, for a child still short of setpgid.
        unsafe {
            call(Invocation {
                number: Number::Kill,
                arguments: [self.process.wrapping_neg(), 9, 0, 0, 0, 0],
            });
            call(Invocation {
                number: Number::Kill,
                arguments: [self.process, 9, 0, 0, 0, 0],
            });
        }
    }

    fn exited(&self) -> Result<bool> {
        let mut information = SignalInformation([0; 16]);
        loop {
            // SAFETY: P_PID selects this child and the 128-byte, eight-byte
            // aligned siginfo buffer is the Linux ABI layout. WNOWAIT keeps
            // the child allocated, so its process-group identifier stays its
            // own until every remaining group member stops.
            let answer = unsafe {
                call(Invocation {
                    number: Number::WaitId,
                    arguments: [
                        1,
                        self.process,
                        ptr::from_mut(&mut information).addr(),
                        4 | 1 | 0x0100_0000,
                        0,
                        0,
                    ],
                })
            };
            if answer == -4 {
                continue;
            }
            decode(answer)?;
            return Ok(information.0[2] != 0);
        }
    }

    fn wait(&mut self) -> Result<Status> {
        let mut status = 0i32;
        loop {
            // SAFETY: status is an aligned writable wait status. The requested
            // process was created by this parent, and no rusage is requested.
            let answer = unsafe {
                call(Invocation {
                    number: Number::Wait,
                    arguments: [
                        self.process,
                        ptr::from_mut(&mut status).addr(),
                        0,
                        0,
                        0,
                        0,
                    ],
                })
            };
            if answer == -4 {
                continue;
            }
            decode(answer)?;
            self.reaped = true;
            let signal = u8::try_from(status & 0x7f)
                .map_err(|_| Error::from_kind(ErrorKind::InvalidData))?;
            return Ok(if signal == 0 {
                Status::Exited(
                    u8::try_from((status >> 8) & 0xff).map_err(|_| {
                        Error::from_kind(ErrorKind::InvalidData)
                    })?,
                )
            } else {
                Status::Signaled(signal)
            });
        }
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.stop();
        if !self.reaped {
            let _ = self.wait();
        }
    }
}

/// Linux's fixed-size 64-bit `siginfo_t`, used only to observe `si_pid`.
#[repr(C)]
struct SignalInformation([usize; 16]);

/// Linux's 64-bit monotonic clock layout on all three supported hosts.
#[repr(C)]
struct Timespec {
    seconds: i64,
    nanoseconds: i64,
}

fn now() -> Result<Duration> {
    let mut time = Timespec {
        seconds: 0,
        nanoseconds: 0,
    };
    // SAFETY: CLOCK_MONOTONIC writes one aligned kernel timespec.
    decode(unsafe {
        call(Invocation {
            number: Number::Clock,
            arguments: [1, ptr::from_mut(&mut time).addr(), 0, 0, 0, 0],
        })
    })?;
    Ok(Duration::new(
        u64::try_from(time.seconds)
            .map_err(|_| Error::from_kind(ErrorKind::InvalidData))?,
        u32::try_from(time.nanoseconds)
            .map_err(|_| Error::from_kind(ErrorKind::InvalidData))?,
    ))
}

fn decode(answer: isize) -> Result<usize> {
    if !(-4095..0).contains(&answer) {
        return Ok(answer.to_unsigned());
    }
    Err(Error::from_kind(match answer {
        -1 | -13 => ErrorKind::PermissionDenied,
        -2 => ErrorKind::NotFound,
        -7 => ErrorKind::ArgumentListTooLong,
        -8 => ErrorKind::InvalidData,
        -11 => ErrorKind::WouldBlock,
        -12 => ErrorKind::OutOfMemory,
        -22 => ErrorKind::InvalidInput,
        -24 => ErrorKind::ResourceBusy,
        -26 => ErrorKind::ExecutableFileBusy,
        -27 => ErrorKind::FileTooLarge,
        -28 => ErrorKind::StorageFull,
        _ => ErrorKind::Other,
    }))
}

/// Everything the forked child uses was allocated by the parent.
struct Launch<'a> {
    command: &'a Command,
    arguments: &'a [*const c_char],
    environment: &'a [*const c_char],
    stdin: usize,
    stdout: usize,
    stderr: usize,
    failure: usize,
}

fn launch(request: Launch<'_>) -> ! {
    // SAFETY: All buffers remain alive in this process's forked address space;
    // only raw system calls run before exec, with no allocator or locks.
    unsafe {
        let grouped = call(Invocation {
            number: Number::SetGroup,
            arguments: [0; 6],
        });
        if grouped < 0 {
            failed(Failed {
                descriptor: request.failure,
                answer: grouped,
            });
        }
        for (destination, source) in
            [request.stdin, request.stdout, request.stderr]
                .into_iter()
                .enumerate()
        {
            let duplicated = call(Invocation {
                number: Number::Dup,
                arguments: [source, destination, 0, 0, 0, 0],
            });
            if duplicated < 0 {
                failed(Failed {
                    descriptor: request.failure,
                    answer: duplicated,
                });
            }
        }
        let answer = call(Invocation {
            number: Number::Exec,
            arguments: [
                request.command.executable.as_ptr().addr(),
                request.arguments.as_ptr().addr(),
                request.environment.as_ptr().addr(),
                0,
                0,
                0,
            ],
        });
        failed(Failed {
            descriptor: request.failure,
            answer,
        });
    }
}

struct Failed {
    descriptor: usize,
    answer: isize,
}

fn failed(failure: Failed) -> ! {
    let bytes = failure.answer.to_le_bytes();
    let mut offset = 0;
    // SAFETY: The eight-byte errno record is readable and the descriptor is
    // owned by the launch. No Rust destructors run in the forked child.
    unsafe {
        while offset < bytes.len() {
            let written = call(Invocation {
                number: Number::Write,
                arguments: [
                    failure.descriptor,
                    bytes[offset..].as_ptr().addr(),
                    bytes.len() - offset,
                    0,
                    0,
                    0,
                ],
            });
            if written == -4 {
                continue;
            }
            if written <= 0 {
                break;
            }
            offset += written.to_unsigned();
        }
        loop {
            call(Invocation {
                number: Number::Exit,
                arguments: [127, 0, 0, 0, 0, 0],
            });
        }
    }
}

pub(crate) fn run(command: &Command) -> Result<Output> {
    if command.executable.to_bytes().first() != Some(&b'/')
        || command.limits.timeout.is_zero()
        || command.limits.output_bytes == 0
        || command.environment.iter().any(|entry| {
            !entry.to_bytes().contains(&b'=')
                || entry.to_bytes().first() == Some(&b'=')
        })
    {
        return Err(Error::from_kind(ErrorKind::InvalidInput));
    }
    ::wasm_direct_core::tracing::debug!(
        executable = ?command.executable,
        "launching guest process"
    );
    let started = now()?;
    let stdin = Descriptor::create()?;
    stdin.write(&command.input)?;
    let stdout = Descriptor::create()?;
    let stderr = Descriptor::create()?;
    let failure = Descriptor::create()?;
    let mut arguments = Vec::with_capacity(command.arguments.len() + 2);
    arguments.push(command.executable.as_ptr());
    arguments
        .extend(command.arguments.iter().map(|argument| argument.as_ptr()));
    arguments.push(ptr::null());
    let mut environment: Vec<_> = command
        .environment
        .iter()
        .map(|entry| entry.as_ptr())
        .collect();
    environment.push(ptr::null());

    // SAFETY: A zero child stack with SIGCHLD alone has fork semantics: the
    // address space and stack are copied. Child code uses no allocator, TLS
    // mutation, Rust destruction or process-global lock before exec/exit.
    let process = decode(unsafe {
        call(Invocation {
            number: Number::Clone,
            arguments: [17, 0, 0, 0, 0, 0],
        })
    })?;
    if process == 0 {
        launch(Launch {
            command,
            arguments: &arguments,
            environment: &environment,
            stdin: stdin.0,
            stdout: stdout.0,
            stderr: stderr.0,
            failure: failure.0,
        });
    }
    let mut child = Child {
        process,
        reaped: false,
    };
    let status = loop {
        let exceeded = stdout.length()? > command.limits.output_bytes
            || stderr.length()? > command.limits.output_bytes;
        if exceeded {
            child.stop();
            child.wait()?;
            break Status::OutputLimit;
        }
        if child.exited()? {
            child.stop();
            break child.wait()?;
        }
        if now()?.saturating_sub(started) >= command.limits.timeout {
            child.stop();
            child.wait()?;
            break Status::TimedOut;
        }
        let delay = Timespec {
            seconds: 0,
            nanoseconds: 1_000_000,
        };
        // SAFETY: delay is a valid one-millisecond relative timespec. An
        // interrupted sleep merely brings the next deadline check forward.
        unsafe {
            call(Invocation {
                number: Number::Sleep,
                arguments: [ptr::from_ref(&delay).addr(), 0, 0, 0, 0, 0],
            });
        }
    };
    let error = failure.read(size_of::<isize>())?;
    if !error.is_empty() {
        let bytes = error
            .try_into()
            .map_err(|_| Error::from_kind(ErrorKind::InvalidData))?;
        decode(isize::from_le_bytes(bytes))?;
        return Err(Error::from_kind(ErrorKind::InvalidData));
    }
    let status = if stdout.length()? > command.limits.output_bytes
        || stderr.length()? > command.limits.output_bytes
    {
        Status::OutputLimit
    } else {
        status
    };
    ::wasm_direct_core::tracing::debug!(?status, "guest process reaped");
    Ok(Output {
        status,
        stdout: stdout.read(command.limits.output_bytes)?,
        stderr: stderr.read(command.limits.output_bytes)?,
    })
}
