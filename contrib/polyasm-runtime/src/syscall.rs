use core::ops::Range;

use polyasm::{Syscall, ValueType};

use crate::{
    error::{Error, ErrorKind, Result},
    value::Value,
};

/// The directionally restricted guest-memory view for a syscall.
#[derive(Debug)]
pub enum SyscallBuffer<'memory> {
    /// The host may read guest bytes for eDMA write or ePipe send.
    GuestRead(&'memory [u8]),
    /// The host may write guest bytes for eDMA read or ePipe receive.
    GuestWrite(&'memory mut [u8]),
}

impl SyscallBuffer<'_> {
    /// Returns the transfer-buffer length.
    #[inline]
    pub const fn len(&self) -> usize {
        match self {
            Self::GuestRead(memory) => memory.len(),
            Self::GuestWrite(memory) => memory.len(),
        }
    }

    /// Returns whether the transfer buffer is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A validated eDMA/ePipe request using guest-memory byte offsets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyscallRequest {
    /// `(endpoint, remote_offset, memory_offset, length) -> transferred`.
    Edma {
        endpoint: u64,
        memory: Range<usize>,
        operation: Syscall,
        remote_offset: u64,
    },
    /// `(pipe, memory_offset, length) -> transferred`.
    Epipe {
        memory: Range<usize>,
        operation: Syscall,
        pipe: u64,
    },
}

impl SyscallRequest {
    pub(crate) fn from_values(
        syscall: Syscall,
        args: &[Value],
        memory_len: usize,
        function: u32,
        pc: u32,
    ) -> Result<Self> {
        if args.len() != syscall.parameters().len()
            || args.iter().any(|value| value.ty() != ValueType::U64)
        {
            return Err(Error::new(ErrorKind::InvalidArgument, function, pc));
        }
        let value = |index: usize| args[index].as_u64(function, pc);
        let (offset, len) = syscall.memory_parameters();
        let memory = memory_range(
            value(offset)?,
            value(len)?,
            memory_len,
            function,
            pc,
        )?;
        match syscall {
            Syscall::EdmaRead | Syscall::EdmaWrite => Ok(Self::Edma {
                endpoint: value(0)?,
                memory,
                operation: syscall,
                remote_offset: value(1)?,
            }),
            Syscall::EpipeReceive | Syscall::EpipeSend => Ok(Self::Epipe {
                memory,
                operation: syscall,
                pipe: value(0)?,
            }),
        }
    }

    /// Returns the validated guest-memory range.
    #[inline]
    pub fn memory(&self) -> Range<usize> {
        match self {
            Self::Edma { memory, .. } | Self::Epipe { memory, .. } => {
                memory.clone()
            }
        }
    }

    /// Returns the requested transfer length.
    #[inline]
    pub fn len(&self) -> usize {
        let memory = self.memory();
        memory.end - memory.start
    }

    /// Returns whether the request transfers no bytes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the stable PolyASM syscall operation.
    #[inline]
    pub const fn operation(&self) -> Syscall {
        match self {
            Self::Edma { operation, .. } | Self::Epipe { operation, .. } => {
                *operation
            }
        }
    }
}

/// An eDMA/ePipe syscall provider.
pub trait Host {
    /// Executes one validated request without a dynamic import ABI.
    ///
    /// `memory` is exactly the range returned by `request.memory()`. Its
    /// variant enforces the transfer direction. The
    /// returned transferred-byte count must not exceed `request.len()`.
    fn syscall(
        &mut self,
        request: SyscallRequest,
        memory: SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> Result<u64>;
}

/// A syscall provider that rejects all host operations.
#[derive(Copy, Clone, Debug, Default)]
pub struct UnsupportedHost;

impl Host for UnsupportedHost {
    fn syscall(
        &mut self,
        _request: SyscallRequest,
        _memory: SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        Err(Error::new(ErrorKind::UnsupportedSyscall, function, pc))
    }
}

fn memory_range(
    offset: u64,
    len: u64,
    memory_len: usize,
    function: u32,
    pc: u32,
) -> Result<Range<usize>> {
    let start = usize::try_from(offset)
        .map_err(|_| Error::new(ErrorKind::InvalidArgument, function, pc))?;
    let len = usize::try_from(len)
        .map_err(|_| Error::new(ErrorKind::InvalidArgument, function, pc))?;
    let end = start
        .checked_add(len)
        .filter(|end| *end <= memory_len)
        .ok_or_else(|| {
            Error::new(ErrorKind::MemoryOutOfBounds, function, pc)
        })?;
    Ok(start..end)
}
