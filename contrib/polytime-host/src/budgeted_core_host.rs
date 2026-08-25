//! Request-local byte admission for the production core host ABI.

use polytime_runtime::{
    Host, PortableGuestMemory, PortableHost, SyscallBuffer, SyscallRequest,
    polyasm::{
        Syscall,
        polyasm_format::syscall::{self, Id},
    },
};
use wasm_direct_core::{error::bail, result::Result as CoreResult};

use crate::{CoreAbi, CorePortableHost, UnavailableCoreAbi};

/// A core host provider with fail-closed request-local I/O byte limits.
///
/// Numeric I/O calls consume their complete requested length before the core
/// operation begins. Short transfers and failed operations are intentionally
/// not refunded. Unbounded ePipe work execution and creation calls are not
/// supported. Cloning retains the configured limits and starts with fresh usage
/// counters. Work finalization moves no bytes, so it passes through to the
/// wrapped provider unbudgeted: a lease that provider still holds is revoked
/// before the fixed guest memory owning it is deallocated.
#[derive(Debug)]
pub struct BudgetedCorePortableHost<A = UnavailableCoreAbi> {
    inner: BudgetedPortableHost<CorePortableHost<A>>,
}

impl BudgetedCorePortableHost<UnavailableCoreAbi> {
    /// Builds a fail-closed core host with nonzero request-local byte limits.
    pub fn new(
        max_input_bytes: u64,
        max_output_bytes: u64,
    ) -> CoreResult<Self> {
        let limits = IoByteLimits::try_new(max_input_bytes, max_output_bytes)?;
        Ok(Self {
            inner: BudgetedPortableHost::new(CorePortableHost::new()?, limits),
        })
    }
}

impl<A> BudgetedCorePortableHost<A> {
    /// Builds a budgeted gateway around an explicit core ABI provider.
    pub fn with_abi(
        abi: A,
        max_input_bytes: u64,
        max_output_bytes: u64,
    ) -> CoreResult<Self> {
        let limits = IoByteLimits::try_new(max_input_bytes, max_output_bytes)?;
        Ok(Self {
            inner: BudgetedPortableHost::new(
                CorePortableHost::with_abi(abi)?,
                limits,
            ),
        })
    }

    /// Charges input bytes already buffered before guest execution.
    ///
    /// The charge is retained even when later guest execution fails.
    pub fn charge_buffered_input(&mut self, bytes: u64) -> CoreResult<()> {
        match self.inner.charge(bytes, 0) {
            Ok(()) => Ok(()),
            Err(ChargeError::LimitExceeded) => bail!(
                InvalidInput,
                "PolyASM request input exceeds its configured byte limit"
            ),
            Err(ChargeError::Overflow) => bail!(
                InvalidData,
                "PolyASM request input byte accounting overflowed"
            ),
        }
    }

    /// Returns input bytes conservatively charged to the current request.
    #[inline]
    pub const fn input_bytes_used(&self) -> u64 {
        self.inner.budget.input_used
    }

    /// Returns the configured maximum input bytes for one request.
    #[inline]
    pub const fn max_input_bytes(&self) -> u64 {
        self.inner.budget.limits.max_input
    }

    /// Returns the configured maximum output bytes for one request.
    #[inline]
    pub const fn max_output_bytes(&self) -> u64 {
        self.inner.budget.limits.max_output
    }

    /// Returns output bytes conservatively charged to the current request.
    #[inline]
    pub const fn output_bytes_used(&self) -> u64 {
        self.inner.budget.output_used
    }

    /// Validates new limits and atomically starts a fresh request budget.
    ///
    /// Invalid limits leave both the current limits and usage unchanged.
    pub fn try_reset_request(
        &mut self,
        max_input_bytes: u64,
        max_output_bytes: u64,
    ) -> CoreResult<()> {
        let limits = IoByteLimits::try_new(max_input_bytes, max_output_bytes)?;
        self.inner.reset(limits);
        Ok(())
    }
}

impl<A> Clone for BudgetedCorePortableHost<A>
where
    A: Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<A> PortableHost for BudgetedCorePortableHost<A>
where
    A: CoreAbi,
{
    #[inline]
    fn supports(&self, id: Id) -> bool {
        self.inner.supports(id)
    }

    #[inline]
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polytime_runtime::Result<u64> {
        self.inner.call(id, args, memory, function, pc)
    }
}

impl<A> Host for BudgetedCorePortableHost<A>
where
    A: CoreAbi,
{
    #[inline]
    fn finalize_work(
        &mut self,
        cancelled: bool,
    ) -> ::polytime_runtime::Result<()> {
        Host::finalize_work(&mut self.inner, cancelled)
    }

    #[inline]
    fn syscall(
        &mut self,
        request: SyscallRequest,
        memory: SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> ::polytime_runtime::Result<u64> {
        Host::syscall(&mut self.inner, request, memory, function, pc)
    }

    portable_host_override!();
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct IoByteLimits {
    max_input: u64,
    max_output: u64,
}

impl IoByteLimits {
    fn try_new(max_input: u64, max_output: u64) -> CoreResult<Self> {
        if max_input == 0 {
            bail!(
                InvalidInput,
                "PolyASM request input byte limit must be nonzero"
            )
        }
        if max_output == 0 {
            bail!(
                InvalidInput,
                "PolyASM request output byte limit must be nonzero"
            )
        }
        Ok(Self {
            max_input,
            max_output,
        })
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ChargeError {
    LimitExceeded,
    Overflow,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct RequestBudget {
    input_used: u64,
    limits: IoByteLimits,
    output_used: u64,
}

impl RequestBudget {
    #[inline]
    const fn new(limits: IoByteLimits) -> Self {
        Self {
            input_used: 0,
            limits,
            output_used: 0,
        }
    }

    fn charge(
        &mut self,
        input: u64,
        output: u64,
    ) -> ::core::result::Result<(), ChargeError> {
        let input_used =
            Self::next(self.input_used, input, self.limits.max_input)?;
        let output_used =
            Self::next(self.output_used, output, self.limits.max_output)?;
        self.input_used = input_used;
        self.output_used = output_used;
        Ok(())
    }

    #[inline]
    fn next(
        used: u64,
        requested: u64,
        limit: u64,
    ) -> ::core::result::Result<u64, ChargeError> {
        let next = used.checked_add(requested).ok_or(ChargeError::Overflow)?;
        if next > limit {
            return Err(ChargeError::LimitExceeded);
        }
        Ok(next)
    }
}

#[derive(Debug)]
struct BudgetedPortableHost<H> {
    budget: RequestBudget,
    host: H,
}

impl<H> BudgetedPortableHost<H> {
    #[inline]
    const fn new(host: H, limits: IoByteLimits) -> Self {
        Self {
            budget: RequestBudget::new(limits),
            host,
        }
    }

    #[inline]
    fn charge(
        &mut self,
        input: u64,
        output: u64,
    ) -> ::core::result::Result<(), ChargeError> {
        self.budget.charge(input, output)
    }

    fn charge_execution(
        &mut self,
        input: u64,
        output: u64,
        function: u32,
        pc: u32,
    ) -> ::polytime_runtime::Result<()> {
        self.charge(input, output)
            .map_err(|error| charge_failure(error, function, pc))
    }

    #[inline]
    fn reset(&mut self, limits: IoByteLimits) {
        self.budget = RequestBudget::new(limits);
    }
}

impl<H> Clone for BudgetedPortableHost<H>
where
    H: Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self::new(self.host.clone(), self.budget.limits)
    }
}

impl<H> PortableHost for BudgetedPortableHost<H>
where
    H: PortableHost,
{
    #[inline]
    fn supports(&self, id: Id) -> bool {
        match core_call_budget(id) {
            Some(CoreCallBudget::Rejected) | None => false,
            Some(_) => self.host.supports(id),
        }
    }

    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> ::polytime_runtime::Result<u64> {
        let (input, output) = requested_bytes(id, args, function, pc)?;
        self.charge_execution(input, output, function, pc)?;
        self.host.call(id, args, memory, function, pc)
    }
}

impl<H> Host for BudgetedPortableHost<H>
where
    H: Host,
{
    #[inline]
    fn finalize_work(
        &mut self,
        cancelled: bool,
    ) -> ::polytime_runtime::Result<()> {
        self.host.finalize_work(cancelled)
    }

    fn syscall(
        &mut self,
        request: SyscallRequest,
        memory: SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> ::polytime_runtime::Result<u64> {
        let (input, output, maximum) =
            requested_transport_bytes(&request, &memory, function, pc)?;
        self.charge_execution(input, output, function, pc)?;
        let transferred = self.host.syscall(request, memory, function, pc)?;
        if transferred > maximum {
            return Err(failure(
                ::polytime_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        }
        Ok(transferred)
    }
}

fn requested_bytes(
    id: Id,
    args: &[u64],
    function: u32,
    pc: u32,
) -> ::polytime_runtime::Result<(u64, u64)> {
    let budget = core_call_budget(id).ok_or_else(|| {
        failure(
            ::polytime_runtime::ErrorKind::UnsupportedSyscall,
            function,
            pc,
        )
    })?;
    if budget == CoreCallBudget::Rejected {
        return Err(failure(
            ::polytime_runtime::ErrorKind::UnsupportedSyscall,
            function,
            pc,
        ));
    }
    let descriptor = syscall::by_id(id as u8).ok_or_else(|| {
        failure(
            ::polytime_runtime::ErrorKind::UnsupportedSyscall,
            function,
            pc,
        )
    })?;
    if args.len() != descriptor.params().len() {
        return Err(failure(
            ::polytime_runtime::ErrorKind::InvalidArgument,
            function,
            pc,
        ));
    }
    let count = |index| {
        args.get(index).copied().ok_or_else(|| {
            failure(::polytime_runtime::ErrorKind::InvalidArgument, function, pc)
        })
    };
    match budget {
        CoreCallBudget::Fixed => Ok((0, 0)),
        CoreCallBudget::Input(index) => Ok((count(index)?, 0)),
        CoreCallBudget::Output(index) => Ok((0, count(index)?)),
        CoreCallBudget::InputOutput(index) => {
            let count = count(index)?;
            Ok((count, count))
        }
        CoreCallBudget::Rejected => Err(failure(
            ::polytime_runtime::ErrorKind::UnsupportedSyscall,
            function,
            pc,
        )),
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CoreCallBudget {
    Fixed,
    Input(usize),
    Output(usize),
    InputOutput(usize),
    Rejected,
}

/// Classifies every numeric ID without allowing a new ABI to inherit a free
/// request budget accidentally.
#[inline]
const fn core_call_budget(id: Id) -> Option<CoreCallBudget> {
    match id {
        Id::EdmaRead
        | Id::EdmaWrite
        | Id::EpipeReceive
        | Id::EpipeSend
        | Id::EpipeHostSubmit => None,
        Id::RuntimeAbort
        | Id::RuntimeWake
        | Id::RuntimeCurrentWake
        | Id::RuntimeCurrentId
        | Id::PipeClose
        | Id::PipeGetMaxPipeSize
        | Id::PipeGetPipeSize
        | Id::SocketAcceptMultishotRaw
        | Id::SocketBindTcpRaw
        | Id::SocketConnectTcpRaw
        | Id::SocketListen
        | Id::FilesystemFsync
        | Id::ClockWallClockNowRaw => Some(CoreCallBudget::Fixed),
        Id::PipePreadRaw => Some(CoreCallBudget::Input(4)),
        Id::PipePwriteRaw => Some(CoreCallBudget::Output(4)),
        Id::PipeCopyPiped => Some(CoreCallBudget::InputOutput(5)),
        Id::PipeReadRaw | Id::SocketRecvRaw => Some(CoreCallBudget::Input(3)),
        Id::PipeWriteRaw | Id::SocketSendRaw => Some(CoreCallBudget::Output(3)),
        Id::FilesystemOpenFileRaw
        | Id::FilesystemOpenFileWithStatxRaw
        | Id::FilesystemStatxRaw
        | Id::FilesystemMkdirRaw
        | Id::FilesystemUnlinkRaw
        | Id::FilesystemRmdirRaw
        | Id::FilesystemStreamListdirRaw => Some(CoreCallBudget::Output(2)),
        Id::ClockFillRandomRaw => Some(CoreCallBudget::Input(2)),
        // Both raw ePipe entries carry the guest-authored command at the
        // same argument index, so they charge it the way every other
        // guest-authored payload is charged. `epipe_run_host` takes
        // `[ret, command, command_len]` and `epipe_spawn` takes
        // `[ret, command, command_len, bufs, bufs_len, graph, cq, sq]`.
        Id::EpipeRunHostRaw | Id::EpipeSpawnRaw => {
            Some(CoreCallBudget::Input(2))
        }
    }
}

fn requested_transport_bytes(
    request: &SyscallRequest,
    memory: &SyscallBuffer<'_>,
    function: u32,
    pc: u32,
) -> ::polytime_runtime::Result<(u64, u64, u64)> {
    let operation = request.operation();
    let valid_request = matches!(
        (request, operation),
        (
            SyscallRequest::Edma { .. },
            Syscall::EdmaRead | Syscall::EdmaWrite
        ) | (
            SyscallRequest::Epipe { .. },
            Syscall::EpipeReceive | Syscall::EpipeSend
        )
    );
    let range = request.memory();
    let Some(len) = range.end.checked_sub(range.start) else {
        return Err(failure(
            ::polytime_runtime::ErrorKind::InvalidArgument,
            function,
            pc,
        ));
    };
    let valid_direction = matches!(
        (operation, memory),
        (
            Syscall::EdmaRead | Syscall::EpipeReceive,
            SyscallBuffer::GuestWrite(_)
        ) | (
            Syscall::EdmaWrite | Syscall::EpipeSend,
            SyscallBuffer::GuestRead(_)
        )
    );
    if !valid_request || !valid_direction || memory.len() != len {
        return Err(failure(
            ::polytime_runtime::ErrorKind::InvalidArgument,
            function,
            pc,
        ));
    }
    let bytes = u64::try_from(len).map_err(|_| {
        failure(::polytime_runtime::ErrorKind::NumericOverflow, function, pc)
    })?;
    Ok(match operation {
        Syscall::EdmaRead | Syscall::EpipeReceive => (bytes, 0, bytes),
        Syscall::EdmaWrite | Syscall::EpipeSend => (0, bytes, bytes),
    })
}

#[inline]
fn charge_failure(
    error: ChargeError,
    function: u32,
    pc: u32,
) -> ::polytime_runtime::Error {
    let kind = match error {
        ChargeError::LimitExceeded => {
            ::polytime_runtime::ErrorKind::InvalidArgument
        }
        ChargeError::Overflow => ::polytime_runtime::ErrorKind::NumericOverflow,
    };
    failure(kind, function, pc)
}

#[inline]
fn failure(
    kind: ::polytime_runtime::ErrorKind,
    function: u32,
    pc: u32,
) -> ::polytime_runtime::Error {
    ::polytime_runtime::Error::new(kind, function, pc)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use polytime_runtime::WorkHost;
    use std::vec;
    use wasm_direct_core::error::ErrorKind as CoreErrorKind;

    use super::*;

    #[derive(Clone, Debug)]
    struct RecordingHost {
        calls: u64,
        cancellations: u64,
        fail: bool,
        finalizations: u64,
        host_calls: u64,
        result: u64,
    }

    impl Default for RecordingHost {
        fn default() -> Self {
            Self {
                calls: 0,
                cancellations: 0,
                fail: false,
                finalizations: 0,
                host_calls: 0,
                result: 1,
            }
        }
    }

    impl PortableHost for RecordingHost {
        fn supports(&self, _id: Id) -> bool {
            true
        }

        fn call(
            &mut self,
            _id: Id,
            _args: &[u64],
            _memory: &mut dyn PortableGuestMemory,
            function: u32,
            pc: u32,
        ) -> ::polytime_runtime::Result<u64> {
            self.calls += 1;
            if self.fail {
                Err(failure(::polytime_runtime::ErrorKind::Trap, function, pc))
            } else {
                Ok(self.result)
            }
        }
    }

    impl CoreAbi for RecordingHost {
        #[inline]
        fn call(
            &mut self,
            id: Id,
            args: &[u64],
            memory: &mut dyn PortableGuestMemory,
            function: u32,
            pc: u32,
        ) -> ::polytime_runtime::Result<u64> {
            PortableHost::call(self, id, args, memory, function, pc)
        }

        fn finalize_work(
            &mut self,
            cancelled: bool,
        ) -> ::polytime_runtime::Result<()> {
            self.finalizations += 1;
            self.cancellations += u64::from(cancelled);
            if self.fail {
                Err(failure(::polytime_runtime::ErrorKind::Trap, 0, 0))
            } else {
                Ok(())
            }
        }

        #[inline]
        fn supports(&self, id: Id) -> bool {
            PortableHost::supports(self, id)
        }
    }

    impl Host for RecordingHost {
        #[inline]
        fn finalize_work(
            &mut self,
            cancelled: bool,
        ) -> ::polytime_runtime::Result<()> {
            CoreAbi::finalize_work(self, cancelled)
        }

        fn syscall(
            &mut self,
            _request: SyscallRequest,
            _memory: SyscallBuffer<'_>,
            function: u32,
            pc: u32,
        ) -> ::polytime_runtime::Result<u64> {
            self.host_calls += 1;
            if self.fail {
                Err(failure(::polytime_runtime::ErrorKind::Trap, function, pc))
            } else {
                Ok(self.result)
            }
        }
    }

    #[test]
    fn core_inventory_and_budget_classification_are_exactly_equal() {
        const EXPECTED: &[(Id, CoreCallBudget)] = &[
            (Id::RuntimeAbort, CoreCallBudget::Fixed),
            (Id::RuntimeWake, CoreCallBudget::Fixed),
            (Id::RuntimeCurrentWake, CoreCallBudget::Fixed),
            (Id::RuntimeCurrentId, CoreCallBudget::Fixed),
            (Id::PipePreadRaw, CoreCallBudget::Input(4)),
            (Id::PipePwriteRaw, CoreCallBudget::Output(4)),
            (Id::PipeCopyPiped, CoreCallBudget::InputOutput(5)),
            (Id::PipeClose, CoreCallBudget::Fixed),
            (Id::PipeGetMaxPipeSize, CoreCallBudget::Fixed),
            (Id::PipeGetPipeSize, CoreCallBudget::Fixed),
            (Id::PipeReadRaw, CoreCallBudget::Input(3)),
            (Id::PipeWriteRaw, CoreCallBudget::Output(3)),
            (Id::SocketRecvRaw, CoreCallBudget::Input(3)),
            (Id::SocketSendRaw, CoreCallBudget::Output(3)),
            (Id::SocketAcceptMultishotRaw, CoreCallBudget::Fixed),
            (Id::SocketBindTcpRaw, CoreCallBudget::Fixed),
            (Id::SocketConnectTcpRaw, CoreCallBudget::Fixed),
            (Id::SocketListen, CoreCallBudget::Fixed),
            (Id::FilesystemOpenFileRaw, CoreCallBudget::Output(2)),
            (
                Id::FilesystemOpenFileWithStatxRaw,
                CoreCallBudget::Output(2),
            ),
            (Id::FilesystemStatxRaw, CoreCallBudget::Output(2)),
            (Id::FilesystemMkdirRaw, CoreCallBudget::Output(2)),
            (Id::FilesystemUnlinkRaw, CoreCallBudget::Output(2)),
            (Id::FilesystemFsync, CoreCallBudget::Fixed),
            (Id::FilesystemRmdirRaw, CoreCallBudget::Output(2)),
            (Id::FilesystemStreamListdirRaw, CoreCallBudget::Output(2)),
            (Id::ClockWallClockNowRaw, CoreCallBudget::Fixed),
            (Id::ClockFillRandomRaw, CoreCallBudget::Input(2)),
            (Id::EpipeRunHostRaw, CoreCallBudget::Input(2)),
            (Id::EpipeSpawnRaw, CoreCallBudget::Input(2)),
        ];

        let inner =
            CorePortableHost::with_abi(RecordingHost::default()).unwrap();
        let budgeted =
            BudgetedCorePortableHost::with_abi(RecordingHost::default(), 1, 1)
                .unwrap();
        assert_eq!(EXPECTED.len(), 30);
        for (index, (id, budget)) in EXPECTED.iter().copied().enumerate() {
            assert!(
                EXPECTED[..index]
                    .iter()
                    .all(|(previous, _)| *previous != id)
            );
            assert_eq!(core_call_budget(id), Some(budget));
            assert!(inner.supports(id));
            assert_eq!(
                budgeted.supports(id),
                budget != CoreCallBudget::Rejected
            );
        }
        for descriptor in syscall::DESCRIPTORS {
            let expected = EXPECTED
                .iter()
                .find(|(id, _)| *id == descriptor.id())
                .map(|(_, budget)| *budget);
            assert_eq!(inner.supports(descriptor.id()), expected.is_some());
            assert_eq!(core_call_budget(descriptor.id()), expected);
        }
    }

    #[test]
    fn every_variable_length_core_id_charges_its_authoritative_count() {
        let cases: &[(Id, &[u64], u64, u64)] = &[
            (Id::SocketRecvRaw, &[0, 1, 2, 7, 0], 7, 0),
            (Id::PipePreadRaw, &[0, 1, 2, 3, 7, 0], 7, 0),
            (Id::PipeReadRaw, &[0, 1, 2, 7, 0], 7, 0),
            (Id::SocketSendRaw, &[0, 1, 2, 7, 0], 0, 7),
            (Id::PipePwriteRaw, &[0, 1, 2, 3, 7, 0], 0, 7),
            (Id::PipeWriteRaw, &[0, 1, 2, 7, 0], 0, 7),
            (Id::PipeCopyPiped, &[0, 1, 2, 3, 4, 7], 7, 7),
            (Id::FilesystemOpenFileRaw, &[0, 1, 7, 0], 0, 7),
            (Id::FilesystemOpenFileWithStatxRaw, &[0, 1, 7, 0], 0, 7),
            (Id::FilesystemStatxRaw, &[0, 1, 7], 0, 7),
            (Id::FilesystemMkdirRaw, &[0, 1, 7, 0, 0], 0, 7),
            (Id::FilesystemUnlinkRaw, &[0, 1, 7], 0, 7),
            (Id::FilesystemRmdirRaw, &[0, 1, 7], 0, 7),
            (Id::FilesystemStreamListdirRaw, &[0, 1, 7], 0, 7),
            (Id::ClockFillRandomRaw, &[0, 1, 7], 7, 0),
        ];
        let limits = IoByteLimits::try_new(7, 7).unwrap();
        let mut memory = TestMemory([0; 8]);

        for (id, args, input, output) in cases {
            let mut host =
                BudgetedPortableHost::new(RecordingHost::default(), limits);
            assert_eq!(host.call(*id, args, &mut memory, 2, 3).unwrap(), 1);
            assert_eq!(host.budget.input_used, *input);
            assert_eq!(host.budget.output_used, *output);
            assert_eq!(host.host.calls, 1);
        }
    }

    #[test]
    fn fixed_core_ids_validate_arity_without_consuming_budget() {
        const IDS: &[Id] = &[
            Id::RuntimeAbort,
            Id::RuntimeWake,
            Id::RuntimeCurrentWake,
            Id::RuntimeCurrentId,
            Id::PipeClose,
            Id::PipeGetMaxPipeSize,
            Id::PipeGetPipeSize,
            Id::SocketAcceptMultishotRaw,
            Id::SocketBindTcpRaw,
            Id::SocketConnectTcpRaw,
            Id::SocketListen,
            Id::FilesystemFsync,
            Id::ClockWallClockNowRaw,
        ];

        let limits = IoByteLimits::try_new(1, 1).unwrap();
        let mut memory = TestMemory([0; 8]);
        for id in IDS {
            let descriptor = syscall::by_id(*id as u8).unwrap();
            let args = vec![0; descriptor.params().len()];
            let mut host =
                BudgetedPortableHost::new(RecordingHost::default(), limits);

            assert_eq!(host.call(*id, &args, &mut memory, 2, 3).unwrap(), 1);
            assert_eq!(host.budget.input_used, 0);
            assert_eq!(host.budget.output_used, 0);
            assert_eq!(host.host.calls, 1);
        }
    }

    #[test]
    fn every_dispatchable_core_id_rejects_bad_arity_before_dispatch() {
        let limits = IoByteLimits::try_new(8, 8).unwrap();
        let mut memory = TestMemory([0; 8]);

        for descriptor in syscall::DESCRIPTORS {
            let Some(budget) = core_call_budget(descriptor.id()) else {
                continue;
            };
            if budget == CoreCallBudget::Rejected {
                continue;
            }
            let mut args = vec![0; descriptor.params().len()];
            if args.is_empty() {
                args.push(0);
            } else {
                args.pop();
            }
            let mut host =
                BudgetedPortableHost::new(RecordingHost::default(), limits);

            let error = host
                .call(descriptor.id(), &args, &mut memory, 2, 3)
                .unwrap_err();
            assert_eq!(
                error.kind(),
                ::polytime_runtime::ErrorKind::InvalidArgument
            );
            assert_eq!(host.budget.input_used, 0);
            assert_eq!(host.budget.output_used, 0);
            assert_eq!(host.host.calls, 0);
        }
    }

    #[test]
    fn epipe_calls_charge_their_command_and_are_bounded_like_any_other() {
        let limits = IoByteLimits::try_new(8, 8).unwrap();
        let mut host =
            BudgetedPortableHost::new(RecordingHost::default(), limits);
        let mut memory = TestMemory([0; 8]);

        // `command_len` sits at argument index 2 for both entries, so the
        // request is charged before dispatch exactly as every other
        // guest-authored payload is.
        for id in [Id::EpipeRunHostRaw, Id::EpipeSpawnRaw] {
            let descriptor = syscall::by_id(id as u8).unwrap();
            let mut args = vec![0; descriptor.params().len()];
            assert!(host.supports(id));

            args[2] = 4;
            host.call(id, &args, &mut memory, 2, 3).unwrap();
        }
        assert_eq!(host.budget.input_used, 8);
        assert_eq!(host.budget.output_used, 0);
        assert_eq!(host.host.calls, 2);

        // The ninth byte exceeds the same limit these calls now share.
        let id = Id::EpipeSpawnRaw;
        let descriptor = syscall::by_id(id as u8).unwrap();
        let mut args = vec![0; descriptor.params().len()];
        args[2] = 1;
        let error = host.call(id, &args, &mut memory, 2, 4).unwrap_err();
        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::InvalidArgument);
        assert_eq!(host.budget.input_used, 8);
        assert_eq!(host.host.calls, 2);
    }

    #[test]
    fn exact_boundaries_pass_and_excess_fails_before_the_host_call() {
        let limits = IoByteLimits::try_new(8, 8).unwrap();
        let mut host =
            BudgetedPortableHost::new(RecordingHost::default(), limits);
        let mut memory = TestMemory([0; 8]);

        host.call(Id::SocketRecvRaw, &[0, 1, 2, 8, 0], &mut memory, 2, 3)
            .unwrap();
        assert_eq!(host.budget.input_used, 8);
        assert_eq!(host.host.calls, 1);

        let error = host
            .call(Id::PipeReadRaw, &[0, 1, 2, 1, 0], &mut memory, 2, 4)
            .unwrap_err();
        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::InvalidArgument);
        assert_eq!(host.budget.input_used, 8);
        assert_eq!(host.host.calls, 1);

        host.call(Id::SocketSendRaw, &[0, 1, 2, 8, 0], &mut memory, 2, 5)
            .unwrap();
        assert_eq!(host.budget.output_used, 8);
        assert_eq!(host.host.calls, 2);

        let error = host
            .call(Id::PipeWriteRaw, &[0, 1, 2, 1, 0], &mut memory, 2, 6)
            .unwrap_err();
        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::InvalidArgument);
        assert_eq!(host.budget.output_used, 8);
        assert_eq!(host.host.calls, 2);
    }

    #[test]
    fn copy_charge_is_atomic_across_both_directions() {
        let limits = IoByteLimits::try_new(8, 7).unwrap();
        let mut host =
            BudgetedPortableHost::new(RecordingHost::default(), limits);
        let mut memory = TestMemory([0; 8]);

        let error = host
            .call(Id::PipeCopyPiped, &[0, 1, 2, 3, 4, 8], &mut memory, 2, 3)
            .unwrap_err();

        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::InvalidArgument);
        assert_eq!(host.budget.input_used, 0);
        assert_eq!(host.budget.output_used, 0);
        assert_eq!(host.host.calls, 0);
    }

    #[test]
    fn overflow_fails_closed_without_mutating_usage() {
        let limits = IoByteLimits::try_new(u64::MAX, u64::MAX).unwrap();
        let mut host =
            BudgetedPortableHost::new(RecordingHost::default(), limits);
        let mut memory = TestMemory([0; 8]);
        host.charge(u64::MAX, 0).unwrap();

        let error = host
            .call(Id::SocketRecvRaw, &[0, 1, 2, 1, 0], &mut memory, 7, 9)
            .unwrap_err();

        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::NumericOverflow);
        assert_eq!(host.budget.input_used, u64::MAX);
        assert_eq!(host.budget.output_used, 0);
        assert_eq!(host.host.calls, 0);
    }

    #[test]
    fn short_and_failed_transfers_are_not_refunded() {
        let limits = IoByteLimits::try_new(16, 16).unwrap();
        let mut host =
            BudgetedPortableHost::new(RecordingHost::default(), limits);
        let mut memory = TestMemory([0; 8]);

        assert_eq!(
            host.call(Id::SocketSendRaw, &[0, 1, 2, 8, 0], &mut memory, 2, 3,)
                .unwrap(),
            1
        );
        assert_eq!(host.budget.output_used, 8);

        host.host.fail = true;
        let error = host
            .call(Id::PipeWriteRaw, &[0, 1, 2, 4, 0], &mut memory, 2, 4)
            .unwrap_err();
        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::Trap);
        assert_eq!(host.budget.output_used, 12);
        assert_eq!(host.host.calls, 2);
    }

    #[test]
    fn clone_and_checked_reset_isolate_request_usage() {
        fn assert_work_host<T: WorkHost>() {}
        assert_work_host::<BudgetedCorePortableHost>();

        let mut host = BudgetedCorePortableHost::new(8, 9).unwrap();
        host.charge_buffered_input(7).unwrap();
        host.inner.charge(0, 8).unwrap();
        let cloned = host.clone();
        assert_eq!(host.input_bytes_used(), 7);
        assert_eq!(host.output_bytes_used(), 8);
        assert_eq!(cloned.input_bytes_used(), 0);
        assert_eq!(cloned.output_bytes_used(), 0);
        assert_eq!(cloned.max_input_bytes(), 8);
        assert_eq!(cloned.max_output_bytes(), 9);

        let error = host.try_reset_request(0, 12).unwrap_err();
        assert_eq!(error.kind(), &CoreErrorKind::InvalidInput);
        assert_eq!(host.input_bytes_used(), 7);
        assert_eq!(host.max_input_bytes(), 8);
        assert_eq!(host.max_output_bytes(), 9);

        let error = host.try_reset_request(11, 0).unwrap_err();
        assert_eq!(error.kind(), &CoreErrorKind::InvalidInput);
        assert_eq!(host.input_bytes_used(), 7);
        assert_eq!(host.output_bytes_used(), 8);
        assert_eq!(host.max_input_bytes(), 8);
        assert_eq!(host.max_output_bytes(), 9);

        host.try_reset_request(11, 12).unwrap();
        assert_eq!(host.input_bytes_used(), 0);
        assert_eq!(host.output_bytes_used(), 0);
        assert_eq!(host.max_input_bytes(), 11);
        assert_eq!(host.max_output_bytes(), 12);
    }

    #[test]
    fn malformed_io_args_do_not_consume_budget() {
        let limits = IoByteLimits::try_new(8, 8).unwrap();
        let mut host =
            BudgetedPortableHost::new(RecordingHost::default(), limits);
        let mut memory = TestMemory([0; 8]);

        let error = host
            .call(Id::PipePreadRaw, &[0, 1, 2, 3, 7], &mut memory, 2, 3)
            .unwrap_err();

        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::InvalidArgument);
        assert_eq!(host.budget.input_used, 0);
        assert_eq!(host.budget.output_used, 0);
        assert_eq!(host.host.calls, 0);
    }

    #[test]
    fn every_transport_operation_charges_its_validated_buffer_length() {
        let cases = [
            (Syscall::EdmaRead, true),
            (Syscall::EpipeReceive, true),
            (Syscall::EdmaWrite, false),
            (Syscall::EpipeSend, false),
        ];
        let limits = IoByteLimits::try_new(7, 7).unwrap();

        for (operation, input) in cases {
            let mut host =
                BudgetedPortableHost::new(RecordingHost::default(), limits);
            let mut bytes = [0_u8; 7];
            let memory = if input {
                SyscallBuffer::GuestWrite(&mut bytes)
            } else {
                SyscallBuffer::GuestRead(&bytes)
            };

            assert_eq!(
                Host::syscall(
                    &mut host,
                    transport_request(operation, 7),
                    memory,
                    2,
                    3,
                )
                .unwrap(),
                1
            );
            assert_eq!(host.budget.input_used, if input { 7 } else { 0 });
            assert_eq!(host.budget.output_used, if input { 0 } else { 7 });
            assert_eq!(host.host.host_calls, 1);
        }
    }

    #[test]
    fn transport_direction_length_and_cap_fail_before_the_host_call() {
        let limits = IoByteLimits::try_new(7, 7).unwrap();
        let mut host =
            BudgetedPortableHost::new(RecordingHost::default(), limits);
        let mut bytes = [0_u8; 8];

        let error = Host::syscall(
            &mut host,
            transport_request(Syscall::EdmaRead, 7),
            SyscallBuffer::GuestRead(&bytes[..7]),
            2,
            3,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::InvalidArgument);

        let error = Host::syscall(
            &mut host,
            transport_request(Syscall::EpipeReceive, 7),
            SyscallBuffer::GuestWrite(&mut bytes[..6]),
            2,
            4,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::InvalidArgument);

        let error = Host::syscall(
            &mut host,
            transport_request(Syscall::EpipeReceive, 8),
            SyscallBuffer::GuestWrite(&mut bytes),
            2,
            5,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::InvalidArgument);

        let error = Host::syscall(
            &mut host,
            SyscallRequest::Edma {
                endpoint: 1,
                memory: 0..7,
                operation: Syscall::EpipeReceive,
                remote_offset: 2,
            },
            SyscallBuffer::GuestWrite(&mut bytes[..7]),
            2,
            6,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::InvalidArgument);

        let reversed_start = ::core::hint::black_box(7);
        let error = Host::syscall(
            &mut host,
            SyscallRequest::Epipe {
                memory: reversed_start..6,
                operation: Syscall::EpipeReceive,
                pipe: 1,
            },
            SyscallBuffer::GuestWrite(&mut bytes[..0]),
            2,
            7,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::InvalidArgument);
        assert_eq!(host.budget.input_used, 0);
        assert_eq!(host.budget.output_used, 0);
        assert_eq!(host.host.host_calls, 0);
    }

    #[test]
    fn short_and_failed_transport_calls_are_not_refunded() {
        let limits = IoByteLimits::try_new(16, 16).unwrap();
        let mut host =
            BudgetedPortableHost::new(RecordingHost::default(), limits);
        let bytes = [0_u8; 12];

        assert_eq!(
            Host::syscall(
                &mut host,
                transport_request(Syscall::EpipeSend, 8),
                SyscallBuffer::GuestRead(&bytes[..8]),
                2,
                3,
            )
            .unwrap(),
            1
        );
        assert_eq!(host.budget.output_used, 8);

        host.host.fail = true;
        let error = Host::syscall(
            &mut host,
            transport_request(Syscall::EdmaWrite, 4),
            SyscallBuffer::GuestRead(&bytes[..4]),
            2,
            4,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::Trap);
        assert_eq!(host.budget.output_used, 12);
        assert_eq!(host.host.host_calls, 2);
    }

    #[test]
    fn work_finalization_reaches_the_wrapped_core_abi() {
        // The gateway leases child work through its ABI and revokes every
        // retained guest pointer with exactly this call, so a budget wrapper
        // that swallowed it would deallocate fixed memory a lease still owns.
        let mut host =
            BudgetedCorePortableHost::with_abi(RecordingHost::default(), 1, 1)
                .unwrap();
        assert!(Host::finalize_work(&mut host, false).is_ok());
        assert!(Host::finalize_work(&mut host, true).is_ok());
        assert_eq!(host.inner.host.abi().finalizations, 2);
        assert_eq!(host.inner.host.abi().cancellations, 1);

        // A cleanup failure is reported, never hidden by the wrapper.
        host.inner.host.abi_mut().fail = true;
        let error = Host::finalize_work(&mut host, false).unwrap_err();
        assert_eq!(error.kind(), ::polytime_runtime::ErrorKind::Trap);
        assert_eq!(host.inner.host.abi().finalizations, 3);

        // Finalization is not an I/O transfer and charges no request budget.
        assert_eq!(host.input_bytes_used(), 0);
        assert_eq!(host.output_bytes_used(), 0);
    }

    fn transport_request(operation: Syscall, len: usize) -> SyscallRequest {
        let memory = 0..len;
        match operation {
            Syscall::EdmaRead | Syscall::EdmaWrite => SyscallRequest::Edma {
                endpoint: 1,
                memory,
                operation,
                remote_offset: 2,
            },
            Syscall::EpipeReceive | Syscall::EpipeSend => {
                SyscallRequest::Epipe {
                    memory,
                    operation,
                    pipe: 1,
                }
            }
        }
    }

    fixed_test_memory!(TestMemory, 8);
}
