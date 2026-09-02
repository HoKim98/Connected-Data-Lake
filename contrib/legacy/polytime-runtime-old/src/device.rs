extern crate alloc;

use alloc::vec::Vec;

use polytime_compiler::{ModuleId, Region, target::Target};

use crate::{RegionContext, RegionFailurePolicy, Result, Value};

/// Result returned by one prepared heterogeneous device invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceExecution {
    cycles: Option<u64>,
    outputs: Vec<Value>,
}

/// Candidate-specific outcome of a transactional device preparation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DevicePreparation {
    /// The exact selected activation is staged and ready to commit.
    Ready,
    /// This candidate is unavailable; rollback and globally re-solve.
    Rejected,
}

impl DeviceExecution {
    /// Records outputs when the device exposes no exact clock counter.
    #[inline]
    pub const fn new(outputs: Vec<Value>) -> Self {
        Self {
            cycles: None,
            outputs,
        }
    }

    /// Records outputs and an exact device cycle count.
    #[inline]
    pub const fn with_cycles(outputs: Vec<Value>, cycles: u64) -> Self {
        Self {
            cycles: Some(cycles),
            outputs,
        }
    }

    /// Returns an exact device cycle count when one was observed.
    #[inline]
    pub const fn cycles(&self) -> Option<u64> {
        self.cycles
    }

    /// Consumes the observation and returns region outputs.
    #[inline]
    pub fn into_outputs(self) -> Vec<Value> {
        self.outputs
    }
}

/// A statically linked runtime for one prepared Kubernetes DRA device.
///
/// The opaque ID must match the prepared ResourceClaim allocation exposed to
/// the placement inventory. Implementations may drive an FPGA, DPU, GPU, CXL
/// device, or another target, but remain responsible for preserving the
/// fixed-memory and failure-policy contract.
pub trait PreparedDeviceRuntime {
    /// Returns the opaque DRA device identity.
    fn device_id(&self) -> &str;

    /// Returns the nonempty declared name of the executable, firmware, and
    /// driver generation represented by this runtime. Placement telemetry and
    /// the prepared runtime must carry the same name.
    fn runtime_fingerprint(&self) -> ModuleId;

    /// Returns whether this runtime can execute the selected compiler target.
    fn supports(&self, target: &Target) -> bool;

    /// Returns whether this runtime implements exact plan transactions.
    #[inline]
    fn supports_plan_transactions(&self) -> bool {
        false
    }

    /// Begins an all-or-nothing image preparation transaction.
    ///
    /// External runtimes are unavailable to global placement unless they
    /// explicitly implement this boundary; the default fails closed. The
    /// coordinator calls `rollback_plan_update` even when this method returns
    /// an error, so a partially initialized begin must also be reversible.
    #[inline]
    fn begin_plan_update(&mut self) -> Result<()> {
        Err(crate::Error::new(
            crate::ErrorKind::UnsupportedInstruction,
            u32::MAX,
            u32::MAX,
        ))
    }

    /// Atomically publishes all images staged since `begin_plan_update`.
    fn commit_plan_update(&mut self);

    /// Discards all staged images and restores byte-identical state.
    fn rollback_plan_update(&mut self);

    /// Stages precise eviction of artifacts absent from the selected plan.
    ///
    /// The activation identity embedded in each region includes target, lane,
    /// opaque device ID, runtime generation, and transport. Eviction becomes
    /// visible only at `commit_plan_update` and must be undone by rollback.
    fn retain_plan_regions(&mut self, regions: &[Region]) -> Result<()>;

    /// Prepares one closed region on this statically linked device runtime.
    ///
    /// Implementations may cache an FPGA image, DPU program, GPU kernel, or
    /// CXL command graph. Returning success makes the region immediately
    /// available before guest entry starts.
    #[inline]
    fn prepare(
        &mut self,
        _target: &Target,
        _region: &Region,
    ) -> Result<DevicePreparation> {
        Ok(DevicePreparation::Rejected)
    }

    /// Declares recovery semantics before the device invocation starts.
    ///
    /// External devices fail closed by default because an implementation must
    /// explicitly prove that an error did not commit a visible device effect
    /// before allowing Wasm retry or guest-memory rollback.
    #[inline]
    fn failure_policy(&self, _region: &Region) -> RegionFailurePolicy {
        RegionFailurePolicy::FailClosed
    }

    /// Executes one closed graph region on the prepared device.
    fn invoke(
        &mut self,
        target: &Target,
        region: &Region,
        inputs: &[Value],
        context: RegionContext<'_>,
    ) -> Result<DeviceExecution>;
}
