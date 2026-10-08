//! Per-call placement of a linear callee: its lane body, the host kernel
//! that agrees with it, or the NPU.
//!
//! Each call scores `E = host / (device + transfer + launch)` on the
//! polylogy graph of this machine ([`OffloadRoute`]): the host and device
//! seconds are the call's operand bytes at the rates the callee's earlier
//! calls measured on each side, the transfer moves the bytes the card lacks
//! over the route from the host to the leased card, and the launch is the
//! measured fixed cost of one device call. The upload and the write faults
//! its protected pages cost when the host refills them form one charge,
//! divided over the calls expected to read the uploaded objects
//! ([`Pending::reuse`]); data read once carries the whole charge on its one
//! call. The NPU serves the call when polylogy admits it (`E > 1`), the
//! agreeing host kernel serves the other calls, and the lane body serves
//! every other callee. A callee whose host or device rate is
//! still unmeasured runs once on that side first.

use alloc::collections::BTreeMap;
use alloc::{format, string::String};

use crate::consts::offload::placement::{REPORT_EVERY, REUSE_DECAY, SMOOTHING};
use polytime_machine_npu::runtime::efficiency::{Offload, OffloadRoute};

/// What the next device call of a callee uploads: the bytes the card lacks,
/// the calls expected to share that upload, and the host seconds of the
/// write faults the uploaded pages cost when the host refills them.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Pending {
    pub bytes: u64,
    pub reuse: f64,
    pub refill_seconds: f64,
}

/// Reads per generation of the objects a leaf callee reads: a generation
/// runs from a change of an object's bytes to the next, and each completed
/// one weighs its object's pages.
#[derive(Debug, Default)]
pub(crate) struct Reuse {
    lengths: BTreeMap<u64, f64>,
}

impl Reuse {
    /// A generation of `reads` reads of an object of `pages` pages ended.
    pub fn completed(&mut self, reads: u64, pages: u64) {
        if reads == 0 || pages == 0 {
            return;
        }
        for weight in self.lengths.values_mut() {
            *weight *= 1.0 - REUSE_DECAY;
        }
        self.lengths.retain(|_, weight| *weight > 1e-9);
        *self.lengths.entry(reads).or_default() += pages as f64;
    }

    /// The reads an object `seen` reads into its generation expects from its
    /// next read on: the mean remaining length of the completed generations
    /// longer than `seen`, else `seen` itself (at least one).
    pub fn remaining(&self, seen: u64) -> f64 {
        let (weight, sum) = self.lengths.range(seen + 1..).fold(
            (0.0, 0.0),
            |(weight, sum), (&length, &held)| {
                (weight + held, sum + held * (length - seen) as f64)
            },
        );
        if weight > 0.0 {
            sum / weight
        } else {
            (seen as f64).max(1.0)
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Choice {
    Lane,
    Host,
    Npu,
}

/// A smoothed quantity: seconds per operand byte, or seconds per call.
#[derive(Copy, Clone, Debug, Default)]
struct Rate {
    value: f64,
    samples: u64,
}

impl Rate {
    fn add(&mut self, sample: f64) {
        if !sample.is_finite() || sample < 0.0 {
            return;
        }
        self.value = if self.samples == 0 {
            sample
        } else {
            self.value + SMOOTHING * (sample - self.value)
        };
        self.samples += 1;
    }

    fn known(&self) -> Option<f64> {
        (self.samples > 0).then_some(self.value)
    }
}

/// What one device call cost, side by side.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct DeviceCall {
    /// The launcher's run: the body and the launch around it.
    pub run_seconds: f64,
    /// Bytes the sync moved to the card and its time.
    pub uploaded: u64,
    pub upload_seconds: f64,
    /// Bytes the call brought back.
    pub downloaded: u64,
    /// Everything else the call took: the write scan, the downloads, the
    /// merge into the guest.
    pub rest_seconds: f64,
    /// The call also ran the admission's interpreter reference.
    pub admission: bool,
}

#[derive(Default)]
struct Callee {
    host: Rate,
    device: Rate,
    /// Bytes one device call brings back.
    downloaded: Rate,
}

pub(crate) struct Placement {
    route: Option<OffloadRoute>,
    callees: BTreeMap<u32, Callee>,
    launch: Rate,
    counts: [u64; 3],
    last: Option<(f64, u64)>,
}

impl Placement {
    pub fn new() -> Self {
        Self {
            route: None,
            callees: BTreeMap::new(),
            launch: Rate::default(),
            counts: [0; 3],
            last: None,
        }
    }

    /// The route to the leased card, once the deployment holds one.
    pub fn attach(&mut self, route: OffloadRoute) {
        ::wasm_direct_core::tracing::info!(
            "Polytime placement over {}, offload where polylogy admits E > 1",
            route.describe()
        );
        self.route = Some(route);
    }

    /// Place one call of `callee` reading `operand` bytes: `host` names
    /// whether a kernel agrees with the callee, `npu` whether the device
    /// serves it, and `pending` answers what the next device call uploads.
    pub fn choose(
        &mut self,
        callee: u32,
        operand: Option<u64>,
        host: bool,
        npu: bool,
        pending: impl FnOnce() -> Option<Pending>,
    ) -> Choice {
        let fallback = if host { Choice::Host } else { Choice::Lane };
        let choice = if npu {
            let held = self.callees.entry(callee).or_default();
            match (held.host.known(), held.device.known(), operand) {
                (_, None, _) => Choice::Npu,
                (None, _, _) if host => Choice::Host,
                (Some(host_rate), Some(device_rate), Some(bytes)) if host => {
                    let bytes_out =
                        held.downloaded.known().unwrap_or(0.0) as u64;
                    let upload = pending().unwrap_or_default();
                    let offload = Offload {
                        host_seconds: host_rate * bytes as f64,
                        device_seconds: device_rate * bytes as f64,
                        bytes_in: upload.bytes,
                        bytes_out,
                        launch_seconds: self.launch.known().unwrap_or(0.0),
                        reuse: upload.reuse,
                        refill_seconds: upload.refill_seconds,
                    };
                    // A deployment off the graph scores the device and
                    // launch seconds alone.
                    let (efficiency, admit) = match self
                        .route
                        .as_ref()
                        .and_then(|route| route.estimate(&offload))
                    {
                        Some(estimate) => (estimate.efficiency, estimate.admit),
                        None => {
                            let efficiency = offload.host_seconds
                                / (offload.device_seconds
                                    + offload.launch_seconds);
                            (efficiency, efficiency > 1.0)
                        }
                    };
                    self.last = Some((efficiency, offload.bytes_in));
                    if admit { Choice::Npu } else { Choice::Host }
                }
                _ => {
                    if host {
                        Choice::Host
                    } else {
                        Choice::Npu
                    }
                }
            }
        } else {
            fallback
        };
        let total = self.counts.iter().sum::<u64>() + 1;
        self.counts[choice as usize] += 1;
        if total.is_power_of_two() || total % REPORT_EVERY == 0 {
            let held = self.callees.get(&callee);
            let at = |rate: Option<f64>| {
                rate.zip(operand).map_or_else(
                    || String::from("-"),
                    |(rate, bytes)| format!("{:.3}", rate * bytes as f64 * 1e3),
                )
            };
            ::wasm_direct_core::tracing::info!(
                "Polytime placement after {total} calls: lane {}, host {}, NPU \
                 {}; per call of {} operand bytes host {} ms, device {} ms, \
                 launch {} ms{}",
                self.counts[0],
                self.counts[1],
                self.counts[2],
                operand.unwrap_or(0),
                at(held.and_then(|held| held.host.known())),
                at(held.and_then(|held| held.device.known())),
                self.launch.known().map_or_else(
                    || String::from("-"),
                    |seconds| format!("{:.3}", seconds * 1e3)
                ),
                self.last.map_or_else(
                    String::new,
                    |(efficiency, bytes)| format!(
                        ", last E {efficiency:.3} over {bytes} pending bytes"
                    )
                )
            );
        }
        choice
    }

    /// The host kernel served `operand` bytes in `seconds`.
    pub fn host_ran(
        &mut self,
        callee: u32,
        operand: Option<u64>,
        seconds: f64,
    ) {
        let Some(bytes) = operand.filter(|&bytes| bytes > 0) else {
            return;
        };
        self.callees
            .entry(callee)
            .or_default()
            .host
            .add(seconds / bytes as f64);
    }

    /// The device served `operand` bytes.
    pub fn device_ran(
        &mut self,
        callee: u32,
        operand: Option<u64>,
        call: DeviceCall,
    ) {
        if let Some(route) = self.route.as_mut() {
            route.observe(call.uploaded, call.upload_seconds);
        }
        // An admission's interpreter reference stands outside the rates.
        if call.admission {
            return;
        }
        let held = self.callees.entry(callee).or_default();
        if let Some(bytes) = operand.filter(|&bytes| bytes > 0) {
            held.device.add(call.run_seconds / bytes as f64);
        }
        held.downloaded.add(call.downloaded as f64);
        self.launch.add(call.rest_seconds);
    }
}
