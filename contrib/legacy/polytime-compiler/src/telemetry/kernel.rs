//! Versioned kprobe/eBPF ring-buffer telemetry records.

extern crate alloc;

use alloc::vec::Vec;
use core::{convert::Infallible, mem::size_of, ops::Range, str};

use crate::{
    ActivationIdentity, ModuleId, Workload,
    environment::{
        ActivationTelemetrySample, MetricKind, MetricOrigin,
        RegionTelemetryIdentity, RegionTelemetrySample, TelemetrySample,
    },
    target::Target,
    telemetry::{MetricStream, wire},
};

/// Stable PolyASM kernel telemetry record magic.
pub const KPROBE_RECORD_MAGIC: [u8; 4] = *b"PLYM";

/// Current stable PolyASM kernel telemetry record version.
pub const KPROBE_RECORD_VERSION: u8 = 2;

const DEVICE_PRESENT: u8 = 1;
const ID_LENGTH: usize = crate::feedback::MODULE_ID_BYTES;
const FINGERPRINT_PRESENT: u8 = 2;
const GENERATION_LENGTH: usize = 8;
const HEADER_LENGTH: usize = 40;
const HOST_PRESENT: u8 = 4;
const REGION_LENGTH: usize = 2 * ID_LENGTH + 2 * 4 + 3 * 8;
const SCOPE_ACTIVATION: u8 = 1;
const SCOPE_REGION: u8 = 2;
const SCOPE_TARGET: u8 = 0;

/// A rejected kernel telemetry record sequence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KernelRecordError {
    kind: KernelRecordErrorKind,
    offset: usize,
}

impl KernelRecordError {
    /// Returns the rejected record category.
    #[inline]
    pub const fn kind(self) -> KernelRecordErrorKind {
        self.kind
    }

    /// Returns the byte offset of the rejected record.
    #[inline]
    pub const fn offset(self) -> usize {
        self.offset
    }

    #[inline]
    const fn new(kind: KernelRecordErrorKind, offset: usize) -> Self {
        Self { kind, offset }
    }
}

/// A stable kernel telemetry record validation failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KernelRecordErrorKind {
    InvalidDevice,
    InvalidFlags,
    InvalidIdentity,
    InvalidMagic,
    InvalidMetric,
    InvalidScope,
    InvalidTarget,
    InvalidUtf8,
    InvalidValue,
    LengthOverflow,
    MissingIdentity,
    Truncated,
    UnsupportedVersion,
}

/// A validated stream of concatenated kprobe/eBPF ring-buffer records.
///
/// Every record is validated before the stream can be consumed. The fixed
/// little-endian header is:
/// `magic[4], version, flags, metric, target, scope, lane, device_len:u16,
/// target_detail_len:u16, transport_len:u16, sequence:u64, value:u64,
/// runtime_hint:u64`, followed by the UTF-8 device identity, target detail and
/// activation transport.
///
/// `scope` then selects which of the three planner boundaries the record
/// publishes, and a trailer completes the identity that boundary needs:
///
/// - `0`, target-scoped: no trailer, no lane and no transport.
/// - `1`, activation-scoped: `runtime_generation:u64`, then the runtime
///   fingerprint and the measuring host identity, each 128 bytes and each
///   present exactly when its `flags` bit is set.
/// - `2`, region-scoped: `runtime_generation:u64`, the optional runtime
///   fingerprint, then `host[128], artifact[128], function:u32, block:u32,
///   queries:u64, input_bytes_per_query:u64, output_bytes_per_query:u64`. The
///   host is the region's own authority, so `HOST_PRESENT` is never set here.
///
/// Byte order is fixed little-endian in every field (LANG rule 27); no record
/// is ever read in a native order.
#[derive(Clone, Debug)]
pub struct KprobeRingBuffer {
    activation_samples: Vec<ActivationTelemetrySample>,
    region_samples: Vec<RegionTelemetrySample>,
    samples: Vec<TelemetrySample>,
}

impl KprobeRingBuffer {
    /// Decodes a bounded ring-buffer snapshot without partial acceptance.
    pub fn decode(input: &[u8]) -> Result<Self, KernelRecordError> {
        let mut activation_samples = Vec::new();
        let mut offset = 0;
        let mut region_samples = Vec::new();
        let mut samples = Vec::new();
        while offset < input.len() {
            let record = input.get(offset..).ok_or_else(|| {
                KernelRecordError::new(
                    KernelRecordErrorKind::Truncated,
                    offset,
                )
            })?;
            let (sample, consumed) = decode_record(record, offset)?;
            match sample {
                KprobeSample::Activation(sample) => {
                    activation_samples.push(sample)
                }
                KprobeSample::Region(sample) => region_samples.push(sample),
                KprobeSample::Target(sample) => samples.push(sample),
            }
            offset = offset.checked_add(consumed).ok_or_else(|| {
                KernelRecordError::new(
                    KernelRecordErrorKind::LengthOverflow,
                    offset,
                )
            })?;
        }
        activation_samples.reverse();
        region_samples.reverse();
        samples.reverse();
        Ok(Self {
            activation_samples,
            region_samples,
            samples,
        })
    }

    /// Encodes one target-scoped sample using the stable record version.
    pub fn encode(
        sample: &TelemetrySample,
    ) -> Result<Vec<u8>, KernelRecordError> {
        encode_record(&Record {
            device: sample.device.as_deref(),
            extension: &[],
            flags: record_flags(sample.device.as_deref(), None, None),
            kind: sample.kind,
            lane: 0,
            scope: SCOPE_TARGET,
            sequence: sample.sequence,
            target: &sample.target,
            transport: "",
            value: sample.value,
        })
    }

    /// Encodes one activation-scoped sample using the stable record version.
    pub fn encode_activation(
        sample: &ActivationTelemetrySample,
    ) -> Result<Vec<u8>, KernelRecordError> {
        let activation = &sample.activation;
        let mut extension = Vec::new();
        extension
            .extend_from_slice(&activation.runtime_generation.to_le_bytes());
        encode_id(&mut extension, activation.runtime_fingerprint);
        encode_id(&mut extension, sample.host);
        encode_record(&Record {
            device: activation.device.as_deref(),
            extension: &extension,
            flags: record_flags(
                activation.device.as_deref(),
                activation.runtime_fingerprint,
                sample.host,
            ),
            kind: sample.kind,
            lane: wire::encode_lane(activation.lane),
            scope: SCOPE_ACTIVATION,
            sequence: sample.sequence,
            target: &activation.target,
            transport: &activation.transport,
            value: sample.value,
        })
    }

    /// Encodes one closed-region sample using the stable record version.
    pub fn encode_region(
        sample: &RegionTelemetrySample,
    ) -> Result<Vec<u8>, KernelRecordError> {
        let region = &sample.region;
        let activation = &region.activation;
        let workload = region.workload;
        let mut extension = Vec::new();
        extension
            .extend_from_slice(&activation.runtime_generation.to_le_bytes());
        encode_id(&mut extension, activation.runtime_fingerprint);
        encode_id(&mut extension, Some(region.host));
        encode_id(&mut extension, Some(region.artifact));
        extension.extend_from_slice(&region.function.to_le_bytes());
        extension.extend_from_slice(&region.block.to_le_bytes());
        extension.extend_from_slice(&workload.queries.to_le_bytes());
        extension
            .extend_from_slice(&workload.input_bytes_per_query.to_le_bytes());
        extension
            .extend_from_slice(&workload.output_bytes_per_query.to_le_bytes());
        encode_record(&Record {
            device: activation.device.as_deref(),
            extension: &extension,
            flags: record_flags(
                activation.device.as_deref(),
                activation.runtime_fingerprint,
                None,
            ),
            kind: sample.kind,
            lane: wire::encode_lane(activation.lane),
            scope: SCOPE_REGION,
            sequence: sample.sequence,
            target: &activation.target,
            transport: &activation.transport,
            value: sample.value,
        })
    }

    /// Returns all validated target-scoped samples in producer order.
    #[inline]
    pub fn samples(&self) -> impl DoubleEndedIterator<Item = &TelemetrySample> {
        self.samples.iter().rev()
    }

    /// Returns exact lane/runtime observations in producer order.
    pub fn activation_samples(
        &self,
    ) -> impl DoubleEndedIterator<Item = &ActivationTelemetrySample> {
        self.activation_samples.iter().rev()
    }

    /// Returns exact closed-region observations in producer order.
    pub fn region_samples(
        &self,
    ) -> impl DoubleEndedIterator<Item = &RegionTelemetrySample> {
        self.region_samples.iter().rev()
    }
}

impl MetricStream for KprobeRingBuffer {
    type Error = Infallible;

    #[inline]
    fn next_sample(&mut self) -> Result<Option<TelemetrySample>, Self::Error> {
        Ok(self.samples.pop())
    }

    #[inline]
    fn next_activation_sample(
        &mut self,
    ) -> Result<Option<ActivationTelemetrySample>, Self::Error> {
        Ok(self.activation_samples.pop())
    }

    #[inline]
    fn next_region_sample(
        &mut self,
    ) -> Result<Option<RegionTelemetrySample>, Self::Error> {
        Ok(self.region_samples.pop())
    }
}

/// One record's transport-neutral fields before its scope trailer.
struct Record<'a> {
    device: Option<&'a str>,
    extension: &'a [u8],
    flags: u8,
    kind: MetricKind,
    lane: u8,
    scope: u8,
    sequence: u64,
    target: &'a Target,
    transport: &'a str,
    value: u64,
}

/// One decoded record, on exactly one of the three planner boundaries.
enum KprobeSample {
    Activation(ActivationTelemetrySample),
    Region(RegionTelemetrySample),
    Target(TelemetrySample),
}

/// Reads one fixed-width little-endian field and advances the cursor.
///
/// Every form answers through `?`, so a record that ends inside a field is
/// reported as a truncated record rather than trapping on the slice. The
/// refusal the caller passes in is the one the enclosing decoder already
/// built, which is what keeps every refusal carrying the record's offset; it
/// is a parameter rather than a name the expansion reaches for, because macro
/// hygiene keeps an expansion from seeing the caller's locals.
macro_rules! take {
    (id, $input:expr, $cursor:expr, $reject:expr) => {{
        let start: usize = $cursor;
        $cursor = start
            .checked_add(ID_LENGTH)
            .ok_or_else(|| $reject(KernelRecordErrorKind::LengthOverflow))?;
        $input
            .get(start..$cursor)
            .and_then(ModuleId::from_field)
            .ok_or_else(|| $reject(KernelRecordErrorKind::InvalidIdentity))?
    }};
    ($width:ident, $input:expr, $cursor:expr, $reject:expr) => {{
        let start: usize = $cursor;
        $cursor = start
            .checked_add(size_of::<$width>())
            .ok_or_else(|| $reject(KernelRecordErrorKind::LengthOverflow))?;
        $input
            .get(start..$cursor)
            .and_then(<[u8]>::first_chunk)
            .map(|bytes| $width::from_le_bytes(*bytes))
            .ok_or_else(|| $reject(KernelRecordErrorKind::Truncated))?
    }};
}

fn decode_record(
    input: &[u8],
    offset: usize,
) -> Result<(KprobeSample, usize), KernelRecordError> {
    let reject = |kind| KernelRecordError::new(kind, offset);
    let scoped = |rejection| match rejection {
        wire::ScopeRejection::Identity => {
            reject(KernelRecordErrorKind::InvalidIdentity)
        }
        wire::ScopeRejection::Metric => {
            reject(KernelRecordErrorKind::InvalidMetric)
        }
        wire::ScopeRejection::Missing => {
            reject(KernelRecordErrorKind::MissingIdentity)
        }
        wire::ScopeRejection::Value => {
            reject(KernelRecordErrorKind::InvalidValue)
        }
    };
    if input.len() < HEADER_LENGTH {
        return Err(reject(KernelRecordErrorKind::Truncated));
    }
    let byte = |index: usize| {
        input
            .get(index)
            .copied()
            .ok_or_else(|| reject(KernelRecordErrorKind::Truncated))
    };
    if input.get(..4) != Some(KPROBE_RECORD_MAGIC.as_slice()) {
        return Err(reject(KernelRecordErrorKind::InvalidMagic));
    }
    if byte(4)? != KPROBE_RECORD_VERSION {
        return Err(reject(KernelRecordErrorKind::UnsupportedVersion));
    }
    let flags = byte(5)?;
    if flags & !(DEVICE_PRESENT | FINGERPRINT_PRESENT | HOST_PRESENT) != 0 {
        return Err(reject(KernelRecordErrorKind::InvalidFlags));
    }
    let scope = byte(8)?;
    let mut cursor = 10_usize;
    let device_length = usize::from(take!(u16, input, cursor, reject));
    let detail_length = usize::from(take!(u16, input, cursor, reject));
    let transport_length = usize::from(take!(u16, input, cursor, reject));
    let sequence = take!(u64, input, cursor, reject);
    let value = take!(u64, input, cursor, reject);
    let runtime_hint = take!(u64, input, cursor, reject);
    if (flags & DEVICE_PRESENT == 0) != (device_length == 0) {
        return Err(reject(KernelRecordErrorKind::InvalidDevice));
    }
    let extension = extension_length(scope, flags)
        .ok_or_else(|| reject(KernelRecordErrorKind::InvalidScope))?;
    let length = HEADER_LENGTH
        .checked_add(device_length)
        .and_then(|length| length.checked_add(detail_length))
        .and_then(|length| length.checked_add(transport_length))
        .and_then(|length| length.checked_add(extension))
        .ok_or_else(|| reject(KernelRecordErrorKind::LengthOverflow))?;
    if input.len() < length {
        return Err(reject(KernelRecordErrorKind::Truncated));
    }
    let overflow = || reject(KernelRecordErrorKind::LengthOverflow);
    let device_end =
        HEADER_LENGTH.checked_add(device_length).ok_or_else(overflow)?;
    let detail_end =
        device_end.checked_add(detail_length).ok_or_else(overflow)?;
    let transport_end =
        detail_end.checked_add(transport_length).ok_or_else(overflow)?;
    let text = |range: Range<usize>| {
        input
            .get(range)
            .ok_or_else(|| reject(KernelRecordErrorKind::Truncated))
            .and_then(|bytes| {
                str::from_utf8(bytes)
                    .map_err(|_| reject(KernelRecordErrorKind::InvalidUtf8))
            })
    };
    let device = text(HEADER_LENGTH..device_end)?;
    let detail = text(device_end..detail_end)?;
    let transport = text(detail_end..transport_end)?;
    let kind = wire::decode_metric(byte(6)?, runtime_hint)
        .ok_or_else(|| reject(KernelRecordErrorKind::InvalidMetric))?;
    let target = wire::decode_target(byte(7)?, detail)
        .ok_or_else(|| reject(KernelRecordErrorKind::InvalidTarget))?;
    let device = (flags & DEVICE_PRESENT != 0).then(|| device.into());
    if scope == SCOPE_TARGET {
        if byte(9)? != 0 || transport_length != 0 {
            return Err(reject(KernelRecordErrorKind::InvalidScope));
        }
        let sample = TelemetrySample {
            sequence,
            origin: MetricOrigin::KernelProbe,
            kind,
            target,
            device,
            value,
        };
        return Ok((KprobeSample::Target(sample), length));
    }
    let lane = wire::decode_lane(byte(9)?)
        .ok_or_else(|| reject(KernelRecordErrorKind::InvalidIdentity))?;
    let trailer = input
        .get(transport_end..length)
        .ok_or_else(|| reject(KernelRecordErrorKind::Truncated))?;
    let mut cursor = 0_usize;
    let runtime_generation = take!(u64, trailer, cursor, reject);
    let runtime_fingerprint = if flags & FINGERPRINT_PRESENT != 0 {
        Some(take!(id, trailer, cursor, reject))
    } else {
        None
    };
    let activation = ActivationIdentity {
        device,
        lane,
        runtime_fingerprint,
        runtime_generation,
        target,
        transport: transport.into(),
    };
    wire::admit_activation(&activation, kind).map_err(scoped)?;
    if scope == SCOPE_ACTIVATION {
        let host = if flags & HOST_PRESENT != 0 {
            Some(take!(id, trailer, cursor, reject))
        } else {
            None
        };
        wire::admit_activation_scope(kind, host, value).map_err(scoped)?;
        let sample = ActivationTelemetrySample {
            activation,
            host,
            kind,
            origin: MetricOrigin::KernelProbe,
            sequence,
            value,
        };
        return Ok((KprobeSample::Activation(sample), length));
    }
    wire::admit_region_scope(kind, value).map_err(scoped)?;
    let host = take!(id, trailer, cursor, reject);
    let artifact = take!(id, trailer, cursor, reject);
    let function = take!(u32, trailer, cursor, reject);
    let block = take!(u32, trailer, cursor, reject);
    let region = RegionTelemetryIdentity {
        activation,
        artifact,
        block,
        function,
        host,
        workload: Workload {
            queries: take!(u64, trailer, cursor, reject),
            input_bytes_per_query: take!(u64, trailer, cursor, reject),
            output_bytes_per_query: take!(u64, trailer, cursor, reject),
        },
    };
    wire::admit_region_identity(&region).map_err(scoped)?;
    let sample = RegionTelemetrySample {
        region,
        kind,
        origin: MetricOrigin::KernelProbe,
        sequence,
        value,
    };
    Ok((KprobeSample::Region(sample), length))
}

fn encode_id(output: &mut Vec<u8>, id: Option<ModuleId>) {
    let Some(id) = id else {
        return;
    };
    output.extend_from_slice(id.as_field());
}

fn encode_record(record: &Record<'_>) -> Result<Vec<u8>, KernelRecordError> {
    let overflow =
        || KernelRecordError::new(KernelRecordErrorKind::LengthOverflow, 0);
    let (metric, runtime_hint) = wire::encode_metric(record.kind);
    let (target, detail) = wire::encode_target(record.target);
    let detail = detail.unwrap_or_default().as_bytes();
    let device = record.device.unwrap_or_default().as_bytes();
    if record.device.is_some() && device.is_empty() {
        return Err(KernelRecordError::new(
            KernelRecordErrorKind::InvalidDevice,
            0,
        ));
    }
    if target == 13 && detail.is_empty() {
        return Err(KernelRecordError::new(
            KernelRecordErrorKind::InvalidTarget,
            0,
        ));
    }
    let transport = record.transport.as_bytes();
    let device_length = u16::try_from(device.len()).map_err(|_| overflow())?;
    let detail_length = u16::try_from(detail.len()).map_err(|_| overflow())?;
    let transport_length =
        u16::try_from(transport.len()).map_err(|_| overflow())?;
    let capacity = [
        device.len(),
        detail.len(),
        transport.len(),
        record.extension.len(),
    ]
    .into_iter()
    .try_fold(HEADER_LENGTH, usize::checked_add)
    .ok_or_else(overflow)?;
    let mut output = Vec::with_capacity(capacity);
    output.extend_from_slice(&KPROBE_RECORD_MAGIC);
    output.push(KPROBE_RECORD_VERSION);
    output.push(record.flags);
    output.push(metric);
    output.push(target);
    output.push(record.scope);
    output.push(record.lane);
    output.extend_from_slice(&device_length.to_le_bytes());
    output.extend_from_slice(&detail_length.to_le_bytes());
    output.extend_from_slice(&transport_length.to_le_bytes());
    output.extend_from_slice(&record.sequence.to_le_bytes());
    output.extend_from_slice(&record.value.to_le_bytes());
    output.extend_from_slice(&runtime_hint.to_le_bytes());
    output.extend_from_slice(device);
    output.extend_from_slice(detail);
    output.extend_from_slice(transport);
    output.extend_from_slice(record.extension);
    Ok(output)
}

fn extension_length(scope: u8, flags: u8) -> Option<usize> {
    let fingerprint = usize::from(flags & FINGERPRINT_PRESENT != 0) * ID_LENGTH;
    let host = usize::from(flags & HOST_PRESENT != 0) * ID_LENGTH;
    match scope {
        SCOPE_TARGET => (fingerprint == 0 && host == 0).then_some(0),
        SCOPE_ACTIVATION => Some(GENERATION_LENGTH + fingerprint + host),
        // A region names its own measuring host authority, so the optional
        // activation host of the other boundary is never carried beside it.
        SCOPE_REGION => (host == 0)
            .then_some(GENERATION_LENGTH + fingerprint + REGION_LENGTH),
        _ => None,
    }
}

fn record_flags(
    device: Option<&str>,
    fingerprint: Option<ModuleId>,
    host: Option<ModuleId>,
) -> u8 {
    let mut flags = 0;
    if device.is_some() {
        flags |= DEVICE_PRESENT;
    }
    if fingerprint.is_some() {
        flags |= FINGERPRINT_PRESENT;
    }
    if host.is_some() {
        flags |= HOST_PRESENT;
    }
    flags
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec::Vec};

    use crate::{
        ActivationIdentity, ExecutionLane, ModuleId, Workload,
        environment::{
            ActivationTelemetrySample, MetricKind, MetricOrigin,
            RegionTelemetryIdentity, RegionTelemetrySample, TelemetrySample,
        },
        target::Target,
        telemetry::{
            MetricStream,
            kernel::{
                KPROBE_RECORD_VERSION, KernelRecordErrorKind, KprobeRingBuffer,
            },
        },
    };

    fn sample(sequence: u64, kind: MetricKind) -> TelemetrySample {
        TelemetrySample {
            sequence,
            origin: MetricOrigin::Runtime,
            kind,
            target: Target::Verilog(String::from("board-a")),
            device: Some(String::from("fpga0")),
            value: 7,
        }
    }

    fn user_activation() -> ActivationIdentity {
        ActivationIdentity {
            device: None,
            lane: ExecutionLane::EbpfUser,
            runtime_fingerprint: None,
            runtime_generation: 2,
            target: Target::Ebpf,
            transport: String::from("in-process"),
        }
    }

    fn board_activation() -> ActivationIdentity {
        ActivationIdentity {
            device: Some(String::from("fpga0")),
            lane: ExecutionLane::VerilogDevice,
            runtime_fingerprint: Some(
                ModuleId::new("kernel-runtime-generation").unwrap(),
            ),
            runtime_generation: 2,
            target: Target::Verilog(String::from("board-a")),
            transport: String::from("dra"),
        }
    }

    fn activation_sample(sequence: u64) -> ActivationTelemetrySample {
        ActivationTelemetrySample {
            activation: user_activation(),
            host: Some(ModuleId::new("kernel-record-host").unwrap()),
            kind: MetricKind::ExecutionSetupNs,
            origin: MetricOrigin::Runtime,
            sequence,
            value: 11,
        }
    }

    fn region_sample(sequence: u64) -> RegionTelemetrySample {
        RegionTelemetrySample {
            region: RegionTelemetryIdentity {
                activation: board_activation(),
                artifact: ModuleId::new("kernel-record-artifact").unwrap(),
                block: 3,
                function: 2,
                host: ModuleId::new("kernel-record-host").unwrap(),
                workload: Workload {
                    queries: 4,
                    input_bytes_per_query: 64,
                    output_bytes_per_query: 8,
                },
            },
            kind: MetricKind::RegionExecutionNsPerVisit,
            origin: MetricOrigin::Runtime,
            sequence,
            value: 13,
        }
    }

    #[test]
    fn stable_records_round_trip_in_ring_order() {
        let expected = [
            sample(4, MetricKind::ExecutionNsPerQuery),
            sample(5, MetricKind::RuntimeHint(91)),
        ];
        let mut bytes = Vec::new();
        for sample in &expected {
            bytes.extend(KprobeRingBuffer::encode(sample).unwrap());
        }
        let mut decoded = KprobeRingBuffer::decode(&bytes).unwrap();
        for mut expected in expected {
            expected.origin = MetricOrigin::KernelProbe;
            assert_eq!(decoded.next_sample().unwrap(), Some(expected));
        }
        assert_eq!(decoded.next_sample().unwrap(), None);
    }

    #[test]
    fn one_ring_carries_all_three_planner_boundaries() {
        let mut bytes = KprobeRingBuffer::encode(&sample(
            1,
            MetricKind::ExecutionNsPerQuery,
        ))
        .unwrap();
        bytes.extend(
            KprobeRingBuffer::encode_activation(&activation_sample(2)).unwrap(),
        );
        bytes.extend(
            KprobeRingBuffer::encode_region(&region_sample(3)).unwrap(),
        );
        let mut decoded = KprobeRingBuffer::decode(&bytes).unwrap();

        let mut expected = sample(1, MetricKind::ExecutionNsPerQuery);
        expected.origin = MetricOrigin::KernelProbe;
        assert_eq!(decoded.next_sample().unwrap(), Some(expected));
        assert_eq!(decoded.next_sample().unwrap(), None);

        let mut expected = activation_sample(2);
        expected.origin = MetricOrigin::KernelProbe;
        assert_eq!(decoded.next_activation_sample().unwrap(), Some(expected));
        assert_eq!(decoded.next_activation_sample().unwrap(), None);

        let mut expected = region_sample(3);
        expected.origin = MetricOrigin::KernelProbe;
        assert_eq!(decoded.next_region_sample().unwrap(), Some(expected));
        assert_eq!(decoded.next_region_sample().unwrap(), None);
    }

    #[test]
    fn rejects_unknown_versions_before_streaming() {
        let mut bytes = KprobeRingBuffer::encode(&sample(
            1,
            MetricKind::ExecutionNsPerQuery,
        ))
        .unwrap();
        bytes[4] = KPROBE_RECORD_VERSION + 1;
        assert_eq!(
            KprobeRingBuffer::decode(&bytes).unwrap_err().kind(),
            KernelRecordErrorKind::UnsupportedVersion
        );
    }

    #[test]
    fn rejects_a_scope_no_planner_boundary_can_read_back() {
        let mut bytes =
            KprobeRingBuffer::encode_region(&region_sample(1)).unwrap();
        bytes[8] = 3;
        assert_eq!(
            KprobeRingBuffer::decode(&bytes).unwrap_err().kind(),
            KernelRecordErrorKind::InvalidScope
        );

        // A region names its own host authority in the trailer; the optional
        // activation host of the other boundary never travels beside it.
        let mut bytes =
            KprobeRingBuffer::encode_region(&region_sample(1)).unwrap();
        bytes[5] |= 4;
        assert_eq!(
            KprobeRingBuffer::decode(&bytes).unwrap_err().kind(),
            KernelRecordErrorKind::InvalidScope
        );
    }

    #[test]
    fn rejects_a_generation_one_activation_claiming_exact_timing() {
        let mut sample = activation_sample(1);
        sample.activation.runtime_generation = 1;
        let bytes = KprobeRingBuffer::encode_activation(&sample).unwrap();
        assert_eq!(
            KprobeRingBuffer::decode(&bytes).unwrap_err().kind(),
            KernelRecordErrorKind::InvalidIdentity
        );
    }

    #[test]
    fn rejects_a_device_region_that_names_no_runtime_fingerprint() {
        let mut sample = region_sample(1);
        sample.region.activation.runtime_fingerprint = None;
        let bytes = KprobeRingBuffer::encode_region(&sample).unwrap();
        assert_eq!(
            KprobeRingBuffer::decode(&bytes).unwrap_err().kind(),
            KernelRecordErrorKind::MissingIdentity
        );
    }

    #[test]
    fn rejects_a_region_measurement_of_zero() {
        let mut sample = region_sample(1);
        sample.value = 0;
        let bytes = KprobeRingBuffer::encode_region(&sample).unwrap();
        assert_eq!(
            KprobeRingBuffer::decode(&bytes).unwrap_err().kind(),
            KernelRecordErrorKind::InvalidValue
        );
    }
}
