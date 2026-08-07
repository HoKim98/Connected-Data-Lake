//! Versioned kprobe/eBPF ring-buffer telemetry records.

extern crate alloc;

use alloc::vec::Vec;
use core::{convert::Infallible, str};

use super::{MetricStream, wire};
use crate::environment::{MetricOrigin, TelemetrySample};

/// Stable PolyASM kernel telemetry record magic.
pub const KPROBE_RECORD_MAGIC: [u8; 4] = *b"PLYM";

/// Current stable PolyASM kernel telemetry record version.
pub const KPROBE_RECORD_VERSION: u8 = 1;

const DEVICE_PRESENT: u8 = 1;
const HEADER_LENGTH: usize = 36;

/// A rejected kernel telemetry record sequence.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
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

    const fn new(kind: KernelRecordErrorKind, offset: usize) -> Self {
        Self { kind, offset }
    }
}

/// A stable kernel telemetry record validation failure.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum KernelRecordErrorKind {
    InvalidDevice,
    InvalidFlags,
    InvalidMagic,
    InvalidMetric,
    InvalidTarget,
    InvalidUtf8,
    LengthOverflow,
    Truncated,
    UnsupportedVersion,
}

/// A validated stream of concatenated kprobe/eBPF ring-buffer records.
///
/// Every record is validated before the stream can be consumed. The fixed
/// little-endian header is:
/// `magic[4], version, flags, metric, target, sequence:u64, value:u64,
/// runtime_hint:u64, device_len:u16, target_detail_len:u16`, followed by the
/// UTF-8 device identity and target detail.
#[derive(Clone, Debug)]
pub struct KprobeRingBuffer {
    samples: Vec<TelemetrySample>,
}

impl KprobeRingBuffer {
    /// Decodes a bounded ring-buffer snapshot without partial acceptance.
    pub fn decode(input: &[u8]) -> Result<Self, KernelRecordError> {
        let mut offset = 0;
        let mut samples = Vec::new();
        while offset < input.len() {
            let (sample, consumed) = decode_record(&input[offset..], offset)?;
            samples.push(sample);
            offset = offset.checked_add(consumed).ok_or_else(|| {
                KernelRecordError::new(
                    KernelRecordErrorKind::LengthOverflow,
                    offset,
                )
            })?;
        }
        samples.reverse();
        Ok(Self { samples })
    }

    /// Encodes one sample using the stable record version.
    pub fn encode(
        sample: &TelemetrySample,
    ) -> Result<Vec<u8>, KernelRecordError> {
        let (metric, runtime_hint) = wire::encode_metric(sample.kind);
        let (target, detail) = wire::encode_target(&sample.target);
        let detail = detail.unwrap_or_default().as_bytes();
        let device = sample.device.as_deref().unwrap_or_default().as_bytes();
        if sample.device.is_some() && device.is_empty() {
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
        let device_length = u16::try_from(device.len()).map_err(|_| {
            KernelRecordError::new(KernelRecordErrorKind::LengthOverflow, 0)
        })?;
        let detail_length = u16::try_from(detail.len()).map_err(|_| {
            KernelRecordError::new(KernelRecordErrorKind::LengthOverflow, 0)
        })?;
        let capacity = HEADER_LENGTH
            .checked_add(device.len())
            .and_then(|length| length.checked_add(detail.len()))
            .ok_or_else(|| {
                KernelRecordError::new(KernelRecordErrorKind::LengthOverflow, 0)
            })?;
        let mut output = Vec::with_capacity(capacity);
        output.extend_from_slice(&KPROBE_RECORD_MAGIC);
        output.push(KPROBE_RECORD_VERSION);
        output.push(u8::from(sample.device.is_some()));
        output.push(metric);
        output.push(target);
        output.extend_from_slice(&sample.sequence.to_le_bytes());
        output.extend_from_slice(&sample.value.to_le_bytes());
        output.extend_from_slice(&runtime_hint.to_le_bytes());
        output.extend_from_slice(&device_length.to_le_bytes());
        output.extend_from_slice(&detail_length.to_le_bytes());
        output.extend_from_slice(device);
        output.extend_from_slice(detail);
        Ok(output)
    }

    /// Returns all validated samples in producer order.
    pub fn samples(&self) -> impl DoubleEndedIterator<Item = &TelemetrySample> {
        self.samples.iter().rev()
    }
}

impl MetricStream for KprobeRingBuffer {
    type Error = Infallible;

    #[inline]
    fn next_sample(&mut self) -> Result<Option<TelemetrySample>, Self::Error> {
        Ok(self.samples.pop())
    }
}

fn decode_record(
    input: &[u8],
    offset: usize,
) -> Result<(TelemetrySample, usize), KernelRecordError> {
    if input.len() < HEADER_LENGTH {
        return Err(KernelRecordError::new(
            KernelRecordErrorKind::Truncated,
            offset,
        ));
    }
    if input[..4] != KPROBE_RECORD_MAGIC {
        return Err(KernelRecordError::new(
            KernelRecordErrorKind::InvalidMagic,
            offset,
        ));
    }
    if input[4] != KPROBE_RECORD_VERSION {
        return Err(KernelRecordError::new(
            KernelRecordErrorKind::UnsupportedVersion,
            offset,
        ));
    }
    let flags = input[5];
    if flags & !DEVICE_PRESENT != 0 {
        return Err(KernelRecordError::new(
            KernelRecordErrorKind::InvalidFlags,
            offset,
        ));
    }
    let sequence = u64::from_le_bytes(input[8..16].try_into().unwrap());
    let value = u64::from_le_bytes(input[16..24].try_into().unwrap());
    let runtime_hint = u64::from_le_bytes(input[24..32].try_into().unwrap());
    let device_length =
        usize::from(u16::from_le_bytes(input[32..34].try_into().unwrap()));
    let detail_length =
        usize::from(u16::from_le_bytes(input[34..36].try_into().unwrap()));
    if (flags & DEVICE_PRESENT == 0) != (device_length == 0) {
        return Err(KernelRecordError::new(
            KernelRecordErrorKind::InvalidDevice,
            offset,
        ));
    }
    let length = HEADER_LENGTH
        .checked_add(device_length)
        .and_then(|length| length.checked_add(detail_length))
        .ok_or_else(|| {
            KernelRecordError::new(
                KernelRecordErrorKind::LengthOverflow,
                offset,
            )
        })?;
    if input.len() < length {
        return Err(KernelRecordError::new(
            KernelRecordErrorKind::Truncated,
            offset,
        ));
    }
    let device_end = HEADER_LENGTH + device_length;
    let device =
        str::from_utf8(&input[HEADER_LENGTH..device_end]).map_err(|_| {
            KernelRecordError::new(KernelRecordErrorKind::InvalidUtf8, offset)
        })?;
    let detail = str::from_utf8(&input[device_end..length]).map_err(|_| {
        KernelRecordError::new(KernelRecordErrorKind::InvalidUtf8, offset)
    })?;
    let kind =
        wire::decode_metric(input[6], runtime_hint).ok_or_else(|| {
            KernelRecordError::new(KernelRecordErrorKind::InvalidMetric, offset)
        })?;
    let target = wire::decode_target(input[7], detail).ok_or_else(|| {
        KernelRecordError::new(KernelRecordErrorKind::InvalidTarget, offset)
    })?;
    Ok((
        TelemetrySample {
            sequence,
            origin: MetricOrigin::KernelProbe,
            kind,
            target,
            device: (flags & DEVICE_PRESENT != 0).then(|| device.into()),
            value,
        },
        length,
    ))
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec::Vec};

    use super::{
        KPROBE_RECORD_VERSION, KernelRecordErrorKind, KprobeRingBuffer,
    };
    use crate::{
        environment::{MetricKind, MetricOrigin, TelemetrySample},
        target::Target,
        telemetry::MetricStream,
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
}
