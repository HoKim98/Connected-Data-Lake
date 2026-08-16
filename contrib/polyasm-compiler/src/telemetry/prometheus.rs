//! Prometheus and OpenMetrics text ingestion.

extern crate alloc;

use alloc::{string::String, vec::Vec};
use core::convert::Infallible;

use super::{MetricStream, wire};
use crate::{
    ActivationIdentity, ExecutionLane, ModuleDigest, Workload,
    environment::{
        ActivationTelemetrySample, INTERNAL_VERILOG_EMULATOR_DEVICE,
        MetricKind, MetricOrigin, RegionTelemetryIdentity,
        RegionTelemetrySample, TelemetrySample,
    },
    target::Target,
};

/// A rejected Prometheus/OpenMetrics document.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PrometheusError {
    kind: PrometheusErrorKind,
    line: u32,
}

impl PrometheusError {
    /// Returns the rejected input category.
    #[inline]
    pub const fn kind(self) -> PrometheusErrorKind {
        self.kind
    }

    /// Returns the one-based source line.
    #[inline]
    pub const fn line(self) -> u32 {
        self.line
    }

    const fn new(kind: PrometheusErrorKind, line: u32) -> Self {
        Self { kind, line }
    }
}

/// A Prometheus/OpenMetrics validation failure.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PrometheusErrorKind {
    DuplicateLabel,
    DuplicateSample,
    InvalidLabel,
    InvalidMetric,
    InvalidTarget,
    InvalidValue,
    MissingLabel,
    TrailingData,
}

/// A fully validated external-metric stream.
///
/// Construction validates the complete snapshot before exposing its first
/// sample, so malformed input cannot partially update compiler telemetry.
#[derive(Clone, Debug)]
pub struct PrometheusMetrics {
    activation_samples: Vec<ActivationTelemetrySample>,
    region_samples: Vec<RegionTelemetrySample>,
    samples: Vec<TelemetrySample>,
}

impl PrometheusMetrics {
    /// Decodes one Prometheus or OpenMetrics text exposition.
    pub fn decode(input: &str) -> Result<Self, PrometheusError> {
        let mut samples = Vec::new();
        let mut activation_samples = Vec::new();
        let mut region_samples = Vec::new();
        let mut eof = false;
        for (index, source) in input.lines().enumerate() {
            let line_number = u32::try_from(index + 1).unwrap_or(u32::MAX);
            let line = source.trim();
            if line.is_empty() {
                continue;
            }
            if eof {
                return Err(PrometheusError::new(
                    PrometheusErrorKind::TrailingData,
                    line_number,
                ));
            }
            if line == "# EOF" {
                eof = true;
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            match parse_sample(line, line_number)? {
                PrometheusSample::Activation(sample) => {
                    if activation_samples.iter().any(
                        |existing: &ActivationTelemetrySample| {
                            existing.activation == sample.activation
                                && existing.host == sample.host
                                && existing.kind == sample.kind
                                && existing.sequence == sample.sequence
                        },
                    ) {
                        return Err(PrometheusError::new(
                            PrometheusErrorKind::DuplicateSample,
                            line_number,
                        ));
                    }
                    activation_samples.push(sample)
                }
                PrometheusSample::Region(sample) => {
                    if region_samples.iter().any(
                        |existing: &RegionTelemetrySample| {
                            existing.region == sample.region
                                && existing.kind == sample.kind
                                && existing.sequence == sample.sequence
                        },
                    ) {
                        return Err(PrometheusError::new(
                            PrometheusErrorKind::DuplicateSample,
                            line_number,
                        ));
                    }
                    region_samples.push(sample)
                }
                PrometheusSample::Target(sample) => {
                    if samples.iter().any(|existing: &TelemetrySample| {
                        existing.target == sample.target
                            && existing.device == sample.device
                            && existing.kind == sample.kind
                            && existing.sequence == sample.sequence
                    }) {
                        return Err(PrometheusError::new(
                            PrometheusErrorKind::DuplicateSample,
                            line_number,
                        ));
                    }
                    samples.push(sample)
                }
            }
        }
        samples.reverse();
        activation_samples.reverse();
        region_samples.reverse();
        Ok(Self {
            activation_samples,
            region_samples,
            samples,
        })
    }

    /// Returns all validated samples in exposition order.
    pub fn samples(&self) -> impl DoubleEndedIterator<Item = &TelemetrySample> {
        self.samples.iter().rev()
    }

    /// Returns exact lane/runtime observations in exposition order.
    pub fn activation_samples(
        &self,
    ) -> impl DoubleEndedIterator<Item = &ActivationTelemetrySample> {
        self.activation_samples.iter().rev()
    }

    /// Returns exact closed-region observations in exposition order.
    pub fn region_samples(
        &self,
    ) -> impl DoubleEndedIterator<Item = &RegionTelemetrySample> {
        self.region_samples.iter().rev()
    }
}

impl MetricStream for PrometheusMetrics {
    type Error = Infallible;

    #[inline]
    fn next_sample(&mut self) -> Result<Option<TelemetrySample>, Self::Error> {
        Ok(self.samples.pop())
    }
}

#[derive(Default)]
struct Labels {
    artifact: Option<String>,
    block: Option<String>,
    device: Option<String>,
    function: Option<String>,
    host: Option<String>,
    input_bytes_per_query: Option<String>,
    lane: Option<String>,
    output_bytes_per_query: Option<String>,
    queries: Option<String>,
    runtime_fingerprint: Option<String>,
    runtime_generation: Option<String>,
    runtime_hint: Option<String>,
    sequence: Option<String>,
    target: Option<String>,
    transport: Option<String>,
}

impl Labels {
    fn insert(
        &mut self,
        key: &str,
        value: String,
    ) -> Result<(), PrometheusErrorKind> {
        let output = match key {
            "artifact" => &mut self.artifact,
            "block" => &mut self.block,
            "device" => &mut self.device,
            "function" => &mut self.function,
            "host" => &mut self.host,
            "input_bytes_per_query" => &mut self.input_bytes_per_query,
            "lane" => &mut self.lane,
            "output_bytes_per_query" => &mut self.output_bytes_per_query,
            "queries" => &mut self.queries,
            "runtime_fingerprint" => &mut self.runtime_fingerprint,
            "runtime_generation" => &mut self.runtime_generation,
            "runtime_hint" => &mut self.runtime_hint,
            "sequence" => &mut self.sequence,
            "target" => &mut self.target,
            "transport" => &mut self.transport,
            _ => return Err(PrometheusErrorKind::InvalidLabel),
        };
        if output.replace(value).is_some() {
            return Err(PrometheusErrorKind::DuplicateLabel);
        }
        Ok(())
    }
}

enum PrometheusSample {
    Activation(ActivationTelemetrySample),
    Region(RegionTelemetrySample),
    Target(TelemetrySample),
}

fn parse_sample(
    line: &str,
    line_number: u32,
) -> Result<PrometheusSample, PrometheusError> {
    let open = line.find('{').ok_or_else(|| {
        PrometheusError::new(PrometheusErrorKind::MissingLabel, line_number)
    })?;
    let close =
        line.rfind('}')
            .filter(|close| *close > open)
            .ok_or_else(|| {
                PrometheusError::new(
                    PrometheusErrorKind::InvalidLabel,
                    line_number,
                )
            })?;
    let name = &line[..open];
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(PrometheusError::new(
            PrometheusErrorKind::InvalidMetric,
            line_number,
        ));
    }
    let value = parse_value(&line[close + 1..]).ok_or_else(|| {
        PrometheusError::new(PrometheusErrorKind::InvalidValue, line_number)
    })?;
    let labels = parse_labels(&line[open + 1..close])
        .map_err(|kind| PrometheusError::new(kind, line_number))?;
    let sequence = labels
        .sequence
        .as_deref()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| {
            PrometheusError::new(PrometheusErrorKind::MissingLabel, line_number)
        })?;
    let target = labels
        .target
        .as_deref()
        .and_then(wire::parse_target)
        .ok_or_else(|| {
            PrometheusError::new(
                PrometheusErrorKind::InvalidTarget,
                line_number,
            )
        })?;
    let runtime_hint = labels
        .runtime_hint
        .as_deref()
        .map(str::parse)
        .transpose()
        .map_err(|_| {
            PrometheusError::new(PrometheusErrorKind::InvalidLabel, line_number)
        })?;
    let kind = wire::parse_metric(name, runtime_hint).ok_or_else(|| {
        PrometheusError::new(PrometheusErrorKind::InvalidMetric, line_number)
    })?;
    if labels.device.as_deref() == Some("") {
        return Err(PrometheusError::new(
            PrometheusErrorKind::InvalidLabel,
            line_number,
        ));
    }
    let activation_labels = [
        labels.lane.is_some(),
        labels.runtime_generation.is_some(),
        labels.transport.is_some(),
    ];
    let region_labels = [
        labels.artifact.is_some(),
        labels.block.is_some(),
        labels.function.is_some(),
        labels.input_bytes_per_query.is_some(),
        labels.output_bytes_per_query.is_some(),
        labels.queries.is_some(),
    ];
    if region_labels.iter().any(|present| *present)
        && (!region_labels.iter().all(|present| *present)
            || labels.host.is_none()
            || !activation_labels.iter().all(|present| *present))
    {
        return Err(PrometheusError::new(
            PrometheusErrorKind::MissingLabel,
            line_number,
        ));
    }
    if activation_labels.iter().any(|present| *present) {
        if !activation_labels.iter().all(|present| *present) {
            return Err(PrometheusError::new(
                PrometheusErrorKind::MissingLabel,
                line_number,
            ));
        }
        let lane = labels
            .lane
            .as_deref()
            .and_then(parse_lane)
            .filter(|lane| {
                lane_matches_target(*lane, &target, labels.device.as_deref())
            })
            .ok_or_else(|| {
                PrometheusError::new(
                    PrometheusErrorKind::InvalidLabel,
                    line_number,
                )
            })?;
        let runtime_generation = labels
            .runtime_generation
            .as_deref()
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| {
                PrometheusError::new(
                    PrometheusErrorKind::InvalidLabel,
                    line_number,
                )
            })?;
        if runtime_generation < 2
            && matches!(
                kind,
                MetricKind::ExecutionSetupNs
                    | MetricKind::RegionExecutionNsPerVisit
                    | MetricKind::RegionPreparationNs
            )
        {
            return Err(PrometheusError::new(
                PrometheusErrorKind::InvalidLabel,
                line_number,
            ));
        }
        let runtime_fingerprint_present = labels.runtime_fingerprint.is_some();
        let runtime_fingerprint = labels
            .runtime_fingerprint
            .as_deref()
            .and_then(parse_artifact)
            .filter(|fingerprint| *fingerprint != ModuleDigest::ZERO);
        if runtime_fingerprint_present && runtime_fingerprint.is_none() {
            return Err(PrometheusError::new(
                PrometheusErrorKind::InvalidLabel,
                line_number,
            ));
        }
        let runtime_fingerprint_required = runtime_generation >= 2
            && (lane == ExecutionLane::EbpfKernel
                || (labels.device.is_some()
                    && matches!(
                        lane,
                        ExecutionLane::OtherDevice
                            | ExecutionLane::VerilogDevice
                    )));
        if runtime_fingerprint_required != runtime_fingerprint_present {
            return Err(PrometheusError::new(
                PrometheusErrorKind::MissingLabel,
                line_number,
            ));
        }
        let transport = labels
            .transport
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                PrometheusError::new(
                    PrometheusErrorKind::InvalidLabel,
                    line_number,
                )
            })?;
        let activation = ActivationIdentity {
            device: labels.device,
            lane,
            runtime_fingerprint,
            runtime_generation,
            target,
            transport,
        };
        if region_labels.iter().all(|present| *present) {
            if !matches!(
                kind,
                MetricKind::RegionExecutionNsPerVisit
                    | MetricKind::RegionPreparationNs
            ) {
                return Err(PrometheusError::new(
                    PrometheusErrorKind::InvalidMetric,
                    line_number,
                ));
            }
            if value == 0 {
                return Err(PrometheusError::new(
                    PrometheusErrorKind::InvalidValue,
                    line_number,
                ));
            }
            let number = |value: Option<String>| {
                value
                    .as_deref()
                    .and_then(|value| value.parse::<u64>().ok())
                    .ok_or_else(|| {
                        PrometheusError::new(
                            PrometheusErrorKind::InvalidLabel,
                            line_number,
                        )
                    })
            };
            let artifact = labels
                .artifact
                .as_deref()
                .and_then(parse_artifact)
                .filter(|artifact| *artifact != ModuleDigest::ZERO)
                .ok_or_else(|| {
                    PrometheusError::new(
                        PrometheusErrorKind::InvalidLabel,
                        line_number,
                    )
                })?;
            let block = u32::try_from(number(labels.block)?).map_err(|_| {
                PrometheusError::new(
                    PrometheusErrorKind::InvalidLabel,
                    line_number,
                )
            })?;
            let function =
                u32::try_from(number(labels.function)?).map_err(|_| {
                    PrometheusError::new(
                        PrometheusErrorKind::InvalidLabel,
                        line_number,
                    )
                })?;
            let host = labels
                .host
                .as_deref()
                .and_then(parse_artifact)
                .filter(|host| *host != ModuleDigest::ZERO)
                .ok_or_else(|| {
                    PrometheusError::new(
                        PrometheusErrorKind::InvalidLabel,
                        line_number,
                    )
                })?;
            let queries = number(labels.queries)?;
            if queries == 0 {
                return Err(PrometheusError::new(
                    PrometheusErrorKind::InvalidLabel,
                    line_number,
                ));
            }
            return Ok(PrometheusSample::Region(RegionTelemetrySample {
                region: RegionTelemetryIdentity {
                    activation,
                    artifact,
                    block,
                    function,
                    host,
                    workload: Workload {
                        queries,
                        input_bytes_per_query: number(
                            labels.input_bytes_per_query,
                        )?,
                        output_bytes_per_query: number(
                            labels.output_bytes_per_query,
                        )?,
                    },
                },
                kind,
                origin: MetricOrigin::External,
                sequence,
                value,
            }));
        }
        if matches!(
            kind,
            MetricKind::RegionExecutionNsPerVisit
                | MetricKind::RegionPreparationNs
        ) {
            return Err(PrometheusError::new(
                PrometheusErrorKind::MissingLabel,
                line_number,
            ));
        }
        let host = match labels.host.as_deref() {
            Some(host) => Some(
                parse_artifact(host)
                    .filter(|host| *host != ModuleDigest::ZERO)
                    .ok_or_else(|| {
                        PrometheusError::new(
                            PrometheusErrorKind::InvalidLabel,
                            line_number,
                        )
                    })?,
            ),
            None => None,
        };
        match (kind, host) {
            (MetricKind::ExecutionSetupNs, None) => {
                return Err(PrometheusError::new(
                    PrometheusErrorKind::MissingLabel,
                    line_number,
                ));
            }
            (MetricKind::ExecutionSetupNs, Some(_)) if value == 0 => {
                return Err(PrometheusError::new(
                    PrometheusErrorKind::InvalidValue,
                    line_number,
                ));
            }
            (MetricKind::ExecutionSetupNs, Some(_)) => {}
            (_, Some(_)) => {
                return Err(PrometheusError::new(
                    PrometheusErrorKind::InvalidMetric,
                    line_number,
                ));
            }
            (_, None) => {}
        }
        return Ok(PrometheusSample::Activation(ActivationTelemetrySample {
            activation,
            host,
            kind,
            origin: MetricOrigin::External,
            sequence,
            value,
        }));
    }
    if region_labels.iter().any(|present| *present)
        || labels.host.is_some()
        || labels.runtime_fingerprint.is_some()
        || matches!(
            kind,
            MetricKind::RegionExecutionNsPerVisit
                | MetricKind::RegionPreparationNs
        )
    {
        return Err(PrometheusError::new(
            PrometheusErrorKind::MissingLabel,
            line_number,
        ));
    }
    Ok(PrometheusSample::Target(TelemetrySample {
        sequence,
        origin: MetricOrigin::External,
        kind,
        target,
        device: labels.device,
        value,
    }))
}

fn parse_artifact(value: &str) -> Option<ModuleDigest> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut words = [0_u64; 4];
    for (index, word) in words.iter_mut().enumerate() {
        *word = u64::from_str_radix(&value[index * 16..(index + 1) * 16], 16)
            .ok()?;
    }
    Some(ModuleDigest::from_words(words))
}

fn parse_lane(value: &str) -> Option<ExecutionLane> {
    match value {
        "ebpf-kernel" => Some(ExecutionLane::EbpfKernel),
        "ebpf-user" => Some(ExecutionLane::EbpfUser),
        "other-device" => Some(ExecutionLane::OtherDevice),
        "verilog-device" => Some(ExecutionLane::VerilogDevice),
        "verilog-emulator" => Some(ExecutionLane::VerilogEmulator),
        "wasm" => Some(ExecutionLane::Wasm),
        _ => None,
    }
}

fn lane_matches_target(
    lane: ExecutionLane,
    target: &Target,
    device: Option<&str>,
) -> bool {
    match lane {
        ExecutionLane::EbpfKernel => {
            device.is_none() && matches!(target, Target::Ebpf | Target::Xdp)
        }
        ExecutionLane::EbpfUser => device.is_none() && *target == Target::Ebpf,
        ExecutionLane::VerilogEmulator => {
            device == Some(INTERNAL_VERILOG_EMULATOR_DEVICE)
                && matches!(target, Target::Verilog(_))
        }
        ExecutionLane::VerilogDevice => {
            device.is_some() && matches!(target, Target::Verilog(_))
        }
        ExecutionLane::Wasm => device.is_none() && *target == Target::Wasm,
        ExecutionLane::OtherDevice => match target {
            Target::Ebpf | Target::Xdp => device.is_some(),
            Target::Native(_) => device.is_none(),
            Target::Rust => true,
            Target::Verilog(_) | Target::Wasm => false,
            _ => device.is_some(),
        },
    }
}

fn parse_labels(input: &str) -> Result<Labels, PrometheusErrorKind> {
    let mut labels = Labels::default();
    let mut cursor = 0;
    while cursor < input.len() {
        skip_spaces(input, &mut cursor);
        let start = cursor;
        while input
            .as_bytes()
            .get(cursor)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            cursor += 1;
        }
        if cursor == start {
            return Err(PrometheusErrorKind::InvalidLabel);
        }
        let key = &input[start..cursor];
        skip_spaces(input, &mut cursor);
        if input.as_bytes().get(cursor) != Some(&b'=') {
            return Err(PrometheusErrorKind::InvalidLabel);
        }
        cursor += 1;
        skip_spaces(input, &mut cursor);
        let value = parse_quoted(input, &mut cursor)?;
        labels.insert(key, value)?;
        skip_spaces(input, &mut cursor);
        match input.as_bytes().get(cursor) {
            Some(b',') => cursor += 1,
            None => break,
            _ => return Err(PrometheusErrorKind::InvalidLabel),
        }
    }
    Ok(labels)
}

fn parse_quoted(
    input: &str,
    cursor: &mut usize,
) -> Result<String, PrometheusErrorKind> {
    if input.as_bytes().get(*cursor) != Some(&b'"') {
        return Err(PrometheusErrorKind::InvalidLabel);
    }
    *cursor += 1;
    let mut output = String::new();
    loop {
        let value = input
            .get(*cursor..)
            .and_then(|tail| tail.chars().next())
            .ok_or(PrometheusErrorKind::InvalidLabel)?;
        *cursor += value.len_utf8();
        match value {
            '"' => return Ok(output),
            '\\' => {
                let escaped = input
                    .get(*cursor..)
                    .and_then(|tail| tail.chars().next())
                    .ok_or(PrometheusErrorKind::InvalidLabel)?;
                *cursor += escaped.len_utf8();
                output.push(match escaped {
                    '\\' => '\\',
                    '"' => '"',
                    'n' => '\n',
                    _ => return Err(PrometheusErrorKind::InvalidLabel),
                });
            }
            value if value.is_control() => {
                return Err(PrometheusErrorKind::InvalidLabel);
            }
            value => output.push(value),
        }
    }
}

fn parse_value(input: &str) -> Option<u64> {
    let mut fields = input.split_ascii_whitespace();
    let value = fields.next()?.parse().ok()?;
    fields.next().is_none().then_some(value)
}

fn skip_spaces(input: &str, cursor: &mut usize) {
    while input
        .as_bytes()
        .get(*cursor)
        .is_some_and(u8::is_ascii_whitespace)
    {
        *cursor += 1;
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use super::{PrometheusErrorKind, PrometheusMetrics};
    use crate::{
        ExecutionLane, ModuleDigest, Workload,
        environment::{MetricKind, MetricOrigin, TelemetrySample},
        target::Target,
        telemetry::{MetricStream, collect_metrics},
    };

    #[test]
    fn decodes_prometheus_and_openmetrics_labels() {
        let text = concat!(
            "# TYPE polyasm_execution_ns_per_query gauge\n",
            "polyasm_execution_ns_per_query{target=\"cuda\",",
            "device=\"gpu\\\\0\",sequence=\"7\"} 19\n",
            "polyasm_runtime_hint{target=\"verilog:board-a\",",
            "sequence=\"8\",runtime_hint=\"91\"} 4\n",
            "# EOF\n",
        );
        let mut metrics = PrometheusMetrics::decode(text).unwrap();
        let mut samples = crate::environment::TelemetrySnapshot::default();
        collect_metrics(&mut samples, &mut metrics).unwrap();
        assert_eq!(samples.samples().len(), 2);
        assert_eq!(
            samples.samples()[0],
            TelemetrySample {
                sequence: 7,
                origin: MetricOrigin::External,
                kind: MetricKind::ExecutionNsPerQuery,
                target: Target::Cuda,
                device: Some(String::from("gpu\\0")),
                value: 19,
            }
        );
        assert_eq!(samples.samples()[1].kind, MetricKind::RuntimeHint(91));
    }

    #[test]
    fn rejects_the_whole_document_before_streaming() {
        let malformed = concat!(
            "polyasm_available{target=\"cuda\",sequence=\"1\"} 1\n",
            "polyasm_available{target=\"cuda\",sequence=\"2\",",
            "unknown=\"label\"} 0\n",
        );
        let error = PrometheusMetrics::decode(malformed).unwrap_err();
        assert_eq!(error.kind(), PrometheusErrorKind::InvalidLabel);
        assert_eq!(error.line(), 2);
    }

    #[test]
    fn metric_stream_is_infallible_after_validation() {
        let mut metrics = PrometheusMetrics::decode(
            "polyasm_available{target=\"ebpf\",sequence=\"1\"} 1",
        )
        .unwrap();
        assert_eq!(
            metrics.next_sample().unwrap().unwrap().target,
            Target::Ebpf
        );
        assert_eq!(metrics.next_sample().unwrap(), None);
    }

    #[test]
    fn decodes_exact_activation_and_region_identities() {
        let artifact = concat!(
            "0000000000000001",
            "0000000000000002",
            "0000000000000003",
            "0000000000000004",
        );
        let text = alloc::format!(
            concat!(
                "polyasm_available{{target=\"ebpf\",lane=\"ebpf-user\",",
                "runtime_generation=\"2\",transport=\"user-region\",",
                "sequence=\"7\"}} 1\n",
                "polyasm_region_execution_ns_per_visit{{target=\"wasm\",",
                "lane=\"wasm\",runtime_generation=\"2\",",
                "transport=\"wasm-region\",artifact=\"{}\",",
                "host=\"00000000000000050000000000000006",
                "00000000000000070000000000000008\",",
                "function=\"3\",block=\"4\",queries=\"5\",",
                "input_bytes_per_query=\"6\",",
                "output_bytes_per_query=\"7\",sequence=\"8\"}} 9\n",
            ),
            artifact,
        );
        let metrics = PrometheusMetrics::decode(&text).unwrap();
        let activation = metrics.activation_samples().next().unwrap();
        assert_eq!(activation.activation.lane, ExecutionLane::EbpfUser);
        assert_eq!(activation.activation.runtime_generation, 2);
        assert_eq!(activation.activation.transport, "user-region");
        let region = metrics.region_samples().next().unwrap();
        assert_eq!(region.kind, MetricKind::RegionExecutionNsPerVisit);
        assert_eq!(
            region.region.artifact,
            ModuleDigest::from_words([1, 2, 3, 4])
        );
        assert_eq!(region.region.function, 3);
        assert_eq!(region.region.block, 4);
        assert_eq!(region.region.host, ModuleDigest::from_words([5, 6, 7, 8]));
        assert_eq!(
            region.region.workload,
            Workload {
                queries: 5,
                input_bytes_per_query: 6,
                output_bytes_per_query: 7,
            }
        );
        assert_eq!(region.value, 9);
    }

    #[test]
    fn exact_activation_setup_is_host_bound_positive_and_unique() {
        let line = concat!(
            "polyasm_execution_setup_ns{target=\"ebpf\",",
            "lane=\"ebpf-user\",runtime_generation=\"2\",",
            "transport=\"user-region\",",
            "host=\"00000000000000050000000000000006",
            "00000000000000070000000000000008\",sequence=\"8\"} 9",
        );
        let metrics = PrometheusMetrics::decode(line).unwrap();
        let sample = metrics.activation_samples().next().unwrap();
        assert_eq!(sample.kind, MetricKind::ExecutionSetupNs);
        assert_eq!(sample.host, Some(ModuleDigest::from_words([5, 6, 7, 8])));
        assert_eq!(sample.value, 9);

        let duplicate = alloc::format!("{line}\n{line}");
        assert_eq!(
            PrometheusMetrics::decode(&duplicate).unwrap_err().kind(),
            PrometheusErrorKind::DuplicateSample,
        );
        let zero = line.replace("} 9", "} 0");
        assert_eq!(
            PrometheusMetrics::decode(&zero).unwrap_err().kind(),
            PrometheusErrorKind::InvalidValue,
        );
        let wrong_metric = line.replace(
            "polyasm_execution_setup_ns",
            "polyasm_execution_ns_per_query",
        );
        assert_eq!(
            PrometheusMetrics::decode(&wrong_metric).unwrap_err().kind(),
            PrometheusErrorKind::InvalidMetric,
        );

        let missing_host = line.replace(
            concat!(
                "host=\"00000000000000050000000000000006",
                "00000000000000070000000000000008\","
            ),
            "",
        );
        assert_eq!(
            PrometheusMetrics::decode(&missing_host).unwrap_err().kind(),
            PrometheusErrorKind::MissingLabel,
        );
        let host_on_available =
            line.replace("polyasm_execution_setup_ns", "polyasm_available");
        assert_eq!(
            PrometheusMetrics::decode(&host_on_available)
                .unwrap_err()
                .kind(),
            PrometheusErrorKind::InvalidMetric,
        );
        let zero_host = line.replace(
            concat!(
                "00000000000000050000000000000006",
                "00000000000000070000000000000008",
            ),
            concat!(
                "00000000000000000000000000000000",
                "00000000000000000000000000000000",
            ),
        );
        assert_eq!(
            PrometheusMetrics::decode(&zero_host).unwrap_err().kind(),
            PrometheusErrorKind::InvalidLabel,
        );
        let canonical_host = concat!(
            "abcdef0123456789",
            "abcdef0123456789",
            "abcdef0123456789",
            "abcdef0123456789",
        );
        let lowercase_host = line.replace(
            concat!(
                "00000000000000050000000000000006",
                "00000000000000070000000000000008",
            ),
            canonical_host,
        );
        PrometheusMetrics::decode(&lowercase_host).unwrap();
        let uppercase_host = lowercase_host
            .replace(canonical_host, &canonical_host.to_ascii_uppercase());
        assert_eq!(
            PrometheusMetrics::decode(&uppercase_host)
                .unwrap_err()
                .kind(),
            PrometheusErrorKind::InvalidLabel,
        );
    }

    #[test]
    fn decodes_device_backed_ebpf_other_device_identity() {
        let text = concat!(
            "polyasm_region_execution_ns_per_visit{target=\"ebpf\",",
            "device=\"dra-ebpf0\",lane=\"other-device\",",
            "runtime_fingerprint=\"0000000000000009000000000000000a",
            "000000000000000b000000000000000c\",",
            "runtime_generation=\"2\",transport=\"dra-ebpf\",",
            "artifact=\"00000000000000010000000000000002",
            "00000000000000030000000000000004\",",
            "host=\"00000000000000050000000000000006",
            "00000000000000070000000000000008\",",
            "function=\"3\",block=\"4\",queries=\"1\",",
            "input_bytes_per_query=\"0\",",
            "output_bytes_per_query=\"0\",sequence=\"8\"} 9",
        );
        let metrics = PrometheusMetrics::decode(text).unwrap();
        let region = metrics.region_samples().next().unwrap();
        assert_eq!(region.region.activation.lane, ExecutionLane::OtherDevice);
        assert_eq!(
            region.region.activation.runtime_fingerprint,
            Some(ModuleDigest::from_words([9, 10, 11, 12])),
        );
        assert_eq!(
            region.region.activation.device.as_deref(),
            Some("dra-ebpf0")
        );
        let preparation = text.replace(
            "polyasm_region_execution_ns_per_visit",
            "polyasm_region_preparation_ns",
        );
        assert_eq!(
            PrometheusMetrics::decode(&preparation)
                .unwrap()
                .region_samples()
                .next()
                .unwrap()
                .kind,
            MetricKind::RegionPreparationNs,
        );
        let xdp = text.replace("target=\"ebpf\"", "target=\"xdp\"");
        let xdp = PrometheusMetrics::decode(&xdp).unwrap();
        assert_eq!(
            xdp.region_samples()
                .next()
                .unwrap()
                .region
                .activation
                .target,
            Target::Xdp,
        );

        let host_lane = text.replace("device=\"dra-ebpf0\",", "");
        assert_eq!(
            PrometheusMetrics::decode(&host_lane).unwrap_err().kind(),
            PrometheusErrorKind::InvalidLabel,
        );

        let missing_runtime = text.replace(
            concat!(
                "runtime_fingerprint=\"0000000000000009000000000000000a",
                "000000000000000b000000000000000c\",",
            ),
            "",
        );
        assert_eq!(
            PrometheusMetrics::decode(&missing_runtime)
                .unwrap_err()
                .kind(),
            PrometheusErrorKind::MissingLabel,
        );
        let uppercase_runtime = text.replace(
            concat!(
                "0000000000000009000000000000000a",
                "000000000000000b000000000000000c",
            ),
            concat!(
                "0000000000000009000000000000000A",
                "000000000000000B000000000000000C",
            ),
        );
        assert_eq!(
            PrometheusMetrics::decode(&uppercase_runtime)
                .unwrap_err()
                .kind(),
            PrometheusErrorKind::InvalidLabel,
        );
        let zero_runtime = text.replace(
            concat!(
                "0000000000000009000000000000000a",
                "000000000000000b000000000000000c",
            ),
            concat!(
                "00000000000000000000000000000000",
                "00000000000000000000000000000000",
            ),
        );
        assert_eq!(
            PrometheusMetrics::decode(&zero_runtime).unwrap_err().kind(),
            PrometheusErrorKind::InvalidLabel,
        );
    }

    #[test]
    fn runtime_fingerprint_is_required_only_for_exact_runtime_authorities() {
        let fingerprint = concat!(
            "00000000000000010000000000000002",
            "00000000000000030000000000000004",
        );
        let kernel = alloc::format!(
            concat!(
                "polyasm_available{{target=\"ebpf\",lane=\"ebpf-kernel\",",
                "runtime_fingerprint=\"{}\",runtime_generation=\"2\",",
                "transport=\"linux-kernel-raw-bpf-v1\",sequence=\"1\"}} 1",
            ),
            fingerprint,
        );
        PrometheusMetrics::decode(&kernel).unwrap();
        let fingerprint_label =
            alloc::format!("runtime_fingerprint=\"{fingerprint}\",");
        let missing = kernel.replace(fingerprint_label.as_str(), "");
        assert_eq!(
            PrometheusMetrics::decode(&missing).unwrap_err().kind(),
            PrometheusErrorKind::MissingLabel,
        );

        let user = kernel
            .replace("lane=\"ebpf-kernel\"", "lane=\"ebpf-user\"")
            .replace(
                "transport=\"linux-kernel-raw-bpf-v1\"",
                "transport=\"user-region\"",
            );
        assert_eq!(
            PrometheusMetrics::decode(&user).unwrap_err().kind(),
            PrometheusErrorKind::MissingLabel,
        );
        let legacy_kernel = missing
            .replace("runtime_generation=\"2\"", "runtime_generation=\"1\"");
        PrometheusMetrics::decode(&legacy_kernel).unwrap();
    }

    #[test]
    fn rejects_lane_device_shapes_that_no_planner_can_emit() {
        for text in [
            concat!(
                "polyasm_available{target=\"ebpf\",device=\"dra0\",",
                "lane=\"ebpf-kernel\",runtime_generation=\"2\",",
                "transport=\"kernel\",sequence=\"1\"} 1",
            ),
            concat!(
                "polyasm_available{target=\"ebpf\",device=\"dra0\",",
                "lane=\"ebpf-user\",runtime_generation=\"2\",",
                "transport=\"user\",sequence=\"1\"} 1",
            ),
            concat!(
                "polyasm_available{target=\"wasm\",device=\"cpu0\",",
                "lane=\"wasm\",runtime_generation=\"2\",",
                "transport=\"wasm\",sequence=\"1\"} 1",
            ),
            concat!(
                "polyasm_available{target=\"verilog:board\",",
                "lane=\"verilog-emulator\",runtime_generation=\"2\",",
                "transport=\"emulator\",sequence=\"1\"} 1",
            ),
            concat!(
                "polyasm_available{target=\"verilog:board\",",
                "device=\"external-cpu\",lane=\"verilog-emulator\",",
                "runtime_generation=\"2\",transport=\"emulator\",",
                "sequence=\"1\"} 1",
            ),
            concat!(
                "polyasm_available{target=\"verilog:board\",",
                "lane=\"verilog-device\",runtime_generation=\"2\",",
                "transport=\"device\",sequence=\"1\"} 1",
            ),
            concat!(
                "polyasm_available{target=\"native:x86_64\",",
                "device=\"cpu0\",lane=\"other-device\",",
                "runtime_generation=\"2\",transport=\"native\",",
                "sequence=\"1\"} 1",
            ),
            concat!(
                "polyasm_available{target=\"cuda\",",
                "lane=\"other-device\",runtime_generation=\"2\",",
                "transport=\"cuda\",sequence=\"1\"} 1",
            ),
        ] {
            assert_eq!(
                PrometheusMetrics::decode(text).unwrap_err().kind(),
                PrometheusErrorKind::InvalidLabel,
                "accepted impossible activation identity: {text}",
            );
        }
        PrometheusMetrics::decode(concat!(
            "polyasm_available{target=\"native:x86_64\",",
            "lane=\"other-device\",runtime_generation=\"2\",",
            "transport=\"native\",sequence=\"1\"} 1",
        ))
        .unwrap();
    }

    #[test]
    fn exact_region_labels_are_all_or_none_and_positive() {
        let prefix = concat!(
            "polyasm_region_execution_ns_per_visit{target=\"wasm\",",
            "lane=\"wasm\",runtime_generation=\"2\",",
            "transport=\"wasm-region\",",
            "artifact=\"00000000000000010000000000000002",
            "00000000000000030000000000000004\",",
            "host=\"00000000000000050000000000000006",
            "00000000000000070000000000000008\",",
            "function=\"3\",block=\"4\",",
        );
        let partial = alloc::format!(
            "{prefix}queries=\"5\",input_bytes_per_query=\"6\",sequence=\"8\"}} 9"
        );
        assert_eq!(
            PrometheusMetrics::decode(&partial).unwrap_err().kind(),
            PrometheusErrorKind::MissingLabel,
        );
        let zero_queries = alloc::format!(
            concat!(
                "{}queries=\"0\",input_bytes_per_query=\"0\",",
                "output_bytes_per_query=\"0\",sequence=\"8\"}} 9",
            ),
            prefix,
        );
        assert_eq!(
            PrometheusMetrics::decode(&zero_queries).unwrap_err().kind(),
            PrometheusErrorKind::InvalidLabel,
        );
        let zero_value = alloc::format!(
            concat!(
                "{}queries=\"1\",input_bytes_per_query=\"0\",",
                "output_bytes_per_query=\"0\",sequence=\"8\"}} 0",
            ),
            prefix,
        );
        assert_eq!(
            PrometheusMetrics::decode(&zero_value).unwrap_err().kind(),
            PrometheusErrorKind::InvalidValue,
        );
        let legacy_generation = alloc::format!(
            concat!(
                "{}queries=\"1\",input_bytes_per_query=\"0\",",
                "output_bytes_per_query=\"0\",sequence=\"8\"}} 9",
            ),
            prefix.replace(
                "runtime_generation=\"2\"",
                "runtime_generation=\"1\"",
            ),
        );
        assert_eq!(
            PrometheusMetrics::decode(&legacy_generation)
                .unwrap_err()
                .kind(),
            PrometheusErrorKind::InvalidLabel,
        );
        let valid = alloc::format!(
            concat!(
                "{}queries=\"1\",input_bytes_per_query=\"0\",",
                "output_bytes_per_query=\"0\",sequence=\"8\"}} 9",
            ),
            prefix,
        );
        let canonical_artifact = concat!(
            "abcdef0123456789",
            "abcdef0123456789",
            "abcdef0123456789",
            "abcdef0123456789",
        );
        let lowercase_artifact = valid.replace(
            concat!(
                "00000000000000010000000000000002",
                "00000000000000030000000000000004",
            ),
            canonical_artifact,
        );
        PrometheusMetrics::decode(&lowercase_artifact).unwrap();
        let uppercase_artifact = lowercase_artifact.replace(
            canonical_artifact,
            &canonical_artifact.to_ascii_uppercase(),
        );
        assert_eq!(
            PrometheusMetrics::decode(&uppercase_artifact)
                .unwrap_err()
                .kind(),
            PrometheusErrorKind::InvalidLabel,
        );
        for zeroed in [
            valid.replace(
                concat!(
                    "00000000000000010000000000000002",
                    "00000000000000030000000000000004",
                ),
                concat!(
                    "00000000000000000000000000000000",
                    "00000000000000000000000000000000",
                ),
            ),
            valid.replace(
                concat!(
                    "00000000000000050000000000000006",
                    "00000000000000070000000000000008",
                ),
                concat!(
                    "00000000000000000000000000000000",
                    "00000000000000000000000000000000",
                ),
            ),
        ] {
            assert_eq!(
                PrometheusMetrics::decode(&zeroed).unwrap_err().kind(),
                PrometheusErrorKind::InvalidLabel,
            );
        }
    }

    #[test]
    fn rejects_duplicate_exact_region_sequence() {
        let sample = concat!(
            "polyasm_region_execution_ns_per_visit{target=\"wasm\",",
            "lane=\"wasm\",runtime_generation=\"2\",",
            "transport=\"wasm-region\",",
            "artifact=\"00000000000000010000000000000002",
            "00000000000000030000000000000004\",",
            "host=\"00000000000000050000000000000006",
            "00000000000000070000000000000008\",",
            "function=\"3\",block=\"4\",queries=\"1\",",
            "input_bytes_per_query=\"0\",",
            "output_bytes_per_query=\"0\",sequence=\"8\"} 9\n",
        );
        let text = alloc::format!("{sample}{sample}");
        assert_eq!(
            PrometheusMetrics::decode(&text).unwrap_err().kind(),
            PrometheusErrorKind::DuplicateSample,
        );
    }

    #[test]
    fn rejects_conflicting_duplicate_target_sequence() {
        let text = concat!(
            "polyasm_available{target=\"ebpf\",sequence=\"8\"} 1\n",
            "polyasm_available{target=\"ebpf\",sequence=\"8\"} 0\n",
        );
        assert_eq!(
            PrometheusMetrics::decode(text).unwrap_err().kind(),
            PrometheusErrorKind::DuplicateSample,
        );
    }
}
