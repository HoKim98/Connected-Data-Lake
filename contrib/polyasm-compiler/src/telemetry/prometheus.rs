//! Prometheus and OpenMetrics text ingestion.

extern crate alloc;

use alloc::{string::String, vec::Vec};
use core::convert::Infallible;

use super::{MetricStream, wire};
use crate::environment::{MetricOrigin, TelemetrySample};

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
    samples: Vec<TelemetrySample>,
}

impl PrometheusMetrics {
    /// Decodes one Prometheus or OpenMetrics text exposition.
    pub fn decode(input: &str) -> Result<Self, PrometheusError> {
        let mut samples = Vec::new();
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
            samples.push(parse_sample(line, line_number)?);
        }
        samples.reverse();
        Ok(Self { samples })
    }

    /// Returns all validated samples in exposition order.
    pub fn samples(&self) -> impl DoubleEndedIterator<Item = &TelemetrySample> {
        self.samples.iter().rev()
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
    device: Option<String>,
    runtime_hint: Option<String>,
    sequence: Option<String>,
    target: Option<String>,
}

impl Labels {
    fn insert(
        &mut self,
        key: &str,
        value: String,
    ) -> Result<(), PrometheusErrorKind> {
        let output = match key {
            "device" => &mut self.device,
            "runtime_hint" => &mut self.runtime_hint,
            "sequence" => &mut self.sequence,
            "target" => &mut self.target,
            _ => return Err(PrometheusErrorKind::InvalidLabel),
        };
        if output.replace(value).is_some() {
            return Err(PrometheusErrorKind::DuplicateLabel);
        }
        Ok(())
    }
}

fn parse_sample(
    line: &str,
    line_number: u32,
) -> Result<TelemetrySample, PrometheusError> {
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
    Ok(TelemetrySample {
        sequence,
        origin: MetricOrigin::External,
        kind,
        target,
        device: labels.device,
        value,
    })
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
}
