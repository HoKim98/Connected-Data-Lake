#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ReportIdentity {
    pub(super) activation_device: String,
    pub(super) activation_target: String,
    pub(super) block: u32,
    pub(super) device: String,
    pub(super) epoch: u64,
    pub(super) function: u32,
    pub(super) generation: u64,
    pub(super) invocation: u64,
    pub(super) lane: String,
    pub(super) runtime_fingerprint: String,
    pub(super) scope: String,
    pub(super) sequence: u64,
    pub(super) target: String,
    pub(super) transport: String,
}

impl ReportIdentity {
    pub(super) fn from_line(line: &str) -> Self {
        Self {
            activation_device: required_report_field(line, "activation-device")
                .to_owned(),
            activation_target: required_report_field(line, "activation-target")
                .to_owned(),
            block: parse_report_field(line, "block"),
            device: required_report_field(line, "device").to_owned(),
            epoch: parse_report_field(line, "epoch"),
            function: parse_report_field(line, "function"),
            generation: parse_report_field(line, "generation"),
            invocation: parse_report_field(line, "invocation"),
            lane: required_report_field(line, "lane").to_owned(),
            runtime_fingerprint: required_report_field(
                line,
                "runtime-fingerprint",
            )
            .to_owned(),
            scope: required_report_field(line, "scope").to_owned(),
            sequence: parse_report_field(line, "sequence"),
            target: required_report_field(line, "target").to_owned(),
            transport: required_report_field(line, "transport").to_owned(),
        }
    }
}

pub(super) fn required_report_field<'line>(
    line: &'line str,
    field: &str,
) -> &'line str {
    report_field(line, field)
        .unwrap_or_else(|| panic!("report record has no {field} field: {line}"))
}

pub(super) fn parse_report_field<T>(line: &str, field: &str) -> T
where
    T: core::str::FromStr,
    T::Err: core::fmt::Debug,
{
    required_report_field(line, field)
        .parse()
        .unwrap_or_else(|error| {
            panic!("report field {field} is invalid in {line}: {error:?}")
        })
}

pub(super) fn report_field<'line>(
    line: &'line str,
    field: &str,
) -> Option<&'line str> {
    line.split_ascii_whitespace()
        .find_map(|part| part.strip_prefix(field)?.strip_prefix('='))
}
