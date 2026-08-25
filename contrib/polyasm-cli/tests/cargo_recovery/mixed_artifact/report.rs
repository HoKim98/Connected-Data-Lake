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
        assert!(
            report_schema_is_exact(line),
            "report record differs from its producer schema: {line}",
        );
        Self {
            activation_device: required_report_field(line, "activation-device")
                .to_owned(),
            activation_target: required_report_field(line, "activation-target")
                .to_owned(),
            block: parse_canonical_u32_report_field(line, "block"),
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

const EXECUTED_FIELDS: &[&str] = &[
    "invocation",
    "epoch",
    "sequence",
    "function",
    "name",
    "block",
    "completed",
    "fallback-engine",
    "target",
    "activation-target",
    "lane",
    "scope",
    "device",
    "activation-device",
    "runtime-fingerprint",
    "generation",
    "transport",
    "cycles",
];
const PREPARED_FIELDS: &[&str] = &[
    "invocation",
    "epoch",
    "sequence",
    "function",
    "name",
    "block",
    "visits",
    "ready",
    "target",
    "activation-target",
    "lane",
    "scope",
    "device",
    "activation-device",
    "runtime-fingerprint",
    "generation",
    "transport",
];
const ROUTED_FIELDS: &[&str] = &[
    "invocation",
    "epoch",
    "sequence",
    "function",
    "name",
    "block",
    "prepared",
    "offload-attempted",
    "offload-completed",
    "fallback-completed",
    "fallback-engine",
    "route",
    "outcome",
    "target",
    "activation-target",
    "lane",
    "scope",
    "device",
    "activation-device",
    "runtime-fingerprint",
    "generation",
    "transport",
];

fn report_schema_is_exact(line: &str) -> bool {
    let mut parts = line.split_ascii_whitespace();
    let expected = match parts.next() {
        Some("prepared:") => PREPARED_FIELDS,
        Some("executed:") => EXECUTED_FIELDS,
        Some("routed:") => ROUTED_FIELDS,
        _ => return false,
    };
    parts
        .map(|part| part.split_once('=').map(|(name, _)| name))
        .eq(expected.iter().copied().map(Some))
}

pub(super) fn assert_report_schema_controls(report: &str) {
    for prefix in ["prepared:", "executed:", "routed:"] {
        let line = report
            .lines()
            .find(|line| line.starts_with(prefix))
            .unwrap_or_else(|| panic!("mixed report has no {prefix} record"));
        assert!(report_schema_is_exact(line));
        assert!(!report_schema_is_exact(&format!("{line} extra=1")));
        let first = line.split_ascii_whitespace().nth(1).unwrap();
        assert!(!report_schema_is_exact(&format!("{line} {first}")));
        let mut fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        assert!(!report_schema_is_exact(
            &fields[..fields.len() - 1].join(" ")
        ));
        fields.swap(1, 2);
        assert!(!report_schema_is_exact(&fields.join(" ")));
        let block = required_report_field(line, "block");
        assert_eq!(
            parse_canonical_u32_report_field(line, "block").to_string(),
            block
        );
        for forged_block in ["00", "+1", "-1", "4294967296"] {
            let forged = line.replacen(
                &format!("block={block}"),
                &format!("block={forged_block}"),
                1,
            );
            assert!(report_schema_is_exact(&forged));
            assert!(
                ::std::panic::catch_unwind(|| ReportIdentity::from_line(
                    &forged
                ))
                .is_err()
            );
        }
    }
}

fn parse_canonical_u32_report_field(line: &str, field: &str) -> u32 {
    let value = required_report_field(line, field);
    let parsed = value.parse::<u32>().unwrap_or_else(|error| {
        panic!("report field {field} is invalid in {line}: {error:?}")
    });
    assert_eq!(
        parsed.to_string(),
        value,
        "report field {field} is not canonical in {line}",
    );
    parsed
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
    T: ::core::str::FromStr,
    T::Err: ::core::fmt::Debug,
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
