use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

pub const SUMMARY_SCHEMA: &str = "native-s3-bandwidth-summary-v1";
pub const THREADS: u32 = 20;
pub const PRIME_SECONDS: u32 = 10;
pub const RECORDED_SECONDS: u32 = 60;
pub const BONFERRONI_ALPHA: f64 = 0.05 / 3.0;
pub const MANN_WHITNEY_ALPHA: f64 = 0.05;
pub const WARP_ANALYSIS_HEADER: &str = concat!(
    "index,op,host,duration_s,objects_per_op,bytes,full_ops,partial_ops,",
    "ops_started,ops_ended,errors,mb_per_sec,ops_ended_per_sec,objs_per_sec,",
    "start_time,end_time"
);

pub const RUNSHEET_HEADER: &str =
    "cell_index,block,block_position,size_label,size_bytes,execution_form,prime_seconds,record_seconds,concurrency";
pub const RAW_HEADER: &str = concat!(
    "cell_index,block,block_position,size_label,size_bytes,execution_form,prime_ok,",
    "configured_duration_s,configured_concurrency,analysis_duration_s,completed_gets,",
    "payload_bytes,request_errors,s3_ok,length_ok,benchmark_exit,terminal_record_ok,",
    "serving_restarts,volume_errors,primary_failure_code,additional_failure_codes,cell_status"
);
pub const SUMMARY_HEADER: &str = concat!(
    "schema,object_size_bytes,object_size_label,n_native,n_webassembly,",
    "native_mean_gbps,native_ci95_low_gbps,native_ci95_high_gbps,",
    "webassembly_mean_gbps,webassembly_ci95_low_gbps,webassembly_ci95_high_gbps,",
    "native_relative_difference_percent,welch_t,welch_df,welch_p_two,",
    "pooled_cohen_d,mann_whitney_u_native,mann_whitney_u_webassembly,",
    "mann_whitney_p_exact_two,mann_whitney_permutations,",
    "native_mean_rank_higher,bonferroni_alpha,mann_whitney_alpha,decision"
);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ExecutionForm {
    NativeRust,
    WebAssembly,
}

impl ExecutionForm {
    pub const fn label(self) -> &'static str {
        match self {
            Self::NativeRust => "native-rust",
            Self::WebAssembly => "webassembly",
        }
    }

    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "native-rust" => Ok(Self::NativeRust),
            "webassembly" => Ok(Self::WebAssembly),
            _ => Err(format!("unknown execution_form {value:?}")),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ObjectSize {
    KiB4,
    MiB1,
    MiB16,
}

impl ObjectSize {
    pub const ALL: [Self; 3] = [Self::KiB4, Self::MiB1, Self::MiB16];

    pub const fn bytes(self) -> u64 {
        match self {
            Self::KiB4 => 4 * 1024,
            Self::MiB1 => 1024 * 1024,
            Self::MiB16 => 16 * 1024 * 1024,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::KiB4 => "4KiB",
            Self::MiB1 => "1MiB",
            Self::MiB16 => "16MiB",
        }
    }

    fn parse(bytes: u64, label: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|size| size.bytes() == bytes && size.label() == label)
            .ok_or_else(|| {
                format!(
                    "object size pair is not pre-registered: bytes={bytes}, label={label:?}"
                )
            })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledCell {
    pub block: u8,
    pub position: u8,
    pub size: ObjectSize,
    pub form: ExecutionForm,
}

const BLOCK_SIZES: [[ObjectSize; 3]; 5] = [
    [ObjectSize::KiB4, ObjectSize::MiB1, ObjectSize::MiB16],
    [ObjectSize::KiB4, ObjectSize::MiB16, ObjectSize::MiB1],
    [ObjectSize::MiB1, ObjectSize::KiB4, ObjectSize::MiB16],
    [ObjectSize::MiB1, ObjectSize::MiB16, ObjectSize::KiB4],
    [ObjectSize::MiB16, ObjectSize::KiB4, ObjectSize::MiB1],
];

const BLOCK_FIRST_FORM: [ExecutionForm; 5] = [
    ExecutionForm::NativeRust,
    ExecutionForm::WebAssembly,
    ExecutionForm::NativeRust,
    ExecutionForm::WebAssembly,
    ExecutionForm::NativeRust,
];

pub fn schedule() -> Vec<ScheduledCell> {
    let mut cells = Vec::with_capacity(30);
    for (block_index, sizes) in BLOCK_SIZES.iter().enumerate() {
        let first = BLOCK_FIRST_FORM[block_index];
        let second = match first {
            ExecutionForm::NativeRust => ExecutionForm::WebAssembly,
            ExecutionForm::WebAssembly => ExecutionForm::NativeRust,
        };
        let mut position = 1_u8;
        for &size in sizes {
            cells.push(ScheduledCell {
                block: (block_index + 1) as u8,
                position,
                size,
                form: first,
            });
            position += 1;
            cells.push(ScheduledCell {
                block: (block_index + 1) as u8,
                position,
                size,
                form: second,
            });
            position += 1;
        }
    }
    cells
}

pub fn runsheet_csv() -> String {
    let mut output = String::new();
    writeln!(&mut output, "{RUNSHEET_HEADER}")
        .expect("writing a String cannot fail");
    for (index, cell) in schedule().into_iter().enumerate() {
        writeln!(
            &mut output,
            "{},{},{},{},{},{},{PRIME_SECONDS},{RECORDED_SECONDS},{THREADS}",
            index + 1,
            cell.block,
            cell.position,
            cell.size.label(),
            cell.size.bytes(),
            cell.form.label(),
        )
        .expect("writing a String cannot fail");
    }
    output
}

#[derive(Clone, Debug)]
pub struct RawRecord {
    pub cell_index: u8,
    pub block: u8,
    pub block_position: u8,
    pub size: ObjectSize,
    pub form: ExecutionForm,
    pub analysis_duration_s: f64,
    pub completed_gets: u64,
    pub payload_bytes: f64,
}

impl RawRecord {
    pub fn bandwidth_gbps(&self) -> f64 {
        8.0 * self.payload_bytes as f64
            / (1_000_000_000.0 * self.analysis_duration_s)
    }
}

fn parse_field<'a>(
    fields: &'a [&'a str],
    index: usize,
    name: &str,
    line_number: usize,
) -> Result<&'a str, String> {
    let value = fields[index];
    if value.is_empty() {
        return Err(format!("line {line_number}: {name} is empty"));
    }
    if value.trim() != value {
        return Err(format!(
            "line {line_number}: {name} has surrounding whitespace"
        ));
    }
    Ok(value)
}

fn parse_number<T: ::std::str::FromStr>(
    fields: &[&str],
    index: usize,
    name: &str,
    line_number: usize,
) -> Result<T, String> {
    parse_field(fields, index, name, line_number)?
        .parse::<T>()
        .map_err(|_| format!("line {line_number}: invalid {name}"))
}

pub fn parse_raw_csv(input: &str) -> Result<Vec<RawRecord>, String> {
    if input.contains('\r') {
        return Err("carriage returns are not accepted; use LF-delimited CSV"
            .to_owned());
    }
    let mut lines = input.split('\n');
    let header = lines.next().ok_or_else(|| "raw CSV is empty".to_owned())?;
    if header != RAW_HEADER {
        return Err(format!(
            "raw CSV header mismatch: expected {RAW_HEADER:?}, observed {header:?}"
        ));
    }

    let expected = schedule();
    let mut records = Vec::with_capacity(expected.len());
    for (row_index, cell) in expected.iter().enumerate() {
        let line_number = row_index + 2;
        let line = lines.next().ok_or_else(|| {
            format!(
                "missing row for block {}, position {}",
                cell.block, cell.position
            )
        })?;
        if line.is_empty() {
            return Err(format!(
                "line {line_number}: blank row is not accepted"
            ));
        }
        let fields: Vec<_> = line.split(',').collect();
        if fields.len() != 22 {
            return Err(format!(
                "line {line_number}: expected 22 fields, observed {}",
                fields.len()
            ));
        }

        let cell_index: u8 =
            parse_number(&fields, 0, "cell_index", line_number)?;
        let block: u8 = parse_number(&fields, 1, "block", line_number)?;
        let block_position: u8 =
            parse_number(&fields, 2, "block_position", line_number)?;
        let size_label = parse_field(&fields, 3, "size_label", line_number)?;
        let size_bytes: u64 =
            parse_number(&fields, 4, "size_bytes", line_number)?;
        let size = ObjectSize::parse(size_bytes, size_label)
            .map_err(|message| format!("line {line_number}: {message}"))?;
        let form = ExecutionForm::parse(parse_field(
            &fields,
            5,
            "execution_form",
            line_number,
        )?)
        .map_err(|message| format!("line {line_number}: {message}"))?;
        let prime_ok = parse_field(&fields, 6, "prime_ok", line_number)?;
        let configured_duration_s: u32 =
            parse_number(&fields, 7, "configured_duration_s", line_number)?;
        let configured_concurrency: u32 =
            parse_number(&fields, 8, "configured_concurrency", line_number)?;
        let analysis_duration_s: f64 =
            parse_number(&fields, 9, "analysis_duration_s", line_number)?;
        let completed_gets: u64 =
            parse_number(&fields, 10, "completed_gets", line_number)?;
        let payload_bytes: f64 =
            parse_number(&fields, 11, "payload_bytes", line_number)?;
        let request_errors: u64 =
            parse_number(&fields, 12, "request_errors", line_number)?;
        let s3_ok = parse_field(&fields, 13, "s3_ok", line_number)?;
        let length_ok = parse_field(&fields, 14, "length_ok", line_number)?;
        let benchmark_exit: i32 =
            parse_number(&fields, 15, "benchmark_exit", line_number)?;
        let terminal_record_ok =
            parse_field(&fields, 16, "terminal_record_ok", line_number)?;
        let serving_restarts: u64 =
            parse_number(&fields, 17, "serving_restarts", line_number)?;
        let volume_errors: u64 =
            parse_number(&fields, 18, "volume_errors", line_number)?;
        let primary_failure_code =
            parse_field(&fields, 19, "primary_failure_code", line_number)?;
        let additional_failure_codes =
            parse_field(&fields, 20, "additional_failure_codes", line_number)?;
        let cell_status = parse_field(&fields, 21, "cell_status", line_number)?;

        if cell_index != (row_index + 1) as u8
            || block != cell.block
            || block_position != cell.position
            || size != cell.size
            || form != cell.form
        {
            return Err(format!(
                "line {line_number}: row does not match frozen schedule; expected cell {}, block {}, position {}, {}, {}",
                row_index + 1,
                cell.block,
                cell.position,
                cell.size.label(),
                cell.form.label()
            ));
        }
        if prime_ok != "true" {
            return Err(format!(
                "line {line_number}: prime_ok must be \"true\", observed {prime_ok:?}"
            ));
        }
        if configured_duration_s != RECORDED_SECONDS {
            return Err(format!(
                "line {line_number}: configured_duration_s must be {RECORDED_SECONDS}, observed {configured_duration_s}"
            ));
        }
        if configured_concurrency != THREADS {
            return Err(format!(
                "line {line_number}: configured_concurrency must be {THREADS}, observed {configured_concurrency}"
            ));
        }
        if !analysis_duration_s.is_finite()
            || !(55.0..=60.5).contains(&analysis_duration_s)
        {
            return Err(format!(
                "line {line_number}: analysis_duration_s must be finite and within 55.0..=60.5"
            ));
        }
        if completed_gets == 0 {
            return Err(format!(
                "line {line_number}: completed_gets must be positive"
            ));
        }
        if !payload_bytes.is_finite() || payload_bytes <= 0.0 {
            return Err(format!(
                "line {line_number}: payload_bytes must be finite and positive"
            ));
        }
        if request_errors != 0 {
            return Err(format!(
                "line {line_number}: request_errors must be 0, observed {request_errors}"
            ));
        }
        if s3_ok != "true" {
            return Err(format!(
                "line {line_number}: s3_ok must be \"true\", observed {s3_ok:?}"
            ));
        }
        if length_ok != "true" {
            return Err(format!(
                "line {line_number}: length_ok must be \"true\", observed {length_ok:?}"
            ));
        }
        if benchmark_exit != 0 {
            return Err(format!(
                "line {line_number}: benchmark_exit must be 0, observed {benchmark_exit}"
            ));
        }
        if terminal_record_ok != "true" {
            return Err(format!(
                "line {line_number}: terminal_record_ok must be \"true\", observed {terminal_record_ok:?}"
            ));
        }
        if serving_restarts != 0 {
            return Err(format!(
                "line {line_number}: serving_restarts must be 0, observed {serving_restarts}"
            ));
        }
        if volume_errors != 0 {
            return Err(format!(
                "line {line_number}: volume_errors must be 0, observed {volume_errors}"
            ));
        }
        if primary_failure_code != "none" {
            return Err(format!(
                "line {line_number}: primary_failure_code must be \"none\", observed {primary_failure_code:?}"
            ));
        }
        if additional_failure_codes != "none" {
            return Err(format!(
                "line {line_number}: additional_failure_codes must be \"none\", observed {additional_failure_codes:?}"
            ));
        }
        if cell_status != "success" {
            return Err(format!(
                "line {line_number}: cell_status must be \"success\", observed {cell_status:?}"
            ));
        }

        records.push(RawRecord {
            cell_index,
            block,
            block_position,
            size,
            form,
            analysis_duration_s,
            completed_gets,
            payload_bytes,
        });
    }

    if let Some(trailing) = lines.next() {
        if !trailing.is_empty() {
            return Err(format!(
                "unexpected extra row at line {}",
                expected.len() + 2
            ));
        }
        if lines.next().is_some() {
            return Err(format!(
                "unexpected blank row at line {}",
                expected.len() + 3
            ));
        }
    }
    Ok(records)
}

#[derive(Clone, Copy, Debug)]
pub struct WarpAggregate {
    pub get_rows: usize,
    pub analysis_duration_s: f64,
    pub payload_bytes: f64,
    pub completed_gets: u64,
    pub request_errors: u64,
}

pub fn aggregate_warp_csv(input: &str) -> Result<WarpAggregate, String> {
    if input.contains('\r') {
        return Err("carriage returns are not accepted; use LF-delimited CSV"
            .to_owned());
    }
    let mut lines = input.split('\n');
    let header = lines
        .next()
        .ok_or_else(|| "Warp analysis CSV is empty".to_owned())?;
    if header != WARP_ANALYSIS_HEADER {
        return Err(format!(
            "Warp analysis CSV header mismatch: expected {WARP_ANALYSIS_HEADER:?}, observed {header:?}"
        ));
    }

    let field_names = [
        "index",
        "op",
        "host",
        "duration_s",
        "objects_per_op",
        "bytes",
        "full_ops",
        "partial_ops",
        "ops_started",
        "ops_ended",
        "errors",
        "mb_per_sec",
        "ops_ended_per_sec",
        "objs_per_sec",
        "start_time",
        "end_time",
    ];
    let mut aggregate = WarpAggregate {
        get_rows: 0,
        analysis_duration_s: 0.0,
        payload_bytes: 0.0,
        completed_gets: 0,
        request_errors: 0,
    };
    let mut get_hosts = BTreeSet::new();

    for (offset, line) in lines.enumerate() {
        let line_number = offset + 2;
        if line.is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split(',').collect();
        if fields.len() != field_names.len() {
            return Err(format!(
                "line {line_number}: expected {} fields, observed {}",
                field_names.len(),
                fields.len()
            ));
        }
        for (index, name) in field_names.iter().enumerate() {
            parse_field(&fields, index, name, line_number)?;
        }
        let _: u64 = parse_number(&fields, 0, "index", line_number)?;
        if fields[1] != "GET" {
            continue;
        }
        get_hosts.insert(fields[2].to_owned());

        let duration_s: f64 =
            parse_number(&fields, 3, "duration_s", line_number)?;
        let bytes: f64 = parse_number(&fields, 5, "bytes", line_number)?;
        let ops_ended: u64 =
            parse_number(&fields, 9, "ops_ended", line_number)?;
        let errors: u64 = parse_number(&fields, 10, "errors", line_number)?;
        if !duration_s.is_finite() || duration_s <= 0.0 {
            return Err(format!(
                "line {line_number}: GET duration_s must be finite and positive"
            ));
        }
        if !bytes.is_finite() || bytes < 0.0 {
            return Err(format!(
                "line {line_number}: GET bytes must be finite and non-negative"
            ));
        }
        aggregate.analysis_duration_s += duration_s;
        aggregate.payload_bytes += bytes;
        aggregate.completed_gets =
            aggregate.completed_gets.checked_add(ops_ended).ok_or_else(
                || format!("line {line_number}: ops_ended sum overflow"),
            )?;
        aggregate.request_errors = aggregate
            .request_errors
            .checked_add(errors)
            .ok_or_else(|| {
                format!("line {line_number}: errors sum overflow")
            })?;
        aggregate.get_rows += 1;
    }

    if aggregate.get_rows == 0 {
        return Err("Warp analysis CSV contains no GET rows".to_owned());
    }
    if get_hosts.len() != 1 {
        return Err(format!(
            "Warp GET rows must contain exactly one host, observed {}",
            get_hosts.len()
        ));
    }
    if !aggregate.analysis_duration_s.is_finite()
        || aggregate.analysis_duration_s <= 0.0
    {
        return Err(
            "summed GET duration_s is not finite and positive".to_owned()
        );
    }
    if !aggregate.payload_bytes.is_finite() || aggregate.payload_bytes <= 0.0 {
        return Err("summed GET bytes is not finite and positive".to_owned());
    }
    if aggregate.completed_gets == 0 {
        return Err("summed GET ops_ended must be positive".to_owned());
    }
    Ok(aggregate)
}

pub fn aggregate_csv_line(input: &str) -> Result<String, String> {
    let aggregate = aggregate_warp_csv(input)?;
    Ok(format!(
        "{},{},{},{}\n",
        full_precision(aggregate.analysis_duration_s),
        full_precision(aggregate.payload_bytes),
        aggregate.completed_gets,
        aggregate.request_errors
    ))
}

pub fn mean(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / values.len() as f64
}

pub fn sample_variance(values: &[f64]) -> f64 {
    let center = mean(values);
    values
        .iter()
        .map(|value| {
            let delta = value - center;
            delta * delta
        })
        .sum::<f64>()
        / (values.len() - 1) as f64
}

fn ln_gamma(value: f64) -> f64 {
    const COEFFICIENTS: [f64; 8] = [
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if value < 0.5 {
        return ::std::f64::consts::PI.ln()
            - (::std::f64::consts::PI * value).sin().ln()
            - ln_gamma(1.0 - value);
    }
    let shifted = value - 1.0;
    let mut series = 0.999_999_999_999_809_9;
    for (index, coefficient) in COEFFICIENTS.iter().enumerate() {
        series += coefficient / (shifted + index as f64 + 1.0);
    }
    let t = shifted + COEFFICIENTS.len() as f64 - 0.5;
    0.5 * (2.0 * ::std::f64::consts::PI).ln() + (shifted + 0.5) * t.ln() - t
        + series.ln()
}

fn beta_continued_fraction(a: f64, b: f64, x: f64) -> f64 {
    const MAX_ITERATIONS: usize = 400;
    const EPSILON: f64 = 3.0e-14;
    const FLOOR: f64 = 1.0e-300;

    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FLOOR {
        d = FLOOR;
    }
    d = 1.0 / d;
    let mut result = d;
    for iteration in 1..=MAX_ITERATIONS {
        let m = iteration as f64;
        let m2 = 2.0 * m;
        let mut aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FLOOR {
            d = FLOOR;
        }
        c = 1.0 + aa / c;
        if c.abs() < FLOOR {
            c = FLOOR;
        }
        d = 1.0 / d;
        result *= d * c;

        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FLOOR {
            d = FLOOR;
        }
        c = 1.0 + aa / c;
        if c.abs() < FLOOR {
            c = FLOOR;
        }
        d = 1.0 / d;
        let delta = d * c;
        result *= delta;
        if (delta - 1.0).abs() <= EPSILON {
            return result;
        }
    }
    result
}

fn regularized_incomplete_beta(x: f64, a: f64, b: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let factor = (ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b)
        + a * x.ln()
        + b * (-x).ln_1p())
    .exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        factor * beta_continued_fraction(a, b, x) / a
    } else {
        1.0 - factor * beta_continued_fraction(b, a, 1.0 - x) / b
    }
}

pub fn student_t_cdf(t: f64, degrees_of_freedom: f64) -> f64 {
    assert!(degrees_of_freedom > 0.0);
    if t == 0.0 {
        return 0.5;
    }
    if t == f64::INFINITY {
        return 1.0;
    }
    if t == f64::NEG_INFINITY {
        return 0.0;
    }
    let x = degrees_of_freedom / (degrees_of_freedom + t * t);
    let tail_twice =
        regularized_incomplete_beta(x, degrees_of_freedom / 2.0, 0.5);
    if t > 0.0 {
        1.0 - 0.5 * tail_twice
    } else {
        0.5 * tail_twice
    }
}

pub fn student_t_critical_975(degrees_of_freedom: f64) -> f64 {
    let mut low = 0.0;
    let mut high = 1.0;
    while student_t_cdf(high, degrees_of_freedom) < 0.975 {
        high *= 2.0;
    }
    for _ in 0..160 {
        let midpoint = (low + high) / 2.0;
        if student_t_cdf(midpoint, degrees_of_freedom) < 0.975 {
            low = midpoint;
        } else {
            high = midpoint;
        }
    }
    (low + high) / 2.0
}

pub fn student_t_ci95(values: &[f64]) -> (f64, f64) {
    let center = mean(values);
    let standard_error = (sample_variance(values) / values.len() as f64).sqrt();
    let critical = student_t_critical_975((values.len() - 1) as f64);
    let margin = critical * standard_error;
    (center - margin, center + margin)
}

#[derive(Clone, Copy, Debug)]
pub struct WelchResult {
    pub t: f64,
    pub degrees_of_freedom: f64,
    pub p_two: f64,
}

pub fn welch_two_sided(first: &[f64], second: &[f64]) -> WelchResult {
    let first_mean = mean(first);
    let second_mean = mean(second);
    let first_term = sample_variance(first) / first.len() as f64;
    let second_term = sample_variance(second) / second.len() as f64;
    let standard_error_squared = first_term + second_term;
    if standard_error_squared == 0.0 {
        return WelchResult {
            t: f64::NAN,
            degrees_of_freedom: f64::NAN,
            p_two: f64::NAN,
        };
    }

    let t = (first_mean - second_mean) / standard_error_squared.sqrt();
    let denominator = first_term * first_term / (first.len() - 1) as f64
        + second_term * second_term / (second.len() - 1) as f64;
    let degrees_of_freedom =
        standard_error_squared * standard_error_squared / denominator;
    let p_two = 2.0 * (1.0 - student_t_cdf(t.abs(), degrees_of_freedom));
    WelchResult {
        t,
        degrees_of_freedom,
        p_two: p_two.clamp(0.0, 1.0),
    }
}

pub fn pooled_cohen_d(first: &[f64], second: &[f64]) -> f64 {
    let numerator = (first.len() - 1) as f64 * sample_variance(first)
        + (second.len() - 1) as f64 * sample_variance(second);
    let denominator = (first.len() + second.len() - 2) as f64;
    let pooled_standard_deviation = (numerator / denominator).sqrt();
    let difference = mean(first) - mean(second);
    if pooled_standard_deviation == 0.0 {
        f64::NAN
    } else {
        difference / pooled_standard_deviation
    }
}

#[derive(Clone, Copy, Debug)]
pub struct MannWhitneyResult {
    pub u_first: f64,
    pub u_second: f64,
    pub p_exact_two: f64,
    pub permutations: u32,
    pub first_mean_rank_higher: bool,
}

fn midranks(values: &[f64]) -> Vec<f64> {
    let mut indexed: Vec<_> = values.iter().copied().enumerate().collect();
    indexed.sort_by(|left, right| {
        left.1
            .partial_cmp(&right.1)
            .expect("validated bandwidth must be finite")
            .then_with(|| left.0.cmp(&right.0))
    });
    let mut ranks = vec![0.0; values.len()];
    let mut start = 0;
    while start < indexed.len() {
        let mut end = start + 1;
        while end < indexed.len() && indexed[end].1 == indexed[start].1 {
            end += 1;
        }
        let first_rank = start as f64 + 1.0;
        let last_rank = end as f64;
        let rank = (first_rank + last_rank) / 2.0;
        for &(original_index, _) in &indexed[start..end] {
            ranks[original_index] = rank;
        }
        start = end;
    }
    ranks
}

pub fn mann_whitney_exact_two_sided(
    first: &[f64],
    second: &[f64],
) -> MannWhitneyResult {
    assert_eq!(first.len(), 5);
    assert_eq!(second.len(), 5);
    let mut values = Vec::with_capacity(10);
    values.extend_from_slice(first);
    values.extend_from_slice(second);
    let ranks = midranks(&values);
    let rank_offset = first.len() as f64 * (first.len() as f64 + 1.0) / 2.0;
    let u_center = first.len() as f64 * second.len() as f64 / 2.0;
    let observed_u_first =
        ranks[..first.len()].iter().sum::<f64>() - rank_offset;
    let observed_u_second =
        first.len() as f64 * second.len() as f64 - observed_u_first;
    let observed_distance = (observed_u_first - u_center).abs();

    let mut permutations = 0_u32;
    let mut at_least_as_extreme = 0_u32;
    for labels in 0_u16..(1_u16 << 10) {
        if labels.count_ones() != 5 {
            continue;
        }
        permutations += 1;
        let rank_sum = ranks
            .iter()
            .enumerate()
            .filter(|(index, _)| labels & (1_u16 << index) != 0)
            .map(|(_, rank)| *rank)
            .sum::<f64>();
        let candidate_u = rank_sum - rank_offset;
        let candidate_distance = (candidate_u - u_center).abs();
        if candidate_distance + 1.0e-12 >= observed_distance {
            at_least_as_extreme += 1;
        }
    }
    debug_assert_eq!(permutations, 252);
    MannWhitneyResult {
        u_first: observed_u_first,
        u_second: observed_u_second,
        p_exact_two: at_least_as_extreme as f64 / permutations as f64,
        permutations,
        first_mean_rank_higher: observed_u_first > u_center,
    }
}

#[derive(Clone, Debug)]
pub struct SizeSummary {
    pub size: ObjectSize,
    pub native_n: usize,
    pub webassembly_n: usize,
    pub native_mean: f64,
    pub native_ci95: (f64, f64),
    pub webassembly_mean: f64,
    pub webassembly_ci95: (f64, f64),
    pub native_relative_difference_percent: f64,
    pub welch: WelchResult,
    pub cohen_d: f64,
    pub mann_whitney: MannWhitneyResult,
    pub improvement: bool,
}

pub fn summarize(records: &[RawRecord]) -> Result<Vec<SizeSummary>, String> {
    if records.len() != 30 {
        return Err(format!(
            "analysis requires exactly 30 records, observed {}",
            records.len()
        ));
    }
    let mut groups: BTreeMap<(ObjectSize, ExecutionForm), Vec<f64>> =
        BTreeMap::new();
    for record in records {
        let bandwidth = record.bandwidth_gbps();
        if !bandwidth.is_finite() || bandwidth <= 0.0 {
            return Err(format!(
                "cell {}, block {}, position {} produced invalid bandwidth",
                record.cell_index, record.block, record.block_position
            ));
        }
        groups
            .entry((record.size, record.form))
            .or_default()
            .push(bandwidth);
    }

    let mut summaries = Vec::with_capacity(3);
    for size in ObjectSize::ALL {
        let native =
            groups.get(&(size, ExecutionForm::NativeRust)).ok_or_else(
                || format!("missing native-Rust group for {}", size.label()),
            )?;
        let webassembly =
            groups.get(&(size, ExecutionForm::WebAssembly)).ok_or_else(
                || format!("missing WebAssembly group for {}", size.label()),
            )?;
        if native.len() != 5 || webassembly.len() != 5 {
            return Err(format!(
                "{} requires n=5 per execution form; observed native={}, WebAssembly={}",
                size.label(),
                native.len(),
                webassembly.len()
            ));
        }
        let native_mean = mean(native);
        let webassembly_mean = mean(webassembly);
        let native_ci95 = student_t_ci95(native);
        let webassembly_ci95 = student_t_ci95(webassembly);
        let relative_difference =
            (native_mean / webassembly_mean - 1.0) * 100.0;
        let welch = welch_two_sided(native, webassembly);
        let cohen_d = pooled_cohen_d(native, webassembly);
        let mann_whitney = mann_whitney_exact_two_sided(native, webassembly);
        let improvement = native_mean > webassembly_mean
            && welch.p_two < BONFERRONI_ALPHA
            && mann_whitney.p_exact_two < MANN_WHITNEY_ALPHA
            && mann_whitney.first_mean_rank_higher;
        summaries.push(SizeSummary {
            size,
            native_n: native.len(),
            webassembly_n: webassembly.len(),
            native_mean,
            native_ci95,
            webassembly_mean,
            webassembly_ci95,
            native_relative_difference_percent: relative_difference,
            welch,
            cohen_d,
            mann_whitney,
            improvement,
        });
    }
    Ok(summaries)
}

fn full_precision(value: f64) -> String {
    let normalized = if value == 0.0 { 0.0 } else { value };
    format!("{normalized:.17e}")
}

pub fn summary_csv(records: &[RawRecord]) -> Result<String, String> {
    let summaries = summarize(records)?;
    let mut output = String::new();
    writeln!(&mut output, "{SUMMARY_HEADER}")
        .expect("writing a String cannot fail");
    for summary in summaries {
        let fields = [
            SUMMARY_SCHEMA.to_owned(),
            summary.size.bytes().to_string(),
            summary.size.label().to_owned(),
            summary.native_n.to_string(),
            summary.webassembly_n.to_string(),
            full_precision(summary.native_mean),
            full_precision(summary.native_ci95.0),
            full_precision(summary.native_ci95.1),
            full_precision(summary.webassembly_mean),
            full_precision(summary.webassembly_ci95.0),
            full_precision(summary.webassembly_ci95.1),
            full_precision(summary.native_relative_difference_percent),
            full_precision(summary.welch.t),
            full_precision(summary.welch.degrees_of_freedom),
            full_precision(summary.welch.p_two),
            full_precision(summary.cohen_d),
            full_precision(summary.mann_whitney.u_first),
            full_precision(summary.mann_whitney.u_second),
            full_precision(summary.mann_whitney.p_exact_two),
            summary.mann_whitney.permutations.to_string(),
            summary.mann_whitney.first_mean_rank_higher.to_string(),
            full_precision(BONFERRONI_ALPHA),
            full_precision(MANN_WHITNEY_ALPHA),
            if summary.improvement {
                "accepted".to_owned()
            } else {
                "not-accepted".to_owned()
            },
        ];
        writeln!(&mut output, "{}", fields.join(","))
            .expect("writing a String cannot fail");
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_RUNSHEET: &str = include_str!(
        "../../../paper-indis-2026/experiments/indis26-native-s3-edma-01/RUN-SHEET.csv"
    );

    fn synthetic_raw_csv() -> String {
        let mut output = String::new();
        writeln!(&mut output, "{RAW_HEADER}").unwrap();
        let native_counts = [100_u64, 102, 101, 103, 104];
        let webassembly_counts = [80_u64, 82, 81, 83, 84];
        let mut seen: BTreeMap<(ObjectSize, ExecutionForm), usize> =
            BTreeMap::new();
        for (row_index, cell) in schedule().into_iter().enumerate() {
            let index = seen.entry((cell.size, cell.form)).or_default();
            let gets = match cell.form {
                ExecutionForm::NativeRust => native_counts[*index],
                ExecutionForm::WebAssembly => webassembly_counts[*index],
            };
            *index += 1;
            let payload = u128::from(gets) * u128::from(cell.size.bytes());
            writeln!(
                &mut output,
                "{},{},{},{},{},{},true,{RECORDED_SECONDS},{THREADS},60.0,{gets},{payload},0,true,true,0,true,0,0,none,none,success",
                row_index + 1,
                cell.block,
                cell.position,
                cell.size.label(),
                cell.size.bytes(),
                cell.form.label(),
            )
            .unwrap();
        }
        output
    }

    fn assert_close(observed: f64, expected: f64, tolerance: f64) {
        assert!(
            (observed - expected).abs() <= tolerance,
            "observed={observed:.17e}, expected={expected:.17e}, tolerance={tolerance:.3e}"
        );
    }

    #[test]
    fn runsheet_is_byte_for_byte_frozen() {
        assert_eq!(runsheet_csv().as_bytes(), EXPECTED_RUNSHEET.as_bytes());
        assert_eq!(schedule().len(), 30);
    }

    #[test]
    fn known_student_t_welch_and_cohen_values_match() {
        let first = [1.0, 2.0, 3.0, 4.0, 5.0];
        let second = [2.0, 3.0, 4.0, 5.0, 6.0];
        assert_close(mean(&first), 3.0, 1.0e-15);
        let ci = student_t_ci95(&first);
        assert_close(ci.0, 1.036_756_838_522_439, 2.0e-12);
        assert_close(ci.1, 4.963_243_161_477_561, 2.0e-12);
        let welch = welch_two_sided(&first, &second);
        assert_close(welch.t, -1.0, 1.0e-14);
        assert_close(welch.degrees_of_freedom, 8.0, 1.0e-13);
        assert_close(welch.p_two, 0.346_593_507_087_334_2, 2.0e-12);
        assert_close(
            pooled_cohen_d(&first, &second),
            -0.632_455_532_033_675_9,
            2.0e-15,
        );
        assert_eq!(BONFERRONI_ALPHA, 0.05 / 3.0);
    }

    #[test]
    fn zero_variance_welch_and_cohen_are_not_accepted() {
        let first = [2.0; 5];
        let second = [1.0; 5];
        let welch = welch_two_sided(&first, &second);
        assert!(welch.t.is_nan());
        assert!(welch.degrees_of_freedom.is_nan());
        assert!(welch.p_two.is_nan());
        assert!(pooled_cohen_d(&first, &second).is_nan());
        assert!(!(welch.p_two < BONFERRONI_ALPHA));
    }

    #[test]
    fn exact_mann_whitney_enumerates_all_252_labels() {
        let low = [1.0, 2.0, 3.0, 4.0, 5.0];
        let high = [6.0, 7.0, 8.0, 9.0, 10.0];
        let result = mann_whitney_exact_two_sided(&low, &high);
        assert_close(result.u_first, 0.0, 1.0e-15);
        assert_close(result.u_second, 25.0, 1.0e-15);
        assert_eq!(result.permutations, 252);
        assert_close(result.p_exact_two, 2.0 / 252.0, 1.0e-15);
        assert!(!result.first_mean_rank_higher);

        let tied = mann_whitney_exact_two_sided(
            &[1.0, 1.0, 2.0, 2.0, 3.0],
            &[1.0, 2.0, 3.0, 3.0, 3.0],
        );
        assert_eq!(tied.permutations, 252);
        assert!(tied.p_exact_two > 0.0 && tied.p_exact_two <= 1.0);
    }

    #[test]
    fn parser_accepts_only_the_frozen_30_rows() {
        let input = synthetic_raw_csv();
        let records = parse_raw_csv(&input).unwrap();
        assert_eq!(records.len(), 30);

        let wrong_header =
            input.replacen("cell_index,block", "cell_index,wrong", 1);
        assert!(parse_raw_csv(&wrong_header).is_err());

        let partial_payload =
            input.replacen(",409600,0,true,true", ",409599.5,0,true,true", 1);
        assert!(parse_raw_csv(&partial_payload).is_ok());

        let wrong_payload =
            input.replacen(",409600,0,true,true", ",NaN,0,true,true", 1);
        assert!(parse_raw_csv(&wrong_payload).is_err());

        let short_duration =
            input.replacen(",60.0,100,409600", ",54.9,100,409600", 1);
        assert!(parse_raw_csv(&short_duration).is_err());

        let missing_row = input.lines().take(30).collect::<Vec<_>>().join("\n");
        assert!(parse_raw_csv(&missing_row).is_err());

        let without_final_lf = input.strip_suffix('\n').unwrap();
        assert!(parse_raw_csv(without_final_lf).is_ok());
        let extra_blank_row = format!("{input}\n");
        assert!(parse_raw_csv(&extra_blank_row).is_err());

        let swapped = input.replacen(
            "1,1,1,4KiB,4096,native-rust",
            "1,1,1,4KiB,4096,webassembly",
            1,
        );
        assert!(parse_raw_csv(&swapped).is_err());
    }

    #[test]
    fn warp_aggregate_accepts_exact_header_and_get_rows_only() {
        let input = format!(
            "{WARP_ANALYSIS_HEADER}\n\
             0,PUT,host-a,1.0,1,999.0,1,0,1,1,0,999.0,1.0,1.0,2026-01-01T00:00:00Z,2026-01-01T00:00:01Z\n\
             1,GET,host-a,30.0,1,100.5,4,0,4,4,0,3.35,0.13,0.13,2026-01-01T00:00:01Z,2026-01-01T00:00:31Z\n\
             2,GET,host-a,30.0,1,200.25,5,1,6,5,1,6.675,0.17,0.17,2026-01-01T00:00:31Z,2026-01-01T00:01:01Z\n"
        );
        let aggregate = aggregate_warp_csv(&input).unwrap();
        assert_eq!(aggregate.get_rows, 2);
        assert_close(aggregate.analysis_duration_s, 60.0, 1.0e-15);
        assert_close(aggregate.payload_bytes, 300.75, 1.0e-15);
        assert_eq!(aggregate.completed_gets, 9);
        assert_eq!(aggregate.request_errors, 1);
        assert_eq!(
            aggregate_csv_line(&input).unwrap(),
            "6.00000000000000000e1,3.00750000000000000e2,9,1\n"
        );

        let wrong_header = input.replacen("index,op", "index,operation", 1);
        assert!(aggregate_warp_csv(&wrong_header).is_err());
        let non_finite = input.replacen(",100.5,4,", ",NaN,4,", 1);
        assert!(aggregate_warp_csv(&non_finite).is_err());
        let no_get = input.replace(",GET,", ",HEAD,");
        assert!(aggregate_warp_csv(&no_get).is_err());
        let multiple_hosts = input.replacen("2,GET,host-a", "2,GET,host-b", 1);
        assert!(aggregate_warp_csv(&multiple_hosts).is_err());
    }

    #[test]
    fn synthetic_analysis_has_three_sizes_and_five_per_form() {
        let records = parse_raw_csv(&synthetic_raw_csv()).unwrap();
        let summaries = summarize(&records).unwrap();
        assert_eq!(summaries.len(), 3);
        for summary in summaries {
            assert_eq!(summary.native_n, 5);
            assert_eq!(summary.webassembly_n, 5);
            assert!(summary.native_mean > summary.webassembly_mean);
            assert_eq!(summary.mann_whitney.permutations, 252);
            assert!(summary.improvement);
        }
        let output = summary_csv(&records).unwrap();
        assert_eq!(output.lines().count(), 4);
        assert!(output.starts_with(SUMMARY_HEADER));
        assert_eq!(output.matches(",accepted\n").count(), 3);
        assert!(!output.contains("no-improvement"));
        assert!(!output.contains("experiment-results.tex"));
    }

    #[test]
    fn nonaccepted_summary_uses_only_the_registered_token() {
        let mut records = parse_raw_csv(&synthetic_raw_csv()).unwrap();
        for record in &mut records {
            if record.form == ExecutionForm::NativeRust {
                record.payload_bytes *= 0.5;
            }
        }
        let output = summary_csv(&records).unwrap();
        assert_eq!(output.matches(",not-accepted\n").count(), 3);
        assert!(!output.contains(",accepted\n"));
        assert!(!output.contains("no-improvement"));
    }
}
