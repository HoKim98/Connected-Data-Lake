use wasm_direct_core::{error::bail, result::Result};
use wasm_direct_http::HttpHandle;

/// Closed workload identity shared by both replacement gateway engines.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Workload {
    GetHttp,
    LogFilterHttp,
    S3,
}

impl Workload {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::GetHttp => "get-http",
            Self::LogFilterHttp => "log-filter-http",
            Self::S3 => "s3",
        }
    }
}

/// Exact request tag carried unchanged from the measurement client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Tag {
    pub(super) cell: String,
    pub(super) workload: Workload,
}

impl Tag {
    pub(super) fn from_handle(handle: &HttpHandle) -> Result<Self> {
        let workload =
            match handle.get_header_first("x-polyasm-evidence-workload") {
                Some("get-http") => Workload::GetHttp,
                Some("log-filter-http") => Workload::LogFilterHttp,
                Some("s3") | None => Workload::S3,
                Some(_) => bail!(InvalidInput, "invalid replacement workload"),
            };
        let cell = match handle.get_header_first("x-polyasm-evidence-cell") {
            Some(cell) if canonical_cell(cell) => cell.into(),
            Some(_) => bail!(InvalidInput, "invalid replacement evidence cell"),
            None => String::from("-"),
        };
        Ok(Self { cell, workload })
    }
}

fn canonical_cell(cell: &str) -> bool {
    cell.as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && cell.as_bytes().last().is_some_and(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit()
        })
        && cell.len() <= 96
        && cell.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_cells_are_a_closed_canonical_alphabet() {
        assert!(canonical_cell("get-http-affine-wasmtime-first-0"));
        assert!(!canonical_cell("Get-http"));
        assert!(!canonical_cell("get_http"));
        assert!(!canonical_cell("-get-http"));
    }
}
