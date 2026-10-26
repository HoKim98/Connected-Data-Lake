//! Inventory timing records, written after the complete observation.
use alloc::{format, vec::Vec};
use wasm_direct_console::storage;
use wasm_direct_core::{builtins, error::ErrorKind, result::Result};

pub(super) struct Trace {
    origin: u64,
    records: Vec<(&'static str, u64)>,
}

impl Trace {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            origin: crate::telemetry::now().ok_or(ErrorKind::Other)?,
            records: Vec::new(),
        })
    }

    pub(super) fn mark(&mut self, stage: &'static str) {
        let at = crate::telemetry::now()
            .unwrap_or(self.origin)
            .saturating_sub(self.origin);
        self.records.push((stage, at));
    }

    pub(super) async fn save(&self, settings: &crate::Settings) -> Result<()> {
        let mut token = [0; 16];
        builtins::clock::fill_random(&mut token).await?;
        storage::write(
            settings.filesystem,
            &format!(
                "controller/inventory-timings/{:032x}.json",
                u128::from_le_bytes(token)
            ),
            &serde_json::json!({
                "unit":"nanoseconds",
                "fields":["stage","elapsed"],
                "records":self.records,
            }),
            None,
        )
        .await
    }
}
