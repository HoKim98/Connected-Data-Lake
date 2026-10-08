//! The frozen software-identity oracle for the lakehouse lakehouse Q6 capture.
//!
//! The campaign publishes one environment table before its first warm-up, and
//! every later reader answers against that one publication: the collector that
//! validates a published config, and the analysis that validates a capture
//! against the config, are two readers of the same table.
//!
//! The table lives in a library target rather than in either reader so that
//! the two cannot drift apart.  Freezing is the point, but two frozen copies
//! are two oracles, and the moment one is corrected the other silently keeps
//! answering the old identity.  [`frozen_table_has_one_home`] is the test that
//! reddens when a second literal copy reappears anywhere in the campaign tree.

/// Software identities frozen before the campaign's first warm-up.
///
/// This is the publication itself, not a description of one: a capture is
/// admitted only when its published environment map carries exactly these
/// key/value pairs, widened by [`CAPTURE_ENVIRONMENT_KEYS`] and nothing else.
/// Each runner takes the values on its command line, where clap reads them
/// from the `Q6_IDENTITY_*` variables, and hands them down here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrozenEnvironmentIdentities {
    pub iceberg_rust: String,
    pub iceberg_datafusion: String,
    pub datafusion: String,
    pub arrow: String,
    pub parquet: String,
    pub wasmtime: String,
    pub versitygw: String,
    pub kubernetes: String,
    pub rook: String,
    pub ceph: String,
    pub rust: String,
    pub client_os: String,
    pub client_kernel: String,
    pub storage_os: String,
    pub storage_kernel: String,
}

impl FrozenEnvironmentIdentities {
    /// Answers every frozen identity under its published key.
    pub fn pairs(&self) -> [(&'static str, &str); 15] {
        [
            ("iceberg_rust", &self.iceberg_rust),
            ("iceberg_datafusion", &self.iceberg_datafusion),
            ("datafusion", &self.datafusion),
            ("arrow", &self.arrow),
            ("parquet", &self.parquet),
            ("wasmtime", &self.wasmtime),
            ("versitygw", &self.versitygw),
            ("kubernetes", &self.kubernetes),
            ("rook", &self.rook),
            ("ceph", &self.ceph),
            ("rust", &self.rust),
            ("client_os", &self.client_os),
            ("client_kernel", &self.client_kernel),
            ("storage_os", &self.storage_os),
            ("storage_kernel", &self.storage_kernel),
        ]
    }
}

/// The published key naming the exact client image one capture ran.
pub const CAPTURE_CLIENT_IMAGE_KEY: &str = "client_image";

/// The published key naming that image's exact content digest.
pub const CAPTURE_CLIENT_IMAGE_ID_KEY: &str = "client_image_id";

/// Identity keys one capture supplies rather than the frozen publication.
///
/// The client image reference and its digest name the image a single capture
/// ran, so the campaign-wide table cannot carry them.  They are still frozen
/// per capture: the collector rejects a placeholder in either, and reads the
/// SHA-256 identity out of the digest.
pub const CAPTURE_ENVIRONMENT_KEYS: &[&str] =
    &[CAPTURE_CLIENT_IMAGE_KEY, CAPTURE_CLIENT_IMAGE_ID_KEY];

/// The exact number of identities a published environment map carries.
///
/// A published map is the frozen table widened by the per-capture keys, so the
/// count answers from the two tables instead of standing as a literal beside
/// them.
pub const PUBLISHED_ENVIRONMENT_IDENTITY_COUNT: usize =
    15 + CAPTURE_ENVIRONMENT_KEYS.len();

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use super::{
        CAPTURE_ENVIRONMENT_KEYS, FrozenEnvironmentIdentities,
        PUBLISHED_ENVIRONMENT_IDENTITY_COUNT,
    };

    /// Returns every `.rs` file under the campaign tree that a reader owns.
    ///
    /// Build outputs answer for no source, and the vendored Iceberg storage
    /// crate is an upstream copy this campaign does not write, so neither is
    /// asked.
    fn campaign_sources(root: &Path, found: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = fs::read_dir(root) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if path.is_dir() {
                if name == "target" || name == "vendor-iceberg-storage-opendal"
                {
                    continue;
                }
                campaign_sources(&path, found);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
    }

    #[test]
    fn frozen_table_is_a_map() {
        let identities = FrozenEnvironmentIdentities::default();
        let mut keys: Vec<&str> = identities
            .pairs()
            .into_iter()
            .map(|(key, _)| key)
            .chain(CAPTURE_ENVIRONMENT_KEYS.iter().copied())
            .collect();
        let published = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(
            keys.len(),
            published,
            "a frozen identity key answers twice"
        );
        assert_eq!(published, PUBLISHED_ENVIRONMENT_IDENTITY_COUNT);
        assert!(
            keys.iter().all(|key| !key.is_empty()),
            "a frozen identity key is absent"
        );
    }

    /// Reddens when a second literal copy of the frozen key table reappears.
    ///
    /// A copy that has drifted differs from this one in an entry or two, so
    /// membership is not asked as "carries every key" — that would let the
    /// drifted copy through, which is the only copy that matters.  A file
    /// carrying more than half the frozen keys as tuple heads is a copy.
    #[test]
    fn frozen_table_has_one_home() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let campaign = manifest
            .parent()
            .expect("the evidence crate sits inside the campaign tree");
        let here = manifest.join("src").join("lib.rs");
        let mut sources = Vec::new();
        campaign_sources(campaign, &mut sources);
        assert!(
            sources.len() > 1,
            "the campaign tree answered with no sources at {}",
            campaign.display()
        );
        let mut copies = Vec::new();
        for source in sources {
            if source == here {
                continue;
            }
            let Ok(text) = fs::read_to_string(&source) else {
                continue;
            };
            let identities = FrozenEnvironmentIdentities::default();
            let pairs = identities.pairs();
            let carried = pairs
                .iter()
                .filter(|(key, _)| text.contains(&format!("(\"{key}\",")))
                .count();
            if carried * 2 > pairs.len() {
                copies.push(format!("{} carries {carried}", source.display()));
            }
        }
        assert!(
            copies.is_empty(),
            "the frozen environment table has a second home: {}",
            copies.join(", ")
        );
    }
}
