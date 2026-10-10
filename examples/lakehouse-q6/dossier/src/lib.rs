//! The frozen software-identity oracle of the lakehouse Q6 capture.
//!
//! The campaign publishes one environment table ahead of its first warm-up,
//! and every later reader answers against that one publication: the
//! collector that vets a published config and the analysis that vets a
//! capture against the config read the same table.
//!
//! The table lives in this library target, apart from both readers, so the
//! two read one copy: two frozen copies are two oracles, and a correction of
//! one leaves the other answering the old identity.

pub mod consts;
pub mod shared;

/// Software identities frozen ahead of the campaign's first warm-up.
///
/// This is the publication itself: a capture gains admission when its
/// published environment map carries exactly these key/value pairs, widened
/// by [`CAPTURE_ENVIRONMENT_KEYS`](consts::CAPTURE_ENVIRONMENT_KEYS) alone.
/// Each runner takes the values on its command line through [`SiteArgs`],
/// where clap reads them from the `Q6_IDENTITY_*` variables.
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

/// The registered cluster on the command line: the nodes of the analytical
/// client and the storage server and the frozen software identities, each
/// one read from its `.env` variable.
#[derive(Clone, Debug, Default, ::clap::Args)]
pub struct SiteArgs {
    /// Node registered for the analytical client.
    #[arg(long, env = "Q6_CLIENT_NODE")]
    pub client_node: Option<String>,

    /// Node registered for the storage server.
    #[arg(long, env = "Q6_STORAGE_NODE")]
    pub storage_node: Option<String>,

    /// Frozen `iceberg_rust` software identity.
    #[arg(long = "identity-iceberg-rust", env = "Q6_IDENTITY_ICEBERG_RUST")]
    pub iceberg_rust: Option<String>,

    /// Frozen `iceberg_datafusion` software identity.
    #[arg(
        long = "identity-iceberg-datafusion",
        env = "Q6_IDENTITY_ICEBERG_DATAFUSION"
    )]
    pub iceberg_datafusion: Option<String>,

    /// Frozen `datafusion` software identity.
    #[arg(long = "identity-datafusion", env = "Q6_IDENTITY_DATAFUSION")]
    pub datafusion: Option<String>,

    /// Frozen `arrow` software identity.
    #[arg(long = "identity-arrow", env = "Q6_IDENTITY_ARROW")]
    pub arrow: Option<String>,

    /// Frozen `parquet` software identity.
    #[arg(long = "identity-parquet", env = "Q6_IDENTITY_PARQUET")]
    pub parquet: Option<String>,

    /// Frozen `wasmtime` software identity.
    #[arg(long = "identity-wasmtime", env = "Q6_IDENTITY_WASMTIME")]
    pub wasmtime: Option<String>,

    /// Frozen `versitygw` software identity.
    #[arg(long = "identity-versitygw", env = "Q6_IDENTITY_VERSITYGW")]
    pub versitygw: Option<String>,

    /// Frozen `kubernetes` software identity.
    #[arg(long = "identity-kubernetes", env = "Q6_IDENTITY_KUBERNETES")]
    pub kubernetes: Option<String>,

    /// Frozen `rook` software identity.
    #[arg(long = "identity-rook", env = "Q6_IDENTITY_ROOK")]
    pub rook: Option<String>,

    /// Frozen `ceph` software identity.
    #[arg(long = "identity-ceph", env = "Q6_IDENTITY_CEPH")]
    pub ceph: Option<String>,

    /// Frozen `rust` software identity.
    #[arg(long = "identity-rust", env = "Q6_IDENTITY_RUST")]
    pub rust: Option<String>,

    /// Frozen `client_os` software identity.
    #[arg(long = "identity-client-os", env = "Q6_IDENTITY_CLIENT_OS")]
    pub client_os: Option<String>,

    /// Frozen `client_kernel` software identity.
    #[arg(long = "identity-client-kernel", env = "Q6_IDENTITY_CLIENT_KERNEL")]
    pub client_kernel: Option<String>,

    /// Frozen `storage_os` software identity.
    #[arg(long = "identity-storage-os", env = "Q6_IDENTITY_STORAGE_OS")]
    pub storage_os: Option<String>,

    /// Frozen `storage_kernel` software identity.
    #[arg(
        long = "identity-storage-kernel",
        env = "Q6_IDENTITY_STORAGE_KERNEL"
    )]
    pub storage_kernel: Option<String>,
}

impl SiteArgs {
    /// Answers the frozen identities once every one of them stands set.
    pub fn identities(&self) -> Option<FrozenEnvironmentIdentities> {
        Some(FrozenEnvironmentIdentities {
            iceberg_rust: self.iceberg_rust.clone()?,
            iceberg_datafusion: self.iceberg_datafusion.clone()?,
            datafusion: self.datafusion.clone()?,
            arrow: self.arrow.clone()?,
            parquet: self.parquet.clone()?,
            wasmtime: self.wasmtime.clone()?,
            versitygw: self.versitygw.clone()?,
            kubernetes: self.kubernetes.clone()?,
            rook: self.rook.clone()?,
            ceph: self.ceph.clone()?,
            rust: self.rust.clone()?,
            client_os: self.client_os.clone()?,
            client_kernel: self.client_kernel.clone()?,
            storage_os: self.storage_os.clone()?,
            storage_kernel: self.storage_kernel.clone()?,
        })
    }
}

/// The pod a command runs in on the command line, each field read from its
/// Kubernetes downward API variable.
#[derive(Clone, Debug, Default, ::clap::Args)]
pub struct PodArgs {
    /// Node this command runs on, from the Kubernetes downward API.
    #[arg(long, env = "NODE_NAME")]
    pub node_name: Option<String>,

    /// Pod this command runs in, from the Kubernetes downward API.
    #[arg(long, env = "POD_NAME")]
    pub pod_name: Option<String>,

    /// Host name of the pod this command runs in.
    #[arg(long, env = "HOSTNAME")]
    pub hostname: Option<String>,

    /// UID of the pod this command runs in, from the Kubernetes downward API.
    #[arg(long, env = "POD_UID")]
    pub pod_uid: Option<String>,
}

impl PodArgs {
    /// Answers the pod name: `POD_NAME`, else the host name.
    pub fn pod_name(&self) -> Option<&str> {
        self.pod_name.as_deref().or(self.hostname.as_deref())
    }
}
