//! Every constant this crate defines.

pub(crate) mod agent {
    /// The container id scheme of a launch.
    pub(crate) const LAUNCH_SCHEME: &str = "polylogy://";

    /// The runtime class whose pods run as the VM of a VFIO lease.
    pub const VFIO_RUNTIME: &str = "polylogy-vfio";

    /// The pod annotation holding the VM spec of a `polylogy-vfio` pod.
    pub const VM_ANNOTATION: &str = "polylogy.io/vm";

    /// The container id scheme of a lease VM.
    pub(crate) const VM_SCHEME: &str = "polylogy-vm://";

    /// The runtime class whose containers are wasm-direct works.
    pub const WORK_RUNTIME: &str = "polylogy-work";
}

pub(crate) mod api {
    /// The prefix of the node API.
    pub const PREFIX: &str = "/polylogy/v1";
}

pub(crate) mod io {
    /// The bytes one read of standard input takes.
    pub(crate) const CHUNK: u64 = 1 << 16;
}

pub(crate) mod namespace {
    /// The label naming the holder Pod of a claim on a writable cluster.
    pub const HOLDER_POD_LABEL: &str = "polylogy.io/holder-pod";

    /// The API status of a delete whose holder Pod is already gone.
    pub(crate) const NOT_FOUND: u16 = 404;
}

pub(crate) mod settings {
    /// The configuration file every polylogy crate reads.
    pub const CONFIG_PATH: &str = "/etc/polylogy/config.json";

    /// The container image of a holder Pod when `namespace.holderImage` is
    /// absent.
    pub const HOLDER_IMAGE: &str = "polylogy-holder";
}

#[cfg(feature = "works")]
pub(crate) mod works {
    /// Clock ticks a second in `/proc/<pid>/stat` (Linux `USER_HZ`).
    pub(crate) const CLOCK_TICKS: u64 = 100;
}
