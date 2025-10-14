use aya_build::{Toolchain, cargo_metadata};
use cargo_metadata::{Metadata, MetadataCommand, Package};

fn main() {
    // Fetch the package's metadata
    let Metadata { packages, .. } = MetadataCommand::new()
        .no_deps()
        .exec()
        .expect("Failed to get cargo metadata");

    // Collect all available eBPF packages
    let prefix = concat!(env!("CARGO_PKG_NAME"), "-");
    let packages: Vec<_> = packages
        .into_iter()
        .filter(|Package { name, .. }| name.starts_with(prefix))
        .collect();

    // Validate packages
    if packages.is_empty() {
        panic!("Cannot find eBPF packages");
    }

    // Build all eBPF packages
    let toolchain = Toolchain::Nightly;
    ::aya_build::build_ebpf(packages, toolchain).expect("Failed to build eBPF packages")
}
