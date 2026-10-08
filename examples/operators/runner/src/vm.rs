//! A real-device experiment inside the kernel that serves its own driver.

use std::{
    io,
    time::{Duration, Instant},
};

use polylogy::{Demand, LeaseMode};
use polylogy_control::VmSpec;
use polytime_machine_npu::runtime::claim;
use wasm_direct_fs::store::Store;

use crate::Arguments;

/// Runs the experiment inside a VM holding the claimed devices.
pub fn run(args: &Arguments) -> io::Result<()> {
    let store = Store::open(&args.store);
    let initrd = match &args.initrd {
        Some(path) => path.clone(),
        None => crate::initrd::prepare(args, &store)?,
    };
    let mut answer = None;
    wasm_direct_core::try_block_on(async {
        answer = Some(experiment(args, &initrd).await);
        Ok(())
    })
    .map_err(io::Error::other)?;
    answer
        .ok_or_else(|| io::Error::other("VM experiment returned no result"))?
}

/// Claims the devices, runs the VM to its end and publishes the guest result.
async fn experiment(
    args: &Arguments,
    initrd: &std::path::Path,
) -> io::Result<()> {
    let kernel = args.kernel.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
    let share = args.share.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
    let (namespace, devices, excluded) = crate::placement::select(args).await?;
    let class = claim::rngd_class(None);
    let count = u32::try_from(devices.len()).map_err(io::Error::other)?;
    let demand = Demand {
        class: class.name,
        request: count,
        limit: Some(count),
        mode: LeaseMode::Vfio,
        on: Some(namespace.here().to_owned()),
        exclude: excluded,
        ..Demand::default()
    };
    let held = namespace
        .claim(demand)
        .await
        .map_err(|error| io::Error::other(error.to_string()))?;
    let id = held.lease().id.clone();
    ::wasm_direct_core::tracing::info!(
        lease = %id,
        devices = %held.lease().bdfs().join(" "),
        "operators lease"
    );
    let store = Store::open(&args.store);
    let guest_store =
        Store::open(&share.join("guest-results").display().to_string());
    let _ = guest_store.delete("operators/result");
    let outcome = async {
        if held.lease().bdfs().iter().any(|bdf| !devices.iter().any(|allowed| allowed.as_str() == *bdf)) {
            return Err(io::Error::other("placement contains a device outside the requested set"));
        }
        let spec = VmSpec {
            vcpus: 8, memory_mib: args.memory_mib, iommu: true,
            kernel: Some(kernel.display().to_string()), initrd: Some(initrd.display().to_string()),
            append: Some("console=ttyS0 panic=-1 rdinit=/init intel_iommu=on pci=realloc".to_owned()),
            extra: vec!["-no-reboot".to_owned(), "-nic".to_owned(), "none".to_owned(),
                "-virtfs".to_owned(),
                "local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap,id=hostroot".to_owned(),
                "-virtfs".to_owned(),
                format!("local,path={},mount_tag=operators,security_model=none,multidevs=remap,id=operators", share.display())],
            ..VmSpec::default()
        };
        let (_, running) = namespace.node().ledger().start_vm(&id, &spec).await.map_err(|error| io::Error::other(error.to_string()))?;
        ::wasm_direct_core::tracing::info!(
            vm = %running.id,
            pid = running.pid,
            "operators VM"
        );
        let started = Instant::now();
        loop {
            let stat = polylogy_control::attr::text(&format!("/proc/{}/stat", running.pid)).await;
            let live = stat.as_ref().ok().and_then(|line| line.rsplit_once(") "))
                .is_some_and(|(_, rest)| !rest.starts_with('Z'));
            if !live { break; }
            if started.elapsed() > Duration::from_secs(args.vm_seconds) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, format!("VM {id}")));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let serial = running.files.serial;
        store.run(move |fs| async move { fs.import(&serial, "operators/vm-console", &[], false).await })
            .map_err(io::Error::other)?;
        let serial = store.read("operators/vm-console").map_err(io::Error::other)?;
        ::wasm_direct_core::tracing::info!(
            console = %String::from_utf8_lossy(&serial),
            "operators VM console"
        );
        if let Ok(bytes) = guest_store.read("operators/result") {
            let mut result: serde_json::Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            result["npu_count"] = serde_json::json!(count);
            result["npu_indices"] = serde_json::json!(args.npu_indices);
            result["devices"] = serde_json::json!(held.lease().bdfs());
            result["lease"] = serde_json::json!(id);
            crate::publish_result(args, &store, &result)?;
        }
        if !serial.windows(b"OPERATORS_EXIT 0".len()).any(|bytes| bytes == b"OPERATORS_EXIT 0") {
            return Err(io::Error::other("guest experiment ended before its successful exit record"));
        }
        Ok(())
    }.await;
    let returned = held
        .release()
        .await
        .map_err(|error| io::Error::other(error.to_string()));
    returned?;
    ::wasm_direct_core::tracing::info!(lease = %id, "operators lease released");
    outcome
}
