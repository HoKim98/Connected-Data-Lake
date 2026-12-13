//! The lease ledger: acquire, renew and release under the ledger lock, TTL
//! reclaim after a holder check, and the return of every function to the
//! binding it had before.
//!
//! `<state>/leases/<id>.json` holds one [`Lease`] each, replaced through a
//! temporary file and a rename. A lease reaches its file before the first
//! hardware change, so the ledger always knows the previous binding of every
//! function it touched.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};
use core::time::Duration;

use polylogy_graph::{
    AcceleratorClass, Demand, Lease, LeaseMode, LeasedDevice, Placement,
    PreviousBinding, VmHandle, Window, id,
};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{builtins, error::ErrorKind};

pub use crate::consts::ledger::VM_GROUP_LABEL;
use crate::{
    action::{Action, Outcome},
    attr,
    config::{Config, machine_id_sources},
    fault::{Result, bail},
    kmod, lock,
    pci::{self, Binding, Function},
    process, vfio,
    vm::{self, Passthrough, VmSpec},
};

/// One acquire request.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Request {
    pub demand: Demand,
    /// Who asks (a work, a pod, a script).
    pub holder: String,
    /// The holder process the TTL reclaim checks.
    pub pid: Option<u32>,
    /// The lease lifetime between renewals; absent takes the configured one.
    pub ttl_ms: Option<u64>,
    /// The ranked placement; its devices lead the grant in ring order.
    pub placement: Option<Placement>,
    pub labels: BTreeMap<String, String>,
    /// The class of the demand, written to `<state>/classes` before the
    /// grant.
    pub class: Option<AcceleratorClass>,
}

/// A ledger answer and the hardware changes behind it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub lease: Lease,
    pub outcomes: Vec<Outcome>,
}

/// How one function of a class stands for a new lease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Standing {
    /// Unbound, or vfio-pci with a closed group.
    Free,
    /// The class module serves it with every engine idle.
    Serving,
    /// Somebody holds it.
    Held { by: String },
}

/// One function of a class and how it stands.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Survey {
    pub function: Function,
    pub standing: Standing,
}

/// The ledger of one state directory.
pub struct Ledger<'a> {
    config: &'a Config,
}

impl<'a> Ledger<'a> {
    pub const fn new(config: &'a Config) -> Self {
        Self { config }
    }

    fn lease_path(&self, lease: &str) -> String {
        format!("{}/{lease}.json", self.config.state_path("leases"))
    }

    /// Every lease on file.
    pub async fn leases(&self) -> Result<Vec<Lease>> {
        let dir = self.config.state_path("leases");
        let mut leases = Vec::new();
        let names = match attr::names(&dir).await {
            Ok(names) => names,
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                return Ok(leases);
            }
            Err(error) => return Err(error),
        };
        for name in names.iter().filter(|name| name.ends_with(".json")) {
            let bytes = attr::read(&format!("{dir}/{name}")).await?;
            leases.push(::serde_json::from_slice(&bytes)?);
        }
        Ok(leases)
    }

    /// One lease on file.
    pub async fn lease(&self, lease: &str) -> Result<Lease> {
        let bytes = attr::read(&self.lease_path(lease)).await?;
        Ok(::serde_json::from_slice(&bytes)?)
    }

    async fn store(&self, lease: &Lease) -> Result<()> {
        attr::mkdir(&self.config.state_path("leases")).await?;
        let bytes = ::serde_json::to_vec_pretty(lease)?;
        attr::replace(&self.lease_path(&lease.id), &bytes).await
    }

    async fn forget(&self, lease: &str) -> Result<()> {
        attr::unlink(&self.lease_path(lease)).await
    }

    /// Every class on file.
    pub async fn classes(&self) -> Result<Vec<AcceleratorClass>> {
        let dir = self.config.state_path("classes");
        let mut classes = Vec::new();
        let names = match attr::names(&dir).await {
            Ok(names) => names,
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                return Ok(classes);
            }
            Err(error) => return Err(error),
        };
        for name in names.iter().filter(|name| name.ends_with(".json")) {
            let bytes = attr::read(&format!("{dir}/{name}")).await?;
            classes.push(::serde_json::from_slice(&bytes)?);
        }
        Ok(classes)
    }

    /// Writes one class to `<state>/classes/<name>.json`, its name spelled
    /// with `_` for every character outside `[A-Za-z0-9.-]`.
    pub async fn install_class(&self, class: &AcceleratorClass) -> Result<()> {
        let dir = self.config.state_path("classes");
        attr::mkdir(&dir).await?;
        let file: String = class
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let bytes = ::serde_json::to_vec_pretty(class)?;
        attr::replace(&format!("{dir}/{file}.json"), &bytes).await
    }

    /// The class of one name.
    pub async fn class(&self, name: &str) -> Result<AcceleratorClass> {
        match self
            .classes()
            .await?
            .into_iter()
            .find(|class| class.name == name)
        {
            Some(class) => Ok(class),
            None => bail!(
                NotFound,
                "class {name} under {}",
                self.config.state_path("classes")
            ),
        }
    }

    /// Every function of a class and how it stands, in address order.
    pub async fn survey(
        &self,
        class: &AcceleratorClass,
    ) -> Result<Vec<Survey>> {
        let leased: BTreeMap<String, String> = self
            .leases()
            .await?
            .into_iter()
            .flat_map(|lease| {
                lease
                    .devices
                    .into_iter()
                    .filter(|device| device.kube.is_none())
                    .map(move |device| (device.bdf, lease.id.clone()))
            })
            .collect();
        let mut surveys = Vec::new();
        for function in
            pci::matching(self.config, class.vendor, &class.devices).await?
        {
            if !class_code_matches(class, function.class) {
                continue;
            }
            let standing = match leased.get(&function.address) {
                Some(lease) => Standing::Held {
                    by: format!("lease {lease}"),
                },
                None => standing(self.config, class, &function).await?,
            };
            surveys.push(Survey { function, standing });
        }
        Ok(surveys)
    }

    /// Takes the ledger lock and reclaims expired leases whose holder is
    /// gone.
    pub async fn reclaim(&self) -> Result<Vec<Report>> {
        let held = lock::ledger(self.config).await?;
        let result = self.reclaim_locked().await;
        held.release().await?;
        result
    }

    async fn reclaim_locked(&self) -> Result<Vec<Report>> {
        let now = now_unix_ms().await?;
        let mut reports = Vec::new();
        for lease in self.leases().await? {
            if lease.expired(now) && !self.holder_alive(&lease).await {
                if recorded(&lease) {
                    self.forget(&lease.id).await?;
                    reports.push(Report {
                        lease,
                        outcomes: Vec::new(),
                    });
                    continue;
                }
                let class = self.class(&lease.class).await?;
                reports.push(self.release_locked(lease, &class).await?);
            }
        }
        Ok(reports)
    }

    /// Answers whether the holder of a lease still runs: its process, or
    /// its VM.
    pub async fn holder_alive(&self, lease: &Lease) -> bool {
        if let Some(pid) = lease.pid
            && attr::exists(&format!("{}/{pid}", self.config.proc_root())).await
        {
            return true;
        }
        lease.vm.is_some() && vm::running(self.config, &lease.id).await
    }

    /// Grants `k` functions of the demanded class, `request <= k <= limit`,
    /// as many as are free.
    pub async fn acquire(&self, request: &Request) -> Result<Report> {
        let held = lock::ledger(self.config).await?;
        let result = self.acquire_locked(request).await;
        held.release().await?;
        result
    }

    async fn acquire_locked(&self, request: &Request) -> Result<Report> {
        if let Some(class) = &request.class {
            self.install_class(class).await?;
        }
        let mut outcomes = Vec::new();
        for report in self.reclaim_locked().await? {
            outcomes.extend(report.outcomes);
        }
        let demand = &request.demand;
        let class = self.class(&demand.class).await?;
        let machine = machine_id().await?;
        let excluded: BTreeSet<&str> =
            demand.exclude.iter().map(String::as_str).collect();
        let mut free: Vec<Survey> = self
            .survey(&class)
            .await?
            .into_iter()
            .filter(|survey| {
                matches!(survey.standing, Standing::Free | Standing::Serving)
            })
            .filter(|survey| {
                let address = survey.function.address.as_str();
                !excluded.contains(address)
                    && !excluded.contains(id::pci(&machine, address).as_str())
            })
            .collect();
        if let Some(placement) = &request.placement {
            let mut ranked: Vec<_> = placement.devices.iter().collect();
            ranked.sort_by_key(|device| device.ordinal);
            let rank = |address: &str| {
                ranked
                    .iter()
                    .position(|device| device.bdf == address)
                    .unwrap_or(usize::MAX)
            };
            free.sort_by_key(|survey| rank(&survey.function.address));
        }
        let k = grant_count(demand, &class, free.len())?;
        free.truncate(k);
        let now = now_unix_ms().await?;
        let lease_id = process::uuid().await?;
        let devices: Vec<LeasedDevice> = free
            .iter()
            .zip(0u32..)
            .map(|(survey, ordinal)| LeasedDevice {
                id: id::pci(&machine, &survey.function.address),
                bdf: survey.function.address.clone(),
                ordinal,
                previous: previous(&survey.function.binding),
                iommu_group: survey
                    .function
                    .iommu_group
                    .as_deref()
                    .and_then(|g| g.parse().ok()),
                numa_node: survey.function.numa,
                kube: None,
                record: BTreeMap::new(),
                windows: Vec::new(),
            })
            .collect();
        let mut lease = Lease {
            id: lease_id,
            class: class.name.clone(),
            machine,
            holder: request.holder.clone(),
            mode: demand.mode,
            form: demand.forms.first().copied().unwrap_or_default(),
            devices,
            acquired_unix_ms: now,
            renewed_unix_ms: now,
            ttl_ms: request.ttl_ms.unwrap_or_else(|| {
                self.config.lease_ttl_secs.saturating_mul(1000)
            }),
            pid: request.pid,
            module_loaded: false,
            vm: None,
            placement: request.placement.clone(),
            labels: request.labels.clone(),
        };
        self.store(&lease).await?;
        let external =
            match lock::take_all(&class.external_locks, self.config).await {
                Ok(external) => external,
                Err(error) => {
                    self.forget(&lease.id).await?;
                    return Err(error);
                }
            };
        let serving: BTreeSet<String> = free
            .iter()
            .filter(|survey| survey.standing == Standing::Serving)
            .map(|survey| survey.function.address.clone())
            .collect();
        let brought = match lease.mode {
            LeaseMode::Vfio => self.bring_vfio(&lease, &mut outcomes).await,
            LeaseMode::Host => {
                self.bring_host(&mut lease, &class, &serving, &mut outcomes)
                    .await
            }
        };
        if let Err(error) = brought {
            if let Err(error) =
                self.restore_devices(&lease, &class, &mut outcomes).await
            {
                ::wasm_direct_core::tracing::warn!(
                    "failed to restore the devices of a lease: {error}"
                );
            }
            if let Err(error) = self.forget(&lease.id).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to forget a lease: {error}"
                );
            }
            lock::release_all(external).await;
            return Err(error);
        }
        self.snapshot(&mut lease, &class).await?;
        self.store(&lease).await?;
        lock::release_all(external).await;
        Ok(Report { lease, outcomes })
    }

    /// Records a lease on devices another system serves (a Kubernetes
    /// cluster polylogy reads alone): the ledger holds the claim, the devices
    /// see no hardware change, and a device another lease records stays
    /// with that lease.
    pub async fn hold(
        &self,
        request: &Request,
        machine: &str,
        devices: Vec<LeasedDevice>,
    ) -> Result<Report> {
        let held = lock::ledger(self.config).await?;
        let result = self.hold_locked(request, machine, devices).await;
        held.release().await?;
        result
    }

    async fn hold_locked(
        &self,
        request: &Request,
        machine: &str,
        devices: Vec<LeasedDevice>,
    ) -> Result<Report> {
        let mut outcomes = Vec::new();
        for report in self.reclaim_locked().await? {
            outcomes.extend(report.outcomes);
        }
        if devices.is_empty()
            || devices.iter().any(|device| device.kube.is_none())
        {
            bail!(
                InvalidInput,
                "a recorded lease takes Kubernetes devices alone"
            );
        }
        for lease in self.leases().await? {
            if let Some(taken) = lease.devices.iter().find(|device| {
                devices.iter().any(|wanted| {
                    wanted.kube.is_some() && wanted.kube == device.kube
                })
            }) {
                bail!(ResourceBusy, "lease {} holds {}", lease.id, taken.id);
            }
        }
        let now = now_unix_ms().await?;
        let lease = Lease {
            id: process::uuid().await?,
            class: request.demand.class.clone(),
            machine: String::from(machine),
            holder: request.holder.clone(),
            mode: request.demand.mode,
            form: request.demand.forms.first().copied().unwrap_or_default(),
            devices,
            acquired_unix_ms: now,
            renewed_unix_ms: now,
            ttl_ms: request.ttl_ms.unwrap_or_else(|| {
                self.config.lease_ttl_secs.saturating_mul(1000)
            }),
            pid: request.pid,
            module_loaded: false,
            vm: None,
            placement: request.placement.clone(),
            labels: request.labels.clone(),
        };
        self.store(&lease).await?;
        Ok(Report { lease, outcomes })
    }

    async fn bring_vfio(
        &self,
        lease: &Lease,
        outcomes: &mut Vec<Outcome>,
    ) -> Result<()> {
        for device in &lease.devices {
            outcomes.extend(vfio::handover(self.config, &device.bdf).await?);
        }
        Ok(())
    }

    async fn bring_host(
        &self,
        lease: &mut Lease,
        class: &AcceleratorClass,
        serving: &BTreeSet<String>,
        outcomes: &mut Vec<Outcome>,
    ) -> Result<()> {
        let Some(module) = &class.module else {
            bail!(
                Unsupported,
                "class {} names an empty host module",
                class.name
            );
        };
        let resident = kmod::loaded(self.config, &module.name).await;
        if resident && let Some(own) = &module.own_parameter {
            let path = format!(
                "{}/parameters/{own}",
                self.config.module(&module.name)
            );
            if !attr::exists(&path).await {
                bail!(
                    ResourceBusy,
                    "a foreign {} serves the class",
                    module.name
                );
            }
        }
        let fresh: Vec<String> = lease
            .devices
            .iter()
            .map(|device| device.bdf.clone())
            .filter(|bdf| !serving.contains(bdf))
            .collect();
        for bdf in &fresh {
            outcomes.push(
                Action::Unbind {
                    function: bdf.clone(),
                }
                .apply(self.config)
                .await?,
            );
            let clear = Action::Override {
                function: bdf.clone(),
                driver: None,
            };
            outcomes.push(clear.apply(self.config).await?);
            if !resident {
                outcomes.push(
                    Action::Reset {
                        function: bdf.clone(),
                    }
                    .apply(self.config)
                    .await?,
                );
            }
        }
        if !resident {
            let Some(file) = &module.file else {
                bail!(
                    NotFound,
                    "class {} names an empty module file for {}",
                    class.name,
                    module.name
                );
            };
            let insmod = Action::Insmod {
                path: file.clone(),
                params: module.parameters.clone(),
            };
            outcomes.push(insmod.apply(self.config).await?);
            lease.module_loaded = true;
            self.store(lease).await?;
        }
        for bdf in &fresh {
            let bind = Action::Bind {
                function: bdf.clone(),
                driver: module.name.clone(),
            };
            outcomes.push(bind.apply(self.config).await?);
        }
        if class.management_class.is_some() {
            let wait = class
                .ready_wait_ms
                .unwrap_or_else(|| self.config.ready_secs.saturating_mul(1000));
            for bdf in &fresh {
                self.ready(class, bdf, wait).await?;
            }
        }
        Ok(())
    }

    /// The device record (the class's `record_attributes` under each
    /// function's management device) and the BAR windows of every leased
    /// function, as the grant brought them up.
    async fn snapshot(
        &self,
        lease: &mut Lease,
        class: &AcceleratorClass,
    ) -> Result<()> {
        for device in lease
            .devices
            .iter_mut()
            .filter(|device| !device.bdf.is_empty())
        {
            if let Some(management) = &class.management_class
                && !class.record_attributes.is_empty()
                && let Some(name) =
                    management_device(self.config, class, &device.bdf).await?
            {
                for attribute in &class.record_attributes {
                    let path = format!(
                        "{}/class/{management}/{name}/{attribute}",
                        self.config.sysfs
                    );
                    if let Some(text) = attr::text_opt(&path).await? {
                        device.record.insert(attribute.clone(), text);
                    }
                }
            }
            if let Some(text) = attr::text_opt(&format!(
                "{}/resource",
                self.config.device(&device.bdf)
            ))
            .await?
            {
                device.windows = windows(&text);
            }
        }
        Ok(())
    }

    /// Waits until a management class device names the function.
    async fn ready(
        &self,
        class: &AcceleratorClass,
        bdf: &str,
        wait_ms: u64,
    ) -> Result<String> {
        let start = process::now_ms().await?;
        let limit = i64::try_from(wait_ms).unwrap_or(i64::MAX);
        loop {
            if let Some(name) =
                management_device(self.config, class, bdf).await?
            {
                return Ok(name);
            }
            if process::now_ms().await?.saturating_sub(start) >= limit {
                bail!(
                    TimedOut,
                    "{bdf} shows its {:?} device past {wait_ms} ms",
                    class.management_class
                );
            }
            builtins::time::sleep(Duration::from_millis(self.config.poll_ms))
                .await?;
        }
    }

    /// Extends a lease by its TTL from now.
    pub async fn renew(
        &self,
        lease: &str,
        ttl_ms: Option<u64>,
    ) -> Result<Lease> {
        let held = lock::ledger(self.config).await?;
        let result = async {
            let mut lease = self.lease(lease).await?;
            lease.renewed_unix_ms = now_unix_ms().await?;
            if let Some(ttl) = ttl_ms {
                lease.ttl_ms = ttl;
            }
            self.store(&lease).await?;
            Ok(lease)
        }
        .await;
        held.release().await?;
        result
    }

    /// Stops the lease's VM, returns every function to its previous binding
    /// and drops the lease.
    pub async fn release(&self, lease: &str) -> Result<Report> {
        let held = lock::ledger(self.config).await?;
        let result = async {
            let lease = self.lease(lease).await?;
            if recorded(&lease) {
                self.forget(&lease.id).await?;
                return Ok(Report {
                    lease,
                    outcomes: Vec::new(),
                });
            }
            let class = self.class(&lease.class).await?;
            self.release_locked(lease, &class).await
        }
        .await;
        held.release().await?;
        result
    }

    async fn release_locked(
        &self,
        lease: Lease,
        class: &AcceleratorClass,
    ) -> Result<Report> {
        let external =
            lock::take_all(&class.external_locks, self.config).await?;
        let mut outcomes = Vec::new();
        let result = async {
            if lease.vm.is_some() || vm::running(self.config, &lease.id).await {
                vm::stop(self.config, &lease.id).await?;
            }
            self.restore_devices(&lease, class, &mut outcomes).await?;
            self.forget(&lease.id).await
        }
        .await;
        lock::release_all(external).await;
        result.map(|()| Report { lease, outcomes })
    }

    /// Takes every function of a lease off the class module, unloads the
    /// module this lease loaded when it is the last host lease of the class,
    /// and restores
    /// each previous binding.
    async fn restore_devices(
        &self,
        lease: &Lease,
        class: &AcceleratorClass,
        outcomes: &mut Vec<Outcome>,
    ) -> Result<()> {
        if let Some(module) = &class.module {
            let name = module.name.as_str();
            for device in &lease.devices {
                let binding = pci::binding(self.config, &device.bdf).await?;
                if binding.driver.as_deref() == Some(name)
                    && device.previous.driver.as_deref() != Some(name)
                {
                    let unbind = Action::Unbind {
                        function: device.bdf.clone(),
                    };
                    outcomes.push(unbind.apply(self.config).await?);
                }
            }
            if lease.module_loaded {
                let heir = self.leases().await?.into_iter().find(|other| {
                    other.id != lease.id
                        && other.class == lease.class
                        && other.mode == LeaseMode::Host
                });
                match heir {
                    // The module stays for the remaining host lease, which
                    // unloads it on its own release.
                    Some(mut heir) => {
                        heir.module_loaded = true;
                        self.store(&heir).await?;
                    }
                    None if kmod::loaded(self.config, name).await
                        && self.idle(name).await? =>
                    {
                        let rmmod = Action::Rmmod {
                            module: module.name.clone(),
                        };
                        outcomes.push(rmmod.apply(self.config).await?);
                    }
                    None => {}
                }
            }
        }
        for device in &lease.devices {
            let previous = Binding {
                driver: device.previous.driver.clone(),
                driver_override: device.previous.driver_override.clone(),
            };
            outcomes.extend(
                vfio::restore(self.config, &device.bdf, &previous).await?,
            );
        }
        Ok(())
    }

    /// Waits for a module's references to drain; closing the last session
    /// drops them asynchronously.
    async fn idle(&self, module: &str) -> Result<bool> {
        let start = process::now_ms().await?;
        let limit = i64::try_from(self.config.ready_secs.saturating_mul(1000))
            .unwrap_or(i64::MAX);
        loop {
            if kmod::refcnt(self.config, module).await? == 0 {
                return Ok(true);
            }
            if process::now_ms().await?.saturating_sub(start) >= limit {
                return Ok(false);
            }
            builtins::time::sleep(Duration::from_millis(self.config.poll_ms))
                .await?;
        }
    }

    /// Starts the VM of a VFIO lease and records it in the lease.
    pub async fn start_vm(
        &self,
        lease: &str,
        spec: &VmSpec,
    ) -> Result<(Lease, vm::Running)> {
        let held = lock::ledger(self.config).await?;
        let result = async {
            let mut lease = self.lease(lease).await?;
            if lease.mode != LeaseMode::Vfio {
                bail!(
                    InvalidInput,
                    "lease {} holds its devices in host mode",
                    lease.id
                );
            }
            let mut functions = Vec::with_capacity(lease.devices.len());
            for bdf in lease.bdfs() {
                let device =
                    lease.devices.iter().find(|device| device.bdf == bdf);
                functions.push(Passthrough {
                    function: String::from(bdf),
                    switch: pci::switch_of(self.config, bdf).await?,
                    numa: device.and_then(|device| device.numa_node),
                    prefetch64_bytes: pci::prefetch64_bytes(self.config, bdf)
                        .await?,
                });
            }
            let running =
                vm::start(self.config, &lease.id, spec, &functions).await?;
            lease.vm = Some(VmHandle {
                pid: Some(running.pid),
                qmp: Some(running.files.qmp.clone()),
                ssh: running.ssh.clone(),
            });
            lease.labels.insert(
                String::from(VM_GROUP_LABEL),
                running.group.path.clone(),
            );
            self.store(&lease).await?;
            Ok((lease, running))
        }
        .await;
        held.release().await?;
        result
    }

    /// Stops the VM of a lease and keeps the lease.
    pub async fn stop_vm(&self, lease: &str) -> Result<Lease> {
        let held = lock::ledger(self.config).await?;
        let result = async {
            let mut lease = self.lease(lease).await?;
            vm::stop(self.config, &lease.id).await?;
            lease.vm = None;
            lease.labels.remove(VM_GROUP_LABEL);
            self.store(&lease).await?;
            Ok(lease)
        }
        .await;
        held.release().await?;
        result
    }
}

/// Whether a lease records devices another system serves, so its release
/// forgets the record and leaves every local function alone.
pub fn recorded(lease: &Lease) -> bool {
    !lease.devices.is_empty()
        && lease.devices.iter().all(|device| device.kube.is_some())
}

/// How many functions a demand gets out of `free`.
pub fn grant_count(
    demand: &Demand,
    class: &AcceleratorClass,
    free: usize,
) -> Result<usize> {
    let free = u32::try_from(free).unwrap_or(u32::MAX);
    let request = demand
        .request
        .max(class.cards_for(demand.footprint_bytes))
        .max(1);
    let limit = demand.limit.unwrap_or(request).max(request);
    let ceiling = limit.min(free);
    let granted = (request..=ceiling)
        .rev()
        .find(|k| demand.counts.is_empty() || demand.counts.contains(k));
    match granted {
        Some(k) => Ok(usize::try_from(k).unwrap_or(usize::MAX)),
        None => bail!(
            ResourceBusy,
            "{free} free {} cards for request {request} limit {limit} counts {:?}",
            class.name,
            demand.counts
        ),
    }
}

fn class_code_matches(class: &AcceleratorClass, code: u32) -> bool {
    match (class.class_code, class.class_mask) {
        (Some(want), Some(mask)) => code & mask == want & mask,
        (Some(want), None) => code == want,
        (None, _) => true,
    }
}

fn previous(binding: &Binding) -> PreviousBinding {
    PreviousBinding {
        driver: binding.driver.clone(),
        driver_override: binding.driver_override.clone(),
    }
}

/// How one function of a class stands, apart from the ledger.
pub async fn standing(
    config: &Config,
    class: &AcceleratorClass,
    function: &Function,
) -> Result<Standing> {
    let module = class.module.as_ref().map(|module| module.name.as_str());
    Ok(match function.binding.driver.as_deref() {
        None => Standing::Free,
        Some(vfio::DRIVER) => match &function.iommu_group {
            Some(group) if vfio::group_open(config, group).await? => {
                Standing::Held {
                    by: format!("vfio group {group} open"),
                }
            }
            _ => Standing::Free,
        },
        Some(driver) if Some(driver) == module => {
            if let Some(reason) =
                unhealthy(config, class, &function.address).await?
            {
                return Ok(Standing::Held { by: reason });
            }
            match engines_busy(config, class, &function.address).await? {
                Some(0) => Standing::Serving,
                Some(busy) => Standing::Held {
                    by: format!("{busy} engines busy"),
                },
                // A class with an empty occupancy reads the module's
                // reference count: zero references leave every function idle.
                None => match kmod::refcnt(config, driver).await? {
                    0 => Standing::Serving,
                    count => Standing::Held {
                        by: format!("{driver} holds {count} references"),
                    },
                },
            }
        }
        Some(driver) => Standing::Held {
            by: format!("driver {driver}"),
        },
    })
}

/// The memory BARs of a function's sysfs `resource` file: one
/// `start end flags` line per BAR, the six BARs first.
fn windows(text: &str) -> Vec<Window> {
    let hex = |word: &str| {
        u64::from_str_radix(word.trim_start_matches("0x"), 16).ok()
    };
    text.lines()
        .take(6)
        .zip(0_u32..)
        .filter_map(|(line, bar)| {
            let mut words = line.split_whitespace();
            let start = hex(words.next()?)?;
            let end = hex(words.next()?)?;
            (start != 0 && end > start).then(|| Window {
                bar,
                bus_address: start,
                bytes: end - start + 1,
            })
        })
        .collect()
}

/// The management class device that names a function: the class's
/// `management_function` attribute when it names one, else the device link.
pub async fn management_device(
    config: &Config,
    class: &AcceleratorClass,
    bdf: &str,
) -> Result<Option<String>> {
    let Some(management) = &class.management_class else {
        return Ok(None);
    };
    let dir = format!("{}/class/{management}", config.sysfs);
    let names = match attr::names(&dir).await {
        Ok(names) => names,
        Err(error) if *error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    for name in names {
        let named = match &class.management_function {
            Some(attribute) => {
                attr::text_opt(&format!("{dir}/{name}/{attribute}")).await?
            }
            None => attr::link_name(&format!("{dir}/{name}/device")).await?,
        };
        if named.as_deref() == Some(bdf) {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

/// The health reading of a function's management device when the class
/// names a health attribute and the reading differs from the healthy one.
pub async fn unhealthy(
    config: &Config,
    class: &AcceleratorClass,
    bdf: &str,
) -> Result<Option<String>> {
    let (Some(management), Some(attribute), Some(healthy)) = (
        &class.management_class,
        &class.health_attribute,
        &class.healthy,
    ) else {
        return Ok(None);
    };
    let Some(name) = management_device(config, class, bdf).await? else {
        return Ok(None);
    };
    let path =
        format!("{}/class/{management}/{name}/{attribute}", config.sysfs);
    Ok(attr::text_opt(&path)
        .await?
        .filter(|reading| reading != healthy)
        .map(|reading| format!("{attribute} reads {reading}")))
}

/// Busy engines of a function the class module serves, from the class's
/// occupancy attribute (one line per engine, `0` when idle).
pub async fn engines_busy(
    config: &Config,
    class: &AcceleratorClass,
    bdf: &str,
) -> Result<Option<u32>> {
    let Some(occupancy) = &class.occupancy else {
        return Ok(None);
    };
    let mut places = alloc::vec![format!("{}/{occupancy}", config.device(bdf))];
    if let Some(management) = &class.management_class
        && let Some(name) = management_device(config, class, bdf).await?
    {
        places.insert(
            0,
            format!("{}/class/{management}/{name}/{occupancy}", config.sysfs),
        );
    }
    for place in places {
        if let Some(text) = attr::text_opt(&place).await? {
            let busy = text.lines().filter(|line| line.trim() != "0").count();
            return Ok(Some(u32::try_from(busy).unwrap_or(u32::MAX)));
        }
    }
    Ok(None)
}

/// The installed machine key. Services without a mounted system machine ID
/// can receive it through their credential directory or a read-only bind
/// mount. Older installations may keep it in the D-Bus state directory.
pub async fn machine_id() -> Result<String> {
    let installed = ["/etc/machine-id", "/var/lib/dbus/machine-id"];
    for path in installed {
        if let Some(id) = attr::text_opt(path).await?
            && valid_machine_id(&id)
        {
            return Ok(id);
        }
    }
    let mut observed = None;
    for path in machine_id_sources(&installed).await? {
        if let Some(id) = attr::text_opt(&path).await? {
            if !valid_machine_id(&id) {
                bail!(InvalidData, "The service machine ID is invalid");
            }
            if observed.as_ref().is_some_and(|previous| previous != &id) {
                bail!(InvalidData, "The service machine ID sources disagree");
            }
            observed = Some(id);
        }
    }
    match observed {
        Some(id) => Ok(id),
        None => bail!(NotFound, "No installed or service machine ID"),
    }
}

fn valid_machine_id(id: &str) -> bool {
    id.len() == 32
        && id.bytes().all(|byte| byte.is_ascii_hexdigit())
        && u128::from_str_radix(id, 16)
            .is_ok_and(|id| !matches!(id, u128::MIN | u128::MAX))
}

/// Milliseconds since the Unix epoch.
pub async fn now_unix_ms() -> Result<u64> {
    Ok(u64::try_from(process::now_ms().await?).unwrap_or(0))
}
