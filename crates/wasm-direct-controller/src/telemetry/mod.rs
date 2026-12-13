//! The telemetry of the machine.

mod consts;

use alloc::{rc::Rc, string::String, vec::Vec};
use core::cell::RefCell;

use wasm_direct_capacity::{capacity::Capacity, usage::Usage, volume::Volume};
use wasm_direct_console::{disk::Disk, sample::Sample, traffic::Traffic};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    future::spawn_local,
    futures::future::{FutureExt, LocalBoxFuture, Shared, join},
    result::Result,
    serde::BytesSerialize,
};
use wasm_direct_http::{HttpHandle, HttpMethod, HttpResponse};

use crate::http::Http;

use self::consts::{
    CONTENT_TYPE, JSON, ROUTE, ROUTING, SESSIONS, USAGE_MAX_AGE,
    USAGE_STALE_LIMIT,
};

cfg_select! {
    target_os = "linux" => {
        use wasm_direct_capacity::disk;
    }
    _ => {}
}

type UsageSample = (i64, Rc<Usage>);
type UsageRefresh = Shared<LocalBoxFuture<'static, Option<UsageSample>>>;

/// The latest usage sample for one HTTP owner.
#[derive(Default)]
struct UsageCache {
    latest: RefCell<Option<UsageSample>>,
    refreshing: RefCell<Option<UsageRefresh>>,
}

impl UsageCache {
    async fn read(self: &Rc<Self>) -> Result<UsageSample> {
        let now = builtins::clock::wall_clock_now().await?.as_millisecond();
        let latest = self.latest.borrow().clone();
        if let Some(sample) = latest
            && let Some(age) = now.checked_sub(sample.0)
            && (0..USAGE_STALE_LIMIT).contains(&age)
        {
            if age >= USAGE_MAX_AGE {
                drop(self.refresh());
            }
            return Ok(sample);
        }
        // An expired sample or none answers memory at once while the
        // collector reads fresh rates for the next request; no request
        // joins the collector, since each eDMA wake of a shared collector
        // wakes every request that joined it (DataPond-ARM 631 under TCG:
        // the main thread held one core, and its user samples stood most
        // in `Shared::poll`, `Notifier::wake_by_ref`, the waker slab and
        // the waker clone of this collector).
        drop(self.refresh());
        Ok((now, Rc::new(Usage::memory_snapshot().await?)))
    }

    fn refresh(self: &Rc<Self>) -> UsageRefresh {
        if let Some(refresh) = self.refreshing.borrow().as_ref() {
            return refresh.clone();
        }
        let refresh =
            async { Self::collect().await.ok() }.boxed_local().shared();
        self.refreshing.replace(Some(refresh.clone()));
        let cache = Rc::clone(self);
        let pending = refresh.clone();
        drop(spawn_local(async move {
            if let Some(sample) = pending.await {
                cache.latest.replace(Some(sample));
            }
            cache.refreshing.take();
        }));
        refresh
    }

    async fn collect() -> Result<UsageSample> {
        let usage = Rc::new(Usage::read().await?);
        let sampled_at =
            builtins::clock::wall_clock_now().await?.as_millisecond();
        Ok((sampled_at, usage))
    }
}

/// The latest successful disk inventory for one HTTP listener.
#[derive(Default)]
pub(crate) struct InventoryCache {
    latest: RefCell<Option<Inventory>>,
}

struct Inventory {
    generation: Option<i64>,
    read_at: i64,
    data: Rc<(Capacity, Vec<Disk>)>,
}

impl InventoryCache {
    async fn read(&self, generation: Option<i64>) -> Result<Rc<(Capacity, Vec<Disk>)>> {
        let now = builtins::clock::wall_clock_now().await?.as_millisecond();
        if let Some(inventory) = self.latest.borrow().as_ref()
            && inventory.generation == generation
            && now
                .checked_sub(inventory.read_at)
                .is_some_and(|age| (0..USAGE_MAX_AGE).contains(&age))
        {
            return Ok(Rc::clone(&inventory.data));
        }
        let data = Rc::new(Telemetry::inventory().await?);
        self.latest.replace(Some(Inventory {
            generation,
            read_at: now,
            data: Rc::clone(&data),
        }));
        Ok(data)
    }
}

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고" and "인지가능한 모든 리소스를 등록해야
// 하므로, 클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를
// 사용자가 직접 하는 경우가 없어야 한다." and "아무 요청이 없는
// 상태에서는 프로세서 사용량이 0에 가까워야 한다." and "데몬셋 배포
// 환경에서는 비어있는 디스크에 대한 NVMe-over-WebSocket 검증을 수행해야
// 한다"
/// The telemetry of the machine in the JSON form of the console `Sample`,
/// which the local HTTP owner answers at `GET /v1/telemetry`: the logical
/// cores, the memory and the volumes of the machine, and on Linux its empty
/// disks after them, each at an empty mount point with every byte free, read
/// through `wasm-direct-capacity`, beside the remote desktop sessions and the
/// wall clock millisecond of the usage sample. A recent usage sample can
/// serve several requests. The disk inventory refreshes on demand and the
/// desktop session count comes from the session owner for each request.
pub struct Telemetry;

impl Telemetry {
    /// Registers the telemetry at `GET /v1/telemetry` of the local HTTP
    /// owner `http`, each sample asking `sessions` for the remote desktop
    /// sessions of its instant.
    pub fn register<S>(http: &mut Http, sessions: S)
    where
        S: AsyncFn() -> Result<u32> + Clone + 'static,
    {
        let cache = Rc::new(UsageCache::default());
        let inventory = Rc::new(InventoryCache::default());
        http.register(ROUTE, move || {
            let sessions = sessions.clone();
            let cache = Rc::clone(&cache);
            let inventory = Rc::clone(&inventory);
            Some(move |handle| {
                Self::send(
                    handle,
                    sessions.clone(),
                    Rc::clone(&cache),
                    Rc::clone(&inventory),
                )
            })
        });
        http.register(ROUTING, || Some(Self::routing))
    }

    // 교시: "남은일같은소리하네복구다끝냈냐고"
    /// Answers with the machine's routing table in JSON after a read or a
    /// supported route change.
    async fn routing(handle: HttpHandle) -> Result<HttpResponse> {
        #[cfg(target_os = "linux")]
        let mut handle = handle;
        let body = match *handle.method() {
            HttpMethod::GET => Self::routes().await,
            #[cfg(target_os = "linux")]
            HttpMethod::POST => async {
                let body = handle.body().await?;
                Self::apply_route(&body).await?;
                Self::routes().await
            }
            .await,
            _ => Err(ErrorKind::Unsupported.into()),
        };
        let body = match body {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    /// The remote desktop sessions of a controller without its remote
    /// desktop owner, which serves none.
    pub fn without_desktop() -> impl AsyncFn() -> Result<u32> + Copy {
        async || Ok(SESSIONS)
    }

    /// Answers the request `handle` with the sample of this instant in JSON,
    /// or with the status of the error of its read.
    async fn send<S>(
        handle: HttpHandle,
        sessions: S,
        cache: Rc<UsageCache>,
        inventory: Rc<InventoryCache>,
    ) -> Result<HttpResponse>
    where
        S: AsyncFn() -> Result<u32>,
    {
        let body = match Self::sample(sessions, &cache, &inventory).await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    /// Reads the sample of this instant in JSON. An unavailable desktop
    /// session count leaves the machine telemetry available.
    async fn sample<S>(
        sessions: S,
        cache: &Rc<UsageCache>,
        inventory: &InventoryCache,
    ) -> Result<Vec<u8>>
    where
        S: AsyncFn() -> Result<u32>,
    {
        // The inventory and session count can be read during the usage
        // sample interval. A session-count error leaves the other data live.
        let ((inventory, usage), sessions) =
            join(join(inventory.read(None), cache.read()), sessions()).await;
        let inventory = inventory?;
        let (capacity, disks) = &*inventory;
        let (sampled_at, usage) = usage?;
        // The use of the cores, memory and network over the sample interval.
        let networks =
            usage
                .networks()
                .iter()
                .map(|(name, received, sent)| Traffic {
                    capacity_bits_per_second: usage
                        .links()
                        .iter()
                        .find(|(link, _)| link == name)
                        .map(|(_, speed)| *speed),
                    name: name.clone(),
                    received_bytes_per_second: *received,
                    transmitted_bytes_per_second: *sent,
                });
        let sample = Sample {
            available_memory_bytes: usage.available_memory(),
            cpu_count: capacity.cores(),
            cpu_percent: usage.cpu_percent(),
            desktop_sessions: sessions.unwrap_or(SESSIONS),
            disks: disks.clone(),
            networks: networks.collect(),
            sampled_at,
            total_memory_bytes: capacity.memory(),
        };
        sample.to_json_bytes().await
    }

    /// Reads the local inventory needed by the first workspace render.
    /// Usage rates come from the independent telemetry request. A session
    /// count failure still leaves the local disk inventory available.
    #[cfg(feature = "workspace")]
    pub(crate) async fn workspace_sample<S>(
        sessions: S,
        sampled_at: i64,
        generation: i64,
        cache: &InventoryCache,
    ) -> Result<Sample>
    where
        S: AsyncFn() -> Result<u32>,
    {
        let (inventory, sessions) = join(cache.read(Some(generation)), sessions()).await;
        let inventory = inventory?;
        let (capacity, disks) = &*inventory;
        Ok(Sample {
            available_memory_bytes: None,
            cpu_count: capacity.cores(),
            cpu_percent: None,
            desktop_sessions: sessions.unwrap_or(SESSIONS),
            disks: disks.clone(),
            networks: Vec::new(),
            sampled_at,
            total_memory_bytes: capacity.memory(),
        })
    }

    async fn inventory() -> Result<(Capacity, Vec<Disk>)> {
        let capacity = Capacity::read();
        let volumes = Volume::list();
        #[cfg(target_os = "linux")]
        let ((capacity, volumes), empty) =
            join(join(capacity, volumes), disk::Disk::list()).await;
        #[cfg(not(target_os = "linux"))]
        let (capacity, volumes) = join(capacity, volumes).await;
        let capacity = capacity?;
        let volumes = volumes?;
        let disks = volumes.iter().map(|volume| Disk {
            available_bytes: volume.available(),
            id: volume.uuid(),
            mount_point: String::from(volume.mount_point()),
            name: String::from(volume.name()),
            total_bytes: volume.total(),
        });
        let disks = cfg_select! {
            target_os = "linux" => {{
                let empty = empty?.into_iter().map(|empty| Disk {
                    available_bytes: empty.bytes(),
                    id: empty.uuid(),
                    mount_point: String::new(),
                    name: String::from(empty.name()),
                    total_bytes: empty.bytes(),
                });
                disks.chain(empty).collect()
            }}
            _ => disks.collect(),
        };
        Ok((capacity, disks))
    }
}

cfg_select! {
    target_os = "linux" => {
        use alloc::{collections::BTreeMap, format, string::ToString, vec};
        use core::net::Ipv4Addr;

        use serde::{Deserialize, Serialize};
        use wasm_direct_core::{
            builtins::{fs_stream, pipe, process},
            fd::AsRawFd,
            fs::{File, FileOptions},
            futures::TryStreamExt,
            path::PathBuf,
            serde::BytesDeserialize,
        };
        use wasm_direct_host::mounts::Mounts;

        use self::consts::{HEX, IFINDEX, INTERFACES, LIMIT, ROUTES};

        /// One IPv4 route of the machine in the JSON form the console reads:
        /// its identity, its prefix, its next hop, the name and the index of
        /// its interface and its metric.
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Route<'a> {
            id: String,
            interface_index: u32,
            interface_name: &'a str,
            metric: u32,
            next_hop: String,
            prefix: String,
        }

        /// The routing table of the machine in the JSON form the console
        /// reads.
        #[derive(Serialize)]
        struct Table<'a> {
            routes: Vec<Route<'a>>,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RouteChange {
            operation: RouteOperation,
            id: Option<String>,
            interface_index: u32,
            metric: u32,
            next_hop: Ipv4Addr,
            prefix: String,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum RouteOperation {
            Add,
            Set,
            Delete,
        }

        impl Telemetry {
            /// The IPv4 routes from procfs in JSON, each address in
            /// the byte order of the machine, and the index of each
            /// interface through sysfs once per interface.
            async fn routes() -> Result<Vec<u8>> {
                let mounts = Mounts::read().await?;
                let text = Self::kernel(&mounts.procfs()?.join(ROUTES)).await?;
                Table { routes: Self::route_entries(&text, &mounts).await }
                    .to_json_bytes()
                    .await
            }

            async fn route_entries<'a>(
                text: &'a str,
                mounts: &Mounts,
            ) -> Vec<Route<'a>> {
                let interfaces = mounts.sysfs().ok().map(|sysfs| sysfs.join(INTERFACES));
                let mut indexes: BTreeMap<&str, u32> = BTreeMap::new();
                let mut routes = Vec::new();
                let address = |hex: &str| {
                    let value = u32::from_str_radix(hex, HEX).ok()?;
                    Some(Ipv4Addr::from(value.to_ne_bytes()))
                };
                for line in text.lines().skip(1) {
                    let mut fields = line.split_whitespace();
                    let [
                        Some(name),
                        Some(destination),
                        Some(gateway),
                        _,
                        _,
                        _,
                        Some(metric),
                        Some(mask),
                    ] = core::array::from_fn(|_| fields.next())
                    else {
                        continue;
                    };
                    let (Some(destination), Some(gateway), Some(mask)) =
                        (address(destination), address(gateway), address(mask))
                    else {
                        continue;
                    };
                    let bits = mask.to_bits().leading_ones();
                    let index = match indexes.get(name) {
                        Some(index) => *index,
                        None => {
                            let index = match interfaces.as_ref() {
                                Some(dir) => Self::index(dir, name).await.unwrap_or(0),
                                None => 0,
                            };
                            indexes.insert(name, index);
                            index
                        }
                    };
                    let prefix = format!("{destination}/{bits}");
                    let next_hop = gateway.to_string();
                    routes.push(Route {
                        id: format!("{name}:{prefix}:{next_hop}"),
                        interface_index: index,
                        interface_name: name,
                        metric: metric.parse().unwrap_or(0),
                        next_hop,
                        prefix,
                    });
                }
                routes
            }

            async fn apply_route(body: &[u8]) -> Result<()> {
                let change: RouteChange = body.parse_json_bytes().await?;
                let (address, length) = change
                    .prefix
                    .split_once('/')
                    .ok_or(ErrorKind::InvalidInput)?;
                let address: Ipv4Addr = address.parse().map_err(|_| ErrorKind::InvalidInput)?;
                let length: u32 = length.parse().map_err(|_| ErrorKind::InvalidInput)?;
                if length > 32 || address.to_bits().trailing_zeros() < 32 - length {
                    return Err(ErrorKind::InvalidInput.into());
                }
                let prefix = format!("{address}/{length}");
                let next_hop = change.next_hop.to_string();
                let mounts = Mounts::read().await?;
                if matches!(change.operation, RouteOperation::Add) {
                    let directory = mounts.sysfs()?.join(INTERFACES);
                    let links = fs_stream::listdir(&directory).await?;
                    let links: Vec<_> = links.try_collect().await?;
                    for link in &links {
                        let name = link
                            .name()
                            .map_err(|_| ErrorKind::InvalidData)?
                            .to_str()?;
                        if Self::index(&directory, name).await.ok() == Some(change.interface_index) {
                            return Self::ip_route("add", &prefix, &next_hop, name, change.metric).await;
                        }
                    }
                    return Err(ErrorKind::NotFound.into());
                }

                let text = Self::kernel(&mounts.procfs()?.join(ROUTES)).await?;
                let routes = Self::route_entries(&text, &mounts).await;
                let mut matching = routes.iter().filter(|route| {
                    change.id.as_deref() == Some(route.id.as_str())
                        && route.interface_index == change.interface_index
                        && route.prefix == prefix
                        && route.next_hop == next_hop
                });
                let route = matching.next().ok_or(ErrorKind::NotFound)?;
                if matching.next().is_some() {
                    return Err(ErrorKind::InvalidInput.into());
                }
                let name = route.interface_name;
                if matches!(change.operation, RouteOperation::Delete) {
                    if change.metric != route.metric {
                        return Err(ErrorKind::NotFound.into());
                    }
                    return Self::ip_route("del", &prefix, &next_hop, name, route.metric).await;
                }
                if change.metric == route.metric {
                    return Ok(());
                }
                // Keep the current route until its new metric has been installed.
                Self::ip_route("add", &prefix, &next_hop, name, change.metric).await?;
                if let Err(error) = Self::ip_route("del", &prefix, &next_hop, name, route.metric).await {
                    Self::ip_route("del", &prefix, &next_hop, name, change.metric).await?;
                    return Err(error);
                }
                Ok(())
            }

            async fn ip_route(
                operation: &str,
                prefix: &str,
                next_hop: &str,
                interface: &str,
                metric: u32,
            ) -> Result<()> {
                let metric = metric.to_string();
                let mut arguments = vec!["-4", "route", operation, prefix];
                if next_hop != "0.0.0.0" {
                    arguments.extend(["via", next_hop]);
                }
                arguments.extend(["dev", interface, "metric", &metric]);
                let program = crate::os::system_program("ip").await?;
                let process = process::spawn(&program, &arguments, "/", "", "").await?;
                let waited = process::wait(process, 3_000).await;
                if waited.is_err() {
                    let _ = process::terminate(process).await;
                }
                process::release(process).await?;
                if waited? != 0 {
                    return Err(ErrorKind::InvalidInput.into());
                }
                Ok(())
            }

            /// The index of the interface `name` of sysfs.
            async fn index(directory: &PathBuf, name: &str) -> Result<u32> {
                let path = directory.join(name).join(IFINDEX);
                let index = Self::kernel(&path).await?;
                index
                    .trim()
                    .parse()
                    .map_err(|_| ErrorKind::InvalidData.into())
            }

            /// Reads at most `LIMIT` bytes of the kernel file `path` through
            /// one eDMA read, since its statx size, zero for procfs, leaves
            /// the read to its count.
            async fn kernel(path: &PathBuf) -> Result<String> {
                let options = FileOptions::default().read_only();
                let file = File::open(path, options).await?;
                let mut text = Vec::new();
                let offset = 0;
                let nonblock = false;
                let fd = file.as_raw_fd();
                let read = pipe::pread(fd, offset, &mut text, LIMIT, nonblock);
                let read = read.await;
                file.close().await?;
                read?;
                Ok(String::from_utf8(text)?)
            }
        }
    }
    windows => {
        use alloc::{collections::BTreeMap, format, string::ToString};
        use core::{net::Ipv4Addr, ptr, slice};

        use serde::Serialize;

        use crate::os::windows::{
            FreeMibTable, GetIfTable2, GetIpForwardTable,
        };

        use self::consts::{
            ALIAS, ALIAS_UNITS, FORWARD_ROW, IF_INDEX, IF_ROW, IF_ROWS,
            INSUFFICIENT,
        };

        /// One IPv4 route of the machine in the JSON form the console reads:
        /// its identity, its prefix, its next hop, the name and the index of
        /// its interface and its metric.
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Route {
            id: String,
            interface_index: u32,
            interface_name: String,
            metric: u32,
            next_hop: String,
            prefix: String,
        }

        /// The routing table of the machine in the JSON form the console
        /// reads.
        #[derive(Serialize)]
        struct Table {
            routes: Vec<Route>,
        }

        impl Telemetry {
            /// The IPv4 routes of GetIpForwardTable in JSON, each address in
            /// network byte order inside its `u32`, and the alias of each
            /// interface of GetIfTable2.
            async fn routes() -> Result<Vec<u8>> {
                let aliases = Self::aliases();
                let mut size = 0_u32;
                // SAFETY: a null table with a size of zero asks the size.
                let asked =
                    unsafe { GetIpForwardTable(ptr::null_mut(), &mut size, 1) };
                if asked != INSUFFICIENT && asked != 0 {
                    return Err(ErrorKind::NotFound.into());
                }
                let mut words = alloc::vec![0_u32; (size as usize).div_ceil(4)];
                // SAFETY: `words` holds at least `size` bytes, aligned for the
                // `u32` fields of the table.
                let read = unsafe {
                    GetIpForwardTable(words.as_mut_ptr().cast(), &mut size, 1)
                };
                if read != 0 {
                    return Err(ErrorKind::NotFound.into());
                }
                let count = words.first().copied().unwrap_or(0) as usize;
                let mut routes = Vec::new();
                for row in words
                    .get(1..)
                    .unwrap_or_default()
                    .chunks(FORWARD_ROW)
                    .take(count)
                {
                    let [
                        destination,
                        mask,
                        _,
                        gateway,
                        index,
                        _,
                        _,
                        _,
                        _,
                        metric,
                        ..,
                    ] = row
                    else {
                        continue;
                    };
                    let address =
                        |word: &u32| Ipv4Addr::from(word.to_ne_bytes());
                    let (destination, mask) =
                        (address(destination), address(mask));
                    let gateway = address(gateway);
                    let bits = mask.to_bits().leading_ones();
                    let name = aliases.get(index).cloned().unwrap_or_default();
                    let prefix = format!("{destination}/{bits}");
                    let next_hop = gateway.to_string();
                    routes.push(Route {
                        id: format!("{index}:{prefix}:{next_hop}"),
                        interface_index: *index,
                        interface_name: name,
                        metric: *metric,
                        next_hop,
                        prefix,
                    });
                }
                Table { routes }.to_json_bytes().await
            }

            /// The alias of each interface of GetIfTable2 by its index.
            fn aliases() -> BTreeMap<u32, String> {
                let mut aliases = BTreeMap::new();
                let mut table = ptr::null_mut();
                // SAFETY: `table` takes the pointer the call allocates.
                if unsafe { GetIfTable2(&mut table) } != 0 || table.is_null() {
                    return aliases;
                }
                // SAFETY: the table opens with its count in a `u32`.
                let count = unsafe { table.cast::<u32>().read() } as usize;
                let bytes =
                    IF_ROWS.saturating_add(count.saturating_mul(IF_ROW));
                // SAFETY: the table holds its count and `count` rows of
                // `IF_ROW` bytes from `IF_ROWS`, until FreeMibTable below.
                let bytes = unsafe { slice::from_raw_parts(table, bytes) };
                for row in
                    bytes.get(IF_ROWS..).unwrap_or_default().chunks(IF_ROW)
                {
                    let Some(index) = row.get(IF_INDEX..IF_INDEX + 4) else {
                        continue;
                    };
                    let index = u32::from_le_bytes([
                        index[0], index[1], index[2], index[3],
                    ]);
                    let alias = row.get(ALIAS..ALIAS + ALIAS_UNITS * 2);
                    let units = alias.unwrap_or_default().chunks(2);
                    let units = units
                        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]));
                    let units: Vec<u16> =
                        units.take_while(|unit| *unit != 0).collect();
                    aliases.insert(index, String::from_utf16_lossy(&units));
                }
                // SAFETY: `table` names the table GetIfTable2 allocated.
                unsafe { FreeMibTable(table) };
                aliases
            }
        }
    }
    target_os = "macos" => {
        use alloc::{format, string::ToString};
        use core::{ffi::CStr, net::Ipv4Addr, ptr};

        use serde::Serialize;

        use crate::os::macos::{if_indextoname, sysctl};

        use self::consts::{
            ADDRS, CLONED, DUMP, FLAGS, HEADER, HOPS, INDEX, INET, LLINFO,
            NAME_SIZE, NETMASK, PLACES, WORD,
        };

        /// One IPv4 route of the machine in the JSON form the console reads:
        /// its identity, its prefix, its next hop, the name and the index of
        /// its interface and its metric.
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Route {
            id: String,
            interface_index: u32,
            interface_name: String,
            metric: u32,
            next_hop: String,
            prefix: String,
        }

        /// The routing table of the machine in the JSON form the console
        /// reads.
        #[derive(Serialize)]
        struct Table {
            routes: Vec<Route>,
        }

        impl Telemetry {
            /// The IPv4 routes of one `NET_RT_DUMP` of sysctl in JSON: each
            /// `rt_msghdr` of `HEADER` bytes, its socket addresses after it in
            /// the order of the bits of `rtm_addrs`, each rounded up to
            /// `WORD` bytes; a route of the link layer or a clone of one left
            /// out, as `/proc/net/route` of Linux holds neither.
            async fn routes() -> Result<Vec<u8>> {
                let mut size = 0_usize;
                let (null, empty) = (ptr::null(), 0);
                // SAFETY: a null `old` asks the size.
                let asked = unsafe {
                    sysctl(
                        DUMP.as_ptr(),
                        PLACES,
                        ptr::null_mut(),
                        &mut size,
                        null,
                        empty,
                    )
                };
                if asked != 0 {
                    return Err(ErrorKind::NotFound.into());
                }
                let mut words = alloc::vec![0_u32; size.div_ceil(WORD)];
                let old = words.as_mut_ptr().cast();
                // SAFETY: `words` holds at least `size` bytes.
                let read = unsafe {
                    sysctl(DUMP.as_ptr(), PLACES, old, &mut size, null, empty)
                };
                if read != 0 {
                    return Err(ErrorKind::NotFound.into());
                }
                // SAFETY: `words` holds `size` bytes the call wrote.
                let bytes = unsafe {
                    core::slice::from_raw_parts(old.cast::<u8>(), size)
                };
                let half = |at: usize| {
                    Some(u16::from_ne_bytes([
                        *bytes.get(at)?,
                        *bytes.get(at + 1)?,
                    ]))
                };
                let full = |at: usize| {
                    Some(u32::from_ne_bytes(
                        bytes.get(at..at + 4)?.try_into().ok()?,
                    ))
                };
                let mut routes = Vec::new();
                let mut at = 0;
                while let Some(length) = half(at).filter(|length| *length > 0) {
                    let message = at;
                    at += usize::from(length);
                    let (Some(index), Some(flags), Some(addrs), Some(hops)) = (
                        half(message + INDEX),
                        full(message + FLAGS),
                        full(message + ADDRS),
                        full(message + HOPS),
                    ) else {
                        break;
                    };
                    if flags & (LLINFO | CLONED) != 0 {
                        continue;
                    }
                    let mut place = message + HEADER;
                    let mut addresses = [None::<[u8; 4]>; 3];
                    for bit in 0..8 {
                        if addrs & (1 << bit) == 0 {
                            continue;
                        }
                        let length =
                            usize::from(*bytes.get(place).unwrap_or(&0));
                        let family = *bytes.get(place + 1).unwrap_or(&0);
                        // The destination and the gateway count in IPv4
                        // alone; a gateway of the link layer stands at none,
                        // and a netmask names no family of its own.
                        if bit == NETMASK || (bit < NETMASK && family == INET) {
                            let mut octets = [0_u8; 4];
                            for (octet, byte) in octets.iter_mut().enumerate() {
                                *byte = if 4 + octet < length {
                                    *bytes.get(place + 4 + octet).unwrap_or(&0)
                                } else {
                                    0
                                };
                            }
                            addresses[bit] = Some(octets);
                        }
                        place += if length > 0 {
                            1 + ((length - 1) | (WORD - 1))
                        } else {
                            WORD
                        };
                    }
                    let [Some(destination), gateway, mask] = addresses else {
                        continue;
                    };
                    let destination = Ipv4Addr::from(destination);
                    let gateway = Ipv4Addr::from(gateway.unwrap_or([0; 4]));
                    let mask = Ipv4Addr::from(mask.unwrap_or(
                        if addrs & (1 << NETMASK) == 0 {
                            [255; 4]
                        } else {
                            [0; 4]
                        },
                    ));
                    let bits = mask.to_bits().leading_ones();
                    let mut name = [0 as core::ffi::c_char; NAME_SIZE];
                    // SAFETY: `name` holds `IF_NAMESIZE` bytes.
                    let named = unsafe {
                        if_indextoname(u32::from(index), name.as_mut_ptr())
                    };
                    let name = if named.is_null() {
                        String::new()
                    } else {
                        // SAFETY: the call wrote a name that ends in NUL.
                        String::from(
                            unsafe { CStr::from_ptr(named) }.to_string_lossy(),
                        )
                    };
                    let prefix = format!("{destination}/{bits}");
                    let next_hop = gateway.to_string();
                    routes.push(Route {
                        id: format!("{index}:{prefix}:{next_hop}"),
                        interface_index: u32::from(index),
                        interface_name: name,
                        metric: hops,
                        next_hop,
                        prefix,
                    });
                }
                Table { routes }.to_json_bytes().await
            }
        }
    }
    _ => {
        impl Telemetry {
            /// The routing table of a platform whose table stands outside
            /// the reads of the controller yet.
            async fn routes() -> Result<Vec<u8>> {
                Err(ErrorKind::Unsupported.into())
            }
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::{rc::Rc, string::String, vec::Vec};
    use core::net::SocketAddr;

    use wasm_direct_capacity::{
        capacity::Capacity, usage::Usage, volume::Volume,
    };
    use wasm_direct_console::sample::Sample;
    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        default::TryDefault,
        error::ErrorKind,
        fd::AsRawFd,
        futures::future::{self, FutureExt, join},
        result::Result,
        serde::BytesDeserialize,
    };
    use wasm_direct_http::{
        HeaderMap, HttpClient, HttpRoutePattern, HttpServer, StaticHttpRouter,
    };

    use super::{
        InventoryCache, Telemetry, UsageCache, UsageSample,
        consts::{ROUTE, SESSIONS, USAGE_STALE_LIMIT},
    };

    cfg_select! {
        target_os = "linux" => {
            use wasm_direct_capacity::disk;
        }
        _ => {}
    }

    /// Requests the telemetry over one connection to `address`.
    async fn fetch(address: SocketAddr) -> Result<(u16, String, Vec<u8>)> {
        let mut client = HttpClient::connect(address).await?;
        let request = client.get("/v1/telemetry").send().await?;
        let response = request.response().await?;
        let kind = response.headers().get_str("content-type");
        let kind = String::from(kind.unwrap_or(""));
        let answer = (response.status(), kind, response.body().await?);
        client.close().await?;
        Ok(answer)
    }

    /// Requests for an expired sample whose collector never ends each answer
    /// memory at once, in place of joining the collector (data-pond-ubuntu
    /// 629: 1,965 requests stood on one collector; DataPond-ARM 631: the
    /// wakes of the joined requests held the main thread).
    #[test]
    fn an_expired_sample_answers_memory_at_once() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let start = builtins::clock::wall_clock_now().await.unwrap();
            let start = start.as_millisecond();
            let usage = Rc::new(Usage::memory_snapshot().await.unwrap());
            let cache = Rc::new(UsageCache::default());
            let expired = start - USAGE_STALE_LIMIT - 1;
            cache.latest.replace(Some((expired, usage)));
            let never = future::pending::<Option<UsageSample>>();
            cache.refreshing.replace(Some(never.boxed_local().shared()));
            let readers = (0..32).map(|_| cache.read());
            let read = future::join_all(readers).await;
            let end = builtins::clock::wall_clock_now().await.unwrap();
            let waited = end.as_millisecond() - start;
            assert!(waited < 1_000, "{waited}");
            assert!(cache.refreshing.borrow().is_some());
            for sample in read {
                assert!(sample.unwrap().0 >= start);
            }
        });
    }

    #[test]
    fn telemetry_survives_unavailable_desktop_sessions() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let cache = Rc::new(UsageCache::default());
            let bytes = Telemetry::sample(
                async || Err(ErrorKind::Interrupted.into()),
                &cache,
                &InventoryCache::default(),
            )
            .await
            .unwrap();
            let sample: Sample = bytes.parse_json_bytes().await.unwrap();

            assert_eq!(sample.desktop_sessions, SESSIONS);
            assert!(sample.cpu_count > 0);
            assert!(sample.total_memory_bytes > 0);
            assert!(!sample.disks.is_empty());
        });
    }

    /// The telemetry answers `GET /v1/telemetry` in JSON, the form the
    /// console reads, with the cores and the memory of this machine, each of
    /// its volumes named once with some bytes and at most those bytes free,
    /// on Linux each empty disk of `Disk::list` after them at an empty mount
    /// point with every byte free, the remote desktop sessions its owner
    /// answers and the millisecond of the read, and a controller without that
    /// owner answers zero sessions; the case serves its one connection to the
    /// end in place, so it ends with every work of the connection done.
    #[test]
    fn telemetry_in_json() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_322));
        runtime.block_on(async {
            let start = builtins::clock::wall_clock_now().await.unwrap();
            let router = StaticHttpRouter::<()>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            let sessions = async || Ok(2);
            let cache = Rc::new(UsageCache::default());
            let inventory = Rc::new(InventoryCache::default());
            server.register((), route, move || {
                let cache = Rc::clone(&cache);
                let inventory = Rc::clone(&inventory);
                Some(move |handle| {
                    Telemetry::send(handle, sessions, Rc::clone(&cache), Rc::clone(&inventory))
                })
            });
            let server = async move {
                let fd = server.accept().await?.unwrap();
                server.handle_raw_once(fd.as_raw_fd()).await;
                fd.close().await?;
                server.close().await
            };
            let (server, answer) = join(server, fetch(address)).await;
            server.unwrap();
            let (status, kind, served) = answer.unwrap();
            assert_eq!((status, kind.as_str()), (200, "application/json"));
            let sample: Sample = served.parse_json_bytes().await.unwrap();
            let capacity = Capacity::read().await.unwrap();
            let read = (sample.cpu_count, sample.total_memory_bytes);
            assert_eq!(read, (capacity.cores(), capacity.memory()));
            assert_ne!(read, (0, 0));
            assert_eq!(sample.desktop_sessions, 2);
            let alone = Telemetry::without_desktop();
            assert_eq!(alone().await.unwrap(), SESSIONS);
            assert!(sample.sampled_at >= start.as_millisecond());
            let volumes = Volume::list().await.unwrap();
            let (mounted, empty) = sample.disks.split_at(volumes.len());
            let names = volumes.iter().map(|volume| volume.name());
            let disks = mounted.iter().map(|disk| disk.name.as_str());
            assert!(names.eq(disks.clone()));
            assert!(!mounted.is_empty());
            for disk in mounted {
                assert!(!disk.mount_point.is_empty());
                assert!(disk.available_bytes <= disk.total_bytes);
                assert_ne!(disk.total_bytes, 0);
                let named = disks.clone().filter(|name| *name == disk.name);
                assert_eq!(named.count(), 1);
            }
            cfg_select! {
                target_os = "linux" => {{
                    let disks = disk::Disk::list().await.unwrap();
                    let names = disks.iter().map(|disk| disk.name());
                    let named = empty.iter().map(|disk| disk.name.as_str());
                    assert!(names.eq(named));
                    for disk in empty {
                        assert!(disk.mount_point.is_empty());
                        assert_eq!(disk.available_bytes, disk.total_bytes);
                    }
                }}
                _ => assert!(empty.is_empty()),
            }
        })
    }
}
