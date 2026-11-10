//! File operations scoped to the registered filesystem or host volume.
#[cfg(not(target_os = "linux"))]
use crate::tool::Job;
use crate::{Settings, platform::native_path};
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use consts::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use wasm_direct_console::{
    Document, ResourceKind, User, control, model::tenant, storage,
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::AsRawFd,
    fs::{File, FileOptions, FileType},
    futures::TryStreamExt,
    path::PathBuf as CorePath,
    result::Result,
};
use wasm_direct_fs::Filesystem;

#[cfg(target_os = "linux")]
mod archive;
mod benchmark;
#[cfg(any(target_os = "linux", windows))]
pub(crate) mod catalog;
mod consts;
mod listing;
#[cfg(not(windows))]
mod native;
mod queue;
mod roots;
mod work;
mod worker;
#[cfg(windows)]
pub(crate) use consts::UNMOUNT;
pub(crate) use queue::Queue;
pub use roots::Roots;
pub(crate) use worker::Operations;
#[cfg(windows)]
mod windows;

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고, 예외는
// 없다."
/// Publishes queued memory parts through the destination's eDMA handle.
async fn assemble(
    fs: Filesystem,
    root: String,
    path: CorePath,
    parts: u64,
    size: u64,
) -> Result<()> {
    let file = File::open(
        &path,
        FileOptions::default().write_only().create().truncate(),
    )
    .await?;
    let result = async {
        let mut offset = 0u64;
        for _ in 0..parts {
            let part = fs.read(&format!("{root}/parts/{offset}")).await?;
            let length = part.len() as u64;
            let end =
                offset.checked_add(length).ok_or(ErrorKind::InvalidData)?;
            if length == 0 || length > PART as u64 || end > size {
                bail!(InvalidData, "invalid stored file transfer part");
            }
            let mut written = 0usize;
            while written < part.len() {
                let count = file
                    .write_to(offset as i64, &part[written..])
                    .await? as usize;
                if count == 0 {
                    return Err(ErrorKind::WriteZero.into());
                }
                written += count;
                offset += count as u64;
            }
        }
        if offset != size {
            bail!(InvalidData, "file transfer size differs from its parts");
        }
        file.flush().await
    }
    .await;
    let closed = file.close().await;
    result.and(closed)
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    id: String,
    name: String,
    filesystem: String,
    total_bytes: Option<u64>,
    available_bytes: Option<u64>,
    read_only: bool,
    #[serde(skip)]
    root: PathBuf,
    #[serde(skip)]
    virtual_filesystem: bool,
}

async fn locations(
    settings: &Settings,
    document: &Document,
    scope: Option<&str>,
) -> Result<Vec<Location>> {
    let mut locations = BTreeMap::new();
    // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
    #[cfg(feature = "desktop")]
    if settings.subsystems.desktop() {
        locations.insert(
            String::from("clipboard"),
            Location {
                id: String::from("clipboard"),
                name: String::from("클립보드"),
                root: clipboard_directory(settings, &tenant(&document.owner))?,
                filesystem: String::new(),
                total_bytes: None,
                available_bytes: None,
                read_only: false,
                virtual_filesystem: false,
            },
        );
        locations.insert(
            String::from("clipboard-out"),
            clipboard_location(settings, &tenant(&document.owner)),
        );
    }
    // 교시: "파일시스템에 바탕화면이 있는게 정상으로 보이냐?"
    #[cfg(feature = "desktop")]
    if settings.subsystems.desktop()
        && scope == Some("desktop")
        && let Some(root) =
            crate::desktop::directory::path(&settings.environment).await
    {
        locations.insert(
            String::from("desktop"),
            Location {
                id: String::from("desktop"),
                name: String::from("바탕 화면"),
                root: root.into(),
                filesystem: String::new(),
                total_bytes: None,
                available_bytes: None,
                read_only: false,
                virtual_filesystem: false,
            },
        );
    }
    for (index, root) in settings.share_roots.iter().enumerate() {
        let name = root.file_name().map_or_else(
            || root.to_string_lossy(),
            |name| name.to_string_lossy(),
        );
        locations.insert(
            format!("share:{index}"),
            Location {
                id: format!("share:{index}"),
                name: name.into_owned(),
                root: root.clone(),
                filesystem: String::new(),
                total_bytes: None,
                available_bytes: None,
                read_only: false,
                virtual_filesystem: false,
            },
        );
    }
    cfg_select! {
        any(target_os = "linux", windows) => {
            let mounted =
                catalog::mounted(&document.resources, &document.mounts).await?;
            let resources = document.resources.values().chain(mounted.iter());
        }
        _ => {
            let resources = document.resources.values();
        }
    }
    for resource in resources {
        if scope.is_some_and(|scope| scope != resource.id) {
            continue;
        }
        // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼
        // 구성해야 한다."
        // A mounted subdirectory retains its volume's original browsing root.
        let mount = document.mounts.values().find(|mount| {
            mount.resource == resource.id
                && mount.state == "mounted"
                && mount.path.is_empty()
        });
        // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든
        // 언마운트가능한 상태로 하라."
        // Detach removes the drive before periodic owner collection. The
        // browsing root follows the current native mount table immediately.
        cfg_select! {
            windows => {
                let mount = match mount {
                    Some(mount) if crate::mount::snapshot(&mount.target)? => {
                        Some(mount)
                    }
                    _ => None,
                };
            }
            _ => {}
        }
        // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼
        // 구성해야 한다." Explicit mounts keep their own browsing root.
        if scope.is_none()
            && mount.is_none()
            && resource.details["filesystemRoot"] == false
        {
            continue;
        }
        let virtual_filesystem = resource.kind == ResourceKind::WasmDirectFs
            && mount.is_none()
            && resource.details["mountPoint"].as_str().is_none();
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // Browser I/O follows the mounted drive. Its WebSocket queue retains
        // the source root independently across implementation generations.
        let root = mount.map(|mount| mount.target.as_str()).or_else(|| {
            if virtual_filesystem {
                resource.details["root"].as_str()
            } else {
                resource.details["mountPoint"].as_str()
            }
        });
        // 교시: "루트 드라이브를 표시하라."
        // Windows mounts accept M:, while catalog roots use M:\ as an
        // absolute pathname rather than the drive's working directory.
        let root = root.map(|root| {
            cfg_select! {
                windows => {
                    if root.len() == 2 && root.ends_with(':') {
                        format!("{root}\\")
                    } else {
                        root.to_string()
                    }
                }
                _ => root.to_string(),
            }
        });
        let Some(root) =
            root.as_deref().filter(|root| Path::new(root).is_absolute())
        else {
            continue;
        };
        locations.insert(
            resource.id.clone(),
            Location {
                id: resource.id.clone(),
                name: if resource.kind == ResourceKind::BlockDevice {
                    // 교시: "루트 드라이브를 표시하라."
                    crate::platform::volume_name(
                        &resource.name,
                        resource.details["mountPoint"].as_str().unwrap_or(root),
                    )
                } else {
                    resource.name.clone()
                },
                root: root.into(),
                filesystem: resource.details["filesystem"]
                    .as_str()
                    .unwrap_or(if virtual_filesystem {
                        "wasm-direct-fs"
                    } else {
                        ""
                    })
                    .into(),
                total_bytes: resource.details["totalBytes"].as_u64(),
                available_bytes: resource.details["availableBytes"].as_u64(),
                read_only: mount.is_some_and(|mount| mount.read_only),
                virtual_filesystem,
            },
        );
    }
    Ok(locations
        .into_values()
        .filter(|location| scope.is_none_or(|scope| location.id == scope))
        .collect())
}

pub(crate) async fn validate_location(
    settings: &Settings,
    _user: &User,
    document: &Document,
    location: &str,
) -> Result<()> {
    // 교시: "컨트롤러는 모든 권한을 무제한으로 여므로, 권한 제어나 접근 제한
    // 기능이 존재하면 안 된다."
    if locations(settings, document, Some(location))
        .await?
        .is_empty()
    {
        bail!(NotFound, "the filesystem resource is not present");
    }
    Ok(())
}

fn name(value: &str) -> Result<&str> {
    if value.starts_with('/')
        || value.contains(['\0', '\\', ':'])
        || value.len() > MAX_PATH
        || value.split('/').any(|part| matches!(part, "." | ".."))
    {
        bail!(InvalidInput, "file operation requires a relative path");
    }
    Ok(value.trim_end_matches('/'))
}

async fn host_path(
    location: &Location,
    value: &str,
    create: bool,
) -> Result<PathBuf> {
    let name = name(value)?;
    let root = native_path(&location.root)?;
    let path = crate::platform::path::within(&root, name, create).await?;
    Ok(PathBuf::from(&**path.entry))
}

async fn virtual_store(
    settings: &Settings,
    location: &Location,
) -> Result<Filesystem> {
    resident_store(settings, native_path(&location.root)?.to_string()).await
}

async fn resident_store(
    settings: &Settings,
    root: String,
) -> Result<Filesystem> {
    #[cfg(all(windows, feature = "lifecycle"))]
    if let Some(native) = &settings.native {
        return native.store(Some(root)).await;
    }
    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다."
    settings
        .file_roots
        .as_ref()
        .ok_or(ErrorKind::NotConnected)?
        .store(root)
        .await
}

fn clipboard_location(settings: &Settings, account: &str) -> Location {
    Location {
        id: String::from("clipboard-out"),
        name: String::from("클립보드"),
        filesystem: String::from("wasm-direct-fs"),
        total_bytes: None,
        available_bytes: None,
        read_only: true,
        virtual_filesystem: true,
        root: settings
            .state
            .join("runtime")
            .join("clipboard-out")
            .join(account),
    }
}

pub(crate) async fn clipboard_store(
    settings: &Settings,
    account: &str,
) -> Result<Filesystem> {
    virtual_store(settings, &clipboard_location(settings, account)).await
}

async fn list(
    settings: &Settings,
    location: &Location,
    path: &str,
    offset: usize,
    sort: listing::Sort,
) -> Result<Value> {
    let path = name(path)?;
    let mut entries = Vec::new();
    let directory = if location.virtual_filesystem {
        None
    } else {
        Some(native_path(&host_path(location, path, false).await?)?)
    };
    if location.virtual_filesystem {
        let fs = virtual_store(settings, location).await?;
        if path.is_empty() && !location.read_only {
            fs.mkdir("").await?;
        }
        for entry in fs.list(path).await? {
            let child = entry["name"].as_str().ok_or(ErrorKind::InvalidData)?;
            let child_path = if path.is_empty() {
                child.into()
            } else {
                format!("{path}/{child}")
            };
            let directory = entry["directory"].as_bool().unwrap_or(false);
            let metadata = if directory {
                None
            } else {
                Some(fs.stat(&child_path).await?)
            };
            entries.push(listing::Entry {
                name: child.into(),
                directory,
                size: metadata.as_ref().map(|stat| stat.size),
                modified: metadata.as_ref().map(|stat| stat.modified),
            });
        }
    } else if let Some(directory) = &directory {
        cfg_select! {
            windows => {
                entries = windows::list(directory).await?;
            }
            _ => {
                entries = native::list(directory, sort.metadata()).await?;
            }
        }
    }
    let total = entries.len();
    let entries = sort.page(entries, offset, PAGE_ENTRIES);
    let entries = cfg_select! {
        windows => entries,
        _ => {{
            let mut entries = entries;
            if let Some(directory) = directory.filter(|_| !sort.metadata()) {
                native::complete(&directory, &mut entries).await?;
            }
            entries
        }}
    };
    Ok(
        json!({"location":location.id,"path":path,"entries":entries,"order":sort.value(),"total":total,"next":if offset.saturating_add(PAGE_ENTRIES)<total {Some(offset+PAGE_ENTRIES)} else {None}}),
    )
}

fn attribute_path(user_root: &str, location: &Location, path: &str) -> String {
    let mut root = format!(
        "{user_root}/attributes/{}",
        control::digest(location.root.to_string_lossy().as_bytes())
    );
    for part in path.split('/').filter(|part| !part.is_empty()) {
        root.push('/');
        root.push_str(&wasm_direct_fs::hex(part.as_bytes()));
    }
    root
}

async fn exists(
    settings: &Settings,
    location: &Location,
    path: &str,
) -> Result<bool> {
    let target = if location.virtual_filesystem {
        let fs = virtual_store(settings, location).await?;
        match fs.stat(path).await {
            Ok(_) => return Ok(true),
            Err(error) if *error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        return fs.is_directory(path).await;
    } else {
        native_path(&host_path(location, path, true).await?)?
    };
    match builtins::fs::statx(&target).await {
        Ok(_) => Ok(true),
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

async fn attributes(
    settings: &Settings,
    fs: Filesystem,
    user_root: &str,
    location: &Location,
    path: &str,
    request: &Value,
) -> Result<Value> {
    if !location.virtual_filesystem || !exists(settings, location, path).await?
    {
        bail!(
            PermissionDenied,
            "extended metadata requires an existing extended filesystem entry"
        );
    }
    let row =
        format!("{}/entry.json", attribute_path(user_root, location, path));
    let (values, revision) =
        storage::read::<BTreeMap<String, String>>(fs, &row).await?;
    let mut values = values.unwrap_or_default();
    if request["operation"] == "metadata-update" {
        if location.read_only
            || request["revision"].as_str() != revision.as_deref()
        {
            bail!(
                AlreadyExists,
                "file metadata changed; refresh before editing"
            );
        }
        let key = input(request, "key")?;
        if key.trim().is_empty()
            || key.len() > METADATA_KEY
            || key.chars().any(char::is_control)
        {
            bail!(InvalidInput, "invalid metadata field name");
        }
        if request["value"].is_null() {
            values.remove(key);
        } else {
            let value = input(request, "value")?;
            if value.len() > METADATA_VALUE {
                bail!(InvalidInput, "metadata field exceeds its limit");
            }
            values.insert(key.into(), value.into());
        }
        if values.len() > METADATA_FIELDS {
            bail!(InvalidInput, "too many metadata fields");
        }
        storage::write(fs, &row, &values, revision.as_deref()).await?;
        let (_, revision) = storage::read::<Value>(fs, &row).await?;
        return Ok(json!({"attributes":values,"revision":revision}));
    }
    Ok(json!({"attributes":values,"revision":revision}))
}

/// Removes files before their directory through core's directory stream.
pub(crate) async fn remove_tree(root: CorePath) -> Result<()> {
    let mut pending = alloc::vec![(root, false)];
    while let Some((directory, visited)) = pending.pop() {
        if visited {
            builtins::fs::rmdir(&directory).await?;
            continue;
        }
        #[cfg(windows)]
        if windows::remove_link(&directory).await? {
            continue;
        }
        pending.push((directory.clone(), true));
        let mut listing = builtins::fs_stream::listdir(&directory).await?;
        while let Some(entry) = listing.try_next().await? {
            let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
            let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
            if matches!(name, "." | "..") {
                continue;
            }
            let path = directory.join(name);
            #[cfg(windows)]
            if entry.is_symlink() && windows::remove_link(&path).await? {
                continue;
            }
            if entry.is_dir() {
                pending.push((path, false));
            } else {
                builtins::fs::unlink(&path).await?;
            }
        }
    }
    Ok(())
}

/// Retains directory entries alongside the file rows copied into the store.
async fn import_tree(
    fs: Filesystem,
    source: &CorePath,
    destination: &str,
) -> Result<()> {
    fs.import(source, destination, &[], false).await?;
    if !builtins::fs::statx(source).await?.is_dir() {
        return Ok(());
    }
    let mut pending = alloc::vec![(source.clone(), destination.to_string())];
    while let Some((directory, prefix)) = pending.pop() {
        fs.mkdir(&prefix).await?;
        let mut listing = builtins::fs_stream::listdir(&directory).await?;
        while let Some(entry) = listing.try_next().await? {
            let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
            let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
            if !matches!(name, "." | "..")
                && entry.is_dir()
                && !entry.is_symlink()
            {
                pending
                    .push((directory.join(name), format!("{prefix}/{name}")));
            }
        }
    }
    Ok(())
}

/// Recreates stored directories even when they contain no file rows.
async fn export_tree(
    fs: Filesystem,
    source: &str,
    destination: &CorePath,
) -> Result<()> {
    match fs.stat(source).await {
        Ok(_) => {
            fs.export(source, destination).await?;
            return Ok(());
        }
        Err(error) if *error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    if !fs.is_directory(source).await? {
        return Err(ErrorKind::InvalidInput.into());
    }
    fs.export(source, destination).await?;
    let mut pending = alloc::vec![(source.to_string(), destination.clone())];
    while let Some((directory, target)) = pending.pop() {
        builtins::fs::mkdir(&target, DIRECTORY, true).await?;
        for entry in fs.list(&directory).await? {
            if entry["directory"].as_bool().unwrap_or(false) {
                let name =
                    entry["name"].as_str().ok_or(ErrorKind::InvalidData)?;
                pending
                    .push((format!("{directory}/{name}"), target.join(name)));
            }
        }
    }
    Ok(())
}

// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과
// 작은 로그 파일밖에 없어야 한다."
// Copy virtual entries directly into the selected filesystem destination.
async fn copy_tree(
    fs: Filesystem,
    source: &str,
    destination: &str,
) -> Result<()> {
    let mut pending =
        alloc::vec![(source.to_string(), destination.to_string())];
    while let Some((source, destination)) = pending.pop() {
        match fs.stat(&source).await {
            Ok(_) => {
                let contents = fs.read(&source).await?;
                fs.write(&destination, &contents).await?;
            }
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                if !fs.is_directory(&source).await? {
                    return Err(ErrorKind::NotFound.into());
                }
                fs.mkdir(&destination).await?;
                for entry in fs.list(&source).await? {
                    let name =
                        entry["name"].as_str().ok_or(ErrorKind::InvalidData)?;
                    pending.push((
                        format!("{source}/{name}"),
                        format!("{destination}/{name}"),
                    ));
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Archive tools extract into an empty private directory. Only regular files
/// and directories are published to the user's destination through the store.
// 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이 가능해야 하며"
// A compressed stream can contain one file or a TAR directory stream.
async fn archive_header(path: &PathBuf) -> Result<bool> {
    let file =
        File::open(&native_path(path)?, FileOptions::default().read_only())
            .await?;
    let mut header = Vec::with_capacity(ARCHIVE_HEADER_BYTES);
    let result: Result<bool> = async {
        let count =
            file.metadata.size.min(ARCHIVE_HEADER_BYTES as u64) as usize;
        while header.len() < count {
            let offset = header.len();
            if file
                .read_buf(&mut header, offset as i64, (count - offset) as u64)
                .await?
                == 0
            {
                break;
            }
        }
        if header.len() != ARCHIVE_HEADER_BYTES {
            return Ok(false);
        }
        let mut expected = 0u64;
        for &byte in &header[ARCHIVE_CHECKSUM] {
            if matches!(byte, 0 | ARCHIVE_CHECKSUM_PAD) {
                continue;
            }
            if !(ARCHIVE_OCTAL_ZERO..=ARCHIVE_OCTAL_LAST).contains(&byte) {
                return Ok(false);
            }
            expected = (expected << ARCHIVE_OCTAL_BITS)
                | u64::from(byte - ARCHIVE_OCTAL_ZERO);
        }
        let checksum = header
            .iter()
            .enumerate()
            .map(|(index, &byte)| {
                u64::from(if ARCHIVE_CHECKSUM.contains(&index) {
                    ARCHIVE_CHECKSUM_PAD
                } else {
                    byte
                })
            })
            .sum::<u64>();
        Ok(expected == checksum)
    }
    .await;
    let closed = file.close().await;
    let result = result?;
    closed?;
    Ok(result)
}

async fn extract(
    settings: &Settings,
    location: &Location,
    path: &str,
    destination: &str,
    archive: Option<&PathBuf>,
) -> Result<()> {
    if destination.is_empty()
        || destination == path
        || exists(settings, location, destination).await?
    {
        bail!(AlreadyExists, "archive destination already exists");
    }
    let scratch = transfer_directory(settings, &token().await?)?;
    let staging = scratch.join("contents");
    builtins::fs::mkdir(&native_path(&staging)?, PRIVATE_DIRECTORY, true)
        .await?;
    let result = async {
        let source = if let Some(source) = archive {
            source.clone()
        } else if location.virtual_filesystem {
            let source = scratch.join("archive");
            virtual_store(settings, location)
                .await?
                .export(path, &native_path(&source)?)
                .await?;
            source
        } else {
            host_path(location, path, false).await?
        };
        // 교시: "해당 명령을 로컬에서 polyasm32/64 타겟으로 오프로딩해
        // eDMA + ePipe 조합으로 실행할 수 있어야 한다."
        let archive_name = path.to_ascii_lowercase();
        let source = if archive.is_none() && archive_name.ends_with(".zip") {
            let decoded = scratch.join("archive.tar");
            work::unzip(&native_path(&source)?, &native_path(&decoded)?)
                .await?;
            decoded
        } else if archive.is_none()
            && (archive_name.ends_with(".gz") || archive_name.ends_with(".tgz"))
        {
            let decoded = scratch.join("archive.tar");
            work::decompress(&native_path(&source)?, &native_path(&decoded)?)
                .await?;
            decoded
        } else if archive.is_none() && archive_name.ends_with(".bz2") {
            let decoded = scratch.join("archive.tar");
            work::bzip2(&native_path(&source)?, &native_path(&decoded)?)
                .await?;
            decoded
        } else if archive.is_none() && archive_name.ends_with(".xz") {
            let decoded = scratch.join("archive.tar");
            work::xz(&native_path(&source)?, &native_path(&decoded)?).await?;
            decoded
        } else {
            // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
            // 가능하고, 예외는 없다." Read a plain archive directly through
            // its eDMA file; extraction already owns a private destination.
            source
        };
        // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
        // Both decoders publish a plain stream under its source file name.
        let stream_extension = if archive_name.ends_with(".gz") {
            Some(".gz")
        } else if archive_name.ends_with(".bz2") {
            Some(".bz2")
        } else if archive_name.ends_with(".xz") {
            Some(".xz")
        } else {
            None
        };
        let plain = if let Some(extension) = stream_extension {
            let tar_name = archive_name.ends_with(&format!(".tar{extension}"));
            if !tar_name && !archive_header(&source).await? {
                let filename =
                    path.rsplit('/').next().ok_or(ErrorKind::InvalidInput)?;
                let filename = &filename[..filename.len() - extension.len()];
                let target = staging.join(name(filename)?);
                builtins::fs::rename(
                    &native_path(&source)?,
                    &native_path(&target)?,
                )
                .await?;
                true
            } else {
                false
            }
        } else {
            false
        };
        if !plain {
            cfg_select! {
                target_os = "linux" => {
                    archive::extract(
                        &native_path(&source)?,
                        &native_path(&staging)?,
                    )
                    .await?;
                }
                _ => {
                    let tool = if settings.tools().resolve("bsdtar").await.is_some()
                    {
                        "bsdtar"
                    } else {
                        "tar"
                    };
                    let result = settings
                        .tools()
                        .run(
                            Job::new(
                                tool,
                                &[
                                    "-xkf",
                                    &source.to_string_lossy(),
                                    "-C",
                                    &staging.to_string_lossy(),
                                    "--no-same-owner",
                                    "--no-same-permissions",
                                ],
                            ),
                            ARCHIVE_TIMEOUT,
                        )
                        .await;
                    if !result.ok() {
                        // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
                        if let Some(diagnostics) = &settings.diagnostics {
                            diagnostics
                                .write(
                                    crate::platform::DiagnosticLevel::Error,
                                    format!(
                                        "Archive extraction: {}",
                                        result.reason()
                                    ),
                                )
                                .await?;
                        }
                        bail!(
                            InvalidData,
                            "archive extraction failed: {}",
                            result.reason()
                        );
                    }
                }
            }
        }
        let mut pending = alloc::vec![native_path(&staging)?];
        let mut entries = 0usize;
        while let Some(directory) = pending.pop() {
            let mut listing = builtins::fs_stream::listdir(&directory).await?;
            while let Some(entry) = listing.try_next().await? {
                let component =
                    entry.name().map_err(|_| ErrorKind::InvalidData)?;
                let component =
                    component.to_str().map_err(|_| ErrorKind::InvalidData)?;
                if matches!(component, "." | "..") {
                    continue;
                }
                name(component)?;
                entries += 1;
                if entries > ARCHIVE_ENTRIES || entry.is_symlink() {
                    bail!(
                        InvalidData,
                        "archive contains links or too many entries"
                    );
                }
                let child = directory.join(component);
                let metadata = builtins::fs::statx(&child).await?;
                match metadata.ty() {
                    FileType::Directory => pending.push(child),
                    FileType::File => {}
                    _ => bail!(
                        InvalidData,
                        "archive contains a special filesystem entry"
                    ),
                }
            }
        }
        // Recheck after extraction before publishing the destination.
        if exists(settings, location, destination).await? {
            bail!(AlreadyExists, "archive destination already exists");
        }
        if location.virtual_filesystem {
            let fs = virtual_store(settings, location).await?;
            import_tree(fs, &native_path(&staging)?, destination).await?;
            fs.flush().await?;
        } else {
            let row = format!("files/archives/{}", token().await?);
            import_tree(settings.filesystem, &native_path(&staging)?, &row)
                .await?;
            let target = host_path(location, destination, true).await?;
            export_tree(settings.filesystem, &row, &native_path(&target)?)
                .await?;
        }
        Ok(())
    }
    .await;
    let _ = remove_tree(native_path(&scratch)?).await;
    result
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Transfer {
    location: String,
    path: String,
    size: Option<u64>,
    received: u64,
    parts: u64,
    upload: bool,
    overwrite: bool,
    complete: bool,
    #[serde(default)]
    extract: bool,
    source: Option<String>,
    native: Option<String>,
    store: Option<String>,
    expires: i64,
}

// 교시: "다운로드는 여전히 임시 디렉토리에서 해야 하고, 다운로드가 끝나면 임시
// 디렉토리는 폐기되어야 함은 원칙이다."
fn transfer_directory(settings: &Settings, id: &str) -> Result<PathBuf> {
    cfg_select! {
        windows => {
            let root = settings
                .environment
                .temporary
                .as_ref()
                .ok_or(ErrorKind::NotFound)?;
            Ok(PathBuf::from(root).join(format!("{TRANSFER_PREFIX}{id}")))
        }
        _ => Ok(settings.state.join(TRANSFER_DIRECTORY).join(id)),
    }
}

// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에
// 없어야 한다." Native clipboard file offers use the Windows temporary area.
pub(crate) fn clipboard_directory(
    settings: &Settings,
    account: &str,
) -> Result<PathBuf> {
    cfg_select! {
        windows => {
            let root = settings
                .environment
                .temporary
                .as_ref()
                .ok_or(ErrorKind::NotFound)?;
            Ok(PathBuf::from(root).join(format!("{CLIPBOARD_PREFIX}{account}")))
        }
        _ => Ok(settings
            .state
            .join("runtime")
            .join("clipboard")
            .join(account)),
    }
}

fn input<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| ErrorKind::InvalidInput.into())
}

async fn token() -> Result<String> {
    let mut bytes = [0; 32];
    builtins::clock::fill_random(&mut bytes).await?;
    Ok(wasm_direct_fs::hex(&bytes))
}

pub async fn execute(
    settings: &Settings,
    user: &User,
    document: &Document,
    request: &Value,
) -> Result<Value> {
    // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
    // The dedicated file task can await native ejection while the resident
    // continues serving the volume's FS-over-WebSocket requests.
    #[cfg(windows)]
    if request["operation"] == UNMOUNT {
        let id = input(request, "id")?;
        if let Some(record) = document.mounts.get(id) {
            crate::mount::stop_volume(settings, &record.target).await?;
            let mut record = record.clone();
            record.state = UNMOUNTED.into();
            record.error = None;
            return Ok(serde_json::to_value(record)?);
        }
        let resource = document.resources.get(id).ok_or(ErrorKind::NotFound)?;
        if resource.details["filesystem"].as_str() != Some("wasm-direct-fs") {
            return Err(ErrorKind::InvalidInput.into());
        }
        let target = resource.details["mountPoint"]
            .as_str()
            .ok_or(ErrorKind::NotFound)?;
        crate::mount::stop_volume(settings, target).await?;
        return Ok(json!({"target":target,"state":UNMOUNTED}));
    }
    let bytes = if request["operation"] == "write" {
        let encoded = input(request, "contents")?;
        if encoded.len() > ENCODED_PART {
            return Err(ErrorKind::InvalidInput.into());
        }
        STANDARD
            .decode(encoded)
            .map_err(|_| ErrorKind::InvalidData)?
    } else {
        Vec::new()
    };
    let mut output = Vec::new();
    // 교시: "파일 또한 드래그 앤 드롭으로 업로드할 수 있어야 하며"
    // An explicit destination resolves the desktop without adding it to
    // the root catalog used by filesystem browsing.
    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다."
    let mut value = Box::pin(execute_inner(
        settings,
        user,
        document,
        request["location"].as_str(),
        request,
        &bytes,
        &mut output,
    ))
    .await?;
    if request["operation"] == "read" {
        value["contents"] = Value::String(STANDARD.encode(output));
    }
    Ok(value)
}

// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
// A native mount binds its source once for the complete queue session.
pub(crate) async fn open_queue(
    settings: &Settings,
    _user: &User,
    document: &Document,
    location: &str,
    runtime: wasm_direct_core::RuntimeBuilder,
) -> Result<Queue> {
    // 교시: "컨트롤러는 모든 권한을 무제한으로 여므로, 권한 제어나 접근 제한
    // 기능이 존재하면 안 된다."
    let mut source = locations(settings, document, Some(location))
        .await?
        .into_iter()
        .find(|source| source.id == location)
        .ok_or(ErrorKind::NotFound)?;
    if let Some(resource) = document
        .resources
        .get(location)
        .filter(|resource| resource.kind == ResourceKind::WasmDirectFs)
    {
        let root = resource.details["root"]
            .as_str()
            .filter(|root| Path::new(root).is_absolute())
            .ok_or(ErrorKind::NotFound)?;
        // The authenticated session names the resource. A command cannot
        // replace its root, including while it is mounted locally.
        source.root = root.into();
        source.virtual_filesystem = true;
    }
    if !source.virtual_filesystem {
        // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket
        // 만 허용하고, 예외는 없다." Serve the source volume,
        // not its own projected mountpoint.
        if let Some(root) = document
            .resources
            .get(location)
            .and_then(|resource| resource.details["mountPoint"].as_str())
        {
            source.root = root.into();
            source.read_only = document.resources[location].details["readOnly"]
                .as_bool()
                .unwrap_or(false);
        }
    }
    cfg_select! {
        target_os = "linux" => {
            let store = if source.virtual_filesystem {
                Some(virtual_store(settings, &source).await?)
            } else {
                None
            };
            Queue::mounted(source, store, runtime).await
        }
        _ => {
            let _ = runtime;
            location_queue(settings, source).await
        }
    }
}

async fn location_queue(
    settings: &Settings,
    source: Location,
) -> Result<Queue> {
    let store = if source.virtual_filesystem {
        Some(virtual_store(settings, &source).await?)
    } else {
        None
    };
    Queue::new(source, store).await
}

pub async fn execute_binary(
    settings: &Settings,
    user: &User,
    document: &Document,
    location: &str,
    request: &Value,
    bytes: &[u8],
) -> Result<wasm_direct_fs_websocket::Reply> {
    if request.get("command").is_some() {
        // 교시: "마운트 시 드라이브 심볼 \"D:\" 등은 내 입장에서 편리하게
        // 사용할 수 있는 형태를 의미한다."
        // Browser commands enter the mounted drive; only a native mount's
        // source queue bypasses its own projection.
        let source = locations(settings, document, Some(location))
            .await?
            .into_iter()
            .find(|source| source.id == location)
            .ok_or(ErrorKind::NotFound)?;
        let queue = location_queue(settings, source).await?;
        let result = queue.execute(request, bytes).await;
        let flushed = queue.close().await;
        let reply = result?;
        flushed?;
        return Ok(reply);
    }
    let mut data = Vec::new();
    let metadata = Box::pin(execute_inner(
        settings,
        user,
        document,
        Some(location),
        request,
        bytes,
        &mut data,
    ))
    .await?;
    Ok(wasm_direct_fs_websocket::Reply { metadata, data })
}

/// Resolves a desktop export using the same owner and roots as file browsing.
#[cfg(any(target_os = "linux", windows))]
pub(crate) async fn export_source(
    settings: &Settings,
    _user: &User,
    document: &Document,
    location: &str,
    paths: &[String],
) -> Result<(String, bool)> {
    // 교시: "컨트롤러는 모든 권한을 무제한으로 여므로, 권한 제어나 접근 제한
    // 기능이 존재하면 안 된다."
    let source = locations(settings, document, Some(location))
        .await?
        .into_iter()
        .find(|source| source.id == location)
        .ok_or(ErrorKind::NotFound)?;
    for path in paths {
        name(path)?;
        if path.is_empty() || !exists(settings, &source, path).await? {
            bail!(NotFound, "the exported file no longer exists");
        }
    }
    Ok((
        native_path(&source.root)?.to_string(),
        source.virtual_filesystem,
    ))
}

async fn execute_inner(
    settings: &Settings,
    user: &User,
    document: &Document,
    scope: Option<&str>,
    request: &Value,
    bytes: &[u8],
    output: &mut Vec<u8>,
) -> Result<Value> {
    let operation = input(request, "operation")?;
    // 교시: "컨트롤러는 모든 권한을 무제한으로 여므로, 권한 제어나 접근 제한
    // 기능이 존재하면 안 된다." 교시: "해당 작업담당자 task 를 전용으로
    // 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
    // 한다." Browser mutations execute on the filesystem operations task.
    if operation != "write" && !bytes.is_empty() {
        bail!(
            InvalidInput,
            "this file operation does not accept file data"
        );
    }
    let catalog = locations(settings, document, scope).await?;
    if scope.is_some() && catalog.is_empty() {
        bail!(NotFound, "the filesystem resource is not present");
    }
    #[cfg(feature = "desktop")]
    if settings.subsystems.desktop() && operation == "clipboard-stage" {
        let location = catalog
            .iter()
            .find(|location| location.id == "clipboard")
            .ok_or(ErrorKind::NotFound)?;
        let directory = token().await?;
        let root = location.root.join(&directory);
        builtins::fs::mkdir(&native_path(&root)?, PRIVATE_DIRECTORY, true)
            .await?;
        crate::clipboard::lease(settings, &user.sub, "stages", &directory)
            .await?;
        return Ok(json!({"location":location,"directory":directory}));
    }
    #[cfg(feature = "desktop")]
    if settings.subsystems.desktop()
        && matches!(
            operation,
            "clipboard-version"
                | "clipboard-poll"
                | "clipboard-text"
                | "clipboard-export"
                | "clipboard-release"
        )
    {
        let location = catalog
            .iter()
            .find(|location| {
                location.id
                    == if matches!(
                        operation,
                        "clipboard-version"
                            | "clipboard-poll"
                            | "clipboard-text"
                    ) {
                        "clipboard"
                    } else {
                        "clipboard-out"
                    }
            })
            .ok_or(ErrorKind::NotFound)?;
        if operation == "clipboard-version" {
            let snapshot = crate::clipboard::snapshot(settings).await?;
            return Ok(
                json!({"version":snapshot.version,"sequence":snapshot.sequence}),
            );
        }
        if operation == "clipboard-poll" {
            return crate::clipboard::poll(
                settings,
                &user.sub,
                request["version"].as_str(),
            )
            .await;
        }
        if operation == "clipboard-text" {
            let version = crate::clipboard::set(
                settings,
                &user.sub,
                request["version"].as_str(),
                crate::desktop::input::Clipboard::Text(
                    input(request, "text")?.into(),
                ),
            )
            .await?;
            return Ok(json!({"version":version}));
        }
        let store = virtual_store(settings, location).await?;
        if operation == "clipboard-release" {
            let directory = input(request, "directory")?;
            if !control::valid_id(directory) {
                bail!(InvalidInput, "invalid clipboard directory");
            }
            store.delete(directory).await?;
            store.flush().await?;
            return Ok(json!({"ok":true}));
        }
        let directory = crate::clipboard::export(
            settings,
            &user.sub,
            input(request, "offer")?,
            store,
        )
        .await?;
        return Ok(json!({"location":location,"directory":directory}));
    }
    if operation == "roots" {
        let archive = cfg_select! {
            target_os = "linux" => Some(()),
            _ => {{
                let tools = settings.tools();
                match tools.resolve("bsdtar").await {
                    Some(path) => Some(path),
                    None => tools.resolve("tar").await,
                }
            }}
        };
        let visible = catalog
            .iter()
            .filter(|location| {
                !matches!(location.id.as_str(), "clipboard" | "clipboard-out")
                    && (location.id != "desktop"
                        || request["location"] == "desktop")
            })
            .collect::<Vec<_>>();
        let mut values = serde_json::to_value(&visible)?;
        for (value, location) in values
            .as_array_mut()
            .ok_or(ErrorKind::InvalidData)?
            .iter_mut()
            .zip(visible)
        {
            value["extendedMetadata"] = location.virtual_filesystem.into();
            value["operations"] = if archive.is_some() {
                json!(["copy", "rename", "compress", "extract"])
            } else {
                json!(["copy", "rename"])
            };
        }
        return Ok(json!({"locations":values}));
    }
    let fs = settings.filesystem;
    let user_root = format!("files/{}", tenant(&user.sub));
    let now = builtins::clock::wall_clock_now().await?.as_second();
    if matches!(operation, "read" | "write" | "finish" | "cancel") {
        let id = input(request, "transfer")?;
        if !control::valid_id(id) {
            return Err(ErrorKind::InvalidInput.into());
        }
        let root = format!("{user_root}/transfers/{id}");
        let journal = format!("{root}/state.json");
        let (state, key) = storage::read::<Transfer>(fs, &journal).await?;
        let mut state = state.ok_or(ErrorKind::NotFound)?;
        if state.expires < now {
            bail!(TimedOut, "file transfer has expired");
        }
        let location = catalog
            .iter()
            .find(|location| location.id == state.location)
            .ok_or(ErrorKind::NotFound)?;
        #[cfg(feature = "desktop")]
        if settings.subsystems.desktop()
            && location.id == "clipboard"
            && state.upload
            && operation != "cancel"
        {
            crate::clipboard::lease(
                settings,
                &user.sub,
                "stages",
                state
                    .path
                    .split('/')
                    .next()
                    .ok_or(ErrorKind::InvalidInput)?,
            )
            .await?;
        }
        if operation == "cancel" {
            // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은
            // 로그 파일밖에 없어야 한다."
            fs.delete(&root).await?;
            fs.flush().await?;
            return Ok(json!({"cancelled":true}));
        }
        if operation == "read" && !state.upload {
            let offset =
                request["offset"].as_u64().ok_or(ErrorKind::InvalidInput)?;
            let size = state.size.ok_or(ErrorKind::InvalidData)?;
            if offset > size {
                return Err(ErrorKind::InvalidInput.into());
            }
            // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
            // Archive workers request bounded ranges in directory order.
            let length = request["length"]
                .as_u64()
                .unwrap_or(PART as u64)
                .min(PART as u64);
            // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
            // 파일밖에 없어야 한다." Native downloads retain a path
            // and read the selected source.
            *output = if let Some(path) = &state.native {
                let file = File::open(
                    &CorePath::try_from(path.as_str())?,
                    FileOptions::default().read_only(),
                )
                .await?;
                let mut bytes = Vec::new();
                let read = builtins::pipe::pread(
                    file.as_raw_fd(),
                    offset as i64,
                    &mut bytes,
                    length,
                    false,
                )
                .await;
                let closed = file.close().await;
                read?;
                closed?;
                bytes
            } else if let Some(root) = &state.store {
                let source = resident_store(settings, root.clone()).await?;
                source.read_range(&state.path, offset, length).await?
            } else {
                fs.read_range(&format!("{root}/contents"), offset, length)
                    .await?
            };
            return Ok(
                json!({"offset":offset,"end":offset+output.len() as u64==size}),
            );
        }
        if !state.upload || location.read_only {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if state.complete {
            return Ok(json!({"complete":true,"size":state.size}));
        }
        if operation == "write" {
            let offset =
                request["offset"].as_u64().ok_or(ErrorKind::InvalidInput)?;
            if bytes.is_empty()
                || bytes.len() > PART
                || offset
                    .checked_add(bytes.len() as u64)
                    .is_none_or(|end| state.size.is_some_and(|size| end > size))
            {
                return Err(ErrorKind::InvalidInput.into());
            }
            if offset < state.received {
                let old = fs.read(&format!("{root}/parts/{offset}")).await?;
                if old != bytes {
                    bail!(
                        InvalidInput,
                        "file transfer retry differs from the stored part"
                    );
                }
                return Ok(json!({"received":state.received}));
            }
            if offset != state.received {
                bail!(InvalidInput, "file transfer offset is out of order");
            }
            let part = format!("{root}/parts/{offset}");
            if fs.write_if(&part, bytes, None).await?.is_null() {
                if fs.read(&part).await? != bytes {
                    bail!(AlreadyExists, "file transfer part changed");
                }
            }
            state.received += bytes.len() as u64;
            state.parts += 1;
            storage::write(fs, &journal, &state, key.as_deref()).await?;
            return Ok(json!({"received":state.received}));
        }
        if operation != "finish"
            || state.size.is_some_and(|size| state.received != size)
        {
            bail!(InvalidInput, "file transfer is incomplete");
        }
        // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
        // A streamed browser decoder determines the archive size at EOF.
        state.size = Some(state.received);
        let scratch = transfer_directory(settings, id)?;
        builtins::fs::mkdir(&native_path(&scratch)?, PRIVATE_DIRECTORY, true)
            .await?;
        let temporary = scratch.join(TRANSFER_CONTENTS);
        let result = async {
            assemble(
                fs,
                root.clone(),
                native_path(&temporary)?,
                state.parts,
                state.received,
            )
            .await?;
            if state.extract {
                extract(
                    settings,
                    location,
                    state.source.as_deref().unwrap_or_default(),
                    &state.path,
                    Some(&temporary),
                )
                .await?;
            } else {
                if location.virtual_filesystem {
                    let destination = virtual_store(settings, location).await?;
                    if !state.overwrite
                        && destination.stat(&state.path).await.is_ok()
                    {
                        bail!(AlreadyExists, "destination already exists");
                    }
                    destination
                        .import(
                            &native_path(&temporary)?,
                            &state.path,
                            &[],
                            false,
                        )
                        .await?;
                    destination.flush().await?;
                } else {
                    let destination =
                        host_path(location, &state.path, true).await?;
                    let parent =
                        destination.parent().ok_or(ErrorKind::InvalidInput)?;
                    builtins::fs::mkdir(&native_path(parent)?, DIRECTORY, true)
                        .await?;
                    let destination =
                        host_path(location, &state.path, true).await?;
                    let staged = parent.join(format!(".wasm-direct-{id}.tmp"));
                    // 교시: "브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘
                    // 작동되는지 검증해야"
                    // The absolute parent already exists. Copy the assembled
                    // transfer through core's eDMA handles without rebuilding
                    // it.
                    let source = File::open(
                        &native_path(&temporary)?,
                        FileOptions::default().read_only(),
                    )
                    .await?;
                    let copied = source.copy_to(&native_path(&staged)?).await;
                    let closed = source.close().await;
                    copied?;
                    closed?;
                    let published = if state.overwrite {
                        builtins::fs::rename(
                            &native_path(&staged)?,
                            &native_path(&destination)?,
                        )
                        .await
                    } else {
                        // 교시: "브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘
                        // 작동되는지 검증해야"
                        crate::platform::path::publish(
                            &native_path(&staged)?,
                            &native_path(&destination)?,
                        )
                    };
                    let _ = builtins::fs::unlink(&native_path(&staged)?).await;
                    published?;
                }
            }
            state.complete = true;
            storage::write(fs, &journal, &state, key.as_deref()).await?;
            if state.parts > 0 {
                fs.delete(&format!("{root}/parts")).await?;
            }
            Ok(json!({"complete":true,"size":state.size}))
        }
        .await;
        let _ = remove_tree(native_path(&scratch)?).await;
        return result;
    }
    let location = catalog
        .iter()
        .find(|location| request["location"].as_str() == Some(&location.id))
        .ok_or(ErrorKind::NotFound)?;
    #[cfg(feature = "desktop")]
    if settings.subsystems.desktop() && operation == "clipboard" {
        if location.id != "clipboard" {
            bail!(
                PermissionDenied,
                "clipboard files require their staging location"
            );
        }
        let paths =
            request["paths"].as_array().ok_or(ErrorKind::InvalidInput)?;
        if paths.is_empty() || paths.len() > CLIPBOARD_ENTRIES {
            bail!(
                InvalidInput,
                "clipboard requires one to {CLIPBOARD_ENTRIES} entries"
            );
        }
        let mut native = Vec::with_capacity(paths.len());
        let mut length = 0usize;
        for path in paths {
            let path = path.as_str().ok_or(ErrorKind::InvalidInput)?;
            if path.is_empty() {
                bail!(InvalidInput, "clipboard entry requires a path");
            }
            crate::clipboard::lease(
                settings,
                &user.sub,
                "stages",
                path.split('/').next().ok_or(ErrorKind::InvalidInput)?,
            )
            .await?;
            let path = host_path(location, path, false).await?;
            let path = path.to_string_lossy().into_owned();
            length = length
                .checked_add(path.len())
                .ok_or(ErrorKind::InvalidInput)?;
            if length > 1 << 20 {
                bail!(InvalidInput, "clipboard paths exceed 1 MiB");
            }
            native.push(path);
        }
        let count = native.len();
        let version = crate::clipboard::set(
            settings,
            &user.sub,
            request["version"].as_str(),
            crate::desktop::input::Clipboard::Files(native),
        )
        .await?;
        return Ok(json!({"copied":count,"version":version}));
    }
    let path = name(request["path"].as_str().unwrap_or_default())?;
    if matches!(operation, "metadata" | "metadata-update") {
        return attributes(settings, fs, &user_root, location, path, request)
            .await;
    }
    if operation == "list" {
        return list(
            settings,
            location,
            path,
            request["offset"]
                .as_u64()
                .unwrap_or(0)
                .try_into()
                .map_err(|_| ErrorKind::InvalidInput)?,
            listing::Sort::parse(request)?,
        )
        .await;
    }
    if operation == "download" || operation == "upload" {
        let upload = operation == "upload";
        if path.is_empty() || upload && location.read_only {
            return Err(ErrorKind::PermissionDenied.into());
        }
        #[cfg(feature = "desktop")]
        if settings.subsystems.desktop()
            && matches!(location.id.as_str(), "clipboard" | "clipboard-out")
        {
            crate::clipboard::lease(
                settings,
                &user.sub,
                if upload { "stages" } else { "exports" },
                path.split('/').next().ok_or(ErrorKind::InvalidInput)?,
            )
            .await?;
        }
        let id = token().await?;
        let root = format!("{user_root}/transfers/{id}");
        let mut native = None;
        let mut store = None;
        let size = if upload {
            request["size"].as_u64()
        } else if location.virtual_filesystem {
            let source = virtual_store(settings, location).await?;
            let stat = source.stat(path).await?;
            store = Some(native_path(&location.root)?.to_string());
            Some(stat.size)
        } else {
            let source = cfg_select! {
                windows => PathBuf::from(
                    &**crate::platform::path::within(
                        &native_path(&location.root)?,
                        path,
                        false,
                    )
                    .await?
                    .target,
                ),
                _ => host_path(location, path, false).await?,
            };
            let metadata = builtins::fs::statx(&native_path(&source)?).await?;
            if !matches!(metadata.ty(), FileType::File) {
                bail!(InvalidInput, "download requires a regular file");
            }
            native = Some(native_path(&source)?.to_string());
            Some(metadata.size)
        };
        let state = Transfer {
            location: location.id.clone(),
            path: path.into(),
            size,
            received: 0,
            parts: 0,
            upload,
            overwrite: request["overwrite"].as_bool().unwrap_or(false),
            complete: false,
            extract: upload && request["extract"].as_bool().unwrap_or(false),
            source: request["source"].as_str().map(String::from),
            native,
            store,
            expires: now + TRANSFER_SECONDS,
        };
        storage::write(fs, &format!("{root}/state.json"), &state, None).await?;
        return Ok(
            json!({"transfer":id,"size":size,"partSize":PART,"name":path.rsplit('/').next().unwrap_or(path)}),
        );
    }
    if path.is_empty()
        || location.read_only && !matches!(operation, "compress" | "archive")
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    if operation == "extract" {
        extract(
            settings,
            location,
            path,
            name(input(request, "destination")?)?,
            None,
        )
        .await?;
    } else if operation == "mkdir" {
        if location.virtual_filesystem {
            virtual_store(settings, location).await?.mkdir(path).await?;
        } else {
            let target = host_path(location, path, true).await?;
            builtins::fs::mkdir(&native_path(&target)?, DIRECTORY, true)
                .await?;
        }
    } else if operation == "rename" || operation == "copy" {
        let destination = name(input(request, "destination")?)?;
        if destination.is_empty()
            || destination == path
            || destination.starts_with(&format!("{path}/"))
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        if exists(settings, location, destination).await? {
            bail!(AlreadyExists, "destination already exists");
        }
        if operation == "copy" {
            // 교시: "리소스에 대한 모든 접근은 로컬 컨트롤러를
            // 통해야 한다."
            // The existing eDMA worker reads the source and writes the
            // selected destination without retaining an intermediate copy.
            if location.virtual_filesystem {
                copy_tree(
                    virtual_store(settings, location).await?,
                    path,
                    destination,
                )
                .await?;
            } else {
                let source = host_path(location, path, false).await?;
                let target = host_path(location, destination, true).await?;
                work::copy(&native_path(&source)?, &native_path(&target)?)
                    .await?;
            }
        } else if location.virtual_filesystem {
            virtual_store(settings, location)
                .await?
                .rename(path, destination)
                .await?;
        } else {
            let from = host_path(location, path, false).await?;
            let to = host_path(location, destination, true).await?;
            match builtins::fs::statx(&native_path(&to)?).await {
                Ok(_) => bail!(AlreadyExists, "destination already exists"),
                Err(error) if *error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            builtins::fs::rename(&native_path(&from)?, &native_path(&to)?)
                .await?;
        }
        let from = attribute_path(&user_root, location, path);
        let to = attribute_path(&user_root, location, destination);
        if fs.is_directory(&from).await? {
            if operation == "rename" {
                fs.rename(&from, &to).await?;
            } else {
                copy_tree(fs, &from, &to).await?;
            }
        }
    } else if operation == "delete" {
        // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과
        // 작은 로그 파일밖에 없어야 한다."
        // Delete the selected entry without retaining another data copy.
        if location.virtual_filesystem {
            virtual_store(settings, location)
                .await?
                .delete(path)
                .await?;
        } else {
            // 교시: "파일시스템과 파일 목록의 접근 실패를 해결하라."
            // Delete the Windows entry while retaining a junction's target.
            let source = cfg_select! {
                windows => native_path(&location.root)?.join(name(path)?),
                _ => native_path(&host_path(location, path, false).await?)?,
            };
            let removed = cfg_select! {
                windows => windows::remove_link(&source).await?,
                _ => false,
            };
            if !removed {
                let metadata = builtins::fs::statx(&source).await?;
                if matches!(metadata.ty(), FileType::Directory) {
                    remove_tree(source).await?;
                } else {
                    builtins::fs::unlink(&source).await?;
                }
            }
        }
        let attributes = attribute_path(&user_root, location, path);
        match fs.delete(&attributes).await {
            Ok(()) => {}
            Err(error) if *error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    } else if matches!(operation, "compress" | "archive") {
        let id = token().await?;
        let scratch = transfer_directory(settings, &id)?;
        builtins::fs::mkdir(&native_path(&scratch)?, PRIVATE_DIRECTORY, true)
            .await?;
        let result = async {
            let source = if location.virtual_filesystem {
                let source = scratch
                    .join("input")
                    .join(path.rsplit('/').next().unwrap_or(path));
                export_tree(
                    virtual_store(settings, location).await?,
                    path,
                    &native_path(&source)?,
                )
                .await?;
                source
            } else {
                host_path(location, path, false).await?
            };
            // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
            let archive = scratch.join("archive.tar");
            cfg_select! {
                target_os = "linux" => {
                    archive::create(
                        &native_path(&source)?,
                        &native_path(&archive)?,
                    )
                    .await?;
                }
                _ => {
                    let parent = source.parent().ok_or(ErrorKind::InvalidInput)?;
                    let entry = source
                        .file_name()
                        .ok_or(ErrorKind::InvalidInput)?
                        .to_string_lossy();
                    let result = settings
                        .tools()
                        .run(
                            Job::new(
                                "tar",
                                &[
                                    "-cf",
                                    &archive.to_string_lossy(),
                                    "-C",
                                    &parent.to_string_lossy(),
                                    "--",
                                    &entry,
                                ],
                            ),
                            ARCHIVE_TIMEOUT,
                        )
                        .await;
                    if !result.ok() {
                        // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서
                        // 로그 파일은 하나 뿐이다."
                        if let Some(diagnostics) = &settings.diagnostics {
                            diagnostics
                                .write(
                                    crate::platform::DiagnosticLevel::Error,
                                    format!("Archive creation: {}", result.reason()),
                                )
                                .await?;
                        }
                        // 교시: "Unsupported, Other 같은 코드는 STATUS.md 에서 각각
                        // 부재/구현중 상태가 아니라면 사용할 수 없다."
                        bail!(InvalidData, "archive command failed: {}", result.reason());
                    }
                }
            }
            let archive = if operation == "compress" {
                let compressed = scratch.join("archive.tar.gz");
                work::compress(&native_path(&archive)?, &native_path(&compressed)?)
                    .await?;
                compressed
            } else {
                archive
            };
            let root = format!("{user_root}/transfers/{id}");
            fs.import(
                &native_path(&archive)?,
                &format!("{root}/contents"),
                &[],
                false,
            )
            .await?;
            let size = fs.stat(&format!("{root}/contents")).await?.size;
            let state = Transfer {
                location: location.id.clone(),
                path: format!(
                    "{}.{}",
                    path.rsplit('/').next().unwrap_or(path),
                    if operation == "compress" {
                        "tar.gz"
                    } else {
                        "tar"
                    }
                ),
                size: Some(size),
                received: 0,
                parts: 0,
                upload: false,
                overwrite: false,
                complete: true,
                extract: false,
                source: None,
                native: None,
                store: None,
                expires: now + TRANSFER_SECONDS,
            };
            storage::write(fs, &format!("{root}/state.json"), &state, None).await?;
            Ok(
                json!({"transfer":id,"size":size,"partSize":PART,"name":state.path}),
            )
        }.await;
        let _ = remove_tree(native_path(&scratch)?).await;
        return result;
    } else {
        bail!(InvalidInput, "unknown file operation");
    }
    fs.flush().await?;
    Ok(json!({"ok":true}))
}
