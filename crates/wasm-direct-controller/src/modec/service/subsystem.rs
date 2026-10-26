// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며"
// 교시: "컨트롤러도 마찬가지로 내 화면에 터미널 따위를 띄우는 일이 없게 하라."
use alloc::{format, string::String};

#[cfg(target_os = "linux")]
mod command;
#[cfg(target_os = "linux")]
pub use command::run as command;
use core::time::Duration;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, error},
    result::Result,
};
use wasm_direct_fs::Filesystem;

use super::{Bindings, Service};

#[derive(Deserialize, Serialize)]
struct Launch {
    root: String,
    subject: String,
    bindings: Bindings,
    area: String,
}

#[derive(Deserialize, Serialize)]
struct Report {
    process: u32,
    status: Option<::modec::discord::Status>,
    error: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum Request {
    Wake,
    Stop,
    Command { command: ::modec::service::Control },
}

#[derive(Deserialize, Serialize)]
struct Reply {
    value: Value,
    error: Option<String>,
}

async fn read<T: DeserializeOwned>(
    fs: Filesystem,
    path: &str,
) -> Result<Option<T>> {
    match fs.read(path).await {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

async fn write(
    fs: Filesystem,
    path: &str,
    value: &impl Serialize,
) -> Result<()> {
    fs.write(path, &serde_json::to_vec(value)?).await?;
    fs.flush().await
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
async fn nonce() -> Result<String> {
    let mut bytes = [0; 16];
    builtins::clock::fill_random(&mut bytes).await?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(
        wasm_direct_console::identity::native(&wasm_direct_fs::hex(&bytes))
            .unwrap(),
    )
}

async fn submit(
    fs: Filesystem,
    area: &str,
    command: &Request,
) -> Result<String> {
    let id = nonce().await?;
    write(fs, &format!("{area}/requests/{id}"), command).await?;
    Ok(id)
}

async fn exchange(
    fs: Filesystem,
    area: &str,
    command: &Request,
) -> Result<Value> {
    let id = submit(fs, area, command).await?;
    let reply = format!("{area}/replies/{id}");
    loop {
        if let Some(response) = read::<Reply>(fs, &reply).await? {
            fs.delete(&reply).await?;
            return match response.error {
                Some(error) => Err(error!(Other, "{error}")),
                None => Ok(response.value),
            };
        }
        match read::<Report>(fs, &format!("{area}/status.json")).await? {
            Some(report) => {
                #[cfg(target_os = "linux")]
                if unsafe { libc::kill(report.process as libc::pid_t, 0) } != 0
                {
                    return Err(ErrorKind::BrokenPipe.into());
                }
                if let Some(error) = report.error {
                    return Err(error!(Other, "{error}"));
                }
                if report.status.is_none() {
                    return Err(ErrorKind::BrokenPipe.into());
                }
            }
            None => return Err(ErrorKind::BrokenPipe.into()),
        }
        builtins::time::sleep(Duration::from_millis(25)).await?;
    }
}

#[cfg(target_os = "linux")]
pub async fn worker(path: &str) -> Result<()> {
    use alloc::string::ToString;
    use core::pin::pin;
    use wasm_direct_core::{
        futures::future::{Either, select},
        path::PathBuf,
    };

    let launch: Launch = serde_json::from_slice(
        &wasm_direct_core::fs::read(&PathBuf::try_from(path)?).await?,
    )?;
    let fs = Filesystem::new(launch.root.leak());
    let process = unsafe { libc::getpid() } as u32;
    let report = format!("{}/status.json", launch.area);
    let requests = format!("{}/requests", launch.area);
    let mut binding = None;
    let result: Result<()> = async {
        let service =
            Service::open(fs, &launch.subject, launch.bindings).await?;
        write(
            fs,
            &report,
            &Report {
                process,
                status: Some(service.status()),
                error: None,
            },
        )
        .await?;
        let identity = service.status().identity;
        let id = ::modec::activity::channel_id(
            &identity.transport,
            &identity.account,
        )?;
        let path = format!(
            "users/{}/modec/runtime/{id}",
            wasm_direct_console::control::digest(launch.subject.as_bytes())
        );
        write(fs, &path, &launch.area).await?;
        binding = Some(path);
        let monitor = async {
            let mut previous = None;
            loop {
                let status = service.status();
                let state = (status.running, status.connected);
                if previous != Some(state) {
                    write(
                        fs,
                        &report,
                        &Report {
                            process,
                            status: Some(status),
                            error: None,
                        },
                    )
                    .await?;
                    previous = Some(state);
                }
                let pending = match fs.names(&requests).await {
                    Ok(names) => names,
                    Err(error) if *error.kind() == ErrorKind::NotFound => {
                        alloc::vec::Vec::new()
                    }
                    Err(error) => return Err(error),
                };
                for id in pending {
                    let path = format!("{requests}/{id}");
                    let Some(command) = read::<Request>(fs, &path).await?
                    else {
                        continue;
                    };
                    fs.delete(&path).await?;
                    let result = match command {
                        Request::Wake => {
                            service.wake();
                            Ok(Value::Null)
                        }
                        Request::Stop => {
                            service.stop();
                            return Ok::<(), wasm_direct_core::error::Error>(());
                        }
                        Request::Command { command } => {
                            service.control(command).await
                        }
                    };
                    let response = match result {
                        Ok(value) => Reply { value, error: None },
                        Err(error) => Reply {
                            value: Value::Null,
                            error: Some(error.to_string()),
                        },
                    };
                    write(
                        fs,
                        &format!("{}/replies/{id}", launch.area),
                        &response,
                    )
                    .await?;
                }
                builtins::time::sleep(Duration::from_millis(100)).await?;
            }
        };
        let running = pin!(service.serve());
        let monitor = pin!(monitor);
        match select(running, monitor).await {
            Either::Left((result, _)) => {
                result.map_err(|cause| error!(Other, "{cause:#}"))
            }
            Either::Right((result, running)) => {
                service.stop();
                let closed =
                    running.await.map_err(|cause| error!(Other, "{cause:#}"));
                result.and(closed)
            }
        }
    }
    .await;
    write(
        fs,
        &report,
        &Report {
            process,
            status: None,
            error: result.as_ref().err().map(ToString::to_string),
        },
    )
    .await?;
    if let Some(path) = binding {
        if read::<String>(fs, &path).await?.as_deref()
            == Some(launch.area.as_str())
        {
            fs.delete(&path).await?;
        }
    }
    result
}
