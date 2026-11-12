//! Authenticated operations retain native owners across controller generations.

use super::State;
use crate::{
    engine::{
        Host,
        command::{Call, Request},
    },
    ledger::shared_path,
};
use alloc::{boxed::Box, format, vec::Vec};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use wasm_direct_console::User;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    result::Result,
};

impl State {
    pub(super) async fn execute(
        &self,
        user: &User,
        path: &str,
        method: &str,
        token: Option<&str>,
        body: &[u8],
    ) -> Result<Value> {
        let request = Request {
            path: path.into(),
            method: method.into(),
            body: body.into(),
            controller: self.identity.id.clone(),
            console_origin: self.settings.config.console_origin.clone(),
        };
        match &self.updates {
            Some(updates) => {
                let generation = updates.acquire().await?;
                generation
                    .execute(
                        request,
                        &mut Local {
                            state: self,
                            user,
                            token,
                        },
                    )
                    .await
            }
            None => {
                let response = wasm_direct_controller_engine::wasm_direct_controller_command(
                    &mut Local {
                        state: self,
                        user,
                        token,
                    },
                    request,
                )
                .await?;
                Ok(serde_json::from_slice(&response)?)
            }
        }
    }

    async fn engine_call(
        &self,
        user: &User,
        token: Option<&str>,
        call: Call,
    ) -> Result<Value> {
        match call {
            #[cfg(all(windows, feature = "routing"))]
            Call::Routing { method, body } => {
                self.routing.as_ref().ok_or(ErrorKind::NotFound)?
                    .request(&method, &body).await
            }
            Call::Workspace { path, method, body } => {
                self.workspace.execute(user, &path, &method, &body).await
            }
            Call::WorkspaceRead => {
                self.workspace.read(self, user, token.ok_or(ErrorKind::PermissionDenied)?).await
            }
            Call::Profile(profile) => {
                let profile = serde_json::from_value(profile)?;
                let owner = user.clone();
                self.ledger.update(move |ledger| {
                    ledger.document(&owner).profile = profile;
                    Ok(Value::Null)
                }).await
            }
            Call::Label { id, label } => {
                self.workspace.label(user, &id, &label).await
            }
            Call::Fetch { address, method, body } => {
                crate::peer::request(&self.settings, token.ok_or(ErrorKind::PermissionDenied)?,
                    &address, &method, &body).await
            }
            Call::Document => {
                let mut document =
                    serde_json::to_value(self.ledger.document(user).await?)?;
                // 교시: "인지가능한 모든 리소스를 등록해야 하므로,
                // 클러스터 등록이나 파일시스템 등록, 설정 가져오기,
                // 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다."
                #[cfg(all(target_os = "linux", feature = "filesystem"))]
                crate::files::catalog::project(&mut document).await?;
                Ok(document)
            }
            Call::Activity => {
                let subject = user.sub.clone();
                let accounts = self.settings.subsystems.accounts();
                self.ledger.read(move |ledger| {
                    Ok(json!({
                        "cloudLinked": if accounts { ledger.relay_registered(&subject) } else { ledger.cloud_links.contains_key(&subject) },
                        "localActive": ledger.active.as_ref().is_some_and(|user| user.sub == subject),
                    }))
                }).await
            }
            Call::Reporting => self.reporting().await,
            #[cfg(feature = "modec")]
            Call::Modec { command, refresh, enroll } => {
                let settings = self.configured(token, refresh).await?;
                if enroll {
                    let owner = user.clone();
                    self.ledger.change(move |ledger| {
                        let changed = !ledger.documents.contains_key(&owner.sub);
                        ledger.document(&owner);
                        Ok(((), changed))
                    }).await?;
                }
                self.channels()?.dispatch(self.settings.filesystem, &user.sub,
                    serde_json::from_value(command)?, &settings).await
            }
            #[cfg(feature = "desktop")]
            Call::DesktopCapabilities => {
                self.desktops()?.capabilities(&self.settings).await
            }
            #[cfg(feature = "inventory")]
            Call::Telemetry => Ok(serde_json::to_value(self.sample().await?)?),
            #[cfg(feature = "desktop")]
            Call::DesktopCreate(value) => {
                let (start, result) = self.desktop_http()?.create(&self.settings, user, &value).await?;
                Ok(json!({"start":start,"result":result}))
            }
            #[cfg(feature = "desktop")]
            Call::DesktopStart(start) => {
                self.desktops()?.start(&self.settings, user, serde_json::from_value(start)?, self.desktop_http()?).await
            }
            #[cfg(feature = "desktop")]
            Call::DesktopRemove(id) => {
                self.desktop_http()?.remove(user, &id).await?;
                Ok(Value::Null)
            }
            #[cfg(feature = "desktop")]
            Call::DesktopStop(id) => self.desktops()?.stop(user, &id).await,
            #[cfg(feature = "desktop")]
            Call::DesktopProxy { remote, address } => {
                self.desktop_http()?.proxy(&self.settings, user, &remote, &address).await
            }
            Call::PeerAddress(controller) => {
                Ok(Value::String(self.peer_address(user, token, &controller).await?))
            }
            Call::Peer => {
                let document = self.ledger.document(user).await?;
                Ok(serde_json::to_value(self.peer.as_ref().ok_or(ErrorKind::NotFound)?
                    .endpoint(&self.identity.id, &document))?)
            }
            #[cfg(feature = "vpn")]
            Call::VpnConnect(peer) => {
                let settings = self.configured(token, false).await?;
                self.vpn.as_ref().ok_or(ErrorKind::NotFound)?
                    .connect(&settings, serde_json::from_value(peer)?).await
            }
            #[cfg(feature = "vpn")]
            Call::VpnConfigure(options) => {
                let settings = self.configured(token, false).await?;
                self.vpn.as_ref().ok_or(ErrorKind::NotFound)?
                    .configure(&settings, token.ok_or(ErrorKind::InvalidInput)?,
                        serde_json::from_value(options)?).await
            }
            #[cfg(feature = "vpn")]
            Call::VpnAgree(agreement) => {
                token.ok_or(ErrorKind::InvalidInput)?;
                let settings = self.configured(token, false).await?;
                self.vpn.as_ref().ok_or(ErrorKind::NotFound)?
                    .agree(&settings, serde_json::from_value(agreement)?).await
            }
            #[cfg(feature = "vpn")]
            Call::VpnPrepare(config) => {
                let settings = self.configured(token, false).await?;
                let document = self.ledger.document(user).await?;
                let config = config.map(serde_json::from_value).transpose()?
                    .unwrap_or_else(|| settings.config.vpn.clone());
                self.vpn.as_ref().ok_or(ErrorKind::NotFound)?.prepare(&settings,
                    self.peer.as_ref().ok_or(ErrorKind::NotFound)?
                        .endpoint(&self.identity.id, &document), config).await
            }
            #[cfg(feature = "vpn")]
            Call::RecordVpn => {
                self.record_vpn(user).await?;
                Ok(Value::Null)
            }
            #[cfg(feature = "desktop")]
            Call::RemoteDesktop(address) => {
                crate::desktop::remote_capabilities(&self.settings,
                    token.ok_or(ErrorKind::PermissionDenied)?, &address).await
            }
            #[cfg(feature = "filesystem")]
            Call::FilesExport { location, path, read_only } => {
                self.files()?.mount(&self.settings, self.ledger.document(user).await?,
                    user, &location, &path, read_only, false).await
            }
            #[cfg(feature = "filesystem")]
            Call::FilesCreate(value) => {
                self.files()?.create_local(&self.settings, self.ledger.document(user).await?,
                    user, &value).await
            }
            #[cfg(feature = "filesystem")]
            Call::PeerFilesystem { controller, location } => {
                self.peer_filesystem(user, token, &controller, &location, "", false).await
            }
            #[cfg(feature = "filesystem")]
            Call::Files(value) => {
                self.files()?.execute(&self.settings, user,
                    &self.ledger.document(user).await?, &value).await
            }
            #[cfg(feature = "filesystem")]
            Call::SharedRead { root, name } => {
                let path = shared_path(&self.settings.share_roots, root, &name).await?;
                let metadata = builtins::fs::statx(&path).await?;
                if !metadata.is_file() || metadata.size > 8 << 20 {
                    bail!(InvalidInput, "file exceeds 8 MiB or is not a regular file");
                }
                let stored_name = format!("shared/{}/{}",
                    wasm_direct_console::model::tenant(&user.sub),
                    wasm_direct_console::model::tenant(&path));
                self.settings.filesystem.import(&path, &stored_name, &[], false).await?;
                self.settings.filesystem.flush().await?;
                let bytes = self.settings.filesystem.read(&stored_name).await?;
                Ok(json!({"name":name,"contents":STANDARD.encode(bytes)}))
            }
            #[cfg(feature = "filesystem")]
            Call::Shares => {
                Ok(serde_json::to_value(self.settings.share_roots.iter().enumerate()
                    .map(|(id, root)| json!({"id":id,
                        "name":root.file_name().unwrap_or_default().to_string_lossy()}))
                    .collect::<Vec<_>>())?)
            }
            #[cfg(feature = "filesystem")]
            Call::Mount(value) => {
                self.mounts.as_ref().ok_or(ErrorKind::NotFound)?
                    .mount(user, token, serde_json::from_value(value)?).await
            }
            #[cfg(feature = "filesystem")]
            Call::Unmount(id) => {
                self.mounts.as_ref().ok_or(ErrorKind::NotFound)?.unmount(user, &id).await
            }
            _ => Err(ErrorKind::Unsupported.into()),
        }
    }
}

struct Local<'a> {
    state: &'a State,
    user: &'a User,
    token: Option<&'a str>,
}

impl Host for Local<'_> {
    fn call(&mut self, request: Vec<u8>) -> crate::engine::Answer<'_> {
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        Box::pin(async move {
            let call = serde_json::from_slice(&request)?;
            let response =
                self.state.engine_call(self.user, self.token, call).await?;
            Ok(serde_json::to_vec(&response)?)
        })
    }
}
