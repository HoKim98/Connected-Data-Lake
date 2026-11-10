//! Application routing belongs to the selected implementation generation.

mod workspace;

use super::{State, consts::dispatch as consts};
use crate::engine::{Answer, Host};
use alloc::{boxed::Box, format, rc::Rc, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_console::User;
use wasm_direct_core::{error::ErrorKind, result::Result};

#[derive(Deserialize, Serialize)]
struct Request {
    path: String,
    method: String,
    token: String,
    body: Vec<u8>,
    local: bool,
    accounts: bool,
    controller: String,
}

#[derive(Deserialize, Serialize)]
enum Call {
    Info,
    Principal {
        token: String,
        local: bool,
    },
    #[cfg(feature = "accounts")]
    Accounts {
        user: User,
        local: bool,
        path: String,
        method: String,
        body: Vec<u8>,
    },
    Activate(User),
    Bind {
        user: User,
        token: String,
    },
    Begin {
        user: User,
        token: String,
        discover: bool,
    },
    Wake,
    Login(User),
    Identity(User),
    // 교시: "릴레이: 신원증명 및 다른 컨트롤러를 중계."
    // "상대방이 나와 같은 버전을 사용하고 있으므로 호환성을 챙겨야 할
    // 이유가 전혀 없음을 항상 가정한다."
    // Same-account controllers identify each other through the account
    // credential the generic relay already matched. This probe names that
    // account directly, without a federated access token.
    #[cfg(feature = "relay")]
    RelayIdentity(String),
    #[cfg(all(feature = "desktop", any(target_os = "linux", windows)))]
    Drag {
        user: User,
        token: String,
        body: Vec<u8>,
    },
    Enrollment(String),
    Logout(String),
    Execute {
        user: User,
        path: String,
        method: String,
        token: String,
        body: Vec<u8>,
    },
}

struct Local<'a>(&'a Rc<State>);

impl Host for Local<'_> {
    fn call(&mut self, request: Vec<u8>) -> Answer<'_> {
        Box::pin(async move {
            let state = self.0;
            let value = match serde_json::from_slice(&request)? {
                Call::Info => {
                    let drag = cfg_select! {
                        feature = "desktop" => {
                            match &state.exports {
                                Some(exports) => {
                                    crate::task::observe(
                                        state.settings.diagnostics.as_ref(),
                                        "desktop export owner",
                                        exports.available(),
                                    )
                                    .await?
                                }
                                None => false,
                            }
                        }
                        _ => false,
                    };
                    let release = match &state.updates {
                        Some(updates) => {
                            let release = crate::task::observe(
                                state.settings.diagnostics.as_ref(),
                                "release owner",
                                updates.read(),
                            )
                            .await?;
                            serde_json::to_value(release)?
                        }
                        None => Value::Null,
                    };
                    json!({"nativeFileDrag":drag,"release":release,
                        "requestHandoff":super::handoff::info(),
                        "subsystems":state.settings.subsystems,
                        "capabilities":state.settings.subsystems.capabilities()})
                }
                Call::Principal { token, local } => {
                    serde_json::to_value(state.principal(&token, local).await?)?
                }
                #[cfg(feature = "accounts")]
                Call::Accounts {
                    user,
                    local,
                    path,
                    method,
                    body,
                } => {
                    state
                        .accounts
                        .as_ref()
                        .ok_or(ErrorKind::NotFound)?
                        .request(local, &user, &path, &method, &body)
                        .await?
                }
                Call::Activate(user) => {
                    state
                        .ledger
                        .change(move |ledger| {
                            let changed = ledger.activate(&user);
                            let discover =
                                ledger.document(&user).resources.is_empty();
                            Ok((json!(discover), changed))
                        })
                        .await?
                }
                Call::Bind { user, token } => {
                    #[cfg(feature = "relay")]
                    if let Some(tunnels) = &state.tunnels {
                        tunnels.bind(user, token).await?;
                    }
                    Value::Null
                }
                Call::Begin {
                    user,
                    token,
                    discover,
                } => {
                    state.enrollments.begin(user, token, discover).await?;
                    Value::Null
                }
                Call::Wake => {
                    state.wake.notify().await?;
                    Value::Null
                }
                Call::Login(user) => {
                    let document = state.ledger.document(&user).await?;
                    let subject = user.sub;
                    state.ledger.read(move |ledger| Ok(json!({
                        "document":document,
                        "registered":ledger.relay_registered(&subject),
                        "linked":ledger.cloud_links.contains_key(&subject),
                    }))).await?
                }
                Call::Identity(user) => {
                    let registered = state
                        .ledger
                        .read(move |ledger| {
                            Ok(ledger.relay_registered(&user.sub))
                        })
                        .await?;
                    if !registered {
                        return Err(ErrorKind::NotFound.into());
                    }
                    serde_json::to_value(state.identity.info().await)?
                }
                // 교시: "당연하겠지만, 유효한 사용자 검증은 각 로컬
                // 컨트롤러에서 한다." The relay bucket already proved the
                // caller shares this account. A registered account credential
                // yields the public identity; any other bearer stays unknown
                // and returns to the federated account owner.
                #[cfg(feature = "relay")]
                Call::RelayIdentity(token) => {
                    let subject = token.clone();
                    let registered = state
                        .ledger
                        .read(move |ledger| {
                            Ok(ledger.relay_registered(&subject))
                        })
                        .await?;
                    if registered {
                        serde_json::to_value(state.identity.info().await)?
                    } else {
                        Value::Null
                    }
                }
                #[cfg(all(
                    feature = "desktop",
                    any(target_os = "linux", windows)
                ))]
                Call::Drag { user, token, body } => {
                    let document = state.ledger.document(&user).await?;
                    state
                        .exports
                        .as_ref()
                        .ok_or(ErrorKind::NotFound)?
                        .copy(
                            &user,
                            &document,
                            &state.identity.id,
                            &token,
                            serde_json::from_slice(&body)?,
                        )
                        .await?
                }
                Call::Enrollment(subject) => {
                    state.enrollments.read(subject).await?
                }
                Call::Logout(subject) => {
                    state
                        .ledger
                        .change(move |ledger| {
                            let changed = ledger
                                .active
                                .as_ref()
                                .is_some_and(|user| user.sub == subject);
                            if changed {
                                ledger.active = None;
                            }
                            Ok(((), changed))
                        })
                        .await?;
                    Value::Null
                }
                Call::Execute {
                    user,
                    path,
                    method,
                    token,
                    body,
                } => {
                    state
                        .execute(&user, &path, &method, Some(&token), &body)
                        .await?
                }
            };
            Ok(serde_json::to_vec(&value)?)
        })
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// The opaque Host calls its own resident code. This boundary never exposes
// State or a settings layout to a separately compiled implementation.
pub(super) async fn execute(
    state: &Rc<State>,
    path: &str,
    method: &str,
    token: &str,
    body: &[u8],
    local: bool,
) -> Result<Value> {
    Ok(serde_json::from_slice(
        &execute_bytes(state, path, method, token, body, local).await?,
    )?)
}

// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// The request owner carries the implementation's serialized response.
pub(super) async fn execute_bytes(
    state: &Rc<State>,
    path: &str,
    method: &str,
    token: &str,
    body: &[u8],
    local: bool,
) -> Result<Vec<u8>> {
    let request = serde_json::to_vec(&Request {
        path: path.into(),
        method: method.into(),
        token: token.into(),
        body: body.into(),
        local,
        accounts: state.settings.subsystems.accounts(),
        controller: state.identity.id.clone(),
    })?;
    let mut host = Local(state);
    match &state.updates {
        Some(updates) => {
            let generation = crate::task::observe(
                state.settings.diagnostics.as_ref(),
                "implementation owner",
                updates.acquire(),
            )
            .await?;
            generation.dispatch(&mut host, request).await
        }
        None => wasm_direct_controller_dispatch(&mut host, request).await,
    }
}

async fn call(host: &mut dyn Host, call: Call) -> Result<Value> {
    let bytes = host.call(serde_json::to_vec(&call)?).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[unsafe(no_mangle)]
pub fn wasm_direct_controller_dispatch(
    host: &mut dyn Host,
    request: Vec<u8>,
) -> Answer<'_> {
    Box::pin(async move {
        let request: Request = serde_json::from_slice(&request)?;
        // 교시: "자동 업데이트 기능으로 컨트롤러를 무중단 배포하라."
        // The application response is formed by the selected DLL; the host
        // supplies only its live owner values.
        if request.method == consts::GET
            && matches!(request.path.as_str(), consts::INFO | consts::HEALTH)
        {
            let mut value = call(host, Call::Info).await?;
            value["controller"] = json!(true);
            // 교시: "이때 버전값은 당연하겠지만 콘솔에 하드코딩해선 안 된다."
            value["version"] = super::release_version(&value["release"]);
            value["platform"] = json!(crate::platform::OS);
            value["arch"] = json!(crate::platform::ARCH);
            value["controllerId"] = json!(request.controller);
            return Ok(serde_json::to_vec(&value)?);
        }
        // 교시: "릴레이: 신원증명 및 다른 컨트롤러를 중계. REST API 및 WS
        // 중계." "상대방이 나와 같은 버전을 사용하고 있으므로 호환성을
        // 챙겨야 할 이유가 전혀 없음을 항상 가정한다."
        // The generic relay forwards this identity probe only inside the
        // account's token bucket, so the account credential itself names the
        // caller. A federated access token instead carries no registered
        // account here and continues to its own account owner below.
        #[cfg(feature = "relay")]
        if request.method == consts::GET
            && request.path == crate::relay::tunnel::consts::IDENTITY_PATH
        {
            let value =
                call(host, Call::RelayIdentity(request.token.clone())).await?;
            if !value.is_null() {
                return Ok(serde_json::to_vec(&value)?);
            }
        }
        let user: User = serde_json::from_value(
            call(
                host,
                Call::Principal {
                    token: request.token.clone(),
                    local: request.local,
                },
            )
            .await?,
        )?;
        // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
        // Local inventory retains the resident document without rebuilding
        // its resource and topology trees in the selected implementation.
        #[cfg(feature = "filesystem")]
        if request.method == consts::GET
            && matches!(
                request.path.as_str(),
                consts::LOCAL | consts::RESOURCES
            )
        {
            let response = workspace::local(host, user).await?;
            return crate::files::catalog::local(response).await;
        }
        // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
        // Preserve the already serialized workspace across this module.
        if request.method == consts::GET && request.path == consts::WORKSPACE {
            cfg_select! {
                feature = "filesystem" => {
                    let controller = request.controller.clone();
                }
                _ => {}
            }
            let response = workspace::response(host, request, user).await?;
            return cfg_select! {
                feature = "filesystem" => {
                    crate::files::catalog::workspace(response, &controller)
                        .await
                }
                _ => Ok(response),
            };
        }
        let value = route(host, request, user).await?;
        Ok(serde_json::to_vec(&value)?)
    })
}

async fn route(
    host: &mut dyn Host,
    request: Request,
    user: User,
) -> Result<Value> {
    // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든
    // 언마운트가능한 상태로 하라."
    // The file owner submits the driver's native ejection command. The
    // resident mount owner observes its exit and releases the mount record.
    #[cfg(all(windows, feature = "filesystem"))]
    if request.method == consts::POST && request.path == consts::UNMOUNT {
        let mut operation: Value = serde_json::from_slice(&request.body)?;
        operation["operation"] = crate::files::UNMOUNT.into();
        return call(
            host,
            Call::Execute {
                user,
                path: consts::FILES.into(),
                method: consts::POST.into(),
                token: request.token,
                body: serde_json::to_vec(&operation)?,
            },
        )
        .await;
    }
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    // The resident I/O queue serializes workspace records and selects the
    // current implementation for each operation. Its native callback keeps
    // the stored filesystem root and all active connections resident.
    #[cfg(feature = "filesystem")]
    if crate::workspace::contains(&request.path) {
        let mut info = call(host, Call::Info).await?;
        let subsystems: crate::Subsystems =
            serde_json::from_value(info["subsystems"].take())?;
        // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
        if subsystems.filesystem() {
            return call(
                host,
                Call::Execute {
                    user,
                    path: consts::FILES.into(),
                    method: consts::POST.into(),
                    token: request.token,
                    body: serde_json::to_vec(&json!({
                        "operation":crate::workspace::OPERATION,
                        "path":request.path,"method":request.method,
                        "body":request.body,
                    }))?,
                },
            )
            .await;
        }
    }
    // 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수
    // 시설과 UI/UX 외엔 아무 기능도 없어야 한다."
    // The native workspace owns the relay-collected controller catalog.
    if request.method == consts::GET {
        if request.path == consts::CONTROLLERS {
            let mut workspace = workspace::read(host, request, user).await?;
            let now = wasm_direct_core::builtins::clock::wall_clock_now()
                .await?
                .as_second();
            return Ok(json!({
                "controllers":workspace["document"]["controllers"].take(),
                "now":now,
            }));
        }
        if let Some(controller) = request
            .path
            .strip_prefix(consts::CATALOG)
            .and_then(|path| path.strip_suffix(&format!("/{}", consts::STATUS)))
            .map(String::from)
        {
            let workspace = workspace::read(host, request, user).await?;
            let entry = workspace["document"]["controllers"]
                .get(&controller)
                .ok_or(ErrorKind::NotFound)?;
            return Ok(json!({"id":controller,"lastSeen":entry["lastSeen"],
                "stopped":entry["stopped"],"revoked":entry["revoked"]}));
        }
    }
    #[cfg(feature = "accounts")]
    if request.path == crate::accounts::PATH
        || request.path.starts_with(crate::accounts::PREFIX)
    {
        // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
        // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
        let share = crate::accounts::is_share(&request.path, &request.method);
        let method = if share {
            crate::accounts::PREPARE_SHARE.into()
        } else {
            request.method
        };
        let value = call(
            host,
            Call::Accounts {
                user,
                local: request.local,
                path: request.path,
                method,
                body: request.body,
            },
        )
        .await?;
        return if share {
            crate::accounts::publish(value).await
        } else {
            Ok(value)
        };
    }
    #[cfg(feature = "relay")]
    if request.method == consts::GET
        && request.path == crate::relay::tunnel::consts::IDENTITY_PATH
    {
        return call(host, Call::Identity(user)).await;
    }
    #[cfg(all(feature = "desktop", any(target_os = "linux", windows)))]
    if request.method == consts::POST && request.path == consts::FILE_DRAG {
        return call(
            host,
            Call::Drag {
                user,
                token: request.token,
                body: request.body,
            },
        )
        .await;
    }
    if request.path == consts::LOGIN {
        if request.method == consts::POST {
            let discover = call(host, Call::Activate(user.clone()))
                .await?
                .as_bool()
                .ok_or(ErrorKind::InvalidData)?;
            // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에
            // 등록된다. 이 정보는 로컬 컨트롤러에 있다."
            let registered =
                call(host, Call::Login(user.clone())).await?["registered"]
                    .as_bool()
                    .unwrap_or(false);
            // 교시: "이 정보는 로컬 컨트롤러에 있다."
            // An admitted reverse request already belongs to this account's
            // registration. The local owner retains its relay credential.
            if (request.local || !registered)
                && (!request.accounts
                    || !request.token.is_empty()
                    || registered)
            {
                call(
                    host,
                    Call::Bind {
                        user: user.clone(),
                        token: request.token.clone(),
                    },
                )
                .await?;
            }
            // 교시: "로그인한 계정의 릴레이 연결과 자동 리소스 조사를 비동기로
            // 시작하고 로그인 응답을 즉시 반환한다."
            call(
                host,
                Call::Begin {
                    user: user.clone(),
                    token: request.token,
                    discover,
                },
            )
            .await?;
            call(host, Call::Wake).await?;
        } else if request.method != consts::GET {
            return Err(ErrorKind::NotFound.into());
        } else if !request.accounts {
            return call(host, Call::Enrollment(user.sub)).await;
        }
        let value = call(host, Call::Login(user.clone())).await?;
        return Ok(if request.accounts {
            json!({"user":user,"document":value["document"],"controllerId":request.controller,
                "local":request.local,"remoteRegistered":value["registered"]})
        } else {
            json!({"user":user,"document":value["document"],"controllerId":request.controller,
                "remoteRegistered":value["linked"],"completion":consts::LOGIN})
        });
    }
    if request.method == consts::POST && request.path == consts::LOGOUT {
        call(host, Call::Logout(user.sub)).await?;
        return Ok(json!({"ok":true}));
    }
    // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가
    // 즉각 가능하게 한다."
    let token = if request.local && request.token.is_empty() {
        workspace::local_credential(&user, request.token).await?
    } else {
        request.token
    };
    call(
        host,
        Call::Execute {
            user,
            path: request.path,
            method: request.method,
            token,
            body: request.body,
        },
    )
    .await
}
