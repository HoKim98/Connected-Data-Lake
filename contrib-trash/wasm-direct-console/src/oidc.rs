//! Registered OpenID Connect providers and short-lived account invitations.
mod consts;

use crate::{Config, User, auth, identity};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_tls::{Halt, Request};

// 교시: "Ops 는 콘솔에서 사용자설정 탭에서 써드파티 계정 관리 시스템을
// 등록한다." "지금은 OpenID Connect (혹은 Keycloak) 만을 구현한다."
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Provider {
    pub provider_id: String,
    pub owner_controller: String,
    pub issuer: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Registration {
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub audience: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Metadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Deserialize)]
struct Keys {
    keys: Vec<auth::Key>,
}

// 교시: "두 관계는 다대다 관계이자 독립이다."
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(from = "Stored", into = "Stored")]
pub struct Accounts {
    pub providers: Vec<Provider>,
    pub links: Vec<Link>,
}

// 교시: "JSON 설정 파일은 4KiB 를 초과할 수 없다."
// The configuration file names each issuer and client once with the
// controllers that registered it, and each account once with the providers
// it links and its one refresh token; the provider identifiers derive from
// these values again on load.
#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Stored {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    clients: Vec<Client>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    accounts: Vec<Account>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Client {
    issuer: String,
    client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audience: Option<String>,
    owners: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Account {
    user: User,
    providers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refresh: Option<(String, String)>,
}

impl From<Stored> for Accounts {
    fn from(stored: Stored) -> Self {
        let providers = stored
            .clients
            .into_iter()
            .flat_map(
                |Client {
                     issuer,
                     client_id,
                     audience,
                     owners,
                 }| {
                    owners.into_iter().map(move |owner| Provider {
                        provider_id: identity::hardware(
                            "oidc-provider",
                            &[
                                &owner,
                                &issuer,
                                &client_id,
                                audience.as_deref().unwrap_or_default(),
                            ],
                        ),
                        owner_controller: owner,
                        issuer: issuer.clone(),
                        client_id: client_id.clone(),
                        audience: audience.clone(),
                    })
                },
            )
            .collect();
        let links = stored
            .accounts
            .into_iter()
            .flat_map(
                |Account {
                     user,
                     providers,
                     refresh,
                 }| {
                    providers.into_iter().map(move |provider_id| {
                        let refresh = refresh
                            .as_ref()
                            .filter(|(id, _)| *id == provider_id)
                            .map(|(_, token)| token.clone());
                        Link {
                            provider_id,
                            user: user.clone(),
                            refresh,
                        }
                    })
                },
            )
            .collect();
        Self { providers, links }
    }
}

impl From<Accounts> for Stored {
    fn from(accounts: Accounts) -> Self {
        let mut clients: Vec<Client> = Vec::new();
        for provider in accounts.providers {
            match clients.iter_mut().find(|client| {
                client.issuer == provider.issuer
                    && client.client_id == provider.client_id
                    && client.audience == provider.audience
            }) {
                Some(client) => client.owners.push(provider.owner_controller),
                None => clients.push(Client {
                    issuer: provider.issuer,
                    client_id: provider.client_id,
                    audience: provider.audience,
                    owners: Vec::from([provider.owner_controller]),
                }),
            }
        }
        let mut stored: Vec<Account> = Vec::new();
        for link in accounts.links {
            let index = match stored
                .iter()
                .position(|account| account.user.sub == link.user.sub)
            {
                Some(index) => index,
                None => {
                    stored.push(Account {
                        user: link.user,
                        providers: Vec::new(),
                        refresh: None,
                    });
                    stored.len() - 1
                }
            };
            let account = &mut stored[index];
            if let Some(refresh) = link.refresh {
                account.refresh = Some((link.provider_id.clone(), refresh));
            }
            account.providers.push(link.provider_id);
        }
        Self {
            clients,
            accounts: stored,
        }
    }
}

// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다.
// 이 정보는 로컬 컨트롤러에 있다."
// The console sign-in leaves its refresh token in the account link so the
// local controller mints its own peer access tokens, which peers validate
// against the realm keys. The derivable account subject stays the public
// relay identity, never the peer authority.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Link {
    pub provider_id: String,
    pub user: User,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Invitation {
    pub kind: String,
    pub payload: Provider,
    pub expires_at: i64,
}

fn https(value: &str) -> bool {
    value.len() <= consts::URL_BYTES
        && value.strip_prefix("https://").is_some_and(|tail| {
            let authority = tail.split('/').next().unwrap_or_default();
            !authority.is_empty()
                && !authority.contains('@')
                && !value.bytes().any(|byte| {
                    byte <= b' ' || byte == 127 || b"#\\".contains(&byte)
                })
        })
}

impl Provider {
    pub fn new(owner: String, input: Registration) -> Result<Self> {
        let issuer = input.issuer;
        let provider_id = identity::hardware(
            "oidc-provider",
            &[
                &owner,
                &issuer,
                &input.client_id,
                input.audience.as_deref().unwrap_or_default(),
            ],
        );
        let provider = Self {
            provider_id,
            owner_controller: owner,
            issuer,
            client_id: input.client_id,
            audience: input.audience,
        };
        provider.check()?;
        Ok(provider)
    }

    pub fn check(&self) -> Result<()> {
        if !https(&self.issuer)
            || self.issuer.contains('?')
            || identity::native(&self.owner_controller).is_none()
            || self.client_id.is_empty()
            || self.client_id.len() > consts::CLIENT_BYTES
            || self.audience.as_ref().is_some_and(|value| {
                value.is_empty() || value.len() > consts::CLIENT_BYTES
            })
            || self.provider_id
                != identity::hardware(
                    "oidc-provider",
                    &[
                        &self.owner_controller,
                        &self.issuer,
                        &self.client_id,
                        self.audience.as_deref().unwrap_or_default(),
                    ],
                )
        {
            bail!(
                InvalidInput,
                "OpenID provider requires its issuer, client and controller UUID"
            );
        }
        Ok(())
    }

    fn discovery(&self) -> Result<String> {
        self.check()?;
        Ok(format!(
            "{}{}",
            self.issuer.trim_end_matches('/'),
            consts::DISCOVERY
        ))
    }

    pub async fn discover(&self) -> Result<Metadata> {
        self.matching(serde_json::from_slice(&get(&self.discovery()?).await?)?)
    }

    fn matching(&self, metadata: Metadata) -> Result<Metadata> {
        if metadata.issuer != self.issuer
            || !https(&metadata.authorization_endpoint)
            || !https(&metadata.token_endpoint)
            || !https(&metadata.jwks_uri)
        {
            bail!(
                InvalidData,
                "OpenID discovery must match the registered issuer"
            );
        }
        Ok(metadata)
    }

    // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
    // A signing-key refetch ends both of its round trips at the caller's
    // halt, so a stalled provider answers its caller and closes its socket.
    pub async fn keys(&self, halt: &impl Halt) -> Result<Vec<auth::Key>> {
        let url = self.discovery()?;
        let metadata =
            self.matching(serde_json::from_slice(&halting(&url, halt).await?)?)?;
        Ok(serde_json::from_slice::<Keys>(
            &halting(&metadata.jwks_uri, halt).await?,
        )?
        .keys)
    }

    // 교시: "두 관계는 다대다 관계이자 독립이다."
    // Select the registered client before checking its issuer's signature.
    pub fn accepts(&self, claims: &Value) -> bool {
        claims["iss"].as_str() == Some(self.issuer.as_str())
            && (audience_matches(&claims["aud"], &self.client_id)
                || claims["azp"].as_str() == Some(self.client_id.as_str()))
            && self.audience.as_ref().is_none_or(|audience| {
                audience_matches(&claims["aud"], audience)
            })
    }

    // 교시: "당연하겠지만, 유효한 사용자 검증은 각 로컬 컨트롤러에서 한다."
    pub fn authenticate(
        &self,
        token: &str,
        keys: &[auth::Key],
        now: i64,
    ) -> Result<User> {
        self.check()?;
        let config = Config {
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            ..Config::default()
        };
        let mut user = auth::verify(&config, token, keys, now)?;
        if let Some(audience) = &self.audience
            && !audience_matches(&claims(token)?["aud"], audience)
        {
            return Err(ErrorKind::PermissionDenied.into());
        }
        // Issuer and subject form the account identity across providers.
        user.sub = account_id(&self.issuer, &user.sub);
        Ok(user)
    }
}

pub fn claims(token: &str) -> Result<Value> {
    if token.len() > consts::TOKEN_BYTES {
        return Err(ErrorKind::InvalidInput.into());
    }
    let encoded = token.split('.').nth(1).ok_or(ErrorKind::InvalidData)?;
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ErrorKind::InvalidData)?;
    Ok(serde_json::from_slice(&decoded)?)
}

pub fn issuer(token: &str) -> Result<String> {
    claims(token)?["iss"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| ErrorKind::PermissionDenied.into())
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
pub fn account_id(issuer: &str, subject: &str) -> String {
    identity::hardware("oidc-account", &[issuer, subject])
}

// The relay uses this hint only to select the controller that authenticates it.
pub fn account_hint(token: &str) -> Result<String> {
    let claims = claims(token)?;
    let issuer = claims["iss"].as_str().ok_or(ErrorKind::InvalidInput)?;
    let subject = claims["sub"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(ErrorKind::InvalidInput)?;
    if !https(issuer) || issuer.contains('?') {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(account_id(issuer, subject))
}

fn audience_matches(claim: &Value, audience: &str) -> bool {
    claim.as_str() == Some(audience)
        || claim.as_array().is_some_and(|values| {
            values.iter().any(|value| value.as_str() == Some(audience))
        })
}

async fn get(url: &str) -> Result<Vec<u8>> {
    let response = wasm_direct_tls::request(Request {
        method: "GET",
        url,
        headers: &[],
        body: &[],
    })
    .await?;
    if response.status != 200 {
        return Err(ErrorKind::NotFound.into());
    }
    Ok(response.body)
}

// A round trip that meets its halt first answers TimedOut.
async fn halting(url: &str, halt: &impl Halt) -> Result<Vec<u8>> {
    let response = Request {
        method: "GET",
        url,
        headers: &[],
        body: &[],
    }
    .halting(halt)
    .await?
    .ok_or(ErrorKind::TimedOut)?;
    if response.status != 200 {
        return Err(ErrorKind::NotFound.into());
    }
    Ok(response.body)
}

// 교시: "타인과의 공유를 위해서는 반드시 익명링크를 공유하도록 구현한다."
pub async fn share(
    origin: &str,
    destination: &str,
    provider: &Provider,
    ttl_seconds: Option<u64>,
) -> Result<Value> {
    provider.check()?;
    if !crate::config::https_origin(origin) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let url = format!("{origin}{}", consts::LINKS);
    // 교시: "TTL 은 발급자가 옵션값으로 매번 지정하는 소프트리밋과
    // 배포 시의 환경변수로 강제하는 하드리밋으로 구분한다."
    // 교시: "익명링크: 다른 URL 로 리디렉션."
    let mut link = json!({
        "destination":destination,"kind":consts::OIDC,"payload":provider,
    });
    if let Some(ttl_seconds) = ttl_seconds {
        link["ttlSeconds"] = ttl_seconds.into();
    }
    let body = serde_json::to_vec(&link)?;
    let response = wasm_direct_tls::request(Request {
        method: "POST",
        url: &url,
        headers: &[("Content-Type", "application/json")],
        body: &body,
    })
    .await?;
    if !matches!(response.status, 200 | 201) {
        return Err(ErrorKind::ConnectionAborted.into());
    }
    Ok(serde_json::from_slice(&response.body)?)
}

pub async fn invitation(origin: &str, key: &str) -> Result<Invitation> {
    if !crate::config::https_origin(origin)
        || key.is_empty()
        || key.len() > consts::KEY_BYTES
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let url = format!("{origin}{}/{key}", consts::LINKS);
    let invitation: Invitation = serde_json::from_slice(&get(&url).await?)?;
    let now = builtins::clock::wall_clock_now().await?.as_second();
    if invitation.kind != consts::OIDC || invitation.expires_at <= now {
        return Err(ErrorKind::PermissionDenied.into());
    }
    invitation.payload.check()?;
    Ok(invitation)
}

// 교시: "사용자가 로그인에 성공하면, 기존과 같이 동작한다."
pub async fn exchange(
    provider: &Provider,
    console: &str,
    input: &Value,
) -> Result<Value> {
    let metadata = provider.discover().await?;
    let code = input["code"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(ErrorKind::InvalidInput)?;
    let verifier = input["code_verifier"]
        .as_str()
        .filter(|value| {
            (consts::MIN_VERIFIER..=consts::MAX_VERIFIER).contains(&value.len())
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
                })
        })
        .ok_or(ErrorKind::InvalidInput)?;
    let nonce = input["nonce"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(ErrorKind::InvalidInput)?;
    if !crate::config::https_origin(console) || code.len() > consts::TOKEN_BYTES
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let body = format!(
        "grant_type=authorization_code&client_id={}&code={}&code_verifier={}&redirect_uri={}",
        auth::form_encode(&provider.client_id),
        auth::form_encode(code),
        auth::form_encode(verifier),
        auth::form_encode(&format!("{console}/auth/callback")),
    );
    let response =
        auth::post_form(&metadata.token_endpoint, body.as_bytes()).await?;
    if response.status != 200 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let mut tokens: Value = serde_json::from_slice(&response.body)?;
    let keys =
        serde_json::from_slice::<Keys>(&get(&metadata.jwks_uri).await?)?.keys;
    let now = builtins::clock::wall_clock_now().await?.as_second();
    let access = tokens["access_token"]
        .as_str()
        .ok_or(ErrorKind::InvalidData)?;
    let user = provider.authenticate(access, &keys, now)?;
    let identity = tokens["id_token"].as_str().ok_or(ErrorKind::InvalidData)?;
    identity_claims(provider, identity, access, &keys, now, Some(nonce))?;
    tokens["user"] = serde_json::to_value(user)?;
    tokens["provider"] = serde_json::to_value(provider)?;
    Ok(tokens)
}

fn identity_claims(
    provider: &Provider,
    token: &str,
    access: &str,
    keys: &[auth::Key],
    now: i64,
    nonce: Option<&str>,
) -> Result<()> {
    let identity = auth::signed_claims(token, keys)?;
    let access = claims(access)?;
    if identity["iss"].as_str() != Some(provider.issuer.as_str())
        || !audience_matches(&identity["aud"], &provider.client_id)
        || identity["azp"]
            .as_str()
            .is_some_and(|value| value != provider.client_id)
        || nonce.is_some_and(|nonce| identity["nonce"].as_str() != Some(nonce))
        || identity["aud"].as_array().is_some_and(|audiences| {
            audiences.len() > 1
                && identity["azp"].as_str() != Some(&provider.client_id)
        })
        || identity["sub"] != access["sub"]
        || identity["exp"].as_i64().is_none_or(|value| value <= now)
        || identity["iat"]
            .as_i64()
            .is_none_or(|value| value > now + consts::CLOCK_SKEW)
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

// 교시: "사용자가 로그인에 성공하면, 기존과 같이 동작한다."
// A linked account refreshes its credentials independently of its invitation
// TTL.
pub async fn refresh(provider: &Provider, input: &Value) -> Result<Value> {
    let refresh = input["refresh_token"]
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= consts::TOKEN_BYTES)
        .ok_or(ErrorKind::InvalidInput)?;
    let subject = input["subject"].as_str().ok_or(ErrorKind::InvalidInput)?;
    if identity::native(subject).is_none() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let metadata = provider.discover().await?;
    let body = format!(
        "grant_type=refresh_token&client_id={}&refresh_token={}",
        auth::form_encode(&provider.client_id),
        auth::form_encode(refresh)
    );
    let response =
        auth::post_form(&metadata.token_endpoint, body.as_bytes()).await?;
    if response.status != 200 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let mut tokens: Value = serde_json::from_slice(&response.body)?;
    let keys =
        serde_json::from_slice::<Keys>(&get(&metadata.jwks_uri).await?)?.keys;
    let now = builtins::clock::wall_clock_now().await?.as_second();
    let access = tokens["access_token"]
        .as_str()
        .ok_or(ErrorKind::InvalidData)?;
    let user = provider.authenticate(access, &keys, now)?;
    if user.sub != subject {
        return Err(ErrorKind::PermissionDenied.into());
    }
    // OpenID Connect Core 12.2: a refresh-grant ID Token keeps the original
    // issuer, subject and audience. The nonce comparison runs when the caller
    // holds the original nonce; the controller's own refresh holds none.
    if let Some(identity) = tokens["id_token"].as_str() {
        identity_claims(
            provider,
            identity,
            access,
            &keys,
            now,
            input["nonce"].as_str(),
        )?;
    }
    if tokens.get("refresh_token").is_none() {
        tokens["refresh_token"] = refresh.into();
    }
    tokens["user"] = serde_json::to_value(user)?;
    tokens["provider"] = serde_json::to_value(provider)?;
    Ok(tokens)
}
