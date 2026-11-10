//! Keycloak RS256 access-token verification over HTTPS and the core eDMA.
use crate::{Config, User};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_tls::Request;
pub use crate::consts::RELAY_HEADER;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Key {
    pub kid: String,
    pub kty: String,
    pub n: String,
    pub e: String,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default, rename = "use")]
    pub usage: Option<String>,
}

#[derive(Deserialize)]
struct Keys {
    keys: Vec<Key>,
}

static KEY_CACHE: spin::RwLock<Option<(String, i64, Vec<Key>)>> =
    spin::RwLock::new(None);

static USER_CACHE: spin::RwLock<Vec<(String, String, i64, i64, User)>> =
    spin::RwLock::new(Vec::new());

pub async fn keys(config: &Config) -> Result<Vec<Key>> {
    let url = format!("{}/protocol/openid-connect/certs", config.issuer);
    let response = wasm_direct_tls::request(Request {
        method: "GET",
        url: &url,
        headers: &[],
        body: &[],
    })
    .await?;
    if response.status != 200 {
        bail!(
            PermissionDenied,
            "identity provider rejected signing-key request"
        );
    }
    Ok(serde_json::from_slice::<Keys>(&response.body)?.keys)
}

/// Verify before selecting a tenant or permitting an operation on a local node.
pub fn verify(
    config: &Config,
    token: &str,
    keys: &[Key],
    now: i64,
) -> Result<User> {
    let claims = signed_claims(token, keys)?;
    let sub = claims["sub"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 1024)
        .ok_or(ErrorKind::PermissionDenied)?;
    let audience = claims["aud"].as_str() == Some(config.client_id.as_str())
        || claims["aud"].as_array().is_some_and(|a| {
            a.iter()
                .any(|v| v.as_str() == Some(config.client_id.as_str()))
        })
        || claims["azp"].as_str() == Some(config.client_id.as_str());
    if claims["iss"].as_str() != Some(&config.issuer)
        || !audience
        || claims["exp"].as_i64().is_none_or(|expiry| expiry <= now)
        || claims["nbf"].as_i64().is_some_and(|start| start > now + 30)
        || claims["typ"].as_str().is_some_and(|kind| kind != "Bearer")
    {
        bail!(
            PermissionDenied,
            "access token issuer, client or validity differs"
        );
    }
    let text = |key: &str| claims[key].as_str().unwrap_or_default().to_string();
    Ok(User {
        sub: sub.to_string(),
        username: text("preferred_username"),
        name: text("name"),
        email: text("email"),
    })
}

// 교시: "지금은 OpenID Connect (혹은 Keycloak) 만을 구현한다."
// Access tokens and ID tokens share signature processing and retain their
// distinct issuer, audience, expiry and nonce checks at their call sites.
pub fn signed_claims(token: &str, keys: &[Key]) -> Result<Value> {
    if token.len() > 16_384 {
        bail!(PermissionDenied, "access token exceeds capacity");
    }
    let parts: Vec<_> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let decode = |part: &str| -> Result<Vec<u8>> {
        URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|_| ErrorKind::PermissionDenied.into())
    };
    let header: Value = serde_json::from_slice(&decode(parts[0])?)?;
    let claims: Value = serde_json::from_slice(&decode(parts[1])?)?;
    if header["alg"] != "RS256" {
        bail!(PermissionDenied, "access token requires RS256");
    }
    let key = keys
        .iter()
        .find(|key| {
            header["kid"].as_str() == Some(&key.kid)
                && key.kty == "RSA"
                && key.alg.as_deref().is_none_or(|alg| alg == "RS256")
                && key.usage.as_deref().is_none_or(|usage| usage == "sig")
        })
        .ok_or(ErrorKind::PermissionDenied)?;
    let modulus = decode(&key.n)?;
    let exponent = decode(&key.e)?;
    let signature = decode(parts[2])?;
    let message = format!("{}.{}", parts[0], parts[1]);
    cfg_select! {
        target_abi = "polyasm" => {
            use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
            use sha2::Digest;
            if !(256..=1024).contains(&modulus.len()) {
                return Err(ErrorKind::PermissionDenied.into());
            }
            let public = RsaPublicKey::new_with_max_size(
                BigUint::from_bytes_be(&modulus),
                BigUint::from_bytes_be(&exponent),
                8192,
            )
            .map_err(|_| ErrorKind::PermissionDenied)?;
            public
                .verify(
                    Pkcs1v15Sign::new::<sha2::Sha256>(),
                    &sha2::Sha256::digest(message.as_bytes()),
                    &signature,
                )
                .map_err(|_| ErrorKind::PermissionDenied)?;
        }
        _ => {
            ring::signature::RsaPublicKeyComponents {
                n: &modulus,
                e: &exponent,
            }
            .verify(
                &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                message.as_bytes(),
                &signature,
            )
            .map_err(|_| ErrorKind::PermissionDenied)?;
        }
    }
    Ok(claims)
}

pub async fn authenticate(config: &Config, token: &str) -> Result<User> {
    let now = builtins::clock::wall_clock_now().await?.as_second();
    if token.len() > 16_384 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let digest = crate::control::digest(token.as_bytes());
    let scope = format!("{}#{}", config.issuer, config.client_id);
    if let Some((_, _, _, _, user)) =
        USER_CACHE
            .read()
            .iter()
            .find(|(issuer, key, validated, expires, _)| {
                issuer == &scope
                    && key == &digest
                    && now >= *validated
                    && *expires > now
            })
    {
        return Ok(user.clone());
    }
    let cached = KEY_CACHE
        .read()
        .as_ref()
        .filter(|(issuer, fetched, _)| {
            issuer == &config.issuer && now >= *fetched && now - *fetched < 300
        })
        .map(|(_, _, keys)| keys.clone());
    let header = token
        .split('.')
        .next()
        .and_then(|header| URL_SAFE_NO_PAD.decode(header).ok())
        .and_then(|header| serde_json::from_slice::<Value>(&header).ok());
    let supplied = config.jwks.iter().any(|key| {
        header
            .as_ref()
            .is_some_and(|header| header["kid"].as_str() == Some(&key.kid))
    });
    let cached = cached.filter(|keys| {
        keys.iter().any(|key| {
            header
                .as_ref()
                .is_some_and(|header| header["kid"].as_str() == Some(&key.kid))
        })
    });
    let keys = match cached {
        Some(keys) => keys,
        None if supplied => config.jwks.clone(),
        None => {
            let keys = keys(config).await?;
            *KEY_CACHE.write() =
                Some((config.issuer.clone(), now, keys.clone()));
            keys
        }
    };
    let user = verify(config, token, &keys, now)?;
    let expires = token
        .split('.')
        .nth(1)
        .and_then(|claims| URL_SAFE_NO_PAD.decode(claims).ok())
        .and_then(|claims| serde_json::from_slice::<Value>(&claims).ok())
        .and_then(|claims| claims["exp"].as_i64())
        .ok_or(ErrorKind::PermissionDenied)?;
    let mut cache = USER_CACHE.write();
    cache.retain(|(_, _, _, expires, _)| *expires > now);
    if cache.len() >= 64 {
        cache.remove(0);
    }
    cache.push((scope, digest, now, expires.min(now + 30), user.clone()));
    Ok(user)
}

pub async fn post_form(
    url: &str,
    body: &[u8],
) -> Result<wasm_direct_tls::Response> {
    wasm_direct_tls::request(Request {
        method: "POST",
        url,
        headers: &[("Content-Type", "application/x-www-form-urlencoded")],
        body,
    })
    .await
}

pub fn bearer(header: Option<&str>) -> Result<&str> {
    header
        .and_then(|header| header.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
        .ok_or_else(|| ErrorKind::PermissionDenied.into())
}

pub fn form_encode(value: &str) -> String {
    use core::fmt::Write;
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}
