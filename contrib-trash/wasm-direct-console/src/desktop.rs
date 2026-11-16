//! Desktop session negotiation shared by the Host and the PolyASM Guest.
use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Monitor {
    pub id: String,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Encoder {
    pub name: String,
    pub codec: String,
    pub gpu: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Capabilities {
    pub monitors: Vec<Monitor>,
    pub encoders: Vec<Encoder>,
    pub audio_sources: Vec<String>,
    pub permission: Option<String>,
    #[serde(default)]
    pub relative_pointer: bool,
    #[serde(default)]
    pub web_rtc: bool,
    #[serde(default)]
    pub clipboard_files: bool,
    // 교시: "모든 클릭 행위가 0.1초 안에 반응해야 한다고 했을텐데?"
    // The desktop owner holds the installed plugin list beside its encoders,
    // so each capture starts straight from the catalog.
    #[serde(skip)]
    pub plugins: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Options {
    pub monitor: String,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    pub codec: String,
    pub encoder: String,
    pub audio: bool,
    pub audio_source: String,
    pub input: bool,

    pub transport: String,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            monitor: "all".into(),
            width: 1920,
            height: 1080,
            fps: 60,
            bitrate_kbps: 12000,
            codec: "h264".into(),
            encoder: "auto".into(),
            audio: true,
            audio_source: String::new(),
            input: true,
            transport: "websocket".into(),
        }
    }
}
impl Options {
    pub fn validate(&self) -> Result<()> {
        if self.monitor.len() > 128
            || !(160..=8192).contains(&self.width)
            || !(120..=8192).contains(&self.height)
            || self.width % 2 != 0
            || self.height % 2 != 0
            || !(1..=120).contains(&self.fps)
            || !(256..=100000).contains(&self.bitrate_kbps)
            || !matches!(self.codec.as_str(), "h264" | "vp9" | "av1")
            || !matches!(self.transport.as_str(), "websocket" | "webrtc")
            || self.encoder.len() > 64
            || self.audio_source.len() > 256
            || [
                self.monitor.as_str(),
                self.encoder.as_str(),
                self.audio_source.as_str(),
            ]
            .iter()
            .any(|s| s.contains(['\0', '\n', '\r']))
        {
            bail!(InvalidInput, "invalid desktop stream settings");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct IceServer {
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub credential: String,
}

impl IceServer {
    pub fn validate(&self) -> Result<()> {
        if self.urls.is_empty() || self.urls.len() > 8 {
            bail!(InvalidInput, "an ICE server requires one to eight URLs");
        }
        for url in &self.urls {
            let target = url
                .strip_prefix("stun:")
                .or_else(|| url.strip_prefix("turn:"))
                .or_else(|| url.strip_prefix("turns:"));
            if target.is_none_or(|host| host.is_empty())
                || url.len() > 2048
                || url
                    .bytes()
                    .any(|b| b <= 32 || b == 127 || b"\"'\\<>@/#".contains(&b))
            {
                bail!(InvalidInput, "invalid ICE server URL");
            }
        }
        if self.username.len() > 1024 || self.credential.len() > 1024 {
            bail!(InvalidInput, "ICE credentials exceed their bound");
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Start {
    pub session: String,
    pub secret: String,
    pub relay: String,
    pub expires: i64,
    pub options: Options,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ice_servers: Vec<IceServer>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Input {
    Pointer {
        #[serde(deserialize_with = "coordinate")]
        x: f64,
        #[serde(deserialize_with = "coordinate")]
        y: f64,
    },
    RelativePointer {
        x: i32,
        y: i32,
    },
    Button {
        button: u8,
        down: bool,
    },
    Key {
        code: String,
        down: bool,
    },
    Text {
        text: String,
    },
    Scroll {
        x: i32,
        y: i32,
    },
    Release,
    ClipboardGet,
    ClipboardSet {
        text: String,
    },
    Rtc {
        message: serde_json::Value,
    },
    Ping {
        time: u64,
    },
    // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
    // A viewer reports the time of each video access unit it decoded.
    Seen {
        time: u64,
    },
    Stop,
}

fn coordinate<'de, D>(deserializer: D) -> core::result::Result<f64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // An internally tagged enum buffers its fields. Preserve JSON's number
    // representation across that buffer when arbitrary precision is enabled.
    serde_json::Number::deserialize(deserializer)?
        .as_f64()
        .filter(|value| value.is_finite())
        .ok_or_else(|| serde::de::Error::custom("expected a finite coordinate"))
}

pub const VIDEO: u8 = 1;
pub const AUDIO: u8 = 2;
pub const HEADER: usize = 10;
pub const MAX_FRAME: usize = 8 << 20;
pub fn packet(
    kind: u8,
    key: bool,
    timestamp: u64,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if payload.len() > MAX_FRAME - HEADER || !matches!(kind, VIDEO | AUDIO) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut packet = Vec::with_capacity(HEADER + payload.len());
    packet.push(kind);
    packet.push(u8::from(key));
    packet.extend_from_slice(&timestamp.to_le_bytes());
    packet.extend_from_slice(payload);
    Ok(packet)
}
