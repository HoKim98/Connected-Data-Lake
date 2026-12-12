//! The single settings file of the controller.

mod consts;

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::net::{Ipv4Addr, SocketAddrV4};

use serde::{Deserialize, Serialize};
use wasm_direct_console::{
    controller_info::ControllerInfo, provider::Provider, user::User,
};
use wasm_direct_core::{
    error::bail,
    fs::{File, FileOptions},
    path::Path,
    primitive::U64Primitive,
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
};

use self::consts::{LIMIT, LOG_FILES};

// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에
// 없어야 한다. JSON 설정 파일은 4KiB 를 초과할 수 없다." and "최대 로그 파일
// 수인 5개 등 일체 설정값은 JSON 단일 파일에서 수정가능하고, 다음 컨트롤러
// 시작 시 반영된다."
/// The settings of the controller in the camel case JSON form of its single
/// settings file of at most 4 KiB; a value the file leaves out takes its
/// default.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이
    // 정보는 로컬 컨트롤러에 있다."
    /// The account the controller stands registered to, the account of the
    /// last sign-in on the console; the file leaves it out until the first
    /// sign-in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<User>,
    // 교시: "대시보드어디갔냐고" and "여기서 대시보드는 콘솔의 것과 그대로
    // 연동"
    /// The dashboards of the console, the state its last edit left; the file
    /// leaves them out until the first edit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dashboards: Option<Dashboards>,
    // 교시: "로컬 컨트롤러가 없으면 설치하라는 안내를 하게 하라. 브라우저에선
    // 레이아웃으로, CLI 에선 status code 와 메세지로."
    /// The go.mobilex.kr link of the direct invitation link of the mint, made
    /// at an ask for that link and kept while the link service answers it;
    /// the file leaves it out until then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub go: Option<String>,
    // 교시: "Dev 가 사용자설정 탭에 들어가면 계정 연동 정보를 확인할 수 있다.
    // 물론 Dev 도 누군가의 Ops 일 수 있다. 두 관계는 다대다 관계이자
    // 독립이다."
    /// The other accounts the controller stands registered to, each the
    /// account of an earlier sign-in or invitation under another issuer or
    /// subject with its key, the oldest first; the file leaves them out until
    /// a second account.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<User>,
    /// The log files that stand at once, the log of the running controller
    /// among them.
    pub log_files: usize,
    // 교시: "아예 계정에 직접 초대받는 구현도 추가하라. 즉, 초대 링크를 받으면
    // 그 즉시 로컬 컨트롤러가 해당 계정에 등록되도록 한다."
    /// The unguessable part of the direct invitation links of the account,
    /// 32 random bytes in lowercase hex that the controller mints at the
    /// first ask for its link; the file leaves it out until then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mint: Option<String>,
    // 교시: "(1) 로컬 컨트롤러를 보유한 Ops 는 콘솔에서 사용자설정 탭에서
    // 써드파티 계정 관리 시스템을 등록한다."
    /// The third-party account management systems the operator registers in
    /// the user settings tab, each an OpenID Connect provider; the file
    /// leaves them out until the first registration.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<Provider>,
    // 교시: "토폴로지는 무슨 새로고침할 때마다 결과가 다르네?"
    /// The other controllers of the account the workspace owner saw, so a
    /// controller of the account that is off when this one starts stands in
    /// the workspace as stopped in place of leaving it (624: DataPond-ARM
    /// left the topology after every controller of the account restarted
    /// while it was off); the file leaves it out until the first document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roster: Option<Roster>,
    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    /// The options of the network of the account the operator chose on the
    /// console; the file leaves them out until the first choice, and the
    /// VPN owner takes its defaults until then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn: Option<VpnOptions>,
}

/// The other controllers of an account the workspace owner saw.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Roster {
    /// The account: its issuer and its subject, `issuer#subject`.
    pub owner: String,
    /// Each other controller: its identity and the millisecond it last
    /// reported.
    pub members: Vec<Member>,
}

/// A controller of the roster.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    /// The identity of the controller and of its machine.
    pub info: ControllerInfo,
    /// The millisecond the controller last reported.
    pub last_seen: i64,
}

// 교시: "대시보드어디갔냐고"
/// The dashboards of the console: the revision of its last edit, the default
/// page, the pages of the left menu in order and every page.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Dashboards {
    revision: u64,
    default: String,
    menu: Vec<String>,
    pages: Vec<Page>,
}

/// A page of the dashboards: its address, its name and its widgets.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    id: String,
    name: String,
    widgets: Vec<Widget>,
}

/// A widget of a page of the dashboards: its address, its kind, its title
/// and its place on the grid.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Widget {
    id: String,
    kind: String,
    title: String,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
}

// 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
/// The options of the network of the account: the seconds between the
/// keepalives of each pair, zero for none, the MTU of its interface in bytes
/// and the addresses of the peers whose pairs take an extra preshared key.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnOptions {
    /// The seconds between the keepalives of each pair, zero for none.
    pub keepalive: u16,
    /// The MTU of the interface in bytes.
    pub mtu: u32,
    /// The addresses of the peers whose pairs take an extra preshared key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preshared: Vec<Ipv4Addr>,
    /// Destination VPN addresses mapped to their explicitly selected next
    /// hops.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub via: BTreeMap<Ipv4Addr, Ipv4Addr>,
    /// The STUN server that reports the VPN socket's server-reflexive IPv4
    /// address and port in a Binding success response. The controller
    /// advertises the mapping as a candidate during rendezvous. After a
    /// direct datagram authenticates, the controller can adopt its observed
    /// source as the peer endpoint, following the peer-reflexive principle
    /// in [ICE, RFC 8445 §7.3.1.3](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.3.1.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stun: Option<SocketAddrV4>,
}

impl Default for Settings {
    #[inline]
    fn default() -> Self {
        Self {
            account: None,
            dashboards: None,
            go: None,
            links: Vec::new(),
            log_files: LOG_FILES,
            mint: None,
            providers: Vec::new(),
            roster: None,
            vpn: None,
        }
    }
}

impl Settings {
    /// Opens the settings file `path` through one eDMA open with statx and
    /// creates it when absent: an empty file takes the default settings in
    /// JSON and answers them, and a file with settings answers them, read up
    /// to 4 KiB through one eDMA read.
    pub async fn load(path: &Path) -> Result<Self> {
        let options = FileOptions::default().create().read_write();
        let file = File::open(path, options).await?;
        let result = match file.metadata.size {
            0 => Self::create(&file).await,
            _ => Self::read(&file).await,
        };
        file.close().await?;
        result
    }

    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이
    // 정보는 로컬 컨트롤러에 있다." and "JSON 설정 파일은 4KiB 를 초과할 수
    // 없다."
    /// Writes the settings into the settings file `path` in JSON through one
    /// eDMA open that empties the file and one eDMA write; settings beyond
    /// 4 KiB leave the file as it stands and answer `FileTooLarge`; the
    /// roster yields first, its member seen longest ago leaving first, so
    /// the roster never holds back the save of another setting.
    pub async fn save(&self, path: &Path) -> Result<()> {
        let mut bytes = self.to_json_bytes().await?;
        if bytes.len() > LIMIT && self.roster.is_some() {
            let mut trimmed = self.clone();
            while bytes.len() > LIMIT
                && let Some(roster) = &mut trimmed.roster
            {
                let oldest = roster
                    .members
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, member)| member.last_seen)
                    .map(|(at, _)| at);
                match oldest {
                    Some(at) => drop(roster.members.remove(at)),
                    None => trimmed.roster = None,
                }
                bytes = trimmed.to_json_bytes().await?;
            }
        }
        if bytes.len() > LIMIT {
            bail!(FileTooLarge, "settings of {} bytes", bytes.len());
        }
        let options = FileOptions::default().create().truncate().write_only();
        let file = File::open(path, options).await?;
        let result = file.write_all(bytes).await;
        file.close().await?;
        result.map(drop)
    }

    /// Writes the default settings into the empty settings file `file`.
    async fn create(file: &File) -> Result<Self> {
        let settings = Self::default();
        file.write_all(settings.to_json_bytes().await?).await?;
        Ok(settings)
    }

    /// Reads the settings of the settings file `file`, up to 4 KiB.
    async fn read(file: &File) -> Result<Self> {
        let mut bytes = Vec::new();
        let count = file.metadata.size.min(LIMIT.to_u64());
        let offset = 0;
        file.read_buf(&mut bytes, offset, count).await?;
        bytes.parse_json_bytes().await
    }
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        default::TryDefault,
        error::ErrorKind,
        fs::{self, File, FileOptions},
        path::{Path, PathBuf},
        serde::BytesDeserialize,
    };

    use alloc::{format, string::String, vec::Vec};

    use super::{
        Member, Roster, Settings,
        consts::{LIMIT, LOG_FILES},
    };

    /// Leaves `bytes` as the settings file `path`, the way a user edit does.
    async fn edit(path: &Path, bytes: &[u8]) {
        let options = FileOptions::default().create().truncate().write_only();
        let file = File::open(path, options).await.unwrap();
        file.write_all(bytes).await.unwrap();
        file.close().await.unwrap();
    }

    /// The first start creates the settings file with the default settings,
    /// each later start reads the file as the user left it, up to 4 KiB, and
    /// a file out of form ends the start with the kind of its fault; the
    /// account of a sign-in saves beside the other settings and loads back,
    /// settings beyond 4 KiB leave the file as it stands, and a save into an
    /// absent directory answers its kind.
    #[test]
    fn settings_of_starts() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        // The working directory of the case: the crate under cargo, the home
        // directory of the user in a virtual machine.
        let path = PathBuf::try_from(".settings.json").unwrap();
        let absent = PathBuf::try_from(".absent/settings.json").unwrap();
        runtime.block_on(async {
            let settings = Settings::load(&path).await.unwrap();
            assert_eq!(settings.log_files, LOG_FILES);
            assert_eq!(fs::read(&path).await.unwrap(), br#"{"logFiles":5}"#);
            let settings = Settings::load(&path).await.unwrap();
            assert_eq!(settings.log_files, LOG_FILES);

            let mut full = br#"{"logFiles":3"#.to_vec();
            full.resize(LIMIT - 1, b' ');
            full.push(b'}');
            let mut over = full.clone();
            over.insert(1, b' ');
            let forms: [(&[u8], usize); 4] = [
                (br#"{"logFiles":3}"#, 3),
                (b"{}", LOG_FILES),
                (br#"{"logFiles":3,"theme":"dark"}"#, 3),
                (&full, 3),
            ];
            for (bytes, log_files) in forms {
                edit(&path, bytes).await;
                let settings = Settings::load(&path).await.unwrap();
                assert_eq!(settings.log_files, log_files);
            }

            let faults: [(&[u8], ErrorKind); 4] = [
                (&over, ErrorKind::UnexpectedEof),
                (br#"{"logFiles":-1}"#, ErrorKind::InvalidData),
                (br#"{"logFiles":"5"}"#, ErrorKind::InvalidData),
                (b"logFiles=5", ErrorKind::InvalidData),
            ];
            for (bytes, kind) in faults {
                edit(&path, bytes).await;
                let fault = Settings::load(&path).await.unwrap_err();
                assert_eq!(*fault.kind(), kind);
            }
            let fault = Settings::load(&absent).await.unwrap_err();
            assert_eq!(*fault.kind(), ErrorKind::NotFound);

            edit(&path, br#"{"logFiles":3}"#).await;
            let mut settings = Settings::load(&path).await.unwrap();
            assert!(settings.account.is_none());
            let claims = concat!(
                r#"{"iss":"https://keycloak.example.com/realms/test","#,
                r#""name":"Ho Kim","sub":"a"}"#,
            );
            let claims = claims.as_bytes().parse_json_bytes().await;
            settings.account = Some(claims.unwrap());
            settings.save(&path).await.unwrap();
            let saved = concat!(
                r#"{"account":{"email":null,"#,
                r#""issuer":"https://keycloak.example.com/realms/test","#,
                r#""name":"Ho Kim","sub":"a","username":null},"logFiles":3}"#,
            );
            assert_eq!(fs::read(&path).await.unwrap(), saved.as_bytes());
            let settings = Settings::load(&path).await.unwrap();
            let account = settings.account.as_ref().unwrap();
            let name = account.name.as_deref();
            assert_eq!((account.sub.as_str(), name), ("a", Some("Ho Kim")));
            assert_eq!(settings.log_files, 3);
            let mut over = settings;
            over.account.as_mut().unwrap().name = Some("a".repeat(LIMIT));
            let fault = over.save(&path).await.unwrap_err();
            assert_eq!(*fault.kind(), ErrorKind::FileTooLarge);
            assert_eq!(fs::read(&path).await.unwrap(), saved.as_bytes());
            over.account = None;
            let fault = over.save(&absent).await.unwrap_err();
            assert_eq!(*fault.kind(), ErrorKind::NotFound);
            builtins::fs::unlink(&path).await.unwrap();
        })
    }

    /// The roster saves and loads back beside the other settings, and a
    /// roster past 4 KiB leaves its members seen longest ago, so the save of
    /// the settings stands within 4 KiB with the newest members.
    #[test]
    fn roster_yields_to_the_limit() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let path = PathBuf::try_from(".roster-settings.json").unwrap();
        runtime.block_on(async {
            let mut settings = Settings::load(&path).await.unwrap();
            let mut members = Vec::new();
            for at in 0..40_i64 {
                let info = format!(
                    r#"{{"arch":"aarch64","id":"{at:036}","machine":"{at:036}","name":"DataPond-ARM-{at}","platform":"windows"}}"#
                );
                let info = info.as_bytes().parse_json_bytes().await.unwrap();
                members.push(Member { info, last_seen: at });
            }
            let owner = String::from("issuer#subject");
            settings.roster = Some(Roster { owner, members });
            settings.save(&path).await.unwrap();
            let bytes = fs::read(&path).await.unwrap();
            assert!(bytes.len() <= LIMIT);
            let loaded = Settings::load(&path).await.unwrap();
            let roster = loaded.roster.unwrap();
            assert!(!roster.members.is_empty());
            assert!(roster.members.len() < 40);
            let kept = 40 - roster.members.len();
            let kept = i64::try_from(kept).unwrap();
            assert!(roster.members.iter().all(|member| member.last_seen >= kept));
            assert!(roster.members.iter().any(|member| member.last_seen == 39));
            assert_eq!(roster.members[0].info.name, format!("DataPond-ARM-{kept}"));
            builtins::fs::unlink(&path).await.unwrap();
        })
    }
}
