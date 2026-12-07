//! The WinGet REST source of a release deployment, answered from the WinGet
//! manifest row of its release store.

mod consts;

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use wasm_direct_core::{
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
};
use wasm_direct_fs::filesystem::Filesystem;
use wasm_direct_http::{HttpHandle, HttpResponse};

use self::consts::{
    CASE_INSENSITIVE, CONTENT_TYPE, EXACT, IDENTIFIER, INFORMATION, JSON,
    MANIFESTS, SEARCH, WINGET,
};

/// The answer of an endpoint: its data under `Data`.
#[derive(Serialize)]
struct Answer<T> {
    #[serde(rename = "Data")]
    data: T,
}

/// A match field of a search and the keyword it takes.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Field {
    package_match_field: String,
    request_match: Match,
}

/// A keyword and the way it meets a value.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Match {
    key_word: String,
    match_type: String,
}

impl Match {
    /// Answers whether the keyword meets one of `values`: `Exact` byte for
    /// byte, `CaseInsensitive` equal in any case, every other type inside
    /// the value in any case.
    fn within<'a>(&self, mut values: impl Iterator<Item = &'a String>) -> bool {
        match self.match_type.as_str() {
            EXACT => values.any(|value| *value == self.key_word),
            CASE_INSENSITIVE => {
                values.any(|value| value.eq_ignore_ascii_case(&self.key_word))
            }
            _ => {
                let word = self.key_word.to_ascii_lowercase();
                values.any(|value| value.to_ascii_lowercase().contains(&word))
            }
        }
    }
}

/// The WinGet manifest row of the release store: the match fields of the
/// package and the data of each endpoint.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row<'a> {
    #[serde(borrow)]
    fields: &'a RawValue,
    #[serde(borrow)]
    information: &'a RawValue,
    #[serde(borrow)]
    manifest: &'a RawValue,
    #[serde(borrow)]
    search: &'a RawValue,
}

/// The request of a search: the keyword over every field, the match fields
/// of which one meets, and the match fields of which every one meets.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Search {
    #[serde(default)]
    filters: Vec<Field>,
    #[serde(default)]
    inclusions: Vec<Field>,
    query: Option<Match>,
}

impl Search {
    /// Answers whether the package of `fields` meets the search.
    fn finds(&self, fields: &BTreeMap<String, Vec<String>>) -> bool {
        let field = |field: &Field| {
            let values = fields.get(&field.package_match_field);
            values
                .is_some_and(|values| field.request_match.within(values.iter()))
        };
        let query = self.query.as_ref();
        query.is_none_or(|query| query.within(fields.values().flatten()))
            && (self.inclusions.is_empty() || self.inclusions.iter().any(field))
            && self.filters.iter().all(field)
    }
}

// 교시: "Windows 설치의 경우, Winget 으로 패키징하라."
// "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며, 이 파일들은
// 당연하겠지만 별도의 컨테이너 이미지 volume mount 로 제공한다."
/// The WinGet REST source of a release store: `/winget/information`,
/// `/winget/manifestSearch` and `/winget/packageManifests/<identifier>`
/// answer the data of the WinGet manifest row of the store.
pub struct Winget {
    releases: String,
    row: String,
}

impl Winget {
    /// Serves the source of the WinGet manifest row `row` of the release
    /// store at the directory `releases`.
    pub const fn new(releases: String, row: String) -> Self {
        Self { releases, row }
    }

    /// Answers `handle` from the row, read in one eDMA read through
    /// `Filesystem::read` of wasm-direct-fs: the information, the package of
    /// a search it meets, the manifest of its identifier, each as JSON under
    /// `Data`. A search the package misses and a foreign identifier answer
    /// `204`; another path and a store without the row answer `404`.
    pub async fn send(&self, mut handle: HttpHandle) -> Result<HttpResponse> {
        let row = Filesystem::new(&self.releases).read(&self.row).await.ok();
        let path = handle.path().strip_prefix(WINGET).map(String::from);
        let (Some(row), Some(path)) = (row, path) else {
            return handle.not_found().await?.send().await;
        };
        let row: Row<'_> = row.parse_json_bytes().await?;
        let body = match path.as_str() {
            INFORMATION => Some(
                Answer {
                    data: row.information,
                }
                .to_json_bytes()
                .await?,
            ),
            SEARCH => {
                let search = handle.body().await?;
                let search: Search = search.parse_json_bytes().await?;
                let fields = row.fields.get().as_bytes().parse_json_bytes().await?;
                if search.finds(&fields) {
                    let answer = Answer { data: [row.search] };
                    Some(answer.to_json_bytes().await?)
                } else {
                    None
                }
            }
            path => match path.strip_prefix(MANIFESTS) {
                Some(id) => {
                    let fields: BTreeMap<String, Vec<String>> =
                        row.fields.get().as_bytes().parse_json_bytes().await?;
                    let ids = fields.get(IDENTIFIER);
                    if ids
                        .is_some_and(|ids| ids.iter().any(|known| known == id))
                    {
                        let answer = Answer { data: row.manifest };
                        Some(answer.to_json_bytes().await?)
                    } else {
                        None
                    }
                }
                None => return handle.not_found().await?.send().await,
            },
        };
        match body {
            Some(body) => {
                let mut response = handle.ok().await?;
                response.append_header(CONTENT_TYPE, JSON);
                response.body(body).await
            }
            None => handle.empty().await?.send().await,
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, vec::Vec};
    use core::net::SocketAddr;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, default::TryDefault,
        futures::future::join, path::PathBuf, result::Result,
    };
    use wasm_direct_fs::{
        deleter::Deleter, name::Name, row_path::RowPath, writer::Writer,
    };
    use wasm_direct_http::{
        HttpClient, HttpHandle, HttpResponse, HttpRoutePattern, HttpServer,
        StaticHttpRouter,
    };

    use super::Winget;

    /// The release store of the case.
    const RELEASES: &str = ".winget";

    /// The WinGet manifest row of the case.
    const ROW: &str = concat!(
        r#"{"_instruction":"","#,
        r#""Information":{"SourceIdentifier":"s"},"#,
        r#""Manifest":{"PackageIdentifier":"HoKim.DataPond","Versions":[]},"#,
        r#""Search":{"PackageIdentifier":"HoKim.DataPond"},"#,
        r#""Fields":{"PackageIdentifier":["HoKim.DataPond"],"#,
        r#""PackageName":["Data Pond"]}}"#,
    );

    /// The requests of the case: the method, the path and the body.
    const REQUESTS: [(bool, &str, &str); 7] = [
        (false, "/winget/information", ""),
        (
            true,
            "/winget/manifestSearch",
            concat!(
                r#"{"Filters":[{"PackageMatchField":"PackageIdentifier","#,
                r#""RequestMatch":{"KeyWord":"HoKim.DataPond","#,
                r#""MatchType":"Exact"}}]}"#,
            ),
        ),
        (
            true,
            "/winget/manifestSearch",
            r#"{"Query":{"KeyWord":"pond","MatchType":"Substring"}}"#,
        ),
        (
            true,
            "/winget/manifestSearch",
            r#"{"Query":{"KeyWord":"python","MatchType":"Substring"}}"#,
        ),
        (false, "/winget/packageManifests/HoKim.DataPond", ""),
        (false, "/winget/packageManifests/Other", ""),
        (false, "/winget/absent", ""),
    ];

    /// Answers each request with the source of the release store.
    async fn answer(handle: HttpHandle) -> Result<HttpResponse> {
        let releases = String::from(RELEASES);
        let row = String::from("downloads/winget.json");
        Winget::new(releases, row).send(handle).await
    }

    /// Sends each request of `REQUESTS` over one connection to `address`.
    async fn fetch(address: SocketAddr) -> Result<Vec<(u16, String)>> {
        let mut client = HttpClient::connect(address).await?;
        let mut answers = Vec::new();
        for (post, path, body) in REQUESTS {
            let request = if post {
                client.post(path).body(body.as_bytes()).await?
            } else {
                client.get(path).send().await?
            };
            let response = request.response().await?;
            let status = response.status();
            let body = response.body().await?;
            answers.push((status, String::from_utf8(body).unwrap()));
        }
        client.close().await?;
        Ok(answers)
    }

    #[test]
    fn sources_of_releases() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_315));
        runtime.block_on(async {
            let writer = Writer::new(RELEASES);
            let row = ROW.as_bytes();
            writer.write("downloads/winget.json", row).await.unwrap();
            let router = StaticHttpRouter::<()>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static("^/");
            server.register((), route, || Some(answer));
            let server = async move {
                server.handle().await?;
                server.close().await
            };
            let (server, answers) = join(server, fetch(address)).await;
            server.unwrap();
            let search = r#"{"Data":[{"PackageIdentifier":"HoKim.DataPond"}]}"#;
            let manifest = concat!(
                r#"{"Data":{"PackageIdentifier":"HoKim.DataPond","#,
                r#""Versions":[]}}"#,
            );
            let expected = [
                (200, String::from(r#"{"Data":{"SourceIdentifier":"s"}}"#)),
                (200, String::from(search)),
                (200, String::from(search)),
                (204, String::new()),
                (200, String::from(manifest)),
                (204, String::new()),
                (404, String::new()),
            ];
            assert_eq!(answers.unwrap(), expected);
            Deleter::new(RELEASES).delete("downloads").await.unwrap();
            let name = Name::new("downloads").unwrap();
            let table = RowPath::new(RELEASES, &name).unwrap();
            let bucket = PathBuf::try_from(String::from(&*table)).unwrap();
            let bucket = PathBuf::try_from(bucket.parent().unwrap());
            fs::rmdir(&bucket.unwrap()).await.unwrap();
            for directory in ["/table", ""] {
                let directory = format!("{RELEASES}{directory}");
                let directory = PathBuf::try_from(directory).unwrap();
                fs::rmdir(&directory).await.unwrap();
            }
        });
    }
}
