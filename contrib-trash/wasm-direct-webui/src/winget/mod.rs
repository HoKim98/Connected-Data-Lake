//! WinGet reads the package catalog carried by the release image volume.
//!
//! 교시: "Windows 설치의 경우, Winget 으로 패키징하라."
//! 교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며, 이
//! 파일들은 당연하겠지만 별도의 컨테이너 이미지 volume mount 로 제공한다."

pub(crate) mod consts;

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_direct_console::config::Config;
use wasm_direct_core::{
    error::ErrorKind, primitive::U64Primitive, result::Result,
};
use wasm_direct_fs::filesystem::Filesystem;
use wasm_direct_http::{HttpHandle, HttpResponse};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Catalog {
    information: Value,
    manifest: Value,
    search: Value,
    fields: BTreeMap<String, Vec<String>>,
}

#[derive(Default, Deserialize)]
enum MatchType {
    Exact,
    #[default]
    CaseInsensitive,
    StartsWith,
    Substring,
    Wildcard,
    Fuzzy,
    FuzzySubstring,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Match {
    key_word: String,
    #[serde(default)]
    match_type: MatchType,
}

impl Match {
    fn accepts(&self, value: &str) -> bool {
        if matches!(self.match_type, MatchType::Exact) {
            return value == self.key_word;
        }
        let value = value.to_lowercase();
        let keyword = self.key_word.to_lowercase();
        match self.match_type {
            MatchType::Exact | MatchType::CaseInsensitive => value == keyword,
            MatchType::StartsWith => value.starts_with(&keyword),
            MatchType::Substring => value.contains(&keyword),
            MatchType::Wildcard => {
                let value: Vec<_> = value.chars().collect();
                let mut row = vec![false; value.len() + 1];
                row[0] = true;
                for character in keyword.chars() {
                    let mut diagonal = row[0];
                    row[0] &= character == '*';
                    for (index, current) in value.iter().enumerate() {
                        let previous = row[index + 1];
                        row[index + 1] = if character == '*' {
                            previous || row[index]
                        } else {
                            diagonal
                                && (character == '?' || character == *current)
                        };
                        diagonal = previous;
                    }
                }
                row[value.len()]
            }
            MatchType::Fuzzy | MatchType::FuzzySubstring => {
                let keyword: Vec<_> = keyword.chars().collect();
                let mut row: Vec<_> = (0..=keyword.len()).collect();
                let substring =
                    matches!(self.match_type, MatchType::FuzzySubstring);
                let mut distance = keyword.len();
                for (index, character) in value.chars().enumerate() {
                    let mut diagonal = row[0];
                    row[0] = if substring { 0 } else { index + 1 };
                    for (column, expected) in keyword.iter().enumerate() {
                        let previous = row[column + 1];
                        row[column + 1] = (diagonal
                            + usize::from(character != *expected))
                        .min(previous + 1)
                        .min(row[column] + 1);
                        diagonal = previous;
                    }
                    distance = distance.min(row[keyword.len()]);
                }
                let distance = if substring {
                    distance
                } else {
                    row[keyword.len()]
                };
                distance <= consts::FUZZY_DISTANCE
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Filter {
    package_match_field: String,
    request_match: Match,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Search {
    query: Option<Match>,
    inclusions: Vec<Filter>,
    filters: Vec<Filter>,
}

impl Catalog {
    fn matches(&self, filter: &Filter) -> bool {
        // The published package is available in every market.
        filter.package_match_field == consts::MARKET
            || self.fields.get(&filter.package_match_field).is_some_and(
                |values| {
                    values
                        .iter()
                        .any(|value| filter.request_match.accepts(value))
                },
            )
    }

    fn search(&self, search: Search) -> Value {
        let included = (search.query.is_none() && search.inclusions.is_empty())
            || search.query.as_ref().is_some_and(|query| {
                self.fields
                    .values()
                    .flatten()
                    .any(|value| query.accepts(value))
            })
            || search.inclusions.iter().any(|filter| self.matches(filter));
        if included && search.filters.iter().all(|filter| self.matches(filter))
        {
            json!([self.search])
        } else {
            json!([])
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Selection {
    version: Option<String>,
    channel: Option<String>,
}

// 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수 시설과
// UI/UX 외엔 아무 기능도 없어야 한다."
// Package lookup reads the immutable publication and keeps no account state.
pub(super) async fn respond(
    mut handle: HttpHandle,
    config: &Config,
) -> Result<HttpResponse> {
    let method = handle.method().to_string();
    let path = handle.path().to_string();
    let answer: Result<Value> = async {
        let bytes = Filesystem::new(&config.assets.releases)
            .read(&config.assets.winget)
            .await?;
        let mut catalog: Catalog = serde_json::from_slice(&bytes)?;
        match (method.as_str(), path.as_str()) {
            ("OPTIONS", _) => Ok(Value::Null),
            ("GET" | "HEAD", consts::INFORMATION) => Ok(catalog.information),
            ("POST", consts::SEARCH) => {
                Ok(catalog
                    .search(serde_json::from_slice(&handle.body().await?)?))
            }
            ("GET" | "HEAD", path) => {
                let identifier = path
                    .strip_prefix(consts::MANIFEST)
                    .ok_or(ErrorKind::NotFound)?;
                if !catalog.manifest["PackageIdentifier"]
                    .as_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case(identifier))
                {
                    return Err(ErrorKind::NotFound.into());
                }
                let selection: Selection = handle.query()?;
                let versions = catalog.manifest["Versions"]
                    .as_array_mut()
                    .ok_or(ErrorKind::InvalidData)?;
                versions.retain(|version| {
                    selection.version.as_ref().is_none_or(|wanted| {
                        version["PackageVersion"] == *wanted
                    }) && selection.channel.as_ref().is_none_or(|wanted| {
                        version["Channel"].as_str().unwrap_or_default()
                            == wanted
                    })
                });
                if versions.is_empty() {
                    return Err(ErrorKind::NotFound.into());
                }
                Ok(catalog.manifest)
            }
            _ => Err(ErrorKind::NotFound.into()),
        }
    }
    .await;
    let (status, body) = match answer {
        Ok(value) => (consts::OK, json!({"Data":value})),
        Err(error) => (
            if *error.kind() == ErrorKind::NotFound {
                consts::NOT_FOUND
            } else {
                consts::BAD_REQUEST
            },
            json!({"ErrorCode":consts::ERROR,"ErrorMessage":error.to_string()}),
        ),
    };
    let bytes = serde_json::to_vec(&body)?;
    let mut response = handle.response(status).await?;
    response.append_header("Content-Type", consts::JSON);
    response.append_header("Cache-Control", "no-cache");
    response.append_header("Access-Control-Allow-Origin", "*");
    response.append_header("Access-Control-Allow-Methods", consts::METHODS);
    response.append_header("Access-Control-Allow-Headers", consts::HEADERS);
    response.set_content_length(if method == "OPTIONS" {
        0
    } else {
        bytes.len().to_u64()
    });
    if method == "HEAD" || method == "OPTIONS" {
        response.send().await
    } else {
        response.body(&bytes).await
    }
}
