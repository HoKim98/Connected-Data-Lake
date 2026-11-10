use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

/// The permission that grants every tool.
pub const ALL: &str = "*";
/// The role of the account owner.
pub const OWNER: &str = "owner";

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub routing: Routing,
    pub phonebook: Vec<Contact>,
    pub safe_tools: BTreeMap<String, SafeTool>,
    pub directories: BTreeMap<String, Directory>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SafeTool {
    pub roles: Vec<String>,
    pub target: Target,
}
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Directory {
    pub path: String,
    pub permissions: BTreeMap<String, Vec<Access>>,
}
#[derive(Copy, Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Read,
    Write,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    pub judgment: Stage,
    pub response: Stage,
    pub execution: Stage,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    pub model: String,
    pub endpoint: String,
    pub deadline_ms: u64,
    pub instructions: String,
    pub parameters: BTreeMap<String, Value>,
    pub patterns: Vec<Pattern>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pattern {
    pub id: String,
    pub description: String,
    pub roles: Vec<String>,
    pub condition: String,
    pub target: Target,
    pub verified: bool,
    pub checks: Vec<RouteCheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<SelectionExample>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionExample {
    pub request: String,
    pub selected: bool,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteCheck {
    pub context: Value,
    pub selected: bool,
    pub output_schema: Value,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(tag = "protocol", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    Context {
        instruction: String,
    },
    SafeTool {
        name: String,
    },
    Template {
        body: String,
        input_schema: Value,
        schema: Value,
    },
    Process {
        program: String,
        arguments: Vec<String>,
        input: String,
        output: String,
        input_schema: Value,
        output_schema: Value,
        read_only: Vec<String>,
        network: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        read_write: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        completion: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Contact {
    pub identity: BTreeMap<String, Vec<String>>,
    pub name: String,
    pub title: String,
    pub role: String,
    pub permissions: Vec<String>,
    pub prefix: BTreeMap<String, String>,
}

impl Config {
    /// Desktop/modec/src/config.rs::load parses both Value and Config so that
    /// duplicate keys are rejected before typed fields consume the document.
    pub fn parse_yaml(bytes: &[u8]) -> anyhow::Result<Self> {
        use anyhow::Context;

        // Parse
        serde_yaml::from_slice::<serde_yaml::Value>(bytes)
            .context("Invalid config.yaml")?;
        let config: Self =
            serde_yaml::from_slice(bytes).context("Invalid config.yaml")?;
        Ok(config)
    }

    pub async fn from_yaml(bytes: &[u8]) -> anyhow::Result<Self> {
        // Validate
        let config = Self::parse_yaml(bytes)?;
        crate::policy::Policy::compile(&config).await?;
        Ok(config)
    }

    pub fn to_yaml(&self) -> anyhow::Result<String> {
        // Settings use serde_json's arbitrary-precision number representation.
        // Parse its wire form so YAML receives numbers, not private Serde
        // struct fields, while retaining the original mapping order.
        let bytes = serde_json::to_vec(self)?;
        let value: serde_yaml::Value = serde_yaml::from_slice(&bytes)?;
        Ok(serde_yaml::to_string(&value)?)
    }

    /// Validate the stored policy's structure. The router separately compiles
    /// expressions and schemas and checks canonical grants before execution.
    pub fn validate_structure(&self) -> Result<()> {
        // Validate
        if !(1..=1000).contains(&self.routing.judgment.deadline_ms)
            || !(1..=10000).contains(&self.routing.response.deadline_ms)
            || self.routing.execution.deadline_ms <= 10000
        {
            bail!(
                InvalidInput,
                "단계별 응답 시간을 확인해 주세요. 판단은 1초, 응답은 10초 이내이며 실행은 10초보다 길어야 합니다."
            );
        }
        let mut identities = BTreeSet::new();
        for contact in &self.phonebook {
            if contact.identity.is_empty() || contact.role.trim().is_empty() {
                bail!(InvalidInput, "연락처에는 계정과 역할이 필요합니다.");
            }
            for (transport, values) in &contact.identity {
                if transport.trim().is_empty() || values.is_empty() {
                    bail!(
                        InvalidInput,
                        "연락처의 채널과 계정을 확인해 주세요."
                    );
                }
                for value in values {
                    if value.trim().is_empty()
                        || !identities.insert((transport, value))
                    {
                        bail!(
                            InvalidInput,
                            "같은 채널의 계정이 연락처에 중복되어 있습니다."
                        );
                    }
                }
            }
        }
        for (name, directory) in &self.directories {
            if name.trim().is_empty()
                || !scoped_path(&directory.path)
                || directory.permissions.is_empty()
                || directory.permissions.iter().any(|(role, grants)| {
                    role.trim().is_empty() || grants.is_empty()
                })
            {
                bail!(
                    InvalidInput,
                    "폴더 경로와 역할별 접근 권한을 확인해 주세요."
                );
            }
        }
        for (name, tool) in &self.safe_tools {
            if name.trim().is_empty() || !roles(&tool.roles) {
                bail!(
                    InvalidInput,
                    "도구에는 이름과 허용할 역할이 필요합니다."
                );
            }
            match &tool.target {
                Target::Template {
                    body,
                    input_schema,
                    schema,
                } => {
                    if body.trim().is_empty() {
                        bail!(
                            InvalidInput,
                            "도구의 응답 양식이 비어 있습니다."
                        );
                    }
                    schema_shape(input_schema)?;
                    schema_shape(schema)?;
                }
                Target::Process {
                    program,
                    input_schema,
                    output_schema,
                    read_only,
                    read_write,
                    ..
                } => {
                    if program.trim().is_empty()
                        || read_only.is_empty() && read_write.is_empty()
                        || read_only
                            .iter()
                            .chain(read_write)
                            .any(|path| path.trim().is_empty())
                    {
                        bail!(
                            InvalidInput,
                            "실행 도구에는 프로그램과 접근할 폴더가 필요합니다."
                        );
                    }
                    schema_shape(input_schema)?;
                    schema_shape(output_schema)?;
                    if let Some(codes) =
                        output_schema.get("x-process-exit-codes")
                        && !codes.as_array().is_some_and(|codes| {
                            codes.iter().all(|code| {
                                code.as_u64().is_some_and(|code| code <= 255)
                            })
                        })
                    {
                        bail!(
                            InvalidInput,
                            "프로그램 종료 코드는 0부터 255 사이여야 합니다."
                        );
                    }
                }
                _ => bail!(
                    InvalidInput,
                    "도구에는 응답 양식이나 실행 프로그램을 지정해 주세요."
                ),
            }
        }
        let mut names = BTreeSet::new();
        for stage in [
            &self.routing.judgment,
            &self.routing.response,
            &self.routing.execution,
        ] {
            if stage.model.trim().is_empty()
                || stage.endpoint.trim().is_empty()
                || stage.model.chars().any(char::is_control)
                || stage.endpoint.chars().any(char::is_control)
            {
                bail!(
                    InvalidInput,
                    "각 단계에 사용할 모델과 연결 주소를 입력해 주세요."
                );
            }
            for pattern in &stage.patterns {
                if pattern.id.trim().is_empty()
                    || !names.insert(&pattern.id)
                    || !roles(&pattern.roles)
                    || pattern.condition.trim().is_empty()
                {
                    bail!(
                        InvalidInput,
                        "규칙에는 고유한 이름, 적용할 역할과 조건이 필요합니다."
                    );
                }
                for check in &pattern.checks {
                    schema_shape(&check.output_schema)?;
                }
                if pattern
                    .examples
                    .iter()
                    .any(|example| example.request.trim().is_empty())
                    || !pattern.examples.is_empty()
                        && !(pattern.examples.iter().any(|e| e.selected)
                            && pattern.examples.iter().any(|e| !e.selected))
                    || pattern.verified
                        && !(pattern.checks.iter().any(|c| c.selected)
                            && pattern.checks.iter().any(|c| !c.selected))
                {
                    bail!(
                        InvalidInput,
                        "규칙에는 적용할 사례와 제외할 사례가 모두 필요합니다."
                    );
                }
                self.referenced_target(&pattern.target, &pattern.roles)?;
            }
        }
        if let Some(target) =
            self.routing.execution.parameters.get("contact_target")
        {
            let target: Target = serde_json::from_value(target.clone())?;
            if !matches!(
                self.referenced_target(&target, &["service".into()])?,
                Target::Process { .. }
            ) {
                bail!(
                    InvalidInput,
                    "담당자 전달에는 등록된 실행 도구가 필요합니다."
                );
            }
        }
        Ok(())
    }

    pub fn referenced_target<'a>(
        &'a self,
        target: &'a Target,
        roles: &[String],
    ) -> Result<&'a Target> {
        // Resolve
        match target {
            Target::Context { .. } => Ok(target),
            Target::SafeTool { name } => {
                let tool =
                    self.safe_tools.get(name).ok_or(ErrorKind::NotFound)?;
                if roles.is_empty()
                    || !roles.iter().all(|role| tool.roles.contains(role))
                {
                    bail!(
                        PermissionDenied,
                        "이 역할에 도구 사용 권한이 없습니다."
                    );
                }
                Ok(&tool.target)
            }
            _ => bail!(
                InvalidInput,
                "규칙에서 사용할 도구를 등록 목록에서 선택해 주세요."
            ),
        }
    }

    pub fn contact(&self, transport: &str, identity: &str) -> Option<&Contact> {
        self.phonebook.iter().find(|row| {
            row.identity.get(transport).is_some_and(|values| {
                values.iter().any(|value| value == identity)
            })
        })
    }

    pub fn caller_role(&self, transport: &str, identity: &str) -> Option<&str> {
        self.contact(transport, identity)
            .map(|contact| contact.role.as_str())
            .or_else(|| {
                self.routing
                    .response
                    .parameters
                    .get("unregistered_role")
                    .and_then(Value::as_str)
            })
    }

    pub fn personal_relay(
        &self,
        transport: &str,
        account: &str,
        sender: &str,
    ) -> bool {
        self.contact(transport, account)
            .is_some_and(|contact| contact.role == OWNER)
            && self
                .contact(transport, sender)
                .is_none_or(|contact| contact.role != OWNER)
    }
}

fn roles(values: &[String]) -> bool {
    !values.is_empty() && values.iter().all(|value| !value.trim().is_empty())
}

fn scoped_path(value: &str) -> bool {
    let path = value.replace('\\', "/");
    let absolute =
        path.starts_with('/') || path.as_bytes().get(1..3) == Some(b":/");
    absolute
        && path
            .split('/')
            .any(|part| !part.is_empty() && !part.ends_with(':'))
        && !path.split('/').any(|part| matches!(part, "." | ".."))
        && !path.chars().any(char::is_control)
}

fn schema_shape(schema: &Value) -> Result<()> {
    if !schema.is_object() && !schema.is_boolean() {
        bail!(InvalidInput, "입출력 형식에는 스키마가 필요합니다.");
    }
    Ok(())
}
