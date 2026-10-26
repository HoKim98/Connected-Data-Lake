// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless
// frontend 일 뿐이다."
//! Dashboard layouts published by the local workspace task.
use super::{consts::*, publish};
use alloc::{collections::BTreeSet, format, string::String, vec, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::json;
use wasm_direct_console::{User, model::tenant, storage};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Widget {
    id: String,
    kind: String,
    title: String,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Page {
    id: String,
    name: String,
    widgets: Vec<Widget>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct State {
    revision: u64,
    default: String,
    menu: Vec<String>,
    pages: Vec<Page>,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Edit {
    Create { page: Page, pin: bool },
    Layout { id: String, widgets: Vec<Widget> },
    Rename { id: String, name: String },
    Pin { id: String, pinned: bool },
    Default { id: String },
    Remove { id: String },
    Position { id: String, before: Option<String> },
}

// 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈 SCRATCH
// 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image volume 형태로
// 마운트해 서빙해야 한다."
async fn templates(settings: &crate::Settings) -> Result<Vec<Page>> {
    if let Some(templates) =
        storage::read::<Vec<Page>>(settings.filesystem, DASHBOARD_TEMPLATES)
            .await?
            .0
    {
        return Ok(templates);
    }
    let public = crate::relay::exchange(
        settings,
        wasm_direct_tls::Request {
            method: "GET",
            url: &format!("{}/api/config", settings.config.console_origin),
            headers: &[],
            body: &[],
        },
        None,
    )
    .await?;
    let config: serde_json::Value = serde_json::from_slice(&public.body)?;
    let name = config["dashboardTemplates"]
        .as_str()
        .ok_or(ErrorKind::InvalidData)?;
    let url = format!("{}{name}", settings.config.console_origin);
    let response = crate::relay::exchange(
        settings,
        wasm_direct_tls::Request {
            method: "GET",
            url: &url,
            headers: &[],
            body: &[],
        },
        None,
    )
    .await?;
    if response.status != 200 {
        return Err(ErrorKind::NotFound.into());
    }
    let templates: Vec<Page> = serde_json::from_slice(&response.body)?;
    publish(settings.filesystem, DASHBOARD_TEMPLATES, &templates).await?;
    Ok(templates)
}

fn initial(templates: &[Page]) -> Result<State> {
    let mut page = templates.first().cloned().ok_or(ErrorKind::InvalidData)?;
    page.id = "overview".into();
    Ok(State {
        revision: 0,
        default: page.id.clone(),
        menu: Vec::new(),
        pages: vec![page],
    })
}

fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= DASHBOARD_ID_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
        })
}

fn title(value: &str) -> bool {
    value.len() <= DASHBOARD_TITLE_BYTES && !value.chars().any(char::is_control)
}

impl State {
    fn edit(&mut self, edit: &Edit) -> Result<()> {
        // Apply only the fields named by the user's action. No editor
        // snapshot is compared, combined, or used to replace another page.
        match edit {
            Edit::Create { page, pin } => {
                if let Some(previous) =
                    self.pages.iter().find(|row| row.id == page.id)
                {
                    if previous != page {
                        bail!(
                            InvalidInput,
                            "대시보드의 주소가 이미 사용 중입니다."
                        );
                    }
                } else {
                    self.pages.push(page.clone());
                }
                if *pin && !self.menu.contains(&page.id) {
                    self.menu.push(page.id.clone());
                }
                if self.default.is_empty() {
                    self.default = page.id.clone();
                }
            }
            Edit::Remove { id } => {
                self.pages.retain(|page| page.id != *id);
                self.menu.retain(|page| page != id);
                if self.default == *id {
                    self.default = self
                        .pages
                        .first()
                        .map(|page| page.id.clone())
                        .unwrap_or_default();
                }
            }
            Edit::Layout { id, .. }
            | Edit::Rename { id, .. }
            | Edit::Pin { id, .. }
            | Edit::Default { id }
            | Edit::Position { id, .. } => {
                let Some(page) =
                    self.pages.iter_mut().find(|page| page.id == *id)
                else {
                    bail!(NotFound, "대시보드를 찾을 수 없습니다.");
                };
                match edit {
                    Edit::Layout { widgets, .. } => {
                        page.widgets.clone_from(widgets)
                    }
                    Edit::Rename { name, .. } => page.name.clone_from(name),
                    Edit::Pin { pinned, .. } => {
                        if !pinned {
                            self.menu.retain(|page| page != id);
                        } else if !self.menu.contains(id) {
                            self.menu.push(id.clone());
                        }
                    }
                    Edit::Default { .. } => self.default.clone_from(id),
                    Edit::Position { before, .. } => {
                        if before.as_ref() == Some(id) {
                            bail!(
                                InvalidInput,
                                "메뉴의 이동 위치를 확인해 주세요."
                            );
                        }
                        self.menu.retain(|page| page != id);
                        let at = match before {
                            Some(before) => self
                                .menu
                                .iter()
                                .position(|page| page == before)
                                .ok_or(ErrorKind::NotFound)?,
                            None => self.menu.len(),
                        };
                        self.menu.insert(at, id.clone());
                    }
                    _ => unreachable!(),
                }
            }
        }
        self.validate()
    }

    fn validate(&self) -> Result<()> {
        if self.pages.len() > DASHBOARD_PAGES
            || self.menu.len() > self.pages.len()
            || self.revision >= DASHBOARD_REVISION_MAX
        {
            bail!(InvalidInput, "invalid dashboard collection");
        }
        let mut pages = BTreeSet::new();
        for page in &self.pages {
            if !id(&page.id)
                || !pages.insert(&page.id)
                || page.name.trim().is_empty()
                || !title(&page.name)
                || page.widgets.len() > DASHBOARD_WIDGETS
            {
                bail!(InvalidInput, "invalid dashboard page");
            }
            let mut widgets = BTreeSet::new();
            for (index, widget) in page.widgets.iter().enumerate() {
                if !id(&widget.id)
                    || !widgets.insert(&widget.id)
                    || !matches!(
                        widget.kind.as_str(),
                        "cpu"
                            | "memory"
                            | "storage"
                            | "traffic"
                            | "resources"
                            | "topology"
                            | "attention"
                            | "volumes"
                            | "desktops"
                            | "security"
                    )
                    || !title(&widget.title)
                    || !(1..=DASHBOARD_COLUMNS).contains(&widget.w)
                    || !(1..=DASHBOARD_ROWS).contains(&widget.h)
                    || widget.x >= DASHBOARD_COLUMNS
                    || widget.y >= DASHBOARD_ROWS
                    || widget.x + widget.w > DASHBOARD_COLUMNS
                    || widget.y + widget.h > DASHBOARD_ROWS
                {
                    bail!(InvalidInput, "invalid dashboard widget");
                }
                if page.widgets[..index].iter().any(|other| {
                    widget.x < other.x + other.w
                        && other.x < widget.x + widget.w
                        && widget.y < other.y + other.h
                        && other.y < widget.y + widget.h
                }) {
                    bail!(InvalidInput, "dashboard widgets overlap");
                }
            }
        }
        if (!self.pages.is_empty() && !pages.contains(&self.default))
            || (self.pages.is_empty() && !self.default.is_empty())
        {
            bail!(InvalidInput, "invalid default dashboard");
        }
        let mut menu = BTreeSet::new();
        for entry in &self.menu {
            if !pages.contains(entry) || !menu.insert(entry) {
                bail!(InvalidInput, "invalid dashboard menu");
            }
        }
        Ok(())
    }
}

pub async fn dispatch(
    settings: &crate::Settings,
    user: &User,
    method: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    let fs = settings.filesystem;
    let templates = templates(settings).await?;
    let path = format!("users/{}/dashboards.yaml", tenant(&user.sub));
    if body.len() > DASHBOARD_BODY_BYTES {
        bail!(InvalidInput, "dashboard collection is too large");
    }
    let (incoming, edit) = match method {
        "GET" => (None, None),
        "PUT" => {
            let incoming: State = serde_json::from_slice(body)?;
            incoming.validate()?;
            (Some(incoming), None)
        }
        "PATCH" => (None, Some(serde_json::from_slice::<Edit>(body)?)),
        _ => return Err(ErrorKind::NotFound.into()),
    };
    let (saved, _) = storage::read::<State>(fs, &path).await?;
    let mut state = match saved {
        Some(state) => state,
        None => initial(&templates)?,
    };
    if incoming.is_some() || edit.is_some() {
        // 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
        // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
        let revision = state
            .revision
            .checked_add(1)
            .ok_or(ErrorKind::InvalidData)?;
        if let Some(incoming) = incoming {
            state = incoming;
        }
        if let Some(edit) = &edit {
            state.edit(edit)?;
        }
        state.revision = revision;
        publish(fs, &path, &state).await?;
    }
    Ok(serde_json::to_vec(
        &json!({"state":state,"templates":templates}),
    )?)
}
