//! The dashboard of the extension: every controller of the account, read
//! from the workspace of the local controller and written as the page of a
//! webview in the theme of VS Code.

mod consts;

use alloc::{format, string::String, vec::Vec};
use core::net::SocketAddr;

use serde::Deserialize;
use wasm_direct_console::{
    arch::Arch, controller::Controller, document::Document, platform::Platform,
};
use wasm_direct_core::{result::Result, serde::BytesDeserialize};
use wasm_direct_http::HttpClient;

use self::consts::{
    AARCH64, AFTER, ENTITIES, HEAD, KIBI, LINUX, MACOS, STOPPED, TAIL, UNITS,
    WINDOWS, WORKSPACE, X86_64,
};

// 교시: "클릭한 경우 vscode extension 전용 대시보드로 안내, 여기서 대시보드는
// 콘솔의 것과 그대로 연동" and "vscode extension 은 console.mobilex.kr WebUI
// webview 를 사용하지 않는다." and "아무 요청이 없는 상태에서는 프로세서
// 사용량이 0에 가까워야 한다."
/// The dashboard of the extension: the console `Document` that
/// `GET /v1/workspace` of the local controller answers with its generation,
/// the one the dashboard of the console reads, written as one card for each
/// controller with the facts the console shows on it.
#[derive(Deserialize)]
pub struct Dashboard {
    #[serde(flatten)]
    document: Document,
    generation: i64,
}

impl Dashboard {
    /// Reads the workspace from the local controller at `address`: at once
    /// without `after`, else once its generation moves past `after`, the
    /// controller holding the request until then.
    pub async fn read(address: SocketAddr, after: Option<i64>) -> Result<Self> {
        let route = match after {
            Some(after) => format!("{AFTER}{after}"),
            None => String::from(WORKSPACE),
        };
        let mut client = HttpClient::connect(address).await?;
        let response = client.get(&route).send().await?.response().await?;
        let body = response.body().await?;
        client.close().await?;
        body.parse_json_bytes().await
    }

    /// The generation of the workspace of the page, the `after` of the read
    /// that follows it.
    pub fn generation(&self) -> i64 {
        self.generation
    }

    /// The page of the webview: one card for each controller in the order
    /// of their names, every text of the account escaped.
    pub fn html(&self) -> String {
        let mut controllers: Vec<&Controller> =
            self.document.controllers.values().collect();
        controllers.sort_by(|a, b| a.info.name.cmp(&b.info.name));
        let mut page = String::from(HEAD);
        for controller in controllers {
            page.push_str(&Self::card(controller));
        }
        page.push_str(TAIL);
        page
    }

    /// The card of `controller`: its name, its platform and architecture,
    /// the cores and memory of its newest sample and each disk with its free
    /// bytes, dimmed once it stopped.
    fn card(controller: &Controller) -> String {
        let Controller {
            info,
            stopped,
            telemetry,
            ..
        } = controller;
        let platform = match info.platform {
            Platform::LINUX => LINUX,
            Platform::MACOS => MACOS,
            _ => WINDOWS,
        };
        let arch = match info.arch {
            Arch::AARCH64 => AARCH64,
            _ => X86_64,
        };
        let class = if *stopped { STOPPED } else { "" };
        let name = Self::escape(&info.name);
        let mut card =
            format!("<article{class}><h2>{name}</h2><p>{platform} {arch}");
        let mut disks = String::new();
        if let Some(sample) = telemetry {
            let memory = Self::size(sample.total_memory_bytes);
            let cores = sample.cpu_count;
            card.push_str(&format!(
                "<span>{cores} cores</span><span>{memory} memory</span>"
            ));
            for disk in &sample.disks {
                let point = Self::escape(&disk.mount_point);
                let total = disk.total_bytes;
                let used = total.saturating_sub(disk.available_bytes);
                let free = Self::size(disk.available_bytes);
                let all = Self::size(total);
                disks.push_str(&format!(
                    "<li><strong>{point}</strong><meter max=\"{total}\" \
                     value=\"{used}\"></meter><small>{free} free of \
                     {all}</small></li>"
                ));
            }
        }
        format!("{card}</p><ul>{disks}</ul></article>")
    }

    /// Writes `text` as HTML text, each character of `ENTITIES` as its
    /// reference.
    fn escape(text: &str) -> String {
        let mut escaped = String::with_capacity(text.len());
        for c in text.chars() {
            match ENTITIES.iter().find(|(from, _)| *from == c) {
                Some((_, to)) => escaped.push_str(to),
                None => escaped.push(c),
            }
        }
        escaped
    }

    /// Writes `bytes` in the largest unit of `UNITS` it reaches, with one
    /// decimal past bytes, as the dashboard of the console writes it.
    fn size(bytes: u64) -> String {
        let mut unit = 0;
        let mut scale = 1;
        while unit + 1 < UNITS.len() && bytes / scale >= KIBI {
            scale *= KIBI;
            unit += 1;
        }
        let whole = bytes / scale;
        match unit {
            0 => format!("{whole} {}", UNITS[unit]),
            _ => {
                let tenth = bytes % scale * 10 / scale;
                format!("{whole}.{tenth} {}", UNITS[unit])
            }
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;
    use core::net::SocketAddr;

    use wasm_direct_core::{
        RuntimeBuilder, default::TryDefault, fd::AsRawFd,
        futures::future::join, result::Result,
    };
    use wasm_direct_http::{
        HttpHandle, HttpResponse, HttpRoutePattern, HttpServer,
        StaticHttpRouter,
    };

    use super::{Dashboard, consts::WORKSPACE};

    /// The workspace of an account of two controllers at generation 7 in
    /// JSON, as `GET /v1/workspace` answers it: a Windows machine that
    /// stopped, and a Linux machine with one disk whose name carries HTML
    /// characters.
    const WORKSPACE_FORM: &str = concat!(
        r#"{"generation":7,"#,
        r#""controllers":{"b":{"info":{"arch":"x86_64","id":"b","#,
        r#""machine":"m","name":"Office","platform":"windows"},"#,
        r#""lastSeen":2,"snapshot":{"revision":1,"capturedAt":2},"#,
        r#""stopped":true,"telemetry":null},"a":{"info":{"arch":"#,
        r#""aarch64","id":"a","machine":"m","name":"Spark <37>","#,
        r#""platform":"linux"},"lastSeen":2,"snapshot":{"revision":1,"#,
        r#""capturedAt":2},"stopped":false,"telemetry":{"cpuCount":20,"#,
        r#""desktopSessions":0,"disks":[{"availableBytes":1610612736,"#,
        r#""id":"00000000-0000-4000-8000-000000000001","#,
        r#""mountPoint":"/","name":"nvme0n1","totalBytes":4294967296}],"#,
        r#""sampledAt":2,"totalMemoryBytes":137438953472}}}}"#,
    );

    /// Answers the request `handle` with the workspace of two controllers.
    async fn workspace(handle: HttpHandle) -> Result<HttpResponse> {
        let body = Vec::from(WORKSPACE_FORM.as_bytes());
        let mut response = handle.response(200).await?;
        response.append_header("connection", "close");
        response.body(body).await
    }

    /// The workspace of two controllers reads as two cards in the order of
    /// their names, the name with HTML characters escaped, the facts of the
    /// sample and the disk in the units of the console and the stopped one
    /// dimmed; the read that names the generation of a page reads the same
    /// form, and the address once no controller listens there answers the
    /// fault of its connection.
    #[test]
    fn cards_of_a_workspace() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_324));
        runtime.block_on(async {
            let router = StaticHttpRouter::<()>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(WORKSPACE);
            server.register((), route, || Some(workspace));
            let server = async move {
                for _ in 0..2 {
                    let fd = server.accept().await?.unwrap();
                    server.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                server.close().await
            };
            let dashboards = async {
                let first = Dashboard::read(address, None).await?;
                let after = Some(first.generation());
                let next = Dashboard::read(address, after).await?;
                Result::Ok((first, next))
            };
            let (server, dashboards) = join(server, dashboards).await;
            server.unwrap();
            let (first, next) = dashboards.unwrap();
            assert_eq!((first.generation(), next.generation()), (7, 7));
            let page = next.html();
            let office = page.find("<article class=\"stopped\"><h2>Office");
            let spark = page.find("<article><h2>Spark &lt;37&gt;</h2>");
            assert!(office.unwrap() < spark.unwrap());
            assert!(page.contains("<p>Linux aarch64<span>20 cores</span>"));
            assert!(page.contains("<span>128.0 GiB memory</span>"));
            assert!(page.contains("<small>1.5 GiB free of 4.0 GiB</small>"));
            assert!(page.contains("<p>Windows x86_64</p><ul></ul>"));
            assert!(Dashboard::read(address, None).await.is_err());
        });
    }
}
