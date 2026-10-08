//! The HTTP side: one wasm-direct-http request into an [`api::Request`] and
//! the [`api::Reply`] back, a JSON body or a chunked stream.

use alloc::{borrow::ToOwned, string::String, vec::Vec};

use wasm_direct_core::result::Result;
use wasm_direct_http::{HttpHandle, HttpMethod, HttpResponse};

use crate::{
    api::{self, Method, Query, Reply, Request},
    clock::Instant,
    settings::Settings,
    watch,
};

fn method(method: &HttpMethod) -> Method {
    match method {
        HttpMethod::GET => Method::Get,
        HttpMethod::HEAD => Method::Head,
        HttpMethod::POST => Method::Post,
        HttpMethod::PUT => Method::Put,
        HttpMethod::PATCH => Method::Patch,
        HttpMethod::DELETE => Method::Delete,
        HttpMethod::OPTIONS => Method::Options,
        HttpMethod::UNKNOWN => Method::Other,
    }
}

/// Answers one Kubernetes API request.
pub async fn serve(
    mut handle: HttpHandle,
    settings: &Settings,
) -> Result<HttpResponse> {
    let method = method(handle.method());
    let path = handle.path().to_owned();
    let query = Query::parse(handle.query_str().unwrap_or_default());
    let accept = handle
        .get_header_first("accept")
        .unwrap_or_default()
        .to_owned();
    let content_type = handle
        .get_header_first("content-type")
        .unwrap_or_default()
        .to_owned();
    let host = handle.host().to_owned();
    let body: Vec<u8> = match method {
        Method::Post | Method::Put | Method::Patch | Method::Delete => {
            handle.body().await?
        }
        _ => Vec::new(),
    };
    let request = Request {
        method,
        path,
        query,
        accept,
        content_type,
        host,
        body,
    };
    match api::handle(settings, &request).await {
        Reply::Body {
            code,
            content_type,
            body,
        } => {
            let mut response = handle.response(code).await?;
            response.append_header("Content-Type", &content_type);
            response.append_header("Cache-Control", "no-cache, private");
            response.body(body).await
        }
        Reply::Watch(plan) => {
            let now = Instant::now().await?;
            let mut response = handle.ok().await?;
            response.append_header("Content-Type", "application/json");
            response.append_header("Cache-Control", "no-cache, private");
            response.send_stream(watch::stream(*plan, now)).await
        }
        Reply::Log(log) => {
            let mut response = handle.ok().await?;
            response.append_header("Content-Type", "text/plain");
            response.append_header("Cache-Control", "no-cache, private");
            response.send_stream(watch::log_stream(log)).await
        }
    }
}

/// The content type of a reply, for callers that answer through another
/// transport.
pub fn content_type(reply: &Reply) -> String {
    match reply {
        Reply::Body { content_type, .. } => content_type.clone(),
        Reply::Watch(_) => String::from("application/json"),
        Reply::Log(_) => String::from("text/plain"),
    }
}
