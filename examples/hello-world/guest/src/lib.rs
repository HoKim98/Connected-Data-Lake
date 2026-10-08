//! Echoes one HTTP request through a guest-side server and client.

#![feature(future_join)]
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::format;
use core::{future::join, net::SocketAddr};

use wasm_direct_core::{export, future::yield_now, result::Result};
use wasm_direct_http::{
    HttpClient, HttpHandle, HttpRoutePattern, HttpServer, LazyHttpHandle,
    StaticHttpRouter,
};

/// Yields once and answers a fixed value, measuring an empty work.
#[export]
async fn bench_empty() -> Result<u32> {
    yield_now().await;
    Ok(42)
}

/// Serves one echo request over HTTP and answers a fixed value.
#[export]
pub async fn foo() -> Result<u32> {
    // parse arguments
    let addr: SocketAddr = "127.0.0.1:8080".parse()?;
    let backlog = 128;
    let path = "/echo";

    // bind
    let router = StaticHttpRouter::<()>::default();
    let mut server =
        HttpServer::bind_with_router(addr, backlog, router).await?;

    // register
    let key = ();
    let route = HttpRoutePattern::from_static(path);
    let handler = move || {
        Some(move |mut handle: HttpHandle| async move {
            let mut lazy = LazyHttpHandle::<usize>::default();
            let mut handle = unsafe { lazy.clone_from(&mut handle) };
            let body = handle.body().await?.to_vec();

            if ::wasm_direct_core::tracing::enabled!(
                ::wasm_direct_core::tracing::Level::INFO
            ) {
                let request = str::from_utf8(&body).unwrap_or("???");
                ::wasm_direct_core::tracing::info!("request: {request}");
                for header in handle.headers() {
                    let name = header.name;
                    let value = str::from_utf8(header.value).unwrap_or("???");
                    ::wasm_direct_core::tracing::info!(
                        "header {name}: {value}"
                    );
                }
                ::wasm_direct_core::tracing::info!(
                    "path: {}, query: {}, version: {}",
                    handle.url(),
                    handle.query_str().unwrap_or_default(),
                    handle.version(),
                );
            }

            handle.ok().await?.body(body).await
        })
    };
    server.register(key, route, handler);

    // define a server future
    let server = async move {
        // handle
        assert!(server.handle().await.unwrap().is_some());

        // close
        server.close().await
    };

    // define a client future
    let client = async move {
        // connect
        let mut client = HttpClient::connect(addr).await.unwrap();

        // send
        let path = format!("{path}?foo=bar");
        let body = b"hello world!";
        let request = client.post(&path).body(body).await.unwrap();

        // receive
        let body = request.body().await.unwrap();
        ::wasm_direct_core::tracing::info!(
            "response: {}",
            str::from_utf8(&body).unwrap_or("???")
        );

        // close
        client.close().await
    };

    // wait
    let (server, client) = join!(server, client).await;
    server?;
    client?;

    Ok(42)
}
