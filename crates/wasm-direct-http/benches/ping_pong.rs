#![feature(unsafe_cell_access)]

use std::{cell::UnsafeCell, hint::black_box, net::SocketAddr, rc::Rc};

use criterion::{Criterion, criterion_group, criterion_main};
use wasm_direct_core::{
    default::TryDefault, edma::tokio::LocalTokioBuilder, fd::AsRawFd,
    runtime::LocalRuntime,
};
use wasm_direct_http::{HttpClient, HttpHandle, HttpRoutePattern, HttpServer};

#[inline(always)]
fn block_on_rt(f: impl FnOnce()) {
    let mut rt = LocalRuntime::try_default().unwrap();

    // Start a `tokio` module
    let module = LocalTokioBuilder::default().build().unwrap();
    rt.spawn_local_module(module).unwrap();

    let guard = rt.enter();
    f();
    drop(guard);
    drop(rt);
}

/// The router key the one benchmarked route is registered under.
const ROUTE: u64 = 0;

fn bench_ping_pong(c: &mut Criterion) {
    // parse arguments
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let backlog = 128;
    let path = "/echo";

    // Native calls (sync)
    c.bench_function("bench_ping_pong/native", |b| {
        block_on_rt(move || unsafe {
            // create a pair
            let (server, client, handle) =
                LocalRuntime::block_on_over_guard(async move {
                    // bind
                    let mut server =
                        HttpServer::bind(addr, backlog).await.unwrap();

                    // register
                    let route = HttpRoutePattern::from_static(path);
                    let handler = move || {
                        Some(move |mut handle: HttpHandle| async move {
                            // take
                            let body = handle.body().await?;

                            // receive
                            handle.ok().await?.body(body).await
                        })
                    };
                    server.register(ROUTE, route, handler).unwrap();

                    // connect
                    let client = HttpClient::connect(addr).await.unwrap();

                    // accept
                    let handle = server.accept().await.unwrap().unwrap();

                    (server, client, handle)
                });

            // start benchmarking
            let server = Rc::new(UnsafeCell::new(server));
            let client = Rc::new(UnsafeCell::new(client));
            {
                let server = server.clone();
                let client = client.clone();
                let handle = handle.as_raw_fd();
                b.iter(move || {
                    let server = Rc::clone(&server);
                    let client = Rc::clone(&client);
                    LocalRuntime::block_on_over_guard(async move {
                        // enter
                        let server = server.as_mut_unchecked();
                        let client = client.as_mut_unchecked();

                        // send
                        let body = b"hello world!";
                        let request =
                            client.post(path).body(body).await.unwrap();

                        // handle
                        server.handle_raw_once(handle).await;

                        // receive
                        black_box(request.body().await.unwrap());
                    })
                });
            }

            // close
            LocalRuntime::block_on_over_guard(async move {
                // handle
                handle.close().await.unwrap();

                // client
                Rc::into_inner(client)
                    .unwrap()
                    .into_inner()
                    .close()
                    .await
                    .unwrap();

                // server
                Rc::into_inner(server)
                    .unwrap()
                    .into_inner()
                    .close()
                    .await
                    .unwrap();
            })
        })
    });
}

criterion_group!(benches, bench_ping_pong);
criterion_main!(benches);
