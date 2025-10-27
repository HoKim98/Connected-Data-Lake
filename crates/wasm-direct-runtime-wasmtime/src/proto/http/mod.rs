mod s3v4;

use std::{io, marker::PhantomData, pin::Pin};

use multimap::{Entry, MultiMap};
use percent_encoding::percent_decode_str;
use url::Url;
use wasm_direct_async_runtime::{buf::BufDyn, fs};
use wasm_direct_bindgen_abi_wasmtime::bindings::{
    Abi,
    core::error::{ErrorKind, IoErrorKind},
    proto::{
        self,
        http::*,
        http_metadata::{Host as HostMetadata, HostHeaderMap},
    },
};
use wasm_direct_plugin_sdk::{
    Plugin,
    fs::{DynFile, File as FileTrait, FileIO, FileMode},
};
use wasm_direct_utils::dma_len;
use wasmtime::{
    Result,
    component::{HasData, Resource},
};

use crate::{
    route::HttpRoute,
    service::{RpcContext, ServiceCtx, ServiceStore},
    state::State,
    types::Unique,
};

const HEADER_CHUNK_SIZE: u64 = fs::PAGE_SIZE;
const MAX_HEADERS: usize = 128;

type RequestHeaderMap = MultiMap<String, String>;

#[derive(Debug, Default)]
struct ResponseHeaderMap {
    buf_size: usize,
    data: RequestHeaderMap,
}

impl ResponseHeaderMap {
    fn insert(&mut self, key: String, value: String, unique: bool) {
        // Update the buffer size
        // [KEY]: [VALUE]\n
        self.buf_size += key.len() + value.len() + 3;

        // Store the value
        match self.data.entry(key) {
            Entry::Occupied(mut entry) => {
                let vec = entry.get_vec_mut();
                if unique {
                    vec.clear();
                }
                vec.push(value)
            }
            Entry::Vacant(entry) => {
                entry.insert(value);
            }
        }
    }
}

#[derive(Debug, Default)]
struct AuthStore {
    s3v4: self::s3v4::Store,
}

impl AuthStore {
    fn clear(&mut self) {
        self.s3v4.clear();
    }
}

#[derive(Debug)]
struct RequestMetadata {
    headers: RequestHeaderMap,
    method: Method,
    path: String,
    url: Url,
    version: Version,
}

#[derive(Debug)]
struct RequestStore {
    file: Option<Resource<File>>,
    metadata: RequestMetadata,
}

#[derive(Debug)]
struct ResponseMetadata {
    content_length: Option<u64>,
    headers: ResponseHeaderMap,
    status_code: StatusCode,
    version: Option<Version>,
}

#[derive(Debug)]
struct ResponseStore {
    file: Resource<File>,
    metadata: ResponseMetadata,
}

/// A HTTP request.
pub(crate) struct Context<F, P, I, O>
where
    F: FileTrait<P::BytesMut>,
    P: Plugin,
{
    io: PhantomData<(P, I, O)>,
    request: DynFile<P::BytesMut, F>,
    request_metadata: RequestMetadata,
    response: DynFile<P::BytesMut, F>,
    response_metadata: ResponseMetadata,
}

impl<F, P, I, O> Context<F, P, I, O>
where
    F: FileTrait<P::BytesMut>,
    P: Plugin,
{
    #[inline]
    pub(crate) const fn route(&self) -> HttpRoute<'_> {
        HttpRoute {
            method: &self.request_metadata.method,
            url: &self.request_metadata.url,
        }
    }

    #[inline]
    pub(crate) fn into_inner(self) -> (DynFile<P::BytesMut, F>, DynFile<P::BytesMut, F>) {
        (self.request, self.response)
    }
}

impl<F, P, I, O> RpcContext<P, I, O> for Context<F, P, I, O>
where
    F: FileTrait<P::BytesMut, External = ()> + 'static,
    P: Plugin,
{
    async fn parse(request: I, response: O) -> io::Result<Option<Self>>
    where
        I: FileIO<P::BytesMut>,
        O: FileIO<P::BytesMut>,
    {
        // Convert I/O into the DynFile
        let mut request = request.into_dyn(FileMode::read_only()).await;
        let response = response.into_dyn(FileMode::write_only()).await;

        // Parse the headers
        let mut pos = HEADER_CHUNK_SIZE;
        let request_metadata = loop {
            // Fill the buffer
            let buf = match request.peek(pos).await {
                Ok(buf) => buf,
                Err(error) if matches!(error.kind(), io::ErrorKind::BrokenPipe) => return Ok(None),
                Err(error) => return Err(error),
            };

            // Try to parse the header
            let mut headers = [::httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut req = ::httparse::Request::new(&mut headers);
            match req.parse(buf) {
                Ok(::httparse::Status::Partial) => {
                    if buf.len() >= pos as usize {
                        pos += HEADER_CHUNK_SIZE;
                        continue;
                    } else {
                        // EOF
                        return Ok(None);
                    }
                }
                Ok(::httparse::Status::Complete(pos)) => {
                    // Infer the HTTP metadata
                    let version = match req.version {
                        Some(0) => Version::Http10,
                        Some(1) | None => Version::Http11,
                        Some(minor) => {
                            let kind = io::ErrorKind::InvalidData;
                            let error = format!("Undefined HTTP version: HTTP/1.{minor}");
                            return Err(io::Error::new(kind, error));
                        }
                    };
                    let method = match req.method {
                        Some("DELETE") => Method::Delete,
                        Some("GET") | None => Method::Get,
                        Some("HEAD") => Method::Head,
                        Some("OPTIONS") => Method::Options,
                        Some("PATCH") => Method::Patch,
                        Some("POST") => Method::Post,
                        Some("PUT") => Method::Put,
                        Some(value) => {
                            let kind = io::ErrorKind::InvalidData;
                            let error = format!("Invalid HTTP method: {value}");
                            return Err(io::Error::new(kind, error));
                        }
                    };

                    // Collect the headers
                    let headers: RequestHeaderMap = req
                        .headers
                        .iter()
                        .take_while(|&header| !header.name.is_empty())
                        .filter_map(|header| {
                            let name = header.name.to_lowercase();
                            let value = String::from_utf8(header.value.to_vec()).ok()?;
                            Some((name, value))
                        })
                        .collect();

                    // Infer the URL
                    let scheme = "http";
                    let host = match headers.get("Host") {
                        Some(host) => host.as_str(),
                        None => "localhost",
                    };
                    let path = req.path.map(|s| s.to_owned()).unwrap_or_default();
                    let url = {
                        let input = format!("{scheme}://{host}{path}");
                        Url::parse(&input).map_err(|error| {
                            let kind = io::ErrorKind::InvalidData;
                            let error = format!("Invalid HTTP path: {error}");
                            io::Error::new(kind, error)
                        })?
                    };

                    let metadata = RequestMetadata {
                        headers,
                        method,
                        path,
                        url,
                        version,
                    };
                    {
                        let content_length = metadata
                            .headers
                            .get("content-length")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        request.seek_head(io::SeekFrom::Start(pos as _)).await?;
                        request.set_len_unchecked(pos.saturating_add(content_length));
                    }
                    break metadata;
                }
                Err(_) => return Ok(None),
            }
        };

        // Build an empty response metadata
        let version = request_metadata.version;
        let response_metadata = ResponseMetadata {
            content_length: None,
            headers: ResponseHeaderMap::default(),
            status_code: StatusCode::Ok,
            version: Some(version),
        };

        // Package a context
        Ok(Some(Self {
            io: PhantomData,
            request_metadata,
            request,
            response,
            response_metadata,
        }))
    }

    async fn handle(self, store: &mut ServiceStore<P>) -> io::Result<O>
    where
        O: FileIO<P::BytesMut>,
    {
        // Unpack the context
        let Self {
            io: PhantomData,
            request,
            request_metadata,
            response,
            response_metadata,
        } = self;

        // Handle the request
        let handler = async |abi: &Abi,
                             mut store: Pin<&mut ::wasmtime::Store<State<P>>>,
                             mut ctx: Pin<&mut ServiceCtx>| {
            // Store the request
            let data = store.data_mut();
            let request = {
                let file = Some(data.core.filesystem.insert(request.boxed()));
                let value = RequestStore {
                    file,
                    metadata: request_metadata,
                };
                data.proto.http.request.insert(value)
            };

            // Store the response
            let response = {
                let file = data.core.filesystem.insert(response.boxed());
                let value = ResponseStore {
                    file,
                    metadata: response_metadata,
                };
                data.proto.http.response.insert(value)
            };

            // Execute the entrypoint
            let entrypoint = abi.wasm_direct_proto_http_entrypoint();
            let error = match {
                let store = &mut *store;
                entrypoint.call_entrypoint(store, request, response).await
            } {
                Ok(Ok(_)) => None,
                Ok(Err(error)) => {
                    #[cfg(feature = "tracing")]
                    ::tracing::warn!("{error}");
                    Some(error)
                }
                Err(error) => {
                    ctx.trap();
                    {
                        #[cfg(feature = "tracing")]
                        ::tracing::error!("{error}");
                        let _ = error;
                    }
                    let kind = ErrorKind::Http(StatusCode::InternalServerError);
                    let message = None;
                    Some(Error { kind, message })
                }
            };

            // Flush the headers
            let data = store.data_mut();
            let flush = true;
            let _ = data.try_write_http_headers(error, flush).await?;

            // Unpack the response
            let response = data.proto.http.response.remove_raw();
            let file = data.core.filesystem.remove_raw(response.file);
            Ok(O::downcast(file).await)
        };

        store.with(handler).await
    }
}

#[derive(Debug, Default)]
pub struct Store {
    auth: AuthStore,
    request: Unique<Request, RequestStore>,
    response: Unique<Response, ResponseStore>,
}

impl HasData for Store {
    type Data<'a> = &'a mut Self;
}

impl Store {
    pub(super) fn clear(&mut self) {
        self.auth.clear();
        self.request.clear();
        self.response.clear();
    }
}

impl<P> Host for State<P> where P: Plugin {}

impl<P> HostMetadata for State<P> where P: Plugin {}

impl<P> HostHeaderMap for State<P>
where
    P: Plugin,
{
    fn contains_key(&mut self, self_: Resource<HeaderMap>, key: String) -> bool {
        let rep = self_.rep();
        let request = self.proto.http.request.get_raw(rep);
        let headers = &request.metadata.headers;
        headers.contains_key(key.as_str())
    }

    fn get(&mut self, self_: Resource<HeaderMap>, key: String) -> Option<Vec<String>> {
        let rep = self_.rep();
        let request = self.proto.http.request.get_raw(rep);
        let headers = &request.metadata.headers;
        headers.get_vec(key.as_str()).cloned()
    }

    fn get_first(&mut self, self_: Resource<HeaderMap>, key: String) -> Option<String> {
        let rep = self_.rep();
        let request = self.proto.http.request.get_raw(rep);
        let headers = &request.metadata.headers;
        headers.get(key.as_str()).cloned()
    }

    fn to_vec(&mut self, self_: Resource<HeaderMap>) -> Vec<(String, String)> {
        let rep = self_.rep();
        let request = self.proto.http.request.get_raw(rep);
        let headers = &request.metadata.headers;
        headers
            .iter()
            .map(|(name, value)| {
                let name = name.clone();
                let value = value.clone();
                (name, value)
            })
            .collect()
    }

    fn drop(&mut self, rep: Resource<HeaderMap>) -> Result<()> {
        #[cfg(debug_assertions)]
        {
            let rep = rep.rep();
            let _ = self.proto.http.request.get_raw(rep);
        }
        #[cfg(not(debug_assertions))]
        {
            let _ = rep;
        }
        Ok(())
    }
}

impl<P> HostRequest for State<P>
where
    P: Plugin,
{
    async fn headers(&mut self, self_: Resource<Request>) -> Resource<HeaderMap> {
        Resource::new_own(self_.rep())
    }

    async fn method(&mut self, self_: Resource<Request>) -> Method {
        let request = self.proto.http.request.get(&self_);
        request.metadata.method
    }

    async fn path(&mut self, self_: Resource<Request>) -> String {
        let request = self.proto.http.request.get(&self_);
        let input = &request.metadata.path;
        percent_decode_str(input)
            .decode_utf8()
            .map(|path| path.into_owned())
            .unwrap_or_else(|_| input.clone())
    }

    async fn query_string(&mut self, self_: Resource<Request>) -> Option<String> {
        let request = self.proto.http.request.get(&self_);
        request.metadata.url.query().map(Into::into)
    }

    async fn body(&mut self, self_: Resource<Request>) -> Result<Resource<File>, Error> {
        let request = self.proto.http.request.get_mut(&self_);
        match request.file.take() {
            Some(body) => Ok(body),
            None => {
                let kind = ErrorKind::Io(IoErrorKind::BrokenPipe);
                let message = Some("Already taken".into());
                Err(Error { kind, message })
            }
        }
    }

    #[inline]
    async fn s3v4(&mut self, self_: Resource<Request>) -> Result<Resource<S3v4>, Error> {
        self.http_s3v4(&self_).await
    }

    async fn drop(&mut self, _: Resource<Request>) -> Result<()> {
        Ok(())
    }
}

impl<P> HostResponse for State<P>
where
    P: Plugin,
{
    async fn append_header(&mut self, self_: Resource<Response>, key: String, value: String) {
        let response = self.proto.http.response.get_mut(&self_);
        let unique = false;
        response.metadata.headers.insert(key, value, unique)
    }

    async fn insert_header(&mut self, self_: Resource<Response>, key: String, value: String) {
        let response = self.proto.http.response.get_mut(&self_);
        let unique = true;
        response.metadata.headers.insert(key, value, unique)
    }

    async fn set_content_length(&mut self, self_: Resource<Response>, len: u64) {
        let response = self.proto.http.response.get_mut(&self_);
        response.metadata.content_length = Some(len);
    }

    async fn set_status_code(&mut self, self_: Resource<Response>, code: StatusCode) {
        let response = self.proto.http.response.get_mut(&self_);
        response.metadata.status_code = code;
    }

    async fn body(&mut self, self_: Resource<Response>, body: Resource<File>) -> Result<(), Error> {
        // Update the content length
        {
            let response = self.proto.http.response.get_mut(&self_);
            let file = self.core.filesystem.get_mut(&body);
            response.metadata.content_length = file.remaining_head();
        }

        // Write headers
        let error = None;
        let flush = false;
        self.write_http_headers(error, flush).await?;

        // Write body
        let response = self.proto.http.response.get_mut(&self_);
        let [src, dst] = {
            let src = body.rep();
            let dst = response.file.rep();
            self.core.filesystem.get_disjoint_mut([&src, &dst])
        };
        let len = u64::MAX;
        src.splice(dst, len).await?;
        Ok(())
    }

    async fn drop(&mut self, _: Resource<Response>) -> Result<()> {
        Ok(())
    }
}

impl<P> State<P>
where
    P: Plugin,
{
    async fn try_write_http_headers(
        &mut self,
        error: Option<Error>,
        flush: bool,
    ) -> io::Result<Option<()>> {
        const NEWLINE: &[u8; 2] = b"\r\n";

        let ResponseStore {
            file,
            metadata:
                ResponseMetadata {
                    content_length,
                    headers,
                    status_code,
                    version,
                },
        } = self.proto.http.response.get_mut_raw();

        // Validate headers
        let version = match version.take() {
            Some(version) => match version {
                proto::http_metadata::Version::Http10 => b"HTTP/1.0",
                proto::http_metadata::Version::Http11 => b"HTTP/1.1",
            },
            None => return Ok(None),
        };

        // Infer the status code from the given error
        let status_code = u32::from(
            error
                .as_ref()
                .map(|error| error.kind.into())
                .unwrap_or(*status_code),
        )
        .to_string()
        .into_bytes();

        // Convert the error into body
        let body = error
            .as_ref()
            .and_then(|error| error.message.as_ref())
            .map(|message| message.as_bytes());

        // Update headers
        {
            let connection = "Keep-Alive";
            let unique = true;
            headers.insert("Connection".into(), connection.to_string(), unique);
        }
        {
            let content_length = body
                .map(|body| dma_len(body.len()))
                .or(*content_length)
                .unwrap_or(0);
            let unique = true;
            headers.insert("Content-Length".into(), content_length.to_string(), unique);
        }

        // Calculate the buffer size
        // [VERSION] [STATUS_CODE]\n[HEADERS]\n
        let buf_size = version.len() + 1 + status_code.len() + 1 + headers.buf_size + 2;

        // Get a buffer
        let file = self.core.filesystem.get_mut(file);
        file.write_buffer_with(|buf| {
            buf.reserve(buf_size);

            // Write status line
            buf.put_slice(version);
            buf.put_u8(b' ');
            buf.put_slice(&status_code);
            buf.put_slice(NEWLINE);

            // Write headers
            for (key, value) in headers.data.iter() {
                buf.put_slice(key.as_bytes());
                buf.put_slice(b": ");
                buf.put_slice(value.as_bytes());
                buf.put_slice(NEWLINE);
            }
            buf.put_slice(NEWLINE);

            // Write error-body
            if let Some(body) = body {
                buf.put_slice(body);
            }
        });

        // Flush the buffer
        if flush {
            file.flush().await?;
        }

        // Write body (user-defined)
        Ok(Some(()))
    }

    async fn write_http_headers(&mut self, error: Option<Error>, flush: bool) -> Result<(), Error> {
        match self.try_write_http_headers(error, flush).await? {
            Some(()) => Ok(()),
            None => Err(Error {
                kind: ErrorKind::Io(IoErrorKind::UnexpectedEof),
                message: Some("Already sent".into()),
            }),
        }
    }
}
