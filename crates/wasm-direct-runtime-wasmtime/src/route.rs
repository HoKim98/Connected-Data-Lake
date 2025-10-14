use std::{fmt, io};

use regex::Regex;
use url::Url;
use wasm_direct_bindgen_abi_wasmtime::bindings::proto::http::Method;

#[derive(Debug)]
pub(crate) struct HttpRoute<'a> {
    pub(crate) method: &'a Method,
    pub(crate) url: &'a Url,
}

impl fmt::Display for HttpRoute<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let &Self { method, url } = self;
        write!(f, "{method} {url}")
    }
}

#[derive(Debug)]
pub(crate) struct HttpRoutePattern {
    methods: Vec<Method>,
    path: Regex,
}

impl HttpRoutePattern {
    pub(crate) fn new(methods: Vec<Method>, route: String) -> io::Result<Self> {
        Ok(Self {
            methods,
            path: Regex::new(&route).map_err(|error| {
                let kind = io::ErrorKind::InvalidData;
                let error = format!("Invalid route pattern: {error}");
                io::Error::new(kind, error)
            })?,
        })
    }

    pub(crate) fn contains(&self, route: &HttpRoute) -> bool {
        let Self { methods, path } = self;

        (methods.is_empty() || methods.iter().any(|method| method == route.method))
            && path.is_match(route.url.path())
    }
}
