pub(crate) mod http;

#[derive(Debug, Default)]
pub(crate) struct Store {
    pub(crate) http: self::http::Store,
}

impl Store {
    pub(super) fn clear(&mut self) {
        self.http.clear();
    }
}
