pub(crate) mod p2;

#[derive(Debug, Default)]
pub(crate) struct Store {
    pub(crate) p2: self::p2::Store,
}

impl Store {
    pub(super) fn clear(&mut self) {
        self.p2.clear();
    }
}
