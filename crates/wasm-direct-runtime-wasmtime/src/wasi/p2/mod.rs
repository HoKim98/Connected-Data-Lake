mod cli;
mod clocks;
mod filesystem;
mod http;
pub(crate) mod io;
pub(crate) mod random;
mod sockets;

#[derive(Debug, Default)]
pub(crate) struct Store {
    pub(crate) io: self::io::Store,
    pub(crate) random: self::random::Store,
}

impl Store {
    pub(super) fn clear(&mut self) {
        self.io.clear();
        self.random.clear();
    }
}
