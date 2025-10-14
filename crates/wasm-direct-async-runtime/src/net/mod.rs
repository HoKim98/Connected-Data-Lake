pub(crate) mod socket;
mod tcp;

// Re-export the std features
pub use ::std::net::{Shutdown, SocketAddr};

pub use self::tcp::{TcpListener, TcpStream};
