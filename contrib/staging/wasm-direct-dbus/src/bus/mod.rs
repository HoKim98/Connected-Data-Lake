//! One connection to a message bus of D-Bus over a unix socket of
//! wasm-direct-core eDMA.

mod consts;

use alloc::{collections::VecDeque, string::String, vec::Vec};

use wasm_direct_core::{
    builtins::socket,
    error::bail,
    fd::{AsRawFd, OwnedFd},
    path::PathBuf,
    result::Result,
};

use crate::message::Message;

use self::consts::{
    ADDRESSES, AUTH, BEGIN, BUS, BUS_PATH, CHUNK, DATA, DIGITS, ESCAPE, HELLO,
    HEX, KEY, LINE, OK, PAIRS, UNIX,
};

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이
// 아이콘을 가져야 한다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
// 가능하고, 예외는 없다."
/// One connection to a message bus of D-Bus (the D-Bus Specification,
/// Authentication Protocol and Message Bus Specification) over a unix
/// socket of wasm-direct-core: authenticated through the credentials of its
/// socket and named by the bus, it sends messages under its own serials
/// and reads each message the bus hands it through eDMA reads, so a
/// connection with nothing to read spends zero CPU. The task that holds it
/// owns it: the methods take it mutably.
pub struct Bus {
    socket: OwnedFd,
    name: String,
    serial: u32,
    read: Vec<u8>,
    held: VecDeque<Message>,
}

impl Bus {
    /// Connects to the first bus of `address` that answers (the form of
    /// `DBUS_SESSION_BUS_ADDRESS`: addresses apart by `;`, each
    /// `unix:path=<socket>` with its value escaped by `%`), authenticates
    /// and takes its unique name; the fault of the last socket answers when
    /// none connects, and an address with no `unix:path=` answers
    /// `Unsupported`: the abstract namespace of Linux names a socket by a
    /// leading NUL byte, which a path of wasm-direct-core never holds, and
    /// the transports over TCP carry no credentials of a socket for
    /// `EXTERNAL`. A bus that turns the authentication down answers
    /// `PermissionDenied`.
    pub async fn open(address: &str) -> Result<Self> {
        let mut paths = address.split(ADDRESSES).filter_map(|one| {
            let pairs = one.strip_prefix(UNIX)?;
            pairs.split(PAIRS).find_map(|pair| pair.strip_prefix(KEY))
        });
        let mut fault = None;
        let socket = loop {
            let Some(path) = paths.next() else {
                match fault {
                    Some(fault) => return Err(fault),
                    None => bail!(Unsupported, "the bus address {address}"),
                }
            };
            match socket::connect_unix(&unescape(path)?).await {
                Ok(socket) => break socket,
                Err(error) => fault = Some(error),
            }
        };
        socket::send_exact(Vec::from(AUTH), socket.as_raw_fd()).await?;
        let mut lines = Vec::new();
        'accepted: loop {
            let mut bytes = Vec::new();
            if socket::recv(socket.as_raw_fd(), &mut bytes, CHUNK, true).await?
                == 0
            {
                bail!(ConnectionReset, "the bus ends the authentication");
            }
            lines.extend_from_slice(&bytes);
            while let Some(end) =
                lines.windows(LINE.len()).position(|window| window == LINE)
            {
                let line = lines.drain(..end + LINE.len()).collect::<Vec<_>>();
                if line.starts_with(OK) {
                    break 'accepted;
                }
                if !line.starts_with(DATA) {
                    let line = String::from_utf8_lossy(&line);
                    bail!(
                        PermissionDenied,
                        "the bus answers {}",
                        line.trim_end()
                    );
                }
            }
        }
        socket::send_exact(Vec::from(BEGIN), socket.as_raw_fd()).await?;
        let mut bus = Self {
            socket,
            name: String::new(),
            serial: 0,
            read: Vec::new(),
            held: VecDeque::new(),
        };
        let mut named = bus
            .call(&Message::call(BUS, BUS_PATH, BUS, HELLO, ""))
            .await?;
        if !named.error_name().is_empty() {
            bail!(PermissionDenied, "the bus answers {}", named.error_name());
        }
        bus.name = named.read_string()?;
        Ok(bus)
    }

    /// The unique name the bus gave the connection.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Sends `message` under the next serial of the connection and answers
    /// that serial.
    pub async fn send(&mut self, message: &Message) -> Result<u32> {
        self.serial = self.serial.wrapping_add(1).max(1);
        socket::send_exact(message.bytes(self.serial), self.socket.as_raw_fd())
            .await?;
        Ok(self.serial)
    }

    /// Sends the method call `message` and answers its reply, a method
    /// return or an error that `Message::error_name` names; each other
    /// message read on the way waits for `next` in its order.
    pub async fn call(&mut self, message: &Message) -> Result<Message> {
        let serial = self.send(message).await?;
        loop {
            let read = self.read().await?;
            if read.reply_serial() == serial {
                return Ok(read);
            }
            self.held.push_back(read);
        }
    }

    /// Answers the next message the bus hands the connection: a method
    /// call, a signal or a reply to a message of `send`.
    pub async fn next(&mut self) -> Result<Message> {
        match self.held.pop_front() {
            Some(message) => Ok(message),
            None => self.read().await,
        }
    }

    /// Reads the next message of the socket through eDMA reads; the end of
    /// the connection answers `ConnectionReset`.
    async fn read(&mut self) -> Result<Message> {
        loop {
            if let Some((message, used)) = Message::parse(&self.read)? {
                self.read.drain(..used);
                return Ok(message);
            }
            let mut bytes = Vec::new();
            let fd = self.socket.as_raw_fd();
            if socket::recv(fd, &mut bytes, CHUNK, true).await? == 0 {
                bail!(ConnectionReset, "the bus of {} ends", self.name);
            }
            self.read.extend_from_slice(&bytes);
        }
    }

    /// Closes the connection through one eDMA work.
    pub async fn close(self) -> Result<()> {
        self.socket.close().await
    }
}

/// The path of the value of a bus address, each `%` with its two hex digits
/// read as the byte they name; an escape out of that form or a path out of
/// UTF-8 answers `InvalidData`.
fn unescape(value: &str) -> Result<PathBuf> {
    let mut parts = value.split(ESCAPE);
    let mut bytes = Vec::from(parts.next().unwrap_or_default());
    for part in parts {
        let digits = part.get(..DIGITS).filter(|digits| {
            digits.bytes().all(|digit| digit.is_ascii_hexdigit())
        });
        let Some(Ok(byte)) =
            digits.map(|digits| u8::from_str_radix(digits, HEX))
        else {
            bail!(InvalidData, "an escape of the bus address value {value}");
        };
        bytes.push(byte);
        let rest = part.get(DIGITS..).unwrap_or_default();
        bytes.extend_from_slice(rest.as_bytes());
    }
    let Ok(path) = String::from_utf8(bytes) else {
        bail!(InvalidData, "the bus address value {value} out of UTF-8");
    };
    PathBuf::try_from(path.as_str())
}

#[cfg(all(test, target_os = "linux"))]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder, default::TryDefault, error::ErrorKind,
    };

    use super::*;

    /// A socket path where no bus listens.
    const ABSENT: &str = "unix:path=/run/user/1001/absent";

    /// The session bus of the user of the case behind an absent socket and
    /// an abstract one, its path escaped as a daemon may write it.
    const LISTED: &str = "unix:path=/run/user/1001/absent;unix:abstract=/a;\
                          unix:guid=0,path=%2frun%2Fuser/1001/bus";

    /// The session bus of the user of the case.
    const SESSION: &str = "unix:path=/run/user/1001/bus";

    /// The error of the bus for a method it holds nowhere.
    const UNKNOWN: &str = "org.freedesktop.DBus.Error.UnknownMethod";

    /// An address of another transport or of the abstract namespace answers
    /// `Unsupported`, an absent socket `NotFound` and an escape out of form
    /// `InvalidData`; a list of addresses reaches the first bus that answers
    /// through its escaped path; on the session bus a connection takes a
    /// unique name, the bus answers its
    /// identifier of 32 hex digits and an error for an absent method, and a
    /// call of one connection reaches another, which answers it.
    #[test]
    fn calls_reach_the_bus_and_its_peers() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            for other in ["tcp:host=localhost,port=1", "unix:abstract=/tmp/a"] {
                let other = Bus::open(other).await.err().unwrap();
                assert_eq!(*other.kind(), ErrorKind::Unsupported);
            }
            let absent = Bus::open(ABSENT).await.err().unwrap();
            assert_eq!(*absent.kind(), ErrorKind::NotFound);
            for cut in
                ["unix:path=/run%2", "unix:path=/run%+f", "unix:path=%ff"]
            {
                let cut = Bus::open(cut).await.err().unwrap();
                assert_eq!(*cut.kind(), ErrorKind::InvalidData);
            }
            let listed = Bus::open(LISTED).await.unwrap();
            assert!(listed.name().starts_with(':'));
            listed.close().await.unwrap();
            let mut one = Bus::open(SESSION).await.unwrap();
            assert!(one.name().starts_with(':'));
            let id = Message::call(BUS, BUS_PATH, BUS, "GetId", "");
            let mut id = one.call(&id).await.unwrap();
            assert_eq!(id.read_string().unwrap().len(), 32);
            let absent = Message::call(BUS, BUS_PATH, BUS, "Absent", "");
            let absent = one.call(&absent).await.unwrap();
            assert_eq!(absent.error_name(), UNKNOWN);
            let mut two = Bus::open(SESSION).await.unwrap();
            let mut ask = Message::call(one.name(), "/a", "a.b", "Ask", "i");
            ask.int32(5);
            let serial = two.send(&ask).await.unwrap();
            let mut asked = loop {
                let read = one.next().await.unwrap();
                if read.member() == "Ask" {
                    break read;
                }
            };
            assert_eq!(asked.read_int32().unwrap(), 5);
            assert_eq!(asked.sender(), two.name());
            let mut answer = asked.reply("s");
            answer.string("five");
            one.send(&answer).await.unwrap();
            let mut answered = loop {
                let read = two.next().await.unwrap();
                if read.reply_serial() == serial {
                    break read;
                }
            };
            assert_eq!(answered.read_string().unwrap(), "five");
            one.close().await.unwrap();
            two.close().await.unwrap();
        });
    }
}
