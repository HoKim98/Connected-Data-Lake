//! The client side of a TLS 1.3 connection (RFC 8446) over one TCP connection
//! of wasm-direct-core eDMA: TLS_AES_128_GCM_SHA256, x25519 and RSA
//! certificates.

mod consts;
pub mod receiver;
pub mod sender;

use alloc::{vec, vec::Vec};
use core::net::SocketAddr;

use ring::hmac::{HMAC_SHA256, Key, sign};
use wasm_direct_core::{
    builtins,
    digest::{Context, SHA256},
    error::{ErrorKind, bail},
    fd::{AsRawFd, OwnedFd, RawFd},
    primitive::{Primitive, U64Primitive},
    result::Result,
};

use crate::{
    certificate::Certificate, hello::Hello, record::Record, schedule::Schedule,
};

use self::{
    consts::{
        CERTIFICATE, CERTIFICATE_REQUEST, CHANGE_CIPHER_SPEC,
        CLIENT_APPLICATION, CLIENT_HANDSHAKE, ENCRYPTED_EXTENSIONS, FINISHED,
        FINISHED_LABEL, HANDSHAKE, HANDSHAKE_HEADER, HEADER, LEGACY_RECORD,
        MESSAGE, PAIR, RECORD, RSA_PSS_RSAE_SHA256, SECRET, SERVER_APPLICATION,
        SERVER_CONTEXT, SERVER_HANDSHAKE, SERVER_SIGNATURE, SPACE, SPACES, U8,
        U16, U24,
    },
    receiver::Receiver,
    sender::Sender,
};

// 교시: "wasm-direct-store, wasm-direct-tls, wasm-direct-webui 도 다 니놈들이
// 만든 것이다. 원칙을 적용하도록 처음부터 다시 작성해라."
/// The client side of a TLS 1.3 connection after its handshake: its
/// receiving half, which keeps the TCP descriptor, and its sending half,
/// each with the record protection of its direction of application data.
pub struct Client {
    receiver: Receiver,
    sender: Sender,
}

impl Client {
    // 교시: "쿠버네티스와의 통신 자체는 내가 기존에 말한 방식 그대로, 프로세스
    // 생성 없이 한다."
    /// Connects to the server `host` at `address` through eDMA and completes
    /// the handshake: the server chain names `host` and leads up to one of
    /// the DER certificates `authorities`, its handshake signature covers the
    /// transcript under rsa_pss_rsae_sha256, and its Finished matches the
    /// transcript. A CertificateRequest takes an empty Certificate. A server
    /// outside these answers invalid data.
    pub async fn connect(
        address: SocketAddr,
        host: &str,
        authorities: &[Vec<u8>],
    ) -> Result<Self> {
        let fd = builtins::socket::connect_tcp(address).await?;
        Self::over(fd, host, authorities).await
    }

    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고, 예외는
    // 없다."
    /// Completes the handshake of `connect` over the connected TCP
    /// descriptor `fd`, so its owner may end the handshake through
    /// `builtins::socket::shutdown` of the descriptor in place of dropping
    /// the eDMA works in flight; a handshake that fails closes `fd` through
    /// eDMA ahead of its answer.
    pub async fn over(
        fd: OwnedFd,
        host: &str,
        authorities: &[Vec<u8>],
    ) -> Result<Self> {
        let raw = fd.as_raw_fd();
        match Self::handshake(raw, host, authorities).await {
            Ok((sending, receiving)) => {
                let sender = Sender::new(raw, sending);
                let receiver = Receiver::new(fd, receiving);
                Ok(Self { receiver, sender })
            }
            Err(error) => {
                let _ = fd.close().await;
                Err(error)
            }
        }
    }

    /// The handshake of `over` on the descriptor `fd`: answers the record
    /// protection of the application data the client sends and of the
    /// application data it receives.
    async fn handshake(
        fd: RawFd,
        host: &str,
        authorities: &[Vec<u8>],
    ) -> Result<(Record, Record)> {
        let hello = Hello::new(host).await?;
        let length = hello.len().try_to_u16().ok_or(ErrorKind::InvalidInput)?;
        let record = [
            &[HANDSHAKE][..],
            &LEGACY_RECORD,
            &length.to_be_bytes(),
            &hello,
        ]
        .concat();
        builtins::socket::send_exact(record, fd).await?;
        let mut transcript = Context::new(&SHA256);
        transcript.update(&hello);
        let mut reader = Reader {
            fd,
            pending: Vec::new(),
            record: None,
        };
        let server_hello = reader.message().await?;
        let schedule = hello.accept(&server_hello)?;
        transcript.update(&server_hello);
        let summary = transcript.clone().finish();
        let client = schedule.traffic(CLIENT_HANDSHAKE, summary.as_ref())?;
        let server = schedule.traffic(SERVER_HANDSHAKE, summary.as_ref())?;
        reader.record = Some(Record::new(&server)?);
        let extensions = reader.message().await?;
        body(&extensions, ENCRYPTED_EXTENSIONS)?;
        transcript.update(&extensions);
        let mut certificate = reader.message().await?;
        let mut request = None;
        if certificate.first() == Some(&CERTIFICATE_REQUEST) {
            let mut contents = body(&certificate, CERTIFICATE_REQUEST)?;
            request = Some(vector(&mut contents, U8)?.to_vec());
            transcript.update(&certificate);
            certificate = reader.message().await?;
        }
        let mut contents = body(&certificate, CERTIFICATE)?;
        vector(&mut contents, U8)?;
        let mut list = vector(&mut contents, U24)?;
        let mut chain = Vec::new();
        while !list.is_empty() {
            chain.push(Certificate::decode(vector(&mut list, U24)?)?);
            vector(&mut list, U16)?;
        }
        let (Some(leaf), Some(last)) = (chain.first(), chain.last()) else {
            bail!(InvalidData, "a Certificate of zero certificates");
        };
        if !leaf.named(host) {
            bail!(InvalidData, "a server certificate outside the name {host}");
        }
        for pair in chain.windows(PAIR) {
            if let [certificate, issuer] = pair {
                certificate.issued_by(issuer)?;
            }
        }
        let mut issued = false;
        for authority in authorities {
            let authority = Certificate::decode(authority)?;
            issued |= last.issued_by(&authority).is_ok();
        }
        if !issued {
            bail!(InvalidData, "a server chain outside its authorities");
        }
        transcript.update(&certificate);
        let summary = transcript.clone().finish();
        let signing = reader.message().await?;
        let contents = body(&signing, SERVER_SIGNATURE)?;
        let Some((&RSA_PSS_RSAE_SHA256, mut signature)) =
            contents.split_first_chunk::<U16>()
        else {
            bail!(InvalidData, "a handshake signature of another scheme");
        };
        let signature = vector(&mut signature, U16)?;
        let spaces = [SPACE; SPACES];
        let context = [&spaces, SERVER_CONTEXT, &[u8::MIN], summary.as_ref()];
        leaf.signed(&context.concat(), signature)?;
        transcript.update(&signing);
        let finished = reader.message().await?;
        let key: [u8; SECRET] = Schedule::expand(&server, FINISHED_LABEL)?;
        let summary = transcript.clone().finish();
        let tag = sign(&Key::new(HMAC_SHA256, &key), summary.as_ref());
        if body(&finished, FINISHED)? != tag.as_ref() {
            bail!(InvalidData, "a server Finished of another transcript");
        }
        transcript.update(&finished);
        let summary = transcript.clone().finish();
        let master = schedule.next()?;
        let application =
            master.traffic(CLIENT_APPLICATION, summary.as_ref())?;
        let receiver = master.traffic(SERVER_APPLICATION, summary.as_ref())?;
        let mut sender = Record::new(&client)?;
        if let Some(context) = request {
            let count =
                context.len().try_to_u8().ok_or(ErrorKind::InvalidData)?;
            let contents = [&[count][..], &context, &[u8::MIN; U24]].concat();
            let certificate = handshake(CERTIFICATE, &contents);
            let record = sender.seal(HANDSHAKE, &certificate)?;
            builtins::socket::send_exact(record, fd).await?;
            transcript.update(&certificate);
        }
        let key: [u8; SECRET] = Schedule::expand(&client, FINISHED_LABEL)?;
        let summary = transcript.finish();
        let tag = sign(&Key::new(HMAC_SHA256, &key), summary.as_ref());
        let record =
            sender.seal(HANDSHAKE, &handshake(FINISHED, tag.as_ref()))?;
        builtins::socket::send_exact(record, fd).await?;
        Ok((Record::new(&application)?, Record::new(&receiver)?))
    }

    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고, 예외는
    // 없다."
    /// Sends the closing alert of the client and closes the descriptor.
    pub async fn close(self) -> Result<()> {
        self.sender.close().await?;
        self.receiver.close().await
    }

    /// Receives the contents of the next application data record through
    /// eDMA, the handshake records after the handshake passed, and answers
    /// zero contents once the server sends its closing alert. Another alert
    /// answers invalid data.
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        self.receiver.recv().await
    }

    /// Sends `bytes` as application data records of at most 2^14 bytes each
    /// through eDMA.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        self.sender.send(bytes).await
    }

    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
    // 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
    // 작업 큐를 구성해 처리해야 한다."
    /// Answers the receiving half and the sending half of the connection, so
    /// one task receives while another sends.
    pub fn split(self) -> (Receiver, Sender) {
        (self.receiver, self.sender)
    }
}

/// The handshake messages of a server in arrival order, assembled from its
/// records.
struct Reader {
    fd: RawFd,
    pending: Vec<u8>,
    record: Option<Record>,
}

impl Reader {
    /// Answers the next handshake message, read through as many records as
    /// it spans; change_cipher_spec records pass. A message over 64 KiB and a
    /// record of another type answer invalid data.
    async fn message(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(header) = self.pending.first_chunk::<HANDSHAKE_HEADER>()
            {
                let end = HANDSHAKE_HEADER + length(&header[U8..]);
                if end > MESSAGE {
                    bail!(InvalidData, "a handshake message of {end} bytes");
                }
                if self.pending.len() >= end {
                    return Ok(self.pending.drain(..end).collect());
                }
            }
            let mut record = read(self.fd).await?;
            let (kind, contents) = match (record[usize::MIN], &mut self.record)
            {
                (CHANGE_CIPHER_SPEC, _) => continue,
                (_, Some(protection)) => protection.open(&mut record)?,
                (kind, None) => (kind, &record[HEADER..]),
            };
            if kind != HANDSHAKE {
                bail!(
                    InvalidData,
                    "a TLS record of type {kind} in a handshake"
                );
            }
            self.pending.extend_from_slice(contents);
        }
    }
}

/// The body of the handshake message `message` of the type `kind`. A message
/// of another type answers invalid data.
fn body(message: &[u8], kind: u8) -> Result<&[u8]> {
    match message.split_at_checked(HANDSHAKE_HEADER) {
        Some((header, body)) if header[usize::MIN] == kind => Ok(body),
        _ => bail!(InvalidData, "a handshake message outside type {kind}"),
    }
}

/// The handshake message of the type `kind` and the body `body`.
fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = body.len().to_u64().to_be_bytes();
    [&[kind], &length[size_of::<u64>() - U24..], body].concat()
}

/// The big-endian number of the bytes `bytes`.
fn length(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .fold(usize::MIN, |len, byte| len << u8::BITS | usize::from(*byte))
}

/// Reads the next record of `fd` through eDMA, its header and its body. A
/// body of zero bytes or over 2^14 + 256 bytes answers invalid data.
async fn read(fd: RawFd) -> Result<Vec<u8>> {
    let mut record = vec![u8::MIN; HEADER];
    builtins::socket::recv_buf_exact(fd, &mut record).await?;
    record.resize(record_end(&record)?, u8::MIN);
    builtins::socket::recv_buf_exact(fd, &mut record[HEADER..]).await?;
    Ok(record)
}

/// Answers the end of the record described by its complete header.
fn record_end(header: &[u8]) -> Result<usize> {
    let len = length(&header[HEADER - U16..HEADER]);
    if len == usize::MIN || len > RECORD {
        bail!(InvalidData, "a TLS record of {len} bytes");
    }
    Ok(HEADER + len)
}

/// Takes the next vector of `bytes` behind its length in `width` bytes. A
/// vector cut short answers an unexpected end.
fn vector<'b>(bytes: &mut &'b [u8], width: usize) -> Result<&'b [u8]> {
    let Some((length, rest)) = (*bytes).split_at_checked(width) else {
        bail!(UnexpectedEof, "a TLS vector length of {width} bytes");
    };
    let len = self::length(length);
    let Some((contents, rest)) = rest.split_at_checked(len) else {
        bail!(UnexpectedEof, "a TLS vector of {len} bytes");
    };
    *bytes = rest;
    Ok(contents)
}

#[cfg(test)]
mod cases {
    use alloc::{vec, vec::Vec};
    use core::net::SocketAddr;

    use ring::{
        agreement::{
            EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral,
        },
        hmac::{HMAC_SHA256, Key, sign},
        rand::SystemRandom,
        signature::{RSA_PSS_SHA256, RsaKeyPair},
    };
    use wasm_direct_core::{
        RuntimeBuilder,
        builtins::{pipe, socket},
        default::TryDefault,
        digest::{Context, SHA256},
        error::ErrorKind,
        fd::{IntoRawFd, RawFd},
        futures::future::join,
        result::Result,
    };

    use crate::{record::Record, schedule::Schedule};

    use super::{Client, handshake, read};

    // The RSA 2048 certificate authority `CN=a`, the server certificate
    // `CN=b` it signed for ip.example, 10.0.0.1 and relay.example, and the
    // PKCS#1 key of the server certificate, all made by OpenSSL.
    const AUTHORITY: &[u8] = b"\
        0\x82\x02\xc70\x82\x01\xaf\xa0\x03\x02\x01\x02\x02\x01\x010\x0d\x06\x09\
        *\x86H\x86\xf7\x0d\x01\x01\x0b\x05\x000\x0c1\x0a0\x08\x06\x03U\x04\x03\
        \x0c\x01a0\x20\x17\x0d261116155810Z\x18\x0f21261023155810Z0\x0c1\x0a0\
        \x08\x06\x03U\x04\x03\x0c\x01a0\x82\x01\x220\x0d\x06\x09*\x86H\x86\xf7\
        \x0d\x01\x01\x01\x05\x00\x03\x82\x01\x0f\x000\x82\x01\x0a\x02\x82\x01\
        \x01\x00\xc4\xf3\x84\x9ez(C\xdfY`\x1d\x5cbx\xd5\xb0^\xfd\xca\xa1%\xae\
        \x9e\x95\xa1*>\x7f\xac}JU\xf6\xa9s@\x0ep\x99\xfaMg%\x94\x15\x0f\x97\x91\
        \x85\x1c\xde\x98~\x97\xc9\xea\xcaM\xde\xe1<\x80\xf1(\x9e\xf7\xd1\x81\
        \x0b\xe6l\x07@f.\xc4\xef6\xde\x1b\xea2[G\x06\x15\x0c\xd5\x17\xa7\x0e4}\
        \xc0\xbb\x09\x8eM\xe8\x14G\xfem\xd5{\x82\xde\x10\xf6\xea\x878EB\xc2\x97\
        \xcc'6\x88\xe3ul\xa8v\xa1W\xcb\xd8A\x03\xb7@\xe7lL\x1b\xfc\xf2\x0b\x96\
        \x20{Op\x02\x5c!\xc0\x13u\xb5\xf5\x88\xebR!\x0ey\x1e\x1e\x87cs\xdc\x9d\
        \xfat(\xcd\xe2f\x91Y\x87\xa0M\xbcI\xc8xp\xb1\x1b\xfeY\xd4\xf3z<\x0b\x85\
        \xc0c\x13\x86\xb6\x1a\xc1X\xa5\x9f\x89\xf87G\xc1\xe9\x85\x995\x16\xca\
        \xaeHy\xc2\x12<\xa0\x9f\xce\xb5\xcf\xabs\xe4z\x94rg%\x10\xcaLV\xff\xb0\
        \xe8\x97\xa6\xf1\xb1\x8de\xab\x93N\x07e\xba\xb6*\x96!\xc5\x02\x03\x01\
        \x00\x01\xa32000\x0f\x06\x03U\x1d\x13\x01\x01\xff\x04\x050\x03\x01\x01\
        \xff0\x1d\x06\x03U\x1d\x0e\x04\x16\x04\x14\xad\xcf\xa0`xc\x97\x22\x0e\
        \xf2f\x93\xf9\x11\xa3\x10\xa6\x95\x12+0\x0d\x06\x09*\x86H\x86\xf7\x0d\
        \x01\x01\x0b\x05\x00\x03\x82\x01\x01\x00!X\x9f\x88\x8d\xb2D<?x+\x06\xc9\
        D7\xe2p\xf9@\xe9\x0fk\x8e\xab\xa7n',\xad\xd1\xf4N\xcdMd\xf7P.\xf7\x01\
        \xaf\x96\xbde\xe4\xe8\x07g\x12\xa5\x8a\xe2\xb5\xf9\xc6\xe1\x1c+\xe1\xf1\
        \xcf\x1b]\xf0\x8ck`\xdc\xf9\xec\xff\xe8\xd2\x0e\x06\x8e\xdd\x96\x1cZ\
        \x8a\x14\x7f\x14\x10\xd4s\x01L\xa6\x03,\x11\x02\x09\xf0\x9c\x09\xba\xc1\
        3\xef\x8b_\x1c\x1d\x22\xdc\xcc\xd4\xfd\xed\xa1l\x0dC\xcd\x06\x9a\xf5R\
        \x9d\x08\xda\x0d`D\xe8\xee\x9d=(\xc4\xa5\xb6\x1f\x85B\xb7\xa7\x97yj\x9a\
        |\x01\xf1\xbd\xb5\x92\xa9\xb2<\xb9\xe7wRC]\x0a\xda\xae\xc2\xf8\xb1\x8b2\
        \xb8\xae\xd6\x03\x99\x96\xcb\xac\xd1\x03\xc4\xb9B\x04u\xe9\xd9\xb5H\xbe\
        \xf3\xbf\xd0|\x20\x22\x8f\xa4\xdbr\xaa,\xc6_w\xce\x06F\x02NR\xcf'.}\xbb\
        \x84>\x1ak'>\xeb\x19\xfb\x84\xf5\x02\xe5G\xb4\xb8\xe2\x7f\x12nUmD\xaa*\
        \x5c\x13\xa1x\x10%\x93V\xaa\xcc9\xab\xe7\xcd2\x16\x0b}";
    const LEAF: &[u8] = b"\
        0\x82\x03\x030\x82\x01\xeb\xa0\x03\x02\x01\x02\x02\x01\x020\x0d\x06\x09\
        *\x86H\x86\xf7\x0d\x01\x01\x0b\x05\x000\x0c1\x0a0\x08\x06\x03U\x04\x03\
        \x0c\x01a0\x20\x17\x0d261116155810Z\x18\x0f21261023155810Z0\x0c1\x0a0\
        \x08\x06\x03U\x04\x03\x0c\x01b0\x82\x01\x220\x0d\x06\x09*\x86H\x86\xf7\
        \x0d\x01\x01\x01\x05\x00\x03\x82\x01\x0f\x000\x82\x01\x0a\x02\x82\x01\
        \x01\x00\xca\x0a\xd2\x01\xd0\xd8\x80\xa9\xdb\x0dN)\x90\xf7\xa3\x85\xeb\
        \x94Fo\xfe:o\x90\x16H\xdb\xa9R\xc6Y2\x1d\xd9\x85\x8c\xe84a\x12.7I\x1d>j\
        \xf4j\xa3P\xa9\xe5Dm\x95a\x95\xad\x86\xf6[\xbfp\xd3\x00\xc3\xb90\xdct\
        \xf07\xd1\x0aB\xfc\xc3\x9bX\x05x\xa8t\x80\x87\xa1y\x16\xc33x\x82}\x96;\
        \xbc\xc3\xce\x7fu\x95\x14U\xd2VY\xde\xa4}\xbd\x86O\x93\xa4\xf4\x22\x8cm\
        \xf7\xa8\x07\x1aA\xe4\xf7\x1c,f\x97:y\xaa0\xfe\x8f\xbb\xa5\xfa\x11\x9e&\
        /\x85\x8b]\xeeZ\x09\x90b\xb3\xb5\x90$\x0a\x16\xe4\xc6\xcf7\xea\x9aYa4\
        \x02!\x05\xc6\xe4\xfd\xdd\x0e\xe9An\xe2\xcd\x8bN\xc1\x81\xad\xa5\x82p\
        \x08\x01\x89\xf2\x9f\xc5\xffU/\x05|\x03\x96\x07\x86\xf0\x08\x81\xd1\xd8\
        \x0f\xdc)\xfb\xe1-\xf2=Y\x94\xbf\xcd0\x18\x20\x12\xcbH\xb6?\xddn4\x0dB&\
        \xc5\xed\x1d+\xee\x95\x86\xb4\x19}_\xa1\xf8\xdf\xb2@\x18\xc9\xb0!\xa1\
        \x1dK\x93\x02\x03\x01\x00\x01\xa3n0l0*\x06\x03U\x1d\x11\x04#0!\x82\x0ai\
        p.example\x87\x04\x0a\x00\x00\x01\x82\x0drelay.example0\x1d\x06\x03U\
        \x1d\x0e\x04\x16\x04\x146\xe8\x04\xcbx7\xd7\xed\x0d\x10t;g\xcb\x1b)x$8\
        \xcc0\x1f\x06\x03U\x1d#\x04\x180\x16\x80\x14\xad\xcf\xa0`xc\x97\x22\x0e\
        \xf2f\x93\xf9\x11\xa3\x10\xa6\x95\x12+0\x0d\x06\x09*\x86H\x86\xf7\x0d\
        \x01\x01\x0b\x05\x00\x03\x82\x01\x01\x00\x5cX0\xdd|\x84~\xfeS\xe6ZoKyT(\
        \xa5f|V\xa9\x89\xfcj\x10\x8a\x05\xedG\xdc\xf4|\x02^\xfc\x08\x99\xb9\xd1\
        \xa0\x8c^4\xb0\x1f\x92\xdaTxc\x0eYUi\x9c\xf7dq\x09\xc0\xb8N1{\xa1\x9e\
        \xe29T\x80\x1f\x22\xb2\x99Yw\xe9\xa9\x85\x1e\x95\x1b]^\xce\x9f\xddd\x17\
        $\xd1\x143Q52\x98c\xf0v\x0bapeW\xa3\xfb\xef\xcf\x08T\x06Vy\x0bk\xfc\xd5\
        D\x9c\xd22-\x15bK$#\x13{e\xfd#GM\x91\x88\x86\x9d\xef\x95\x7f\x0e\x9d\
        \xd1K\xda]k'c\xfb\xfd\xa4S\x06\xec\x7f\xd3v\x22\x17\xb6\xba\xcd\xf0\x07\
        &R?m\xac;\x808<6\x89\xbf\xbb\x1e\xfe\xf5G2\xf9c\xf2\xd2s\x1cN\xc1\xceQu\
        \x95C\x0ctg\x1cP\xf0\xba\x1c\x0as\x99\xcc\x91#\x99\x1c1\x8a\x922\xa45\
        \x7fY\xbbz\x9f{\xa7\xc4\x17\xbd\xd0\xe4\xe2_\x8b\x8a\x03\xf9\xd4\x80\
        \xd2\xe9\xe5\xae\xef\xd1)\xaf\x01\x1f\xd6\xfd\x5c<\xf9\xbd";
    const LEAF_KEY: &[u8] = b"\
        0\x82\x04\xa3\x02\x01\x00\x02\x82\x01\x01\x00\xca\x0a\xd2\x01\xd0\xd8\
        \x80\xa9\xdb\x0dN)\x90\xf7\xa3\x85\xeb\x94Fo\xfe:o\x90\x16H\xdb\xa9R\
        \xc6Y2\x1d\xd9\x85\x8c\xe84a\x12.7I\x1d>j\xf4j\xa3P\xa9\xe5Dm\x95a\x95\
        \xad\x86\xf6[\xbfp\xd3\x00\xc3\xb90\xdct\xf07\xd1\x0aB\xfc\xc3\x9bX\x05\
        x\xa8t\x80\x87\xa1y\x16\xc33x\x82}\x96;\xbc\xc3\xce\x7fu\x95\x14U\xd2VY\
        \xde\xa4}\xbd\x86O\x93\xa4\xf4\x22\x8cm\xf7\xa8\x07\x1aA\xe4\xf7\x1c,f\
        \x97:y\xaa0\xfe\x8f\xbb\xa5\xfa\x11\x9e&/\x85\x8b]\xeeZ\x09\x90b\xb3\
        \xb5\x90$\x0a\x16\xe4\xc6\xcf7\xea\x9aYa4\x02!\x05\xc6\xe4\xfd\xdd\x0e\
        \xe9An\xe2\xcd\x8bN\xc1\x81\xad\xa5\x82p\x08\x01\x89\xf2\x9f\xc5\xffU/\
        \x05|\x03\x96\x07\x86\xf0\x08\x81\xd1\xd8\x0f\xdc)\xfb\xe1-\xf2=Y\x94\
        \xbf\xcd0\x18\x20\x12\xcbH\xb6?\xddn4\x0dB&\xc5\xed\x1d+\xee\x95\x86\
        \xb4\x19}_\xa1\xf8\xdf\xb2@\x18\xc9\xb0!\xa1\x1dK\x93\x02\x03\x01\x00\
        \x01\x02\x82\x01\x00\x1e\x19\x1c\x8d\xde\xb1\xd2\x00\xfb\xbb\xf0\xaf\
        \xea\x83\xa9\x9d\x92\xa9\xa5\x10\x9b\xfb\xd2\x90\xd1q\x0b\x20\x1fO\xa3\
        \x0b\xff<_S\xcdg\xb8*@.F;\x10\x08X\xde\xe5\xf3gK\xdb4\xc3\xf3$\x9c\x14%\
        \xf1'\x04\xc4\xba1n\x0e$Y[K\xc5]T\xfbX\x9ct\xb1c\xf7\x1c[\xe5X\x9d\xb4Q\
        b\x02\x8a\xd5\xf0\xa2w\x8dg\xde\xbf\x02ud\x0f\x90\x83\x94\xd2FU\x0c\x84\
        \x20G\x8b\x82\xf6\x0e\x8f\xbd=I\xa1\x15]\xe6\x99\x8ao\x1dn\xf3\x97\xc2m\
        >\xeb\xa3\x82\xc3\x9c\xd6\x17-\x18\xf6\xf9D\xd2\xd9\x1bj\xf7\x15\xbf\
        \xa2\xe5\xb9\x0c\x0e\xc3\xed\xfdp\xb03\x0f\xe5\x0e?m\x85\x22\xeb\x1c\
        \x83\x92R\xf2\xf5\x1ct\xbf_[\xfd\x00\x9c@\x10\xd6\xe33\xb4\xe0lH\xf1NW\
        \x83\xea\xf1\xa8\xbbW\x00_\xa1\xb6\x92L^A\xba:b\x0b3\x8c\xe0\x00\x07\
        \xa9>\x8f\xd3?\xc8O+\x00<\xf2C\x99\xb3\xb6y\xf7L(E\xde\xf1\x8f\x02\x9a\
        \xf5=\xb5D\xb8\xca\xf4\x19\x02\x81\x81\x00\xed\x0b\xac\xfa\x05\xcf\x94K\
        P\x87\x91\xc5\x88\x18{\xf1\x14\xe6\xb3\xe7\x90\x94\x031\x13I\x13\xac\
        \x8c\xf9\x0bI\x18\xc7\xf2\x97\xb1p\xd0#\xe8\x9f=\xd5\xc6\xf3\x7f\xc9\
        \x92H\xe1\xe65\xe2\x1f\x84P\xc3\x91\x19\xe2x\x12Q\x8d\xa7\x9b\x0b*\x9e\
        \xc6\xf4\xee\xca\xff\xac\x8aX\xca9]\x80-\x88\xe0`5\x90r\xba\x13fU+\x1b\
        \x1e\xddw\xb9\xf2\xbc\xf0m\x9f\xdc3\x87\xc6\xf5\xd2~k\x04\xf8\xfc\x9b\
        \x0c\xcb\xfd\xf2\x05\x09\xc6oK\x92\x1a\x9d\x02\x81\x81\x00\xda2\xa0Kh@\
        \xb5.\xb4[\x8b\x89\xa6%\xd3z\x07yq\xa4\x8d\x82\x89\x14\x1d\x99\xad\xaf\
        \xb7,1\xce@\xbe\xb9\xc9U\xffj\xd6\xa4H\xbe\xd5l1\x08#'\xcf\x12\x22\xa0\
        \xd0[\x99\x1f\x19s\x8a\xbb\xe0l\x92s\xb8\xa3\xdd\x1f\xb7\x01r\xdfg\x0b\
        \x84&p\x5c\x09\xe63|\xd1=\x05\x96q\xbe\x05v\x1b\x8e4r{\xc1\xbb7e\x08\
        \x03}\xfcN\xcb\xa2\xc4\xab\xfb\x13v4:\xe9\xe0\xd6]\xe8\x1e\x91b\xa7\xf2\
        \xbb\x80O\xef\x02\x81\x80M\xbcjy\x83\xb6S7o\xadE\xcc\xb5\x98\xf1\xecY\
        \xa2^\x95.\x00\x9c\x1bW\xeb\xbb\x1b\xf7\x0f$\xf8O\xbc\x22~D\x9enc\x98A\
        \xc0\x91~\xb1\x13\xd3\x12\xb9\xfb\xfa\xf6\xe8\xb4\xd5;w&\xfa\x8a\x1e>C\
        \xa8d\xb2\x9f\xb2\xd6g\x00\xa3\xde\xc6\x81\xda\xcc\xcbd\x8c\x99\x20U\
        \xa6\xdff1|\xae0\xf6z/\xac\xb1.\x87\xb8\xdf5\xbe\xd2\xf4}\xce\x18T\xd3\
        \x00\xb8\x9cx\x00\xff6\x09\xb8L\x0b6C\xc2cu0\xf0\xb1\x02\x81\x81\x00\
        \xcb\xb04\xf9\x0f\xe2P\x00\xc0w1\x04\x97hzIQN\xeaj}{\x9c\xf1}Lg\xda?\
        \xb9n\xe9&\x81\xa57\xb1#\x15\x9e7\x90}-\x08\xa9\xa0\xfa\x08\x80\x82bw\
        \x12\xea_?\xab\xe7\xb3[\xfd}\xfd\x1d0\x010<\x19\xff\xad7\xa5\x9f\x17\
        \x876\x9e\x84\xd33\xbfR(\x8f\xdd\xc8bf\x00\xc2jv\xc5d\x88\x0ex\x00\xc5\
        \x81U\x0b\xc2\x96\xd0d\x9eSl\xf0\x8c\x83n\xae\xe8\x0e\x93\xd0mQ\xd6\x8c\
        ~\xc2\xa2[\x02\x81\x80\x20\xe4d\x12\xe4\x0aV\xb3\xf9\x0b$\xdb&\xee\xd0\
        \x87\x1d\xbf\x89\xe4\xf7\x08\x1d6~\x1b\x8f\xb0\x1a\x08\xfc\xab\x02^\xfe\
        @~\xcd\x8d\xc3\x22\xfd)6\x9a8\xe1\x91\xd0\xa9\xc0\xc0;p\x9f\x09\x87\xcb\
        \xf8\xa6\xd9\xbb\x8a\x86\x8a\xa8\xd1\xab\x95E\xcb\xf0\xf5\x96\xb0\x7f-K\
        \xe5\xfaM\x16p\xf0\x98\xfa9\x83$;\x1a\x09\xe0\xb7\xc7\x0fF\xa1{)\x1f\
        \xb3\xab\xf1D\xdc\x17_\xb6\xa6\xd0\xfa\x18\x9a.n\xef5\xbe\x1b\x20\xe3\
        \x04\xe8\xafRB\xfe";

    /// Serves one TLS 1.3 handshake of `LEAF` with a CertificateRequest on
    /// `fd`, answers the application data of the client with a
    /// NewSessionTicket, `pong` and the closing alert, and answers the
    /// application data it received.
    async fn serve(fd: RawFd) -> Result<Vec<u8>> {
        let hello = read(fd).await?;
        let hello = &hello[5..];
        let random = SystemRandom::new();
        let key = EphemeralPrivateKey::generate(&X25519, &random).unwrap();
        let share = key.compute_public_key().unwrap();
        let server_hello = [
            &[0x02, 0x00, 0x00, 0x56, 0x03, 0x03][..],
            &[0; 32],
            b"\x00\x13\x01\x00\x00\x2e\x00\x2b\x00\x02\x03\x04",
            b"\x00\x33\x00\x24\x00\x1d\x00\x20",
            share.as_ref(),
        ]
        .concat();
        let peer = UnparsedPublicKey::new(&X25519, &hello[hello.len() - 32..]);
        let schedule = agree_ephemeral(key, &peer, Schedule::new).unwrap()?;
        let mut transcript = Context::new(&SHA256);
        transcript.update(hello);
        transcript.update(&server_hello);
        let start = transcript.clone().finish();
        let client = schedule.traffic(b"c hs traffic", start.as_ref())?;
        let server = schedule.traffic(b"s hs traffic", start.as_ref())?;
        let extensions = handshake(8, &[0, 0]);
        let request =
            handshake(13, b"\x00\x00\x08\x00\x0d\x00\x04\x00\x02\x08\x04");
        let entry = [&handshake(0, LEAF)[1..], &[0, 0]].concat();
        let list = [&[0][..], &handshake(0, &entry)[1..]].concat();
        let certificate = handshake(11, &list);
        for message in [&extensions, &request, &certificate] {
            transcript.update(message);
        }
        let summary = transcript.clone().finish();
        let spaces = [0x20; 64];
        let context = [
            &spaces[..],
            b"TLS 1.3, server CertificateVerify",
            &[0],
            summary.as_ref(),
        ];
        let pair = RsaKeyPair::from_der(LEAF_KEY).unwrap();
        let mut signature = vec![0; pair.public().modulus_len()];
        let content = context.concat();
        pair.sign(&RSA_PSS_SHA256, &random, &content, &mut signature)
            .unwrap();
        let scheme =
            [&[0x08, 0x04][..], &handshake(0, &signature)[2..]].concat();
        let signing = handshake(15, &scheme);
        transcript.update(&signing);
        let key: [u8; 32] = Schedule::expand(&server, b"finished")?;
        let summary = transcript.clone().finish();
        let tag = sign(&Key::new(HMAC_SHA256, &key), summary.as_ref());
        let finished = handshake(20, tag.as_ref());
        transcript.update(&finished);
        let full = transcript.clone().finish();
        let mut sealer = Record::new(&server)?;
        let first = [extensions, request, certificate].concat();
        for record in [
            [&[22, 3, 3][..], &handshake(0, &server_hello)[2..]].concat(),
            vec![20, 3, 3, 0, 1, 1],
            sealer.seal(22, &first)?,
            sealer.seal(22, &signing)?,
            sealer.seal(22, &finished)?,
        ] {
            socket::send_exact(record, fd).await?;
        }
        let mut opener = Record::new(&client)?;
        let mut record = read(fd).await?;
        let (kind, empty) = opener.open(&mut record)?;
        assert_eq!((kind, empty), (22, &[11, 0, 0, 4, 0, 0, 0, 0][..]));
        transcript.update(empty);
        let key: [u8; 32] = Schedule::expand(&client, b"finished")?;
        let tag =
            sign(&Key::new(HMAC_SHA256, &key), transcript.finish().as_ref());
        let mut record = read(fd).await?;
        let (kind, finished) = opener.open(&mut record)?;
        assert_eq!((kind, finished), (22, &handshake(20, tag.as_ref())[..]));
        let master = schedule.next()?;
        let secret = master.traffic(b"c ap traffic", full.as_ref())?;
        let mut opener = Record::new(&secret)?;
        let secret = master.traffic(b"s ap traffic", full.as_ref())?;
        let mut sealer = Record::new(&secret)?;
        let mut record = read(fd).await?;
        let (kind, ping) = opener.open(&mut record)?;
        assert_eq!(kind, 23);
        let ping = ping.to_vec();
        for (kind, contents) in
            [(22, &[4, 0, 0, 0][..]), (23, b"pong"), (21, &[1, 0])]
        {
            socket::send_exact(sealer.seal(kind, contents)?, fd).await?;
        }
        let mut record = read(fd).await?;
        let closing = opener.open(&mut record)?;
        assert_eq!(closing, (21, &[1, 0][..]));
        Ok(ping)
    }

    #[test]
    fn connections_of_a_server() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_302));
        runtime.block_on(async {
            let listener = socket::bind_tcp(address).await.unwrap();
            let listener = listener.into_raw_fd();
            socket::listen(listener, 8).await.unwrap();
            let authorities = [AUTHORITY.to_vec()];
            let client = async {
                let host = "relay.example";
                let client = Client::connect(address, host, &authorities);
                let mut client = client.await.unwrap();
                client.send(b"ping").await.unwrap();
                let pong = client.recv().await.unwrap();
                let closed = client.recv().await.unwrap();
                client.close().await.unwrap();
                (pong, closed)
            };
            let server = async {
                let own = socket::accept(listener).await.unwrap().into_raw_fd();
                let ping = serve(own).await.unwrap();
                pipe::close(own).await.unwrap();
                ping
            };
            let ((pong, closed), ping) = join(client, server).await;
            assert_eq!(ping, b"ping");
            assert_eq!(pong.as_deref(), Some(&b"pong"[..]));
            assert_eq!(closed, None);
            for (host, authority) in
                [("other.example", AUTHORITY), ("relay.example", LEAF)]
            {
                let authorities = [authority.to_vec()];
                let client = Client::connect(address, host, &authorities);
                let server = async {
                    let own = socket::accept(listener).await.unwrap();
                    let own = own.into_raw_fd();
                    let answer = serve(own).await.map(|_| ());
                    pipe::close(own).await.unwrap();
                    answer
                };
                let (client, server) = join(client, server).await;
                let client = client.map(|_| ()).map_err(|error| *error.kind());
                assert_eq!(client, Err(ErrorKind::InvalidData));
                assert!(server.is_err());
            }
            pipe::close(listener).await.unwrap();
        });
    }
}
