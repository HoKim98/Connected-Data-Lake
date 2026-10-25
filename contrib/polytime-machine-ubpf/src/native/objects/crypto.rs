// SPDX-License-Identifier: MIT

use super::{Field, Layout, ObjectContext, ObjectHeap};
use std::{
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    string::String,
    vec,
    vec::Vec,
};

pub const CRYPTO_CREATE: u32 = 0x8000_0350;
pub const CRYPTO_ACQUIRE: u32 = 0x8000_0351;
pub const CRYPTO_RELEASE: u32 = 0x8000_0352;
pub const CRYPTO_ENCRYPT: u32 = 0x8000_0353;
pub const CRYPTO_DECRYPT: u32 = 0x8000_0354;

const PARAMETER_BYTES: usize = 408;

pub(super) struct Cipher {
    socket: OwnedFd,
    iv_size: usize,
    state_size: usize,
}

enum Failure {
    Errno(i32),
    Environment(String),
}

fn last_errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn terminated(bytes: &[u8]) -> Result<&[u8], Failure> {
    bytes
        .iter()
        .position(|&byte| byte == 0)
        .map(|end| &bytes[..end])
        .ok_or(Failure::Errno(libc::EINVAL))
}

fn bind_algorithm(algorithm: &[u8]) -> Result<OwnedFd, Failure> {
    // sockaddr_alg_new has a 24-byte prefix followed by a terminated name.
    let mut address = vec![0u8; 24 + algorithm.len() + 1];
    address[..2].copy_from_slice(&(libc::AF_ALG as u16).to_ne_bytes());
    address[2..10].copy_from_slice(b"skcipher");
    address[24..24 + algorithm.len()].copy_from_slice(algorithm);
    let descriptor = unsafe {
        libc::socket(libc::AF_ALG, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0)
    };
    if descriptor < 0 {
        return Err(Failure::Environment(std::format!(
            "crypto socket: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: socket returned a new descriptor; OwnedFd is its sole owner.
    let socket = unsafe { OwnedFd::from_raw_fd(descriptor) };
    if unsafe {
        libc::bind(
            socket.as_raw_fd(),
            address.as_ptr().cast(),
            address.len() as libc::socklen_t,
        )
    } < 0
    {
        let error = last_errno();
        return Err(if matches!(error, libc::ENOENT | libc::ENAMETOOLONG) {
            Failure::Errno(libc::EOPNOTSUPP)
        } else {
            Failure::Environment(std::format!("crypto bind: {error}"))
        });
    }
    Ok(socket)
}

impl Cipher {
    fn create(parameters: &[u8]) -> Result<Self, Failure> {
        if parameters.len() != PARAMETER_BYTES || parameters[14..16] != [0, 0] {
            return Err(Failure::Errno(libc::EINVAL));
        }
        if terminated(&parameters[..14])? != b"skcipher" {
            return Err(Failure::Errno(libc::ENOENT));
        }
        let algorithm = terminated(&parameters[16..144])?;
        // The first bind activates the ordinary Linux algorithm autoloader.
        // BPF uses the linear provider; select that provider's driver before
        // setting the key instead of accepting an asynchronous replacement.
        let activation = bind_algorithm(algorithm)?;
        let providers =
            fs::read_to_string("/proc/crypto").map_err(|error| {
                Failure::Environment(std::format!("crypto providers: {error}"))
            })?;
        let mut selected: Option<(i64, Vec<u8>, usize, usize)> = None;
        for provider in providers.split("\n\n") {
            let field = |name| {
                provider.lines().find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    (key.trim() == name).then(|| value.trim())
                })
            };
            if field("type") != Some("lskcipher")
                || field("internal") != Some("no")
                || ![field("name"), field("driver")]
                    .into_iter()
                    .flatten()
                    .any(|name| name.as_bytes() == algorithm)
            {
                continue;
            }
            let priority = field("priority")
                .and_then(|value| value.parse::<i64>().ok())
                .ok_or_else(|| {
                    Failure::Environment("crypto priority".into())
                })?;
            let driver = field("driver")
                .ok_or_else(|| Failure::Environment("crypto driver".into()))?;
            if selected
                .as_ref()
                .is_none_or(|(current, ..)| priority > *current)
            {
                let extent = |name| {
                    field(name)
                        .and_then(|value| value.parse::<usize>().ok())
                        .ok_or_else(|| {
                            Failure::Environment(std::format!("crypto {name}"))
                        })
                };
                selected = Some((
                    priority,
                    driver.as_bytes().to_vec(),
                    extent("ivsize")?,
                    extent("statesize")?,
                ));
            }
        }
        let (_, driver, iv_size, state_size) =
            selected.ok_or(Failure::Errno(libc::EOPNOTSUPP))?;
        let authsize =
            u32::from_ne_bytes(parameters[404..408].try_into().unwrap());
        if authsize != 0 {
            return Err(Failure::Errno(libc::EOPNOTSUPP));
        }
        let key_length =
            u32::from_ne_bytes(parameters[400..404].try_into().unwrap())
                as usize;
        if key_length == 0 || key_length > 256 {
            return Err(Failure::Errno(libc::EINVAL));
        }
        let socket = bind_algorithm(&driver)?;
        drop(activation);
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_ALG,
                libc::ALG_SET_KEY,
                parameters[144..144 + key_length].as_ptr().cast(),
                key_length as libc::socklen_t,
            )
        } < 0
        {
            return Err(Failure::Errno(last_errno()));
        }
        Ok(Self {
            socket,
            iv_size,
            state_size,
        })
    }

    unsafe fn crypt(
        &self,
        source: *const u8,
        destination: *mut u8,
        length: usize,
        decrypt: bool,
    ) -> Result<i32, String> {
        if self.iv_size != 0 || self.state_size != 0 {
            return Err("crypto IV and state output transport".into());
        }
        let descriptor = unsafe {
            libc::accept4(
                self.socket.as_raw_fd(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            )
        };
        if descriptor < 0 {
            return Err(std::format!(
                "crypto operation socket: {}",
                io::Error::last_os_error()
            ));
        }
        let socket = unsafe { OwnedFd::from_raw_fd(descriptor) };
        // cmsghdr needs native-word alignment, including its trailing padding.
        let mut control = [0usize; 4];
        let mut vector = libc::iovec {
            iov_base: source.cast_mut().cast(),
            iov_len: length,
        };
        let mut message: libc::msghdr = unsafe { core::mem::zeroed() };
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as usize;
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_ALG;
            (*header).cmsg_type = libc::ALG_SET_OP;
            (*header).cmsg_len = libc::CMSG_LEN(4) as usize;
            libc::CMSG_DATA(header)
                .cast::<u32>()
                .write_unaligned(if decrypt {
                    libc::ALG_OP_DECRYPT as u32
                } else {
                    libc::ALG_OP_ENCRYPT as u32
                });
        }
        let sent = unsafe {
            libc::sendmsg(
                socket.as_raw_fd(),
                &message,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            return Err(std::format!(
                "crypto input transport: {}",
                io::Error::last_os_error()
            ));
        }
        if sent as usize != length {
            return Err("crypto input transport extent".into());
        }
        // AF_ALG consumes the complete input before writing the destination,
        // preserving overlapping source and destination buffers.
        let received = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                destination.cast(),
                length,
                libc::MSG_DONTWAIT,
            )
        };
        if received < 0 {
            let error = last_errno();
            return if error == libc::EINVAL {
                Ok(-error)
            } else {
                Err(std::format!("crypto output transport: {error}"))
            };
        }
        if received as usize != length {
            return Err("crypto output transport extent".into());
        }
        Ok(0)
    }
}

impl ObjectHeap<'_> {
    pub fn bind_crypto(
        &mut self,
        kind: u64,
        size: usize,
        counter: usize,
        state_offset: usize,
    ) -> Result<(), String> {
        if self.crypto_kind.is_some() {
            return Err("crypto object kind already bound".into());
        }
        if state_offset.checked_add(4).is_none_or(|end| end > size)
            || state_offset < counter.saturating_add(4)
                && counter < state_offset + 4
        {
            return Err("crypto state member extent".into());
        }
        self.bind_allocation(
            kind,
            Layout::new(size, vec![Field::Refcount(counter)])?,
        )?;
        self.crypto_kind = Some(kind);
        self.crypto_state_offset = Some(state_offset);
        Ok(())
    }

    pub fn import_crypto(
        &mut self,
        bytes: &[u8],
        parameters: &[u8],
    ) -> Result<u64, String> {
        let kind = self.crypto_kind.ok_or("crypto allocation kind")?;
        let cipher =
            Cipher::create(parameters).map_err(|error| match error {
                Failure::Errno(error) => {
                    std::format!("crypto context import: {error}")
                }
                Failure::Environment(error) => error,
            })?;
        let offset = self.crypto_state_offset.ok_or("crypto state member")?;
        let expected = u32::try_from(
            cipher
                .iv_size
                .checked_add(cipher.state_size)
                .ok_or("crypto state extent")?,
        )
        .map_err(|_| "crypto state extent")?;
        if bytes.get(offset..offset + 4)
            != Some(expected.to_ne_bytes().as_slice())
        {
            return Err(
                "crypto context state extent differs from provider".into()
            );
        }
        let address = self.import(kind, bytes)?;
        self.crypto.insert(address, cipher);
        Ok(address)
    }
}

impl ObjectContext<'_, '_> {
    unsafe fn crypto_delegate(
        &mut self,
        ordinal: u32,
        arguments: [u64; 5],
    ) -> Result<u64, String> {
        let helper = self.helper.ok_or("crypto memory delegate")?;
        let mut status = 0;
        let value = unsafe {
            helper(self.owner, ordinal, arguments.as_ptr(), &mut status)
        };
        if status != 0 {
            return Err(std::format!("crypto memory access: {status}"));
        }
        Ok(value)
    }

    pub(super) unsafe fn crypto_call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        _status: *mut u32,
    ) -> Result<u64, String> {
        if matches!(ordinal, CRYPTO_ENCRYPT | CRYPTO_DECRYPT) {
            use super::super::dynptr;
            let address = arguments[0];
            let cipher = self
                .heap
                .crypto
                .get(&address)
                .ok_or("crypto context identity")?;
            let expected_siv = cipher
                .iv_size
                .checked_add(cipher.state_size)
                .ok_or("crypto state extent")?
                as u64;
            let mut lengths = [0u64; 3];
            for (index, &pointer) in arguments[1..4].iter().enumerate() {
                if pointer == 0 && index == 2 {
                    continue;
                }
                if unsafe {
                    self.crypto_delegate(dynptr::IS_NULL, [pointer, 0, 0, 0, 0])
                }? == 0
                {
                    lengths[index] = unsafe {
                        self.crypto_delegate(
                            dynptr::SIZE,
                            [pointer, 0, 0, 0, 0],
                        )
                    }?;
                }
            }
            if lengths[0] == 0
                || lengths[1] == 0
                || lengths[0] > lengths[1]
                || lengths[2] != expected_siv
            {
                return Ok((-i64::from(libc::EINVAL)) as u64);
            }
            let mut buffers = [0u64; 3];
            for index in 0..3 {
                if lengths[index] == 0 {
                    continue;
                }
                let operation = if index == 0 {
                    dynptr::SLICE
                } else {
                    dynptr::SLICE_RDWR
                };
                buffers[index] = unsafe {
                    self.crypto_delegate(
                        operation,
                        [arguments[index + 1], 0, 0, lengths[index], 0],
                    )
                }?;
                if buffers[index] == 0 {
                    return Ok((-i64::from(libc::EINVAL)) as u64);
                }
            }
            let cipher = self
                .heap
                .crypto
                .get(&address)
                .ok_or("crypto context identity")?;
            let returned = unsafe {
                cipher.crypt(
                    buffers[0] as *const u8,
                    buffers[1] as *mut u8,
                    lengths[0] as usize,
                    ordinal == CRYPTO_DECRYPT,
                )
            }?;
            return Ok(i64::from(returned) as u64);
        }
        if ordinal != CRYPTO_CREATE {
            let address = arguments[0];
            if !self.heap.crypto.contains_key(&address) {
                return Err("crypto context identity".into());
            }
            return if ordinal == CRYPTO_ACQUIRE {
                self.heap.acquire(address)
            } else {
                self.heap.release(address).map(|()| 0)
            };
        }
        let kind = self.heap.crypto_kind.ok_or("crypto allocation kind")?;
        let result = if arguments[0] == 0
            || arguments[1] as u32 as usize != PARAMETER_BYTES
        {
            Err(Failure::Errno(libc::EINVAL))
        } else {
            let pointer = unsafe {
                self.crypto_delegate(
                    super::super::linux::MEMORY_ADDRESS,
                    [arguments[0], PARAMETER_BYTES as u64, 0, 0, 0],
                )
            }?;
            let parameters = unsafe {
                core::slice::from_raw_parts(
                    pointer as *const u8,
                    PARAMETER_BYTES,
                )
            };
            Cipher::create(parameters)
        };
        let (address, error) = match result {
            Ok(cipher) => {
                let address = self.heap.allocate(kind)?;
                if address == 0 {
                    (0, -libc::ENOMEM)
                } else {
                    let offset = self
                        .heap
                        .crypto_state_offset
                        .ok_or("crypto state member")?;
                    let length = u32::try_from(
                        cipher
                            .iv_size
                            .checked_add(cipher.state_size)
                            .ok_or("crypto state extent")?,
                    )
                    .map_err(|_| "crypto state extent")?;
                    self.heap
                        .allocations
                        .get_mut(&address)
                        .ok_or("crypto allocation identity")?
                        .bytes_mut()[offset..offset + 4]
                        .copy_from_slice(&length.to_ne_bytes());
                    self.heap.crypto.insert(address, cipher);
                    (address, 0)
                }
            }
            Err(Failure::Errno(error)) => (0, -error),
            Err(Failure::Environment(error)) => return Err(error),
        };
        unsafe {
            self.crypto_delegate(
                super::super::linux::STORE_U32,
                [arguments[2], i64::from(error).cast_unsigned(), 0, 0, 0],
            )
        }?;
        Ok(address)
    }
}
