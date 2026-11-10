// SPDX-License-Identifier: GPL-2.0-or-later
//! Linux struct_ops registration and invocation through the native UAPI.

use core::{
    ffi::{CStr, c_char, c_int, c_long, c_void},
    ptr::NonNull,
};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::Path,
    vec,
    vec::Vec,
};

use wasm_direct_core::primitive::{
    Primitive, ShortPrimitive, SignedPrimitive, U64Primitive,
};

use crate::consts;

/// An open descriptor belonging to the registered sigBPF miscellaneous device.
pub struct Device(File);

/// One live channel and the circuit generated from its retained program.
pub struct Image {
    device: Device,
    _link: OwnedFd,
    program: OwnedFd,
    channel: u32,
    circuit: Vec<u8>,
}

pub struct FrameImage {
    device: Device,
    _link: OwnedFd,
    channel: u32,
    words: usize,
}

/// A task-owned execution channel with its kernel workspace retained at open.
pub struct FrameSession {
    device: Device,
    _link: OwnedFd,
    words: usize,
    _owner: core::marker::PhantomData<std::rc::Rc<()>>,
}

impl FrameSession {
    pub fn descriptor(&self) -> BorrowedFd<'_> {
        self.device.0.as_fd()
    }

    fn invoke(
        &mut self,
        input: *const u64,
        output: *mut u64,
        count: usize,
        carried: usize,
    ) -> io::Result<()> {
        let request = [
            carried as u64 | ((count as u64) << 32),
            input as u64,
            output as u64,
        ];
        // The exclusive session borrow retains both caller spans through this
        // synchronous call. The kernel captures all inputs before any output.
        if unsafe {
            libc::ioctl(
                self.device.0.as_raw_fd(),
                0x4018530c as libc::c_ulong,
                request.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn invoke_parts(
        &mut self,
        input: &[u64],
        output: &mut [u64],
    ) -> io::Result<()> {
        if input.len() != self.words || output.len() != self.words {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.invoke(input.as_ptr(), output.as_mut_ptr(), 1, 0)
    }

    pub fn invoke_chain<const WORDS: usize>(
        &mut self,
        frames: &mut [[u64; WORDS]],
        carried: usize,
    ) -> io::Result<()> {
        if WORDS != self.words
            || !(1..=8).contains(&frames.len())
            || carried > WORDS
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let pointer = frames.as_mut_ptr().cast();
        self.invoke(pointer, pointer, frames.len(), carried)
    }

    pub(crate) fn invoke_words(
        &mut self,
        frames: &mut [u64],
        carried: usize,
    ) -> io::Result<()> {
        if frames.len() % self.words != 0
            || !(1..=8).contains(&(frames.len() / self.words))
            || carried > self.words
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let count = frames.len() / self.words;
        let pointer = frames.as_mut_ptr();
        self.invoke(pointer, pointer, count, carried)
    }
}

impl FrameImage {
    pub fn descriptor(&self) -> BorrowedFd<'_> {
        self._link.as_fd()
    }

    pub fn session(&self) -> io::Result<FrameSession> {
        let device = Device::open(Path::new("/dev/sigbpf"))?;
        let link = self._link.as_fd().try_clone_to_owned()?;
        let request = u64::from(self.channel) | ((self.words as u64) << 32);
        // This fresh descriptor binds the retained program and calling task.
        if unsafe {
            libc::ioctl(
                device.0.as_raw_fd(),
                0x4008530b as libc::c_ulong,
                &request,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(FrameSession {
            device,
            _link: link,
            words: self.words,
            _owner: core::marker::PhantomData,
        })
    }

    pub fn retain(link: BorrowedFd<'_>, words: usize) -> io::Result<Self> {
        fn information(fd: BorrowedFd<'_>) -> io::Result<[u32; 64]> {
            let mut output = [0_u64; 32];
            let mut length = core::mem::size_of_val(&output) as u32;
            // The aligned output buffer and its extent stay exclusively owned.
            checked(unsafe {
                bpf_obj_get_info_by_fd(
                    fd.as_raw_fd(),
                    output.as_mut_ptr().cast(),
                    &mut length,
                )
            })?;
            Ok(std::array::from_fn(|index| {
                let bytes = output[index / 2].to_ne_bytes();
                u32::from_ne_bytes(
                    bytes[index % 2 * 4..index % 2 * 4 + 4].try_into().unwrap(),
                )
            }))
        }
        if !(1..=128).contains(&words) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let retained = link.try_clone_to_owned()?;
        let link_info = information(retained.as_fd())?;
        if link_info[0] != 9 || link_info[4] == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut attributes = Attributes([0; 144]);
        attributes.word(0, link_info[4]);
        let map = descriptor(attributes.call(14))?;
        let map_info = information(map.as_fd())?;
        let base = Btf::owned(unsafe { btf__load_vmlinux_btf() })?;
        let split = if base.structure(c"sigbpf_ops").is_ok() {
            None
        } else {
            Some(module(&base)?)
        };
        let btf = split.as_ref().map(|(btf, _)| btf).unwrap_or(&base);
        let module_id = match &split {
            Some((_, fd)) => information(fd.as_fd())?[3],
            None => 0,
        };
        let value_id = btf.structure(c"bpf_struct_ops_sigbpf_ops")?;
        let type_id = btf.structure(c"sigbpf_ops")?;
        let record = unsafe { btf__type_by_id(btf.raw(), value_id).as_ref() }
            .ok_or(io::ErrorKind::InvalidData)?;
        if map_info[0] != 26
            || map_info[2] != 4
            || map_info[3] != record.size
            || map_info[4] != 1
            || map_info[11] != value_id
            || map_info[19] != module_id
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut value = vec![0_u8; record.size as usize];
        let key = 0_u32;
        let mut attributes = Attributes([0; 144]);
        attributes.word(0, map.as_raw_fd() as u32);
        attributes.wide(8, &key as *const u32 as u64);
        attributes.wide(16, value.as_mut_ptr() as u64);
        if attributes.call(1) != 0 {
            return Err(io::Error::last_os_error());
        }
        let data = btf.field(value_id, c"data")?.1;
        let scalar = |name| -> io::Result<u32> {
            let at = data + btf.field(type_id, name)?.1;
            Ok(u32::from_ne_bytes(value[at..at + 4].try_into().unwrap()))
        };
        let channel = scalar(c"channel")?;
        if scalar(c"frame_words")? as usize != words || channel > 65535 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            device: Device::open(Path::new("/dev/sigbpf"))?,
            _link: retained,
            channel,
            words,
        })
    }

    pub fn invoke(&self, frame: &mut [u64]) -> io::Result<()> {
        if frame.len() != self.words * 2 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (input, output) = frame.split_at_mut(self.words);
        self.invoke_parts(input, output)
    }

    pub fn invoke_parts(
        &self,
        input: &[u64],
        output: &mut [u64],
    ) -> io::Result<()> {
        let mut request = [0_u64; 257];
        self.invoke_parts_buffered(input, output, &mut request)
    }

    pub fn invoke_parts_buffered(
        &self,
        input: &[u64],
        output: &mut [u64],
        request: &mut [u64],
    ) -> io::Result<()> {
        if input.len() != self.words || output.len() != self.words {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let length = 8 + self.words * 16;
        if request.len() < length / 8 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        request[0] = u64::from(self.channel) | ((self.words as u64) << 32);
        request[1..1 + self.words].copy_from_slice(input);
        let command = 0xc0005308_u32 | ((length as u32) << 16);
        // The owned registration and initialized exclusive frame span remain
        // live throughout the synchronous call.
        if unsafe {
            libc::ioctl(
                self.device.0.as_raw_fd(),
                libc::c_ulong::from(command),
                request.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // The admitted program reads its input half and writes its output half.
        output.copy_from_slice(&request[1 + self.words..1 + self.words * 2]);
        Ok(())
    }

    pub fn invoke_chain<const WORDS: usize>(
        &self,
        frames: &mut [[u64; WORDS]],
        carried: usize,
    ) -> io::Result<()> {
        let count = frames.len();
        if self.words != WORDS || !(1..=8).contains(&count) || carried > WORDS {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let length = 16 + count * WORDS * 16;
        if length > 0x3fff {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if count == 1 {
            let input = frames[0];
            return self.invoke_parts(&input, &mut frames[0]);
        }
        let mut request = vec![0_u64; length / 8];
        self.invoke_chain_buffered(frames, carried, &mut request)
    }

    pub fn invoke_chain_buffered<const WORDS: usize>(
        &self,
        frames: &mut [[u64; WORDS]],
        carried: usize,
        request: &mut [u64],
    ) -> io::Result<()> {
        let count = frames.len();
        if self.words != WORDS || !(1..=8).contains(&count) || carried > WORDS {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if count == 1 {
            let input = frames[0];
            return self.invoke_parts_buffered(&input, &mut frames[0], request);
        }
        let length = 16 + count * WORDS * 16;
        if length > 0x3fff || request.len() < length / 8 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        request[0] = u64::from(self.channel) | ((WORDS as u64) << 32);
        request[1] = carried as u64 | ((count as u64) << 32);
        for (row, frame) in frames.iter().enumerate() {
            let at = 2 + row * WORDS * 2;
            request[at..at + WORDS].copy_from_slice(frame);
        }
        let command = 0xc0005309_u32 | ((length as u32) << 16);
        // The registration and private request retain every frame until return.
        if unsafe {
            libc::ioctl(
                self.device.0.as_raw_fd(),
                libc::c_ulong::from(command),
                request.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        for (row, frame) in frames.iter_mut().enumerate() {
            let at = 2 + row * WORDS * 2 + WORDS;
            frame.copy_from_slice(&request[at..at + WORDS]);
        }
        Ok(())
    }

    pub fn serve_stream(
        &self,
        storage: &[std::sync::atomic::AtomicU64],
        count: u32,
        stride: u32,
        carried: usize,
    ) -> io::Result<u64> {
        let layout = super::frame::Layout {
            words: self.words,
            carried,
        };
        if stride & super::frame::STREAM != 0
            || storage.as_ptr().addr() & 63 != 0
            || !layout
                .stream_span(count, stride)
                .is_some_and(|length| length <= storage.len() * 8)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut request = [
            u64::from(self.channel) | ((self.words as u64) << 32),
            carried as u64 | (u64::from(count) << 32),
            u64::from(stride),
            storage.as_ptr() as u64,
            0,
            0,
        ];
        // The registration and atomic mapping remain borrowed through the
        // bounded kernel epoch; its owner pins the entire shared extent.
        if unsafe {
            libc::ioctl(
                self.device.0.as_raw_fd(),
                0xc030530a as libc::c_ulong,
                request.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(request[4])
    }

    pub fn invoke_memory(
        &self,
        rows: &mut [u8],
        count: u32,
        stride: u32,
        carried: usize,
    ) -> io::Result<u64> {
        let mut request =
            vec![0_u64; 2 + (count as usize).min(8) * self.words * 2];
        self.invoke_memory_buffered(rows, count, stride, carried, &mut request)
    }

    pub fn invoke_memory_buffered(
        &self,
        rows: &mut [u8],
        count: u32,
        stride: u32,
        carried: usize,
        request: &mut [u64],
    ) -> io::Result<u64> {
        let words = self.words;
        if !(1..=4096).contains(&count)
            || carried > words
            || (stride as usize) < words * 16
            || stride & 7 != 0
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let length = (count as usize - 1)
            .checked_mul(stride as usize)
            .and_then(|length| length.checked_add(words * 16))
            .filter(|length| *length <= rows.len() && *length <= 1 << 20)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let rows = &mut rows[..length];
        let batch = ((0x3fff - 16) / (words * 16)).min(8).min(count as usize);
        let required = if batch == 1 {
            1 + words * 2
        } else {
            2 + batch * words * 2
        };
        if request.len() < required {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut prefix = [0_u64; 128];
        for start in (0..count as usize).step_by(batch) {
            let group = (count as usize - start).min(batch);
            let header = if group == 1 { 1 } else { 2 };
            request[0] = u64::from(self.channel) | ((words as u64) << 32);
            if group > 1 {
                request[1] = carried as u64 | ((group as u64) << 32);
            }
            for row in 0..group {
                let source = (start + row) * stride as usize;
                let at = header + row * words * 2;
                for (word, bytes) in request[at..at + words]
                    .iter_mut()
                    .zip(rows[source..source + words * 8].chunks_exact(8))
                {
                    *word = u64::from_le_bytes(bytes.try_into().unwrap());
                }
                if start > 0 && row == 0 {
                    request[at..at + carried]
                        .copy_from_slice(&prefix[..carried]);
                }
            }
            let extent = header * 8 + group * words * 16;
            let command = (if group == 1 {
                0xc0005308_u32
            } else {
                0xc0005309_u32
            }) | ((extent as u32) << 16);
            // A command retains the registration and its exclusively borrowed
            // rows.
            if unsafe {
                libc::ioctl(
                    self.device.0.as_raw_fd(),
                    libc::c_ulong::from(command),
                    request.as_mut_ptr(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            for row in 0..group {
                let target = (start + row) * stride as usize + words * 8;
                let at = header + row * words * 2 + words;
                for (bytes, word) in rows[target..target + words * 8]
                    .chunks_exact_mut(8)
                    .zip(&request[at..at + words])
                {
                    bytes.copy_from_slice(&word.to_le_bytes());
                }
            }
            let last = header + (group - 1) * words * 2 + words;
            prefix[..carried].copy_from_slice(&request[last..last + carried]);
        }
        Ok(count as u64)
    }
}

pub fn attach_frame(
    device: &Device,
    image: &[u8],
    meaning: &[u8],
    channel: u32,
    words: usize,
    ordering: &[u16],
    log: &mut [u8],
) -> io::Result<FrameImage> {
    if channel > 65535
        || !(1..=128).contains(&words)
        || ordering.len() != words
        || [image, meaning].iter().any(|body| {
            body.is_empty() || body.len() % 8 != 0 || body.len() / 8 > 65536
        })
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let base = Btf::owned(unsafe { btf__load_vmlinux_btf() })?;
    let split = if base.structure(c"sigbpf_ops").is_ok() {
        None
    } else {
        Some(module(&base)?)
    };
    let btf = split.as_ref().map(|(btf, _)| btf).unwrap_or(&base);
    let module_fd = split.as_ref().map(|(_, fd)| fd.as_raw_fd()).unwrap_or(0);
    let type_id = btf.structure(c"sigbpf_ops")?;
    let value_id = btf.structure(c"bpf_struct_ops_sigbpf_ops")?;
    let record = unsafe { btf__type_by_id(btf.raw(), value_id).as_ref() }
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    let mut value = vec![0_u8; record.size as usize];
    let (_, data) = btf.field(value_id, c"data")?;
    let mut retained = Vec::new();
    for (name, body) in [(c"frame", image)] {
        let (member, offset) = btf.field(type_id, name)?;
        let mut attributes = Attributes([0; 144]);
        attributes.word(0, 27);
        attributes.word(4, (body.len() / 8) as u32);
        attributes.wide(8, body.as_ptr() as u64);
        attributes.wide(16, c"GPL".as_ptr() as u64);
        attributes.word(24, u32::from(!log.is_empty()));
        attributes.word(28, log.len() as u32);
        attributes.wide(32, log.as_mut_ptr() as u64);
        attributes.word(68, member);
        attributes.word(108, type_id);
        attributes.word(112, module_fd as u32);
        let program = descriptor(attributes.call(5))?;
        value[data + offset..data + offset + 8]
            .copy_from_slice(&(program.as_raw_fd() as u64).to_ne_bytes());
        retained.push(program);
    }
    let at = data + btf.field(type_id, c"meaning")?.1;
    value[at..at + 8].copy_from_slice(&(meaning.as_ptr() as u64).to_ne_bytes());
    for (name, number) in [
        (c"channel", channel),
        (c"frame_words", words as u32),
        (c"meaning_bytes", meaning.len() as u32),
    ] {
        let at = data + btf.field(type_id, name)?.1;
        value[at..at + 4].copy_from_slice(&number.to_ne_bytes());
    }
    let at = data + btf.field(type_id, c"ordering")?.1;
    for (bytes, position) in
        value[at..at + words * 2].chunks_exact_mut(2).zip(ordering)
    {
        bytes.copy_from_slice(&position.to_ne_bytes());
    }
    let interface = interface()?;
    let mut attributes = Attributes([0; 144]);
    attributes.word(0, 26);
    attributes.word(4, 4);
    attributes.word(8, record.size);
    attributes.word(12, 1);
    attributes.word(16, (1 << 13) | if split.is_some() { 1 << 15 } else { 0 });
    attributes.word(48, checked(unsafe { btf__fd(interface.raw()) })? as u32);
    attributes.word(60, value_id);
    attributes.word(72, module_fd as u32);
    let map = descriptor(attributes.call(0))?;
    let key = 0_u32;
    let mut attributes = Attributes([0; 144]);
    attributes.word(0, map.as_raw_fd() as u32);
    attributes.wide(8, &key as *const u32 as u64);
    attributes.wide(16, value.as_ptr() as u64);
    if attributes.call(2) != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = Attributes([0; 144]);
    attributes.word(0, map.as_raw_fd() as u32);
    attributes.word(8, 44);
    let link = descriptor(attributes.call(28))?;
    Ok(FrameImage {
        device: Device(device.0.try_clone()?),
        _link: link,
        channel,
        words,
    })
}

impl Image {
    pub fn invoke(&self, arguments: [u64; 5]) -> io::Result<u64> {
        invoke(&self.device, 2, self.channel, arguments)
    }

    /// Execute independent signal rows in bounded kernel invocations.
    pub fn invoke_rows(&self, rows: &mut [[u64; 6]]) -> io::Result<()> {
        invoke_rows(&self.device, 2, self.channel, rows)
    }

    /// Execute the retained functions in one kernel entry and expose the new
    /// result only when every preceding image agrees or the result is HOLD.
    pub fn invoke_restricted<'a>(
        &self,
        previous: impl IntoIterator<Item = &'a Self>,
        arguments: [u64; 5],
    ) -> io::Result<u64> {
        let mut request = [0u8; 312];
        for (value, bytes) in
            arguments.into_iter().zip(request[..40].chunks_exact_mut(8))
        {
            bytes.copy_from_slice(&value.to_ne_bytes());
        }
        let mut count = 0u32;
        for image in previous {
            if count == 64 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let offset = 56 + count as usize * 4;
            request[offset..offset + 4]
                .copy_from_slice(&image.channel.to_ne_bytes());
            count += 1;
        }
        request[48..52].copy_from_slice(&count.to_ne_bytes());
        request[52..56].copy_from_slice(&self.channel.to_ne_bytes());
        let command = 0xc0005306u32 | ((56 + count * 4) << 16);
        // SAFETY: All registration owners remain live during one synchronous
        // call. The request is initialized and exclusively writable throughout.
        if unsafe {
            libc::ioctl(
                self.device.0.as_raw_fd(),
                libc::c_ulong::from(command),
                request.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(u64::from_ne_bytes(request[40..48].try_into().unwrap()))
    }

    pub fn circuit(&self) -> &[u8] {
        &self.circuit
    }

    /// Compare the two retained loaded images over every input. Status zero
    /// means this operation adds only full-state HOLD decisions to `previous`.
    pub fn restricts(&self, previous: &Self) -> io::Result<[u8; 72]> {
        let mut request = [0u8; 96];
        request[..4]
            .copy_from_slice(&previous.program.as_raw_fd().to_ne_bytes());
        request[4..8].copy_from_slice(&self.program.as_raw_fd().to_ne_bytes());
        // SAFETY: Both immutable program owners and the exclusive request
        // remain live throughout the synchronous complete-input comparison.
        if unsafe {
            libc::ioctl(
                self.device.0.as_raw_fd(),
                libc::c_ulong::from(0xc0605305u32),
                request.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(request[16..88].try_into().unwrap())
    }
}

fn invoke_rows(
    device: &Device,
    member: u32,
    channel: u32,
    rows: &mut [[u64; 6]],
) -> io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    if rows.len() == 1 {
        rows[0][5] =
            invoke(device, member, channel, rows[0][..5].try_into().unwrap())?;
        return Ok(());
    }
    for rows in rows.chunks_mut(8) {
        let mut request = [0u8; 392];
        request[..4].copy_from_slice(&member.to_ne_bytes());
        request[4..8].copy_from_slice(&channel.to_ne_bytes());
        let length = 8 + rows.len() * 48;
        for (row, bytes) in
            rows.iter().zip(request[8..length].chunks_exact_mut(48))
        {
            for (word, bytes) in
                row[..5].iter().zip(bytes[..40].chunks_exact_mut(8))
            {
                bytes.copy_from_slice(&word.to_ne_bytes());
            }
        }
        let command = 0xc0005307u32 | ((length as u32) << 16);
        // SAFETY: The synchronous ioctl borrows this initialized exclusive
        // request while the admitted image's descriptor remains owned.
        if unsafe {
            libc::ioctl(
                device.0.as_raw_fd(),
                libc::c_ulong::from(command),
                request.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        for (row, bytes) in
            rows.iter_mut().zip(request[8..length].chunks_exact(48))
        {
            row[5] = u64::from_ne_bytes(bytes[40..48].try_into().unwrap());
        }
    }
    Ok(())
}

fn generate_circuit(
    device: &Device,
    program: BorrowedFd<'_>,
    declarations: &[u8],
) -> io::Result<(Vec<u8>, u32)> {
    let count = declaration_count(declarations)?;
    let mut circuit = Vec::new();
    let capacity = 260 + 12 * 1048576;
    circuit
        .try_reserve_exact(capacity)
        .map_err(|_| io::Error::from_raw_os_error(consts::ENOMEM))?;
    circuit.resize(capacity, 0);
    let mut request = [0u8; 96];
    request[..4].copy_from_slice(&program.as_raw_fd().to_ne_bytes());
    request[8..12].copy_from_slice(&count.to_ne_bytes());
    request[12..16]
        .copy_from_slice(&u32::from_usize_or_max(capacity).to_ne_bytes());
    request[16..24].copy_from_slice(
        &declarations
            .as_ptr()
            .expose_provenance()
            .to_u64()
            .to_ne_bytes(),
    );
    request[24..32].copy_from_slice(
        &circuit
            .as_mut_ptr()
            .expose_provenance()
            .to_u64()
            .to_ne_bytes(),
    );
    // SAFETY: The synchronous operation borrows the owned descriptor and the
    // complete initialized buffers. Kernel output stays within capacity.
    if unsafe {
        libc::ioctl(
            device.0.as_raw_fd(),
            libc::c_ulong::from(0xc0605304u32),
            request.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let status = u32::from_ne_bytes(request[36..40].try_into().unwrap());
    if status != 0 {
        return Err(io::Error::from_raw_os_error(match status {
            3 => consts::E2BIG,
            4 => consts::EINVAL,
            _ => consts::EACCES,
        }));
    }
    let size =
        u32::from_ne_bytes(request[32..36].try_into().unwrap()).to_usize();
    if !(260..=capacity).contains(&size) || !(size - 260).is_multiple_of(12) {
        return Err(io::Error::from_raw_os_error(consts::EIO));
    }
    circuit.truncate(size);
    circuit.shrink_to_fit();
    let id = u32::from_ne_bytes(request[4..8].try_into().unwrap());
    if id == 0 {
        return Err(io::Error::from_raw_os_error(consts::EIO));
    }
    Ok((circuit, id))
}

/// Admit one policy and derive both its live channel and hardware image.
pub fn attach_generated(
    device: &Device,
    image: &[u8],
    channel: u32,
    declarations: &[u8],
    log: &mut [u8],
) -> io::Result<Image> {
    declaration_count(declarations)?;
    let device = Device(device.0.try_clone()?);
    let mut circuit = Vec::new();
    let mut program = None;
    let link = attach_inner(
        image,
        2,
        channel,
        declarations,
        log,
        None,
        Some((&device, &mut circuit, &mut program)),
    )?;
    let program =
        program.ok_or_else(|| io::Error::from_raw_os_error(consts::EIO))?;
    Ok(Image {
        device,
        _link: link,
        program,
        channel,
        circuit,
    })
}

fn declaration_count(declarations: &[u8]) -> io::Result<u32> {
    if declarations.is_empty()
        || !declarations.len().is_multiple_of(176)
        || declarations.len() / 176 > 64
    {
        return Err(io::Error::from_raw_os_error(consts::EINVAL));
    }
    Ok(u32::from_usize_or_max(declarations.len() / 176))
}

/// Submit circuit output equality to the retained Linux program's owner.
///
/// The circuit contains a little-endian gate count, 64 output wire numbers,
/// and three little-endian wire numbers per gate. Declarations contain
/// 176-byte little-endian rows. The returned 72-byte kernel result keeps six
/// 32-bit fields, five 64-bit input words, and one 64-bit output word in that
/// same byte order.
pub fn admit_circuit(
    device: &Device,
    program: BorrowedFd<'_>,
    circuit: &[u8],
    declarations: &[u8],
) -> io::Result<[u8; 72]> {
    let count = declaration_count(declarations)?;
    let header = circuit
        .get(..260)
        .ok_or_else(|| io::Error::from_raw_os_error(consts::EINVAL))?;
    let gates = u32::from_le_bytes(header[..4].try_into().unwrap());
    if usize::try_from(gates)
        .ok()
        .and_then(|count| count.checked_mul(12))
        .and_then(|bytes| bytes.checked_add(260))
        != Some(circuit.len())
    {
        return Err(io::Error::from_raw_os_error(consts::EINVAL));
    }
    let mut request = [0u8; 360];
    request[..4].copy_from_slice(&program.as_raw_fd().to_ne_bytes());
    request[4..8].copy_from_slice(&gates.to_ne_bytes());
    request[8..12].copy_from_slice(&count.to_ne_bytes());
    request[16..24].copy_from_slice(
        &circuit[260..]
            .as_ptr()
            .expose_provenance()
            .to_u64()
            .to_ne_bytes(),
    );
    request[24..32].copy_from_slice(
        &declarations
            .as_ptr()
            .expose_provenance()
            .to_u64()
            .to_ne_bytes(),
    );
    for (wire, bytes) in header[4..]
        .chunks_exact(4)
        .zip(request[32..288].chunks_exact_mut(4))
    {
        bytes.copy_from_slice(
            &u32::from_le_bytes(wire.try_into().unwrap()).to_ne_bytes(),
        );
    }
    // SAFETY: The synchronous operation borrows initialized request bytes and
    // immutable backing arrays. BorrowedFd retains the program descriptor.
    if unsafe {
        libc::ioctl(
            device.0.as_raw_fd(),
            libc::c_ulong::from(0xc1685303u32),
            request.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut outcome = [0; 72];
    for (value, bytes) in outcome[..24]
        .chunks_exact_mut(4)
        .zip(request[288..312].chunks_exact(4))
    {
        value.copy_from_slice(
            &u32::from_ne_bytes(bytes.try_into().unwrap()).to_le_bytes(),
        );
    }
    for (value, bytes) in outcome[24..]
        .chunks_exact_mut(8)
        .zip(request[312..360].chunks_exact(8))
    {
        value.copy_from_slice(
            &u64::from_ne_bytes(bytes.try_into().unwrap()).to_le_bytes(),
        );
    }
    Ok(outcome)
}

/// Invoke the admitted transition on borrowed rows, returning its final word.
pub fn invoke_memory(
    device: &Device,
    member: u32,
    channel: u32,
    rows: &mut [u8],
    count: u32,
    stride: u32,
) -> io::Result<u64> {
    if super::memory_span(count, stride) != Some(rows.len())
        || rows.as_ptr().addr() & 7 != 0
        || member > 2
        || channel > 65535
    {
        return Err(io::Error::from_raw_os_error(consts::EINVAL));
    }
    if count <= 8 {
        // Short signal vectors use the same admitted member through the
        // bounded ioctl. Payload ownership stays with the caller; only the
        // five input words and output word cross this command boundary.
        let mut batch = [[0u64; 6]; 8];
        for (index, row) in batch[..count as usize].iter_mut().enumerate() {
            let offset = index * stride as usize;
            for (value, bytes) in row[..5]
                .iter_mut()
                .zip(rows[offset..offset + 40].chunks_exact(8))
            {
                *value = u64::from_le_bytes(bytes.try_into().unwrap());
            }
        }
        invoke_rows(device, member, channel, &mut batch[..count as usize])?;
        for (index, row) in batch[..count as usize].iter().enumerate() {
            let offset = index * stride as usize + 40;
            rows[offset..offset + 8].copy_from_slice(&row[5].to_le_bytes());
        }
        return Ok(batch[count as usize - 1][5]);
    }
    let mut request = [0u8; 40];
    request[..8].copy_from_slice(
        &rows.as_mut_ptr().expose_provenance().to_u64().to_ne_bytes(),
    );
    for (value, bytes) in [count, stride, member, channel]
        .iter()
        .zip(request[8..24].chunks_exact_mut(4))
    {
        bytes.copy_from_slice(&value.to_ne_bytes());
    }
    // SAFETY: The synchronous ioctl borrows the complete writable row extent.
    // The caller retains its admitted program and range owners through return.
    if unsafe {
        libc::ioctl(
            device.0.as_raw_fd(),
            libc::c_ulong::from(0xc0285302u32),
            request.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if u32::from_ne_bytes(request[32..36].try_into().unwrap()) != count {
        return Err(io::Error::from_raw_os_error(consts::EIO));
    }
    Ok(u64::from_ne_bytes(request[24..32].try_into().unwrap()))
}

impl Device {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let metadata = file.metadata()?;
        let registered = fs::read_to_string("/sys/class/misc/sigbpf/dev")?;
        let actual = std::format!(
            "{}:{}",
            libc::major(metadata.rdev()),
            libc::minor(metadata.rdev())
        );
        if !metadata.file_type().is_char_device() || registered.trim() != actual
        {
            return Err(io::Error::from_raw_os_error(consts::ENODEV));
        }
        Ok(Self(file))
    }
}

#[link(name = "bpf")]
unsafe extern "C" {
    fn libbpf_get_error(pointer: *const c_void) -> c_long;
    fn btf__load_vmlinux_btf() -> *mut c_void;
    fn btf__load_from_kernel_by_id_split(
        id: u32,
        base: *const c_void,
    ) -> *mut c_void;
    fn btf__free(btf: *mut c_void);
    fn btf__find_by_name_kind(
        btf: *const c_void,
        name: *const c_char,
        kind: u32,
    ) -> c_int;
    fn btf__type_by_id(btf: *const c_void, id: u32) -> *const BtfType;
    fn btf__name_by_offset(btf: *const c_void, offset: u32) -> *const c_char;
    fn btf__new_empty() -> *mut c_void;
    fn btf__add_int(
        btf: *mut c_void,
        name: *const c_char,
        bytes: usize,
        encoding: c_int,
    ) -> c_int;
    fn btf__add_func_proto(btf: *mut c_void, result: c_int) -> c_int;
    fn btf__add_func_param(
        btf: *mut c_void,
        name: *const c_char,
        id: c_int,
    ) -> c_int;
    fn btf__load_into_kernel(btf: *mut c_void) -> c_int;
    fn btf__fd(btf: *const c_void) -> c_int;
    fn bpf_btf_get_next_id(start: u32, next: *mut u32) -> c_int;
    fn bpf_btf_get_fd_by_id(id: u32) -> c_int;
    fn bpf_obj_get_info_by_fd(
        fd: c_int,
        info: *mut c_void,
        length: *mut u32,
    ) -> c_int;
}

#[repr(C)]
struct BtfType {
    name: u32,
    info: u32,
    size: u32,
}
#[repr(C)]
struct BtfMember {
    name: u32,
    id: u32,
    offset: u32,
}
#[repr(C, align(8))]
struct BtfInfo {
    data: u64,
    size: u32,
    id: u32,
    name: u64,
    name_length: u32,
    kernel: u32,
}
struct Btf(NonNull<c_void>);

impl Btf {
    fn owned(pointer: *mut c_void) -> io::Result<Self> {
        // SAFETY: libbpf_get_error accepts all pointer values returned by
        // libbpf.
        let error = unsafe { libbpf_get_error(pointer) };
        if error < 0 {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(-error).unwrap_or(consts::EINVAL),
            ));
        }
        NonNull::new(pointer)
            .map(Self)
            .ok_or_else(io::Error::last_os_error)
    }

    fn raw(&self) -> *mut c_void {
        self.0.as_ptr()
    }

    fn structure(&self, name: &CStr) -> io::Result<u32> {
        // SAFETY: Both the owned BTF and NUL-terminated name are live for the
        // call.
        checked(unsafe { btf__find_by_name_kind(self.raw(), name.as_ptr(), 4) })
            .map(|id| id.to_unsigned())
    }

    fn field(&self, structure: u32, name: &CStr) -> io::Result<(u32, usize)> {
        // SAFETY: The BTF object retains all parsed types and strings.
        unsafe {
            let pointer = btf__type_by_id(self.raw(), structure);
            let record = pointer
                .as_ref()
                .ok_or_else(|| io::Error::from_raw_os_error(consts::EINVAL))?;
            if (record.info >> 24) & 31 != 4 {
                return Err(io::Error::from_raw_os_error(consts::EINVAL));
            }
            let fields = core::slice::from_raw_parts(
                pointer.add(1).cast::<BtfMember>(),
                (record.info & 65535).to_usize(),
            );
            for (index, field) in fields.iter().enumerate() {
                let text = btf__name_by_offset(self.raw(), field.name);
                if text.is_null() || CStr::from_ptr(text) != name {
                    continue;
                }
                let offset = if record.info >> 31 == 0 {
                    field.offset
                } else {
                    field.offset & 0xffffff
                };
                if offset % 8 != 0 {
                    break;
                }
                return Ok((
                    u32::from_usize_or_max(index),
                    offset.to_usize() / 8,
                ));
            }
        }
        Err(io::Error::from_raw_os_error(consts::EINVAL))
    }
}

impl Drop for Btf {
    fn drop(&mut self) {
        // SAFETY: This wrapper uniquely owns the BTF allocation.
        unsafe {
            btf__free(self.raw());
        }
    }
}

pub(crate) fn block_event_layout(
    completion: bool,
) -> io::Result<(u32, [i16; 6])> {
    // SAFETY: The returned object owns the running kernel's BTF allocation.
    let btf = Btf::owned(unsafe { btf__load_vmlinux_btf() })?;
    let name = if completion {
        c"btf_trace_block_rq_complete"
    } else {
        c"btf_trace_block_rq_issue"
    };
    let id = checked(unsafe {
        btf__find_by_name_kind(btf.raw(), name.as_ptr(), 8)
    })? as u32;
    let request = btf.structure(c"request")?;
    let queue = btf.structure(c"request_queue")?;
    let disk = btf.structure(c"gendisk")?;
    let fields = [
        (request, c"q"),
        (queue, c"disk"),
        (disk, c"major"),
        (disk, c"first_minor"),
        (request, c"__sector"),
        (request, c"__data_len"),
    ];
    let mut offsets = [0; 6];
    for (index, (kind, name)) in fields.into_iter().enumerate() {
        offsets[index] = i16::try_from(btf.field(kind, name)?.1)
            .map_err(|_| io::ErrorKind::InvalidData)?;
    }
    Ok((id, offsets))
}

fn checked(value: c_int) -> io::Result<c_int> {
    if value < 0 {
        Err(io::Error::from_raw_os_error(-value))
    } else {
        Ok(value)
    }
}

fn descriptor(value: c_long) -> io::Result<OwnedFd> {
    if value < 0 {
        return Err(io::Error::last_os_error());
    }
    let value = c_int::try_from(value)
        .map_err(|_| io::Error::from_raw_os_error(consts::EOVERFLOW))?;
    // SAFETY: The successful BPF descriptor-creating call transfers a fresh fd.
    Ok(unsafe { OwnedFd::from_raw_fd(value) })
}

fn module(base: &Btf) -> io::Result<(Btf, OwnedFd)> {
    let mut id = 0;
    loop {
        // SAFETY: next points to a live u32, separate from the by-value start
        // ID.
        if unsafe { bpf_btf_get_next_id(id, &mut id) } != 0 {
            let error = io::Error::last_os_error();
            return Err(if error.raw_os_error() == Some(consts::ENOENT) {
                io::Error::from_raw_os_error(consts::ENODEV)
            } else {
                error
            });
        }
        // SAFETY: The kernel owns the enumerated ID; the call transfers a new
        // fd.
        let Ok(fd) = descriptor(unsafe { bpf_btf_get_fd_by_id(id) }.into())
        else {
            continue;
        };
        let mut name = [0u8; 128];
        let mut info = BtfInfo {
            data: 0,
            size: 0,
            id: 0,
            name: name.as_mut_ptr().expose_provenance().to_u64(),
            name_length: u32::from_usize_or_max(name.len()),
            kernel: 0,
        };
        let mut length = u32::from_usize_or_max(core::mem::size_of_val(&info));
        // SAFETY: info, length, and its named output buffer remain live and
        // writable.
        let status = unsafe {
            bpf_obj_get_info_by_fd(
                fd.as_raw_fd(),
                core::ptr::from_mut(&mut info).cast(),
                &mut length,
            )
        };
        if status == 0
            && info.kernel != 0
            && CStr::from_bytes_until_nul(&name).ok() == Some(c"sigbpf")
        {
            // SAFETY: The base outlives the split BTF throughout admission.
            let module = Btf::owned(unsafe {
                btf__load_from_kernel_by_id_split(id, base.raw())
            })?;
            return Ok((module, fd));
        }
    }
}

fn interface() -> io::Result<Btf> {
    // SAFETY: This libbpf constructor transfers an empty BTF allocation.
    let btf = Btf::owned(unsafe { btf__new_empty() })?;
    // SAFETY: All names are static C strings, type IDs come from this BTF, and
    // every mutation runs with exclusive ownership of the BTF allocation.
    unsafe {
        let scalar =
            checked(btf__add_int(btf.raw(), c"sigbpf_scalar".as_ptr(), 8, 0))?;
        checked(btf__add_func_proto(btf.raw(), scalar))?;
        for name in [c"state", c"input", c"auxiliary", c"metadata", c"lane"] {
            checked(btf__add_func_param(btf.raw(), name.as_ptr(), scalar))?;
        }
        // Map creation retains this program-side BTF. The actual operation
        // layout and attachment indices come from the loaded kernel's BTF.
        checked(btf__load_into_kernel(btf.raw()))?;
    }
    Ok(btf)
}

#[repr(C, align(8))]
struct Attributes([u8; 144]);

impl Attributes {
    fn word(&mut self, offset: usize, value: u32) {
        self.0[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn wide(&mut self, offset: usize, value: u64) {
        self.0[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
    }

    fn call(&mut self, command: u32) -> c_long {
        // SAFETY: Attributes has the Linux union's alignment and initialized
        // storage. Each caller keeps embedded pointees alive for the syscall.
        unsafe {
            libc::syscall(
                consts::SYS_BPF,
                command,
                self.0.as_mut_ptr(),
                self.0.len(),
            )
        }
    }
}

pub fn attach(
    image: &[u8],
    member: u32,
    channel: u32,
    log: &mut [u8],
) -> io::Result<OwnedFd> {
    if member > 1 {
        return Err(io::Error::from_raw_os_error(consts::EINVAL));
    }
    attach_inner(image, member, channel, &[], log, None, None)
}

/// Register a total transition with device-specific signal relations.
pub fn attach_rules(
    image: &[u8],
    channel: u32,
    declarations: &[u8],
    log: &mut [u8],
) -> io::Result<OwnedFd> {
    declaration_count(declarations)?;
    attach_inner(image, 2, channel, declarations, log, None, None)
}

/// Register a transition after Linux admits its matching hardware circuit.
pub fn attach_circuit(
    device: &Device,
    image: &[u8],
    circuit: &[u8],
    member: u32,
    channel: u32,
    declarations: &[u8],
    log: &mut [u8],
) -> io::Result<OwnedFd> {
    if member > 2 {
        return Err(io::Error::from_raw_os_error(consts::EINVAL));
    }
    declaration_count(declarations)?;
    attach_inner(
        image,
        member,
        channel,
        declarations,
        log,
        Some((device, circuit)),
        None,
    )
}

fn attach_inner(
    image: &[u8],
    member: u32,
    channel: u32,
    declarations: &[u8],
    log: &mut [u8],
    circuit: Option<(&Device, &[u8])>,
    mut generated: Option<(&Device, &mut Vec<u8>, &mut Option<OwnedFd>)>,
) -> io::Result<OwnedFd> {
    if image.is_empty()
        || !image.len().is_multiple_of(8)
        || image.len() > 65536 * 8
        || channel > 65535
        || log.len() > u32::MAX.to_usize()
    {
        return Err(io::Error::from_raw_os_error(consts::EINVAL));
    }
    // SAFETY: libbpf returns ownership of the parsed vmlinux BTF.
    let base = Btf::owned(unsafe { btf__load_vmlinux_btf() })?;
    let split = if base.structure(c"sigbpf_ops").is_ok() {
        None
    } else {
        Some(module(&base)?)
    };
    let btf = split.as_ref().map(|(btf, _)| btf).unwrap_or(&base);
    let module_fd = split.as_ref().map(|(_, fd)| fd.as_raw_fd()).unwrap_or(0);
    let type_id = btf.structure(c"sigbpf_ops")?;
    let value_id = btf.structure(c"bpf_struct_ops_sigbpf_ops")?;
    let name = match member {
        0 => c"hold",
        1 => c"paired",
        2 => c"transition",
        _ => return Err(io::Error::from_raw_os_error(consts::EINVAL)),
    };
    let (member_index, member_offset) = btf.field(type_id, name)?;
    let mut attributes = Attributes([0; 144]);
    attributes.word(0, 27); // BPF_PROG_TYPE_STRUCT_OPS
    attributes.word(4, u32::from_usize_or_max(image.len() / 8));
    attributes.wide(8, image.as_ptr().expose_provenance().to_u64());
    attributes.wide(16, c"GPL".as_ptr().expose_provenance().to_u64());
    attributes.word(24, u32::from(!log.is_empty()));
    attributes.word(28, u32::from_usize_or_max(log.len()));
    attributes.wide(
        32,
        if log.is_empty() {
            0
        } else {
            log.as_mut_ptr().expose_provenance().to_u64()
        },
    );
    attributes.0[48..59].copy_from_slice(b"sigbpf_step");
    attributes.word(68, member_index);
    attributes.word(108, type_id);
    attributes.word(112, module_fd.to_unsigned());
    let loaded = descriptor(attributes.call(5)); // BPF_PROG_LOAD
    let program = match loaded {
        Err(error)
            if error.raw_os_error() == Some(consts::ENOSPC)
                && !log.is_empty() =>
        {
            // A full diagnostic buffer masks admission's final result.
            // Repeat the complete kernel admission with logging disabled;
            // the program, attachment, and signal checks stay identical.
            attributes.word(24, 0);
            attributes.word(28, 0);
            attributes.wide(32, 0);
            attributes.word(140, 0); // Clear the previous log_true_size output.
            descriptor(attributes.call(5))?
        }
        result => result?,
    };
    let source_id = if let Some((device, circuit, _)) = generated.as_mut() {
        let (bytes, id) =
            generate_circuit(device, program.as_fd(), declarations)?;
        **circuit = bytes;
        id
    } else {
        0
    };
    if let Some((device, circuit)) = circuit {
        let outcome =
            admit_circuit(device, program.as_fd(), circuit, declarations)?;
        let status = u32::from_le_bytes(outcome[..4].try_into().unwrap());
        if status != 0 {
            return Err(io::Error::from_raw_os_error(match status {
                3 => consts::E2BIG,
                4 => consts::EINVAL,
                _ => consts::EACCES,
            }));
        }
    }
    // SAFETY: The BTF object owns the type and its member array for this scope.
    let pointer = unsafe { btf__type_by_id(btf.raw(), value_id) };
    let Some(pointer) = NonNull::new(pointer.cast_mut()) else {
        return Err(io::Error::from_raw_os_error(consts::EINVAL));
    };
    // SAFETY: The BTF API returns a live, aligned type record for value_id.
    let record = unsafe { pointer.as_ref() };
    if record.size < 24 || record.size > 1048576 {
        return Err(io::Error::from_raw_os_error(consts::E2BIG));
    }
    let mut value = Vec::new();
    value
        .try_reserve_exact(record.size.to_usize())
        .map_err(|_| io::Error::from_raw_os_error(consts::ENOMEM))?;
    value.resize(record.size.to_usize(), 0);
    let (_, data) = btf.field(value_id, c"data")?;
    let write =
        |value: &mut [u8], offset: usize, bytes: &[u8]| -> io::Result<()> {
            let end = offset
                .checked_add(bytes.len())
                .ok_or_else(|| io::Error::from_raw_os_error(consts::EINVAL))?;
            value
                .get_mut(offset..end)
                .ok_or_else(|| io::Error::from_raw_os_error(consts::EINVAL))?
                .copy_from_slice(bytes);
            Ok(())
        };
    write(
        &mut value,
        data + member_offset,
        &u64::from(program.as_raw_fd().unsigned_abs()).to_ne_bytes(),
    )?;
    write(
        &mut value,
        data + btf.field(type_id, c"channel")?.1,
        &channel.to_ne_bytes(),
    )?;
    write(
        &mut value,
        data + btf.field(type_id, c"reserved")?.1,
        &source_id.to_ne_bytes(),
    )?;
    if member == 2 {
        write(
            &mut value,
            data + btf.field(type_id, c"rule_count")?.1,
            &declaration_count(declarations)?.to_ne_bytes(),
        )?;
        let mut at = data + btf.field(type_id, c"rules")?.1;
        // Encode integer fields individually, keeping padding and unused rows
        // zero independently of the caller's Rust object representation.
        for rule in declarations.chunks_exact(176) {
            let mut bytes = [0; 176];
            for (input, output) in rule[..96]
                .chunks_exact(24)
                .zip(bytes[..96].chunks_exact_mut(24))
            {
                for offset in [0, 8] {
                    output[offset..offset + 8].copy_from_slice(
                        &u64::from_le_bytes(
                            input[offset..offset + 8].try_into().unwrap(),
                        )
                        .to_ne_bytes(),
                    );
                }
                for offset in [16, 20] {
                    output[offset..offset + 4].copy_from_slice(
                        &u32::from_le_bytes(
                            input[offset..offset + 4].try_into().unwrap(),
                        )
                        .to_ne_bytes(),
                    );
                }
            }
            for (input, output) in rule[96..160]
                .chunks_exact(16)
                .zip(bytes[96..160].chunks_exact_mut(16))
            {
                output[..8].copy_from_slice(
                    &u64::from_le_bytes(input[..8].try_into().unwrap())
                        .to_ne_bytes(),
                );
                for offset in [8, 12] {
                    output[offset..offset + 4].copy_from_slice(
                        &u32::from_le_bytes(
                            input[offset..offset + 4].try_into().unwrap(),
                        )
                        .to_ne_bytes(),
                    );
                }
            }
            bytes[160..168].copy_from_slice(
                &u64::from_le_bytes(rule[160..168].try_into().unwrap())
                    .to_ne_bytes(),
            );
            for offset in [168, 172] {
                bytes[offset..offset + 4].copy_from_slice(
                    &u32::from_le_bytes(
                        rule[offset..offset + 4].try_into().unwrap(),
                    )
                    .to_ne_bytes(),
                );
            }
            write(&mut value, at, &bytes)?;
            at += bytes.len();
        }
    }
    let interface = interface()?;
    let mut attributes = Attributes([0; 144]);
    attributes.word(0, 26); // BPF_MAP_TYPE_STRUCT_OPS
    attributes.word(4, 4);
    attributes.word(8, record.size);
    attributes.word(12, 1);
    attributes.word(16, (1 << 13) | if split.is_some() { 1 << 15 } else { 0 });
    // SAFETY: The loaded interface BTF owns its kernel fd for this scope.
    attributes.word(
        48,
        checked(unsafe { btf__fd(interface.raw()) })?.to_unsigned(),
    );
    attributes.word(60, value_id);
    attributes.word(72, module_fd.to_unsigned());
    let map = descriptor(attributes.call(0))?; // BPF_MAP_CREATE
    let key = 0u32;
    let mut attributes = Attributes([0; 144]);
    attributes.word(0, map.as_raw_fd().to_unsigned());
    attributes.wide(8, core::ptr::from_ref(&key).expose_provenance().to_u64());
    attributes.wide(16, value.as_ptr().expose_provenance().to_u64());
    if attributes.call(2) != 0 {
        return Err(io::Error::last_os_error());
    } // BPF_MAP_UPDATE_ELEM
    // A kernel link owns registration through fd closure, including process
    // death. The map holds only its immutable operation and program data.
    let mut attributes = Attributes([0; 144]);
    attributes.word(0, map.as_raw_fd().to_unsigned());
    attributes.word(8, 44); // BPF_STRUCT_OPS
    let link = descriptor(attributes.call(28))?; // BPF_LINK_CREATE
    if let Some((_, _, retained)) = generated {
        *retained = Some(program);
    }
    Ok(link)
}

/// Loads an ordinary Linux syscall program for the scalar comparison path.
pub fn load_scalar(image: &[u8], log: &mut [u8]) -> io::Result<OwnedFd> {
    if image.is_empty()
        || !image.len().is_multiple_of(8)
        || image.len() > 65536 * 8
        || log.len() > u32::MAX.to_usize()
    {
        return Err(io::Error::from_raw_os_error(consts::EINVAL));
    }
    let mut attributes = Attributes([0; 144]);
    attributes.word(0, 31); // BPF_PROG_TYPE_SYSCALL
    attributes.word(4, u32::from_usize_or_max(image.len() / 8));
    attributes.wide(8, image.as_ptr().expose_provenance().to_u64());
    attributes.wide(16, c"GPL".as_ptr().expose_provenance().to_u64());
    attributes.word(24, u32::from(!log.is_empty()));
    attributes.word(28, u32::from_usize_or_max(log.len()));
    attributes.wide(
        32,
        if log.is_empty() {
            0
        } else {
            log.as_mut_ptr().expose_provenance().to_u64()
        },
    );
    attributes.word(44, 1 << 4); // BPF_F_SLEEPABLE
    attributes.0[48..61].copy_from_slice(b"signal_scalar");
    descriptor(attributes.call(5))
}

/// Runs the scalar comparison interface with its specified 32-bit return field.
pub fn invoke_scalar(
    program: BorrowedFd<'_>,
    arguments: [u64; 5],
) -> io::Result<u32> {
    let mut attributes = Attributes([0; 144]);
    attributes.word(0, program.as_raw_fd().to_unsigned());
    attributes.word(
        40,
        u32::from_usize_or_max(core::mem::size_of_val(&arguments)),
    );
    attributes.wide(48, arguments.as_ptr().expose_provenance().to_u64());
    // This command writes the return field in the attribute buffer.
    // SAFETY: The initialized UAPI buffer and input context are live for the
    // syscall; the kernel receives exclusive access to the result storage.
    let result = unsafe {
        libc::syscall(
            consts::SYS_BPF,
            10u32,
            attributes.0.as_mut_ptr(),
            attributes.0.len(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u32::from_ne_bytes(
        attributes.0[4..8].try_into().expect("return field"),
    ))
}

pub fn detach(descriptor: BorrowedFd<'_>) -> io::Result<()> {
    let mut attributes = Attributes([0; 144]);
    attributes.word(0, descriptor.as_raw_fd().to_unsigned());
    if attributes.call(34) == 0 {
        // BPF_LINK_DETACH
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn invoke(
    device: &Device,
    member: u32,
    channel: u32,
    arguments: [u64; 5],
) -> io::Result<u64> {
    if member > 2 || channel > 65535 {
        return Err(io::Error::from_raw_os_error(consts::EINVAL));
    }
    #[repr(C, align(8))]
    struct Request {
        arguments: [u64; 5],
        output: u64,
        member: u32,
        channel: u32,
    }
    let mut request = Request {
        arguments,
        output: 0,
        member,
        channel,
    };
    let command = (3u32 << 30)
        | (u32::from_usize_or_max(core::mem::size_of::<Request>()) << 16)
        | (u32::from(b'S') << 8)
        | 1;
    // SAFETY: Device retains an fd for the registered sigBPF driver. This
    // command borrows its exactly sized, initialized UAPI request exclusively.
    if unsafe {
        libc::ioctl(
            device.0.as_raw_fd(),
            libc::c_ulong::from(command),
            &mut request,
        )
    } == 0
    {
        Ok(request.output)
    } else {
        Err(io::Error::last_os_error())
    }
}
