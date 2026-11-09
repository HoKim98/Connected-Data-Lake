//! The Linux Machine, whose target is the virtual machine of the Linux
//! kernel.
//!
//! The eBPF Machine writes each record, and the machine links the entry and
//! every record its calls reach into one program the way the kernel runs
//! eBPF. The machine holds the guest state the words reach through their
//! maps: linear memory is the value of map 0, which `r6` holds in every
//! record, and the globals are the value of map 1, eight bytes each in
//! ordinal order. `Environment::enter` lays those two array maps, passes
//! their descriptors to the load as the program's `fd_array`, and steps the
//! loaded program once through the kernel program-run boundary over a packet
//! of the argument bytes; the first result lands in `r0`, the kernel reports
//! it, and linear memory and the globals read back from their maps and carry
//! from one entry to the next. The kernel loads a program whose accesses stay
//! inside its maps and whose loops end, so the machine spells and demands
//! what the eBPF Machine does. A host whose kernel declines the load answers
//! that kernel status, and the load reaches the kernel of a Linux host alone.

#![feature(decl_macro)]

mod consts;

use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Access, Atomic, Binary, Compare, Convert, Label, Program, Register,
        Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::polytime_machine_ebpf::EbpfMachine;
use ::wasm_direct_core::{
    error::{Error, ErrorKind, bail},
    primitive::{ShortPrimitive, SplitPrimitive},
};

/// The Machine of the Linux kernel; a default machine lays and steps the
/// guest state the loaded program reaches.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxMachine {
    /// The eBPF Machine, which writes the words of every record.
    ebpf: EbpfMachine,
    /// The entry of the program and the types of the values it returns.
    entry: Option<(u32, Vec<Type>)>,
    /// Linear memory, the value of map 0.
    memory: Vec<u8>,
    /// The globals, the value of map 1.
    globals: Vec<Value>,
}

/// The guest state of the kernel target: linear memory, the globals and one
/// kernel program-run for each entry.
impl Environment for LinuxMachine {
    fn memory(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn globals(&mut self) -> &mut [Value] {
        &mut self.globals
    }

    fn enter(
        &mut self,
        record: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        let entry = self.entry.as_ref().filter(|each| each.0 == record);
        let Some((_, types)) = entry else {
            bail!(Unsupported, "record {record} lies outside this environment")
        };
        let types = types.clone();
        let code = Vec::<u8>::try_from(&self.ebpf)?;
        let words = self.globals.iter().map(|each| self::bits(*each));
        let mut globals: Vec<u8> = words.flat_map(u64::to_le_bytes).collect();
        let packet = arguments.iter().map(|each| self::bits(*each));
        let packet: Vec<u8> = packet.flat_map(u64::to_le_bytes).collect();
        let answer =
            self::kernel(&code, &mut self.memory, &mut globals, &packet)?;
        let held = self.globals.iter_mut().zip(globals.as_chunks::<8>().0);
        for (global, word) in held {
            *global = self::value(global.ty(), u64::from_le_bytes(*word));
        }
        if let Some((result, &ty)) = results.iter_mut().zip(&types).next() {
            *result = self::value(ty, u64::from(answer));
        }
        Ok(())
    }
}

/// The kernel target, which spells what the eBPF Machine spells and demands
/// bounded memory and bounded loops, the kernel loading a program whose
/// accesses stay inside its maps and whose loops end.
impl Machine for LinuxMachine {
    fn capabilities(&self) -> Capabilities {
        self.ebpf.capabilities()
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        if self.memory.is_empty() && self.globals.is_empty() {
            self.lay(program)?;
        }
        self.ebpf.open(program, record)?;
        if program.entry == Some(record) {
            let results = program.records[record.to_usize()].results.clone();
            self.entry = Some((record, results));
        }
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        self.ebpf.close()
    }
}

impl LinuxMachine {
    /// Lays linear memory, its data and the globals of `program`.
    fn lay(&mut self, program: &Program) -> Result<()> {
        let pages = program.pages;
        let bytes = pages
            .checked_mul(PAGE)
            .and_then(|n| usize::try_from(n).ok());
        let mut memory = Vec::new();
        let reserved = |&n: &usize| memory.try_reserve_exact(n).is_ok();
        let Some(bytes) = bytes.filter(reserved) else {
            bail!(OutOfMemory, "{pages} pages pass the memory of the host")
        };
        memory.resize(bytes, 0);
        for data in &program.data {
            let start = usize::try_from(data.at).ok();
            let span = |at: usize| Some(at..at.checked_add(data.bytes.len())?);
            let place = start.and_then(span).and_then(|at| memory.get_mut(at));
            let Some(place) = place else {
                bail!(InvalidInput, "the data at {} lies past memory", data.at)
            };
            place.copy_from_slice(&data.bytes);
        }
        (self.memory, self.globals) = (memory, program.globals.clone());
        Ok(())
    }
}

cfg_select! {
    target_os = "linux" => {
        use ::core::ffi::c_long;
        use ::std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

        use crate::consts::{
            ARRAY, ATTRIBUTE, LICENSE, MAP_CREATE, MAP_LOOKUP, MAP_UPDATE,
            PACKET, PROG_LOAD, PROG_RUN, SOCKET_FILTER,
        };

        /// Loads the linked program into the kernel over its guest state and
        /// steps it once, answering the first result the kernel reports in
        /// `r0` and reading linear memory and the globals back from their
        /// maps.
        fn kernel(
            code: &[u8],
            memory: &mut [u8],
            globals: &mut [u8],
            packet: &[u8],
        ) -> Result<u32> {
            let text = self::map(memory)?;
            let data = self::map(globals)?;
            let fds: [u32; 2] =
                [text.as_raw_fd(), data.as_raw_fd()].map(i32::cast_unsigned);
            let count = u32::try_from(code.len() / 8)
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            let mut attribute = [0_u8; ATTRIBUTE];
            self::w32(&mut attribute, 0, SOCKET_FILTER);
            self::w32(&mut attribute, 4, count);
            self::w64(&mut attribute, 8, self::addr(code.as_ptr()));
            self::w64(&mut attribute, 16, self::addr(LICENSE.as_ptr()));
            self::w64(&mut attribute, 120, self::addr(fds.as_ptr()));
            let program = self::bpf(PROG_LOAD, &mut attribute)?;
            // SAFETY: the load answered this new descriptor, now solely owned.
            let program = unsafe { OwnedFd::from_raw_fd(program) };
            let mut input = packet.to_vec();
            input.resize(packet.len().max(PACKET), 0);
            let mut output = input.clone();
            let span = u32::try_from(input.len())
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            let mut attribute = [0_u8; ATTRIBUTE];
            self::w32(&mut attribute, 0, program.as_raw_fd().cast_unsigned());
            self::w32(&mut attribute, 8, span);
            self::w32(&mut attribute, 12, span);
            self::w64(&mut attribute, 16, self::addr(input.as_ptr()));
            self::w64(&mut attribute, 24, self::addr(output.as_mut_ptr()));
            self::w32(&mut attribute, 32, 1);
            self::bpf(PROG_RUN, &mut attribute)?;
            self::back(text.as_raw_fd(), memory)?;
            self::back(data.as_raw_fd(), globals)?;
            Ok(self::r32(&attribute, 4))
        }

        /// Creates an array map of one element sized to `value` and writes
        /// `value` into it.
        fn map(value: &[u8]) -> Result<OwnedFd> {
            let size = u32::try_from(value.len().max(1))
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            let mut attribute = [0_u8; ATTRIBUTE];
            self::w32(&mut attribute, 0, ARRAY);
            self::w32(&mut attribute, 4, 4);
            self::w32(&mut attribute, 8, size);
            self::w32(&mut attribute, 12, 1);
            let fd = self::bpf(MAP_CREATE, &mut attribute)?;
            // SAFETY: the creation answered this new descriptor, now owned.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            let mut element = vec![0_u8; value.len().max(1)];
            element[..value.len()].copy_from_slice(value);
            self::element(
                fd.as_raw_fd(),
                MAP_UPDATE,
                self::addr(element.as_ptr()),
            )?;
            Ok(fd)
        }

        /// Reads element 0 of the map `fd` into `out`.
        fn back(fd: RawFd, out: &mut [u8]) -> Result<()> {
            let mut element = vec![0_u8; out.len().max(1)];
            self::element(fd, MAP_LOOKUP, self::addr(element.as_mut_ptr()))?;
            out.copy_from_slice(&element[..out.len()]);
            Ok(())
        }

        /// Reads or writes element 0 of the map `fd` at the address `value`.
        fn element(fd: RawFd, command: c_long, value: u64) -> Result<()> {
            let key = 0_u32;
            let mut attribute = [0_u8; ATTRIBUTE];
            self::w32(&mut attribute, 0, fd.cast_unsigned());
            self::w64(&mut attribute, 8, self::addr(&raw const key));
            self::w64(&mut attribute, 16, value);
            self::bpf(command, &mut attribute).map(|_| ())
        }

        /// Hands `command` its `bpf_attr` and answers the descriptor or the
        /// zero a read, a write and a run return.
        fn bpf(command: c_long, attribute: &mut [u8]) -> Result<i32> {
            // SAFETY: `attribute` holds a `bpf_attr` prefix of its own length,
            // and every pointer it carries lives across the call.
            let result = unsafe {
                ::libc::syscall(
                    ::libc::SYS_bpf,
                    command,
                    attribute.as_mut_ptr(),
                    attribute.len(),
                )
            };
            match i32::try_from(result) {
                Ok(fd) if fd >= 0 => Ok(fd),
                _ => Err(self::last()),
            }
        }

        /// Answers the status the calling thread's errno names, the kernel
        /// declining a load for lack of the capability as a denied
        /// permission.
        fn last() -> Error {
            // SAFETY: libc hands a live thread-local errno pointer.
            let errno = unsafe { *::libc::__errno_location() };
            let kind = match errno {
                ::libc::EPERM | ::libc::EACCES => ErrorKind::PermissionDenied,
                ::libc::EINVAL => ErrorKind::InvalidInput,
                _ => ErrorKind::Other,
            };
            Error::from_kind(kind)
        }

        /// Writes `value` into the four bytes of `attribute` at `offset`.
        fn w32(attribute: &mut [u8], offset: usize, value: u32) {
            attribute[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
        }

        /// Writes `value` into the eight bytes of `attribute` at `offset`.
        fn w64(attribute: &mut [u8], offset: usize, value: u64) {
            attribute[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
        }

        /// Answers the four bytes of `attribute` at `offset` as a value.
        fn r32(attribute: &[u8], offset: usize) -> u32 {
            let bytes = attribute[offset..offset + 4].try_into();
            u32::from_ne_bytes(bytes.unwrap_or_default())
        }

        /// Answers the address `pointer` holds.
        fn addr<T>(pointer: *const T) -> u64 {
            ::wasm_direct_core::primitive::BigPrimitive::from_usize(
                pointer.addr(),
            )
        }
    }
    _ => {
        /// The kernel of a Linux host steps the loaded program.
        fn kernel(
            _code: &[u8],
            _memory: &mut [u8],
            _globals: &mut [u8],
            _packet: &[u8],
        ) -> Result<u32> {
            bail!(Unsupported, "the loaded program steps on a Linux host")
        }
    }
}

emits! {
    emit_label(label: Label), emit_jump(to: Label),
    emit_branch(condition, to: Label),
    emit_switch(index, targets: &[Label], default: Label),
    emit_call(record: u32, arguments: &[Register], results: &[Register]),
    emit_call_indirect(callee, arguments: &[Register], results: &[Register]),
    emit_host(import: u32, arguments: &[Register], results: &[Register]),
    emit_return(values: &[Register]), emit_trap(),
    emit_const(to, value: Value), emit_move(to, from),
    emit_select(to, condition, then, otherwise),
    emit_unary(op: Unary, to, from), emit_binary(op: Binary, to, a, b),
    emit_compare(op: Compare, to, a, b), emit_convert(op: Convert, to, from),
    emit_load(to, access: Access, signed: bool),
    emit_store(from, access: Access),
    emit_atomic(op: Atomic, to, access: Access, value),
    emit_exchange(to, access: Access, expected, replacement), emit_fence(),
    emit_global_get(to, global: u32), emit_global_set(global: u32, from),
    emit_memory_size(to), emit_memory_grow(to, pages),
    emit_memory_copy(to, from, length), emit_memory_fill(to, value, length),
    emit_notify(to, access: Access, count),
    emit_wait(to, access: Access, expected, timeout),
    emit_memory_init(segment: u32, to, from, length),
    emit_data_drop(segment: u32), emit_table_get(to, table: u32, index),
    emit_table_set(table: u32, index, from), emit_table_size(to, table: u32),
    emit_table_grow(to, table: u32, value, count),
    emit_table_fill(table: u32, to, value, count),
    emit_table_copy(table: u32, source: u32, to, from, count),
    emit_table_init(table: u32, segment: u32, to, from, count),
    emit_elem_drop(segment: u32),
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the value of `ty` the low bits of `bits` hold.
fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(bits.low_half()),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(bits.low_half()),
        Type::F64 => Value::F64(bits),
    }
}

/// Writes the Emitter of the machine from one row per method, each operand of
/// the register type where the row spells its name alone: every method hands
/// its operands to the same method of the eBPF Machine.
macro emits($($method:ident($($name:ident $(: $ty:ty)?),*)),* $(,)?) {
    /// Writes every instruction through the eBPF Machine, whose words the
    /// kernel steps.
    impl Emitter for LinuxMachine {
        fn register(&mut self, ty: Type) -> Register {
            self.ebpf.register(ty)
        }

        fn label(&mut self) -> Label {
            self.ebpf.label()
        }

        $(fn $method(&mut self, $($name: operand!($($ty)?)),*) -> Result<()> {
            self.ebpf.$method($($name),*)
        })*
    }
}

/// Answers the type of an operand: the type its row names, or `Register`.
macro operand {
    () => { Register },
    ($ty:ty) => { $ty },
}
