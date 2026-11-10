use alloc::boxed::Box;
use alloc::format;
use core::{
    ffi::{c_int, c_void},
    mem::MaybeUninit,
    ptr::NonNull,
};
use std::{io, time::Instant};

use cranelift_codegen::{
    Context,
    ir::{
        AbiParam, Endianness, InstBuilder, MemFlagsData as MemFlags, Signature,
        condcodes::IntCC, types,
    },
    isa,
    settings::{self, Configurable},
};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};
use serde::Serialize;
use wasm_direct_core::primitive::{
    Primitive, ShortPrimitive, U64Primitive, UnsignedPrimitive,
};

use crate::consts;

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct Patch {
    offset: u32,
    source: u32,
    add: u64,
}

#[repr(C)]
struct Shape {
    base: u64,
    length: u64,
    packet_bytes: u32,
    patch_count: u32,
    active: [u64; 2],
    image: [u8; 1024],
    patches: [Patch; 32],
}

#[repr(C)]
struct GraphShape {
    shape: Shape,
    next: [u32; 3],
    flags: [u32; 3],
    requests: [u32; 3],
    fence: u32,
    signaled: u32,
}

/// Answers the entry address of [`cdl_rdma_post_program`], as a lowered call
/// reaches it.
#[expect(
    clippy::as_conversions,
    reason = "a function item reaches its entry address through a pointer \
              cast alone"
)]
fn post_program_address() -> i64 {
    (cdl_rdma_post_program as *const ()).addr().to_i64()
}

/// Answers the entry address of [`cdl_rdma_post_graph`], as a lowered call
/// reaches it.
#[expect(
    clippy::as_conversions,
    reason = "a function item reaches its entry address through a pointer \
              cast alone"
)]
fn post_graph_address() -> i64 {
    (cdl_rdma_post_graph as *const ()).addr().to_i64()
}

/// One comparison a lowered program posts: the carrier cell and its length,
/// the expected operand, the request and the width.
#[derive(Copy, Clone)]
pub(crate) struct Posting {
    pub(crate) cell: *mut u8,
    pub(crate) length: usize,
    pub(crate) expected: u64,
    pub(crate) request: u64,
    pub(crate) wide: bool,
}

/// Answers a field offset of [`crate::rdma::Submission`] as a load reads it.
fn field(offset: usize) -> i32 {
    i32::try_from(offset).expect("submission field offset")
}

unsafe extern "C" {
    fn cdl_rdma_shape(
        session: *mut c_void,
        wide: c_int,
        shape: *mut Shape,
    ) -> c_int;
    fn cdl_rdma_post_program(session: *mut c_void, packet: *mut u8) -> c_int;
    fn cdl_rdma_post_graph(
        session: *mut c_void,
        packet: *mut u8,
        inputs: *const crate::rdma::Submission,
        count: usize,
        terminal: *mut u8,
    ) -> c_int;
    fn cdl_rdma_code_ready(base: *mut c_void, length: usize);
    fn cdl_rdma_graph_shape(
        session: *mut c_void,
        wide: c_int,
        shape: *mut GraphShape,
    ) -> c_int;
}

fn fault(error: impl core::fmt::Display) -> io::Error {
    io::Error::other(format!("{error}"))
}

struct Program {
    address: NonNull<c_void>,
    mapped: usize,
    bytes: usize,
    packet_bytes: usize,
    graph: Option<Box<GraphShape>>,
}

#[derive(Copy, Clone)]
struct GraphInstallation {
    address: usize,
    wide: bool,
    slots: usize,
    tail: usize,
}

impl Program {
    fn compile(
        session: *mut c_void,
        wide: bool,
        prepare: bool,
    ) -> io::Result<Self> {
        let mut shape = Shape {
            base: 0,
            length: 0,
            packet_bytes: 0,
            patch_count: 0,
            active: [0; 2],
            image: [0; 1024],
            patches: [Patch::default(); 32],
        };
        let status =
            unsafe { cdl_rdma_shape(session, c_int::from(wide), &mut shape) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        let packet_bytes = shape.packet_bytes.to_usize();
        if packet_bytes == 0
            || packet_bytes > shape.image.len()
            || !packet_bytes.is_multiple_of(8)
            || shape.patch_count.to_usize() > shape.patches.len()
            || shape.length < 48
        {
            return Err(fault(
                "Native shape requires its complete bounded packet",
            ));
        }
        let patches = &shape.patches[..shape.patch_count.to_usize()];
        if patches.iter().any(|patch| {
            patch.offset % 8 != 0
                || patch.offset.to_usize() + 8 > packet_bytes
                || !(1..=7).contains(&patch.source)
        }) {
            return Err(fault("Native shape requires aligned field sources"));
        }
        let mut flags = settings::builder();
        flags.set("opt_level", "speed").map_err(fault)?;
        let isa = isa::lookup_by_name(std::env::consts::ARCH)
            .map_err(fault)?
            .finish(settings::Flags::new(flags))
            .map_err(fault)?;
        if isa.pointer_type() != types::I64 {
            return Err(fault("Native program requires 64-bit addresses"));
        }
        let mut context = Context::new();
        context.func.signature = Signature::new(isa.default_call_conv());
        context
            .func
            .signature
            .params
            .extend([AbiParam::new(types::I64); 5]);
        context
            .func
            .signature
            .returns
            .push(AbiParam::new(types::I32));
        let mut frontend = FunctionBuilderContext::new();
        {
            let mut body =
                FunctionBuilder::new(&mut context.func, &mut frontend);
            let entry = body.create_block();
            let hot = body.create_block();
            let miss = body.create_block();
            body.set_cold_block(miss);
            body.append_block_params_for_function_params(entry);
            body.switch_to_block(entry);
            let args = body.block_params(entry).to_vec();
            let (packet, cell, length, expected, request) =
                (args[0], args[1], args[2], args[3], args[4]);
            let base = body.ins().iconst(types::I64, shape.base.to_signed());
            let delta = body.ins().isub(cell, base);
            let lower =
                body.ins()
                    .icmp(IntCC::UnsignedGreaterThanOrEqual, cell, base);
            let upper = body.ins().icmp_imm(
                IntCC::UnsignedLessThanOrEqual,
                delta,
                (shape.length - 48).to_signed(),
            );
            let extent = body.ins().icmp_imm(IntCC::Equal, length, 48);
            let remainder = body.ins().band_imm(cell, 7);
            let aligned = body.ins().icmp_imm(IntCC::Equal, remainder, 0);
            let mut guard = body.ins().band(lower, upper);
            guard = body.ins().band(guard, extent);
            guard = body.ins().band(guard, aligned);
            if !wide {
                let operand = body.ins().icmp_imm(
                    IntCC::UnsignedLessThan,
                    expected,
                    1i64 << 56,
                );
                guard = body.ins().band(guard, operand);
            }
            body.ins().brif(guard, hot, &[], miss, &[]);
            body.switch_to_block(miss);
            let absent = body.ins().iconst(types::I32, -1);
            body.ins().return_(&[absent]);
            body.switch_to_block(hot);
            for offset in (0..packet_bytes).step_by(8) {
                if shape.active[offset / 512] & (1u64 << ((offset / 8) % 64))
                    == 0
                {
                    continue;
                }
                if patches
                    .iter()
                    .any(|patch| patch.offset.to_usize() == offset)
                {
                    continue;
                }
                let bytes: [u8; 8] = shape.image[offset..offset + 8]
                    .try_into()
                    .expect("native word");
                let value =
                    body.ins().iconst(types::I64, i64::from_ne_bytes(bytes));
                body.ins().store(
                    MemFlags::trusted(),
                    value,
                    packet,
                    i32::try_from(offset).expect("native packet offset"),
                );
            }
            for patch in patches {
                let value = match patch.source {
                    1 => body.ins().iadd_imm(cell, patch.add.to_signed()),
                    2 => body.ins().iadd_imm(packet, patch.add.to_signed()),
                    3 => request,
                    4 => expected,
                    5 => body.ins().band_imm(expected, (1i64 << 55) - 1),
                    6 => {
                        let high = body.ins().ushr_imm(expected, 55);
                        body.ins().bor_imm(high, 1i64 << 55)
                    }
                    7 => {
                        let original = body.ins().load(
                            types::I64,
                            MemFlags::trusted()
                                .with_endianness(Endianness::Little),
                            cell,
                            40,
                        );
                        let high = body.ins().ushr_imm(original, 55);
                        body.ins().bor_imm(high, 1i64 << 55)
                    }
                    _ => unreachable!(),
                };
                body.ins().store(
                    MemFlags::trusted(),
                    value,
                    packet,
                    patch.offset.to_signed(),
                );
            }
            let status = if prepare {
                body.ins().iconst(types::I32, 0)
            } else {
                let mut signature = Signature::new(isa.default_call_conv());
                signature.params.extend([AbiParam::new(types::I64); 2]);
                signature.returns.push(AbiParam::new(types::I32));
                let signature = body.import_signature(signature);
                let post =
                    body.ins().iconst(types::I64, post_program_address());
                let endpoint = body
                    .ins()
                    .iconst(types::I64, session.expose_provenance().to_i64());
                let call = body.ins().call_indirect(
                    signature,
                    post,
                    &[endpoint, packet],
                );
                body.inst_results(call)[0]
            };
            body.ins().return_(&[status]);
            body.seal_all_blocks();
            body.finalize(isa.frontend_config());
        }
        Self::from_context(context, isa.as_ref(), packet_bytes)
    }

    fn from_context(
        mut context: Context,
        isa: &dyn isa::TargetIsa,
        packet_bytes: usize,
    ) -> io::Result<Self> {
        let compiled = context
            .compile(isa, &mut Default::default())
            .map_err(|error| fault(format!("{error:?}")))?;
        if !compiled.buffer.relocs().is_empty() {
            return Err(fault(
                "Native program requires fully resolved addresses",
            ));
        }
        let code = compiled.code_buffer();
        let page = unsafe { libc::sysconf(consts::_SC_PAGESIZE) };
        if page <= 0 {
            return Err(fault("Executable memory requires its page extent"));
        }
        let mapped = code
            .len()
            .checked_next_multiple_of(page.unsigned_abs().to_usize_or_max())
            .ok_or_else(|| fault("Executable extent overflow"))?;
        let address = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                mapped,
                consts::PROT_READ | consts::PROT_WRITE,
                consts::MAP_PRIVATE | consts::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if address == consts::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            address
                .cast::<u8>()
                .copy_from_nonoverlapping(code.as_ptr(), code.len());
            cdl_rdma_code_ready(address, code.len());
        }
        if unsafe {
            libc::mprotect(
                address,
                mapped,
                consts::PROT_READ | consts::PROT_EXEC,
            )
        } != 0
        {
            let error = io::Error::last_os_error();
            unsafe {
                libc::munmap(address, mapped);
            }
            return Err(error);
        }
        Ok(Self {
            address: NonNull::new(address).ok_or_else(|| {
                fault("Executable memory requires an address")
            })?,
            mapped,
            bytes: code.len(),
            packet_bytes,
            graph: None,
        })
    }

    unsafe fn call(
        &self,
        cell: *mut u8,
        length: usize,
        expected: u64,
        request: u64,
    ) -> c_int {
        let mut packet = MaybeUninit::<[u64; 128]>::uninit();
        unsafe {
            self.call_into(
                packet.as_mut_ptr().cast(),
                cell,
                length,
                expected,
                request,
            )
        }
    }

    unsafe fn call_into(
        &self,
        packet: *mut u8,
        cell: *mut u8,
        length: usize,
        expected: u64,
        request: u64,
    ) -> c_int {
        let execute: unsafe extern "C" fn(
            *mut u8,
            *mut u8,
            usize,
            u64,
            u64,
        ) -> c_int = unsafe { core::mem::transmute(self.address.as_ptr()) };
        unsafe { execute(packet, cell, length, expected, request) }
    }

    fn compile_graph(session: *mut c_void, wide: bool) -> io::Result<Self> {
        use core::mem::{offset_of, size_of};

        use crate::rdma::Submission;
        let mut graph = GraphShape {
            shape: Shape {
                base: 0,
                length: 0,
                packet_bytes: 0,
                patch_count: 0,
                active: [0; 2],
                image: [0; 1024],
                patches: [Patch::default(); 32],
            },
            next: [0; 3],
            flags: [0; 3],
            requests: [0; 3],
            fence: 0,
            signaled: 0,
        };
        let status = unsafe {
            cdl_rdma_graph_shape(session, c_int::from(wide), &mut graph)
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        let shape = &graph.shape;
        let packet_bytes = shape.packet_bytes.to_usize();
        if packet_bytes == 0
            || packet_bytes > shape.image.len()
            || !packet_bytes.is_multiple_of(8)
            || shape.patch_count.to_usize() > shape.patches.len()
            || shape.length < 48
            || graph.next.iter().any(|offset| {
                !offset.is_multiple_of(8)
                    || offset.to_usize() + 8 > packet_bytes
            })
            || graph.flags.iter().any(|offset| {
                !offset.is_multiple_of(4)
                    || offset.to_usize() + 4 > packet_bytes
            })
            || graph
                .requests
                .iter()
                .any(|offset| offset.to_usize() >= packet_bytes)
        {
            return Err(fault(
                "Native graph requires its complete bounded packet fields",
            ));
        }
        let patches = &shape.patches[..shape.patch_count.to_usize()];
        if patches.iter().any(|patch| {
            patch.offset % 8 != 0
                || patch.offset.to_usize() + 8 > packet_bytes
                || !(1..=7).contains(&patch.source)
        }) {
            return Err(fault("Native graph requires aligned field sources"));
        }
        let mut flags = settings::builder();
        flags.set("opt_level", "speed").map_err(fault)?;
        let isa = isa::lookup_by_name(std::env::consts::ARCH)
            .map_err(fault)?
            .finish(settings::Flags::new(flags))
            .map_err(fault)?;
        if isa.pointer_type() != types::I64 {
            return Err(fault("Native graph requires 64-bit addresses"));
        }
        let mut context = Context::new();
        context.func.signature = Signature::new(isa.default_call_conv());
        context
            .func
            .signature
            .params
            .extend([AbiParam::new(types::I64); 4]);
        context
            .func
            .signature
            .returns
            .push(AbiParam::new(types::I32));
        let mut frontend = FunctionBuilderContext::new();
        {
            let mut body =
                FunctionBuilder::new(&mut context.func, &mut frontend);
            let entry = body.create_block();
            let examine = body.create_block();
            let admitted = body.create_block();
            let fill = body.create_block();
            let post = body.create_block();
            let miss = body.create_block();
            body.set_cold_block(miss);
            body.append_block_params_for_function_params(entry);
            for kind in [types::I64, types::I64, types::I8] {
                body.append_block_param(examine, kind);
            }
            body.append_block_param(admitted, types::I8);
            body.append_block_param(fill, types::I64);
            body.switch_to_block(entry);
            let args = body.block_params(entry).to_vec();
            let (packets, inputs, count, stride) =
                (args[0], args[1], args[2], args[3]);
            let positive =
                body.ins().icmp_imm(IntCC::UnsignedGreaterThan, count, 0);
            let bounded =
                body.ins()
                    .icmp_imm(IntCC::UnsignedLessThanOrEqual, count, 256);
            let extent = body.ins().icmp_imm(
                IntCC::Equal,
                stride,
                packet_bytes.to_i64(),
            );
            let mut geometry = body.ins().band(positive, bounded);
            geometry = body.ins().band(geometry, extent);
            let zero = body.ins().iconst(types::I64, 0);
            let yes = body.ins().iconst(types::I8, 1);
            body.ins().brif(
                geometry,
                examine,
                &[zero.into(), zero.into(), yes.into()],
                miss,
                &[],
            );
            body.switch_to_block(examine);
            let arguments = body.block_params(examine).to_vec();
            let (index, previous, mut guard) =
                (arguments[0], arguments[1], arguments[2]);
            let offset =
                body.ins().imul_imm(index, size_of::<Submission>().to_i64());
            let input = body.ins().iadd(inputs, offset);
            let cell = body.ins().load(
                types::I64,
                MemFlags::trusted(),
                input,
                field(offset_of!(Submission, address)),
            );
            let length = body.ins().load(
                types::I64,
                MemFlags::trusted(),
                input,
                field(offset_of!(Submission, length)),
            );
            let kind = body.ins().load(
                types::I64,
                MemFlags::trusted(),
                input,
                field(offset_of!(Submission, wide)),
            );
            let base = body.ins().iconst(types::I64, shape.base.to_signed());
            let delta = body.ins().isub(cell, base);
            let lower =
                body.ins()
                    .icmp(IntCC::UnsignedGreaterThanOrEqual, cell, base);
            let upper = body.ins().icmp_imm(
                IntCC::UnsignedLessThanOrEqual,
                delta,
                (shape.length - 48).to_signed(),
            );
            let extent = body.ins().icmp_imm(IntCC::Equal, length, 48);
            let remainder = body.ins().band_imm(cell, 7);
            let aligned = body.ins().icmp_imm(IntCC::Equal, remainder, 0);
            let command =
                body.ins().icmp_imm(IntCC::Equal, kind, i64::from(wide));
            let first = body.ins().icmp_imm(IntCC::Equal, index, 0);
            let previous_end = body.ins().iadd_imm(previous, 48);
            let separated = body.ins().icmp(
                IntCC::UnsignedGreaterThanOrEqual,
                cell,
                previous_end,
            );
            let separated = body.ins().bor(first, separated);
            for condition in [lower, upper, extent, aligned, command, separated]
            {
                guard = body.ins().band(guard, condition);
            }
            if !wide {
                let expected = body.ins().load(
                    types::I64,
                    MemFlags::trusted(),
                    input,
                    field(offset_of!(Submission, expected)),
                );
                let operand = body.ins().icmp_imm(
                    IntCC::UnsignedLessThan,
                    expected,
                    1i64 << 56,
                );
                guard = body.ins().band(guard, operand);
            }
            let next = body.ins().iadd_imm(index, 1);
            let more = body.ins().icmp(IntCC::UnsignedLessThan, next, count);
            body.ins().brif(
                more,
                examine,
                &[next.into(), cell.into(), guard.into()],
                admitted,
                &[guard.into()],
            );
            body.switch_to_block(admitted);
            let guard = body.block_params(admitted)[0];
            body.ins().brif(guard, fill, &[zero.into()], miss, &[]);
            body.switch_to_block(miss);
            let absent = body.ins().iconst(types::I32, -1);
            body.ins().return_(&[absent]);
            body.switch_to_block(fill);
            let index = body.block_params(fill)[0];
            let input_offset =
                body.ins().imul_imm(index, size_of::<Submission>().to_i64());
            let input = body.ins().iadd(inputs, input_offset);
            let cell = body.ins().load(
                types::I64,
                MemFlags::trusted(),
                input,
                field(offset_of!(Submission, address)),
            );
            let expected = body.ins().load(
                types::I64,
                MemFlags::trusted(),
                input,
                field(offset_of!(Submission, expected)),
            );
            let request = body.ins().load(
                types::I64,
                MemFlags::trusted(),
                input,
                field(offset_of!(Submission, request)),
            );
            let packet_offset =
                body.ins().imul_imm(index, packet_bytes.to_i64());
            let packet = body.ins().iadd(packets, packet_offset);
            for patch in patches {
                if patch.source == 2 || graph.next.contains(&patch.offset) {
                    continue;
                }
                let value = match patch.source {
                    1 => body.ins().iadd_imm(cell, patch.add.to_signed()),
                    2 => body.ins().iadd_imm(packet, patch.add.to_signed()),
                    3 => request,
                    4 => expected,
                    5 => body.ins().band_imm(expected, (1i64 << 55) - 1),
                    6 => {
                        let high = body.ins().ushr_imm(expected, 55);
                        body.ins().bor_imm(high, 1i64 << 55)
                    }
                    7 => {
                        let original = body.ins().load(
                            types::I64,
                            MemFlags::trusted()
                                .with_endianness(Endianness::Little),
                            cell,
                            40,
                        );
                        let high = body.ins().ushr_imm(original, 55);
                        body.ins().bor_imm(high, 1i64 << 55)
                    }
                    _ => unreachable!(),
                };
                body.ins().store(
                    MemFlags::trusted(),
                    value,
                    packet,
                    patch.offset.to_signed(),
                );
            }
            let next = body.ins().iadd_imm(index, 1);
            let more = body.ins().icmp(IntCC::UnsignedLessThan, next, count);
            body.ins().brif(more, fill, &[next.into()], post, &[]);
            body.switch_to_block(post);
            let last = body.ins().iadd_imm(count, -1);
            let offset = body.ins().imul_imm(last, packet_bytes.to_i64());
            let packet = body.ins().iadd(packets, offset);
            let terminal = body
                .ins()
                .iadd_imm(packet, i64::from(graph.requests[usize::from(wide)]));
            let mut signature = Signature::new(isa.default_call_conv());
            signature.params.extend([AbiParam::new(types::I64); 5]);
            signature.returns.push(AbiParam::new(types::I32));
            let signature = body.import_signature(signature);
            let submit = body.ins().iconst(types::I64, post_graph_address());
            let endpoint = body
                .ins()
                .iconst(types::I64, session.expose_provenance().to_i64());
            let call = body.ins().call_indirect(
                signature,
                submit,
                &[endpoint, packets, inputs, count, terminal],
            );
            let status = body.inst_results(call)[0];
            body.ins().return_(&[status]);
            body.seal_all_blocks();
            body.finalize(isa.frontend_config());
        }
        let mut program =
            Self::from_context(context, isa.as_ref(), packet_bytes)?;
        program.graph = Some(Box::new(graph));
        Ok(program)
    }

    unsafe fn install_graph(
        &self,
        packets: *mut u8,
        count: usize,
        wide: bool,
        previous: Option<GraphInstallation>,
    ) -> (GraphInstallation, usize, bool) {
        let graph = self.graph.as_ref().expect("native graph image");
        let shape = &graph.shape;
        let mut installed = previous
            .filter(|value| {
                value.address == packets.addr() && value.wide == wide
            })
            .unwrap_or(GraphInstallation {
                address: packets.addr(),
                wide,
                slots: 0,
                tail: 0,
            });
        let fresh = installed.slots == 0;
        let added = count.saturating_sub(installed.slots);
        unsafe {
            for index in installed.slots..count {
                let packet = packets.add(index * self.packet_bytes);
                packet.copy_from_nonoverlapping(
                    shape.image.as_ptr(),
                    self.packet_bytes,
                );
                for patch in &shape.patches[..shape.patch_count.to_usize()] {
                    if patch.source == 2 && !graph.next.contains(&patch.offset)
                    {
                        packet
                            .add(patch.offset.to_usize())
                            .cast::<usize>()
                            .write_unaligned(
                                packet
                                    .add(patch.add.to_usize_or_max())
                                    .expose_provenance(),
                            );
                    }
                }
                for stage in [0usize, 1] {
                    if stage == 1 && !wide {
                        continue;
                    }
                    packet
                        .add(graph.next[stage].to_usize())
                        .cast::<usize>()
                        .write_unaligned(
                            packet
                                .wrapping_add(
                                    self.packet_bytes
                                        + graph.requests[stage].to_usize(),
                                )
                                .expose_provenance(),
                        );
                    let flags = if index == 0 && stage == 1 {
                        graph.fence
                    } else {
                        0
                    };
                    packet
                        .add(graph.flags[stage].to_usize())
                        .cast::<u32>()
                        .write_unaligned(flags);
                }
            }
            if installed.tail != count {
                if installed.tail > 0 {
                    let packet =
                        packets.add((installed.tail - 1) * self.packet_bytes);
                    for stage in [0usize, 1] {
                        if stage == 1 && !wide {
                            continue;
                        }
                        packet
                            .add(graph.next[stage].to_usize())
                            .cast::<usize>()
                            .write_unaligned(
                                packet
                                    .wrapping_add(
                                        self.packet_bytes
                                            + graph.requests[stage].to_usize(),
                                    )
                                    .expose_provenance(),
                            );
                    }
                    let flags = if installed.tail == 1 && wide {
                        graph.fence
                    } else {
                        0
                    };
                    packet
                        .add(graph.flags[usize::from(wide)].to_usize())
                        .cast::<u32>()
                        .write_unaligned(flags);
                }
                let packet = packets.add((count - 1) * self.packet_bytes);
                for stage in [0usize, 1] {
                    if stage == 1 && !wide {
                        continue;
                    }
                    let successor = if stage == usize::from(wide) {
                        0
                    } else {
                        packets
                            .add(graph.requests[1].to_usize())
                            .expose_provenance()
                    };
                    packet
                        .add(graph.next[stage].to_usize())
                        .cast::<usize>()
                        .write_unaligned(successor);
                }
                packet
                    .add(graph.flags[usize::from(wide)].to_usize())
                    .cast::<u32>()
                    .write_unaligned(graph.fence | graph.signaled);
            }
        }
        installed.slots = installed.slots.max(count);
        installed.tail = count;
        (installed, added, fresh)
    }

    unsafe fn call_graph(
        &self,
        packets: *mut u8,
        stride: usize,
        inputs: &[crate::rdma::Submission],
    ) -> c_int {
        let execute: unsafe extern "C" fn(
            *mut u8,
            *const crate::rdma::Submission,
            usize,
            usize,
        ) -> c_int = unsafe { core::mem::transmute(self.address.as_ptr()) };
        unsafe { execute(packets, inputs.as_ptr(), inputs.len(), stride) }
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.address.as_ptr(), self.mapped);
        }
    }
}

#[derive(Copy, Clone, Default, Serialize)]
pub(crate) struct Metrics {
    enabled: bool,
    programs: u64,
    compiled_ns: u64,
    code_bytes: u64,
    executable_bytes: u64,
    packet_bytes: u64,
    narrow_calls: u64,
    wide_calls: u64,
    original_calls: u64,
    guard_misses: u64,
    compile_failures: u64,
    prepared_calls: u64,
    graph_enabled: bool,
    graph_programs: u64,
    graph_calls: u64,
    graph_requests: u64,
    graph_guard_misses: u64,
    graph_original_cohorts: u64,
    graph_compiled_ns: u64,
    graph_code_bytes: u64,
    graph_executable_bytes: u64,
    graph_image_bytes: u64,
    graph_image_resets: u64,
    graph_image_packets: u64,
    graph_image_reuses: u64,
}

pub(crate) struct Cache {
    programs: [Option<Program>; 4],
    attempted: [bool; 4],
    seen: [u64; 4],
    metrics: Metrics,
    graphs: [Option<Program>; 2],
    graph_attempted: [bool; 2],
    graph_seen: [u64; 2],
    graph_installed: Option<GraphInstallation>,
}

impl Cache {
    pub(crate) fn new() -> Self {
        let enabled = matches!(
            std::env::var("CDL_SUBRING_JIT").as_deref(),
            Ok("1" | "on")
        );
        Self {
            programs: [None, None, None, None],
            attempted: [false; 4],
            seen: [0; 4],
            graphs: [None, None],
            graph_attempted: [false; 2],
            graph_seen: [0; 2],
            graph_installed: None,
            metrics: Metrics {
                enabled,
                ..Metrics::default()
            },
        }
    }

    pub(crate) fn enabled(&mut self, enabled: bool) {
        self.metrics.enabled = enabled;
    }

    pub(crate) fn graph_enabled(&mut self, enabled: bool) {
        self.metrics.graph_enabled = enabled;
    }

    pub(crate) fn metrics(&self) -> Metrics {
        self.metrics
    }

    /// The caller owns the complete input slice and native packet extent, and
    /// retains every source until the request's terminal native completion.
    pub(crate) unsafe fn graph(
        &mut self,
        session: *mut c_void,
        packets: *mut u8,
        stride: usize,
        inputs: &[crate::rdma::Submission],
    ) -> Option<c_int> {
        if !self.metrics.graph_enabled {
            self.graph_installed = None;
            return None;
        }
        if inputs.is_empty() || inputs.len() > 256 {
            self.graph_installed = None;
            return None;
        }
        let first = inputs.first()?;
        let wide = first.wide != 0;
        let index = usize::from(wide);
        if self.graphs[index].is_none() {
            self.graph_seen[index] = self.graph_seen[index].saturating_add(1);
        }
        if self.graphs[index].is_none()
            && !self.graph_attempted[index]
            && self.graph_seen[index] >= 8
        {
            self.graph_attempted[index] = true;
            let started = Instant::now();
            match Program::compile_graph(session, wide) {
                Ok(program) => {
                    self.metrics.programs += 1;
                    self.metrics.graph_programs += 1;
                    self.metrics.code_bytes += program.bytes.to_u64();
                    self.metrics.graph_code_bytes += program.bytes.to_u64();
                    self.metrics.executable_bytes += program.mapped.to_u64();
                    self.metrics.graph_executable_bytes +=
                        program.mapped.to_u64();
                    self.metrics.graph_image_bytes +=
                        core::mem::size_of::<GraphShape>().to_u64();
                    self.metrics.packet_bytes = self
                        .metrics
                        .packet_bytes
                        .max(program.packet_bytes.to_u64());
                    self.graphs[index] = Some(program);
                }
                Err(error) => {
                    self.metrics.compile_failures += 1;
                    ::wasm_direct_core::tracing::warn!(
                        "Native graph specialization: {error}"
                    );
                }
            }
            let elapsed =
                u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            self.metrics.compiled_ns =
                self.metrics.compiled_ns.saturating_add(elapsed);
            self.metrics.graph_compiled_ns =
                self.metrics.graph_compiled_ns.saturating_add(elapsed);
        }
        if let Some(program) = &self.graphs[index] {
            if stride != program.packet_bytes {
                self.graph_installed = None;
                return None;
            }
            let (installed, added, fresh) = unsafe {
                program.install_graph(
                    packets,
                    inputs.len(),
                    wide,
                    self.graph_installed,
                )
            };
            self.graph_installed = Some(installed);
            self.metrics.graph_image_packets += added.to_u64();
            self.metrics.graph_image_resets += u64::from(fresh);
            self.metrics.graph_image_reuses += u64::from(added == 0);
            let status = unsafe { program.call_graph(packets, stride, inputs) };
            if status >= 0 {
                self.metrics.graph_calls += 1;
                self.metrics.graph_requests += inputs.len().to_u64();
                if wide {
                    self.metrics.wide_calls += inputs.len().to_u64();
                } else {
                    self.metrics.narrow_calls += inputs.len().to_u64();
                }
                return Some(status);
            }
            self.metrics.guard_misses += 1;
            self.metrics.graph_guard_misses += 1;
        }
        self.graph_installed = None;
        self.metrics.graph_original_cohorts += 1;
        None
    }

    /// The caller retains its native source through the posted chain's final
    /// CQE.
    pub(crate) unsafe fn submit(
        &mut self,
        session: *mut c_void,
        posting: Posting,
    ) -> Option<c_int> {
        unsafe { self.execute(session, None, posting) }
    }

    /// The packet extent remains stable through native posting. The caller
    /// retains each source through its final native completion.
    pub(crate) unsafe fn prepare(
        &mut self,
        session: *mut c_void,
        packet: *mut u8,
        posting: Posting,
    ) -> Option<c_int> {
        unsafe { self.execute(session, Some(packet), posting) }
    }

    unsafe fn execute(
        &mut self,
        session: *mut c_void,
        packet: Option<*mut u8>,
        posting: Posting,
    ) -> Option<c_int> {
        let Posting {
            cell,
            length,
            expected,
            request,
            wide,
        } = posting;
        let index = usize::from(wide) + 2 * usize::from(packet.is_some());
        if self.metrics.enabled {
            self.seen[index] = self.seen[index].saturating_add(1);
            if self.programs[index].is_none()
                && !self.attempted[index]
                && self.seen[index] >= 64
            {
                self.attempted[index] = true;
                let started = Instant::now();
                match Program::compile(session, wide, packet.is_some()) {
                    Ok(program) => {
                        self.metrics.programs += 1;
                        self.metrics.code_bytes += program.bytes.to_u64();
                        self.metrics.executable_bytes +=
                            program.mapped.to_u64();
                        self.metrics.packet_bytes = self
                            .metrics
                            .packet_bytes
                            .max(program.packet_bytes.to_u64());
                        self.programs[index] = Some(program);
                    }
                    Err(error) => {
                        self.metrics.compile_failures += 1;
                        ::wasm_direct_core::tracing::warn!(
                            "Native specialization: {error}"
                        );
                    }
                }
                self.metrics.compiled_ns =
                    self.metrics.compiled_ns.saturating_add(
                        u64::try_from(started.elapsed().as_nanos())
                            .unwrap_or(u64::MAX),
                    );
            }
            if let Some(program) = &self.programs[index] {
                let status = match packet {
                    Some(packet) => unsafe {
                        program
                            .call_into(packet, cell, length, expected, request)
                    },
                    None => unsafe {
                        program.call(cell, length, expected, request)
                    },
                };
                if status >= 0 {
                    if wide {
                        self.metrics.wide_calls += 1;
                    } else {
                        self.metrics.narrow_calls += 1;
                    }
                    if packet.is_some() {
                        self.metrics.prepared_calls += 1;
                    }
                    return Some(status);
                }
                self.metrics.guard_misses += 1;
            }
        }
        self.metrics.original_calls += 1;
        None
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        ::wasm_direct_core::tracing::info!(
            "RNIC_JIT {}",
            serde_json::to_string(&self.metrics).expect("native metrics")
        );
    }
}
