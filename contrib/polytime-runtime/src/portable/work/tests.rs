#[cfg(feature = "compiler-graph")]
use alloc::string::ToString;
use alloc::{rc::Rc, vec, vec::Vec};
use core::cell::{Cell, RefCell};
#[cfg(feature = "compiler-graph")]
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "compiler-graph")]
use polyasm::{
    AlwaysScope, AlwaysScopeKind, ByteOrder, Function as DomainFunction,
    Instruction, Module, UNUSED_REGISTER, ValueType,
};
use polyasm_format::{
    Header, decode_container, decode_sections, encode_container,
    executable::{
        self, AbiParam, CallingConvention, Extension as AbiExtension, Function,
        Image, InstructionRecord, InstructionStream, Linkage,
        Opcode as ExecutableOpcode, Purpose as AbiPurpose,
        ScalarType as AbiType,
    },
    syscall::Id,
    work::{self, Table},
};
#[cfg(feature = "compiler-graph")]
use polytime_compiler::{
    Workload,
    environment::{MetricKind, MetricOrigin},
    target::Target,
};
use wasm_direct_core::{
    dylib::handle::GuestWorkHandleExt, edma::result::Return,
};

use crate::PortableGuestMemory;
#[cfg(feature = "compiler-graph")]
use crate::{
    ActivationTelemetrySample, ExecutionIdentity, FallbackEngine,
    RegionTelemetrySample, publish_lane_measurements,
};

use super::*;

const ALLOC_EVENT: u8 = 10;
const HEAP_DEALLOC_EVENT: u8 = 11;
const START_EVENT: u8 = 20;
const POLL_EVENT: u8 = 21;
const DROP_EVENT: u8 = 22;
const DEALLOC_EVENT: u8 = 23;
const FINALIZE_CANCELLED_EVENT: u8 = 24;
const FINALIZE_READY_EVENT: u8 = 25;
const WORK_ID: u32 = 7;

#[cfg(feature = "compiler-graph")]
static LANE_MEASUREMENT_TICKS: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "compiler-graph")]
fn lane_measurement_ticks() -> Result<u64> {
    Ok(LANE_MEASUREMENT_TICKS.fetch_add(1, Ordering::Relaxed))
}

#[cfg(feature = "compiler-graph")]
const TEST_WORK_DEMAND: WorkDemand =
    WorkDemand::input_chunks("test-work-poll-budget", 1, 1024, 1, 1, 1, 1);

#[derive(Clone)]
struct CountingHost {
    events: Rc<RefCell<Vec<u8>>>,
    trap: Option<u64>,
}

impl PortableHost for CountingHost {
    fn supports(&self, id: Id) -> bool {
        id == Id::RuntimeAbort
    }

    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        _memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        if id != Id::RuntimeAbort || args.len() != 1 {
            return Err(Error::new(ErrorKind::InvalidArgument, function, pc));
        }
        let event = u8::try_from(args[0]).map_err(|_| {
            Error::new(ErrorKind::NumericOverflow, function, pc)
        })?;
        self.events.borrow_mut().push(event);
        if self.trap == Some(u64::from(event)) {
            return Err(Error::new(ErrorKind::Trap, function, pc));
        }
        Ok(0)
    }
}

impl Host for CountingHost {
    fn syscall(
        &mut self,
        _request: crate::SyscallRequest,
        _memory: crate::SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        Err(Error::new(ErrorKind::UnsupportedSyscall, function, pc))
    }

    fn supports_portable(&self, id: Id) -> bool {
        <Self as PortableHost>::supports(self, id)
    }

    fn portable_call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        <Self as PortableHost>::call(self, id, args, memory, function, pc)
    }
}

#[derive(Clone)]
struct FinalizingHost {
    authority: Rc<Cell<bool>>,
    fail: bool,
    inner: CountingHost,
    pending_once: bool,
}

impl PortableHost for FinalizingHost {
    #[inline]
    fn supports(&self, id: Id) -> bool {
        self.inner.supports(id)
    }

    #[inline]
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        self.inner.call(id, args, memory, function, pc)
    }
}

impl Host for FinalizingHost {
    fn finalize_work(&mut self, cancelled: bool) -> Result<()> {
        self.inner.events.borrow_mut().push(if cancelled {
            FINALIZE_CANCELLED_EVENT
        } else {
            FINALIZE_READY_EVENT
        });
        if self.pending_once && !cancelled {
            self.pending_once = false;
            return Err(Error::new(
                ErrorKind::TerminationPending,
                NO_LOCATION,
                NO_LOCATION,
            ));
        }
        self.authority.set(false);
        if self.fail {
            Err(Error::new(ErrorKind::Trap, NO_LOCATION, NO_LOCATION))
        } else {
            Ok(())
        }
    }

    #[inline]
    fn syscall(
        &mut self,
        request: crate::SyscallRequest,
        memory: crate::SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        self.inner.syscall(request, memory, function, pc)
    }

    #[inline]
    fn supports_portable(&self, id: Id) -> bool {
        self.inner.supports_portable(id)
    }

    #[inline]
    fn portable_call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        self.inner.portable_call(id, args, memory, function, pc)
    }
}

fn wire(fields: [u32; 6]) -> [u8; GUEST_LAYOUT_BYTES] {
    let mut bytes = [0; GUEST_LAYOUT_BYTES];
    for (index, value) in fields.into_iter().enumerate() {
        let start = index * size_of::<u32>();
        bytes[start..start + size_of::<u32>()]
            .copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

fn defined(
    name: &str,
    params: usize,
    returns: usize,
    code: Vec<u8>,
) -> Function {
    let i32 = AbiParam::normal(AbiType::I32);
    Function::defined(
        name,
        Linkage::Local,
        CallingConvention::Fast,
        vec![i32; params],
        vec![i32; returns],
        1,
        InstructionStream::new(&executable_records(&code)).unwrap(),
        Vec::new(),
    )
}

fn defined_poll(name: &str, code: Vec<u8>) -> Function {
    let i32 = AbiParam::normal(AbiType::I32);
    let guest_poll = AbiParam::new(
        AbiType::I8,
        AbiExtension::Unsigned,
        AbiPurpose::Normal,
        0,
    );
    Function::defined(
        name,
        Linkage::Local,
        CallingConvention::Fast,
        vec![i32],
        vec![guest_poll],
        1,
        InstructionStream::new(&executable_records(&code)).unwrap(),
        Vec::new(),
    )
}

fn executable_records(code: &[u8]) -> Vec<InstructionRecord> {
    let mut cursor = 0;
    let mut records = Vec::new();
    while cursor < code.len() {
        let byte = code[cursor];
        let (opcode, prefix) = if byte == 220 {
            let encoded = u16::from_le_bytes(
                code[cursor + 1..cursor + 3].try_into().unwrap(),
            );
            let tag = if encoded < 310 {
                ExecutableOpcode::Trap.tag() + encoded
            } else {
                ExecutableOpcode::AtomicLoadI8.tag() + (encoded - 323)
            };
            (ExecutableOpcode::from_tag(tag).unwrap(), 3)
        } else {
            (
                ExecutableOpcode::from_tag(
                    ExecutableOpcode::Nop.tag() + u16::from(byte),
                )
                .unwrap(),
                1,
            )
        };
        let tail = &code[cursor + prefix..];
        let (record, operands) = (0..=tail.len())
            .find_map(|len| {
                InstructionRecord::new(
                    opcode,
                    u16::try_from(prefix + len).ok()?,
                    prefix as u16,
                    tail[..len].to_vec(),
                )
                .ok()
                .map(|record| (record, len))
            })
            .unwrap();
        records.push(record);
        cursor += prefix + operands;
    }
    records
}

#[cfg(feature = "compiler-graph")]
fn scope_domain_function(function: &mut DomainFunction, root: u32) {
    function.always_scopes_mut().clear();
    function.push_always_scope(AlwaysScope::new(
        AlwaysScopeKind::Function,
        u32::MAX,
        u32::MAX,
        root,
    ));
    let starts = ::polyasm::always_block_starts(&function).unwrap();
    for (block, &start) in starts.iter().enumerate() {
        let end = starts
            .get(block + 1)
            .copied()
            .unwrap_or(function.code().len() as u32);
        let statements = end
            - u32::from(function.code().get(end as usize - 1).is_some_and(
                |instruction| {
                    matches!(
                        instruction.opcode,
                        ::polyasm::Opcode::Branch
                            | ::polyasm::Opcode::BranchIf
                            | ::polyasm::Opcode::PortableFallback
                            | ::polyasm::Opcode::Return
                            | ::polyasm::Opcode::Trap
                    )
                },
            ));
        for instruction in start..statements {
            function.push_always_scope(AlwaysScope::new(
                AlwaysScopeKind::Statement,
                block as u32,
                instruction - start,
                ::polyasm::ALWAYS_CAPABILITY_MASK,
            ));
        }
    }
}

#[cfg(feature = "compiler-graph")]
fn domain_function(
    name: &str,
    params: Vec<ValueType>,
    result: Option<ValueType>,
    registers: Vec<ValueType>,
    code: Vec<Instruction>,
) -> DomainFunction {
    let mut function =
        DomainFunction::new(name, params, result, registers, code);
    scope_domain_function(&mut function, ::polyasm::ALWAYS_CAPABILITY_MASK);
    function
}

#[cfg(feature = "compiler-graph")]
fn domain_fallback_function(
    name: &str,
    params: Vec<ValueType>,
    result: Option<ValueType>,
    record: u32,
) -> DomainFunction {
    let mut function = DomainFunction::new(
        name,
        params.clone(),
        result,
        params,
        vec![Instruction::portable_fallback(record)],
    );
    scope_domain_function(&mut function, 0);
    function
}

fn constant(value: i16) -> Vec<u8> {
    let mut code = vec![69, 0];
    code.extend_from_slice(&value.to_le_bytes());
    code.push(1);
    code
}

fn store_layout_prefix() -> Vec<u8> {
    let params = Layout::new::<(u32,)>();
    let ret = Layout::new::<Return<()>>();
    let fields = [8, 8, params.size(), params.align(), ret.size(), ret.align()];
    let mut code = Vec::new();
    for (index, field) in fields.into_iter().enumerate() {
        code.extend_from_slice(&[70, 1]);
        code.extend_from_slice(&i32::try_from(field).unwrap().to_le_bytes());
        code.extend_from_slice(&[136, 0]);
        code.extend_from_slice(
            &i32::try_from(index * size_of::<u32>())
                .unwrap()
                .to_le_bytes(),
        );
        code.push(1);
    }
    code
}

fn store_layout() -> Vec<u8> {
    let mut code = store_layout_prefix();
    code.extend_from_slice(&constant(4096));
    code
}

fn event(value: u8) -> Vec<u8> {
    vec![68, 0, value, 220, 1, 0, Id::RuntimeAbort as u8]
}

fn event_return(value: u8, result: u8) -> Vec<u8> {
    let mut code = event(value);
    code.extend_from_slice(&[68, 0, result, 1]);
    code
}

fn artifact() -> Vec<u8> {
    let mut image = Image::new(u32::MAX);
    image.push_function(defined("a-heap-alloc", 2, 1, constant(64)));
    image.push_function(defined("b-heap-dealloc", 3, 0, vec![1]));
    image.push_function(defined("c-work-alloc", 1, 1, store_layout()));
    image.push_function(defined_poll("d-work-start", vec![66, 0, 1]));
    image.push_function(defined_poll("e-work-poll", vec![67, 0, 1]));
    image.push_function(defined("f-work-drop", 1, 0, vec![1]));
    image.push_function(defined("g-work-dealloc", 1, 0, vec![1]));

    let mut lifecycle = Table::new(0, 1);
    lifecycle.push(Work::new(
        WORK_ID,
        2,
        3,
        4,
        5,
        6,
        b"{\"path\":\"/\"}\0".to_vec(),
    ));

    let function_count = u32::try_from(image.functions().len()).unwrap();
    let sections = [
        executable::encode(&image).unwrap(),
        work::encode(&lifecycle).unwrap(),
    ];
    encode_container(
        Header::new(1, image.entry(), function_count, 0),
        &[],
        &sections,
    )
    .unwrap()
}

#[cfg(feature = "compiler-graph")]
fn hybrid_artifact() -> Vec<u8> {
    let bytes = artifact();
    let container = decode_container(&bytes).unwrap();
    let header = container.header();
    let sections = decode_sections(container.payload()).unwrap();
    let mut image = executable::decode(&sections[0]).unwrap();
    assert_eq!(image.entry(), header.entry());
    for name in ["h-kernel-ebpf", "i-user-ebpf", "j-wasm", "k-verilog"] {
        image.push_function(defined(name, 0, 1, constant(1)));
    }

    let mut module = Module::new(header.memory_pages());
    module.set_entry(header.entry());
    for (name, params, result, record) in [
        (
            "a-heap-alloc",
            vec![ValueType::U32; 2],
            Some(ValueType::U32),
            0,
        ),
        ("b-heap-dealloc", vec![ValueType::U32; 3], None, 1),
        (
            "c-work-alloc",
            vec![ValueType::U32],
            Some(ValueType::U32),
            2,
        ),
    ] {
        module.push_function(domain_fallback_function(
            name, params, result, record,
        ));
    }
    module.push_function(domain_function(
        "d-work-start",
        vec![ValueType::U32],
        Some(ValueType::U32),
        vec![ValueType::U32; 5],
        vec![
            Instruction::call(ValueType::U32, 1, UNUSED_REGISTER, 0, 7),
            Instruction::call(ValueType::U32, 2, UNUSED_REGISTER, 0, 8),
            Instruction::call(ValueType::U32, 3, UNUSED_REGISTER, 0, 9),
            Instruction::call(ValueType::U32, 4, UNUSED_REGISTER, 0, 10),
            Instruction::return_(ValueType::U32, 4),
        ],
    ));
    module.push_function(domain_function(
        "e-work-poll",
        vec![ValueType::U32],
        Some(ValueType::U32),
        vec![ValueType::U32; 2],
        vec![
            Instruction::constant(ValueType::U32, 1, 1),
            Instruction::return_(ValueType::U32, 1),
        ],
    ));
    for (name, record) in [("f-work-drop", 5), ("g-work-dealloc", 6)] {
        module.push_function(domain_fallback_function(
            name,
            vec![ValueType::U32],
            None,
            record,
        ));
    }
    let mut kernel_code = vec![Instruction::nop(); 8];
    kernel_code.extend([
        Instruction::branch(9),
        Instruction::constant(ValueType::U32, 0, 1),
        Instruction::return_(ValueType::U32, 0),
    ]);
    module.push_function(domain_function(
        "h-kernel-ebpf",
        Vec::new(),
        Some(ValueType::U32),
        vec![ValueType::U32],
        kernel_code,
    ));
    module.push_function(domain_function(
        "i-user-ebpf",
        Vec::new(),
        Some(ValueType::U32),
        vec![ValueType::U32; 2],
        vec![
            Instruction::constant(ValueType::U32, 0, 0),
            Instruction::load(ByteOrder::Little, ValueType::U32, 1, 0, 0),
            Instruction::return_(ValueType::U32, 1),
        ],
    ));
    module.push_function(domain_function(
        "j-wasm",
        Vec::new(),
        Some(ValueType::U32),
        vec![ValueType::F32, ValueType::U32],
        vec![
            Instruction::constant(
                ValueType::F32,
                0,
                i64::from(1_f32.to_bits()),
            ),
            Instruction::constant(ValueType::U32, 1, 1),
            Instruction::return_(ValueType::U32, 1),
        ],
    ));
    module.push_function(domain_function(
        "k-verilog",
        Vec::new(),
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::constant(ValueType::U32, 0, 1),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    module.push_section(executable::encode(&image).unwrap());
    module.push_section(sections[1].clone());
    ::polyasm::verify(&module).unwrap();
    ::polyasm::encode(&module).unwrap()
}

#[cfg(feature = "compiler-graph")]
fn pending_hybrid_artifact() -> Vec<u8> {
    let mut module = ::polyasm::decode(&hybrid_artifact()).unwrap();
    let start = &mut module.functions_mut()[3];
    let return_index = start.code().len() - 1;
    start
        .code_mut()
        .insert(return_index, Instruction::constant(ValueType::U32, 4, 0));
    scope_domain_function(start, ::polyasm::ALWAYS_CAPABILITY_MASK);
    ::polyasm::encode(&module).unwrap()
}

fn counting_artifact(state_virt: i16) -> Vec<u8> {
    let mut image = Image::new(u32::MAX);
    image.push_function(defined("a-heap-alloc", 2, 1, constant(64)));
    image.push_function(defined("b-heap-dealloc", 3, 0, {
        let mut code = event(HEAP_DEALLOC_EVENT);
        code.push(1);
        code
    }));
    image.push_function(defined("c-work-alloc", 1, 1, {
        let mut code = store_layout_prefix();
        code.extend_from_slice(&event(ALLOC_EVENT));
        code.extend_from_slice(&constant(state_virt));
        code
    }));
    image.push_function(defined_poll(
        "d-work-start",
        event_return(START_EVENT, 0),
    ));
    image.push_function(defined_poll(
        "e-work-poll",
        event_return(POLL_EVENT, 1),
    ));
    image.push_function(defined("f-work-drop", 1, 0, {
        let mut code = event(DROP_EVENT);
        code.push(1);
        code
    }));
    image.push_function(defined("g-work-dealloc", 1, 0, {
        let mut code = event(DEALLOC_EVENT);
        code.push(1);
        code
    }));
    image.push_function(Function::syscall(
        "z-runtime-abort",
        CallingConvention::Fast,
        vec![AbiParam::normal(AbiType::I32)],
        vec![],
        Id::RuntimeAbort as u8,
    ));

    let mut lifecycle = Table::new(0, 1);
    lifecycle.push(Work::new(WORK_ID, 2, 3, 4, 5, 6, Vec::new()));

    let function_count = u32::try_from(image.functions().len()).unwrap();
    let sections = [
        executable::encode(&image).unwrap(),
        work::encode(&lifecycle).unwrap(),
    ];
    encode_container(
        Header::new(1, image.entry(), function_count, 0),
        &[],
        &sections,
    )
    .unwrap()
}

#[cfg(feature = "compiler-graph")]
fn pending_hybrid_counting_artifact() -> Vec<u8> {
    let bytes = counting_artifact(4096);
    let container = decode_container(&bytes).unwrap();
    let sections = decode_sections(container.payload()).unwrap();
    let mut module = Module::new(container.header().memory_pages());
    module.set_entry(container.header().entry());
    for (name, params, result, record) in [
        (
            "a-heap-alloc",
            vec![ValueType::U32; 2],
            Some(ValueType::U32),
            0,
        ),
        ("b-heap-dealloc", vec![ValueType::U32; 3], None, 1),
        (
            "c-work-alloc",
            vec![ValueType::U32],
            Some(ValueType::U32),
            2,
        ),
        (
            "d-work-start",
            vec![ValueType::U32],
            Some(ValueType::U32),
            3,
        ),
        ("e-work-poll", vec![ValueType::U32], Some(ValueType::U32), 4),
        ("f-work-drop", vec![ValueType::U32], None, 5),
        ("g-work-dealloc", vec![ValueType::U32], None, 6),
    ] {
        module.push_function(domain_fallback_function(
            name, params, result, record,
        ));
    }
    module.push_function(domain_function(
        "z-runtime-abort",
        vec![ValueType::U32],
        None,
        vec![ValueType::U32],
        vec![Instruction::return_void()],
    ));
    module.push_section(sections[0].clone());
    module.push_section(sections[1].clone());
    ::polyasm::verify(&module).unwrap();
    ::polyasm::encode(&module).unwrap()
}

fn multiple_work_artifact() -> (Vec<u8>, Vec<(u32, u8)>) {
    let mut identities = [0x0000_0001, 0x0000_0002, 0x0000_0003, 0x8000_0001];
    identities.sort_unstable();

    let mut image = Image::new(u32::MAX);
    image.push_function(defined("00-heap-alloc", 2, 1, constant(64)));
    image.push_function(defined("01-heap-dealloc", 3, 0, vec![1]));
    let mut lifecycle = Table::new(0, 1);
    let mut expected = Vec::new();
    let names = [
        ("10-alloc", "11-start", "12-poll", "13-drop", "14-dealloc"),
        ("20-alloc", "21-start", "22-poll", "23-drop", "24-dealloc"),
        ("30-alloc", "31-start", "32-poll", "33-drop", "34-dealloc"),
        ("40-alloc", "41-start", "42-poll", "43-drop", "44-dealloc"),
    ];
    for (index, id) in identities.iter().copied().enumerate() {
        let event_base = 40 + u8::try_from(index).unwrap() * 10;
        let (alloc_name, start_name, poll_name, drop_name, dealloc_name) =
            names[index];
        let alloc = u32::try_from(image.functions().len()).unwrap();
        image.push_function(defined(alloc_name, 1, 1, {
            let mut code = store_layout_prefix();
            code.extend_from_slice(&event(event_base));
            code.extend_from_slice(&constant(4096));
            code
        }));
        let start = u32::try_from(image.functions().len()).unwrap();
        image.push_function(defined_poll(
            start_name,
            event_return(event_base + 1, 0),
        ));
        let poll = u32::try_from(image.functions().len()).unwrap();
        image.push_function(defined_poll(
            poll_name,
            event_return(event_base + 2, 1),
        ));
        let drop = u32::try_from(image.functions().len()).unwrap();
        image.push_function(defined(drop_name, 1, 0, {
            let mut code = event(event_base + 3);
            code.push(1);
            code
        }));
        let dealloc = u32::try_from(image.functions().len()).unwrap();
        image.push_function(defined(dealloc_name, 1, 0, {
            let mut code = event(event_base + 4);
            code.push(1);
            code
        }));
        lifecycle.push(Work::new(
            id,
            alloc,
            start,
            poll,
            drop,
            dealloc,
            Vec::new(),
        ));
        expected.push((id, event_base));
    }
    image.push_function(Function::syscall(
        "zz-runtime-abort",
        CallingConvention::Fast,
        vec![AbiParam::normal(AbiType::I32)],
        vec![],
        Id::RuntimeAbort as u8,
    ));

    let function_count = u32::try_from(image.functions().len()).unwrap();
    let sections = [
        executable::encode(&image).unwrap(),
        work::encode(&lifecycle).unwrap(),
    ];
    let bytes = encode_container(
        Header::new(1, image.entry(), function_count, 0),
        &[],
        &sections,
    )
    .unwrap();
    (bytes, expected)
}

fn counting_module(
    state_virt: i16,
    trap: Option<u64>,
) -> (PolytimeWorkModule<CountingHost>, Rc<RefCell<Vec<u8>>>) {
    let events = Rc::new(RefCell::new(Vec::new()));
    let host = CountingHost {
        events: events.clone(),
        trap,
    };
    let module = PolytimeWorkModule::decode(&counting_artifact(state_virt))
        .unwrap()
        .with_host(host)
        .unwrap();
    (module, events)
}

fn finalizing_module(
    fail: bool,
    pending_once: bool,
) -> (
    PolytimeWorkModule<FinalizingHost>,
    Rc<Cell<bool>>,
    Rc<RefCell<Vec<u8>>>,
) {
    let authority = Rc::new(Cell::new(true));
    let events = Rc::new(RefCell::new(Vec::new()));
    let host = FinalizingHost {
        authority: authority.clone(),
        fail,
        inner: CountingHost {
            events: events.clone(),
            trap: None,
        },
        pending_once,
    };
    let module = PolytimeWorkModule::decode(&counting_artifact(4096))
        .unwrap()
        .with_host(host)
        .unwrap();
    (module, authority, events)
}

#[test]
fn guest_u32_layout_is_decoded_only_as_little_endian_fields() {
    let layout = decode_layout(&wire([8, 4, 4, 4, 16, 8])).unwrap();

    assert_eq!(layout.validate().unwrap().size(), 32);
    assert_eq!(layout.validate().unwrap().align(), 8);
}

#[test]
fn zero_and_non_power_of_two_alignment_fail_closed() {
    assert_eq!(
        decode_layout(&wire([8, 0, 4, 4, 16, 8]))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidModule
    );
    assert_eq!(
        decode_layout(&wire([8, 3, 4, 4, 16, 8]))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidModule
    );
}

#[test]
fn work_only_artifact_has_no_ordinary_invokable_entry() {
    let artifact = PortableArtifact::decode(&artifact()).unwrap();
    let memory = LinearMemory::new(artifact.memory_pages()).unwrap();
    let events = Rc::new(RefCell::new(Vec::new()));
    let host = CountingHost { events, trap: None };
    let mut instance = artifact.instantiate(memory, host).unwrap();

    assert_eq!(
        instance
            .invoke_entry(&[], Limits::default())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidModule
    );
}

#[cfg(feature = "compiler-graph")]
#[test]
fn semantic_only_work_domain_retains_its_linked_record_engine() {
    let mut module = ::polyasm::decode(&hybrid_artifact()).unwrap();
    module.functions_mut()[0] = domain_function(
        "a-heap-alloc",
        vec![ValueType::U32; 2],
        Some(ValueType::U32),
        vec![ValueType::U32; 3],
        vec![
            Instruction::constant(ValueType::U32, 2, 64),
            Instruction::return_(ValueType::U32, 2),
        ],
    );
    module.functions_mut()[1] = domain_function(
        "b-heap-dealloc",
        vec![ValueType::U32; 3],
        None,
        vec![ValueType::U32; 3],
        vec![Instruction::return_void()],
    );
    module.functions_mut()[2] = domain_function(
        "c-work-alloc",
        vec![ValueType::U32],
        Some(ValueType::U32),
        vec![ValueType::U32; 2],
        vec![
            Instruction::constant(ValueType::U32, 1, 4096),
            Instruction::return_(ValueType::U32, 1),
        ],
    );
    for (index, name) in [(5, "f-work-drop"), (6, "g-work-dealloc")] {
        module.functions_mut()[index] = domain_function(
            name,
            vec![ValueType::U32],
            None,
            vec![ValueType::U32],
            vec![Instruction::return_void()],
        );
    }
    assert!(module.functions().iter().all(|function| {
        function.code().iter().all(|instruction| {
            instruction.opcode != ::polyasm::Opcode::PortableFallback
        })
    }));

    assert!(PortableArtifact::for_domain(&module).unwrap().is_some());
}

#[test]
fn numeric_module_runs_the_complete_guest_work_lifecycle() {
    let module = PolytimeWorkModule::decode(&artifact()).unwrap();
    let template = module.get(WORK_ID).unwrap();
    let mut work = template
        .instantiate()
        .unwrap()
        .typed::<(u32,), ()>()
        .unwrap();

    assert_eq!(work.manifest_str().unwrap().to_bytes(), b"{\"path\":\"/\"}");
    assert_eq!(
        work.alloc_raw(8, 3).unwrap_err().kind(),
        ErrorKind::InvalidModule
    );
    let (virt, phy) = work.alloc_raw(8, 8).unwrap();
    let phy = phy.cast::<u64>();
    assert_eq!(virt, 64);
    // SAFETY: alloc_raw validated this complete fixed-memory range.
    unsafe { phy.write(42) };
    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(work.poll(), GuestPoll::Ready);
    // SAFETY: alloc_raw validated this complete fixed-memory range and
    // the fixed allocation remains alive for the whole work lifetime.
    assert_eq!(unsafe { phy.read() }, 42);
}

#[cfg(feature = "runtime-jit")]
#[test]
fn evidence_free_lifecycle_runs_through_the_compiled_role_entry() {
    let module = PolytimeWorkModule::decode(&artifact()).unwrap();
    let template = module.get(WORK_ID).unwrap();
    let mut work = template.instantiate().unwrap();
    work.set_execution_evidence(false);

    let (virt, phy) = work.alloc_raw(8, 8).unwrap();
    let phy = phy.cast::<u64>();
    assert_eq!(virt, 64);
    unsafe { phy.write(42) };
    assert!(work.uses_compiled_role_entry(Role::Start));
    assert!(work.uses_compiled_role_entry(Role::Poll));
    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(work.poll(), GuestPoll::Ready);
    assert_eq!(unsafe { phy.read() }, 42);
    assert!(work.entered_compiled_role(Role::Start));
    assert!(work.entered_compiled_role(Role::Poll));
}

#[test]
fn host_finalization_is_once_after_drop_and_before_dealloc() {
    let (module, authority, events) = finalizing_module(false, false);
    let instantiate = || module.get(WORK_ID).unwrap().instantiate().unwrap();

    let mut cancelled = instantiate();
    events.borrow_mut().clear();
    assert_eq!(cancelled.start(), GuestPoll::Pending);
    drop(cancelled);
    assert!(!authority.get());
    assert_eq!(
        *events.borrow(),
        [
            START_EVENT,
            DROP_EVENT,
            FINALIZE_CANCELLED_EVENT,
            DEALLOC_EVENT,
        ]
    );

    authority.set(true);
    events.borrow_mut().clear();
    let mut ready = instantiate();
    events.borrow_mut().clear();
    assert_eq!(ready.start(), GuestPoll::Pending);
    assert_eq!(ready.poll(), GuestPoll::Ready);
    drop(ready);
    assert!(!authority.get());
    assert_eq!(
        *events.borrow(),
        [START_EVENT, POLL_EVENT, FINALIZE_READY_EVENT, DEALLOC_EVENT,]
    );
}

#[test]
fn finalization_error_is_preserved_after_revocation_and_not_retried() {
    let (module, authority, events) = finalizing_module(true, false);
    let mut work = module.get(WORK_ID).unwrap().instantiate().unwrap();
    events.borrow_mut().clear();

    assert_eq!(work.start(), GuestPoll::Pending);
    work.cancel_live();
    let error = work.finalize_host(true).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Trap);
    assert!(!authority.get());
    drop(work);
    assert_eq!(
        *events.borrow(),
        [
            START_EVENT,
            DROP_EVENT,
            FINALIZE_CANCELLED_EVENT,
            DEALLOC_EVENT,
        ]
    );
}

#[test]
fn pending_finalization_retains_authority_and_retries_before_dealloc() {
    let (module, authority, events) = finalizing_module(false, true);
    let mut work = module.get(WORK_ID).unwrap().instantiate().unwrap();
    events.borrow_mut().clear();

    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(work.poll(), GuestPoll::Ready);
    let error = work.finalize_host(false).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TerminationPending);
    assert!(authority.get());
    assert_eq!(
        *events.borrow(),
        [START_EVENT, POLL_EVENT, FINALIZE_READY_EVENT,]
    );

    work.finalize_host(false).unwrap();
    assert!(!authority.get());
    drop(work);
    assert_eq!(
        *events.borrow(),
        [
            START_EVENT,
            POLL_EVENT,
            FINALIZE_READY_EVENT,
            FINALIZE_READY_EVENT,
            DEALLOC_EVENT,
        ]
    );
}

#[test]
fn drop_cancels_pending_finalization_before_dealloc() {
    let (module, authority, events) = finalizing_module(false, true);
    let mut work = module.get(WORK_ID).unwrap().instantiate().unwrap();
    events.borrow_mut().clear();

    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(work.poll(), GuestPoll::Ready);
    drop(work);

    assert!(!authority.get());
    assert_eq!(
        *events.borrow(),
        [
            START_EVENT,
            POLL_EVENT,
            FINALIZE_READY_EVENT,
            FINALIZE_CANCELLED_EVENT,
            DEALLOC_EVENT,
        ]
    );
}

#[cfg(all(feature = "compiler-graph", feature = "runtime-jit"))]
#[test]
fn hybrid_evidence_free_lifecycle_runs_through_the_compiled_role_entry() {
    let module = PolytimeWorkModule::decode(&hybrid_artifact()).unwrap();
    let mut work = module
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(
            Workload::queries(1),
            TEST_WORK_DEMAND,
        )
        .unwrap();
    assert!(work.is_hybrid());
    work.set_execution_evidence(false);
    let before = work.compiled_fallback_entries();
    assert!(before > 0);
    assert_eq!(work.start(), GuestPoll::Ready);
    assert!(work.compiled_fallback_entries() >= before);
}

#[cfg(feature = "compiler-graph")]
#[test]
fn domain_work_records_tier_one_candidates_and_runs_the_global_optimum() {
    let module = PolytimeWorkModule::decode(&hybrid_artifact()).unwrap();
    let mut work = module
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(
            Workload::queries(1),
            TEST_WORK_DEMAND,
        )
        .unwrap();

    assert!(work.is_hybrid());
    assert_eq!(work.start(), GuestPoll::Ready);
    let events = work.backend_executions();
    assert!(!events.is_empty());
    assert!(events.iter().all(|event| {
        event.completed
            && event.target == Target::Wasm
            && event.scope == crate::ExecutionScope::UserSpace
    }));
    assert!(
        work.region_preparations()
            .iter()
            .all(|prepared| prepared.target == Target::Wasm)
    );
    for lane in [
        ExecutionLane::EbpfKernel,
        ExecutionLane::EbpfUser,
        ExecutionLane::VerilogEmulator,
    ] {
        assert!(
            work.candidate_availability()
                .iter()
                .any(|candidate| { candidate.activation.lane == lane })
        );
    }
    assert!(!work.placement_evidence().unwrap().optimal);
    assert_eq!(
        work.placement_evidence().unwrap().proof,
        GlobalPlacementProof::PortableBootstrap,
    );
    let summary = work.verify_execution_integrity().unwrap();
    assert_eq!(summary.ebpf_kernel, 0);
    assert_eq!(summary.ebpf_user, 0);
    assert_eq!(summary.verilog, 0);
    assert!(summary.wasm != 0);
    assert!(work.require_tier_one_execution().is_err());
}

#[cfg(feature = "compiler-graph")]
#[test]
fn a_supplied_placement_environment_publishes_exact_region_identities() {
    let bytes = hybrid_artifact();
    let workload = Workload::queries(1);
    let mut work = PolytimeWorkModule::decode(&bytes)
        .unwrap()
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(workload, TEST_WORK_DEMAND)
        .unwrap();
    assert_eq!(work.start(), GuestPoll::Ready);
    // The default local environment has no host identity, so no candidate can
    // name a region a collector could ever observe.
    assert!(work.region_preparations().iter().all(|prepared| {
        prepared
            .candidates
            .iter()
            .all(|candidate| candidate.region_telemetry.is_none())
    }));

    let host = ModuleId::new("polyasm-work-environment-test-host").unwrap();
    let mut placement = AutoPlacement::local(workload).unwrap();
    placement.environment_mut().host_identity = Some(host);
    let mut work = PolytimeWorkModule::decode(&bytes)
        .unwrap()
        .with_placement_environment(placement.environment().clone())
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(workload, TEST_WORK_DEMAND)
        .unwrap();
    assert_eq!(work.start(), GuestPoll::Ready);
    let mut observable = 0_usize;
    for prepared in work.region_preparations() {
        for candidate in prepared.candidates.iter() {
            // A reference-only lane prices a complete guest path, never this
            // closed region, so it stays unobservable by construction.
            if candidate.reference_only {
                assert!(candidate.region_telemetry.is_none());
                continue;
            }
            let region = candidate.region_telemetry.as_ref().unwrap();
            assert_eq!(region.activation, candidate.activation);
            assert_eq!(region.block, prepared.block);
            assert_eq!(region.function, prepared.function);
            assert_eq!(region.host, host);
            assert_eq!(region.workload, workload);
            observable = observable.checked_add(1).unwrap();
        }
    }
    assert!(observable != 0);
}

#[cfg(feature = "compiler-graph")]
#[test]
fn disposable_lane_measurement_includes_real_dealloc_and_replans_fresh() {
    let bytes = hybrid_artifact();
    let workload = Workload::queries(1);
    let host = ModuleId::new("work-lane-measurement-host").unwrap();
    let mut placement = AutoPlacement::local(workload).unwrap();
    placement.environment_mut().host_identity = Some(host);
    let module = PolytimeWorkModule::decode(&bytes)
        .unwrap()
        .with_placement_environment(placement.environment().clone());
    let template = module.get(WORK_ID).unwrap();
    let dealloc = template.work.function(Role::Dealloc);
    let mut measurement = template
        .instantiate_for_lane_measurement(
            workload,
            TEST_WORK_DEMAND,
            lane_measurement_ticks,
        )
        .unwrap();

    assert_eq!(measurement.start(), GuestPoll::Ready);
    let measured = measurement.complete_lane_measurement().unwrap();
    assert!(!measured.measurements.is_empty());
    assert!(
        measured
            .measurements
            .iter()
            .any(|sample| sample.region.function == dealloc),
        "the disposable epoch omitted real work Dealloc",
    );
    assert_eq!(
        measurement.complete_lane_measurement().unwrap_err().kind(),
        ErrorKind::MissingDemandBounds,
    );

    publish_lane_measurements(placement.environment_mut(), &measured).unwrap();
    let mut optimized = PolytimeWorkModule::decode(&bytes)
        .unwrap()
        .with_placement_environment(placement.environment().clone())
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(workload, TEST_WORK_DEMAND)
        .unwrap();
    assert!(optimized.placement_evidence().unwrap().optimal);
    assert_eq!(optimized.start(), GuestPoll::Ready);
    optimized.complete_execution().unwrap();
    let unit = WorkOutputIdentity::unit();
    let evidence = optimized.execution_evidence();
    assert!(evidence.invocations.len() > 1);
    let selected = evidence.verify_selected_output_oracle(unit, unit).unwrap();
    assert!(!selected.executions().is_empty());
    assert!(selected.executions().iter().enumerate().all(
        |(index, execution)| {
            execution.completion_sequence() == index as u64
        }
    ));
    assert_eq!(selected.module_id(), optimized.module_id());
    assert_eq!(selected.output(), unit);
    assert_eq!(selected.oracle(), unit);
    assert!(
        evidence
            .verify_selected_output_oracle(
                WorkOutputIdentity::u64(41),
                WorkOutputIdentity::u64(42),
            )
            .is_err()
    );
    assert!(
        evidence
            .verify_selected_output_oracle(
                WorkOutputIdentity::u64(0),
                WorkOutputIdentity::i64(0),
            )
            .is_err()
    );

    let mut polyasm_evidence = evidence.clone();
    let mut changed = 0_usize;
    for event in &mut polyasm_evidence.backend {
        if event.fallback_engine == Some(FallbackEngine::InternalWasm) {
            event.fallback_engine = Some(FallbackEngine::PolytimeMachine);
            changed += 1;
        }
    }
    for execution in &mut polyasm_evidence.executions {
        if execution.fallback_engine == Some(FallbackEngine::InternalWasm) {
            execution.fallback_engine = Some(FallbackEngine::PolytimeMachine);
        }
    }
    for invocation in &mut polyasm_evidence.invocations {
        for event in &mut invocation.backend {
            if event.fallback_engine == Some(FallbackEngine::InternalWasm) {
                event.fallback_engine = Some(FallbackEngine::PolytimeMachine);
            }
        }
        for execution in &mut invocation.executions {
            if execution.fallback_engine == Some(FallbackEngine::InternalWasm) {
                execution.fallback_engine =
                    Some(FallbackEngine::PolytimeMachine);
            }
        }
    }
    assert!(changed != 0);
    assert_eq!(
        polyasm_evidence.verify_integrity().unwrap().wasm,
        0,
        "strict InternalWasm taxonomy must not absorb PolytimeMachine",
    );
    assert!(polyasm_evidence.verify_output_oracle(unit, unit).is_err());
    let polyasm_receipt = polyasm_evidence
        .verify_selected_output_oracle(unit, unit)
        .unwrap();
    let completed = polyasm_evidence
        .backend
        .iter()
        .filter(|event| event.completed)
        .collect::<Vec<_>>();
    assert_eq!(polyasm_receipt.executions().len(), completed.len());
    assert!(
        polyasm_receipt
            .executions()
            .iter()
            .zip(completed)
            .all(|(receipt, event)| receipt.event() == event)
    );
    let polyasm_identity = polyasm_receipt
        .executions()
        .iter()
        .find(|receipt| {
            receipt.engine() == WorkSelectedExecutionEngine::PolytimeMachine
        })
        .unwrap()
        .identity();
    assert!(polyasm_receipt.executions().iter().any(|receipt| {
        let event = receipt.event();
        receipt.engine() == WorkSelectedExecutionEngine::PolytimeMachine
            && receipt.identity() == polyasm_identity
            && event.completed
            && event.target == Target::Wasm
            && event.activation.lane == ExecutionLane::Wasm
            && event.scope == ExecutionScope::UserSpace
            && event.fallback_engine == Some(FallbackEngine::PolytimeMachine)
    }));

    let fallback_event = polyasm_receipt
        .executions()
        .iter()
        .find(|receipt| receipt.identity() == polyasm_identity)
        .unwrap()
        .event()
        .clone();
    let mut ebpf_fallback = fallback_event.clone();
    ebpf_fallback.activation.lane = ExecutionLane::EbpfUser;
    ebpf_fallback.activation.target = Target::Ebpf;
    ebpf_fallback.activation.device = None;
    ebpf_fallback.fallback_engine = Some(FallbackEngine::InternalWasm);
    let ebpf_receipt =
        super::evidence::selected_execution_receipts(&[ebpf_fallback.clone()])
            .unwrap();
    assert_eq!(
        ebpf_receipt[0].engine(),
        WorkSelectedExecutionEngine::InternalWasm,
    );
    assert_eq!(
        ebpf_receipt[0].event().activation.lane,
        ExecutionLane::EbpfUser
    );

    let mut verilog_fallback = ebpf_fallback.clone();
    verilog_fallback.activation.lane = ExecutionLane::VerilogEmulator;
    verilog_fallback.activation.target =
        Target::Verilog(crate::AUTO_FPGA_TARGET.to_string());
    verilog_fallback.activation.device =
        Some(crate::AUTO_VERILOG_EMULATOR_DEVICE.to_string());
    assert_eq!(
        super::evidence::selected_execution_receipts(&[
            verilog_fallback.clone(),
        ])
        .unwrap()[0]
            .engine(),
        WorkSelectedExecutionEngine::InternalWasm,
    );
    let mut wrong_verilog_board = verilog_fallback;
    wrong_verilog_board.activation.target =
        Target::Verilog("not-the-runtime-board".to_string());
    assert!(
        super::evidence::selected_execution_receipts(&[wrong_verilog_board,])
            .is_err()
    );

    let native_target =
        Target::Native(::polytime_compiler::target::NativeArchitecture::X86_64);
    let mut native = fallback_event.clone();
    native.activation.lane = ExecutionLane::OtherDevice;
    native.activation.target = native_target.clone();
    native.activation.device = None;
    native.target = native_target;
    native.scope = ExecutionScope::Native;
    native.fallback_engine = None;
    assert_eq!(
        super::evidence::selected_execution_receipts(&[native]).unwrap()[0]
            .engine(),
        WorkSelectedExecutionEngine::Native,
    );

    let mut wrong_fallback_scope = ebpf_fallback.clone();
    wrong_fallback_scope.scope = ExecutionScope::LinuxKernel;
    assert!(
        super::evidence::selected_execution_receipts(&[wrong_fallback_scope,])
            .is_err()
    );
    let mut wrong_fallback_target = ebpf_fallback.clone();
    wrong_fallback_target.target = Target::Ebpf;
    assert!(
        super::evidence::selected_execution_receipts(&[wrong_fallback_target,])
            .is_err()
    );
    let mut wrong_activation_lane = ebpf_fallback.clone();
    wrong_activation_lane.activation.lane = ExecutionLane::Wasm;
    assert!(
        super::evidence::selected_execution_receipts(&[wrong_activation_lane,])
            .is_err()
    );
    let mut xdp_user = ebpf_fallback.clone();
    xdp_user.activation.target = Target::Xdp;
    assert!(super::evidence::selected_execution_receipts(&[xdp_user]).is_err());

    let mut duplicate_identity =
        super::evidence::selected_execution_receipts(&[
            ebpf_fallback.clone(),
            ebpf_fallback.clone(),
        ])
        .unwrap();
    assert_eq!(
        duplicate_identity[0].identity(),
        duplicate_identity[1].identity()
    );
    assert_eq!(duplicate_identity[0].completion_sequence(), 0);
    assert_eq!(duplicate_identity[1].completion_sequence(), 1);
    duplicate_identity[1].completion_sequence = 0;
    assert!(
        super::evidence::verify_selected_completion_sequence(
            &duplicate_identity,
        )
        .is_err()
    );
    let mut missing_fallback_engine = ebpf_fallback.clone();
    missing_fallback_engine.fallback_engine = None;
    assert!(
        super::evidence::selected_execution_receipts(&[
            missing_fallback_engine,
        ])
        .is_err()
    );
    assert!(
        super::evidence::completion_sequence(u128::from(u64::MAX) + 1).is_err()
    );

    let mut wrong_polyasm_target = polyasm_evidence.clone();
    for event in &mut wrong_polyasm_target.backend {
        if event.identity == polyasm_identity {
            event.target = Target::Ebpf;
        }
    }
    for invocation in &mut wrong_polyasm_target.invocations {
        for event in &mut invocation.backend {
            if event.identity == polyasm_identity {
                event.target = Target::Ebpf;
            }
        }
        for execution in &mut invocation.executions {
            if execution.identity == polyasm_identity {
                execution.target = Target::Ebpf;
            }
        }
    }
    for execution in &mut wrong_polyasm_target.executions {
        if execution.identity == polyasm_identity {
            execution.target = Target::Ebpf;
        }
    }
    assert!(
        wrong_polyasm_target
            .verify_selected_output_oracle(unit, unit)
            .is_err()
    );

    let mut wrong_polyasm_lane = polyasm_evidence.clone();
    for event in &mut wrong_polyasm_lane.backend {
        if event.identity == polyasm_identity {
            event.activation.lane = ExecutionLane::EbpfUser;
        }
    }
    for invocation in &mut wrong_polyasm_lane.invocations {
        for event in &mut invocation.backend {
            if event.identity == polyasm_identity {
                event.activation.lane = ExecutionLane::EbpfUser;
            }
        }
        for execution in &mut invocation.executions {
            if execution.identity == polyasm_identity {
                execution.activation.lane = ExecutionLane::EbpfUser;
            }
        }
    }
    for execution in &mut wrong_polyasm_lane.executions {
        if execution.identity == polyasm_identity {
            execution.activation.lane = ExecutionLane::EbpfUser;
        }
    }
    assert!(
        wrong_polyasm_lane
            .verify_selected_output_oracle(unit, unit)
            .is_err()
    );

    let mut wrong_polyasm_engine = polyasm_evidence.clone();
    for event in &mut wrong_polyasm_engine.backend {
        if event.identity == polyasm_identity {
            event.fallback_engine = Some(FallbackEngine::InternalWasm);
        }
    }
    for invocation in &mut wrong_polyasm_engine.invocations {
        for event in &mut invocation.backend {
            if event.identity == polyasm_identity {
                event.fallback_engine = Some(FallbackEngine::InternalWasm);
            }
        }
    }
    assert!(
        wrong_polyasm_engine
            .verify_selected_output_oracle(unit, unit)
            .is_err()
    );

    let rebuild = |evidence: &mut WorkExecutionEvidence| {
        evidence.backend = evidence
            .invocations
            .iter()
            .flat_map(|invocation| invocation.backend.iter().cloned())
            .collect();
        evidence.executions = evidence
            .invocations
            .iter()
            .flat_map(|invocation| invocation.executions.iter().cloned())
            .collect();
    };
    let mut mixed_epoch = polyasm_evidence.clone();
    let first_epoch = mixed_epoch.invocations[0]
        .plan_epoch
        .checked_add(1)
        .unwrap();
    mixed_epoch.invocations[0].plan_epoch = first_epoch;
    for event in &mut mixed_epoch.invocations[0].backend {
        event.identity.plan_epoch = first_epoch;
    }
    for execution in &mut mixed_epoch.invocations[0].executions {
        execution.identity.plan_epoch = first_epoch;
    }
    for prepared in Arc::make_mut(&mut mixed_epoch.invocations[0].preparations)
    {
        prepared.identity.plan_epoch = first_epoch;
    }
    rebuild(&mut mixed_epoch);
    mixed_epoch.verify_integrity().unwrap();
    assert!(
        mixed_epoch
            .verify_selected_output_oracle(unit, unit)
            .is_err()
    );

    let mut mixed_placement = polyasm_evidence.clone();
    mixed_placement.invocations[0]
        .placement
        .as_mut()
        .unwrap()
        .initial_states_examined += 1;
    mixed_placement.verify_integrity().unwrap();
    assert!(
        mixed_placement
            .verify_selected_output_oracle(unit, unit)
            .is_err()
    );

    let mut mixed_bootstrap = polyasm_evidence.clone();
    let bootstrap = mixed_bootstrap.invocations[0].placement.as_mut().unwrap();
    bootstrap.optimal = false;
    bootstrap.paper = None;
    bootstrap.proof = GlobalPlacementProof::PortableBootstrap;
    assert!(
        mixed_bootstrap
            .verify_selected_output_oracle(unit, unit)
            .is_err()
    );

    let mut forged_portable = optimized
        .execution_evidence()
        .invocations()
        .first()
        .unwrap()
        .clone();
    let forged_placement = forged_portable.placement.as_mut().unwrap();
    assert_eq!(
        forged_placement.proof,
        GlobalPlacementProof::ExhaustiveFixedCharge,
    );
    forged_placement.optimal = false;
    forged_placement.paper = None;
    forged_placement.proof = GlobalPlacementProof::PortableBootstrap;
    assert!(forged_portable.verify().is_err());
}

#[cfg(feature = "compiler-graph")]
#[test]
fn actual_non_wasm_work_lifecycle_joins_coordinator_and_backend_receipts() {
    let bytes = hybrid_artifact();
    let workload = Workload::queries(1);
    let host = ModuleId::new("actual-non-wasm-lifecycle-host").unwrap();
    let mut placement = AutoPlacement::local(workload).unwrap();
    placement.environment_mut().host_identity = Some(host);
    let discovered = PolytimeWorkModule::decode(&bytes)
        .unwrap()
        .with_placement_environment(placement.environment().clone())
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(workload, TEST_WORK_DEMAND)
        .unwrap();
    let mut activations = Vec::new();
    let mut observations = Vec::new();
    for prepared in discovered.region_preparations() {
        for candidate in prepared.candidates.iter() {
            let Some(region) = candidate.region_telemetry.clone() else {
                continue;
            };
            if !activations.contains(&region.activation) {
                activations.push(region.activation.clone());
            }
            observations.push((
                region,
                if candidate.activation.lane == ExecutionLane::Wasm {
                    1_000_000
                } else {
                    1
                },
            ));
        }
    }
    assert!(!observations.is_empty());
    assert!(observations.iter().any(|(_, value)| *value == 1));
    let mut sequence = 1_u64;
    for activation in activations {
        placement.environment_mut().telemetry.push_activation(
            ActivationTelemetrySample {
                activation,
                host: Some(host),
                kind: MetricKind::ExecutionSetupNs,
                origin: MetricOrigin::Runtime,
                sequence,
                value: 1,
            },
        );
        sequence = sequence.checked_add(1).unwrap();
    }
    for (region, value) in observations {
        placement.environment_mut().telemetry.push_region(
            RegionTelemetrySample {
                region: region.clone(),
                kind: MetricKind::RegionPreparationNs,
                origin: MetricOrigin::Runtime,
                sequence,
                value: 1,
            },
        );
        sequence = sequence.checked_add(1).unwrap();
        placement.environment_mut().telemetry.push_region(
            RegionTelemetrySample {
                region,
                kind: MetricKind::RegionExecutionNsPerVisit,
                origin: MetricOrigin::Runtime,
                sequence,
                value,
            },
        );
        sequence = sequence.checked_add(1).unwrap();
    }

    let mut work = PolytimeWorkModule::decode(&bytes)
        .unwrap()
        .with_placement_environment(placement.environment().clone())
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(workload, TEST_WORK_DEMAND)
        .unwrap();
    assert_eq!(work.start(), GuestPoll::Ready);
    let evidence = work.execution_evidence();
    evidence.verify_integrity().unwrap();
    let event = evidence
        .backend_executions()
        .iter()
        .find(|event| {
            event.completed
                && event.target != Target::Wasm
                && event.fallback_engine.is_none()
        })
        .unwrap();
    assert!(event.receipt_cycles_are_valid());
    let execution = evidence
        .region_executions()
        .iter()
        .find(|execution| execution.identity == event.identity)
        .unwrap();
    assert_eq!(execution.route, RegionRoute::Backend);
    assert!(execution.offload_attempted);
    assert!(execution.offload_completed);
    assert!(!execution.fallback_completed);
    assert_eq!(execution.fallback_engine, None);
    assert_eq!(execution.activation, event.activation);
    assert_eq!(execution.block, event.block);
    assert_eq!(execution.function, event.function_index);
    assert_eq!(execution.scope, Some(event.scope));
    assert_eq!(execution.target, event.target);
    assert_ne!(event.identity.invocation_id, 0);
    assert_ne!(event.identity.plan_epoch, 0);
    work.complete_execution().unwrap();
    work.execution_evidence().verify_integrity().unwrap();
}

#[cfg(feature = "compiler-graph")]
#[test]
fn hybrid_work_requires_and_enforces_complete_lifecycle_demand() {
    let module = PolytimeWorkModule::decode(&hybrid_artifact()).unwrap();
    let template = module.get(WORK_ID).unwrap();
    assert_eq!(
        template.manifest_str().unwrap().to_bytes(),
        b"{\"path\":\"/\"}"
    );
    assert_eq!(
        template.instantiate().err().unwrap().kind(),
        ErrorKind::MissingDemandBounds
    );
    assert_eq!(
        template
            .instantiate_with_workload(Workload::queries(1))
            .err()
            .unwrap()
            .kind(),
        ErrorKind::MissingDemandBounds
    );
    assert!(
        template
            .instantiate_with_workload_and_demand(
                Workload::queries(1),
                WorkDemand::complete_on_start(0, 1),
            )
            .is_err()
    );
    assert!(
        template
            .instantiate_with_workload_and_demand(
                Workload::queries(1),
                WorkDemand::complete_on_start(1, 0),
            )
            .is_err()
    );

    let mut work = template
        .instantiate_with_workload_and_demand(
            Workload::queries(1),
            WorkDemand::complete_on_start(1, 1),
        )
        .unwrap();
    assert!(work.invoke(Role::Poll).is_err());
}

#[cfg(feature = "compiler-graph")]
#[test]
fn fixed_service_budget_provenance_and_runtime_charges_fail_closed() {
    let lifecycle = Work::new(7, 4, 5, 6, 7, 8, Vec::new());
    let workload = Workload {
        queries: 1,
        input_bytes_per_query: 4096,
        output_bytes_per_query: 8,
    };
    let demand =
        WorkDemand::service_budget("test-fixed-service-budget", 3, 2, 1, 1);
    let roots = demand.roots(&lifecycle, 2, 3, workload).unwrap();
    let poll = roots
        .iter()
        .find(|root| root.function == lifecycle.function(Role::Poll))
        .unwrap();
    assert_eq!(poll.invocations_per_query, 2);
    assert!(matches!(
        poll.provenance,
        DemandRootProvenance::EnforcedUpperBound {
            equation_name: "test-fixed-service-budget",
            equation_version: 3,
            workload_input_bytes_per_query: 4096,
            input_units: 0,
            calls_per_unit: 0,
            fixed_calls: 2,
        }
    ));

    for invalid_demand in [
        WorkDemand::service_budget("", 1, 1, 1, 1),
        WorkDemand::service_budget("service", 0, 1, 1, 1),
        WorkDemand::service_budget("service", 1, 0, 1, 1),
        WorkDemand::service_budget("service", 1, 1, 0, 1),
        WorkDemand::service_budget("service", 1, 1, 1, 0),
    ] {
        assert!(invalid_demand.roots(&lifecycle, 2, 3, workload).is_err());
    }

    let mut budget =
        WorkDemandBudget::new(demand, lifecycle.clone(), 2, 3, workload)
            .unwrap();
    budget.charge(lifecycle.function(Role::Poll)).unwrap();
    budget.charge(lifecycle.function(Role::Poll)).unwrap();
    assert!(budget.charge(lifecycle.function(Role::Poll)).is_err());
    budget.charge(lifecycle.function(Role::Start)).unwrap();
    assert!(budget.charge(lifecycle.function(Role::Start)).is_err());
    assert!(budget.charge(u32::MAX).is_err());
}

#[cfg(feature = "compiler-graph")]
#[test]
fn conservative_completion_consumes_dealloc_once_and_rejects_unready_work() {
    let module =
        PolytimeWorkModule::decode(&pending_hybrid_artifact()).unwrap();
    let preparation_plan = |preparations: &[RegionPreparation]| {
        preparations
            .iter()
            .map(|prepared| {
                (
                    prepared.activation.clone(),
                    prepared.block,
                    prepared.device.clone(),
                    prepared.function,
                    prepared.ready,
                    prepared.identity.region_sequence,
                    prepared.scope,
                    prepared.target.clone(),
                    prepared.visits,
                )
            })
            .collect::<Vec<_>>()
    };
    let mut work = module
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(
            Workload::queries(1),
            WorkDemand::service_budget(
                "test-completion-service-budget",
                1,
                1,
                1,
                1,
            ),
        )
        .unwrap();
    let plan_epoch = work.plan_epoch();
    let committed_plan = work.placement_evidence().unwrap().clone();
    let preparations = preparation_plan(work.region_preparations());

    assert_eq!(
        work.complete_execution().unwrap_err().kind(),
        ErrorKind::MissingDemandBounds
    );
    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(
        work.complete_execution().unwrap_err().kind(),
        ErrorKind::MissingDemandBounds
    );
    assert_eq!(work.poll(), GuestPoll::Ready);
    let first_summary = work.complete_execution().unwrap();
    assert!(first_summary.wasm != 0);
    assert_eq!(
        work.execution_evidence()
            .invocations()
            .last()
            .unwrap()
            .function(),
        work.role_function(Role::Dealloc),
    );
    assert_eq!(work.plan_epoch(), plan_epoch);
    assert_eq!(work.placement_evidence().unwrap(), &committed_plan);
    assert_eq!(preparation_plan(work.region_preparations()), preparations,);
    assert_eq!(
        work.complete_execution().unwrap_err().kind(),
        ErrorKind::MissingDemandBounds
    );

    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(
        work.execution_evidence()
            .invocations()
            .iter()
            .map(WorkInvocationEvidence::function)
            .collect::<Vec<_>>(),
        [work.role_function(Role::Start)],
    );
    assert_eq!(work.poll(), GuestPoll::Ready);
    let second_summary = work.complete_execution().unwrap();
    assert_eq!(second_summary, first_summary);
    assert_eq!(work.plan_epoch(), plan_epoch);
    assert_eq!(work.placement_evidence().unwrap(), &committed_plan);
    assert_eq!(preparation_plan(work.region_preparations()), preparations,);

    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(work.poll(), GuestPoll::Ready);
    assert!(work.invoke(Role::Poll).is_err());

    let mut batched = module
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(
            Workload::queries(2),
            WorkDemand::service_budget(
                "test-completion-service-budget",
                1,
                1,
                1,
                1,
            ),
        )
        .unwrap();
    assert_eq!(batched.start(), GuestPoll::Pending);
    assert_eq!(batched.poll(), GuestPoll::Ready);
    assert_eq!(
        batched.complete_execution().unwrap_err().kind(),
        ErrorKind::MissingDemandBounds
    );
    assert_eq!(batched.poll(), GuestPoll::Ready);
}

#[cfg(feature = "compiler-graph")]
#[test]
fn conservative_pending_cancellation_runs_drop_without_success_evidence() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let module =
        PolytimeWorkModule::decode(&pending_hybrid_counting_artifact())
            .unwrap()
            .with_host(CountingHost {
                events: events.clone(),
                trap: None,
            })
            .unwrap();
    let instantiate = || {
        module
            .get(WORK_ID)
            .unwrap()
            .instantiate_with_workload_and_demand(
                Workload::queries(1),
                WorkDemand::service_budget(
                    "test-cancellation-service-budget",
                    1,
                    1,
                    1,
                    1,
                ),
            )
            .unwrap()
    };

    let mut inspected = instantiate();
    let drop_function = inspected.role_function(Role::Drop);
    let placement = inspected.placement_evidence().unwrap().clone();
    assert!(
        placement
            .demand_roots
            .iter()
            .all(|root| root.function != drop_function)
    );
    events.borrow_mut().clear();
    assert_eq!(inspected.start(), GuestPoll::Pending);
    let evidence = inspected.execution_evidence();
    let preparations = inspected.region_preparations().to_vec();
    inspected.cancel_live();
    assert_eq!(*events.borrow(), [START_EVENT, DROP_EVENT]);
    assert_eq!(inspected.execution_evidence(), evidence);
    assert_eq!(inspected.region_preparations(), preparations);
    assert_eq!(inspected.placement_evidence().unwrap(), &placement);
    inspected.cancel_live();
    assert_eq!(*events.borrow(), [START_EVENT, DROP_EVENT]);
    drop(inspected);
    assert_eq!(*events.borrow(), [START_EVENT, DROP_EVENT, DEALLOC_EVENT]);

    events.borrow_mut().clear();
    let mut cancelled = instantiate();
    events.borrow_mut().clear();
    assert_eq!(cancelled.start(), GuestPoll::Pending);
    drop(cancelled);
    assert_eq!(*events.borrow(), [START_EVENT, DROP_EVENT, DEALLOC_EVENT]);

    let failed_events = Rc::new(RefCell::new(Vec::new()));
    let failed_module =
        PolytimeWorkModule::decode(&pending_hybrid_counting_artifact())
            .unwrap()
            .with_host(CountingHost {
                events: failed_events.clone(),
                trap: Some(u64::from(DROP_EVENT)),
            })
            .unwrap();
    let mut failed = failed_module
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(
            Workload::queries(1),
            WorkDemand::service_budget(
                "test-cancellation-service-budget",
                1,
                1,
                1,
                1,
            ),
        )
        .unwrap();
    failed_events.borrow_mut().clear();
    assert_eq!(failed.start(), GuestPoll::Pending);
    drop(failed);
    assert_eq!(
        *failed_events.borrow(),
        [START_EVENT, DROP_EVENT, DEALLOC_EVENT]
    );
}

#[cfg(feature = "compiler-graph")]
#[test]
fn measured_bootstrap_covers_real_lifecycle_and_reuses_only_exact_profile() {
    struct NoMetrics;

    impl MetricStream for NoMetrics {
        type Error = ::core::convert::Infallible;

        fn next_sample(
            &mut self,
        ) -> ::core::result::Result<
            Option<::polytime_compiler::environment::TelemetrySample>,
            Self::Error,
        > {
            Ok(None)
        }
    }

    let module =
        PolytimeWorkModule::decode(&pending_hybrid_artifact()).unwrap();
    let template = module.get(WORK_ID).unwrap();
    let workload = Workload {
        queries: 1,
        input_bytes_per_query: 4096,
        output_bytes_per_query: 8,
    };
    let mut work = template
        .instantiate_for_measured_bootstrap(
            workload,
            "work-bootstrap-test-v1;input-4096",
        )
        .unwrap();
    assert!(work.is_measured_bootstrap());
    assert!(!work.placement_evidence().unwrap().optimal);
    let mut bootstrap_reachability = vec![
        template.heap_alloc,
        template.heap_dealloc,
        work.role_function(Role::Alloc),
        work.role_function(Role::Start),
        work.role_function(Role::Poll),
        work.role_function(Role::Dealloc),
    ];
    bootstrap_reachability.sort_unstable();
    bootstrap_reachability.dedup();
    assert!(bootstrap_reachability.iter().all(|function| {
        work.region_preparations().iter().any(|preparation| {
            preparation.function == *function && preparation.visits != 0
        })
    }));
    let drop_preparations = work
        .region_preparations()
        .iter()
        .filter(|preparation| {
            preparation.function == work.role_function(Role::Drop)
        })
        .collect::<Vec<_>>();
    assert!(!drop_preparations.is_empty());
    assert!(
        drop_preparations
            .iter()
            .all(|preparation| preparation.visits == 0)
    );
    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(work.poll(), GuestPoll::Ready);
    let bootstrap_epoch = work.plan_epoch();
    assert_eq!(
        work.complete_execution().unwrap_err().kind(),
        ErrorKind::MissingDemandBounds
    );
    let (_, snapshot) = work.complete_measured_bootstrap().unwrap();
    assert!(!work.is_measured_bootstrap());
    assert!(work.plan_epoch() > bootstrap_epoch);
    assert!(!work.placement_evidence().unwrap().optimal);
    assert_eq!(
        work.placement_evidence().unwrap().proof,
        GlobalPlacementProof::PortableBootstrap,
    );
    let measured_epoch = work.plan_epoch();
    assert!(matches!(
        work.refresh_placement(&mut NoMetrics),
        Err(AdaptiveError::Runtime(error))
            if error.kind() == ErrorKind::MissingDemandBounds
    ));
    assert_eq!(work.plan_epoch(), measured_epoch);
    assert_eq!(snapshot.geometry().workload(), workload);
    let mut expected_roots = vec![
        (template.heap_alloc, 1),
        (template.heap_dealloc, 1),
        (work.role_function(Role::Alloc), 1),
        (work.role_function(Role::Start), 1),
        (work.role_function(Role::Poll), 1),
        (work.role_function(Role::Dealloc), 1),
    ];
    expected_roots.sort_unstable();
    assert_eq!(
        snapshot
            .roots()
            .iter()
            .map(|root| {
                assert_eq!(
                    root.provenance,
                    DemandRootProvenance::MeasuredComplete
                );
                (root.function, root.invocations_per_query)
            })
            .collect::<Vec<_>>(),
        expected_roots,
    );
    assert!(
        snapshot
            .roots()
            .iter()
            .all(|root| { root.function != work.role_function(Role::Drop) })
    );

    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(work.poll(), GuestPoll::Ready);
    let summary = work.complete_execution().unwrap();
    assert!(summary.wasm != 0);
    assert!(work.require_tier_one_execution().is_err());
    assert_eq!(work.start(), GuestPoll::Trap);
    assert_eq!(
        work.execution_evidence()
            .invocations()
            .iter()
            .map(WorkInvocationEvidence::function)
            .collect::<Vec<_>>(),
        [
            work.role_function(Role::Start),
            work.role_function(Role::Poll),
            work.role_function(Role::Dealloc),
        ],
    );

    let mut reused = template
        .instantiate_with_measured_snapshot(&snapshot)
        .unwrap();
    assert!(!reused.placement_evidence().unwrap().optimal);
    assert_eq!(
        reused.placement_evidence().unwrap().proof,
        GlobalPlacementProof::PortableBootstrap,
    );
    assert_eq!(reused.start(), GuestPoll::Pending);
    assert_eq!(reused.poll(), GuestPoll::Ready);
    reused.complete_measured_execution().unwrap();
    assert!(reused.require_tier_one_execution().is_err());

    let wrong = MeasuredDemandSnapshot::new(
        ::polytime_compiler::ModuleId::new("different-module").unwrap(),
        snapshot.plan_epoch(),
        snapshot.geometry(),
        snapshot.roots().to_vec(),
        snapshot.counters().to_vec(),
    );
    assert!(template.instantiate_with_measured_snapshot(&wrong).is_err());
}

#[cfg(feature = "compiler-graph")]
#[test]
fn every_hybrid_lifecycle_role_retains_its_complete_invocation_vector() {
    let module = PolytimeWorkModule::decode(&hybrid_artifact()).unwrap();
    let mut work = module
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(
            Workload::queries(1),
            TEST_WORK_DEMAND,
        )
        .unwrap();

    assert_eq!(work.start(), GuestPoll::Ready);
    assert_eq!(work.invoke(Role::Poll).unwrap(), 1);
    let evidence = work.execution_evidence();
    evidence.verify_integrity().unwrap();
    assert_eq!(evidence.invocations().len(), 2);
    assert!(evidence.invocations().iter().all(|invocation| {
        !invocation.region_executions().is_empty()
            && invocation.plan_epoch() == work.plan_epoch()
    }));
    let first_invocation = evidence.invocations()[0].region_executions()[0]
        .identity
        .invocation_id;
    let second_invocation = evidence.invocations()[1].region_executions()[0]
        .identity
        .invocation_id;
    assert_ne!(first_invocation, second_invocation);
    assert!(evidence.invocations()[0].region_executions().iter().all(
        |execution| { execution.identity.invocation_id == first_invocation }
    ));
    assert!(evidence.invocations()[1].region_executions().iter().all(
        |execution| { execution.identity.invocation_id == second_invocation }
    ));

    let mut skipped = evidence.clone();
    for prepared in Arc::make_mut(&mut skipped.invocations[1].preparations) {
        prepared.identity.invocation_id = 77;
    }
    for execution in &mut skipped.invocations[1].executions {
        execution.identity.invocation_id = 77;
    }
    for event in &mut skipped.invocations[1].backend {
        event.identity.invocation_id = 77;
    }
    for execution in &mut skipped.executions {
        if execution.identity.invocation_id == second_invocation {
            execution.identity.invocation_id = 77;
        }
    }
    for event in &mut skipped.backend {
        if event.identity.invocation_id == second_invocation {
            event.identity.invocation_id = 77;
        }
    }
    skipped.invocations[1].verify().unwrap();
    assert!(skipped.verify_integrity().is_err());
}

#[cfg(feature = "compiler-graph")]
#[test]
fn request_workload_replans_transactionally_without_input_only_target_claims() {
    let module = PolytimeWorkModule::decode(&hybrid_artifact()).unwrap();
    let workload = |input_bytes_per_query| Workload {
        queries: 1,
        input_bytes_per_query,
        output_bytes_per_query: 0,
    };
    let mut work = module
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(workload(256), TEST_WORK_DEMAND)
        .unwrap();
    let small_epoch = work.plan_epoch();
    let plan_values = |evidence: &GlobalPlacementEvidence| {
        (
            evidence.activation_setup_ns,
            evidence.activation_variable_ns,
            evidence.demand,
            evidence.entry,
            evidence.equation,
            evidence.objective_ns,
            evidence.region_cost_ns,
            evidence.workload,
        )
    };
    let small_plan_values = plan_values(work.placement_evidence().unwrap());
    let small_preparations = work.region_preparations().to_vec();
    let selected_plan = |preparations: &[RegionPreparation]| {
        preparations
            .iter()
            .map(|prepared| {
                (
                    prepared.activation.clone(),
                    prepared.block,
                    prepared.device.clone(),
                    prepared.function,
                    prepared.ready,
                    prepared.scope,
                    prepared.target.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    let small_selected_plan = selected_plan(&small_preparations);
    assert_eq!(work.workload(), Some(workload(256)));
    assert_eq!(work.start(), GuestPoll::Ready);
    assert!(!work.execution_evidence().invocations().is_empty());

    let large_update = work.set_workload(workload(1_048_576)).unwrap();
    let large_epoch = work.plan_epoch();
    let _ = large_update.invalidated_regions();
    assert!(large_epoch > small_epoch);
    assert_eq!(work.workload(), Some(workload(1_048_576)));
    assert!(work.placement_evidence().unwrap().demand_roots.iter().all(
        |root| {
            match root.provenance {
            ::polytime_compiler::DemandRootProvenance::EnforcedUpperBound {
                workload_input_bytes_per_query,
                ..
            } => workload_input_bytes_per_query == 1_048_576,
            _ => false,
        }
        }
    ));
    assert!(work.execution_evidence().invocations().is_empty());
    assert!(work.execution_evidence().backend_executions().is_empty());
    assert!(work.execution_evidence().region_executions().is_empty());
    assert_eq!(work.start(), GuestPoll::Ready);

    let small_again_update = work.set_workload(workload(256)).unwrap();
    let _ = small_again_update.invalidated_regions();
    assert!(work.plan_epoch() > large_epoch);
    assert_eq!(
        plan_values(work.placement_evidence().unwrap()),
        small_plan_values
    );
    assert_eq!(
        selected_plan(work.region_preparations()),
        small_selected_plan
    );
    assert!(work.region_preparations().iter().all(|prepared| {
        prepared.identity.plan_epoch == work.plan_epoch()
            && prepared.target == Target::Wasm
    }));
    assert_eq!(work.workload(), Some(workload(256)));
    assert!(work.execution_evidence().invocations().is_empty());
    assert_eq!(work.start(), GuestPoll::Ready);
    assert!(work.require_tier_one_execution().is_err());
}

#[cfg(feature = "compiler-graph")]
#[test]
fn successful_conservative_lifecycle_excludes_drop_root() {
    let work = Work::new(7, 4, 5, 6, 7, 8, Vec::new());
    let roots = WorkDemand::complete_on_start(1, 1)
        .roots(&work, 2, 3, Workload::queries(1))
        .unwrap();

    assert_eq!(
        roots.iter().map(|root| root.function).collect::<Vec<_>>(),
        [2, 3, 4, 5, 8],
    );
    assert!(
        roots
            .iter()
            .all(|root| root.function != work.function(Role::Drop))
    );
}

#[cfg(feature = "compiler-graph")]
#[test]
fn lifecycle_roles_sharing_one_function_merge_into_one_checked_root() {
    let work = Work::new(7, 3, 3, 3, 3, 3, Vec::new());
    let workload = Workload {
        queries: 1,
        input_bytes_per_query: 2049,
        output_bytes_per_query: 0,
    };
    let roots = WorkDemand::input_chunks(
        "shared-work-poll-budget",
        1,
        1024,
        8,
        1024,
        2,
        3,
    )
    .roots(&work, 3, 3, workload)
    .unwrap();

    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].function, 3);
    assert_eq!(roots[0].invocations_per_query, 1056);
    assert!(matches!(
        roots[0].provenance,
        ::polytime_compiler::DemandRootProvenance::EnforcedUpperBound {
            equation_name: "shared-work-poll-budget",
            equation_version: 1,
            workload_input_bytes_per_query: 2049,
            input_units: 3,
            calls_per_unit: 8,
            fixed_calls: 1032,
        }
    ));

    let synchronous = WorkDemandState::Conservative(
        WorkDemandBudget::new(
            WorkDemand::complete_on_start(2, 3),
            work,
            3,
            3,
            workload,
        )
        .unwrap(),
    );
    assert_eq!(
        synchronous.validate_role(Role::Poll).unwrap_err().kind(),
        ErrorKind::MissingDemandBounds
    );
}

#[cfg(feature = "compiler-graph")]
#[test]
fn selected_plan_evidence_binds_preparation_demand_and_backend_identity() {
    let module = PolytimeWorkModule::decode(&hybrid_artifact()).unwrap();
    let planned = module
        .get(WORK_ID)
        .unwrap()
        .instantiate_with_workload_and_demand(
            Workload {
                queries: 7,
                input_bytes_per_query: 4096,
                output_bytes_per_query: 8,
            },
            TEST_WORK_DEMAND,
        )
        .unwrap();
    let candidate_availability = planned.candidate_availability().to_vec();
    let placement = planned.placement_evidence().unwrap().clone();
    let demand_roots = placement.demand_roots.clone();
    let module_id = planned.module_id();

    let mut preparations = planned.region_preparations().to_vec();
    for prepared in &mut preparations {
        prepared.identity = ExecutionIdentity {
            invocation_id: 7,
            plan_epoch: 3,
            region_sequence: prepared.identity.region_sequence,
        };
    }
    let selected = preparations
        .iter()
        .filter(|prepared| prepared.visits != 0)
        .cloned()
        .collect::<Vec<_>>();
    assert!(!selected.is_empty());
    assert!(preparations.iter().any(|prepared| prepared.visits == 0));
    let execution_evidence = |preparations: &[RegionPreparation],
                              backend: Vec<BackendExecution>,
                              executions: Vec<RegionExecution>|
     -> WorkExecutionEvidence {
        WorkExecutionEvidence {
            invocations: vec![WorkInvocationEvidence {
                backend: backend.clone(),
                candidate_availability: candidate_availability.clone().into(),
                demand_roots: demand_roots.clone(),
                executions: executions.clone(),
                function: executions
                    .first()
                    .map_or(0, |execution| execution.function),
                module_id,
                placement: Some(placement.clone()),
                plan_epoch: 3,
                preparations: Arc::from(preparations),
            }],
            backend,
            executions,
            module_id,
        }
    };
    let executions = selected
        .iter()
        .map(|prepared| RegionExecution {
            activation: prepared.activation.clone(),
            block: prepared.block,
            device: prepared.device.clone(),
            fallback_completed: prepared.target == Target::Wasm,
            fallback_engine: (prepared.target == Target::Wasm)
                .then_some(crate::FallbackEngine::InternalWasm),
            function: prepared.function,
            identity: prepared.identity,
            offload_attempted: prepared.target != Target::Wasm,
            offload_completed: prepared.target != Target::Wasm,
            prepared: prepared.ready,
            route: RegionRoute::Backend,
            scope: prepared.scope,
            target: prepared.target.clone(),
        })
        .collect::<Vec<_>>();
    let backend = selected
        .iter()
        .map(|prepared| BackendExecution {
            activation: prepared.activation.clone(),
            block: prepared.block,
            completed: true,
            cycles: None,
            device: prepared.device.clone(),
            fallback_engine: (prepared.target == Target::Wasm)
                .then_some(FallbackEngine::InternalWasm),
            function_index: prepared.function,
            identity: prepared.identity,
            scope: prepared.scope.unwrap(),
            target: prepared.target.clone(),
        })
        .collect::<Vec<_>>();
    let evidence =
        execution_evidence(&preparations, backend.clone(), executions.clone());

    assert_eq!(
        evidence.verify_integrity().unwrap(),
        WorkExecutionSummary {
            ebpf_kernel: 0,
            ebpf_user: 0,
            verilog: 0,
            wasm: selected.len(),
        }
    );
    assert!(evidence.verify().is_err());
    let unit = WorkOutputIdentity::unit();
    assert!(super::evidence::selected_execution_receipts(&[]).is_err());
    assert!(evidence.verify_output_oracle(unit, unit).is_err());
    assert!(
        evidence.verify_selected_output_oracle(unit, unit).is_err(),
        "portable bootstrap must not become production selected evidence",
    );

    let mut missing_artifact = evidence.clone();
    missing_artifact.module_id = ModuleId::NONE;
    assert!(missing_artifact.verify_integrity().is_err());
    let mut mismatched_artifact = evidence.clone();
    mismatched_artifact.invocations[0].module_id =
        ModuleId::new("different-loaded-artifact").unwrap();
    assert!(mismatched_artifact.verify_integrity().is_err());

    let invocation = &evidence.invocations[0];
    invocation.verify().unwrap();
    let selected_reference = invocation
        .preparations
        .iter()
        .filter(|prepared| prepared.visits != 0)
        .find_map(|prepared| {
            prepared
                .candidates
                .iter()
                .find(|candidate| {
                    candidate.activation == prepared.activation
                        && candidate.reference_only
                        && candidate.target == Target::Wasm
                })
                .map(|candidate| {
                    (
                        prepared.function,
                        prepared.block,
                        candidate.activation.clone(),
                    )
                })
        })
        .unwrap();
    for (reason, available) in [
        (CandidateAvailabilityReason::InternalWasm, true),
        (CandidateAvailabilityReason::Ready, true),
        (CandidateAvailabilityReason::MissingRuntime, false),
        (CandidateAvailabilityReason::NonTransactionalRuntime, false),
        (CandidateAvailabilityReason::PrepareRejected, false),
    ] {
        let mut forged_reference = invocation.clone();
        let record =
            Arc::make_mut(&mut forged_reference.candidate_availability)
                .iter_mut()
                .find(|record| {
                    record.function == selected_reference.0
                        && record.block == selected_reference.1
                        && record.activation == selected_reference.2
                })
                .unwrap();
        record.available = available;
        record.reason = reason;
        assert!(forged_reference.verify().is_err());
    }
    let mut selected_nonreference = invocation.clone();
    let forged = Arc::make_mut(&mut selected_nonreference.preparations)
        .iter_mut()
        .find(|prepared| {
            prepared.function == selected_reference.0
                && prepared.block == selected_reference.1
        })
        .unwrap();
    Arc::make_mut(&mut forged.candidates)
        .iter_mut()
        .find(|candidate| candidate.activation == selected_reference.2)
        .unwrap()
        .reference_only = false;
    assert!(selected_nonreference.verify().is_err());

    let deferred_missing_telemetry = invocation
        .preparations
        .iter()
        .filter(|prepared| prepared.visits != 0)
        .flat_map(|prepared| {
            prepared.candidates.iter().filter_map(|candidate| {
                (!candidate.reference_only
                    && candidate.environment_available
                    && !candidate.region_telemetry_available
                    && invocation.candidate_availability.iter().any(|record| {
                        record.function == prepared.function
                            && record.block == prepared.block
                            && record.activation == candidate.activation
                            && !record.available
                            && record.reason
                                == CandidateAvailabilityReason::BootstrapDeferred
                    }))
                .then_some((
                    prepared.function,
                    prepared.block,
                    candidate.activation.clone(),
                ))
            })
        })
        .collect::<Vec<_>>();
    assert!(deferred_missing_telemetry.len() > 1);
    for (wasm, reason) in [
        (true, CandidateAvailabilityReason::InternalWasm),
        (false, CandidateAvailabilityReason::Ready),
    ] {
        let (function, block, activation) = deferred_missing_telemetry
            .iter()
            .find(|(_, _, activation)| {
                (activation.lane == ExecutionLane::Wasm) == wasm
                    && (activation.target == Target::Wasm) == wasm
            })
            .unwrap();
        let mut forged_available = invocation.clone();
        let forged = Arc::make_mut(&mut forged_available.preparations)
            .iter_mut()
            .find(|prepared| {
                prepared.function == *function && prepared.block == *block
            })
            .unwrap();
        Arc::make_mut(&mut forged.candidates)
            .iter_mut()
            .find(|candidate| candidate.activation == *activation)
            .unwrap()
            .region_telemetry_available = true;
        let record =
            Arc::make_mut(&mut forged_available.candidate_availability)
                .iter_mut()
                .find(|record| {
                    record.function == *function
                        && record.block == *block
                        && record.activation == *activation
                })
                .unwrap();
        record.available = true;
        record.reason = reason;
        assert!(forged_available.verify().is_err());
    }
    let wasm_environment_candidate = invocation
        .preparations
        .iter()
        .flat_map(|prepared| {
            prepared.candidates.iter().filter_map(|candidate| {
                (!candidate.reference_only
                    && candidate.environment_available
                    && candidate.target == Target::Wasm
                    && candidate.activation != prepared.activation)
                    .then_some((
                        prepared.function,
                        prepared.block,
                        candidate.activation.clone(),
                    ))
            })
        })
        .next()
        .unwrap();
    let mut unavailable_wasm = invocation.clone();
    let forged = Arc::make_mut(&mut unavailable_wasm.preparations)
        .iter_mut()
        .find(|prepared| {
            prepared.function == wasm_environment_candidate.0
                && prepared.block == wasm_environment_candidate.1
        })
        .unwrap();
    Arc::make_mut(&mut forged.candidates)
        .iter_mut()
        .find(|candidate| candidate.activation == wasm_environment_candidate.2)
        .unwrap()
        .environment_available = false;
    let unavailable_wasm_record =
        Arc::make_mut(&mut unavailable_wasm.candidate_availability)
            .iter_mut()
            .find(|record| {
                record.function == wasm_environment_candidate.0
                    && record.block == wasm_environment_candidate.1
                    && record.activation == wasm_environment_candidate.2
            })
            .unwrap();
    unavailable_wasm_record.available = false;
    unavailable_wasm_record.reason =
        CandidateAvailabilityReason::EnvironmentUnavailable;
    unavailable_wasm.verify().unwrap();
    let (telemetry_function, telemetry_block, telemetry_activation) =
        deferred_missing_telemetry
            .iter()
            .find(|(_, _, activation)| {
                activation.lane != ExecutionLane::Wasm
                    && activation.target != Target::Wasm
            })
            .unwrap();
    let mut non_wasm_reference = invocation.clone();
    let forged = Arc::make_mut(&mut non_wasm_reference.preparations)
        .iter_mut()
        .find(|prepared| {
            prepared.function == *telemetry_function
                && prepared.block == *telemetry_block
        })
        .unwrap();
    Arc::make_mut(&mut forged.candidates)
        .iter_mut()
        .find(|candidate| candidate.activation == *telemetry_activation)
        .unwrap()
        .reference_only = true;
    non_wasm_reference.verify().unwrap();
    for (reason, available) in [
        (CandidateAvailabilityReason::Ready, true),
        (CandidateAvailabilityReason::MissingRuntime, false),
        (CandidateAvailabilityReason::NonTransactionalRuntime, false),
        (CandidateAvailabilityReason::PrepareRejected, false),
    ] {
        let mut forged_reference = non_wasm_reference.clone();
        let record =
            Arc::make_mut(&mut forged_reference.candidate_availability)
                .iter_mut()
                .find(|record| {
                    record.function == *telemetry_function
                        && record.block == *telemetry_block
                        && record.activation == *telemetry_activation
                })
                .unwrap();
        record.available = available;
        record.reason = reason;
        assert!(forged_reference.verify().is_err());
    }
    for reason in [
        CandidateAvailabilityReason::PrepareRejected,
        CandidateAvailabilityReason::MissingRuntime,
        CandidateAvailabilityReason::NonTransactionalRuntime,
    ] {
        let mut executor_negative = invocation.clone();
        Arc::make_mut(&mut executor_negative.candidate_availability)
            .iter_mut()
            .find(|record| {
                record.function == *telemetry_function
                    && record.block == *telemetry_block
                    && record.activation == *telemetry_activation
            })
            .unwrap()
            .reason = reason;
        executor_negative.verify().unwrap();
    }
    for reason in [
        CandidateAvailabilityReason::MissingTelemetry,
        CandidateAvailabilityReason::EnvironmentUnavailable,
    ] {
        let mut wrong_static_reason = invocation.clone();
        Arc::make_mut(&mut wrong_static_reason.candidate_availability)
            .iter_mut()
            .find(|record| {
                record.function == *telemetry_function
                    && record.block == *telemetry_block
                    && record.activation == *telemetry_activation
            })
            .unwrap()
            .reason = reason;
        assert!(wrong_static_reason.verify().is_err());
    }
    let mut forged_bootstrap_deferred = invocation.clone();
    let forged_placement =
        forged_bootstrap_deferred.placement.as_mut().unwrap();
    forged_placement.optimal = true;
    forged_placement.proof = GlobalPlacementProof::ExhaustiveFixedCharge;
    assert!(forged_bootstrap_deferred.verify().is_err());

    let mut reordered_backend = invocation.clone();
    reordered_backend.backend.swap(0, 1);
    assert!(reordered_backend.verify().is_err());
    let bounded_execution_index = 0;
    let bounded_identity =
        invocation.executions[bounded_execution_index].identity;
    let bounded_index = invocation
        .preparations
        .iter()
        .position(|prepared| prepared.identity == bounded_identity)
        .unwrap();
    let reached = invocation
        .executions
        .iter()
        .filter(|execution| execution.identity == bounded_identity)
        .count();
    assert_ne!(reached, 0);
    let bounded_backend_index = invocation
        .backend
        .iter()
        .position(|event| event.identity == bounded_identity)
        .unwrap();
    let mut exceeded_visits = invocation.clone();
    Arc::make_mut(&mut exceeded_visits.preparations)[bounded_index].visits =
        u128::try_from(reached).unwrap();
    let duplicate_execution =
        exceeded_visits.executions[bounded_execution_index].clone();
    let duplicate_backend =
        exceeded_visits.backend[bounded_backend_index].clone();
    exceeded_visits
        .executions
        .insert(bounded_execution_index + 1, duplicate_execution);
    exceeded_visits
        .backend
        .insert(bounded_backend_index + 1, duplicate_backend);
    assert!(exceeded_visits.verify().is_err());
    let relabeled_function = invocation
        .executions
        .iter()
        .map(|execution| execution.function)
        .find(|&function| {
            function != invocation.function
                && invocation
                    .demand_roots
                    .iter()
                    .any(|root| root.function == function)
        })
        .unwrap();
    let mut relabeled_invocation = evidence.clone();
    relabeled_invocation.invocations[0].function = relabeled_function;
    assert!(relabeled_invocation.verify_integrity().is_err());

    let mut reused_invocation = evidence.clone();
    reused_invocation
        .backend
        .extend_from_slice(&evidence.invocations[0].backend);
    reused_invocation
        .executions
        .extend_from_slice(&evidence.invocations[0].executions);
    reused_invocation
        .invocations
        .push(evidence.invocations[0].clone());
    assert!(reused_invocation.verify_integrity().is_err());

    let mut control_execution = executions[0].clone();
    control_execution.fallback_completed = false;
    control_execution.fallback_engine = None;
    control_execution.offload_attempted = false;
    control_execution.offload_completed = false;
    control_execution.route = RegionRoute::Control;
    let control_evidence = WorkInvocationEvidence {
        backend: Vec::new(),
        candidate_availability: candidate_availability.clone().into(),
        demand_roots: demand_roots.clone(),
        executions: vec![control_execution],
        function: executions[0].function,
        module_id,
        placement: Some(placement.clone()),
        plan_epoch: 3,
        preparations: preparations.clone().into(),
    };
    control_evidence.verify().unwrap();
    let mut engine_on_control = control_evidence.clone();
    engine_on_control.executions[0].fallback_engine =
        Some(FallbackEngine::InternalWasm);
    assert!(engine_on_control.verify().is_err());

    let deferred_index = preparations
        .iter()
        .position(|prepared| prepared.visits == 0)
        .unwrap();
    let deferred = evidence.invocations[0].clone();
    deferred.verify().unwrap();
    let (zero_function, zero_block, zero_activation) = deferred
        .preparations
        .iter()
        .filter(|prepared| prepared.visits == 0)
        .flat_map(|prepared| {
            prepared.candidates.iter().filter_map(|candidate| {
                (!candidate.reference_only
                    && candidate.environment_available
                    && !candidate.region_telemetry_available
                    && candidate.activation.lane != ExecutionLane::Wasm
                    && candidate.target != Target::Wasm
                    && deferred.candidate_availability.iter().any(|record| {
                        record.function == prepared.function
                            && record.block == prepared.block
                            && record.activation == candidate.activation
                            && !record.available
                            && record.reason
                                == CandidateAvailabilityReason::MissingTelemetry
                    }))
                .then_some((
                    prepared.function,
                    prepared.block,
                    candidate.activation.clone(),
                ))
            })
        })
        .next()
        .unwrap();
    for reason in [
        CandidateAvailabilityReason::MissingRuntime,
        CandidateAvailabilityReason::NonTransactionalRuntime,
        CandidateAvailabilityReason::PrepareRejected,
    ] {
        let mut forged_zero_visit = deferred.clone();
        Arc::make_mut(&mut forged_zero_visit.candidate_availability)
            .iter_mut()
            .find(|record| {
                record.function == zero_function
                    && record.block == zero_block
                    && record.activation == zero_activation
            })
            .unwrap()
            .reason = reason;
        assert!(forged_zero_visit.verify().is_err());
    }

    let mut wrong_fallback_engine = deferred.clone();
    wrong_fallback_engine.executions[0].fallback_engine =
        Some(crate::FallbackEngine::PolytimeMachine);
    assert!(wrong_fallback_engine.verify().is_err());

    let mut wrong_backend_fallback_engine = deferred.clone();
    let fallback = wrong_backend_fallback_engine
        .backend
        .iter_mut()
        .find(|event| event.fallback_engine.is_some())
        .unwrap();
    fallback.fallback_engine = Some(FallbackEngine::PolytimeMachine);
    assert!(wrong_backend_fallback_engine.verify().is_err());

    let mut wrong_backend_fallback_cycles = deferred.clone();
    wrong_backend_fallback_cycles
        .backend
        .iter_mut()
        .find(|event| event.fallback_engine.is_some())
        .unwrap()
        .cycles = Some(1);
    assert!(wrong_backend_fallback_cycles.verify().is_err());

    let mut wrong_deferred_objective = deferred.clone();
    {
        let objective = &mut wrong_deferred_objective
            .placement
            .as_mut()
            .unwrap()
            .objective_ns;
        *objective = (*objective).checked_add(1).unwrap();
    }
    assert!(wrong_deferred_objective.verify().is_err());

    let mut wrong_deferred_fingerprint = deferred.clone();
    wrong_deferred_fingerprint
        .placement
        .as_mut()
        .unwrap()
        .plan_fingerprint ^= 1;
    assert!(wrong_deferred_fingerprint.verify().is_err());

    let mut reached_deferred = deferred.clone();
    let prepared = &deferred.preparations[deferred_index];
    let execution = RegionExecution {
        activation: prepared.activation.clone(),
        block: prepared.block,
        device: prepared.device.clone(),
        fallback_completed: false,
        fallback_engine: None,
        function: prepared.function,
        identity: prepared.identity,
        offload_attempted: false,
        offload_completed: false,
        prepared: false,
        route: RegionRoute::Control,
        scope: None,
        target: prepared.target.clone(),
    };
    reached_deferred.executions.push(execution);
    assert!(reached_deferred.verify().is_err());

    let mut malformed_deferred = deferred.clone();
    Arc::make_mut(&mut malformed_deferred.preparations)[deferred_index].scope =
        Some(crate::ExecutionScope::UserSpace);
    assert!(malformed_deferred.verify().is_err());

    let mut forged_deferred = deferred.clone();
    let prepared =
        &mut Arc::make_mut(&mut forged_deferred.preparations)[deferred_index];
    prepared.ready = true;
    prepared.scope = Some(match prepared.activation.lane {
        ExecutionLane::EbpfKernel => crate::ExecutionScope::LinuxKernel,
        ExecutionLane::EbpfUser | ExecutionLane::Wasm => {
            crate::ExecutionScope::UserSpace
        }
        ExecutionLane::OtherDevice
        | ExecutionLane::VerilogDevice
        | ExecutionLane::VerilogEmulator => crate::ExecutionScope::Device,
    });
    prepared.visits = 1;
    assert!(forged_deferred.verify().is_err());

    let mut missing_availability = candidate_availability.clone();
    missing_availability.pop();
    let mut missing = evidence.invocations[0].clone();
    missing.candidate_availability = missing_availability.into();
    assert!(missing.verify().is_err());

    let mut duplicated_availability = candidate_availability.clone();
    duplicated_availability.push(candidate_availability[0].clone());
    let mut duplicated = evidence.invocations[0].clone();
    duplicated.candidate_availability = duplicated_availability.into();
    assert!(duplicated.verify().is_err());

    let mut wrong_selected_availability = candidate_availability.clone();
    let selected_activation = &selected[0].activation;
    let record = wrong_selected_availability
        .iter_mut()
        .find(|record| {
            record.function == selected[0].function
                && record.block == selected[0].block
                && &record.activation == selected_activation
        })
        .unwrap();
    record.available = false;
    record.reason = CandidateAvailabilityReason::PrepareRejected;
    let mut wrong_selected = evidence.invocations[0].clone();
    wrong_selected.candidate_availability = wrong_selected_availability.into();
    assert!(wrong_selected.verify().is_err());

    let mut wrong_reason = evidence.invocations[0].clone();
    Arc::make_mut(&mut wrong_reason.candidate_availability)
        .iter_mut()
        .find(|record| {
            record.function == selected[0].function
                && record.block == selected[0].block
                && record.activation == selected[0].activation
        })
        .unwrap()
        .reason = CandidateAvailabilityReason::PrepareRejected;
    assert!(wrong_reason.verify().is_err());

    let mut missing_root = evidence.invocations[0].clone();
    missing_root.demand_roots.pop();
    assert!(missing_root.verify().is_err());

    let mut extra_root = evidence.invocations[0].clone();
    extra_root.demand_roots.push(DemandRoot::entry(u32::MAX));
    assert!(extra_root.verify().is_err());

    let mut empty_roots = evidence.invocations[0].clone();
    empty_roots.demand_roots.clear();
    assert!(empty_roots.verify().is_err());

    let mut coherently_tampered_roots = evidence.invocations[0].clone();
    coherently_tampered_roots.demand_roots[0].invocations_per_query += 1;
    coherently_tampered_roots
        .placement
        .as_mut()
        .unwrap()
        .demand_roots = coherently_tampered_roots.demand_roots.clone();
    assert!(coherently_tampered_roots.verify().is_err());

    let mut entry_once_root = evidence.invocations[0].clone();
    entry_once_root.demand_roots[0].invocations_per_query = 1;
    entry_once_root.demand_roots[0].provenance =
        DemandRootProvenance::EntryOnce;
    let placement = entry_once_root.placement.as_mut().unwrap();
    placement.demand_roots = entry_once_root.demand_roots.clone();
    assert!(matches!(
        placement.demand,
        DemandEvidence::Conservative { .. }
    ));
    assert!(entry_once_root.verify().is_err());

    let mut wrong_derivation = evidence.invocations[0].clone();
    let DemandEvidence::Conservative {
        derivation,
        version,
        ..
    } = &mut wrong_derivation.placement.as_mut().unwrap().demand
    else {
        panic!("test placement must use conservative demand")
    };
    *derivation = "untrusted-demand-derivation";
    *version = 3;
    assert!(wrong_derivation.verify().is_err());

    let mut wrong_derivation_version = evidence.invocations[0].clone();
    let DemandEvidence::Conservative { version, .. } =
        &mut wrong_derivation_version.placement.as_mut().unwrap().demand
    else {
        panic!("test placement must use conservative demand")
    };
    *version = 2;
    assert!(wrong_derivation_version.verify().is_err());

    let mut zero_invocation = evidence.invocations[0].clone();
    for prepared in Arc::make_mut(&mut zero_invocation.preparations) {
        prepared.identity.invocation_id = 0;
    }
    for execution in &mut zero_invocation.executions {
        execution.identity.invocation_id = 0;
    }
    for event in &mut zero_invocation.backend {
        event.identity = ExecutionIdentity {
            invocation_id: 0,
            ..event.identity
        };
    }
    assert!(zero_invocation.verify().is_err());

    let mut maximum_invocation = evidence.clone();
    for prepared in
        Arc::make_mut(&mut maximum_invocation.invocations[0].preparations)
    {
        prepared.identity.invocation_id = u64::MAX;
    }
    for execution in &mut maximum_invocation.invocations[0].executions {
        execution.identity.invocation_id = u64::MAX;
    }
    for event in &mut maximum_invocation.invocations[0].backend {
        event.identity.invocation_id = u64::MAX;
    }
    for execution in &mut maximum_invocation.executions {
        execution.identity.invocation_id = u64::MAX;
    }
    for event in &mut maximum_invocation.backend {
        event.identity.invocation_id = u64::MAX;
    }
    assert!(maximum_invocation.verify_integrity().is_err());

    let mut duplicated_backend = backend.clone();
    duplicated_backend.push(backend[0].clone());
    assert!(
        execution_evidence(
            &preparations,
            duplicated_backend,
            executions.clone(),
        )
        .verify()
        .is_err()
    );

    assert!(
        execution_evidence(
            &preparations,
            backend[..backend.len() - 1].to_vec(),
            executions.clone(),
        )
        .verify()
        .is_err()
    );

    let mut duplicated_execution = executions.clone();
    duplicated_execution.push(executions[0].clone());
    assert!(
        execution_evidence(
            &preparations,
            backend.clone(),
            duplicated_execution,
        )
        .verify()
        .is_err()
    );

    let mut wrong_region = backend.clone();
    wrong_region[3].block = 99;
    assert!(
        execution_evidence(&preparations, wrong_region, executions.clone())
            .verify()
            .is_err()
    );

    let mut wrong_function = backend.clone();
    wrong_function[0].function_index = 99;
    assert!(
        execution_evidence(&preparations, wrong_function, executions.clone(),)
            .verify()
            .is_err()
    );

    let mut wrong_invocation = backend.clone();
    wrong_invocation[1].identity = ExecutionIdentity {
        invocation_id: 8,
        ..wrong_invocation[1].identity
    };
    assert!(
        execution_evidence(
            &preparations,
            wrong_invocation,
            executions.clone(),
        )
        .verify()
        .is_err()
    );

    let mut wrong_epoch = executions.clone();
    wrong_epoch[2].identity = ExecutionIdentity {
        plan_epoch: 4,
        ..wrong_epoch[2].identity
    };
    assert!(
        execution_evidence(&preparations, backend.clone(), wrong_epoch)
            .verify()
            .is_err()
    );

    let mut wrong_sequence = backend.clone();
    wrong_sequence[3].identity = ExecutionIdentity {
        region_sequence: 77,
        ..wrong_sequence[3].identity
    };
    assert!(
        execution_evidence(&preparations, wrong_sequence, executions.clone(),)
            .verify()
            .is_err()
    );

    let original_sequence = selected[0].identity.region_sequence;
    assert!(
        preparations
            .iter()
            .all(|prepared| prepared.identity.region_sequence != 77)
    );
    let mut forged_preparations = preparations.clone();
    forged_preparations
        .iter_mut()
        .find(|prepared| prepared.identity.region_sequence == original_sequence)
        .unwrap()
        .identity
        .region_sequence = 77;
    let mut forged_executions = executions.clone();
    forged_executions
        .iter_mut()
        .find(|execution| {
            execution.identity.region_sequence == original_sequence
        })
        .unwrap()
        .identity
        .region_sequence = 77;
    let mut forged_backend = backend.clone();
    forged_backend
        .iter_mut()
        .find(|event| event.identity.region_sequence == original_sequence)
        .unwrap()
        .identity
        .region_sequence = 77;
    assert!(
        execution_evidence(
            &forged_preparations,
            forged_backend,
            forged_executions,
        )
        .verify()
        .is_err()
    );

    let first_identity = selected[0].identity;
    let second_identity = selected[1].identity;
    let swap_region_sequence = |identity: ExecutionIdentity| {
        let region_sequence = if identity == first_identity {
            second_identity.region_sequence
        } else if identity == second_identity {
            first_identity.region_sequence
        } else {
            identity.region_sequence
        };
        ExecutionIdentity {
            region_sequence,
            ..identity
        }
    };
    let mut reordered_sequence = evidence.invocations[0].clone();
    for prepared in Arc::make_mut(&mut reordered_sequence.preparations) {
        prepared.identity = swap_region_sequence(prepared.identity);
    }
    for execution in &mut reordered_sequence.executions {
        execution.identity = swap_region_sequence(execution.identity);
    }
    for event in &mut reordered_sequence.backend {
        event.identity = swap_region_sequence(event.identity);
    }
    assert!(reordered_sequence.verify().is_err());

    let mut wrong_device = backend.clone();
    wrong_device[2].device = Some(::alloc::string::String::from("wrong"));
    assert!(
        execution_evidence(&preparations, wrong_device, executions.clone(),)
            .verify()
            .is_err()
    );

    let mut wrong_activation = backend.clone();
    wrong_activation[0].activation.runtime_generation = wrong_activation[0]
        .activation
        .runtime_generation
        .checked_add(1)
        .unwrap();
    assert!(
        execution_evidence(
            &preparations,
            wrong_activation,
            executions.clone(),
        )
        .verify()
        .is_err()
    );

    let mut duplicated_preparation = preparations.clone();
    duplicated_preparation.push(preparations[0].clone());
    assert!(
        execution_evidence(
            &duplicated_preparation,
            backend.clone(),
            executions.clone(),
        )
        .verify()
        .is_err()
    );

    let mut wrong_route = executions.clone();
    wrong_route[0].route = RegionRoute::Control;
    assert!(
        execution_evidence(&preparations, backend.clone(), wrong_route)
            .verify()
            .is_err()
    );

    let mut wrong_preparation_device = preparations.clone();
    wrong_preparation_device[2].device =
        Some(::alloc::string::String::from("fpga0"));
    assert!(
        execution_evidence(
            &wrong_preparation_device,
            backend.clone(),
            executions.clone(),
        )
        .verify()
        .is_err()
    );

    let mut flattened_mismatch = evidence.clone();
    flattened_mismatch.backend.swap(0, 1);
    assert!(flattened_mismatch.verify().is_err());
}

#[cfg(feature = "compiler-graph")]
#[test]
fn workload_output_identity_is_typed_and_exact() {
    let first = WorkOutputIdentity::u64(0x0102_0304_0506_0708);
    assert_eq!(first, WorkOutputIdentity::u64(0x0102_0304_0506_0708));
    assert_ne!(first, WorkOutputIdentity::u64(0x0102_0304_0506_0709));
    assert_ne!(first, WorkOutputIdentity::i64(0x0102_0304_0506_0708));
    assert_ne!(
        first,
        WorkOutputIdentity::bytes(&0x0102_0304_0506_0708_u64.to_le_bytes())
            .unwrap()
    );
    assert_eq!(WorkOutputIdentity::unit(), WorkOutputIdentity::unit());
    assert_ne!(
        WorkOutputIdentity::unit(),
        WorkOutputIdentity::bytes(&[]).unwrap()
    );
    assert_eq!(first.to_string(), "u64:0807060504030201");
}

#[test]
fn one_artifact_enumerates_and_executes_arbitrary_numeric_works() {
    let (bytes, expected) = multiple_work_artifact();
    let events = Rc::new(RefCell::new(Vec::new()));
    let module = PolytimeWorkModule::decode(&bytes)
        .unwrap()
        .with_host(CountingHost {
            events: events.clone(),
            trap: None,
        })
        .unwrap();

    assert_eq!(
        module.ids().collect::<Vec<_>>(),
        expected.iter().map(|(id, _)| *id).collect::<Vec<_>>()
    );
    assert_eq!(
        module.get(0).err().unwrap().kind(),
        ErrorKind::InvalidModule
    );
    for (id, event_base) in expected {
        events.borrow_mut().clear();
        let mut ready = module.get(id).unwrap().instantiate().unwrap();
        assert_eq!(ready.start(), GuestPoll::Pending);
        assert_eq!(ready.poll(), GuestPoll::Ready);
        drop(ready);
        assert_eq!(
            *events.borrow(),
            [event_base, event_base + 1, event_base + 2, event_base + 4]
        );

        events.borrow_mut().clear();
        let mut pending = module.get(id).unwrap().instantiate().unwrap();
        assert_eq!(pending.start(), GuestPoll::Pending);
        drop(pending);
        assert_eq!(
            *events.borrow(),
            [event_base, event_base + 1, event_base + 3, event_base + 4]
        );
    }
}

#[test]
fn role_calls_have_one_explicit_order_and_never_repeat_after_completion() {
    let (module, events) = counting_module(4096, None);
    let mut work = module.get(WORK_ID).unwrap().instantiate().unwrap();
    events.borrow_mut().clear();

    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(work.poll(), GuestPoll::Ready);
    assert_eq!(work.poll(), GuestPoll::Ready);
    assert_eq!(work.start(), GuestPoll::Pending);
    drop(work);

    assert_eq!(
        *events.borrow(),
        [
            START_EVENT,
            POLL_EVENT,
            START_EVENT,
            DROP_EVENT,
            DEALLOC_EVENT
        ]
    );
}

#[test]
fn start_trap_drops_the_live_future_and_deallocates_exactly_once() {
    let (module, events) = counting_module(4096, Some(u64::from(START_EVENT)));
    let mut work = module.get(WORK_ID).unwrap().instantiate().unwrap();
    events.borrow_mut().clear();

    assert_eq!(work.start(), GuestPoll::Trap);
    assert_eq!(work.start(), GuestPoll::Trap);
    assert_eq!(work.poll(), GuestPoll::Trap);
    drop(work);

    assert_eq!(*events.borrow(), [START_EVENT, DROP_EVENT, DEALLOC_EVENT]);
}

#[test]
fn poll_trap_drops_the_live_future_and_deallocates_exactly_once() {
    let (module, events) = counting_module(4096, Some(u64::from(POLL_EVENT)));
    let mut work = module.get(WORK_ID).unwrap().instantiate().unwrap();
    events.borrow_mut().clear();

    assert_eq!(work.start(), GuestPoll::Pending);
    assert_eq!(work.poll(), GuestPoll::Trap);
    assert_eq!(work.poll(), GuestPoll::Trap);
    drop(work);

    assert_eq!(
        *events.borrow(),
        [START_EVENT, POLL_EVENT, DROP_EVENT, DEALLOC_EVENT]
    );
}

#[test]
fn poll_before_start_traps_without_dropping_uninitialized_future() {
    let (module, events) = counting_module(4096, None);
    let mut work = module.get(WORK_ID).unwrap().instantiate().unwrap();
    events.borrow_mut().clear();

    assert_eq!(work.poll(), GuestPoll::Trap);
    assert_eq!(work.start(), GuestPoll::Trap);
    drop(work);

    assert_eq!(*events.borrow(), [DEALLOC_EVENT]);
}

#[test]
fn overlapping_state_and_layout_allocations_fail_closed_and_clean_up() {
    let (module, events) = counting_module(64, None);
    let error = module.get(WORK_ID).unwrap().instantiate().err().unwrap();

    assert_eq!(error.kind(), ErrorKind::InvalidModule);
    assert_eq!(
        *events.borrow(),
        [ALLOC_EVENT, HEAP_DEALLOC_EVENT, DEALLOC_EVENT]
    );
}

#[test]
fn missing_lifecycle_and_wrong_role_abi_fail_before_instantiation() {
    let bytes = artifact();
    let container = decode_container(&bytes).unwrap();
    let sections = decode_sections(container.payload()).unwrap();
    let missing = encode_container(
        container.header(),
        &[],
        ::core::slice::from_ref(&sections[0]),
    )
    .unwrap();
    assert_eq!(
        PolytimeWorkModule::decode(&missing).err().unwrap().kind(),
        ErrorKind::InvalidModule
    );

    let mut image = executable::decode(&sections[0]).unwrap();
    image.push_function(defined("z-invalid-poll", 1, 1, vec![66, 0, 1]));
    let mut lifecycle = Table::new(0, 1);
    lifecycle.push(Work::new(WORK_ID, 2, 3, 7, 5, 6, Vec::new()));
    let function_count = u32::try_from(image.functions().len()).unwrap();
    let wrong = encode_container(
        Header::new(1, image.entry(), function_count, 0),
        &[],
        &[
            executable::encode(&image).unwrap(),
            work::encode(&lifecycle).unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(
        PolytimeWorkModule::decode(&wrong).err().unwrap().kind(),
        ErrorKind::InvalidModule
    );
}
