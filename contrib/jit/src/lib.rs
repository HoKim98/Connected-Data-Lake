#![allow(incomplete_features)]
#![feature(async_drop)]
#![feature(const_convert)]
#![feature(const_default)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(once_cell_get_mut)]
#![feature(ptr_alignment_type)]
#![feature(sync_unsafe_cell)]
#![no_std]

#[cfg(feature = "std")]
#[macro_use]
extern crate std;
extern crate alloc;

extern crate wasm_direct_core;

// #[cfg(feature = "unwind")]
// mod unwind;

use core::{fmt, mem, pin::pin};
use cranelift_codegen::control::ControlPlane;
use cranelift_codegen::ir::{AbiParam, InstBuilder, Signature, types};
use cranelift_codegen::isa;
use cranelift_codegen::settings::{self, Configurable};

unsafe extern "C" {
    unsafe fn native_add_c(a: i32, b: i32) -> i32;
}

mod __impl {
    #[unsafe(no_mangle)]
    unsafe extern "C" fn native_add_c(a: i32, b: i32) -> i32 {
        a.wrapping_add(b)
    }
}

unsafe extern "C-unwind" fn native_add(a: i32, b: i32) -> i32 {
    unsafe { native_add_c(a, b) }
}

pub fn translate() {
    // 1. ISA (Instruction Set Architecture) 빌더 설정
    // 현재 호스트 머신(예: x86_64 or AArch64)에 맞는 설정을 로드합니다.
    let mut flag_builder = settings::builder();

    // 최적화 레벨이나 디버그 플래그 등을 여기서 설정할 수 있습니다.
    flag_builder.set("opt_level", "speed").unwrap();

    flag_builder.set("is_pic", "true").unwrap();
    flag_builder.set("unwind_info", "true").unwrap();

    let host = ::target_lexicon::HOST;
    // let host = ::target_lexicon::Triple {
    //     architecture: ::target_lexicon::Architecture::Aarch64(
    //         ::target_lexicon::Aarch64Architecture::Aarch64,
    //     ),
    //     vendor: ::target_lexicon::Vendor::Unknown,
    //     operating_system: ::target_lexicon::OperatingSystem::Linux,
    //     environment: ::target_lexicon::Environment::Gnu,
    //     binary_format: ::target_lexicon::BinaryFormat::Elf,
    // };
    let isa_builder = isa::lookup(host).expect("unsupported host machine");
    let isa = isa_builder
        .finish(settings::Flags::new(flag_builder))
        .unwrap();

    // 2. 컨텍스트 및 빌더 생성
    let mut ctx = ::cranelift_codegen::Context::new();
    let mut func_ctx = ::cranelift_frontend::FunctionBuilderContext::new();

    // 함수 시그니처 정의: (i32, i32) -> i32
    ctx.clear();
    ctx.func.signature.params.push(AbiParam::new(types::I32)); // 첫 번째 인자 (a)
    ctx.func.signature.params.push(AbiParam::new(types::I32)); // 두 번째 인자 (b)
    ctx.func.signature.returns.push(AbiParam::new(types::I32)); // 반환값

    // 3. IR (Intermediate Representation) 작성
    {
        let mut builder = ::cranelift_frontend::FunctionBuilder::new(
            &mut ctx.func,
            &mut func_ctx,
        );

        // --- [STEP 1] Signature(서명) 정의 ---
        // 호출할 함수의 입출력 형식을 정의합니다.
        let mut sig = Signature::new(isa.default_call_conv());
        sig.params.push(AbiParam::new(types::I32)); // 첫 번째 인자: i32
        sig.returns.push(AbiParam::new(types::I32)); // 반환값: i32

        // --- [STEP 2] Signature 등록 (SigRef 획득) ---
        // 현재 컴파일 중인 함수의 컨텍스트에 이 서명을 등록합니다.
        let sig_ref = builder.import_signature(sig);

        let call_identity =
            |builder: &mut ::cranelift_frontend::FunctionBuilder, arg1| {
                unsafe extern "C-unwind" fn identity(value: i32) -> i32 {
                    panic!();
                    value
                }
                let address = identity as *const () as i64;

                // --- [STEP 3] 함수 주소를 Value로 로드 ---
                // 포인터(메모리 주소)는 숫자일 뿐이므로 iconst를 통해 IR 상의
                // Value로 만듭니다. 64비트 시스템이므로 I64
                // 타입을 사용합니다.
                let callee_addr = builder.ins().iconst(types::I64, address);

                // --- [STEP 4] 간접 호출 (call_indirect) ---
                // 등록한 서명(sig_ref)과 주소값(callee_addr)을 사용하여
                // 호출합니다.
                let call_inst =
                    builder.ins().call_indirect(sig_ref, callee_addr, &[arg1]);
                builder.inst_results(call_inst)[0]
            };

        // 진입 블록(Block) 생성
        let block0 = builder.create_block();
        builder.append_block_params_for_function_params(block0);
        builder.switch_to_block(block0);
        builder.seal_block(block0);

        // 파라미터 가져오기
        let params = builder.block_params(block0);
        let val_a = params[0];
        let val_b = params[1];

        // let val_a = call_identity(&mut builder, val_a);
        // let val_b = call_identity(&mut builder, val_b);

        // 덧셈 연산 (iadd)
        let sum = builder.ins().iadd(val_a, val_b);

        // 결과 반환
        builder.ins().return_(&[sum]);

        // 함수 작성 완료
        builder.finalize();
    }

    #[cfg(feature = "std")]
    println!("--- Generated IR ---");
    #[cfg(feature = "std")]
    println!("{}", &ctx.func);

    // 4. 기계어(Machine Code)로 컴파일
    // ctx.compile은 내부 버퍼에 기계어를 씁니다.
    let mut ctrl_plane = ControlPlane::default();
    let compiled_code = ctx.compile(&*isa, &mut ctrl_plane).unwrap();

    #[cfg(feature = "unwind")]
    let unwind_info = compiled_code
        .create_unwind_info(&*isa)
        .expect("Failed to create unwind info")
        .expect("Failed to get unwind info");

    #[cfg(feature = "unwind")]
    let unwind_info = match unwind_info {
        ::cranelift_codegen::isa::unwind::UnwindInfo::SystemV(unwind_info) => {
            unwind_info
        }
        _ => todo!(),
    };

    // 생성된 기계어 바이트 가져오기
    let code_bytes = compiled_code.code_buffer();
    let code_len = code_bytes.len();

    #[cfg(feature = "std")]
    println!("--- Machine Code Size: {} bytes ---", code_len);

    // 5. 실행 가능한 메모리 준비 (Manual JIT)
    // 일반적인 Vec은 실행 권한(NX bit)이 없으므로 mmap을 사용해야 합니다.
    #[cfg(feature = "std")]
    let mut mmap = ::memmap2::MmapOptions::new()
        .len(code_len)
        .map_anon()
        .unwrap();

    // 기계어를 mmap 메모리에 복사
    #[cfg(feature = "std")]
    mmap.copy_from_slice(code_bytes);

    // 메모리 권한을 Read/Write -> Read/Execute로 변경
    #[cfg(feature = "std")]
    let mmap_exec = mmap.make_exec().unwrap();
    #[cfg(not(feature = "std"))]
    let mmap_exec = code_bytes;

    #[cfg(not(feature = "std"))]
    return;

    // 6. 함수 포인터 캐스팅 및 호출
    // unsafe: 원시 포인터를 Rust 함수로 변환하여 호출합니다.
    let sum_fn: unsafe extern "C-unwind" fn(i32, i32) -> i32 =
        unsafe { mem::transmute(mmap_exec.as_ptr()) };

    #[cfg(feature = "std")]
    {
        cfg_select! {
            // FIXME: at least on the `gcc-arm-linux-gnueabihf` toolchain on Ubuntu
            // these symbols are not provided by default like they are on other targets.
            // I'm not ARM expert so I don't know why. For now though consider this an
            // optional integration feature with the platform and stub out the functions
            // to do nothing which won't break any tests it just means that
            // runtime-generated backtraces won't have the same level of fidelity they
            // do on other targets.
            target_arch = "arm" => {
                unsafe extern "C" fn __register_frame(_: *const u8) {}
                unsafe extern "C" fn __deregister_frame(_: *const u8) {}
            },
            _ => {
                unsafe extern "C" {
                    // libunwind import
                    fn __register_frame(fde: *const u8);
                    fn __deregister_frame(fde: *const u8);
                }
            }
        }

        let mut table = ::gimli::write::FrameTable::default();
        let cie = isa
            .create_systemv_cie()
            .expect("the ISA should support a System V CIE");

        let cie_id = table.add_cie(cie);
        table.add_fde(
            cie_id,
            unwind_info
                .to_fde(::gimli::write::Address::Constant(sum_fn as u64)),
        );

        let mut eh_frame = ::gimli::write::EhFrame(
            ::gimli::write::EndianVec::new(::gimli::LittleEndian),
        );
        table.write_eh_frame(&mut eh_frame).unwrap();

        // dump
        let mut bytes = eh_frame.0.into_vec();

        // 5. 등록
        bytes.extend_from_slice(&[0u8; 4]);
        let ptr = bytes.leak().as_ptr();
        unsafe {
            __register_frame(ptr);
        }
        // ptr
    };

    // 함수에 이름(symbol) 붙이기
    {
        use core::ptr;

        #[repr(C)]
        struct JITCodeEntry {
            next_entry: *mut JITCodeEntry,
            prev_entry: *mut JITCodeEntry,
            symfile_addr: *const u8, // 생성한 ELF 바이너리의 주소
            symfile_size: u64,       // ELF 바이너리의 크기
        }

        #[repr(C)]
        struct JITDescriptor {
            version: u32,
            action_flag: u32, // 0: No action, 1: Register, 2: Unregister
            relevant_entry: *mut JITCodeEntry,
            first_entry: *mut JITCodeEntry,
        }

        // 디버거가 찾는 심볼 (반드시 이 이름을 유지하고 외부 노출되어야 함)
        #[allow(non_upper_case_globals)]
        #[unsafe(no_mangle)]
        pub static mut __jit_debug_descriptor: JITDescriptor = JITDescriptor {
            version: 1,
            action_flag: 0,
            relevant_entry: ptr::null_mut(),
            first_entry: ptr::null_mut(),
        };

        // 디버거가 브레이크포인트를 거는 함수
        #[inline(never)]
        #[unsafe(no_mangle)]
        pub extern "C" fn __jit_debug_register_code() {}

        let function_name = "hello";

        // 함수 등록
        #[cfg(feature = "std")]
        {
            use alloc::boxed::Box;
            use core::pin::Pin;

            const JIT_NOACTION: u32 = 0;
            const JIT_REGISTER_FN: u32 = 1;
            const JIT_UNREGISTER_FN: u32 = 2;

            let elf_bytes = {
                // 1. 대상 아키텍처 설정 (시스템에 맞춰 설정)
                let mut obj = ::object::write::Object::new(
                    ::object::BinaryFormat::Elf,
                    ::object::Architecture::X86_64,
                    ::object::Endianness::Little,
                );

                // 2. 텍스트 섹션(코드 영역) 가상 추가
                // 실제 데이터는 이미 메모리에 있으므로, 여기서는 심볼 정의를
                // 위한 껍데기 섹션을 만듭니다.
                obj.add_section(
                    vec![], // 데이터는 비워둠
                    ".text".as_bytes().to_vec(),
                    ::object::SectionKind::Text,
                );

                // 3. 심볼(함수 이름) 추가
                obj.add_symbol(::object::write::Symbol {
                    name: function_name.as_bytes().to_vec(),
                    value: sum_fn as u64, // JIT 함수가 위치한 mmap 주소
                    size: code_len as u64, // 함수의 바이트 크기
                    kind: ::object::write::SymbolKind::Text,
                    scope: ::object::write::SymbolScope::Dynamic,
                    weak: false,
                    section: ::object::write::SymbolSection::Absolute, // 절대 주소를 사용함
                    flags: ::object::SymbolFlags::None,
                });

                // 4. ELF 바이트 배열로 직렬화
                obj.write().expect("Failed to write ELF")
            };

            // 주의: elf_bytes는 JIT 코드가 살아있는 동안 메모리에
            // 유지(leak)되어야 합니다.
            let leaked_elf = elf_bytes.leak();

            // Add it to the linked list in the JIT descriptor.
            let mut entry = Pin::new(Box::new(JITCodeEntry {
                next_entry: ptr::null_mut(),
                prev_entry: ptr::null_mut(),
                symfile_addr: leaked_elf.as_ptr(),
                symfile_size: leaked_elf.len() as u64,
            }));

            unsafe {
                let entry = &mut *entry;

                let desc = &mut *(&raw mut __jit_debug_descriptor);
                (*entry).next_entry = desc.first_entry;
                if !desc.first_entry.is_null() {
                    (*desc.first_entry).prev_entry = entry;
                }
                desc.first_entry = entry;
                // Point the relevant_entry field of the descriptor at the
                // entry.
                desc.relevant_entry = entry;
                // Set action_flag to JIT_REGISTER and call
                // __jit_debug_register_code.
                desc.action_flag = JIT_REGISTER_FN;
                __jit_debug_register_code();

                desc.action_flag = JIT_NOACTION;
                desc.relevant_entry = ptr::null_mut();
            }
            ::core::mem::forget(entry);
        }

        #[cfg(feature = "std")]
        {
            use alloc::boxed::Box;
            use alloc::collections::BTreeMap;
            use alloc::string::String;
            use alloc::string::ToString;

            // JIT 주소 범위를 이름과 매핑해두는 전역 테이블
            static mut JIT_SYMBOLS: mem::MaybeUninit<
                BTreeMap<u64, (u64, String)>,
            > = mem::MaybeUninit::uninit();

            unsafe {
                let mut symbols = BTreeMap::default();
                let addr = sum_fn as u64;
                let size = code_len as u64;
                let name = function_name.to_string();
                symbols.insert(addr, (size, name));

                JIT_SYMBOLS = mem::MaybeUninit::new(symbols);
            }

            ::std::panic::set_hook(Box::new(move |panic_info| {
                use core::fmt;

                let mut frame_index = 0;

                #[cfg(feature = "std")]
                struct StdThread(::std::thread::Thread);

                #[cfg(feature = "std")]
                impl StdThread {
                    #[inline]
                    fn current() -> Self {
                        Self(::std::thread::current())
                    }
                }

                impl fmt::Display for StdThread {
                    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        let name = self.0.name().unwrap_or("<unknown>");
                        let pid = ::std::process::id();
                        write!(f, "thread '{name}' ({pid})")
                    }
                }

                #[cfg(feature = "std")]
                let thread = StdThread::current();

                println!("\n{thread} {panic_info}");

                // 현재 스택 트레이스를 직접 출력하며 JIT 주소를 심볼로 변환
                println!("stack backtrace:");
                unsafe {
                    // TODO: Lock 을 추가 (resolve_frame_unsynchronized 에도
                    // 걸릴 수 있도록 trace 구간을 lock)
                    ::backtrace::trace_unsynchronized(|frame| 'trace: {
                        let ip = frame.ip() as u64;
                        let symbols = &*(&raw const JIT_SYMBOLS
                            as *const BTreeMap<u64, (u64, String)>);

                        // 주소가 JIT 영역 내에 있는지 확인
                        for (addr, (size, name)) in symbols.iter() {
                            if ip >= *addr && ip < *addr + *size {
                                println!("{frame_index:4}:{ip:#19x} - {name}");
                                frame_index += 1;
                                break 'trace true;
                            }
                        }

                        // Entrypoint
                        if ip == 0 {
                            println!("{frame_index:4}:{ip:#19x} - <unknown>");
                            break 'trace false;
                        }

                        // 일반 심볼은 기존 방식대로 출력 시도
                        ::backtrace::resolve_frame_unsynchronized(
                            frame,
                            |symbol| {
                                if let Some(name) = symbol.name() {
                                    println!(
                                        "{frame_index:4}:{ip:#19x} - {name}"
                                    );
                                } else {
                                    println!(
                                        "{frame_index:4}:{ip:#19x} - <unknown>"
                                    );
                                }
                                if let Some(file) = symbol.filename() {
                                    print!(
                                        "                               at {}",
                                        file.display()
                                    );
                                    if let Some(line) = symbol.lineno() {
                                        print!(":{line}");
                                    }
                                    if let Some(col) = symbol.colno() {
                                        print!(":{col}");
                                    }
                                    println!();
                                }
                                frame_index += 1;
                            },
                        );
                        true // 계속 트레이스
                    })
                }
            }))
        }
    }

    let a = i32::MAX;
    let b = i32::MAX;

    #[cfg(feature = "std")]
    println!("--- Executing JIT Code ---");
    let result = unsafe { sum_fn(a, b) };

    #[cfg(feature = "std")]
    println!("Result: {} + {} = {}", a, b, result);
    let expected = result;

    #[cfg(feature = "bench")]
    {
        let bench = ::wasm_direct_utils::bench::Benchmarker::default();
        let timeout = ::core::time::Duration::from_secs(1);
        let iterations = 1_000_000;

        let invoke_add =
            move |func: unsafe extern "C-unwind" fn(i32, i32) -> i32| {
                let a = ::core::hint::black_box(a);
                let b = ::core::hint::black_box(b);
                let func = ::core::hint::black_box(&func);
                let given = unsafe { func(a, b) };
                debug_assert_eq!(expected, given);
            };

        let routine = || invoke_add(native_add);
        let stat = bench.benchmark(timeout, iterations, routine);
        println!("[benchmark] add-native = {stat:#?}");

        let routine = || invoke_add(sum_fn);
        let stat = bench.benchmark(timeout, iterations, routine);
        println!("[benchmark] add-jit = {stat:#?}");
    }

    // unsafe {
    //     __deregister_frame(registration);
    // }
}
