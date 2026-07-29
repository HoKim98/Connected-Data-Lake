#![cfg_attr(feature = "builtins-pipe", allow(incomplete_features))]
#![cfg_attr(feature = "builtins-pipe", feature(async_drop))]

use std::{
    collections::{BTreeMap, HashMap},
    hint::black_box,
};

use criterion::{Criterion, criterion_group, criterion_main};

// #[inline(never)]
// extern "C" fn mapper(key: usize) -> usize {
//     match key {
//         0 => 6,
//         1 => 19,
//         2 => 9,
//         3 => 11,
//         4 => 4,
//         5 => 14,
//         6 => 16,
//         7 => 1,
//         8 => 10,
//         9 => 5,
//         10 => 8,
//         11 => 17,
//         12 => 3,
//         13 => 15,
//         14 => 18,
//         15 => 7,
//         16 => 0,
//         17 => 2,
//         18 => 12,
//         19 => 13,
//         _ => unreachable!(),
//     }
// }

fn bench_map(c: &mut Criterion) {
    for num_batches in [1, 10, 100, 1000, 10000] {
        // c.bench_function("bench_map/core/mapper", |b| {
        //     let mut values = vec![0; num_batches];
        //     for key in 0..num_batches {
        //         let hash = mapper(key);
        //         let value = !key;
        //         values[hash] = value;
        //     }

        //     b.iter(|| {
        //         for sample_key in 0..num_batches {
        //             let map = black_box(mapper);
        //             let values = black_box(&values);
        //             let key = black_box(sample_key);
        //             let hash = map(key);
        //             let value = values[hash];
        //             assert_eq!(key, !value)
        //         }
        //     })
        // });
        // c.bench_function("bench_map/cranelift/mapper", |b| {
        //     use core::mem;

        //     let mmap_exec = {
        //         use cranelift_codegen::{
        //             control,
        //             ir::{self, InstBuilder},
        //             isa,
        //             settings::{self, Configurable},
        //         };

        //         // 1. ISA (Instruction Set Architecture) 빌더 설정
        //         // 현재 호스트 머신(예: x86_64 or AArch64)에 맞는 설정을
        // 로드합니다.         let mut flag_builder = settings::builder();

        //         // 최적화 레벨이나 디버그 플래그 등을 여기서 설정할 수
        // 있습니다.         flag_builder.set("opt_level",
        // "speed").unwrap();

        //         flag_builder.set("is_pic", "true").unwrap();
        //         flag_builder.set("unwind_info", "true").unwrap();

        //         let host = ::target_lexicon::HOST;
        //         // let host = ::target_lexicon::Triple {
        //         //     architecture: ::target_lexicon::Architecture::Aarch64(
        //         //         ::target_lexicon::Aarch64Architecture::Aarch64,
        //         //     ),
        //         //     vendor: ::target_lexicon::Vendor::Unknown,
        //         //     operating_system:
        // ::target_lexicon::OperatingSystem::Linux,         //     environment:
        // ::target_lexicon::Environment::Gnu,         //     binary_format:
        // ::target_lexicon::BinaryFormat::Elf,         // };
        //         let isa_builder =
        //             isa::lookup(host).expect("unsupported host machine");
        //         let isa = isa_builder
        //             .finish(settings::Flags::new(flag_builder))
        //             .unwrap();

        //         // 2. 컨텍스트 및 빌더 생성
        //         let mut ctx = cranelift_codegen::Context::new();
        //         let mut func_ctx =
        //             cranelift_frontend::FunctionBuilderContext::new();

        //         // 함수 시그니처 정의: (i32, i32) -> i32
        //         ctx.clear();
        //         ctx.func
        //             .signature
        //             .params
        //             .push(ir::AbiParam::new(ir::types::I64)); // 첫 번째 인자
        // (a)         ctx.func
        //             .signature
        //             .returns
        //             .push(ir::AbiParam::new(ir::types::I64)); // 반환값

        //         let mut builder = ::cranelift_frontend::FunctionBuilder::new(
        //             &mut ctx.func,
        //             &mut func_ctx,
        //         );

        //         // 외부 함수용
        //         // let sig_ref = {
        //         //     // --- [STEP 1] Signature(서명) 정의 ---
        //         //     // 호출할 함수의 입출력 형식을 정의합니다.
        //         //     let mut sig =
        // ir::Signature::new(isa.default_call_conv());         //
        // // 첫 번째 인자: i32         //
        // sig.params.push(ir::AbiParam::new(ir::types::I64));         //
        // // 반환값: i32         //
        // sig.returns.push(ir::AbiParam::new(ir::types::I64));

        //         //     // --- [STEP 2] Signature 등록 (SigRef 획득) ---
        //         //     // 현재 컴파일 중인 함수의 컨텍스트에 이 서명을
        // 등록합니다.         //     builder.import_signature(sig)
        //         // };

        //         // 진입 블록(Block) 생성
        //         let block0 = builder.create_block();
        //         builder.append_block_params_for_function_params(block0);
        //         builder.switch_to_block(block0);

        //         // 파라미터 가져오기
        //         let params = builder.block_params(block0);
        //         let key_var = params[0];

        //         // prepare mapping
        //         let block_matched = builder.create_block();
        //         builder.append_block_param(block_matched, ir::types::I64);
        //         let mut blocks_match = Vec::with_capacity(num_batches + 1);
        //         for _ in 0..num_batches {
        //             blocks_match.push(builder.create_block())
        //         }
        //         blocks_match.push(builder.create_block()); // trap
        //         builder.ins().jump(blocks_match[0], []);
        //         builder.seal_block(block0);

        //         // map
        //         for key in 0..num_batches {
        //             builder.switch_to_block(blocks_match[key]);
        //             let hash = mapper(key);
        //             let key_const =
        //                 builder.ins().iconst(ir::types::I64, key as i64);
        //             let hash_const =
        //                 builder.ins().iconst(ir::types::I64, hash as i64);
        //             let c = builder.ins().icmp(
        //                 ir::condcodes::IntCC::Equal,
        //                 key_var,
        //                 key_const,
        //             );
        //             builder.ins().brif(
        //                 c,
        //                 block_matched,
        //                 [&ir::BlockArg::Value(hash_const)],
        //                 blocks_match[key + 1],
        //                 [],
        //             );
        //             builder.seal_block(blocks_match[key]);
        //         }
        //         // --- block_trap 구현 (Unreachable) ---
        //         builder.switch_to_block(blocks_match[num_batches]);
        //         builder.ins().trap(ir::TrapCode::INTEGER_OVERFLOW);
        //         builder.seal_block(blocks_match[num_batches]);

        //         // 결과 반환
        //         builder.switch_to_block(block_matched);
        //         let value = builder.block_params(block_matched)[0];
        //         builder.ins().return_(&[value]);
        //         builder.seal_block(block_matched);

        //         // 함수 작성 완료
        //         builder.finalize();

        //         // println!("--- Generated IR ---");
        //         // println!("{}", &ctx.func);

        //         // 4. 기계어(Machine Code)로 컴파일
        //         // ctx.compile은 내부 버퍼에 기계어를 씁니다.
        //         let mut ctrl_plane = control::ControlPlane::default();
        //         let compiled_code = ctx.compile(&*isa, &mut
        // ctrl_plane).unwrap();

        //         // 생성된 기계어 바이트 가져오기
        //         let code_bytes = compiled_code.code_buffer();
        //         let code_len = code_bytes.len();

        //         // 5. 실행 가능한 메모리 준비 (Manual JIT)
        //         // 일반적인 Vec은 실행 권한(NX bit)이 없으므로 mmap을
        // 사용해야         // 합니다.
        //         let mut mmap = ::memmap2::MmapOptions::new()
        //             .len(code_len)
        //             .map_anon()
        //             .unwrap();

        //         // 기계어를 mmap 메모리에 복사
        //         mmap.copy_from_slice(code_bytes);

        //         // 메모리 권한을 Read/Write -> Read/Execute로 변경
        //         mmap.make_exec().unwrap()
        //     };

        //     // 6. 함수 포인터 캐스팅 및 호출
        //     // unsafe: 원시 포인터를 Rust 함수로 변환하여 호출합니다.
        //     let mapper: extern "C" fn(usize) -> usize =
        //         unsafe { mem::transmute(mmap_exec.as_ptr()) };

        //     let mut values = vec![0; num_batches];
        //     for key in 0..num_batches {
        //         let hash = mapper(key);
        //         let value = !key;
        //         values[hash] = value;
        //     }

        //     b.iter(|| {
        //         for sample_key in 0..num_batches {
        //             let map = black_box(mapper);
        //             let values = black_box(&values);
        //             let key = black_box(sample_key);
        //             let hash = map(key);
        //             let value = values[hash];
        //             assert_eq!(key, !value)
        //         }
        //     })
        // });
        c.bench_function(&format!("bench_map/std/vec/{num_batches}"), |b| {
            let mut map = Vec::new();
            for key in 0..num_batches {
                let value = !key;
                map.push((key, value));
            }

            b.iter(|| {
                for sample_key in 0..num_batches {
                    let map = black_box(&map);
                    let key = black_box(sample_key);
                    let value = 'value: {
                        for &(k, v) in map {
                            if k == key {
                                break 'value v;
                            }
                        }
                        unreachable!()
                    };
                    assert_eq!(key, !value)
                }
            })
        });
        c.bench_function(
            &format!("bench_map/std/btreemap/{num_batches}"),
            |b| {
                let mut map = BTreeMap::new();
                for key in 0..num_batches {
                    let value = !key;
                    map.insert(key, value);
                }

                b.iter(|| {
                    for sample_key in 0..num_batches {
                        let map = black_box(&map);
                        let key = black_box(sample_key);
                        let value = *map.get(&key).unwrap();
                        assert_eq!(key, !value)
                    }
                })
            },
        );
        c.bench_function(
            &format!("bench_map/std/hashmap/{num_batches}"),
            |b| {
                let mut map = HashMap::with_capacity(num_batches);
                for key in 0..num_batches {
                    let value = !key;
                    map.insert(key, value);
                }

                b.iter(|| {
                    for sample_key in 0..num_batches {
                        let map = black_box(&map);
                        let key = black_box(sample_key);
                        let value = *map.get(&key).unwrap();
                        assert_eq!(key, !value)
                    }
                })
            },
        );
    }
}

criterion_group!(benches, bench_map);
criterion_main!(benches);
