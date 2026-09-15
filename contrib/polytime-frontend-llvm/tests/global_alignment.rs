//! Large immutable objects retain their contents and relocated addresses.

#![feature(const_trait_impl)]

use polyasm_format::{
    decode_container, decode_sections, executable, ir::Program,
};
use polytime_backend_interpret::{Calling, Environment, InterpretOptions};
use polytime_backend_jit::analysis::Bodies;
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    ir::{Image, LinkedBytes},
    portable::link::{Linkable, link},
};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

fn source() -> String {
    format!(
        "target datalayout = \"e-p:64:64-i64:64-n32:64-S128\"\n\
         target triple = \"wasm64-unknown-unknown\"\n\
         @a_prefix = constant [33 x i8] c\"{}\", align 1\n\
         @b_big = constant [4096 x i8] c\"{}\", align 1\n\
         @c_small = constant [4095 x i8] c\"{}\", align 1\n\
         @d_big = constant [4097 x i8] c\"{}\", align 8\n\
         @e_writable = global [8192 x i8] zeroinitializer, align 32\n\
         @f_explicit = constant [4096 x i8] c\"{}\", align 8192\n\
         @g_refs = global {{ptr, ptr, ptr}} {{\
           ptr getelementptr (i8, ptr @b_big, i32 4095),\
           ptr getelementptr (i8, ptr @d_big, i32 4096),\
           ptr getelementptr (i8, ptr @f_explicit, i32 17)}}, align 8\n\
         @h_function = constant ptr @read_refs, align 8\n\
         define i64 @address() {{\n\
           %address = ptrtoint ptr @b_big to i64\n\
           ret i64 %address\n}}\n\
         define i64 @read_refs() {{\n\
           %first = load volatile ptr, ptr @g_refs, align 8\n\
           %v0 = load volatile i8, ptr %first, align 1\n\
           %r1 = getelementptr {{ptr, ptr, ptr}}, ptr @g_refs, i32 0, i32 1\n\
           %second = load volatile ptr, ptr %r1, align 8\n\
           %v1 = load volatile i8, ptr %second, align 1\n\
           %r2 = getelementptr {{ptr, ptr, ptr}}, ptr @g_refs, i32 0, i32 2\n\
           %third = load volatile ptr, ptr %r2, align 8\n\
           %v2 = load volatile i8, ptr %third, align 1\n\
           %x = zext i8 %v0 to i64\n\
           %y = zext i8 %v1 to i64\n\
           %z = zext i8 %v2 to i64\n\
           %xy = add i64 %x, %y\n\
           %answer = add i64 %xy, %z\n\
           ret i64 %answer\n}}\n",
        "A".repeat(33),
        "B".repeat(4096),
        "C".repeat(4095),
        "D".repeat(4097),
        "F".repeat(4096),
    )
}

struct Lent {
    registers: [u64; executable::REGISTER_SET_WIDTH],
    memory: Vec<u8>,
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: self.memory.len() as u64,
                stack_base: 131_072,
                stack_bytes: 131_072,
                max_access_bytes: 8,
                read_only_bytes: 0,
            },
            ..Default::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn call(&mut self, _: Calling<'_>) -> Result<usize> {
        panic!("no host call")
    }

    fn enter(&mut self, _: u32) -> Result<u32> {
        panic!("no external record")
    }
}

#[test]
fn page_aligned_constants_preserve_data_and_code_relocations() {
    for level in [0, 3] {
        let mut linked_sizes = Vec::new();
        for page in [0, 4096] {
            let bytes = LlvmFrontend::new(LlvmFrontendOptions {
                opt_level: level,
                entry: String::new(),
                readonly_page_align: page,
                stub_unlowerable: false,
                ..Default::default()
            })
            .image(source().as_bytes())
            .expect("global fixture lowers");
            let view = decode_container(&bytes).unwrap();
            let sections = decode_sections(view.payload()).unwrap();
            let image = sections
                .iter()
                .find_map(|section| executable::decode(section).ok())
                .unwrap();
            let linked = link(Linkable {
                sections: &sections,
                header: view.header(),
                heap_end: None,
            })
            .unwrap();
            linked_sizes.push(linked.data.len());
            let object = |name: &str| {
                let (ordinal, object) = image
                    .data()
                    .iter()
                    .enumerate()
                    .find(|(_, object)| object.name == name)
                    .unwrap();
                (
                    object,
                    linked.data_placements[ordinal].start.address as usize,
                )
            };
            for (name, length, fill, expected) in [
                ("a_prefix", 33, b'A', 16),
                ("b_big", 4096, b'B', page.max(16)),
                ("c_small", 4095, b'C', 16),
                ("d_big", 4097, b'D', page.max(16)),
                ("e_writable", 8192, 0, 32),
                ("f_explicit", 4096, b'F', 8192),
            ] {
                let (data, start) = object(name);
                assert_eq!(
                    data.alignment,
                    Some(expected),
                    "{name}, O{level}, page={page}"
                );
                assert_eq!(start % expected as usize, 0, "{name}");
                assert_eq!(data.bytes.len(), length);
                assert!(
                    linked.data[start..start + length]
                        .iter()
                        .all(|byte| *byte == fill)
                );
            }
            let (_, refs) = object("g_refs");
            for (slot, name, offset) in [
                (0, "b_big", 4095),
                (1, "d_big", 4096),
                (2, "f_explicit", 17),
            ] {
                let (_, target) = object(name);
                let stored = u64::from_le_bytes(
                    linked.data[refs + slot * 8..refs + slot * 8 + 8]
                        .try_into()
                        .unwrap(),
                );
                assert_eq!(stored, (target + offset) as u64);
            }
            let (_, function_pointer) = object("h_function");
            let function = linked
                .functions
                .iter()
                .find(|function| function.name == "read_refs")
                .unwrap();
            assert_eq!(
                u64::from_le_bytes(
                    linked.data[function_pointer..function_pointer + 8]
                        .try_into()
                        .unwrap()
                ),
                u64::from(function.start)
            );
            let program = Image::try_linked(LinkedBytes {
                bytes: bytes.clone(),
                heap_end: None,
            })
            .unwrap();
            let execution = Bodies::from_ir(&program).unwrap();
            for (name, expected) in [
                ("address", object("b_big").1 as u64),
                (
                    "read_refs",
                    u64::from(b'B') + u64::from(b'D') + u64::from(b'F'),
                ),
            ] {
                let record = (0..program.records())
                    .find(|record| program.record_name(*record) == name)
                    .unwrap();
                let mut lent = Lent {
                    registers: [0; executable::REGISTER_SET_WIDTH],
                    memory: vec![0; 262_144],
                };
                lent.memory[..linked.data.len()].copy_from_slice(&linked.data);
                polytime_backend_interpret::run(
                    &execution,
                    record,
                    &mut lent,
                    &InterpretOptions::default(),
                    &(),
                )
                .unwrap();
                assert_eq!(
                    lent.registers[0], expected,
                    "{name}, O{level}, page={page}"
                );
            }
        }
        assert!(
            linked_sizes[1] <= linked_sizes[0] + 3 * 4095,
            "padding remains bounded per large object: {linked_sizes:?}"
        );
        eprintln!(
            "global fixture O{level}: compact={} aligned={} additional={} bytes",
            linked_sizes[0],
            linked_sizes[1],
            linked_sizes[1].saturating_sub(linked_sizes[0])
        );
    }
}
