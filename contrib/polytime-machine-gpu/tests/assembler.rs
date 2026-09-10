//! PTX syntax accepted by NVIDIA's assembler when it is installed.

use polyasm_format::{
    bank::IntegerFile,
    executable::Opcode,
    operands::{OpCode, carried},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing};
use polytime_machine_gpu::{GpuMachineOptions, NativeMachine, Selected};
use std::{fs, process::Command};

const OBJECT_BYTES: usize = 1 << 16;
const RECORDS: usize = 1;
const REGISTERS: usize = 8;

#[inline]
const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

#[test]
fn a_complete_image_is_accepted_by_ptxas_when_it_is_available() {
    if Command::new("ptxas").arg("--version").output().is_err() {
        return;
    }

    let options = GpuMachineOptions {
        divergent_branches: true,
        frame_bytes: 256,
        module_prefix: "assembler".into(),
        scope: "gpu".into(),
        target: "sm_70".into(),
        threads: 32,
    };
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        NativeMachine::<REGISTERS, RECORDS>::new(&mut object, options)
            .expect("the machine takes the image buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R0),
            immediate: 42,
        }),
    )
    .expect("the constant is emitted");
    Emitter::emit(&mut machine, &OpCode::Ret(carried::Ret {}))
        .expect("the record returns");
    Emitter::close(&mut machine).expect("the record closes");
    machine.emit_entry().expect("the launch entry is emitted");

    let directory = ::std::env::temp_dir();
    let stem = format!("polytime-gpu-{}", ::std::process::id());
    let source = directory.join(format!("{stem}.ptx"));
    let object = directory.join(format!("{stem}.cubin"));
    fs::write(&source, machine.emitted()).expect("the PTX fixture is written");
    let assembled = Command::new("ptxas")
        .arg("--gpu-name=sm_70")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .expect("ptxas starts");
    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&object);

    assert!(
        assembled.status.success(),
        "ptxas refused the complete image: {}",
        String::from_utf8_lossy(&assembled.stderr)
    );
}

#[test]
fn every_selected_instruction_is_accepted_by_ptxas_when_it_is_available() {
    if Command::new("ptxas").arg("--version").output().is_err() {
        return;
    }

    let options = GpuMachineOptions {
        divergent_branches: true,
        frame_bytes: 256,
        module_prefix: "selected".into(),
        scope: "gpu".into(),
        target: "sm_70".into(),
        threads: 32,
    };
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine =
        NativeMachine::<REGISTERS, RECORDS>::new(&mut object, options)
            .expect("the machine takes the image buffer");
    let mut module =
        String::from(".version 8.0\n.target sm_70\n.address_size 64\n\n");
    module.push_str(".visible .func (.param .b64 answer) selected_r0 (.param .b64 memory, .param .b64 registers) { st.param.b64 [answer], 0; ret; }\n");
    let mut lowered = 0_usize;

    for tag in 0..=u16::MAX {
        if Opcode::from_tag(tag).is_none() {
            continue;
        }
        let selected = Selected {
            operation: u32::from(tag),
            spill_slot: Some(::polyasm_format::spill::Slot { index: u16::MAX }),
            registers: [
                Register::R0,
                Register::R1,
                Register::R2,
                Register::R3,
                Register::R4,
                Register::R5,
            ],
            immediate: 1,
            auxiliary: 1,
            target: Some(0),
            callee: Some(0),
            pc: 0,
        };
        let mut instruction = [0_u8; 4096];
        let Ok(written) = Emitter::finish(
            &machine,
            Finishing {
                emits: &[selected],
                into: &mut instruction,
            },
        ) else {
            continue;
        };
        lowered += 1;
        module.push_str(".visible .func (.param .b64 answer) selected_");
        module.push_str(&tag.to_string());
        module.push_str(" (.param .b64 memory, .param .b64 registers)\n{\n");
        module.push_str("    .reg .b64 %r<8>;\n");
        module.push_str("    .reg .pred %p<32>;\n");
        module.push_str("    .reg .f32 %f<8>;\n");
        module.push_str("    .reg .f64 %fd<8>;\n");
        module.push_str("    .reg .b32 %bits;\n");
        module.push_str("    .reg .b64 %base;\n    .reg .b64 %state;\n    ld.param.u64 %state, [registers];\n");
        module.push_str("    .reg .b64 %sp;\n");
        module.push_str("    .reg .b64 %addr;\n");
        module.push_str("    .reg .b32 %shift;\n");
        module.push_str("    .reg .b32 %word;\n");
        module.push_str("    .local .align 8 .b8 frame[256];\n");
        module.push_str("    .local .align 8 .b64 private_values[128];\n");
        module.push_str("    .reg .pred %private_valid<128>;\n");
        for slot in 0..128 {
            module.push_str(&format!(
                "    setp.ne.u32 %private_valid{slot}, 0, 0;\n"
            ));
        }
        module.push_str("    ld.param.u64 %base, [memory];\n");
        module.push_str("    cvta.local.u64 %sp, frame;\n");
        module.push_str("    add.s64 %sp, %sp, 256;\n");
        module.push_str(
            ::std::str::from_utf8(&instruction[..written])
                .expect("selected PTX is text"),
        );
        module.push_str("    ret;\n}\n\n");
    }
    assert!(lowered > 100, "the selection road lowered too few opcodes");

    let directory = ::std::env::temp_dir();
    let stem = format!("polytime-gpu-selected-{}", ::std::process::id());
    let source = directory.join(format!("{stem}.ptx"));
    let object = directory.join(format!("{stem}.cubin"));
    fs::write(&source, module).expect("the selected PTX fixture is written");
    fs::copy(&source, directory.join("gpu-selected-all.ptx"))
        .expect("retain selected PTX");
    fs::write(
        directory.join("gpu-selected-census.json"),
        format!("{{\"assembled_rows\":{lowered}}}\n"),
    )
    .expect("retain selected instruction count");
    // Relocatable compilation keeps these visible device functions even
    // without a launch entry; whole-program mode discards every one.
    let assembled = Command::new("ptxas")
        .arg("--gpu-name=sm_70")
        .arg("--compile-only")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .expect("ptxas starts");
    if assembled.status.success() {
        fs::copy(&object, directory.join("gpu-selected-all.cubin"))
            .expect("retain selected cubin");
    }
    fs::write(
        directory.join("gpu-selected-all.ptxas.log"),
        &assembled.stderr,
    )
    .expect("retain selected assembler diagnostics");
    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&object);

    assert!(
        assembled.status.success(),
        "ptxas refused a selected instruction: {}",
        String::from_utf8_lossy(&assembled.stderr)
    );
}

#[test]
fn forward_and_mutually_recursive_records_assemble() {
    if Command::new("ptxas").arg("--version").output().is_err() {
        return;
    }
    let mut object = vec![0; 1 << 20];
    let mut machine = NativeMachine::<8, 3>::new(
        &mut object,
        GpuMachineOptions {
            divergent_branches: true,
            frame_bytes: 256,
            module_prefix: "forward".into(),
            scope: "gpu".into(),
            target: "sm_70".into(),
            threads: 32,
        },
    )
    .unwrap();
    for (record, callee) in [(7, 42), (42, 7)] {
        machine.open(record).unwrap();
        machine
            .emit_Call(&carried::Call { record: callee })
            .unwrap();
        machine.emit_Ret(&carried::Ret {}).unwrap();
        machine.close().unwrap();
    }
    machine.emit_entry().unwrap();
    let directory = std::env::temp_dir();
    let source =
        directory.join(format!("gpu-forward-{}.ptx", std::process::id()));
    let object = source.with_extension("o");
    fs::write(&source, machine.emitted()).unwrap();
    let result = Command::new("ptxas")
        .args(["--gpu-name=sm_70", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let _ = fs::remove_file(source);
    let _ = fs::remove_file(object);
}
