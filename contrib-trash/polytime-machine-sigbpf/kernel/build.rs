// SPDX-License-Identifier: GPL-2.0-or-later
//! Build a Rust sigBPF module against prepared kernel headers and Rust rmeta.
//! Usage: build COMPONENT HEADERS RUSTC BASE_BTF OUTPUT_DIRECTORY

use std::{
    env, fs,
    io::{self, Write},
    process::{Command, Stdio},
};

fn run(command: &mut Command) -> io::Result<String> {
    let output = command.output()?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        return Err(io::Error::other(text));
    }
    Ok(text)
}

fn main() -> io::Result<()> {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    if arguments.len() != 5 {
        return Err(io::Error::other(
            "expected COMPONENT HEADERS RUSTC BASE_BTF OUTPUT_DIRECTORY",
        ));
    }
    let component = fs::canonicalize(&arguments[0])?;
    let headers = fs::canonicalize(&arguments[1])?;
    let compiler = fs::canonicalize(&arguments[2])?;
    let base = fs::canonicalize(&arguments[3])?;
    // A fresh output directory owns all intermediate products of this build.
    fs::create_dir(&arguments[4])?;
    let output = fs::canonicalize(&arguments[4])?;
    fs::create_dir(output.join("kernel"))?;
    fs::create_dir(output.join("src"))?;
    fs::create_dir(output.join("plugin"))?;
    fs::create_dir(output.join("plugin/src"))?;
    fs::create_dir(output.join("plugin/src/engine"))?;
    fs::create_dir(output.join("plugin/kernel"))?;
    for name in [
        "memory.rs",
        "abi.rs",
        "btf.rs",
        "Makefile",
    ] {
        fs::copy(
            component.join("kernel").join(name),
            output.join("kernel").join(name),
        )?;
    }
    let source = fs::read_to_string(component.join("kernel/sigbpf.rs"))?;
    fs::write(
        output.join("kernel/sigbpf.rs"),
        source.replace(
            "../../polytime-plugin-signal/kernel/admission.rs",
            "../plugin/kernel/admission.rs",
        ),
    )?;
    fs::copy(component.join("src/types.rs"), output.join("src/types.rs"))?;
    let plugin = component
        .parent()
        .ok_or_else(|| io::Error::other("component parent"))?
        .join("polytime-plugin-signal");
    for name in [
        "kernel/admission.rs",
        "kernel/circuit.rs",
        "kernel/memo.rs",
        "src/engine.rs",
        "src/engine/boolean.rs",
        "src/engine/bpf.rs",
        "src/engine/judgment.rs",
        "src/engine/owned.rs",
    ] {
        fs::copy(
            plugin.join(name),
            output.join("plugin").join(name),
        )?;
    }
    let make = |target: &str| {
        let mut command = Command::new("make");
        command
            .arg("-C")
            .arg(&headers)
            .arg(format!("M={}", output.join("kernel").display()))
            .arg(format!("RUSTC={}", compiler.display()))
            .arg(target)
            .arg("-j4")
            .env("RUSTC_BOOTSTRAP", "1");
        for name in ["LLVM", "PAHOLE", "BINDGEN"] {
            if let Some(value) = env::var_os(name) {
                let mut option = std::ffi::OsString::from(format!("{name}="));
                option.push(value);
                command.arg(option);
            }
        }
        if !headers.join("Module.symvers").is_file()
            && headers.join("vmlinux.symvers").is_file()
        {
            command.arg(format!(
                "KBUILD_EXTRA_SYMBOLS={}",
                headers.join("vmlinux.symvers").display()
            ));
        }
        command
    };
    let mut log = run(&mut make("sigbpf.o"))?;
    // External Rust modules use Kbuild's compiler rule. Feed the exported Rust
    // signatures through the same DWARF symbol processor used by this kernel.
    let mut symbols =
        Command::new(headers.join("scripts/gendwarfksyms/gendwarfksyms"))
            .arg(output.join("kernel/sigbpf.o"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
    symbols
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("symbol input"))?
        .write_all(b"sigbpf_step\nsigbpf_channel_step\n")?;
    let symbols = symbols.wait_with_output()?;
    if !symbols.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&symbols.stderr)));
    }
    let declarations = String::from_utf8_lossy(&symbols.stdout);
    for name in ["sigbpf_step", "sigbpf_channel_step"] {
        if !declarations.lines().any(|line| {
            line.starts_with(&format!("#SYMVER {name} 0x"))
                && !line.ends_with("0x00000000")
        }) {
            return Err(io::Error::other(format!(
                "missing symbol metadata: {name}"
            )));
        }
    }
    fs::OpenOptions::new()
        .append(true)
        .open(output.join("kernel/.sigbpf.o.cmd"))?
        .write_all(&symbols.stdout)?;
    log.push_str(&run(&mut make("modules"))?);
    if log.contains("version generation failed") {
        return Err(io::Error::other(log));
    }
    let metadata = output.join("btf");
    log.push_str(&run(Command::new(&compiler)
        .arg("--edition=2021")
        .arg(component.join("kernel/btf.rs"))
        .arg("-o")
        .arg(&metadata))?);
    let btf = output.join("sigbpf.btf");
    log.push_str(&run(Command::new(metadata).arg(&base).arg(&btf))?);
    let module = output.join("kernel/sigbpf.ko");
    log.push_str(&run(Command::new("llvm-objcopy")
        .arg("--remove-section=.BTF")
        .arg("--remove-section=.BTF.base")
        .arg(format!("--add-section=.BTF={}", btf.display()))
        .arg(&module))?);
    fs::write(output.join("build.log"), log)?;
    // Symbol CRCs and the module remain beside the ordinary Kbuild output.
    println!("{}", module.display());
    Ok(())
}
