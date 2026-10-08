//! PTX module, record and launch framing. Opcode bodies live on the machine.
use crate::{
    consts::{
        ADDRESS, ANSWER, BASE, BODY, FRAME, MEMORY, NARROW, POINTER,
        PREDICATES, STATE_CELL_BYTES, WORD,
    },
    float,
    options::GpuMachineOptions,
    sink::Sink,
};
use polytime_core::Result;
use wasm_direct_core::{error::bail, primitive::BigPrimitive};

pub fn header(sink: &mut Sink<'_>, options: &GpuMachineOptions) -> Result<()> {
    sink.text(".version 8.0\n.target ")?;
    sink.text(&options.target)?;
    sink.text("\n.address_size 64\n\n")
}

/// Forward prototypes for exactly the records in the finalized image.
pub fn declarations(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
    records: &[crate::machine::Emitted],
) -> Result<()> {
    for record in records {
        sink.text(".visible .func (.param .b64 answer) ")?;
        name(sink, options, record.record)?;
        sink.text(" (.param .b64 memory, .param .b64 registers);\n")?;
    }
    sink.newline()
}

pub fn open(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
    record: u32,
    registers: u32,
) -> Result<()> {
    sink.text(".visible .func (.param .b64 ")?;
    sink.text(ANSWER)?;
    sink.text(") ")?;
    name(sink, options, record)?;
    sink.text(" (\n")?;
    sink.indent(BODY)?;
    sink.text(".param .b64 ")?;
    sink.text(MEMORY)?;
    sink.text(",\n    .param .b64 registers\n)\n{\n")?;
    sink.text(
        "    .reg .b64 %state;\n    ld.param.u64 %state, [registers];\n",
    )?;
    sink.indent(BODY)?;
    sink.text(".reg .b64 %r<")?;
    sink.decimal(u64::from(registers))?;
    sink.text(">;\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .pred %p<")?;
    sink.decimal(u64::from(PREDICATES))?;
    sink.text(">;\n")?;
    float::declare(sink, registers)?;
    for index in 0..registers {
        for (prefix, kind, offset) in
            [("%r", "u64", 0_u64), ("%f", "f32", 8), ("%fd", "f64", 16)]
        {
            sink.text("    ld.")?;
            sink.text(kind)?;
            sink.text(" ")?;
            sink.text(prefix)?;
            sink.decimal(u64::from(index))?;
            sink.text(", [%state+")?;
            sink.decimal(u64::from(index) * 24 + offset)?;
            sink.text("];\n")?;
        }
    }
    for declaration in [
        (".reg .b64 ", BASE),
        (".reg .b64 ", POINTER),
        (".reg .b64 ", ADDRESS),
        (".reg .b32 ", NARROW),
        (".reg .b32 ", WORD),
    ] {
        sink.indent(BODY)?;
        sink.text(declaration.0)?;
        sink.text(declaration.1)?;
        sink.text(";\n")?;
    }
    sink.text("    .local .align 8 .b64 private_values[128];\n")?;
    sink.text("    .reg .pred %private_valid<128>;\n")?;
    for slot in 0..128_u64 {
        sink.text("    setp.ne.u32 %private_valid")?;
        sink.decimal(slot)?;
        sink.text(", 0, 0;\n")?;
    }
    sink.indent(BODY)?;
    sink.text(".local .align 8 .b8 ")?;
    sink.text(FRAME)?;
    sink.text("[")?;
    sink.decimal(u64::from(options.frame_bytes))?;
    sink.text("];\n")?;
    sink.indent(BODY)?;
    sink.text("ld.param.u64 ")?;
    sink.text(BASE)?;
    sink.text(", [")?;
    sink.text(MEMORY)?;
    sink.text("];\n")?;
    sink.indent(BODY)?;
    sink.text("cvta.local.u64 ")?;
    sink.text(POINTER)?;
    sink.text(", ")?;
    sink.text(FRAME)?;
    sink.text(";\n")?;
    sink.indent(BODY)?;
    sink.text("add.s64 ")?;
    sink.text(POINTER)?;
    sink.text(", ")?;
    sink.text(POINTER)?;
    sink.text(", ")?;
    sink.decimal(u64::from(options.frame_bytes))?;
    sink.text(";\n")
}

pub fn close(sink: &mut Sink<'_>) -> Result<()> {
    sink.text("}\n\n")
}

pub fn landing(sink: &mut Sink<'_>, step: u32) -> Result<()> {
    sink.label(step)?;
    sink.text(":")?;
    sink.newline()
}

fn name(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
    record: u32,
) -> Result<()> {
    sink.text(&options.module_prefix)?;
    sink.text("_r")?;
    sink.decimal(u64::from(record))
}

pub fn entry(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
    records: &[crate::machine::Emitted],
    initial: &[u64],
) -> Result<()> {
    if records.is_empty() {
        bail!(InvalidInput, "no record is emitted")
    }
    sink.text(".visible .entry ")?;
    sink.text(&options.module_prefix)?;
    sink.text("_entry (\n")?;
    sink.indent(BODY)?;
    sink.text(".param .b64 memory,\n")?;
    sink.indent(BODY)?;
    sink.text(".param .u32 record,\n")?;
    sink.indent(BODY)?;
    sink.text(".param .b64 answer\n)\n")?;
    sink.indent(BODY)?;
    sink.text(".maxntid ")?;
    sink.decimal(u64::from(options.threads))?;
    sink.text(", 1, 1\n{\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .b64 %m;\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .b32 %which;\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .pred %q;\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .b64 %out;\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .b64 %got;\n")?;
    sink.indent(BODY)?;
    sink.text("ld.param.u64 %m, [memory];\n")?;
    sink.indent(BODY)?;
    sink.text("ld.param.u32 %which, [record];\n")?;
    sink.text("    setp.ge.u32 %q, %which, ")?;
    sink.decimal(u64::from_usize(records.len()))?;
    sink.text(";\n    @%q trap;\n")?;
    sink.indent(BODY)?;
    sink.text("ld.param.u64 %out, [answer];\n")?;
    sink.text("    .local .align 8 .b8 register_state[")?;
    sink.decimal(u64::from_usize(initial.len()) * STATE_CELL_BYTES)?;
    sink.text("];\n    .reg .b64 %state;\n    cvta.local.u64 %state, register_state;\n")?;
    for (index, value) in (0_u64..).zip(initial) {
        sink.text("    st.u64 [%state+")?;
        sink.decimal(index * STATE_CELL_BYTES)?;
        sink.text("], ")?;
        sink.decimal(*value)?;
        sink.text(";\n")?;
        for offset in [8, 16] {
            sink.text("    st.u64 [%state+")?;
            sink.decimal(index * STATE_CELL_BYTES + offset)?;
            sink.text("], 0;\n")?;
        }
    }
    for (ordinal, emitted) in (0_u64..).zip(records) {
        sink.indent(BODY)?;
        sink.text("setp.ne.u32 %q, %which, ")?;
        sink.decimal(ordinal)?;
        sink.text(";")?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("@%q bra $E")?;
        sink.decimal(ordinal)?;
        sink.text(";")?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("{ .param .b64 %answer; .param .b64 %given; .param .b64 %registers;")?;
        sink.newline()?;
        sink.indent(BODY + 1)?;
        sink.text("st.param.b64 [%given], %m;\n        st.param.b64 [%registers], %state;")?;
        sink.newline()?;
        sink.indent(BODY + 1)?;
        sink.text("call.uni (%answer), ")?;
        name(sink, options, emitted.record)?;
        sink.text(", (%given, %registers);")?;
        sink.newline()?;
        sink.indent(BODY + 1)?;
        sink.text("ld.param.b64 %got, [%answer];")?;
        sink.newline()?;
        sink.indent(BODY + 1)?;
        sink.text("st.global.u64 [%out], %got;")?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("}")?;
        sink.newline()?;
        sink.text("$E")?;
        sink.decimal(ordinal)?;
        sink.text(":")?;
        sink.newline()?;
    }
    sink.indent(BODY)?;
    sink.text("ret;\n}\n")
}
