//! The WGSL architecture exposes only its emitter and machine.

use ::alloc::{collections::BTreeSet, string::String, vec::Vec};
use ::core::fmt::Write;
use ::polyasm_format::{
    ir::Program,
    register::{Register, RegisterSet},
    syscall::PointerWidth,
};
use ::polytime_core::{
    Result,
    capability::{Arch, Capabilities, Ground, Instructions},
    environment::{Calling, Environment},
    machine::{Bounding, Machine},
};
use ::wasm_direct_core::error::{Error, ErrorKind};

use crate::artifact::{
    Compute, ComputeShader, Fragment, FragmentColor, FragmentShader,
    LinearMemory,
};

mod emitter;

/// The emitter is the machine's WGSL emission implementation.
pub type ShaderEmitter = ShaderMachine;

/// A typed PolyASM record compiler for portable WGSL.
///
/// Records are ordinary WGSL functions. There is no bytecode dispatch loop
/// inside a shader. General control flow and unsupported scalar widths
/// are refused at emission until their target semantics are implemented.
pub struct ShaderMachine {
    body: String,
    floating: [u64; 32],
    floating_used: RegisterSet,
    integer: [u64; 32],
    integer_used: RegisterSet,
    linear: Vec<u8>,
    opened: Option<u32>,
    records: Vec<u32>,
    slots: BTreeSet<::polyasm_format::spill::Slot>,
    source: String,
}

impl Default for ShaderMachine {
    fn default() -> Self {
        Self {
            body: String::new(),
            floating: [0; 32],
            floating_used: RegisterSet::EMPTY,
            integer: [0; 32],
            integer_used: RegisterSet::EMPTY,
            linear: Vec::new(),
            opened: None,
            records: Vec::new(),
            slots: BTreeSet::new(),
            source: String::new(),
        }
    }
}

impl ShaderMachine {
    /// Sets the exact private memory extent and its initialized prefix.
    pub fn memory(&mut self, memory: LinearMemory<'_>) -> Result<()> {
        let bytes = usize::try_from(memory.bytes)
            .map_err(|_| Error::from_kind(ErrorKind::InvalidInput))?;
        if memory.initial.len() > bytes {
            return Err(Error::from_kind(ErrorKind::InvalidInput));
        }
        let mut linear = Vec::new();
        linear
            .try_reserve_exact(bytes)
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        linear.resize(bytes, 0);
        linear[..memory.initial.len()].copy_from_slice(memory.initial);
        self.linear = linear;
        Ok(())
    }

    /// Wraps previously emitted records in a storage-buffer compute entry.
    pub fn compute(&self, compute: Compute) -> Result<ComputeShader> {
        if self.opened.is_some()
            || !self.records.contains(&compute.record)
            || compute.workgroup_size.get() > 256
        {
            return Err(Error::from_kind(ErrorKind::InvalidInput));
        }
        let mut source = self.declarations()?;
        source.push_str("struct Invocation { integer: array<Integer, 32>, floating: array<f32, 32>, status: u32, }\n@group(0) @binding(0) var<storage, read_write> invocations: array<Invocation>;\n");
        source.push_str(&self.source);
        writeln!(source,
            "@compute @workgroup_size({})\nfn polyasm_compute(@builtin(global_invocation_id) lane: vec3<u32>) {{\nif lane.x >= arrayLength(&invocations) {{ return; }}",
            compute.workgroup_size.get()).map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        for register in Register::EVERY {
            let index = register.number();
            if self.integer_used.contains(register) {
                writeln!(
                    source,
                    "x{index} = invocations[lane.x].integer[{index}].lower;\nx{index}_upper = invocations[lane.x].integer[{index}].upper;"
                )
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            }
            if self.floating_used.contains(register) {
                writeln!(
                    source,
                    "f{index} = invocations[lane.x].floating[{index}];"
                )
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            }
        }
        writeln!(source, "record_{}();\ninvocations[lane.x].status = execution_status;\nif execution_status != 0u {{ return; }}", compute.record)
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        for register in Register::EVERY {
            let index = register.number();
            if self.integer_used.contains(register) {
                writeln!(
                    source,
                    "invocations[lane.x].integer[{index}] = Integer(x{index}, x{index}_upper);"
                )
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            }
            if self.floating_used.contains(register) {
                writeln!(
                    source,
                    "invocations[lane.x].floating[{index}] = f{index};"
                )
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            }
        }
        source.push_str("}\n");
        Ok(ComputeShader {
            wgsl: source,
            workgroup_size: compute.workgroup_size,
        })
    }

    /// Wraps previously emitted records in a full-screen fragment entry.
    pub fn fragment(&self, fragment: Fragment) -> Result<FragmentShader> {
        if self.opened.is_some() || !self.records.contains(&fragment.record) {
            return Err(Error::from_kind(ErrorKind::InvalidInput));
        }
        if let FragmentColor::Rgba(returned) = fragment.color {
            if returned.horizontal == returned.vertical
                || returned.offset.checked_add(16).is_none_or(|end| {
                    usize::try_from(end)
                        .map_or(true, |end| end > self.linear.len())
                })
            {
                return Err(Error::from_kind(ErrorKind::InvalidInput));
            }
        }
        let mut source = self.declarations()?;
        // These ABI registers exist even when a record does not read them.
        let mut integer_abi =
            RegisterSet::EMPTY.with(Register::R0).with(Register::R1);
        let mut floating_abi =
            RegisterSet::EMPTY.with(Register::R0).with(Register::R1);
        if let FragmentColor::Rgba(returned) = fragment.color {
            integer_abi = integer_abi.with(returned.address);
            floating_abi = floating_abi
                .with(returned.horizontal)
                .with(returned.vertical);
        }
        for register in Register::EVERY {
            if integer_abi.contains(register)
                && !self.integer_used.contains(register)
            {
                writeln!(source, "var<private> x{index}: u32;\nvar<private> x{index}_upper: u32;", index = register.number())
                    .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            }
            if floating_abi.contains(register)
                && !self.floating_used.contains(register)
            {
                writeln!(source, "var<private> f{}: f32;", register.number())
                    .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            }
        }
        source.push_str(&self.source);
        source.push_str("struct Vertex { @builtin(position) position: vec4<f32>, @location(0) coordinate: vec2<f32>, }\n@vertex fn polyasm_vertex(@builtin(vertex_index) vertex: u32) -> Vertex {\nlet corner = vec2<f32>(f32((vertex << 1u) & 2u), f32(vertex & 2u));\nvar result: Vertex;\nresult.position = vec4<f32>(corner * 2.0 - vec2<f32>(1.0), 0.0, 1.0);\nresult.coordinate = vec2<f32>(corner.x, 1.0 - corner.y);\nreturn result;\n}\n@fragment fn polyasm_fragment(input: Vertex) -> @location(0) vec4<f32> {\nx0 = u32(input.position.x);\nx1 = u32(input.position.y);\nf0 = input.coordinate.x;\nf1 = input.coordinate.y;\n");
        let color = match fragment.color {
            FragmentColor::Luminance => {
                String::from("vec4<f32>(f0, f0, f0, 1.0)")
            }
            FragmentColor::Rgba(returned) => {
                writeln!(source,
                    "x{} = {}u;\nf{} = input.coordinate.x;\nf{} = input.coordinate.y;",
                    returned.address.number(), returned.offset,
                    returned.horizontal.number(), returned.vertical.number())
                    .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
                let mut color = String::from("vec4<f32>(");
                for channel in 0..4 {
                    if channel != 0 {
                        color.push_str(", ");
                    }
                    let offset = returned.offset + channel * 4;
                    write!(color,
                        "bitcast<f32>(((memory[{}u][{}u] >> {}u) & 255u) | (((memory[{}u][{}u] >> {}u) & 255u) << 8u) | (((memory[{}u][{}u] >> {}u) & 255u) << 16u) | (((memory[{}u][{}u] >> {}u) & 255u) << 24u))",
                        offset / 16, (offset / 4) % 4, (offset % 4) * 8,
                        (offset + 1) / 16, ((offset + 1) / 4) % 4, ((offset + 1) % 4) * 8,
                        (offset + 2) / 16, ((offset + 2) / 4) % 4, ((offset + 2) % 4) * 8,
                        (offset + 3) / 16, ((offset + 3) / 4) % 4, ((offset + 3) % 4) * 8)
                        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
                }
                color.push(')');
                color
            }
        };
        writeln!(
            source,
            "record_{}();\nif execution_status != 0u {{ discard; }}\nreturn {color};\n}}",
            fragment.record
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        Ok(FragmentShader { wgsl: source })
    }

    fn declarations(&self) -> Result<String> {
        let mut source =
            String::from("struct Integer { lower: u32, upper: u32, }\n");
        let cells = self.linear.len().div_ceil(16).max(1);
        writeln!(
            source,
            "const memory_bytes: u32 = {}u;\nvar<private> execution_status: u32;",
            self.linear.len()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        write!(source, "var<private> memory: array<vec4<u32>, {cells}>")
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        if self.linear.iter().any(|byte| *byte != 0) {
            write!(source, " = array<vec4<u32>, {cells}>(")
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            for bytes in self.linear.chunks(16) {
                let mut encoded = [0; 16];
                encoded[..bytes.len()].copy_from_slice(bytes);
                source.push_str("vec4<u32>(");
                for word in encoded.as_chunks::<4>().0 {
                    write!(source, "{}u,", u32::from_le_bytes(*word)).map_err(
                        |_| Error::from_kind(ErrorKind::OutOfMemory),
                    )?;
                }
                source.push_str("),");
            }
            source.push(')');
        }
        source.push_str(";\n");
        for register in Register::EVERY {
            let index = register.number();
            if self.integer_used.contains(register) {
                writeln!(source, "var<private> x{index}: u32;\nvar<private> x{index}_upper: u32;")
                    .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            }
            if self.floating_used.contains(register) {
                writeln!(source, "var<private> f{index}: f32;")
                    .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            }
        }
        Ok(source)
    }
}

impl Environment for ShaderMachine {
    #[inline]
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            arch: Arch::Spirv,
            ground: Ground::Virtual,
            pointer_width: PointerWidth::Bits32,
            word_bytes: 4,
            instructions: Instructions::FLOATING
                .union(Instructions::FOLD_IMMEDIATE),
            inline_copy_bytes: None,
            ..Capabilities::GPU
        }
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.integer
    }

    #[inline]
    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floating)
    }

    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }
}

impl<P: Program + ?Sized> Machine<P> for ShaderMachine {
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        usize::try_from(bounding.program.length(bounding.record))
            .unwrap_or(usize::MAX)
    }
}
