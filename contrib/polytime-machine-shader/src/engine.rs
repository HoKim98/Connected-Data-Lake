//! Native and browser execution through the application's wgpu device.
//!
//! Pipeline compilation is asynchronous and surfaces pipeline errors.
//! Encoding takes the caller's encoder, so an application keeps simulation
//! state on the GPU and combines multiple kernels and render passes in one
//! submission. Readback is optional and callback based, compatible with browser
//! event loops.

use crate::artifact::{
    ComputeShader, ExecutionStatus, FragmentShader, Invocation,
};
use ::alloc::{
    borrow::Cow,
    string::{String, ToString},
    vec::Vec,
};
use ::wasm_direct_core::primitive::ShortPrimitive;

/// A device/queue already owned by a wgpu engine.
#[derive(Clone)]
pub struct Engine {
    pub device: ::wgpu::Device,
    pub queue: ::wgpu::Queue,
}

/// A failure crossing the asynchronous driver boundary.
#[derive(Debug)]
pub enum Error {
    Adapter(String),
    Device(String),
    Extent,
    Mapping(String),
    Pipeline(String),
}

/// Adapter selection for a standalone native or browser engine.
#[derive(Copy, Clone, Debug, Default)]
pub struct Request {
    pub fallback_adapter: bool,
}

/// A reusable compiled compute kernel.
pub struct Kernel {
    pipeline: ::wgpu::ComputePipeline,
    workgroup_size: u32,
}

/// One independent partition of invocation state.
///
/// A browser or a server running the same artifact uploads a partition.
/// Scheduling and network transport remain the application's task.
pub struct Partition {
    pub buffer: ::wgpu::Buffer,
    pub invocations: u32,
}

/// The host data an upload initializes.
pub struct Upload<'a> {
    pub invocations: &'a [Invocation],
}

/// A kernel dispatch recorded into the engine's existing command stream.
pub struct Dispatch<'a> {
    pub encoder: &'a mut ::wgpu::CommandEncoder,
    pub kernel: &'a Kernel,
    pub partition: &'a Partition,
}

/// The color target and PolyASM fragment program of one rendering pipeline.
pub struct Render<'a> {
    pub shader: &'a FragmentShader,
    pub format: ::wgpu::TextureFormat,
}

/// An optional asynchronous readback after queued dispatches complete.
///
/// Native event loops must poll `Engine::device`; browsers drive mapping
/// callbacks themselves. The callback receives endian-decoded registers.
pub struct Download<'a, Completed> {
    pub partition: &'a Partition,
    pub completed: Completed,
}

impl Engine {
    /// Requests a normal WebGPU device with no vendor-specific shader features.
    pub async fn request(request: Request) -> Result<Self, Error> {
        let instance = ::wgpu::Instance::default();
        let adapter = instance
            .request_adapter(&::wgpu::RequestAdapterOptions {
                force_fallback_adapter: request.fallback_adapter,
                ..Default::default()
            })
            .await
            .map_err(|error| Error::Adapter(error.to_string()))?;
        let (device, queue) = adapter
            .request_device(&::wgpu::DeviceDescriptor {
                label: Some("PolyASM shader engine"),
                ..Default::default()
            })
            .await
            .map_err(|error| Error::Device(error.to_string()))?;
        Ok(Self { device, queue })
    }

    /// Compiles an AOT WGSL artifact or an artifact just emitted from PolyASM.
    pub async fn kernel(
        &self,
        shader: &ComputeShader,
    ) -> Result<Kernel, Error> {
        let parsed = ::naga::front::wgsl::parse_str(&shader.wgsl)
            .map_err(|error| Error::Pipeline(error.to_string()))?;
        let entry = parsed
            .entry_points
            .iter()
            .find(|entry| {
                entry.name == "polyasm_compute"
                    && entry.stage == ::naga::ShaderStage::Compute
            })
            .ok_or_else(|| {
                Error::Pipeline("the compute entry is absent".into())
            })?;
        if entry.workgroup_size != [shader.workgroup_size.get(), 1, 1]
            || entry.workgroup_size_overrides.is_some()
        {
            return Err(Error::Pipeline(
                "the WGSL workgroup must match the artifact's fixed width"
                    .into(),
            ));
        }
        if !invocation_layout(&parsed) {
            return Err(Error::Pipeline(
                "binding 0 must contain integer[32], floating[32], and status in each invocation"
                    .into(),
            ));
        }
        let scope = self
            .device
            .push_error_scope(::wgpu::ErrorFilter::Validation);
        let module =
            self.device
                .create_shader_module(::wgpu::ShaderModuleDescriptor {
                    label: Some("PolyASM compute"),
                    source: ::wgpu::ShaderSource::Wgsl(Cow::Borrowed(
                        &shader.wgsl,
                    )),
                });
        let pipeline = self.device.create_compute_pipeline(
            &::wgpu::ComputePipelineDescriptor {
                label: Some("PolyASM compute"),
                layout: None,
                module: &module,
                entry_point: Some("polyasm_compute"),
                compilation_options: Default::default(),
                cache: None,
            },
        );
        if let Some(error) = scope.pop().await {
            return Err(Error::Pipeline(error.to_string()));
        }
        Ok(Kernel {
            pipeline,
            workgroup_size: shader.workgroup_size.get(),
        })
    }

    /// Creates a triangle pipeline that shades directly into a wgpu target.
    pub async fn render(
        &self,
        render: Render<'_>,
    ) -> Result<::wgpu::RenderPipeline, Error> {
        let scope = self
            .device
            .push_error_scope(::wgpu::ErrorFilter::Validation);
        let module =
            self.device
                .create_shader_module(::wgpu::ShaderModuleDescriptor {
                    label: Some("PolyASM render"),
                    source: ::wgpu::ShaderSource::Wgsl(Cow::Borrowed(
                        &render.shader.wgsl,
                    )),
                });
        let pipeline = self.device.create_render_pipeline(
            &::wgpu::RenderPipelineDescriptor {
                label: Some("PolyASM render"),
                layout: None,
                vertex: ::wgpu::VertexState {
                    module: &module,
                    entry_point: Some("polyasm_vertex"),
                    compilation_options: Default::default(),
                    buffers: &[],
                },
                primitive: Default::default(),
                depth_stencil: None,
                multisample: Default::default(),
                fragment: Some(::wgpu::FragmentState {
                    module: &module,
                    entry_point: Some("polyasm_fragment"),
                    compilation_options: Default::default(),
                    targets: &[Some(::wgpu::ColorTargetState {
                        format: render.format,
                        blend: None,
                        write_mask: ::wgpu::ColorWrites::ALL,
                    })],
                }),
                multiview_mask: None,
                cache: None,
            },
        );
        if let Some(error) = scope.pop().await {
            return Err(Error::Pipeline(error.to_string()));
        }
        Ok(pipeline)
    }

    /// Uploads one independent partition with explicit little-endian encoding.
    pub fn upload(&self, upload: Upload<'_>) -> Result<Partition, Error> {
        let invocations = u32::try_from(upload.invocations.len())
            .map_err(|_| Error::Extent)?;
        let length = upload
            .invocations
            .len()
            .checked_mul(Invocation::BYTES)
            .ok_or(Error::Extent)?;
        let maximum = self
            .device
            .limits()
            .max_storage_buffer_binding_size
            .min(self.device.limits().max_buffer_size);
        let length_u64 = u64::try_from(length).map_err(|_| Error::Extent)?;
        if invocations == 0 || length_u64 > maximum {
            return Err(Error::Extent);
        }
        let mut bytes = Vec::with_capacity(length);
        for invocation in upload.invocations {
            for register in crate::artifact::Register::EVERY {
                bytes.extend_from_slice(
                    &invocation.integer[register].to_le_bytes(),
                );
            }
            for register in crate::artifact::Register::EVERY {
                bytes.extend_from_slice(
                    &invocation.floating[register].to_bits().to_le_bytes(),
                );
            }
            bytes
                .extend_from_slice(&u32::from(invocation.status).to_le_bytes());
        }
        use ::wgpu::util::DeviceExt;
        let buffer = self.device.create_buffer_init(
            &::wgpu::util::BufferInitDescriptor {
                label: Some("PolyASM invocation partition"),
                contents: &bytes,
                usage: ::wgpu::BufferUsages::STORAGE
                    | ::wgpu::BufferUsages::COPY_SRC
                    | ::wgpu::BufferUsages::COPY_DST,
            },
        );
        Ok(Partition {
            buffer,
            invocations,
        })
    }

    /// Schedules readback without blocking a native or browser event loop.
    pub fn download<Completed>(&self, download: Download<'_, Completed>)
    where
        Completed: FnOnce(Result<Vec<Invocation>, Error>) + Send + 'static,
    {
        ::wgpu::util::DownloadBuffer::read_buffer(
            &self.device,
            &self.queue,
            &download.partition.buffer.slice(..),
            move |mapping| {
                let result = mapping
                    .map_err(|error| Error::Mapping(error.to_string()))
                    .and_then(|bytes| {
                        let (records, remainder) =
                            bytes.as_chunks::<{ Invocation::BYTES }>();
                        if !remainder.is_empty() {
                            return Err(Error::Extent);
                        }
                        let mut invocations =
                            Vec::with_capacity(bytes.len() / Invocation::BYTES);
                        for record in records {
                            let mut invocation = Invocation::default();
                            let (integer, integer_remainder) =
                                record[..256].as_chunks::<8>();
                            let (floating, floating_remainder) =
                                record[256..384].as_chunks::<4>();
                            if !integer_remainder.is_empty()
                                || !floating_remainder.is_empty()
                            {
                                return Err(Error::Extent);
                            }
                            for (register, encoded) in
                                crate::artifact::Register::EVERY
                                    .into_iter()
                                    .zip(integer)
                            {
                                invocation.integer[register] =
                                    u64::from_le_bytes(*encoded);
                            }
                            for (register, encoded) in
                                crate::artifact::Register::EVERY
                                    .into_iter()
                                    .zip(floating)
                            {
                                invocation.floating[register] = f32::from_bits(
                                    u32::from_le_bytes(*encoded),
                                );
                            }
                            invocation.status = match u32::from_le_bytes(
                                record[384..388]
                                    .try_into()
                                    .map_err(|_| Error::Extent)?,
                            ) {
                                0 => ExecutionStatus::Returned,
                                1 => ExecutionStatus::MemoryOutOfBounds,
                                2 => ExecutionStatus::UndefinedPrivateSlot,
                                _ => return Err(Error::Extent),
                            };
                            invocations.push(invocation);
                        }
                        Ok(invocations)
                    });
                (download.completed)(result);
            },
        );
    }

    /// Records a dispatch without allocating an output buffer or reading it
    /// back.
    pub fn dispatch(&self, dispatch: Dispatch<'_>) -> Result<(), Error> {
        let workgroups = dispatch
            .partition
            .invocations
            .div_ceil(dispatch.kernel.workgroup_size);
        let invocation_bytes =
            u64::try_from(Invocation::BYTES).map_err(|_| Error::Extent)?;
        let expected_bytes = u64::from(dispatch.partition.invocations)
            .checked_mul(invocation_bytes)
            .ok_or(Error::Extent)?;
        if dispatch.partition.buffer.size() != expected_bytes
            || !dispatch
                .partition
                .buffer
                .usage()
                .contains(::wgpu::BufferUsages::STORAGE)
            || workgroups == 0
            || workgroups
                > self.device.limits().max_compute_workgroups_per_dimension
        {
            return Err(Error::Extent);
        }
        let bindings =
            self.device.create_bind_group(&::wgpu::BindGroupDescriptor {
                label: Some("PolyASM invocation partition"),
                layout: &dispatch.kernel.pipeline.get_bind_group_layout(0),
                entries: &[::wgpu::BindGroupEntry {
                    binding: 0,
                    resource: dispatch.partition.buffer.as_entire_binding(),
                }],
            });
        let mut pass = dispatch.encoder.begin_compute_pass(
            &::wgpu::ComputePassDescriptor {
                label: Some("PolyASM compute"),
                timestamp_writes: None,
            },
        );
        pass.set_pipeline(&dispatch.kernel.pipeline);
        pass.set_bind_group(0, &bindings, &[]);
        pass.dispatch_workgroups(workgroups, 1, 1);
        Ok(())
    }
}

/// Checks the transport representation before accepting independently saved
/// WGSL. A compatible buffer ABI takes more than equal workgroup sizes.
fn invocation_layout(module: &::naga::Module) -> bool {
    use ::naga::{
        AddressSpace, ArraySize, Scalar, ScalarKind, StorageAccess, TypeInner,
    };
    let Some((_, variable)) =
        module.global_variables.iter().find(|(_, variable)| {
            variable.binding.as_ref().is_some_and(|binding| {
                binding.group == 0 && binding.binding == 0
            })
        })
    else {
        return false;
    };
    if variable.space
        != (AddressSpace::Storage {
            access: StorageAccess::LOAD | StorageAccess::STORE,
        })
    {
        return false;
    }
    let TypeInner::Array {
        base,
        size: ArraySize::Dynamic,
        stride,
    } = &module.types[variable.ty].inner
    else {
        return false;
    };
    if stride.to_usize() != Invocation::BYTES {
        return false;
    }
    let TypeInner::Struct { members, span } = &module.types[*base].inner else {
        return false;
    };
    let [integer, floating, status] = members.as_slice() else {
        return false;
    };
    if span.to_usize() != Invocation::BYTES
        || integer.offset != 0
        || floating.offset != 256
        || status.offset != 384
    {
        return false;
    }
    let TypeInner::Array {
        base: integer_type,
        size: ArraySize::Constant(integer_count),
        stride: 8,
    } = &module.types[integer.ty].inner
    else {
        return false;
    };
    let TypeInner::Array {
        base: floating_type,
        size: ArraySize::Constant(floating_count),
        stride: 4,
    } = &module.types[floating.ty].inner
    else {
        return false;
    };
    let TypeInner::Struct {
        members: words,
        span: 8,
    } = &module.types[*integer_type].inner
    else {
        return false;
    };
    let [lower, upper] = words.as_slice() else {
        return false;
    };
    integer_count.get() == 32
        && floating_count.get() == 32
        && lower.offset == 0
        && upper.offset == 4
        && module.types[lower.ty].inner
            == TypeInner::Scalar(Scalar {
                kind: ScalarKind::Uint,
                width: 4,
            })
        && module.types[upper.ty].inner
            == TypeInner::Scalar(Scalar {
                kind: ScalarKind::Uint,
                width: 4,
            })
        && module.types[*floating_type].inner
            == TypeInner::Scalar(Scalar {
                kind: ScalarKind::Float,
                width: 4,
            })
        && module.types[status.ty].inner
            == TypeInner::Scalar(Scalar {
                kind: ScalarKind::Uint,
                width: 4,
            })
}
