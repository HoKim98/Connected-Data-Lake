//! A reusable PolyASM pipeline for native and browser wgpu texture views.

#![no_std]

extern crate alloc;

use ::alloc::{
    borrow::Cow,
    string::{String, ToString},
};

pub use ::wgpu;

/// A compiled fragment program: one WGSL module whose entry
/// `polyasm_vertex` covers the target with one full-screen triangle and
/// whose entry `polyasm_fragment` shades each pixel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FragmentShader {
    pub wgsl: String,
}

/// A device/queue already owned by a wgpu engine.
#[derive(Clone)]
pub struct Engine {
    pub device: ::wgpu::Device,
    pub queue: ::wgpu::Queue,
}

/// A failure of the pipeline the device builds.
#[derive(Debug)]
pub struct Error(pub String);

/// Device ownership and the color format of a compiled fragment program.
pub struct Prepare {
    pub engine: Engine,
    pub shader: FragmentShader,
    pub format: ::wgpu::TextureFormat,
}

/// One draw recorded into a caller-owned command encoder.
pub struct Draw<'a> {
    pub encoder: &'a mut ::wgpu::CommandEncoder,
    pub target: &'a ::wgpu::TextureView,
    pub clear: ::wgpu::Color,
}

/// A pipeline reused across frames without CPU readback or shader
/// recompilation.
pub struct Renderer {
    engine: Engine,
    pipeline: ::wgpu::RenderPipeline,
}

impl Renderer {
    /// Compiles a portable artifact using the application's device.
    pub async fn prepare(prepare: Prepare) -> Result<Self, Error> {
        let Prepare {
            engine,
            shader,
            format,
        } = prepare;
        let scope = engine
            .device
            .push_error_scope(::wgpu::ErrorFilter::Validation);
        let module = engine.device.create_shader_module(
            ::wgpu::ShaderModuleDescriptor {
                label: Some("PolyASM render"),
                source: ::wgpu::ShaderSource::Wgsl(Cow::Borrowed(&shader.wgsl)),
            },
        );
        let pipeline = engine.device.create_render_pipeline(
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
                        format,
                        blend: None,
                        write_mask: ::wgpu::ColorWrites::ALL,
                    })],
                }),
                multiview_mask: None,
                cache: None,
            },
        );
        if let Some(error) = scope.pop().await {
            return Err(Error(error.to_string()));
        }
        Ok(Self { engine, pipeline })
    }

    /// Records a full-screen triangle whose fragment entry is the guest
    /// program.
    #[inline]
    pub fn draw(&self, draw: Draw<'_>) {
        let mut pass =
            draw.encoder
                .begin_render_pass(&::wgpu::RenderPassDescriptor {
                    label: Some("Polyverse frame"),
                    color_attachments: &[Some(
                        ::wgpu::RenderPassColorAttachment {
                            view: draw.target,
                            depth_slice: None,
                            resolve_target: None,
                            ops: ::wgpu::Operations {
                                load: ::wgpu::LoadOp::Clear(draw.clear),
                                store: ::wgpu::StoreOp::Store,
                            },
                        },
                    )],
                    ..Default::default()
                });
        pass.set_pipeline(&self.pipeline);
        pass.draw(0..3, 0..1);
    }

    /// Gives the host access to its device and submission queue.
    #[inline]
    pub const fn engine(&self) -> &Engine {
        &self.engine
    }
}
