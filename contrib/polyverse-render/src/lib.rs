//! A reusable PolyASM pipeline for native and browser wgpu texture views.

#![no_std]

pub use ::polytime::machine_shader::{FragmentShader, engine::Engine};
pub use ::wgpu;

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
    #[inline]
    pub async fn prepare(
        prepare: Prepare,
    ) -> Result<Self, ::polytime::machine_shader::engine::Error> {
        let pipeline = prepare
            .engine
            .render(::polytime::machine_shader::engine::Render {
                shader: &prepare.shader,
                format: prepare.format,
            })
            .await?;
        Ok(Self {
            engine: prepare.engine,
            pipeline,
        })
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
