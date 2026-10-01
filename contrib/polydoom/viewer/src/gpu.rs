//! The GPU stage: 8-bit indices in an R8Uint texture, the palette in a
//! 256x1 RGBA texture, and a WGSL fragment shader that performs the lookup.

use std::sync::mpsc;

use crate::frame::{self, Frame};

pub const SHADER: &str = r#"
@group(0) @binding(0) var screen: texture_2d<u32>;
@group(0) @binding(1) var palette: texture_2d<f32>;

struct Varying {
    @builtin(position) position: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vertex_main(@builtin(vertex_index) index: u32) -> Varying {
    let x = f32((index << 1u) & 2u);
    let y = f32(index & 2u);
    var out: Varying;
    out.position = vec4<f32>(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
    out.uv = vec2<f32>(x, y);
    return out;
}

@fragment
fn fragment_main(fragment: Varying) -> @location(0) vec4<f32> {
    let size = vec2<f32>(textureDimensions(screen));
    let texel = vec2<u32>(clamp(fragment.uv * size, vec2<f32>(0.0), size - vec2<f32>(1.0)));
    let index = textureLoad(screen, texel, 0).r;
    let color = textureLoad(palette, vec2<u32>(index, 0u), 0);
    return vec4<f32>(color.rgb, 1.0);
}
"#;

/// Opens an adapter and device. `surface` selects a presentation-compatible
/// adapter; `fallback` selects the CPU adapter (lavapipe).
pub async fn open(
    instance: &wgpu::Instance,
    surface: Option<&wgpu::Surface<'_>>,
    fallback: bool,
) -> Result<(wgpu::Adapter, wgpu::Device, wgpu::Queue), String> {
    let adapter = instance
        .request_adapter(&wgpu::RequestAdapterOptions {
            compatible_surface: surface,
            force_fallback_adapter: fallback,
            ..Default::default()
        })
        .await
        .map_err(|error| format!("adapter: {error}"))?;
    let (device, queue) = adapter
        .request_device(&wgpu::DeviceDescriptor {
            label: Some("polydoom viewer"),
            ..Default::default()
        })
        .await
        .map_err(|error| format!("device: {error}"))?;
    Ok((adapter, device, queue))
}

pub fn describe(adapter: &wgpu::Adapter) -> String {
    let info = adapter.get_info();
    format!(
        "{} ({:?}, {:?}, driver {})",
        info.name, info.device_type, info.backend, info.driver_info
    )
}

fn extent(width: u32, height: u32) -> wgpu::Extent3d {
    wgpu::Extent3d {
        width,
        height,
        depth_or_array_layers: 1,
    }
}

/// A letterboxed viewport rectangle in target pixels.
#[derive(Clone, Copy, Debug)]
pub struct Viewport {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl Viewport {
    /// The largest centered rectangle of `aspect` (width / height) inside the
    /// target.
    pub fn fit(target_width: u32, target_height: u32, aspect: f32) -> Self {
        let (tw, th) =
            (target_width.max(1) as f32, target_height.max(1) as f32);
        let (width, height) = if tw / th > aspect {
            (th * aspect, th)
        } else {
            (tw, tw / aspect)
        };
        Self {
            x: ((tw - width) / 2.0).floor(),
            y: ((th - height) / 2.0).floor(),
            width: width.floor().max(1.0),
            height: height.floor().max(1.0),
        }
    }
}

pub struct Gpu {
    pub device: wgpu::Device,
    pub queue: wgpu::Queue,
    pipeline: wgpu::RenderPipeline,
    bind_group: wgpu::BindGroup,
    screen: wgpu::Texture,
    palette: wgpu::Texture,
}

impl Gpu {
    pub fn new(
        device: wgpu::Device,
        queue: wgpu::Queue,
        format: wgpu::TextureFormat,
    ) -> Self {
        let screen = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("polydoom indices"),
            size: extent(frame::WIDTH, frame::HEIGHT),
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::R8Uint,
            usage: wgpu::TextureUsages::TEXTURE_BINDING
                | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        // An sRGB target re-encodes shader output, so the palette decodes on
        // load.
        let palette_format = if format.is_srgb() {
            wgpu::TextureFormat::Rgba8UnormSrgb
        } else {
            wgpu::TextureFormat::Rgba8Unorm
        };
        let palette = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("polydoom palette"),
            size: extent(256, 1),
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: palette_format,
            usage: wgpu::TextureUsages::TEXTURE_BINDING
                | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        let module =
            device.create_shader_module(wgpu::ShaderModuleDescriptor {
                label: Some("polydoom palette shader"),
                source: wgpu::ShaderSource::Wgsl(SHADER.into()),
            });
        let pipeline =
            device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: Some("polydoom palette pipeline"),
                layout: None,
                vertex: wgpu::VertexState {
                    module: &module,
                    entry_point: Some("vertex_main"),
                    compilation_options: Default::default(),
                    buffers: &[],
                },
                primitive: Default::default(),
                depth_stencil: None,
                multisample: Default::default(),
                fragment: Some(wgpu::FragmentState {
                    module: &module,
                    entry_point: Some("fragment_main"),
                    compilation_options: Default::default(),
                    targets: &[Some(wgpu::ColorTargetState {
                        format,
                        blend: None,
                        write_mask: wgpu::ColorWrites::ALL,
                    })],
                }),
                multiview_mask: None,
                cache: None,
            });
        let layout = pipeline.get_bind_group_layout(0);
        let screen_view = screen.create_view(&Default::default());
        let palette_view = palette.create_view(&Default::default());
        let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("polydoom frame"),
            layout: &layout,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: wgpu::BindingResource::TextureView(&screen_view),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&palette_view),
                },
            ],
        });
        Self {
            device,
            queue,
            pipeline,
            bind_group,
            screen,
            palette,
        }
    }

    /// Queues the frame's indices and palette for the next submission.
    pub fn upload(&self, frame: &Frame) {
        self.queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &self.screen,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            frame.pixels(),
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(frame::WIDTH),
                rows_per_image: Some(frame::HEIGHT),
            },
            extent(frame::WIDTH, frame::HEIGHT),
        );
        self.queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &self.palette,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            frame.palette(),
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(frame::PALETTE_BYTES as u32),
                rows_per_image: Some(1),
            },
            extent(256, 1),
        );
    }

    pub fn draw(
        &self,
        encoder: &mut wgpu::CommandEncoder,
        target: &wgpu::TextureView,
        viewport: Viewport,
    ) {
        let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
            label: Some("polydoom frame"),
            color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                view: target,
                depth_slice: None,
                resolve_target: None,
                ops: wgpu::Operations {
                    load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                    store: wgpu::StoreOp::Store,
                },
            })],
            ..Default::default()
        });
        pass.set_viewport(
            viewport.x,
            viewport.y,
            viewport.width,
            viewport.height,
            0.0,
            1.0,
        );
        pass.set_pipeline(&self.pipeline);
        pass.set_bind_group(0, &self.bind_group, &[]);
        pass.draw(0..3, 0..1);
    }
}

/// Copies a rendered 4-byte-per-texel target back to host memory.
pub struct Readback {
    buffer: wgpu::Buffer,
    width: u32,
    height: u32,
    padded_row: u32,
}

impl Readback {
    pub fn new(device: &wgpu::Device, width: u32, height: u32) -> Self {
        let align = wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
        let padded_row = (width * 4).div_ceil(align) * align;
        let buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("polydoom readback"),
            size: u64::from(padded_row) * u64::from(height),
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        Self {
            buffer,
            width,
            height,
            padded_row,
        }
    }

    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn copy(
        &self,
        encoder: &mut wgpu::CommandEncoder,
        texture: &wgpu::Texture,
    ) {
        encoder.copy_texture_to_buffer(
            wgpu::TexelCopyTextureInfo {
                texture,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            wgpu::TexelCopyBufferInfo {
                buffer: &self.buffer,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(self.padded_row),
                    rows_per_image: Some(self.height),
                },
            },
            extent(self.width, self.height),
        );
    }

    /// Maps the buffer after the copy's submission and returns packed RGB8.
    /// `bgra` swaps the red and blue channels of BGRA targets.
    pub fn read_rgb(
        &self,
        device: &wgpu::Device,
        bgra: bool,
    ) -> Result<Vec<u8>, String> {
        let slice = self.buffer.slice(..);
        let (sender, receiver) = mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |result| {
            let _ = sender.send(result);
        });
        device
            .poll(wgpu::PollType::wait_indefinitely())
            .map_err(|error| format!("poll: {error}"))?;
        receiver
            .recv()
            .map_err(|error| format!("map: {error}"))?
            .map_err(|error| format!("map: {error}"))?;
        let mut rgb =
            Vec::with_capacity((self.width * self.height * 3) as usize);
        {
            let view = slice.get_mapped_range();
            for row in view
                .chunks_exact(self.padded_row as usize)
                .take(self.height as usize)
            {
                for texel in row[..(self.width * 4) as usize].chunks_exact(4) {
                    if bgra {
                        rgb.extend_from_slice(&[texel[2], texel[1], texel[0]]);
                    } else {
                        rgb.extend_from_slice(&texel[..3]);
                    }
                }
            }
        }
        self.buffer.unmap();
        Ok(rgb)
    }
}

/// An offscreen RGBA8 render target with its readback buffer.
pub struct Offscreen {
    pub texture: wgpu::Texture,
    pub view: wgpu::TextureView,
    pub readback: Readback,
}

pub const OFFSCREEN_FORMAT: wgpu::TextureFormat =
    wgpu::TextureFormat::Rgba8Unorm;

impl Offscreen {
    pub fn new(device: &wgpu::Device, width: u32, height: u32) -> Self {
        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("polydoom offscreen"),
            size: extent(width, height),
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: OFFSCREEN_FORMAT,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT
                | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let view = texture.create_view(&Default::default());
        let readback = Readback::new(device, width, height);
        Self {
            texture,
            view,
            readback,
        }
    }
}

pub fn is_bgra(format: wgpu::TextureFormat) -> bool {
    matches!(
        format,
        wgpu::TextureFormat::Bgra8Unorm | wgpu::TextureFormat::Bgra8UnormSrgb
    )
}
