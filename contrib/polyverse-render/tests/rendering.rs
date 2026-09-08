//! Driver execution verifies every pixel, including row padding and pipeline
//! reuse.

#![cfg(not(target_arch = "wasm32"))]

use polyverse_render::{Draw, Engine, FragmentShader, Prepare, Renderer, wgpu};

const SHADER: &str = r#"
@vertex fn polyasm_vertex(@builtin(vertex_index) index: u32) -> @builtin(position) vec4<f32> {
    let positions = array<vec2<f32>, 3>(vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));
    return vec4(positions[index], 0.0, 1.0);
}
@fragment fn polyasm_fragment(@builtin(position) pixel: vec4<f32>) -> @location(0) vec4<f32> {
    return vec4(pixel.x / 128.0, pixel.y / 16.0, 0.25, 1.0);
}
"#;

#[test]
fn renders_each_pixel_and_reuses_pipeline_for_different_extents() {
    let renderer = pollster::block_on(async {
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
            backends: wgpu::Backends::VULKAN,
            ..wgpu::InstanceDescriptor::new_without_display_handle()
        });
        let adapter = instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                force_fallback_adapter: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(adapter.get_info().device_type, wgpu::DeviceType::Cpu);
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor::default())
            .await
            .unwrap();
        Renderer::prepare(Prepare {
            engine: Engine { device, queue },
            shader: FragmentShader {
                wgsl: SHADER.into(),
            },
            format: wgpu::TextureFormat::Rgba8Unorm,
        })
        .await
        .unwrap()
    });
    for (width, height) in [(17_u32, 3_u32), (67, 5), (1, 1)] {
        let engine = renderer.engine();
        let extent = wgpu::Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        };
        let texture = engine.device.create_texture(&wgpu::TextureDescriptor {
            label: Some("Polyverse render verification"),
            size: extent,
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8Unorm,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT
                | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let target =
            texture.create_view(&wgpu::TextureViewDescriptor::default());
        let stride = (width * 4).div_ceil(wgpu::COPY_BYTES_PER_ROW_ALIGNMENT)
            * wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
        let output = engine.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("Polyverse pixel readback"),
            size: u64::from(stride) * u64::from(height),
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        let mut encoder = engine
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor::default());
        renderer.draw(Draw {
            encoder: &mut encoder,
            target: &target,
            clear: wgpu::Color::RED,
        });
        encoder.copy_texture_to_buffer(
            texture.as_image_copy(),
            wgpu::TexelCopyBufferInfo {
                buffer: &output,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(stride),
                    rows_per_image: Some(height),
                },
            },
            extent,
        );
        engine.queue.submit([encoder.finish()]);
        let (sender, receiver) = std::sync::mpsc::channel();
        output
            .slice(..)
            .map_async(wgpu::MapMode::Read, move |result| {
                sender.send(result).unwrap()
            });
        engine
            .device
            .poll(wgpu::PollType::Wait {
                submission_index: None,
                timeout: Some(std::time::Duration::from_secs(30)),
            })
            .unwrap();
        receiver
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap()
            .unwrap();
        let bytes = output.slice(..).get_mapped_range();
        for row in 0..height {
            for column in 0..width {
                let offset =
                    usize::try_from(row * stride + column * 4).unwrap();
                let actual = &bytes[offset..offset + 4];
                let expected = [
                    (((column as f32 + 0.5) / 128.0) * 255.0).round() as u8,
                    (((row as f32 + 0.5) / 16.0) * 255.0).round() as u8,
                    64,
                    255,
                ];
                for (found, wanted) in actual.iter().zip(expected) {
                    assert!(
                        found.abs_diff(wanted) <= 1,
                        "{width}x{height} at ({column}, {row}): {actual:?}"
                    );
                }
            }
        }
        drop(bytes);
        output.unmap();
    }
}
