//! Every constant this crate defines.

#[cfg(not(target_os = "macos"))]
pub(crate) const PR_SET_PDEATHSIG: i32 = 1;
pub(crate) const SIGKILL: i32 = 9;

const _: () = const {
    assert!(SIGKILL == ::libc::SIGKILL);
};

#[cfg(not(target_os = "macos"))]
const _: () = const {
    assert!(PR_SET_PDEATHSIG == ::libc::PR_SET_PDEATHSIG);
};

pub(crate) mod frame {
    use polydoom_pure::protocol::{PALETTE_BYTES, SCREEN_HEIGHT, SCREEN_WIDTH};
    use wasm_direct_core::primitive::{SplitPrimitive, U64Primitive};

    /// Frame width in pixels.
    pub(crate) const WIDTH: u32 = SCREEN_WIDTH.to_u64().low_half();

    /// Frame height in pixels.
    pub(crate) const HEIGHT: u32 = SCREEN_HEIGHT.to_u64().low_half();

    /// Height of one scale step of a 4:3 picture.
    pub(crate) const ASPECT_HEIGHT: u32 = 240;

    /// Palette entries, one texel each.
    pub(crate) const PALETTE_ENTRIES: u32 = 256;

    /// Bytes of the palette row.
    pub(crate) const PALETTE_ROW_BYTES: u32 = PALETTE_BYTES.to_u64().low_half();
}

pub(crate) mod gpu {
    /// The palette stage: a full-screen triangle whose fragments look their
    /// index up in the palette texture.
    pub(crate) const SHADER: &str = r#"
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
    let texel = vec2<u32>(
        clamp(fragment.uv * size, vec2<f32>(0.0), size - vec2<f32>(1.0)),
    );
    let index = textureLoad(screen, texel, 0).r;
    let color = textureLoad(palette, vec2<u32>(index, 0u), 0);
    return vec4<f32>(color.rgb, 1.0);
}
"#;

    /// The texel format of the offscreen target.
    pub(crate) const OFFSCREEN_FORMAT: wgpu::TextureFormat =
        wgpu::TextureFormat::Rgba8Unorm;
}

pub(crate) mod run {
    use std::time::Duration;

    /// The pause between two looks for the guest's connection.
    pub(crate) const ACCEPT_POLL: Duration = Duration::from_millis(10);

    /// The link socket in the run directory.
    pub(crate) const LINK: &str = "link";

    /// The namespace of the guest work.
    pub(crate) const NAMESPACE: &str = "polydoom";

    /// The name of the guest work.
    pub(crate) const WORK: &str = "play";
}

pub(crate) mod window {
    use std::time::Duration;

    /// The pause between two looks for the link's newest frame.
    pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(2);
}
