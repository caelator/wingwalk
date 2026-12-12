#![forbid(unsafe_code)]

/// Fullscreen triangle + BT.709 video-range NV12 (`Y` + interleaved `UV`) to RGB conversion
/// combined with straight or premultiplied RGBA OSD alpha compositing in a single GPU pass.
pub const NV12_COMPOSITOR_WGSL: &str = r#"
struct Uniforms {
    video_rect: vec4<f32>, // (x_min, y_min, x_max, y_max) in normalized [0..1] viewport space
    osd_premultiplied: u32,
    has_video: u32,
    _pad0: u32,
    _pad1: u32,
};

@group(0) @binding(0) var<uniform> u: Uniforms;
@group(0) @binding(1) var samp: sampler;
@group(0) @binding(2) var y_tex: texture_2d<f32>;
@group(0) @binding(3) var uv_tex: texture_2d<f32>;
@group(0) @binding(4) var osd_tex: texture_2d<f32>;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) idx: u32) -> VsOut {
    var positions = array<vec2<f32>, 3>(
        vec2<f32>(-1.0, -3.0),
        vec2<f32>(-1.0,  1.0),
        vec2<f32>( 3.0,  1.0),
    );
    var uvs = array<vec2<f32>, 3>(
        vec2<f32>(0.0, 2.0),
        vec2<f32>(0.0, 0.0),
        vec2<f32>(2.0, 0.0),
    );
    var out: VsOut;
    out.pos = vec4<f32>(positions[idx], 0.0, 1.0);
    out.uv = uvs[idx];
    return out;
}

fn bt709_nv12_to_rgb(y_raw: f32, cb_raw: f32, cr_raw: f32) -> vec3<f32> {
    // BT.709 limited/video range: Y in [16..235], Cb/Cr in [16..240]
    let y = clamp((y_raw - (16.0 / 255.0)) * (255.0 / 219.0), 0.0, 1.0);
    let cb = (cb_raw - (128.0 / 255.0)) * (255.0 / 224.0);
    let cr = (cr_raw - (128.0 / 255.0)) * (255.0 / 224.0);
    let r = y + 1.5748 * cr;
    let g = y - 0.187324 * cb - 0.468124 * cr;
    let b = y + 1.8556 * cb;
    return clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0));
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    var base_rgb = vec3<f32>(0.0, 0.0, 0.0);
    if (u.has_video != 0u) {
        let vr = u.video_rect;
        if (in.uv.x >= vr.x && in.uv.x <= vr.z && in.uv.y >= vr.y && in.uv.y <= vr.w) {
            let v_uv = vec2<f32>(
                (in.uv.x - vr.x) / max(vr.z - vr.x, 1e-5),
                (in.uv.y - vr.y) / max(vr.w - vr.y, 1e-5),
            );
            let y_val = textureSampleLevel(y_tex, samp, v_uv, 0.0).r;
            let uv_val = textureSampleLevel(uv_tex, samp, v_uv, 0.0).rg;
            base_rgb = bt709_nv12_to_rgb(y_val, uv_val.x, uv_val.y);
        }
    }

    let osd = textureSampleLevel(osd_tex, samp, in.uv, 0.0);
    let a = clamp(osd.a, 0.0, 1.0);
    var blended: vec3<f32>;
    if (u.osd_premultiplied != 0u) {
        blended = clamp(osd.rgb + base_rgb * (1.0 - a), vec3<f32>(0.0), vec3<f32>(1.0));
    } else {
        blended = mix(base_rgb, osd.rgb, a);
    }
    return vec4<f32>(blended, 1.0);
}
"#;

/// Fullscreen triangle shader compositing an RGBA video layer beneath an RGBA OSD overlay.
pub const RGBA_COMPOSITOR_WGSL: &str = r#"
struct Uniforms {
    video_rect: vec4<f32>,
    osd_premultiplied: u32,
    has_video: u32,
    _pad0: u32,
    _pad1: u32,
};

@group(0) @binding(0) var<uniform> u: Uniforms;
@group(0) @binding(1) var samp: sampler;
@group(0) @binding(2) var video_tex: texture_2d<f32>;
@group(0) @binding(3) var osd_tex: texture_2d<f32>;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) idx: u32) -> VsOut {
    var positions = array<vec2<f32>, 3>(
        vec2<f32>(-1.0, -3.0),
        vec2<f32>(-1.0,  1.0),
        vec2<f32>( 3.0,  1.0),
    );
    var uvs = array<vec2<f32>, 3>(
        vec2<f32>(0.0, 2.0),
        vec2<f32>(0.0, 0.0),
        vec2<f32>(2.0, 0.0),
    );
    var out: VsOut;
    out.pos = vec4<f32>(positions[idx], 0.0, 1.0);
    out.uv = uvs[idx];
    return out;
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    var base_rgb = vec3<f32>(0.0, 0.0, 0.0);
    if (u.has_video != 0u) {
        let vr = u.video_rect;
        if (in.uv.x >= vr.x && in.uv.x <= vr.z && in.uv.y >= vr.y && in.uv.y <= vr.w) {
            let v_uv = vec2<f32>(
                (in.uv.x - vr.x) / max(vr.z - vr.x, 1e-5),
                (in.uv.y - vr.y) / max(vr.w - vr.y, 1e-5),
            );
            base_rgb = textureSampleLevel(video_tex, samp, v_uv, 0.0).rgb;
        }
    }

    let osd = textureSampleLevel(osd_tex, samp, in.uv, 0.0);
    let a = clamp(osd.a, 0.0, 1.0);
    var blended: vec3<f32>;
    if (u.osd_premultiplied != 0u) {
        blended = clamp(osd.rgb + base_rgb * (1.0 - a), vec3<f32>(0.0), vec3<f32>(1.0));
    } else {
        blended = mix(base_rgb, osd.rgb, a);
    }
    return vec4<f32>(blended, 1.0);
}
"#;
