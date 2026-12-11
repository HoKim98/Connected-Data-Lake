// The libvpx 1.16 public VP8 ABI (BSD-3-Clause, The WebM project authors).
// Generated from vpx/vp8cx.h with bindgen 0.72.1 and core FFI types.
//
// Copyright (c) 2010, The WebM Project authors. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
// * Redistributions of source code must retain the above copyright
//   notice, this list of conditions and the following disclaimer.
// * Redistributions in binary form must reproduce the above copyright
//   notice, this list of conditions and the following disclaimer in
//   the documentation and/or other materials provided with the
//   distribution.
// * Neither the name of Google, nor the WebM Project, nor the names
//   of its contributors may be used to endorse or promote products
//   derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
// A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
#![allow(dead_code, non_camel_case_types, non_upper_case_globals)]

pub const VPX_ENCODER_ABI_VERSION: u32 = 39;
pub const VPX_FRAME_IS_KEY: u32 = 1;
pub const VPX_EFLAG_FORCE_KF: u32 = 1;
pub const VPX_DL_REALTIME: u32 = 1;
pub const VP8_EFLAG_NO_REF_GF: u32 = 131072;
pub const VP8_EFLAG_NO_REF_ARF: u32 = 2097152;
pub const vpx_img_fmt_VPX_IMG_FMT_NONE: vpx_img_fmt = 0;
pub const vpx_img_fmt_VPX_IMG_FMT_YV12: vpx_img_fmt = 769;
pub const vpx_img_fmt_VPX_IMG_FMT_I420: vpx_img_fmt = 258;
pub const vpx_img_fmt_VPX_IMG_FMT_I422: vpx_img_fmt = 261;
pub const vpx_img_fmt_VPX_IMG_FMT_I444: vpx_img_fmt = 262;
pub const vpx_img_fmt_VPX_IMG_FMT_I440: vpx_img_fmt = 263;
pub const vpx_img_fmt_VPX_IMG_FMT_NV12: vpx_img_fmt = 265;
pub const vpx_img_fmt_VPX_IMG_FMT_I42016: vpx_img_fmt = 2306;
pub const vpx_img_fmt_VPX_IMG_FMT_I42216: vpx_img_fmt = 2309;
pub const vpx_img_fmt_VPX_IMG_FMT_I44416: vpx_img_fmt = 2310;
pub const vpx_img_fmt_VPX_IMG_FMT_I44016: vpx_img_fmt = 2311;
pub type vpx_img_fmt = ::core::ffi::c_uint;
pub use self::vpx_img_fmt as vpx_img_fmt_t;
pub const vpx_color_space_VPX_CS_UNKNOWN: vpx_color_space = 0;
pub const vpx_color_space_VPX_CS_BT_601: vpx_color_space = 1;
pub const vpx_color_space_VPX_CS_BT_709: vpx_color_space = 2;
pub const vpx_color_space_VPX_CS_SMPTE_170: vpx_color_space = 3;
pub const vpx_color_space_VPX_CS_SMPTE_240: vpx_color_space = 4;
pub const vpx_color_space_VPX_CS_BT_2020: vpx_color_space = 5;
pub const vpx_color_space_VPX_CS_RESERVED: vpx_color_space = 6;
pub const vpx_color_space_VPX_CS_SRGB: vpx_color_space = 7;
pub type vpx_color_space = ::core::ffi::c_uint;
pub use self::vpx_color_space as vpx_color_space_t;
pub const vpx_color_range_VPX_CR_STUDIO_RANGE: vpx_color_range = 0;
pub const vpx_color_range_VPX_CR_FULL_RANGE: vpx_color_range = 1;
pub type vpx_color_range = ::core::ffi::c_uint;
pub use self::vpx_color_range as vpx_color_range_t;
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct vpx_image {
    pub fmt: vpx_img_fmt_t,
    pub cs: vpx_color_space_t,
    pub range: vpx_color_range_t,
    pub w: ::core::ffi::c_uint,
    pub h: ::core::ffi::c_uint,
    pub bit_depth: ::core::ffi::c_uint,
    pub d_w: ::core::ffi::c_uint,
    pub d_h: ::core::ffi::c_uint,
    pub r_w: ::core::ffi::c_uint,
    pub r_h: ::core::ffi::c_uint,
    pub x_chroma_shift: ::core::ffi::c_uint,
    pub y_chroma_shift: ::core::ffi::c_uint,
    pub planes: [*mut ::core::ffi::c_uchar; 4usize],
    pub stride: [::core::ffi::c_int; 4usize],
    pub bps: ::core::ffi::c_int,
    pub user_priv: *mut ::core::ffi::c_void,
    pub img_data: *mut ::core::ffi::c_uchar,
    pub img_data_owner: ::core::ffi::c_int,
    pub self_allocd: ::core::ffi::c_int,
    pub fb_priv: *mut ::core::ffi::c_void,
}
pub type vpx_image_t = vpx_image;
pub const vpx_codec_err_t_VPX_CODEC_OK: vpx_codec_err_t = 0;
pub const vpx_codec_err_t_VPX_CODEC_ERROR: vpx_codec_err_t = 1;
pub const vpx_codec_err_t_VPX_CODEC_MEM_ERROR: vpx_codec_err_t = 2;
pub const vpx_codec_err_t_VPX_CODEC_ABI_MISMATCH: vpx_codec_err_t = 3;
pub const vpx_codec_err_t_VPX_CODEC_INCAPABLE: vpx_codec_err_t = 4;
pub const vpx_codec_err_t_VPX_CODEC_UNSUP_BITSTREAM: vpx_codec_err_t = 5;
pub const vpx_codec_err_t_VPX_CODEC_UNSUP_FEATURE: vpx_codec_err_t = 6;
pub const vpx_codec_err_t_VPX_CODEC_CORRUPT_FRAME: vpx_codec_err_t = 7;
pub const vpx_codec_err_t_VPX_CODEC_INVALID_PARAM: vpx_codec_err_t = 8;
pub const vpx_codec_err_t_VPX_CODEC_LIST_END: vpx_codec_err_t = 9;
pub type vpx_codec_err_t = ::core::ffi::c_uint;
pub type vpx_codec_flags_t = ::core::ffi::c_long;
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct vpx_codec_iface {
    _unused: [u8; 0],
}
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct vpx_codec_priv {
    _unused: [u8; 0],
}
pub type vpx_codec_priv_t = vpx_codec_priv;
pub type vpx_codec_iter_t = *const ::core::ffi::c_void;
#[repr(C)]
#[derive(Copy, Clone)]
pub struct vpx_codec_ctx {
    pub name: *const ::core::ffi::c_char,
    pub iface: *const vpx_codec_iface,
    pub err: vpx_codec_err_t,
    pub err_detail: *const ::core::ffi::c_char,
    pub init_flags: vpx_codec_flags_t,
    pub config: vpx_codec_ctx__bindgen_ty_1,
    pub priv_: *mut vpx_codec_priv_t,
}
#[repr(C)]
#[derive(Copy, Clone)]
pub union vpx_codec_ctx__bindgen_ty_1 {
    pub dec: *mut vpx_codec_dec_cfg,
    pub enc: *const vpx_codec_enc_cfg,
    pub raw: *const ::core::ffi::c_void,
}
pub type vpx_codec_ctx_t = vpx_codec_ctx;
pub const vpx_bit_depth_VPX_BITS_8: vpx_bit_depth = 8;
pub const vpx_bit_depth_VPX_BITS_10: vpx_bit_depth = 10;
pub const vpx_bit_depth_VPX_BITS_12: vpx_bit_depth = 12;
pub type vpx_bit_depth = ::core::ffi::c_uint;
pub use self::vpx_bit_depth as vpx_bit_depth_t;
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct vpx_fixed_buf {
    pub buf: *mut ::core::ffi::c_void,
    pub sz: usize,
}
pub type vpx_fixed_buf_t = vpx_fixed_buf;
pub type vpx_codec_pts_t = i64;
pub type vpx_codec_frame_flags_t = u32;
pub type vpx_codec_er_flags_t = u32;
pub const vpx_codec_cx_pkt_kind_VPX_CODEC_CX_FRAME_PKT: vpx_codec_cx_pkt_kind =
    0;
pub const vpx_codec_cx_pkt_kind_VPX_CODEC_STATS_PKT: vpx_codec_cx_pkt_kind = 1;
pub const vpx_codec_cx_pkt_kind_VPX_CODEC_FPMB_STATS_PKT:
    vpx_codec_cx_pkt_kind = 2;
pub const vpx_codec_cx_pkt_kind_VPX_CODEC_PSNR_PKT: vpx_codec_cx_pkt_kind = 3;
pub const vpx_codec_cx_pkt_kind_VPX_CODEC_CUSTOM_PKT: vpx_codec_cx_pkt_kind =
    256;
pub type vpx_codec_cx_pkt_kind = ::core::ffi::c_uint;
#[repr(C)]
#[derive(Copy, Clone)]
pub struct vpx_codec_cx_pkt {
    pub kind: vpx_codec_cx_pkt_kind,
    pub data: vpx_codec_cx_pkt__bindgen_ty_1,
}
#[repr(C)]
#[derive(Copy, Clone)]
pub union vpx_codec_cx_pkt__bindgen_ty_1 {
    pub frame: vpx_codec_cx_pkt__bindgen_ty_1__bindgen_ty_1,
    pub twopass_stats: vpx_fixed_buf_t,
    pub firstpass_mb_stats: vpx_fixed_buf_t,
    pub psnr: vpx_codec_cx_pkt__bindgen_ty_1_vpx_psnr_pkt,
    pub raw: vpx_fixed_buf_t,
    pub pad: [::core::ffi::c_char; 124usize],
}
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct vpx_codec_cx_pkt__bindgen_ty_1__bindgen_ty_1 {
    pub buf: *mut ::core::ffi::c_void,
    pub sz: usize,
    pub pts: vpx_codec_pts_t,
    pub duration: ::core::ffi::c_ulong,
    pub flags: vpx_codec_frame_flags_t,
    pub partition_id: ::core::ffi::c_int,
    pub width: [::core::ffi::c_uint; 5usize],
    pub height: [::core::ffi::c_uint; 5usize],
    pub spatial_layer_encoded: [u8; 5usize],
}
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct vpx_codec_cx_pkt__bindgen_ty_1_vpx_psnr_pkt {
    pub samples: [::core::ffi::c_uint; 4usize],
    pub sse: [u64; 4usize],
    pub psnr: [f64; 4usize],
    pub spatial_layer_id: ::core::ffi::c_int,
}
pub type vpx_codec_cx_pkt_t = vpx_codec_cx_pkt;
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct vpx_rational {
    pub num: ::core::ffi::c_int,
    pub den: ::core::ffi::c_int,
}
pub type vpx_rational_t = vpx_rational;
pub const vpx_enc_pass_VPX_RC_ONE_PASS: vpx_enc_pass = 0;
pub const vpx_enc_pass_VPX_RC_FIRST_PASS: vpx_enc_pass = 1;
pub const vpx_enc_pass_VPX_RC_LAST_PASS: vpx_enc_pass = 2;
pub type vpx_enc_pass = ::core::ffi::c_uint;
pub const vpx_rc_mode_VPX_VBR: vpx_rc_mode = 0;
pub const vpx_rc_mode_VPX_CBR: vpx_rc_mode = 1;
pub const vpx_rc_mode_VPX_CQ: vpx_rc_mode = 2;
pub const vpx_rc_mode_VPX_Q: vpx_rc_mode = 3;
pub type vpx_rc_mode = ::core::ffi::c_uint;
pub const vpx_kf_mode_VPX_KF_FIXED: vpx_kf_mode = 0;
pub const vpx_kf_mode_VPX_KF_AUTO: vpx_kf_mode = 1;
pub const vpx_kf_mode_VPX_KF_DISABLED: vpx_kf_mode = 0;
pub type vpx_kf_mode = ::core::ffi::c_uint;
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct vpx_codec_enc_cfg {
    pub g_usage: ::core::ffi::c_uint,
    pub g_threads: ::core::ffi::c_uint,
    pub g_profile: ::core::ffi::c_uint,
    pub g_w: ::core::ffi::c_uint,
    pub g_h: ::core::ffi::c_uint,
    pub g_bit_depth: vpx_bit_depth_t,
    pub g_input_bit_depth: ::core::ffi::c_uint,
    pub g_timebase: vpx_rational,
    pub g_error_resilient: vpx_codec_er_flags_t,
    pub g_pass: vpx_enc_pass,
    pub g_lag_in_frames: ::core::ffi::c_uint,
    pub rc_dropframe_thresh: ::core::ffi::c_uint,
    pub rc_resize_allowed: ::core::ffi::c_uint,
    pub rc_scaled_width: ::core::ffi::c_uint,
    pub rc_scaled_height: ::core::ffi::c_uint,
    pub rc_resize_up_thresh: ::core::ffi::c_uint,
    pub rc_resize_down_thresh: ::core::ffi::c_uint,
    pub rc_end_usage: vpx_rc_mode,
    pub rc_twopass_stats_in: vpx_fixed_buf_t,
    pub rc_firstpass_mb_stats_in: vpx_fixed_buf_t,
    pub rc_target_bitrate: ::core::ffi::c_uint,
    pub rc_min_quantizer: ::core::ffi::c_uint,
    pub rc_max_quantizer: ::core::ffi::c_uint,
    pub rc_undershoot_pct: ::core::ffi::c_uint,
    pub rc_overshoot_pct: ::core::ffi::c_uint,
    pub rc_buf_sz: ::core::ffi::c_uint,
    pub rc_buf_initial_sz: ::core::ffi::c_uint,
    pub rc_buf_optimal_sz: ::core::ffi::c_uint,
    pub rc_2pass_vbr_bias_pct: ::core::ffi::c_uint,
    pub rc_2pass_vbr_minsection_pct: ::core::ffi::c_uint,
    pub rc_2pass_vbr_maxsection_pct: ::core::ffi::c_uint,
    pub rc_2pass_vbr_corpus_complexity: ::core::ffi::c_uint,
    pub kf_mode: vpx_kf_mode,
    pub kf_min_dist: ::core::ffi::c_uint,
    pub kf_max_dist: ::core::ffi::c_uint,
    pub ss_number_layers: ::core::ffi::c_uint,
    pub ss_enable_auto_alt_ref: [::core::ffi::c_int; 5usize],
    pub ss_target_bitrate: [::core::ffi::c_uint; 5usize],
    pub ts_number_layers: ::core::ffi::c_uint,
    pub ts_target_bitrate: [::core::ffi::c_uint; 5usize],
    pub ts_rate_decimator: [::core::ffi::c_uint; 5usize],
    pub ts_periodicity: ::core::ffi::c_uint,
    pub ts_layer_id: [::core::ffi::c_uint; 16usize],
    pub layer_target_bitrate: [::core::ffi::c_uint; 12usize],
    pub temporal_layering_mode: ::core::ffi::c_int,
    pub use_vizier_rc_params: ::core::ffi::c_int,
    pub active_wq_factor: vpx_rational_t,
    pub err_per_mb_factor: vpx_rational_t,
    pub sr_default_decay_limit: vpx_rational_t,
    pub sr_diff_factor: vpx_rational_t,
    pub kf_err_per_mb_factor: vpx_rational_t,
    pub kf_frame_min_boost_factor: vpx_rational_t,
    pub kf_frame_max_boost_first_factor: vpx_rational_t,
    pub kf_frame_max_boost_subs_factor: vpx_rational_t,
    pub kf_max_total_boost_factor: vpx_rational_t,
    pub gf_max_total_boost_factor: vpx_rational_t,
    pub gf_frame_max_boost_factor: vpx_rational_t,
    pub zm_factor: vpx_rational_t,
    pub rd_mult_inter_qp_fac: vpx_rational_t,
    pub rd_mult_arf_qp_fac: vpx_rational_t,
    pub rd_mult_key_qp_fac: vpx_rational_t,
}
pub type vpx_codec_enc_cfg_t = vpx_codec_enc_cfg;
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct vpx_active_map {
    pub active_map: *mut ::core::ffi::c_uchar,
    pub rows: ::core::ffi::c_uint,
    pub cols: ::core::ffi::c_uint,
}
pub type vpx_active_map_t = vpx_active_map;
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct vpx_codec_dec_cfg {
    pub _address: u8,
}
