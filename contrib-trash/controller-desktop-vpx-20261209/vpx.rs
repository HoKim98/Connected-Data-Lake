//! Encodes I420 using VP8's active macroblock map and last-frame prediction.

use alloc::{boxed::Box, vec::Vec};
use core::{
    ffi::{CStr, c_int, c_long, c_ulong, c_void},
    mem::MaybeUninit,
    ptr::{self, NonNull},
    slice,
};

use crate::os::linux::{dlclose, dlopen, dlsym};

use super::{tiles::Tiles, vpx_abi::*};

const RTLD_NOW: c_int = 2;
const SET_ACTIVE_MAP: c_int = 9;
const SET_CPU_USED: c_int = 13;
const KEY_PERIOD: u32 = 8;
const NO_UPDATE_GOLDEN: u32 = 1 << 22;
const NO_UPDATE_ALTREF: u32 = 1 << 23;
const NO_UPDATE_LAST: u32 = 1 << 18;
const NO_UPDATE_ENTROPY: u32 = 1 << 20;

type Interface = unsafe extern "C" fn() -> *mut vpx_codec_iface;
type Config = unsafe extern "C" fn(
    *mut vpx_codec_iface,
    *mut vpx_codec_enc_cfg_t,
    u32,
) -> u32;
type Init = unsafe extern "C" fn(
    *mut vpx_codec_ctx_t,
    *mut vpx_codec_iface,
    *const vpx_codec_enc_cfg_t,
    c_long,
    c_int,
) -> u32;
type Destroy = unsafe extern "C" fn(*mut vpx_codec_ctx_t) -> u32;
type Control = unsafe extern "C" fn(*mut vpx_codec_ctx_t, c_int, ...) -> u32;
type Wrap = unsafe extern "C" fn(
    *mut vpx_image_t,
    vpx_img_fmt_t,
    u32,
    u32,
    u32,
    *mut u8,
) -> *mut vpx_image_t;
type Encode = unsafe extern "C" fn(
    *mut vpx_codec_ctx_t,
    *const vpx_image_t,
    i64,
    c_ulong,
    c_long,
    c_ulong,
) -> u32;
type Packet = unsafe extern "C" fn(
    *mut vpx_codec_ctx_t,
    *mut vpx_codec_iter_t,
) -> *const vpx_codec_cx_pkt_t;

struct Library(NonNull<c_void>);

impl Library {
    fn symbol(&self, name: &CStr) -> Option<NonNull<c_void>> {
        // SAFETY: the handle is live and the symbol name is NUL-terminated.
        NonNull::new(unsafe { dlsym(self.0.as_ptr(), name.as_ptr()) })
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: the encoder is destroyed before releasing this handle.
        unsafe { dlclose(self.0.as_ptr()) };
    }
}

pub(super) struct Encoder {
    context: Box<MaybeUninit<vpx_codec_ctx_t>>,
    destroy: Destroy,
    control: Control,
    wrap: Wrap,
    encode: Encode,
    packet: Packet,
    size: (u32, u32),
    tiles: Tiles,
    frame: u32,
    keyframe: Vec<u8>,
    unchanged: Vec<u8>,
    _library: Library,
}

impl Encoder {
    pub(super) fn new(
        width: u16,
        height: u16,
        fps: u8,
        bitrate_kbps: u32,
    ) -> Option<Self> {
        // SAFETY: the name is a pinned public libvpx soname and is
        // NUL-terminated.
        let library = Library(NonNull::new(unsafe {
            dlopen(c"libvpx.so.12".as_ptr(), RTLD_NOW)
        })?);
        macro_rules! symbol {
            ($name:literal, $signature:ty) => {{
                let address = library.symbol($name)?;
                // SAFETY: the exact soname and public C symbol define this
                // signature.
                unsafe {
                    core::mem::transmute::<*mut c_void, $signature>(
                        address.as_ptr(),
                    )
                }
            }};
        }
        let interface = symbol!(c"vpx_codec_vp8_cx", Interface);
        let defaults = symbol!(c"vpx_codec_enc_config_default", Config);
        let init = symbol!(c"vpx_codec_enc_init_ver", Init);
        let destroy = symbol!(c"vpx_codec_destroy", Destroy);
        let control = symbol!(c"vpx_codec_control_", Control);
        let wrap = symbol!(c"vpx_img_wrap", Wrap);
        let encode = symbol!(c"vpx_codec_encode", Encode);
        let packet = symbol!(c"vpx_codec_get_cx_data", Packet);
        let mut config = MaybeUninit::<vpx_codec_enc_cfg_t>::uninit();
        let mut context = Box::new(MaybeUninit::<vpx_codec_ctx_t>::zeroed());
        let size = (u32::from(width), u32::from(height));
        // SAFETY: the default call fills the ABI's config struct, the init
        // call initializes the pinned context, and the context never outlives
        // the library. No stats buffers are retained in one-pass mode.
        unsafe {
            let interface = interface();
            if interface.is_null()
                || defaults(interface, config.as_mut_ptr(), 0) != 0
            {
                return None;
            }
            let mut config = config.assume_init();
            (config.g_w, config.g_h) = size;
            config.g_threads = 4;
            config.g_timebase = vpx_rational {
                num: 1,
                den: i32::from(fps),
            };
            config.g_lag_in_frames = 0;
            config.rc_end_usage = vpx_rc_mode_VPX_CBR;
            config.rc_target_bitrate = bitrate_kbps;
            config.rc_dropframe_thresh = 0;
            config.kf_max_dist = KEY_PERIOD;
            if init(
                context.as_mut_ptr(),
                interface,
                &config,
                0,
                VPX_ENCODER_ABI_VERSION as c_int,
            ) != 0
            {
                return None;
            }
            if control(context.as_mut_ptr(), SET_CPU_USED, 12 as c_int) != 0 {
                destroy(context.as_mut_ptr());
                return None;
            }
        }
        Some(Self {
            context,
            destroy,
            control,
            wrap,
            encode,
            packet,
            size,
            tiles: Tiles::new(width, height),
            frame: 0,
            keyframe: Vec::new(),
            unchanged: Vec::new(),
            _library: library,
        })
    }

    pub(super) fn encode(&mut self, raw: &[u8]) -> Option<&[u8]> {
        let key = self.frame.is_multiple_of(KEY_PERIOD);
        let same = !self.tiles.convert(raw)?;
        if same && key && !self.keyframe.is_empty() {
            self.frame = self.frame.wrapping_add(1);
            return Some(&self.keyframe);
        }
        if same && !key && !self.unchanged.is_empty() {
            self.frame = self.frame.wrapping_add(1);
            return Some(&self.unchanged);
        }
        if key {
            self.tiles.active.fill(1);
        } else if same {
            self.tiles.active.fill(0);
        } else {
            self.keyframe.clear();
            self.unchanged.clear();
        }
        let mut active = vpx_active_map_t {
            active_map: self.tiles.active.as_mut_ptr(),
            rows: self.tiles.rows as u32,
            cols: self.tiles.cols as u32,
        };
        let mut image = MaybeUninit::<vpx_image_t>::uninit();
        let (offsets, strides) = self.tiles.planes();
        let image_data = self.tiles.image();
        let context = self.context.as_mut_ptr();
        let flags = if key {
            VPX_EFLAG_FORCE_KF
        } else {
            VP8_EFLAG_NO_REF_GF
                | VP8_EFLAG_NO_REF_ARF
                | NO_UPDATE_GOLDEN
                | NO_UPDATE_ALTREF
                | if same {
                    NO_UPDATE_LAST | NO_UPDATE_ENTROPY
                } else {
                    0
                }
        };
        // SAFETY: the active map contains rows * cols bytes and the control
        // copies it. The wrapped I420 buffer is borrowed through encode only.
        unsafe {
            if (self.control)(
                context,
                SET_ACTIVE_MAP,
                &mut active as *mut vpx_active_map_t,
            ) != 0
                || (self.wrap)(
                    image.as_mut_ptr(),
                    vpx_img_fmt_VPX_IMG_FMT_I420,
                    self.size.0,
                    self.size.1,
                    1,
                    image_data.as_ptr().cast_mut(),
                )
                .is_null()
            {
                return None;
            }
            let mut image = image.assume_init();
            for (plane, (offset, stride)) in
                offsets.into_iter().zip(strides).enumerate()
            {
                image.planes[plane] =
                    image_data.as_ptr().add(offset).cast_mut();
                image.stride[plane] = stride as c_int;
            }
            if (self.encode)(
                context,
                &image,
                i64::from(self.frame),
                1,
                c_long::from(flags),
                c_ulong::from(VPX_DL_REALTIME),
            ) != 0
            {
                return None;
            }
            let mut iterator = ptr::null();
            let packet = (self.packet)(context, &mut iterator).as_ref()?;
            if packet.kind != vpx_codec_cx_pkt_kind_VPX_CODEC_CX_FRAME_PKT {
                return None;
            }
            let frame = packet.data.frame;
            if frame.sz == 0 || frame.buf.is_null() {
                return None;
            }
            self.frame = self.frame.wrapping_add(1);
            // libvpx owns the packet until the next encoder call. The borrow
            // prevents that call for the lifetime of this slice.
            let encoded = slice::from_raw_parts(frame.buf.cast(), frame.sz);
            if key {
                self.unchanged.clear();
                self.keyframe.clear();
                self.keyframe.extend_from_slice(encoded);
                return Some(&self.keyframe);
            }
            if same {
                // All macroblocks are inactive. Reference and entropy updates
                // are suppressed so the same interframe can be decoded again.
                self.unchanged.extend_from_slice(encoded);
                return Some(&self.unchanged);
            }
            Some(encoded)
        }
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        // SAFETY: only successfully initialized contexts reach this owner.
        unsafe { (self.destroy)(self.context.as_mut_ptr()) };
    }
}
