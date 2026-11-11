// SPDX-License-Identifier: GPL-2.0-or-later
//! Every constant this crate defines.

pub(crate) const CHUNK: usize = 1 << 20;
pub(crate) const INVALID_FIELD: u16 = 2 | (1 << 14);
pub(crate) const INVALID_FORMAT: u16 = 0x410a;
pub(crate) const INVALID_NSID: u16 = 0x400b;
pub(crate) const NAMESPACES: usize = 256;
pub(crate) const SEQUENCE: u16 = 0x400c;

pub(crate) mod arbitration {
    // Retain the upstream controller's default unlimited burst and unit
    // weights.
    pub(crate) const DEFAULT: u32 = 7;
    pub(crate) const QUANTUM: usize = 1024;
}

pub(crate) mod copy {
    pub(crate) const DNR: u16 = 1 << 14;
    pub(crate) const INCOMPATIBLE: u16 = 0x185 | DNR;
    pub(crate) const LIMIT: u16 = 0x183 | DNR;
    pub(crate) const ADDRESS: u16 = 0x80 | DNR;
    pub(crate) const NSID: u16 = 0xb | DNR;
    pub(crate) const MAX_BYTES: usize = 1 << 20;
}

pub(crate) mod crypto {
    pub(crate) const INTERNAL: u16 = 0x4006;
    pub(crate) const IN_PROGRESS: u16 = 0x84;
    pub(crate) const NOT_READY: u16 = 0x82;
    pub(crate) const MAX_HEADER: usize = 16 << 20;
}

pub(crate) mod diagnostic {
    pub(crate) const SHORT_BYTES: i64 = 16 << 20;
    pub(crate) const LOG_BYTES: usize = 564;
}

pub(crate) mod dispatch {
    pub(crate) const DATA_ERROR: u16 = 4 | (1 << 14);
    pub(crate) const SG_DMA: i32 = 2;
    pub(crate) const MAX_PAYLOAD: usize = 1 << 20;
}

pub(crate) mod errors {
    pub(crate) const ENTRIES: usize = 64;
    pub(crate) const MORE: u16 = 1 << 13;
}

pub(crate) mod events {
    pub(crate) const NOTICE: u8 = 1 << 2;
    pub(crate) const NAMESPACE: u32 = 1 << 8;
    pub(crate) const ASSOCIATION: u32 = 1 << 17;
    pub(crate) const GROUP: u32 = 1 << 18;
}

pub(crate) mod firmware {
    pub(crate) const MAX_IMAGE: usize = 16 << 20;
    pub(crate) const SLOT: u16 = 0x4106;
    pub(crate) const IMAGE: u16 = 0x4107;
    pub(crate) const INTERNAL: u16 = 6;
}

pub(crate) mod namespace {
    pub(crate) const INTERNAL: u16 = 0x4006;
    pub(crate) const CAPACITY: u16 = 0x4115;
    pub(crate) const RECORD: usize = 576;
}

pub(crate) mod persistent {
    pub(crate) const MAX_LOG: usize = 80 * 65536;
    pub(crate) const DAY: i64 = 86_400_000_000_000;
    pub(crate) const INTERNAL: u16 = 6 | (1 << 14);
}

pub(crate) mod sanitize {
    pub(crate) const INTERNAL: u16 = 6;
    pub(crate) const IN_PROGRESS: u16 = 0x1d;
    pub(crate) const FAILED: u16 = 0x1c;
    pub(crate) const CAP: u32 = (1 << 30) | 7;
    pub(crate) const NS_IN_PROGRESS: u16 = 0x2c;
    pub(crate) const NS_FAILED: u16 = 0x2b;
}

pub(crate) mod telemetry {
    pub(crate) const BLOCK: usize = 512;
    pub(crate) const MAX_LOG: usize = 4 << 20;
    pub(crate) const INTERNAL: u16 = 6 | (1 << 14);
}
