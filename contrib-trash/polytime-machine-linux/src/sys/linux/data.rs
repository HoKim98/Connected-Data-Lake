//! One owned array-map allocation per loaded program.

use ::alloc::{vec, vec::Vec};
use ::std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use ::wasm_direct_core::{error::bail, result::Result};

use super::{
    ATTRIBUTE_BYTES, BpfCall, Write32, WritePointer, call_bpf,
    map_system_error, write_pointer, write_u32,
};
use crate::LinkedData;
use crate::consts::sys::linux::data::{
    BPF_MAP_CREATE, BPF_MAP_LOOKUP_ELEM, BPF_MAP_TYPE_ARRAY,
    BPF_MAP_UPDATE_ELEM,
};

/// Replacement bytes for the one complete linked-data allocation.
pub struct DataUpdate<'a> {
    /// Exactly the original allocation length, including linker padding.
    pub bytes: &'a [u8],
}

#[derive(Debug)]
pub(super) struct DataMap {
    descriptor: OwnedFd,
    initial: Vec<u8>,
}

impl DataMap {
    pub(super) fn create(data: &LinkedData, interface: Option<u32>) -> Result<Self> {
        let mut attribute = [0_u8; ATTRIBUTE_BYTES];
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 0,
            value: BPF_MAP_TYPE_ARRAY,
        })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 4,
            value: 4,
        })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 8,
            value: u32::try_from(data.bytes.len()).map_err(|_| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::InvalidInput,
                )
            })?,
        })?;
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 12,
            value: 1,
        })?;
        if let Some(interface) = interface {
            write_u32(Write32 { buffer: &mut attribute, offset: 44, value: interface })?;
        }
        let descriptor = call_bpf(BpfCall {
            command: BPF_MAP_CREATE,
            attribute: &mut attribute,
        })
        .map_err(map_system_error)?;
        let descriptor = i32::try_from(descriptor).map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidData,
            )
        })?;
        // SAFETY: MAP_CREATE returned a fresh descriptor, now exclusively
        // owned.
        let map = Self {
            descriptor: unsafe { OwnedFd::from_raw_fd(descriptor) },
            initial: data.bytes.clone(),
        };
        map.reset()?;
        Ok(map)
    }

    #[inline]
    pub(super) fn descriptor(&self) -> i32 {
        self.descriptor.as_raw_fd()
    }

    pub(super) fn read(&self) -> Result<Vec<u8>> {
        let key = 0_u32;
        let mut bytes = vec![0_u8; self.initial.len()];
        let mut attribute = [0_u8; ATTRIBUTE_BYTES];
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 0,
            value: self.descriptor.as_raw_fd().cast_unsigned(),
        })?;
        write_pointer(WritePointer {
            buffer: &mut attribute,
            offset: 8,
            address: (&raw const key).addr(),
        })?;
        write_pointer(WritePointer {
            buffer: &mut attribute,
            offset: 16,
            address: bytes.as_mut_ptr().addr(),
        })?;
        call_bpf(BpfCall {
            command: BPF_MAP_LOOKUP_ELEM,
            attribute: &mut attribute,
        })
        .map_err(map_system_error)?;
        Ok(bytes)
    }

    pub(super) fn reset(&self) -> Result<()> {
        self.update(DataUpdate {
            bytes: &self.initial,
        })
    }

    pub(super) fn update(&self, request: DataUpdate<'_>) -> Result<()> {
        if request.bytes.len() != self.initial.len() {
            bail!(
                InvalidInput,
                "linked-data replacement must preserve allocation size"
            )
        }
        let key = 0_u32;
        let mut attribute = [0_u8; ATTRIBUTE_BYTES];
        write_u32(Write32 {
            buffer: &mut attribute,
            offset: 0,
            value: self.descriptor.as_raw_fd().cast_unsigned(),
        })?;
        write_pointer(WritePointer {
            buffer: &mut attribute,
            offset: 8,
            address: (&raw const key).addr(),
        })?;
        write_pointer(WritePointer {
            buffer: &mut attribute,
            offset: 16,
            address: request.bytes.as_ptr().addr(),
        })?;
        call_bpf(BpfCall {
            command: BPF_MAP_UPDATE_ELEM,
            attribute: &mut attribute,
        })
        .map_err(map_system_error)?;
        Ok(())
    }
}
