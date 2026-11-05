use super::{Executable, NativeHelper, NativeImage};
use core::ffi::c_void;
use std::{collections::BTreeMap, string::String, vec::Vec};

pub(super) struct Target {
    pub entry: *const u8,
    pub nonce: u64,
}

struct Program {
    target: Target,
    _code: Executable,
}

struct ProgramArray {
    slots: Vec<Option<u32>>,
    guard_full_index: bool,
}

#[derive(Default)]
pub struct TailPrograms {
    programs: BTreeMap<u32, Program>,
    maps: BTreeMap<u64, ProgramArray>,
}

impl TailPrograms {
    pub fn add(&mut self, id: u32, image: &NativeImage) -> Result<(), String> {
        if id == 0 || self.programs.contains_key(&id) {
            return Err("tail program identity".into());
        }
        let code = image.executable()?;
        let target = Target {
            entry: code.entry(),
            nonce: image.nonce,
        };
        self.programs.insert(
            id,
            Program {
                target,
                _code: code,
            },
        );
        Ok(())
    }

    pub fn bind(
        &mut self,
        handle: u64,
        capacity: usize,
        entries: &BTreeMap<u32, u32>,
        guard_full_index: bool,
    ) -> Result<(), String> {
        if handle == 0
            || capacity == 0
            || capacity > u32::MAX as usize
            || self.maps.contains_key(&handle)
        {
            return Err("tail map dimensions or identity".into());
        }
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| "tail map allocation")?;
        slots.resize(capacity, None);
        for (&index, &program) in entries {
            let slot = slots.get_mut(index as usize).ok_or("tail map index")?;
            if !self.programs.contains_key(&program) {
                return Err("tail map program binding".into());
            }
            *slot = Some(program);
        }
        self.maps.insert(
            handle,
            ProgramArray {
                slots,
                guard_full_index,
            },
        );
        Ok(())
    }
}

pub struct TailContext<'a> {
    pub programs: &'a TailPrograms,
    pub context: u64,
    pub helper: Option<NativeHelper>,
    pub owner: *mut c_void,
}

pub unsafe extern "C" fn tail_helper(
    owner: *mut c_void,
    ordinal: u32,
    arguments: *const u64,
    status: *mut u32,
) -> u64 {
    if owner.is_null() || arguments.is_null() || status.is_null() {
        if !status.is_null() {
            unsafe { *status = 5 };
        }
        return 0;
    }
    let owner = unsafe { &mut *owner.cast::<TailContext<'_>>() };
    if ordinal != 12 {
        return match owner.helper {
            Some(helper) => unsafe {
                helper(owner.owner, ordinal, arguments, status)
            },
            None => {
                unsafe { *status = 4 };
                0
            }
        };
    }
    let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
    if args[0] != owner.context {
        unsafe { *status = 5 };
        return 0;
    }
    let Some(array) = owner.programs.maps.get(&args[1]) else {
        unsafe { *status = 5 };
        return 0;
    };
    if array.guard_full_index && args[2] >= array.slots.len() as u64 {
        return 0;
    }
    let Some(Some(id)) = array.slots.get(args[2] as u32 as usize) else {
        return 0;
    };
    let program = &owner.programs.programs[id];
    &program.target as *const Target as u64
}
