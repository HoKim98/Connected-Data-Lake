// SPDX-License-Identifier: GPL-2.0-or-later
//! Build the module's BPF-facing types from the shared Rust operation layout.
//! Usage: btf BASE_BTF OUTPUT_BTF
//!
//! The base belongs to the exact kernel receiving the module. BPF's internal
//! map wrapper uses a cacheline-aligned data member; its common header refers
//! directly to the base BTF type, as required by __register_bpf_struct_ops.

mod abi;
#[path = "../src/types.rs"]
#[allow(dead_code)]
mod types;
use std::{
    ffi::{c_char, c_int, c_long, c_void, CStr, CString},
    mem::{offset_of, size_of},
    ptr::NonNull,
};

#[repr(C)]
struct Type {
    name: u32,
    info: u32,
    size: u32,
}
#[link(name = "bpf")]
unsafe extern "C" {
    fn btf__parse_raw(path: *const c_char) -> *mut c_void;
    fn btf__new_empty_split(base: *const c_void) -> *mut c_void;
    fn btf__free(btf: *mut c_void);
    fn libbpf_get_error(pointer: *const c_void) -> c_long;
    fn btf__find_by_name_kind(
        btf: *const c_void,
        name: *const c_char,
        kind: u32,
    ) -> c_int;
    fn btf__type_by_id(btf: *const c_void, id: u32) -> *const Type;
    fn btf__add_int(
        btf: *mut c_void,
        name: *const c_char,
        bytes: usize,
        encoding: c_int,
    ) -> c_int;
    fn btf__add_func_proto(btf: *mut c_void, result: c_int) -> c_int;
    fn btf__add_func_param(
        btf: *mut c_void,
        name: *const c_char,
        id: c_int,
    ) -> c_int;
    fn btf__add_func(
        btf: *mut c_void,
        name: *const c_char,
        linkage: c_int,
        prototype: c_int,
    ) -> c_int;
    fn btf__add_ptr(btf: *mut c_void, id: c_int) -> c_int;
    fn btf__add_array(
        btf: *mut c_void,
        index: c_int,
        element: c_int,
        count: u32,
    ) -> c_int;
    fn btf__add_struct(
        btf: *mut c_void,
        name: *const c_char,
        bytes: u32,
    ) -> c_int;
    fn btf__add_field(
        btf: *mut c_void,
        name: *const c_char,
        id: c_int,
        offset: u32,
        width: u32,
    ) -> c_int;
    fn btf__raw_data(btf: *const c_void, size: *mut u32) -> *const c_void;
}
type Result<T> = std::io::Result<T>;
fn checked(value: c_int) -> Result<c_int> {
    if value < 0 {
        Err(std::io::Error::from_raw_os_error(-value))
    } else {
        Ok(value)
    }
}
struct Btf(NonNull<c_void>);
impl Btf {
    fn owned(pointer: *mut c_void) -> Result<Self> {
        // SAFETY: libbpf accepts its constructor result, including error
        // values.
        let error = unsafe { libbpf_get_error(pointer) };
        if error < 0 {
            return Err(std::io::Error::from_raw_os_error(-error as i32));
        }
        NonNull::new(pointer)
            .map(Self)
            .ok_or_else(std::io::Error::last_os_error)
    }

    fn raw(&self) -> *mut c_void {
        self.0.as_ptr()
    }
}
impl Drop for Btf {
    fn drop(&mut self) {
        // SAFETY: The constructor transferred exclusive ownership.
        unsafe { btf__free(self.raw()) };
    }
}

fn main() -> Result<()> {
    let arguments: Vec<_> = std::env::args_os().collect();
    if arguments.len() != 3 {
        return Err(std::io::Error::other("expected BASE_BTF OUTPUT_BTF"));
    }
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(arguments[1].as_bytes())?;
    // SAFETY: Constructors receive a terminated path and a live base BTF. The
    // split object drops first, retaining its borrowed base throughout use.
    let base = Btf::owned(unsafe { btf__parse_raw(path.as_ptr()) })?;
    let btf = Btf::owned(unsafe { btf__new_empty_split(base.raw()) })?;
    // SAFETY: Mutations use the exclusively owned split BTF and IDs returned
    // by that object or its live base. All names are terminated static strings.
    unsafe {
        let common = checked(btf__find_by_name_kind(
            base.raw(),
            c"bpf_struct_ops_common_value".as_ptr(),
            4,
        ))?;
        let common_type =
            NonNull::new(btf__type_by_id(base.raw(), common as u32).cast_mut())
                .ok_or_else(|| std::io::Error::other("missing common value"))?;
        let data_offset = common_type.as_ref().size.next_multiple_of(64);
        if data_offset != 64 {
            return Err(std::io::Error::other("unexpected BPF common layout"));
        }
        let scalar =
            checked(btf__add_int(btf.raw(), c"sigbpf_scalar".as_ptr(), 8, 0))?;
        let word =
            checked(btf__add_int(btf.raw(), c"sigbpf_channel".as_ptr(), 4, 0))?;
        let condition = checked(btf__add_struct(
            btf.raw(),
            c"sigbpf_condition".as_ptr(),
            size_of::<types::Condition>() as u32,
        ))?;
        for (name, id, offset) in [
            (c"mask", scalar, offset_of!(types::Condition, mask)),
            (c"value", scalar, offset_of!(types::Condition, value)),
            (c"argument", word, offset_of!(types::Condition, argument)),
            (c"reserved", word, offset_of!(types::Condition, reserved)),
        ] {
            field(&btf, name, id, offset as u32)?;
        }
        let projection = checked(btf__add_struct(
            btf.raw(),
            c"sigbpf_projection".as_ptr(),
            size_of::<types::Projection>() as u32,
        ))?;
        for (name, id, offset) in [
            (c"mask", scalar, offset_of!(types::Projection, mask)),
            (c"value", word, offset_of!(types::Projection, value)),
            (c"shift", word, offset_of!(types::Projection, shift)),
        ] {
            field(&btf, name, id, offset as u32)?;
        }
        let conditions =
            checked(btf__add_array(btf.raw(), word, condition, 4))?;
        let projections =
            checked(btf__add_array(btf.raw(), word, projection, 4))?;
        let rule = checked(btf__add_struct(
            btf.raw(),
            c"sigbpf_rule".as_ptr(),
            size_of::<types::Rule>() as u32,
        ))?;
        for (name, id, offset) in [
            (
                c"conditions",
                conditions,
                offset_of!(types::Rule, conditions),
            ),
            (
                c"projections",
                projections,
                offset_of!(types::Rule, projections),
            ),
            (c"expected", scalar, offset_of!(types::Rule, expected)),
            (
                c"condition_count",
                word,
                offset_of!(types::Rule, condition_count),
            ),
            (
                c"projection_count",
                word,
                offset_of!(types::Rule, projection_count),
            ),
        ] {
            field(&btf, name, id, offset as u32)?;
        }
        let rules = checked(btf__add_array(
            btf.raw(),
            word,
            rule,
            types::MAX_RULES as u32,
        ))?;
        let prototype = checked(btf__add_func_proto(btf.raw(), scalar))?;
        for name in [c"state", c"input", c"auxiliary", c"metadata", c"lane"] {
            checked(btf__add_func_param(btf.raw(), name.as_ptr(), scalar))?;
        }
        let pointer = checked(btf__add_ptr(btf.raw(), prototype))?;
        let operations = checked(btf__add_struct(
            btf.raw(),
            c"sigbpf_ops".as_ptr(),
            size_of::<abi::Operations>() as u32,
        ))?;
        for (name, id, offset) in [
            (c"hold", pointer, offset_of!(abi::Operations, hold)),
            (c"paired", pointer, offset_of!(abi::Operations, paired)),
            (c"channel", word, offset_of!(abi::Operations, channel)),
            (c"reserved", word, offset_of!(abi::Operations, reserved)),
            (
                c"transition",
                pointer,
                offset_of!(abi::Operations, transition),
            ),
            (c"rule_count", word, offset_of!(abi::Operations, rule_count)),
            (
                c"rule_reserved",
                word,
                offset_of!(abi::Operations, rule_reserved),
            ),
            (c"rules", rules, offset_of!(abi::Operations, rules)),
        ] {
            field(&btf, name, id, offset as u32)?;
        }
        let bytes = (data_offset + size_of::<abi::Operations>() as u32)
            .next_multiple_of(64);
        checked(btf__add_struct(
            btf.raw(),
            c"bpf_struct_ops_sigbpf_ops".as_ptr(),
            bytes,
        ))?;
        field(&btf, c"common", common, 0)?;
        field(&btf, c"data", operations, data_offset)?;
        checked(btf__add_func(
            btf.raw(),
            c"sigbpf_hold_stub".as_ptr(),
            1,
            prototype,
        ))?;
        checked(btf__add_func(
            btf.raw(),
            c"sigbpf_pair_stub".as_ptr(),
            1,
            prototype,
        ))?;
        checked(btf__add_func(
            btf.raw(),
            c"sigbpf_transition_stub".as_ptr(),
            1,
            prototype,
        ))?;
        let mut size = 0;
        let data = btf__raw_data(btf.raw(), &mut size);
        if data.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        std::fs::write(
            &arguments[2],
            std::slice::from_raw_parts(data.cast::<u8>(), size as usize),
        )?;
    }
    Ok(())
}
unsafe fn field(btf: &Btf, name: &CStr, id: c_int, offset: u32) -> Result<()> {
    // SAFETY: The caller is constructing the last struct in this live object;
    // its field type ID belongs to the same BTF/base and the offset is in
    // range.
    checked(unsafe {
        btf__add_field(btf.raw(), name.as_ptr(), id, offset * 8, 0)
    })?;
    Ok(())
}
