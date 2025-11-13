use super::work_id::RawWorkId;

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    #[link_name = "wasm-direct::runtime::abort"]
    safe fn __abort(work_id: RawWorkId);

    #[link_name = "wasm-direct::runtime::is-terminated"]
    safe fn __is_terminated(work_id: RawWorkId) -> bool;

    #[link_name = "wasm-direct::runtime::wake"]
    safe fn __wake(work_id: RawWorkId);
}

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    #[link_name = "wasm-direct::runtime::current::abort"]
    safe fn __abort_current();

    #[link_name = "wasm-direct::runtime::current::id"]
    safe fn __id() -> RawWorkId;

    #[link_name = "wasm-direct::runtime::current::wake"]
    safe fn __wake_current();

    #[link_name = "wasm-direct::runtime::current::will-abort"]
    safe fn __will_abort() -> bool;

    #[link_name = "wasm-direct::runtime::current::will-wake"]
    safe fn __will_wake() -> bool;
}

#[inline]
pub fn abort(work_id: RawWorkId) {
    self::__abort(work_id)
}

#[inline]
pub fn abort_current() {
    self::__abort_current()
}

#[inline]
pub fn id() -> RawWorkId {
    self::__id()
}

#[inline]
pub fn is_terminated(work_id: RawWorkId) -> bool {
    self::__is_terminated(work_id)
}

#[inline]
pub fn wake(work_id: RawWorkId) {
    self::__wake(work_id)
}

#[inline]
pub fn wake_current() {
    self::__wake_current()
}

#[inline]
pub fn will_abort() -> bool {
    self::__will_abort()
}

#[inline]
pub fn will_wake() -> bool {
    self::__will_wake()
}
