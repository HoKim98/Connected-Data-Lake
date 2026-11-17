//! The external items of Linux that `Controller` must use.

// 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지
// 검증해야 하며" and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern
// import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core
// 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한
// 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: a mount writes a shorter file in place, as an editor saves one, so
// the `RESIZE` command sets the size of a file. wasm-direct-core offers no
// work that sets the size of a file: its builtins are clock, epipe, fs,
// fs_stream, pipe, process, process_pipe, socket, socket_stream, stdio and
// time, and its `FileOptions::truncate` opens a file at zero bytes alone. Its
// process route starts truncate(1) for each resize: 1,560 us a resize from
// 4 KiB to 2 KiB and back on this host against 1,453 us of an empty start, 20
// starts each, and 8,225 us to set a file of 64 MiB to 32 MiB, ten runs. Its
// file route reads the kept head into memory, opens the file with `O_TRUNC`
// and writes the head back: 96,974 us and 32 MiB of memory to set a file of
// 64 MiB to 32 MiB (two dd copies of 32 MiB from a warm cache, ten runs).
// ftruncate(2) answers the small resize in 28 us a call (strace -T, 20 calls)
// and the large one in 5,201 us (ten calls).
unsafe extern "C" {
    /// Sets the size of the file of the descriptor `fd` to `length` bytes,
    /// or answers -1 on a failure (ftruncate(2)).
    pub(crate) unsafe fn ftruncate(fd: i32, length: i64) -> i32;
}
