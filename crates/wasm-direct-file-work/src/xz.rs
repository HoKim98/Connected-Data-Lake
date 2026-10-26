//! XZ stream state owned by one file worker.
use lzma_rust2::{Action, Status, XzStream};

use crate::consts::*;

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
// Input and output extents are lent for one call; the decoder retains only
// its dictionary and stream framing until the caller finishes this file.
pub(super) unsafe fn run(
    operation: usize,
    context: usize,
    input: &[u8],
    output: &mut [u8],
) -> usize {
    const { assert!(size_of::<XzStream>() <= CONTEXT_PART_BYTES) };
    let pointer = context as *mut XzStream;
    if operation == XZ_START {
        // SAFETY: START receives the unused, aligned worker context.
        unsafe { pointer.write(XzStream::new(true)) };
        return 1;
    }
    // SAFETY: START initialized this instance and END consumes it once.
    let stream = unsafe { &mut *pointer };
    if operation == XZ_END {
        let finished =
            stream
                .process(&[], output, Action::Finish)
                .is_ok_and(|result| {
                    result.status == Status::StreamEnd
                        && result.bytes_produced == 0
                });
        // SAFETY: the host makes no further calls after END.
        unsafe { pointer.drop_in_place() };
        return usize::from(finished);
    }
    let Ok(result) =
        stream.process(input, &mut output[DECODE_HEADER..], Action::Run)
    else {
        return 0;
    };
    output[..DECODE_HEADER]
        .copy_from_slice(&(result.bytes_consumed as u32).to_le_bytes());
    DECODE_HEADER + result.bytes_produced
}
