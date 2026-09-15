#![cfg(feature = "example-runtime")]

use wasm_direct_core::{
    builtins::{clock, fs, pipe},
    error::ErrorKind,
    path::PathBuf,
};

#[test]
fn blocking_builtins_preserve_errors_and_read_kernel_limits() {
    wasm_direct_core::entrypoint(|| {
        wasm_direct_core::block_on(async {
            let before = clock::wall_clock_now().await?;
            let limit = pipe::get_max_pipe_size().await?;
            assert!(limit.is_positive());
            assert_eq!(pipe::get_max_pipe_size().await?, limit);
            let temporary = PathBuf::try_from("/tmp")?;
            fs::mkdir(&temporary, wasm_direct_core::fs::DIR_MODE, true).await?;
            let invalid = PathBuf::try_from("/dev/null/dynmodel-child")?;
            let error =
                fs::mkdir(&invalid, wasm_direct_core::fs::DIR_MODE, true)
                    .await
                    .unwrap_err();
            assert_eq!(error.kind(), &ErrorKind::NotADirectory);
            assert!(clock::wall_clock_now().await? >= before);
            Ok(())
        });
        0
    });
}
