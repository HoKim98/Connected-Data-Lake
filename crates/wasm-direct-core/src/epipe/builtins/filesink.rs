use serde::{Deserialize, Serialize};

use crate::{
    buf::Buf,
    debug::DebugCounter,
    fs,
    path::PathBuf,
    primitive::{Primitive, UnsignedPrimitive},
    result::Result,
};

use super::super::{
    EPipeBuf, EPipeBufQueue, ElementResult, StaticElement, static_element,
};

#[inline]
const fn default_create() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FileSinkTemplate {
    #[serde(default = "default_create")]
    pub create: bool,

    pub path: PathBuf,

    #[serde(default)]
    pub mkdir: bool,
}

#[static_element(crate_name = "crate")]
pub struct FileSink {
    counter: DebugCounter,
    file: Option<fs::File>,
    offset: i64,
}

impl StaticElement for FileSink {
    type Template = FileSinkTemplate;

    const NUM_SINKS: usize = 0;
    const NUM_SRCS: usize = 1;

    #[inline]
    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template {
            create,
            ref path,
            mkdir,
        } = template;

        // get sources
        let [_src] = srcs;

        // get sinks
        let [] = sinks;

        // open a file
        let file = if create {
            fs::File::create(&path, mkdir).await?
        } else {
            let options = fs::FileOptions::default().write_only();
            fs::File::open(&path, options).await?
        };

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/fdsink").await,
            file: Some(file),
            offset: 0,
        })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self {
            ref mut counter,
            ref mut file,
            ref mut offset,
        } = self;

        // get sources
        let [src] = srcs;

        // get sinks
        let [] = sinks;

        // do nothing if the file is closed
        let f = match file.take() {
            Some(file) => file,
            None => return Ok(ElementResult::Terminate),
        };

        // read a chunk
        match src {
            Some(chunk) => {
                // do nothing if the chunk is empty
                if chunk.is_empty() {
                    *file = Some(f);
                    return Ok(ElementResult::Consumed);
                }

                // write the complete chunk
                let src = chunk.as_slice();
                let mut sent = 0;
                while sent < src.len() {
                    let remaining = &src[sent..];
                    let write =
                        counter.with(|| f.write_to(*offset, remaining)).await?;
                    if write == 0 {
                        f.close().await?;
                        counter.print().await;
                        crate::error::bail!(
                            WriteZero,
                            "failed to write the complete file-sink chunk"
                        )
                    }

                    *offset += write.to_signed();
                    sent = sent.saturating_add(write.to_usize_or_max());
                }

                *file = Some(f);
                Ok(ElementResult::Consumed)
            }
            // empty buffer
            None => {
                // fuse
                f.close().await?;
                counter.print().await;
                Ok(ElementResult::Consumed)
            }
        }
    }
}

#[cfg(all(
    test,
    feature = "runtime",
    feature = "std",
    not(feature = "debug-counter")
))]
mod tests {
    use ::std::{os::fd::IntoRawFd, vec};
    use core::{
        ffi::c_void,
        future::Future,
        pin::Pin,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        task::{Context, Poll},
    };

    use super::*;
    use crate::{
        buf::BufDyn,
        builtins::pipe::{self, Pipe, PipeModule},
        default::TryDefault,
        edma::link::LinkGuard,
        error::{ErrorKind, error},
        fd::{FromRawFd, OwnedFd, RawFd},
        fs::FileMetadata,
        pipe::Pipe2,
        runtime::{LocalRuntime, WorkHandle, WorkId, WorkModule},
    };

    static PARTIAL_THEN_ZERO: AtomicBool = AtomicBool::new(false);
    static WRITE_COUNT: AtomicUsize = AtomicUsize::new(0);
    static CLOSE_COUNT: AtomicUsize = AtomicUsize::new(0);

    #[derive(Default)]
    struct ScriptedPipe {
        guard: Option<LinkGuard<dyn PipeModule>>,
    }

    impl Future for ScriptedPipe {
        type Output = ();

        #[inline]
        fn poll(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            Poll::Pending
        }
    }

    impl WorkHandle for ScriptedPipe {}

    impl WorkModule for ScriptedPipe {
        #[inline]
        fn start(&mut self, id: WorkId) -> Result<()> {
            let guard = unsafe { pipe::__link_runtime(id, self)? };
            self.guard = Some(guard);
            Ok(())
        }
    }

    impl Pipe for ScriptedPipe {
        #[inline]
        async fn close(&self, fd: RawFd) -> Result<()> {
            CLOSE_COUNT.fetch_add(1, Ordering::SeqCst);
            drop(unsafe {
                <::std::fs::File as ::std::os::fd::FromRawFd>::from_raw_fd(fd)
            });
            Ok(())
        }

        #[inline]
        async fn copy_piped(
            &self,
            _src: RawFd,
            _src_offset: i64,
            _dst: RawFd,
            _dst_offset: i64,
            _count: u64,
        ) -> Result<u64> {
            Err(error!(Unsupported, "scripted pipe does not copy"))
        }

        #[inline]
        async fn get_max_pipe_size(&self) -> Result<i32> {
            Err(error!(Unsupported, "scripted pipe has no capacity"))
        }

        #[inline]
        async fn get_pipe_size(&self, _fd: RawFd) -> Result<i32> {
            Err(error!(Unsupported, "scripted pipe has no capacity"))
        }

        #[inline]
        async fn pipe2_raw(&self, _size: i32) -> Result<Pipe2<RawFd, RawFd>> {
            Err(error!(Unsupported, "scripted pipe cannot create pipes"))
        }

        #[inline]
        async unsafe fn pread_raw(
            &self,
            _src: RawFd,
            _src_offset: i64,
            _dst: *mut c_void,
            _count: u64,
            _nonblock: bool,
        ) -> Result<u64> {
            Err(error!(Unsupported, "scripted pipe does not read"))
        }

        #[inline]
        async unsafe fn pwrite_raw(
            &self,
            _src: *const c_void,
            _dst: RawFd,
            _dst_offset: i64,
            count: u64,
            _nonblock: bool,
        ) -> Result<u64> {
            let call = WRITE_COUNT.fetch_add(1, Ordering::SeqCst);
            if PARTIAL_THEN_ZERO.load(Ordering::SeqCst) {
                match call {
                    0 => Ok(count.min(2)),
                    _ => Ok(0),
                }
            } else {
                Ok(count)
            }
        }

        #[inline]
        async unsafe fn read_raw(
            &self,
            _src: RawFd,
            _dst: *mut c_void,
            _count: u64,
            _nonblock: bool,
        ) -> Result<u64> {
            Err(error!(Unsupported, "scripted pipe does not read"))
        }

        #[inline]
        async fn splice(
            &self,
            _src: RawFd,
            _src_offset: i64,
            _dst: RawFd,
            _dst_offset: i64,
            _count: u64,
            _nonblock: bool,
        ) -> Result<u64> {
            Err(error!(Unsupported, "scripted pipe does not splice"))
        }

        #[inline]
        async unsafe fn write_raw(
            &self,
            _src: *const c_void,
            _dst: RawFd,
            _count: u64,
            _nonblock: bool,
        ) -> Result<u64> {
            Err(error!(Unsupported, "scripted pipe does not write"))
        }
    }

    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    #[test]
    fn empty_chunk_keeps_file_until_end_of_stream() {
        PARTIAL_THEN_ZERO.store(false, Ordering::SeqCst);
        WRITE_COUNT.store(0, Ordering::SeqCst);
        CLOSE_COUNT.store(0, Ordering::SeqCst);

        let mut runtime = LocalRuntime::try_default().unwrap();
        runtime.spawn_local_module(ScriptedPipe::default()).unwrap();
        runtime.block_on(async {
            let fd = ::tempfile::tempfile().unwrap().into_raw_fd();
            let file = fs::File {
                fd: unsafe { OwnedFd::from_raw_fd(fd).unwrap() },
                metadata: FileMetadata::PIPE,
            };
            let mut sink = FileSink {
                counter: DebugCounter::new("epipe/filesink-test").await,
                file: Some(file),
                offset: 0,
            };
            let mut pool = EPipeBufQueue::new(8, 1).unwrap();
            let empty = pool.try_alloc().unwrap().freeze();
            let mut no_sinks = [];

            let result = sink.call([Some(empty)], &mut no_sinks).await.unwrap();
            assert!(matches!(result, ElementResult::Consumed));
            assert!(sink.file.is_some());
            assert_eq!(WRITE_COUNT.load(Ordering::SeqCst), 0);
            assert_eq!(CLOSE_COUNT.load(Ordering::SeqCst), 0);

            let mut chunk = pool.try_alloc().unwrap();
            chunk.extend_from_slice(b"payload").unwrap();
            let result = sink
                .call([Some(chunk.freeze())], &mut no_sinks)
                .await
                .unwrap();
            assert!(matches!(result, ElementResult::Consumed));
            assert_eq!(sink.offset, 7);
            assert_eq!(WRITE_COUNT.load(Ordering::SeqCst), 1);

            let result = sink.call([None], &mut no_sinks).await.unwrap();
            assert!(matches!(result, ElementResult::Consumed));
            assert!(sink.file.is_none());
            assert_eq!(CLOSE_COUNT.load(Ordering::SeqCst), 1);
        });
    }

    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    #[test]
    fn partial_write_followed_by_zero_is_an_error() {
        PARTIAL_THEN_ZERO.store(true, Ordering::SeqCst);
        WRITE_COUNT.store(0, Ordering::SeqCst);
        CLOSE_COUNT.store(0, Ordering::SeqCst);

        let mut runtime = LocalRuntime::try_default().unwrap();
        runtime.spawn_local_module(ScriptedPipe::default()).unwrap();
        runtime.block_on(async {
            let fd = ::tempfile::tempfile().unwrap().into_raw_fd();
            let file = fs::File {
                fd: unsafe { OwnedFd::from_raw_fd(fd).unwrap() },
                metadata: FileMetadata::PIPE,
            };
            let mut sink = FileSink {
                counter: DebugCounter::new("epipe/filesink-test").await,
                file: Some(file),
                offset: 0,
            };
            let mut pool = EPipeBufQueue::new(8, 1).unwrap();
            let mut chunk = pool.try_alloc().unwrap();
            chunk.extend_from_slice(b"payload").unwrap();
            let mut no_sinks = [];

            let error =
                match sink.call([Some(chunk.freeze())], &mut no_sinks).await {
                    Err(error) => error,
                    Ok(_) => panic!("write zero must be refused"),
                };
            assert_eq!(error.kind(), &ErrorKind::WriteZero);
            assert!(sink.file.is_none());
            assert_eq!(sink.offset, 2);
            assert_eq!(WRITE_COUNT.load(Ordering::SeqCst), 2);
            assert_eq!(CLOSE_COUNT.load(Ordering::SeqCst), 1);
        });
    }
}
