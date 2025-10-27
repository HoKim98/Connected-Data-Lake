use std::{
    fmt,
    io::{self, Cursor, Seek},
};

use wasm_direct_async_runtime::{
    buf::{Buf, BufDyn},
    fd, ops,
};
use wasm_direct_plugin_sdk::fs::{
    BufFile, DynFile, File, FileKind, FileMode, FileState, Metadata,
    filter::{FileFilter, FileFilterState},
};
use wasm_direct_utils::{dma_len, host_len};

#[derive(Debug)]
struct TestFile<B> {
    buf: B,
    buf_pos: u64,
    kind: FileKind<Cursor<B>>,
    len: u64,
    offset: u64,
}

impl<B> FileState for TestFile<B>
where
    B: fmt::Debug + Send + Sync,
{
    type External = Cursor<B>;

    fn direct(&self) -> bool {
        false
    }

    fn fd(&self) -> Option<fd::AnyFd> {
        None
    }

    fn kind(&self) -> &FileKind<Self::External> {
        &self.kind
    }

    fn metadata(&self) -> Option<Metadata> {
        None
    }

    fn mode(&self) -> &FileMode {
        static MODE: FileMode = FileMode::read_only();
        &MODE
    }

    fn offset(&self) -> u64 {
        self.offset
    }

    fn set_len_unchecked(&mut self, len: u64) {
        self.len = len
    }

    fn set_offset_unchecked(&mut self, pos: u64) {
        self.offset = pos
    }
}

impl<B> BufFile<B> for TestFile<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
{
    fn buf_mut_raw(&mut self) -> &mut B {
        &mut self.buf
    }

    fn buf_pos(&self) -> u64 {
        self.buf_pos
    }

    fn buf_raw(&self) -> &B {
        &self.buf
    }

    fn set_buf_pos_unchecked(&mut self, pos: u64) {
        self.buf_pos = pos
    }
}

impl<B> File<B> for TestFile<B>
where
    B: fmt::Debug + Default + BufDyn + ops::BufOp + Send + Sync,
    Cursor<B>: Seek,
{
    async fn read_external(&mut self, count: u64, _nonblock: bool) -> io::Result<u64> {
        let data = match &mut self.kind {
            FileKind::External { data } => data,
            _ => unreachable!(),
        };

        let buf = &data.get_ref().as_slice()[host_len(data.position())..];
        let len = host_len(count).min(buf.len());
        self.buf.extend_from_slice(&buf[..len]);

        data.seek_relative(len as _).unwrap();
        Ok(dma_len(len))
    }
}

impl<B> TestFile<B> {
    fn new(data: Cursor<B>) -> Self
    where
        B: Default + Buf,
    {
        let len = dma_len(data.get_ref().len());
        Self {
            buf: Default::default(),
            buf_pos: 0,
            kind: FileKind::External { data },
            len,
            offset: 0,
        }
    }
}

#[test]
fn test_simple() {
    let data = Cursor::new(b"01020304".to_vec());
    let mut file = DynFile::new(TestFile::new(data));

    #[derive(Debug)]
    struct SkipPrefixFilter;

    impl FileFilter for SkipPrefixFilter {
        fn forward<'a, 'b>(&'a self, buf: &'b [u8]) -> io::Result<FileFilterState>
        where
            'b: 'a,
        {
            match buf {
                [] => Ok(FileFilterState::more(2)),
                [_] => Ok(FileFilterState::more(1)),
                [b'0', _, ..] => Ok(FileFilterState::range(1, 2)),
                [prefix, ..] => {
                    let kind = io::ErrorKind::InvalidData;
                    let error = format!("Invalid prefix: {prefix}");
                    return Err(io::Error::new(kind, error));
                }
            }
        }
    }

    file.add_filter(SkipPrefixFilter);

    let data = ops::block_on(file.peek(3)).unwrap();
    assert_eq!(data, b"123");

    let data = ops::block_on(file.peek(2)).unwrap();
    assert_eq!(data, b"12");

    let data = ops::block_on(file.peek(4)).unwrap();
    assert_eq!(data, b"1234");

    let data = ops::block_on(file.peek(5)).unwrap();
    assert_eq!(data, b"1234");
}
