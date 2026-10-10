use alloc::string::String;
use alloc::vec::Vec;
/// Handle to a file opened through a [`DoomFileSystem`]. Only meaningful to
/// the filesystem that returned it, and only until it is passed to `close`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FileId(pub u32);

/// Everything the engine needs from the host's filesystem. The engine itself
/// reaches files through this trait alone; the host (see the `doomgeneric_fs`
/// crate) hands in an implementation, exactly like
/// [`DoomPlatform`](crate::DoomPlatform).
pub trait DoomFileSystem {
    /// Opens `path` for random-access reading.
    fn open(&mut self, path: &str) -> Option<FileId>;
    fn close(&mut self, file: FileId);
    fn len(&self, file: FileId) -> u64;
    /// Reads up to `buf.len()` bytes starting at `offset`; returns the number
    /// of bytes read (0 on error or at end of file).
    fn read_at(&self, file: FileId, offset: u64, buf: &mut [u8]) -> usize;
    /// Creates or truncates `path` and writes all of `data`.
    fn write_file(&mut self, path: &str, data: &[u8]) -> bool;
    fn remove_file(&mut self, path: &str) -> bool;
    fn rename(&mut self, from: &str, to: &str) -> bool;
    /// Whether `path` names something that exists (a directory counts).
    fn exists(&self, path: &str) -> bool;
    fn create_dir(&mut self, path: &str);
    /// Path of a scratch file called `name` in the host's temp directory.
    fn temp_path(&self, name: &str) -> String;
}

/// Reads all of `path` into memory.
pub fn read_file(fs: &mut dyn DoomFileSystem, path: &str) -> Option<Vec<u8>> {
    let file = fs.open(path)?;
    let mut data = vec![0u8; fs.len(file) as usize];
    let mut filled = 0;
    while filled < data.len() {
        let n = fs.read_at(file, filled as u64, &mut data[filled..]);
        if n == 0 {
            break;
        }
        filled += n;
    }
    data.truncate(filled);
    fs.close(file);
    Some(data)
}
