#[path = "../types.rs"]
mod types;
#[path = "../engine.rs"]
mod engine;

use std::{alloc::{GlobalAlloc, Layout, System}, env, fs, io, ptr::NonNull, time::Instant};
struct Memory;
unsafe impl engine::Memory for Memory {
    fn allocate(&self, layout: Layout) -> Option<NonNull<u8>> {
        NonNull::new(unsafe { System.alloc(layout) })
    }
    unsafe fn release(&self, pointer: NonNull<u8>, layout: Layout) {
        unsafe { System.dealloc(pointer.as_ptr(), layout) };
    }
}
fn main() -> io::Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 3 { return Err(io::Error::other("image rules steps")); }
    let image = fs::read(&args[0])?;
    let bytes = fs::read(&args[1])?;
    let rules = bytes.chunks(176).map(types::Rule::from_le_bytes).collect::<Option<Vec<_>>>()
        .ok_or(io::ErrorKind::InvalidData)?;
    let options = types::Options { steps: args[2].parse().map_err(io::Error::other)?, ..Default::default() };
    let started = Instant::now();
    let result = engine::synthesize_with(&image, &rules, options, &Memory, &mut |_| true);
    println!("{{\"status\":{},\"instruction\":{},\"nodes\":{},\"paths\":{},\"steps\":{},\"seconds\":{}}}",
        result.status, result.instruction, result.nodes, result.paths, result.steps, started.elapsed().as_secs_f64());
    Ok(())
}
