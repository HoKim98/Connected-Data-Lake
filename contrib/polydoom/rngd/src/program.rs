//! The device program: `polydoom-rngd-compile` output for the entries a run
//! calls, kept in a cache directory keyed by the source image's path, size
//! and modification time, the compiler (this executable's size and
//! modification time) and the compile settings.
//!
//! Cache layout: `program.txt` (key lines, layout numbers, one `entry=` line
//! per entry), `data.bin` (linked static data) and `<entry>.text`. A store
//! fills a sibling directory and renames it into place, so a reader sees the
//! previous program or the new one whole.

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    time::{Instant, UNIX_EPOCH},
};

use polydoom_rngd_compile::{CompileOptions, compile};

/// One lowered entry.
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub text: Vec<u8>,
    pub entry_offset: u64,
    pub register_file_bytes: u64,
    /// Native stack need; 0 when the lowering reports it dynamic.
    pub native_stack_bytes: u64,
    pub guest_stack_top: u64,
    pub indirect_entries: u64,
}

/// Everything a backend needs to place and call the entries.
#[derive(Clone, Debug)]
pub struct Program {
    pub data: Vec<u8>,
    pub linear_memory_bytes: u64,
    pub heap_base: u64,
    pub heap_end: u64,
    pub guest_stack_top: u64,
    /// Free linear range above every guest frame: mailbox, arguments, WAD.
    pub host_area: (u64, u64),
    pub entries: Vec<Entry>,
    /// Compile seconds, 0 for a cache hit.
    pub compile_seconds: f64,
    pub cache: PathBuf,
}

impl Program {
    pub fn entry(&self, name: &str) -> Result<&Entry, String> {
        self.entries
            .iter()
            .find(|entry| entry.name == name)
            .ok_or_else(|| format!("the program lacks entry {name}"))
    }
}

/// Compile settings that shape the program.
#[derive(Clone, Debug)]
pub struct Settings {
    pub names: Vec<String>,
    pub linear_memory_bytes: u64,
}

fn mtime_ns(meta: &std::fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|time| time.as_nanos())
        .unwrap_or(0)
}

fn key(poly: &Path, settings: &Settings) -> Result<String, String> {
    let meta = std::fs::metadata(poly)
        .map_err(|error| format!("{}: {error}", poly.display()))?;
    let modified = mtime_ns(&meta);
    let path =
        std::fs::canonicalize(poly).unwrap_or_else(|_| poly.to_path_buf());
    // The lowering lives in this executable (rngd-compile,
    // polytime-machine-host aarch64), so a rebuilt runner names a new
    // program.
    let (compiler_bytes, compiler_mtime) = std::env::current_exe()
        .and_then(std::fs::metadata)
        .map(|meta| (meta.len(), mtime_ns(&meta)))
        .unwrap_or((0, 0));
    Ok(format!(
        "source={}\nsource_bytes={}\nsource_mtime_ns={modified}\ncompiler_bytes={compiler_bytes}\ncompiler_mtime_ns={compiler_mtime}\nlinear={}\nentries={}\n",
        path.display(),
        meta.len(),
        settings.linear_memory_bytes,
        settings.names.join(",")
    ))
}

/// Loads the cached program when its key matches, otherwise compiles and
/// stores it.
pub fn obtain(
    poly: &Path,
    settings: &Settings,
    cache: &Path,
) -> Result<Program, String> {
    let key = key(poly, settings)?;
    if let Some(program) = load(cache, Some(&key)) {
        return Ok(program);
    }
    let bytes = std::fs::read(poly)
        .map_err(|error| format!("{}: {error}", poly.display()))?;
    let options = CompileOptions {
        linear_memory_bytes: settings.linear_memory_bytes,
        entries: settings.names.clone(),
        ..CompileOptions::default()
    };
    eprintln!(
        "polydoom-rngd: compiling {} for [{}]",
        poly.display(),
        settings.names.join(", ")
    );
    let started = Instant::now();
    let device = compile(&bytes, &options)?;
    let compile_seconds = started.elapsed().as_secs_f64();
    let mut program = Program {
        data: device.data.clone(),
        linear_memory_bytes: device.linear_memory_bytes,
        heap_base: device.heap_base,
        heap_end: device.heap_end,
        guest_stack_top: device.guest_stack_top,
        host_area: device.host_area,
        entries: device
            .functions
            .iter()
            .map(|function| Entry {
                name: function.name.clone(),
                text: function.image.text.clone(),
                entry_offset: function.image.entry_offset as u64,
                register_file_bytes: function.image.register_file_bytes as u64,
                native_stack_bytes: function
                    .image
                    .native_stack_bytes
                    .unwrap_or(0) as u64,
                guest_stack_top: function.image.guest_stack_top,
                indirect_entries: function.image.indirect_entries.len() as u64,
            })
            .collect(),
        compile_seconds,
        cache: cache.to_path_buf(),
    };
    store(cache, &key, &program)?;
    program.cache = cache.to_path_buf();
    Ok(program)
}

fn store(cache: &Path, key: &str, program: &Program) -> Result<(), String> {
    let fail =
        |error: std::io::Error| format!("cache {}: {error}", cache.display());
    let name = cache
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| {
            format!("cache {} needs a directory name", cache.display())
        })?;
    let part =
        cache.with_file_name(format!(".{name}.part-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&part);
    std::fs::create_dir_all(&part).map_err(fail)?;
    fill(&part, key, program).map_err(fail)?;
    // Swap the finished directory in. When another run swapped its own copy
    // in meanwhile, that copy stays and this one goes.
    let old =
        cache.with_file_name(format!(".{name}.old-{}", std::process::id()));
    match std::fs::rename(cache, &old) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            let _ = std::fs::remove_dir_all(&part);
            return Err(fail(error));
        }
    }
    if let Err(error) = std::fs::rename(&part, cache) {
        eprintln!(
            "polydoom-rngd: cache {} keeps the other run's program ({error})",
            cache.display()
        );
        let _ = std::fs::remove_dir_all(&part);
    }
    let _ = std::fs::remove_dir_all(&old);
    Ok(())
}

fn fill(cache: &Path, key: &str, program: &Program) -> std::io::Result<()> {
    std::fs::write(cache.join("data.bin"), &program.data)?;
    let mut text = String::from(key);
    let _ =
        writeln!(text, "linear_memory_bytes={}", program.linear_memory_bytes);
    let _ = writeln!(text, "heap_base={}", program.heap_base);
    let _ = writeln!(text, "heap_end={}", program.heap_end);
    let _ = writeln!(text, "guest_stack_top={}", program.guest_stack_top);
    let _ = writeln!(
        text,
        "host_area={} {}",
        program.host_area.0, program.host_area.1
    );
    let _ = writeln!(text, "compile_seconds={:.2}", program.compile_seconds);
    for entry in &program.entries {
        std::fs::write(
            cache.join(format!("{}.text", entry.name)),
            &entry.text,
        )?;
        let _ = writeln!(
            text,
            "entry={} {} {} {} {} {} {}",
            entry.name,
            entry.entry_offset,
            entry.register_file_bytes,
            entry.native_stack_bytes,
            entry.guest_stack_top,
            entry.indirect_entries,
            entry.text.len()
        );
    }
    std::fs::write(cache.join("program.txt"), text)
}

/// Opens a stored program directory as it stands, whatever image it came from.
pub fn open(dir: &Path) -> Result<Program, String> {
    load(dir, None).ok_or_else(|| {
        format!(
            "{} lacks a complete program (program.txt, data.bin, <entry>.text)",
            dir.display()
        )
    })
}

fn load(cache: &Path, key: Option<&str>) -> Option<Program> {
    let text = std::fs::read_to_string(cache.join("program.txt")).ok()?;
    let key = match key {
        Some(key) if text.starts_with(key) => key,
        Some(_) => return None,
        None => "",
    };
    let mut program = Program {
        data: std::fs::read(cache.join("data.bin")).ok()?,
        linear_memory_bytes: 0,
        heap_base: 0,
        heap_end: 0,
        guest_stack_top: 0,
        host_area: (0, 0),
        entries: Vec::new(),
        compile_seconds: 0.0,
        cache: cache.to_path_buf(),
    };
    for line in text[key.len()..].lines() {
        let (name, value) = line.split_once('=')?;
        let numbers: Vec<u64> = value
            .split(' ')
            .filter_map(|item| item.parse().ok())
            .collect();
        match name {
            "linear_memory_bytes" => {
                program.linear_memory_bytes = *numbers.first()?
            }
            "heap_base" => program.heap_base = *numbers.first()?,
            "heap_end" => program.heap_end = *numbers.first()?,
            "guest_stack_top" => program.guest_stack_top = *numbers.first()?,
            "host_area" => {
                program.host_area = (*numbers.first()?, *numbers.get(1)?)
            }
            "entry" => {
                let entry_name = value.split(' ').next()?.to_string();
                let text =
                    std::fs::read(cache.join(format!("{entry_name}.text")))
                        .ok()?;
                if numbers.len() < 6 || text.len() as u64 != numbers[5] {
                    return None;
                }
                program.entries.push(Entry {
                    name: entry_name,
                    text,
                    entry_offset: numbers[0],
                    register_file_bytes: numbers[1],
                    native_stack_bytes: numbers[2],
                    guest_stack_top: numbers[3],
                    indirect_entries: numbers[4],
                });
            }
            _ => {}
        }
    }
    Some(program)
}
