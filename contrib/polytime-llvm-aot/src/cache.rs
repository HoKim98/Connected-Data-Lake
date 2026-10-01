//! 방출한 공유 객체를 디스크에 두고 다시 쓴다.
//!
//! 열쇠는 `stamp` 하나다. 입력 경로, 입력 크기, 입력 수정 시각, 이 실행
//! 파일의 크기와 수정 시각, 방출 선택지를 한 문장으로 잇고 FNV-1a 로 접는다.
//! 실행 파일을 다시 빌드하면 열쇠가 바뀌므로 언제나 지금 방출기의 결과를
//! 쓴다.
//!
//! 조각 객체는 `parts/` 아래에 조각 문장의 지문으로 둔다 ([`part_stamp`]). 지문은
//! 조각 문장, 파이프라인, CPU, LLVM 판과 선택지에서 나오므로 방출기나 게스트가
//! 바뀌어도 문장이 같은 조각은 다시 컴파일하지 않는다.

use ::std::{
    format,
    fs,
    path::{Path, PathBuf},
    string::String,
    time::UNIX_EPOCH,
};

/// 캐시 디렉터리.
///
/// `POLYTIME_LLVM_AOT_CACHE` 가 경로면 그 경로를 쓰고, `off` 나 `0` 이면 캐시를 끈다.
/// 이 변수가 없으면 `$XDG_CACHE_HOME/polytime-llvm-aot`, 그다음
/// `$HOME/.cache/polytime-llvm-aot` 를 쓰고, 두 변수가 모두 비면 캐시를 끈다.
pub(crate) fn directory() -> Option<PathBuf> {
    let set = |name: &str| ::std::env::var_os(name).filter(|value| !value.is_empty());
    match set("POLYTIME_LLVM_AOT_CACHE") {
        Some(value) if value == "off" || value == "0" => None,
        Some(value) => Some(PathBuf::from(value)),
        None => set("XDG_CACHE_HOME")
            .map(|home| PathBuf::from(home).join("polytime-llvm-aot"))
            .or_else(|| {
                set("HOME").map(|home| PathBuf::from(home).join(".cache").join("polytime-llvm-aot"))
            }),
    }
}

fn describe(path: &Path, key: &mut String) {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    key.push_str(&canonical.to_string_lossy());
    if let Ok(metadata) = fs::metadata(path) {
        let modified = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        key.push_str(&format!("|{}|{modified}|", metadata.len()));
    }
}

/// 입력과 선택지에서 열쇠를 만든다.
pub(crate) fn stamp(poly: &Path, choices: &str) -> u64 {
    let mut key = String::new();
    self::describe(poly, &mut key);
    if let Ok(exe) = ::std::env::current_exe() {
        self::describe(&exe, &mut key);
    }
    key.push_str(choices);
    let mut folded = 0xcbf2_9ce4_8422_2325_u64;
    for byte in key.bytes() {
        folded ^= u64::from(byte);
        folded = folded.wrapping_mul(0x0000_0100_0000_01b3);
    }
    folded
}

/// 열쇠 하나의 캐시 파일 경로.
pub(crate) fn entry(dir: &Path, poly: &Path, stamp: u64) -> PathBuf {
    let stem = poly
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("guest"));
    dir.join(format!("{stem}-{stamp:016x}.so"))
}

/// 새 방출물을 캐시에 넣는다. 넣는 일이 실패해도 방출 결과는 그대로다.
pub(crate) fn store(built: &Path, cached: &Path) {
    let Some(dir) = cached.parent() else {
        return;
    };
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    let part = cached.with_extension(format!("part{}", ::std::process::id()));
    if fs::copy(built, &part).is_ok() && fs::rename(&part, cached).is_err() {
        let _ = fs::remove_file(&part);
    }
}

/// 조각 객체 디렉터리.
pub(crate) fn parts_directory(dir: &Path) -> PathBuf {
    dir.join("parts")
}

/// 조각 문장 하나의 지문. 서로 다른 두 접기(바이트 FNV-1a, 8 바이트 곱셈 섞기)와
/// 길이를 잇는다.
pub(crate) fn part_stamp(text: &str, choices: &str, pipeline: &str) -> String {
    let mut first = 0xcbf2_9ce4_8422_2325_u64;
    let mut second = 0x9e37_79b9_7f4a_7c15_u64;
    let mut feed = |bytes: &[u8]| {
        for byte in bytes {
            first ^= u64::from(*byte);
            first = first.wrapping_mul(0x0000_0100_0000_01b3);
        }
        let mut words = bytes.chunks_exact(8);
        for word in words.by_ref() {
            let mut held = [0_u8; 8];
            held.copy_from_slice(word);
            second = (second ^ u64::from_le_bytes(held)).wrapping_mul(0xff51_afd7_ed55_8ccd);
            second ^= second >> 29;
        }
        for byte in words.remainder() {
            second = (second ^ u64::from(*byte)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        }
        second ^= second >> 31;
    };
    feed(text.as_bytes());
    feed(b"|");
    feed(choices.as_bytes());
    feed(b"|");
    feed(pipeline.as_bytes());
    format!("{first:016x}{second:016x}-{:x}", text.len())
}

/// 조각 객체 디렉터리가 담는 파일 수 상한. 넘으면 오래 쓰지 않은 것부터 지워
/// 상한의 4 분의 3 으로 줄인다.
const PART_LIMIT: usize = 8192;

/// 다시 쓴 조각 객체의 수정 시각을 지금으로 둔다. 정리가 최근에 쓴 객체를 남긴다.
pub(crate) fn touch(path: &Path) {
    if let Ok(file) = fs::File::options().write(true).open(path) {
        let _ = file.set_modified(::std::time::SystemTime::now());
    }
}

/// 조각 객체 디렉터리를 상한 아래로 줄인다.
pub(crate) fn prune(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut listed: ::std::vec::Vec<(::std::time::SystemTime, PathBuf)> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().extension().is_some_and(|extension| extension == "o"))
        .filter_map(|entry| {
            let modified = entry.metadata().ok()?.modified().ok()?;
            Some((modified, entry.path()))
        })
        .collect();
    if listed.len() <= PART_LIMIT {
        return;
    }
    listed.sort();
    let remove = listed.len() - PART_LIMIT * 3 / 4;
    for (_, path) in listed.into_iter().take(remove) {
        let _ = fs::remove_file(path);
    }
}
