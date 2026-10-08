//! 방출한 공유 객체와 조각 객체를 프로세스가 붙인 wasm-direct-fs 뿌리의
//! `artifacts/aot/` 에 두고 다시 쓴다. gateway 는 `--fs-root` 를 붙이고, 그 밖의
//! 프로세스는 사용자 캐시 디렉터리의 뿌리 (`$XDG_CACHE_HOME/wasm-direct-fs`) 를
//! 붙여 쓴다.
//!
//! 공유 객체는 `artifacts/aot/<이미지 열쇠>/<선택지 지문>/module.so` 에 든다. 이미지
//! 열쇠는 이미지가 그 뿌리의 객체일 때 그 객체 열쇠이고, 그 밖에는 경로, 크기, 수정
//! 시각을 FNV-1a 로 접은 값이다. 선택지 지문은 방출 선택지와 이 실행 파일의 크기,
//! 수정 시각을 접는다. 실행 파일을 다시 빌드하면 지문이 바뀌므로 언제나 지금
//! 방출기의 결과를 쓴다.
//!
//! 조각 객체는 `artifacts/aot/parts/<조각 지문>.o` 에 든다 ([`part_stamp`]). 지문은
//! 조각 문장, 파이프라인, CPU, LLVM 판과 선택지에서 나오므로, 문장이 같은 조각은
//! 방출기나 게스트가 바뀌어도 저장한 객체를 그대로 쓴다. 링커는 조각을 객체 경로로
//! 읽는다.

use ::std::{
    format,
    fs,
    path::{Path, PathBuf},
    string::String,
    time::UNIX_EPOCH,
    vec::Vec,
};

use ::wasm_direct_fs::store::Store;

/// 공유 객체와 조각 객체가 드는 디렉터리.
const AREA: &str = "artifacts/aot";

/// 붙은 뿌리의 저장소. 프로세스가 붙인 뿌리, 그 밖에는 사용자 캐시 디렉터리의 뿌리다.
pub(crate) fn store() -> Option<&'static Store> {
    ::wasm_direct_fs::store::attached_or_default()
}

fn fold(key: &str) -> u64 {
    let mut folded = 0xcbf2_9ce4_8422_2325_u64;
    for byte in key.bytes() {
        folded ^= u64::from(byte);
        folded = folded.wrapping_mul(0x0000_0100_0000_01b3);
    }
    folded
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

/// 이미지 열쇠: 뿌리의 객체면 그 객체 열쇠, 그 밖에는 경로와 크기와 수정 시각의 접기.
fn image_key(store: &Store, poly: &Path) -> String {
    let canonical = fs::canonicalize(poly).unwrap_or_else(|_| poly.to_path_buf());
    if let Some(key) = canonical.to_str().and_then(|path| store.filesystem().object_key(path)) {
        return String::from(key);
    }
    let mut key = String::new();
    self::describe(poly, &mut key);
    format!("host-{:016x}", self::fold(&key))
}

/// 선택지와 이 실행 파일에서 지문을 만든다.
fn stamp(choices: &str) -> u64 {
    let mut key = String::new();
    if let Ok(exe) = ::std::env::current_exe() {
        self::describe(&exe, &mut key);
    }
    key.push_str(choices);
    self::fold(&key)
}

/// 이미지 하나와 선택지 하나의 공유 객체 디렉터리 이름.
pub(crate) fn directory(store: &Store, poly: &Path, choices: &str) -> String {
    format!("{AREA}/{}/{:016x}", self::image_key(store, poly), self::stamp(choices))
}

/// 저장해 둔 공유 객체를 `out` 에 옮긴다. 옮겼으면 참이다.
pub(crate) fn reuse(store: &Store, directory: &str, out: &Path) -> bool {
    store.file_path(&format!("{directory}/module.so")).is_some_and(|path| fs::copy(path, out).is_ok())
}

/// 새 방출물을 둔다. 두는 일이 실패해도 방출 결과는 그대로다.
pub(crate) fn keep(store: &Store, directory: &str, built: &Path) {
    if let Ok(bytes) = fs::read(built)
        && let Err(error) = store.write(&format!("{directory}/module.so"), bytes)
    {
        ::std::eprintln!("polytime-llvm-aot: {directory}/module.so stays unstored: {error}");
    }
}

/// 조각 지문 하나의 이름.
pub(crate) fn part_name(key: &str) -> String {
    format!("{AREA}/parts/{key}.o")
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

/// 조각 객체 디렉터리가 담는 파일 수 상한. 넘으면 먼저 쓴 것부터 지워 상한의 4 분의
/// 3 으로 줄인다.
const PART_LIMIT: usize = 8192;

/// 조각 객체 디렉터리를 상한 아래로 줄인다.
pub(crate) fn prune(store: &Store) {
    let directory = format!("{AREA}/parts");
    let Ok(names) = store.names(&directory) else {
        return;
    };
    if names.len() <= PART_LIMIT {
        return;
    }
    let mut listed: Vec<(i64, String)> = names
        .into_iter()
        .filter_map(|name| {
            let name = format!("{directory}/{}", name.rsplit('/').next().unwrap_or(&name));
            Some((store.stat(&name).ok()?.modified, name))
        })
        .collect();
    listed.sort();
    let remove = listed.len() - PART_LIMIT * 3 / 4;
    for (_, name) in listed.into_iter().take(remove) {
        let _ = store.delete(&name);
    }
}

/// 저장소 밖에서 컴파일하는 프로세스가 조각 객체를 두는 임시 디렉터리.
pub(crate) fn scratch(out: &Path) -> PathBuf {
    out.with_extension("parts")
}
