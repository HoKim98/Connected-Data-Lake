use alloc::{string::String, vec::Vec};
use core::cmp::Ordering;
use serde::Serialize;
use serde_json::{Value, json};
use wasm_direct_core::{error::ErrorKind, result::Result};

/// A directory entry and the status returned by its filesystem.
#[derive(Serialize)]
pub(super) struct Entry {
    pub name: String,
    pub directory: bool,
    pub size: Option<u64>,
    pub modified: Option<i64>,
}

#[derive(Clone, Copy)]
pub(super) struct Sort {
    key: &'static str,
    descending: bool,
}

impl Sort {
    pub(super) fn parse(request: &Value) -> Result<Self> {
        let key = match request.get("sort") {
            None => "name",
            Some(value) => match value.as_str() {
                Some("name") => "name",
                Some("size") => "size",
                Some("modified") => "modified",
                Some("type") => "type",
                _ => return Err(ErrorKind::InvalidInput.into()),
            },
        };
        let descending = request
            .get("descending")
            .map(|value| value.as_bool().ok_or(ErrorKind::InvalidInput))
            .transpose()?
            .unwrap_or(false);
        Ok(Self { key, descending })
    }

    pub(super) fn value(self) -> Value {
        json!({"key":self.key,"direction":if self.descending {-1} else {1}})
    }

    #[cfg(not(windows))]
    pub(super) fn metadata(self) -> bool {
        matches!(self.key, "size" | "modified")
    }

    pub(super) fn page(
        self,
        entries: Vec<Entry>,
        offset: usize,
        limit: usize,
    ) -> Vec<Entry> {
        let end = offset.saturating_add(limit).min(entries.len());
        if offset >= end {
            return Vec::new();
        }
        // Compute ordering keys once. Select the page's position in the
        // whole directory, then sort only the entries it contains.
        let mut entries = entries
            .into_iter()
            .map(|entry| {
                let name = entry.name.to_lowercase();
                let kind = if self.key == "type" {
                    if entry.directory {
                        "폴더".into()
                    } else {
                        file_type(&name)
                    }
                } else {
                    String::new()
                };
                let value = if self.key == "size" {
                    entry.size
                } else {
                    entry.modified.and_then(|time| u64::try_from(time).ok())
                };
                (entry, name, kind, value.unwrap_or(0))
            })
            .collect::<Vec<_>>();
        type KeyedEntry = (Entry, String, String, u64);
        let compare =
            |(a, name_a, kind_a, value_a): &KeyedEntry,
             (b, name_b, kind_b, value_b): &KeyedEntry| {
                b.directory
                    .cmp(&a.directory)
                    .then_with(|| {
                        let primary = match self.key {
                            "name" => compare_names(
                                name_a.as_bytes(),
                                name_b.as_bytes(),
                            ),
                            "type" => kind_a.cmp(kind_b),
                            _ => value_a.cmp(value_b),
                        };
                        if self.descending {
                            primary.reverse()
                        } else {
                            primary
                        }
                    })
                    .then_with(|| {
                        compare_names(name_a.as_bytes(), name_b.as_bytes())
                    })
                    .then_with(|| a.name.cmp(&b.name))
            };
        if end < entries.len() {
            entries.select_nth_unstable_by(end, compare);
        }
        let head = &mut entries[..end];
        if offset != 0 {
            head.select_nth_unstable_by(offset, compare);
        }
        head[offset..].sort_by(compare);
        entries
            .into_iter()
            .skip(offset)
            .take(end - offset)
            .map(|(entry, _, _, _)| entry)
            .collect()
    }
}

/// Compares digit runs by value without an integer width limit.
fn compare_names(mut a: &[u8], mut b: &[u8]) -> Ordering {
    while let (Some(left), Some(right)) = (a.first(), b.first()) {
        let (order, left_len, right_len) =
            if left.is_ascii_digit() && right.is_ascii_digit() {
                let left_len =
                    a.iter().take_while(|byte| byte.is_ascii_digit()).count();
                let right_len =
                    b.iter().take_while(|byte| byte.is_ascii_digit()).count();
                let left_zeroes = a[..left_len]
                    .iter()
                    .take_while(|byte| **byte == b'0')
                    .count();
                let right_zeroes = b[..right_len]
                    .iter()
                    .take_while(|byte| **byte == b'0')
                    .count();
                let left = &a[left_zeroes..left_len];
                let right = &b[right_zeroes..right_len];
                (
                    left.len().cmp(&right.len()).then_with(|| left.cmp(right)),
                    left_len,
                    right_len,
                )
            } else {
                (left.cmp(right), 1, 1)
            };
        if order != Ordering::Equal {
            return order;
        }
        a = &a[left_len..];
        b = &b[right_len..];
    }
    a.len().cmp(&b.len())
}

fn file_type(name: &str) -> String {
    let extension = name.rsplit('.').next().unwrap_or_default();
    for (extensions, label) in [
        ("png jpg jpeg gif webp avif bmp ico svg", "이미지"),
        ("mp4 webm mov mkv avi", "동영상"),
        ("mp3 wav ogg opus m4a flac aac", "오디오"),
        ("zip tar gz tgz bz2 xz 7z rar", "압축 파일"),
        ("pdf", "PDF 문서"),
        ("doc docx odt txt md rtf", "문서"),
        ("xls xlsx ods csv parquet", "데이터"),
        ("ppt pptx odp", "프레젠테이션"),
        (
            "js ts jsx tsx rs py c h cpp go java sh yaml yml json html css toml",
            "소스 코드",
        ),
        ("poly wasm safetensors onnx pt gguf", "모델 · 프로그램"),
    ] {
        if extensions.split(' ').any(|value| value == extension) {
            return label.into();
        }
    }
    if extension.is_empty() {
        "파일".into()
    } else {
        alloc::format!("{} 파일", extension.to_uppercase())
    }
}
