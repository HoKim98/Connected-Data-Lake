use std::collections::BTreeMap;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use rustc_span::source_map::{FileLoader, RealFileLoader};

pub struct Sources {
    roots: Vec<PathBuf>,
    assets: PathBuf,
    replacements: BTreeMap<PathBuf, Vec<(String, String)>>,
}

impl Sources {
    pub fn new(sysroot: &Path) -> io::Result<Self> {
        let assets = crate::target::assets().join("sysroot");
        let source = std::fs::read(assets.join("overlays.json"))?;
        let replacements = serde_json::from_slice(&source).map_err(io::Error::other)?;
        let mut roots = vec![
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../3rd/rust/library"),
            sysroot.join("lib/rustlib/src/rust/library"),
        ];
        if let Some(source) = std::env::var_os("POLYASM_RUST_SOURCE") {
            roots.push(PathBuf::from(source).join("library"));
        }
        if let Some(source) = std::env::var_os("POLYASM_RUST_LIBRARY") {
            roots.push(PathBuf::from(source));
        }
        let roots = roots.into_iter().flat_map(|path| {
            let canonical = path.canonicalize().ok();
            std::iter::once(normalize(&path)).chain(canonical)
        }).collect();
        Ok(Self { roots, assets, replacements })
    }

    fn relative(&self, path: &Path) -> Option<PathBuf> {
        let path = normalize(path);
        self.roots.iter().find_map(|root| path.strip_prefix(root).ok().map(Path::to_path_buf))
    }
}

fn normalize(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {},
            Component::ParentDir => { result.pop(); },
            component => result.push(component),
        }
    }
    result
}

impl FileLoader for Sources {
    fn file_exists(&self, path: &Path) -> bool {
        self.relative(path).is_some_and(|relative| self.assets.join("library").join(relative).is_file())
            || RealFileLoader.file_exists(path)
    }

    fn read_file(&self, path: &Path) -> io::Result<String> {
        let relative = self.relative(path);
        if let Some(relative) = &relative {
            let module = self.assets.join("library").join(relative);
            if module.is_file() {
                return std::fs::read_to_string(module);
            }
        }
        let mut source = RealFileLoader.read_file(path)?;
        if let Some(edits) = relative.as_ref().and_then(|path| self.replacements.get(path)) {
            for (before, after) in edits {
                if source.matches(before).count() != 1 {
                    return Err(io::Error::other(format!("PolyASM library extension requires the matching source for {}", path.display())));
                }
                source = source.replacen(before, after, 1);
            }
        }
        Ok(source)
    }

    fn read_binary_file(&self, path: &Path) -> io::Result<Arc<[u8]>> {
        RealFileLoader.read_binary_file(path)
    }

    fn current_directory(&self) -> io::Result<PathBuf> {
        RealFileLoader.current_directory()
    }
}
