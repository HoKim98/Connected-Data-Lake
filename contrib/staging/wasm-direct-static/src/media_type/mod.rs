//! The media type of a file, named by the extension of its file name.

mod consts;

use core::ops::Deref;

use self::consts::{DEFAULT, MEDIA_TYPES};

// 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈 SCRATCH
// 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image volume 형태로
// 마운트해 서빙해야 한다."
/// The media type (RFC 6838) of a file: the `Content-Type` value a browser
/// reads to load the file as a page, a script, a style sheet, an image or a
/// font.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MediaType {
    name: &'static str,
}

impl MediaType {
    /// Answers the media type of the path `path`, named by the extension of
    /// its last segment in any letter case, and `application/octet-stream`
    /// for every other extension and for a last segment without one.
    pub fn of(path: &str) -> Self {
        let file = path.rsplit('/').next().unwrap_or_default();
        let name = match file.rsplit_once('.') {
            Some((_, extension)) => MEDIA_TYPES
                .iter()
                .find(|(known, _)| known.eq_ignore_ascii_case(extension))
                .map_or(DEFAULT, |(_, name)| name),
            None => DEFAULT,
        };
        Self { name }
    }
}

impl Deref for MediaType {
    type Target = str;

    fn deref(&self) -> &str {
        self.name
    }
}

#[cfg(test)]
mod cases {
    use super::MediaType;

    #[test]
    fn media_types_of_paths() {
        for (path, name) in [
            ("/index.html", "text/html; charset=utf-8"),
            ("/assets/app.js", "text/javascript; charset=utf-8"),
            ("/assets/STYLE.CSS", "text/css; charset=utf-8"),
            ("/assets/icons.svg", "image/svg+xml"),
            ("/config.json", "application/json"),
            ("/a.b/fira-code.woff2", "font/woff2"),
            ("/favicon.ico", "image/vnd.microsoft.icon"),
            ("/logo.png", "image/png"),
            ("/notes.txt", "text/plain; charset=utf-8"),
            ("/a.b/install", "application/octet-stream"),
            ("/archive.tar.gz", "application/octet-stream"),
            ("/.json", "application/json"),
            ("/a.", "application/octet-stream"),
            ("/", "application/octet-stream"),
            ("", "application/octet-stream"),
        ] {
            assert_eq!(&*MediaType::of(path), name, "{path}");
        }
    }
}
