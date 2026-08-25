use alloc::{borrow::Cow, string::String, vec::Vec};
use core::fmt;

/// A borrowed HTTP request URL.
///
/// The server has already parsed these components from one request. Keeping a
/// borrowed view avoids reparsing a request target or normalizing its host.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Url<'a> {
    host: &'a str,
    scheme: &'a str,
    target: &'a str,
}

impl fmt::Display for Url<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}{}", self.scheme, self.host, self.target)
    }
}

impl<'a> Url<'a> {
    /// Creates a URL view from an already parsed HTTP request.
    #[inline]
    pub const fn from_parts(
        scheme: &'a str,
        host: &'a str,
        target: &'a str,
    ) -> Self {
        Self {
            host,
            scheme,
            target,
        }
    }

    /// Returns the request host exactly as received by the server.
    #[inline]
    pub const fn host(&self) -> &str {
        self.host
    }

    /// Returns the normalized path without the query or fragment.
    #[inline]
    pub fn path(&self) -> Cow<'_, str> {
        self.normalized_path()
    }

    #[inline]
    fn raw_path(&self) -> &str {
        let end = self
            .target
            .bytes()
            .position(|byte| matches!(byte, b'?' | b'#'))
            .unwrap_or(self.target.len());
        &self.target[..end]
    }

    /// Returns the raw query without the leading `?`.
    #[inline]
    pub fn query(&self) -> Option<&str> {
        let target = self.target.split_once('#').map_or(self.target, |x| x.0);
        let (_, query) = target.split_once('?')?;
        Some(query)
    }

    /// Returns the path normalization formerly performed by `url 2.5.8`.
    ///
    /// The HTTP request target remains available byte-for-byte through
    /// [`Self::target`]. This view is only materialized when a special-URL path
    /// contains a backslash or a literal/percent-encoded dot segment.
    pub fn normalized_path(&self) -> Cow<'_, str> {
        let path = self.raw_path();
        if path.is_empty() {
            return Cow::Borrowed("/");
        }
        let replace_backslash =
            is_special_scheme(self.scheme) && path.as_bytes().contains(&b'\\');
        if !replace_backslash && !path.split('/').any(is_dot_segment) {
            return Cow::Borrowed(path);
        }

        let path = if replace_backslash {
            Cow::Owned(path.replace('\\', "/"))
        } else {
            Cow::Borrowed(path)
        };
        let mut normalized = Vec::new();
        let mut parts = path.split('/').peekable();
        if path.starts_with('/') {
            parts.next();
        }
        while let Some(segment) = parts.next() {
            let last = parts.peek().is_none();
            if is_single_dot_segment(segment) {
                if last {
                    normalized.push("");
                }
            } else if is_double_dot_segment(segment) {
                normalized.pop();
                if last {
                    normalized.push("");
                }
            } else {
                normalized.push(segment);
            }
        }

        let mut output = String::with_capacity(path.len());
        output.push('/');
        for (index, segment) in normalized.into_iter().enumerate() {
            if index != 0 {
                output.push('/');
            }
            output.push_str(segment);
        }
        Cow::Owned(output)
    }

    /// Returns the request scheme.
    #[inline]
    pub const fn scheme(&self) -> &str {
        self.scheme
    }

    /// Returns the raw path and query target.
    #[inline]
    pub const fn target(&self) -> &str {
        self.target
    }

    /// Materializes the complete URL string.
    #[inline]
    pub fn to_url_string(&self) -> String {
        ::alloc::format!("{self}")
    }
}

#[inline]
fn is_dot_segment(segment: &str) -> bool {
    is_single_dot_segment(segment) || is_double_dot_segment(segment)
}

#[inline]
fn is_special_scheme(scheme: &str) -> bool {
    ["ftp", "file", "http", "https", "ws", "wss"]
        .iter()
        .any(|special| scheme.eq_ignore_ascii_case(special))
}

#[inline]
fn is_single_dot_segment(segment: &str) -> bool {
    segment == "." || segment.eq_ignore_ascii_case("%2e")
}

#[inline]
fn is_double_dot_segment(segment: &str) -> bool {
    segment == ".."
        || segment.eq_ignore_ascii_case(".%2e")
        || segment.eq_ignore_ascii_case("%2e.")
        || segment.eq_ignore_ascii_case("%2e%2e")
}

#[cfg(test)]
mod tests {
    use crate::url::Url;

    #[test]
    fn preserves_every_request_component_without_normalization() {
        let url =
            Url::from_parts("http", "bucket.example:9000", "/a%2Fb?x=1&x=2");
        assert_eq!(url.scheme(), "http");
        assert_eq!(url.host(), "bucket.example:9000");
        assert_eq!(url.path(), "/a%2Fb");
        assert_eq!(url.query(), Some("x=1&x=2"));
        assert_eq!(url.target(), "/a%2Fb?x=1&x=2");
        assert_eq!(
            url.to_url_string(),
            "http://bucket.example:9000/a%2Fb?x=1&x=2"
        );
    }

    #[test]
    fn excludes_fragments_without_changing_the_raw_target() {
        let url = Url::from_parts("http", "localhost", "/b?x=1#fragment");
        assert_eq!(url.path(), "/b");
        assert_eq!(url.query(), Some("x=1"));
        assert_eq!(url.target(), "/b?x=1#fragment");

        let url = Url::from_parts("http", "localhost", "/b#fragment?x=1");
        assert_eq!(url.path(), "/b");
        assert_eq!(url.query(), None);
    }

    #[test]
    fn normalizes_special_url_dot_segments_for_signing() {
        for (target, expected) in [
            ("/a/../b?z=2&a=1", "/b"),
            ("/a/%2e%2e/b", "/b"),
            ("/a/%2E/b", "/a/b"),
            ("/a/.%2e/b", "/b"),
            ("/a/%2e./b", "/b"),
            ("/a/%2E%2e/b", "/b"),
            ("/a/.", "/a/"),
            ("/a/..", "/"),
            ("/a\\..\\b", "/b"),
        ] {
            let url = Url::from_parts("http", "localhost", target);
            assert_eq!(url.normalized_path(), expected, "target={target:?}");
            assert_eq!(url.target(), target);
        }
    }
}
