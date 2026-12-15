//! The app's files, embedded at build time by build.rs from
//! apps/client/dist. When the build had no app, a small built-in page says
//! so instead.

mod generated {
    include!(concat!(env!("OUT_DIR"), "/client_assets.rs"));
}

pub use generated::BUNDLED;

/// Shown when the binary was built without the app (no Node at build time).
const NOT_BUNDLED: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>Overlobby</title>
</head>
<body>
<main>
<h1>The app is not included in this build</h1>
<p>Overlobby is running, but this copy was built without its app screens.</p>
<p>You can still use the command line: <code>overlobby status</code> and <code>overlobby doctor</code>.</p>
<p>Developers: build <code>apps/client</code> (<code>pnpm --filter @overlobby/client build</code>), then build Overlobby again.</p>
</main>
</body>
</html>
"#;

pub struct Asset {
    pub body: &'static [u8],
    pub content_type: &'static str,
    /// Named by content hash (Vite's assets/ folder): safe to cache forever.
    pub immutable: bool,
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, e)| e) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "webmanifest") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn find(path: &str) -> Option<&'static [u8]> {
    generated::FILES.binary_search_by(|(p, _)| (*p).cmp(path)).ok().map(|i| generated::FILES[i].1)
}

/// The page for `/` and for app routes (paths without a file extension).
pub fn index() -> Asset {
    Asset {
        body: find("/index.html").unwrap_or(NOT_BUNDLED.as_bytes()),
        content_type: "text/html; charset=utf-8",
        immutable: false,
    }
}

/// Looks up a request path. Only exact embedded paths match; nothing is
/// read from disk, so there is no path to escape from.
pub fn get(path: &str) -> Option<Asset> {
    if path == "/" || path == "/index.html" {
        return Some(index());
    }
    let last = path.rsplit('/').next().unwrap_or("");
    if !last.contains('.') {
        // An app route such as /connection: the app handles it.
        return Some(index());
    }
    find(path).map(|body| Asset {
        body,
        content_type: content_type(path),
        immutable: path.starts_with("/assets/"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_and_files() {
        assert!(generated::FILES.windows(2).all(|w| w[0].0 < w[1].0), "sorted for binary search");
        let i = get("/").unwrap();
        assert_eq!(i.content_type, "text/html; charset=utf-8");
        assert_eq!(get("/connection").unwrap().body, i.body);
        assert!(get("/nope.js").is_none());
        assert!(get("/../identity.key").is_none());
        if !BUNDLED {
            assert!(std::str::from_utf8(i.body).unwrap().contains("not included"));
        }
        // The fallback page must satisfy the CSP: no script or style at all.
        assert!(!NOT_BUNDLED.contains("<script") && !NOT_BUNDLED.contains("style"));
    }
}
