//! Embeds the built local app (apps/client/dist) into the binary.
//!
//! The app is optional at build time: `cargo build` never needs Node. When
//! the built files are missing, the binary serves a small page that says
//! the app was not included (src/local/assets.rs).
//!
//! Release order: `pnpm --filter @overlobby/client build` first, then
//! `cargo build --release -p overlobby-agent`. `OVERLOBBY_CLIENT_DIST=DIR`
//! points at another build output; `OVERLOBBY_CLIENT_DIST=none` leaves the app
//! out on purpose.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 512;
const MAX_TOTAL: u64 = 32 << 20;

fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        // Symlinks are skipped so nothing outside the build output is embedded.
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            walk(&p, base, out);
        } else if ft.is_file() {
            let Ok(rel) = p.strip_prefix(base) else { continue };
            let Some(rel) = rel.to_str() else { continue };
            // Source maps are not shipped.
            if rel.ends_with(".map") {
                continue;
            }
            out.push((format!("/{}", rel.replace('\\', "/")), p));
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=OVERLOBBY_CLIENT_DIST");
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let app = manifest.join("../../apps/client");
    let env = std::env::var("OVERLOBBY_CLIENT_DIST").ok().filter(|s| !s.is_empty());
    let dist = match env.as_deref() {
        Some("none") => None,
        Some(d) => Some(PathBuf::from(d)),
        None => Some(app.join("dist")),
    };

    let mut files = Vec::new();
    if let Some(d) = &dist {
        if d.join("index.html").is_file() {
            println!("cargo:rerun-if-changed={}", d.display());
            walk(d, d, &mut files);
        } else if env.is_none() && app.is_dir() {
            // Rebuild when the app is built for the first time.
            println!("cargo:rerun-if-changed={}", app.display());
        }
    }

    files.sort();
    let total: u64 = files.iter().map(|(_, p)| std::fs::metadata(p).map_or(0, |m| m.len())).sum();
    assert!(
        files.len() <= MAX_FILES && total <= MAX_TOTAL,
        "the built app has {} files and {total} bytes; more than {MAX_FILES} files or {MAX_TOTAL} bytes is a mistake",
        files.len()
    );

    let mut src = String::new();
    let _ = writeln!(src, "/// Whether the built app was found at build time.");
    let _ = writeln!(src, "pub const BUNDLED: bool = {};", !files.is_empty());
    let _ = writeln!(src, "/// (served path, file contents), sorted by path.");
    let _ = writeln!(src, "pub static FILES: &[(&str, &[u8])] = &[");
    for (rel, p) in &files {
        let abs = p.canonicalize().unwrap_or_else(|_| p.clone());
        let _ = writeln!(src, "    ({rel:?}, include_bytes!({:?})),", abs.display().to_string());
    }
    let _ = writeln!(src, "];");
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("client_assets.rs");
    std::fs::write(out, src).expect("write client_assets.rs");
}
