//! Embeds every `profiles/*.toml` file into the crate and validates each one,
//! so a binary can never ship a profile it cannot load.
//!
//! The directory defaults to the repo's `/profiles`; set
//! `OVERLOBBY_PROFILES_DIR` to build from elsewhere (for example when this
//! crate is built outside the monorepo).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs, process};

#[allow(dead_code)]
#[path = "src/schema.rs"]
mod schema;

fn main() {
    if let Err(message) = run() {
        for line in message.lines() {
            println!("cargo::error={line}");
        }
        process::exit(1);
    }
}

fn run() -> Result<(), String> {
    println!("cargo::rerun-if-env-changed=OVERLOBBY_PROFILES_DIR");
    println!("cargo::rerun-if-changed=src/schema.rs");

    let dir = match env::var_os("OVERLOBBY_PROFILES_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => {
            let manifest = env::var_os("CARGO_MANIFEST_DIR").ok_or("CARGO_MANIFEST_DIR not set")?;
            Path::new(&manifest).join("../../profiles")
        }
    };
    let dir = dir
        .canonicalize()
        .map_err(|e| format!("profile directory {}: {e}", dir.display()))?;
    println!("cargo::rerun-if-changed={}", dir.display());

    let mut files = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.extension().is_none_or(|e| e != "toml") || !path.is_file() {
            continue;
        }
        println!("cargo::rerun-if-changed={}", path.display());
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("{}: file name is not valid UTF-8", path.display()))?
            .to_owned();
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        schema::Profile::parse_file(&stem, &text).map_err(|e| e.to_string())?;
        files.push((stem, path));
    }
    if files.is_empty() {
        return Err(format!("no profiles found in {}", dir.display()));
    }
    files.sort();

    let mut out = String::from("pub static FILES: &[(&str, &str)] = &[\n");
    for (stem, path) in &files {
        let path = path
            .to_str()
            .ok_or_else(|| format!("{}: path is not valid UTF-8", path.display()))?;
        writeln!(out, "    ({stem:?}, include_str!({path:?})),").map_err(|e| e.to_string())?;
    }
    out.push_str("];\n");

    let out_dir = env::var_os("OUT_DIR").ok_or("OUT_DIR not set")?;
    let target = Path::new(&out_dir).join("builtin_profiles.rs");
    fs::write(&target, out).map_err(|e| format!("{}: {e}", target.display()))
}
