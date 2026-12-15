//! Command-line behaviour that needs no network namespace.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_overlobby"));
    c.env_remove("OVERLOBBY_API_URL").env_remove("NOTIFY_SOCKET");
    c
}

fn tempdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("overlobby-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str], dir: &Path) -> Output {
    let state = dir.join("state");
    let runtime = dir.join("run");
    let config = dir.join("config.toml");
    let mut c = bin();
    c.args(args).arg("--state-dir").arg(&state).arg("--runtime-dir").arg(&runtime).arg("--config").arg(&config);
    c.output().unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn key_is_created_once_and_private() {
    let d = tempdir("key");
    let a = run(&["key"], &d);
    assert!(a.status.success(), "{}", text(&a.stderr));
    let out = text(&a.stdout);
    let mut lines = out.lines();
    let key = lines.next().unwrap();
    assert_eq!(key.len(), 44, "first line must be the base64 public key: {out}");
    let fp = lines.next().unwrap();
    assert!(fp.starts_with("fingerprint ") && fp.len() == "fingerprint ".len() + 19, "{fp}");
    assert!(text(&a.stderr).contains("Created a new agent identity"));

    let b = run(&["key"], &d);
    assert!(b.status.success());
    assert_eq!(text(&b.stdout), out, "the key must survive restarts");
    assert!(!text(&b.stderr).contains("Created"));

    let files: Vec<_> = std::fs::read_dir(d.join("state")).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(files.len(), 1, "{files:?}");
    let mode = std::fs::metadata(&files[0]).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let dmode = std::fs::metadata(d.join("state")).unwrap().permissions().mode() & 0o777;
    assert_eq!(dmode, 0o700);
    let secret = std::fs::read_to_string(&files[0]).unwrap();
    assert!(!out.contains(secret.trim()), "the secret key must never be printed");
}

#[test]
fn status_without_agent_says_how_to_start_it() {
    let d = tempdir("status");
    let o = run(&["status"], &d);
    assert!(!o.status.success());
    let e = text(&o.stderr);
    assert!(e.contains("no running agent") && e.contains("overlobby run"), "{e}");
    assert!(!e.contains("panicked"), "{e}");
}

#[test]
fn bad_config_names_the_file_and_the_problem() {
    let d = tempdir("config");
    std::fs::write(d.join("config.toml"), "[[tunnel]]\nid = \"12\"\nlocal = \"not an address\"\n").unwrap();
    let o = run(&["run"], &d);
    assert!(!o.status.success());
    let e = text(&o.stderr);
    assert!(e.contains("tunnel 12") && e.contains("local"), "{e}");
    assert!(!e.contains("panicked"), "{e}");

    std::fs::write(d.join("config.toml"), "log_level = 5\n").unwrap();
    let o = run(&["run"], &d);
    assert!(!o.status.success());
    let e = text(&o.stderr);
    assert!(e.contains("config.toml"), "{e}");
}

#[test]
fn run_help_documents_the_edge_flags() {
    let o = bin().args(["run", "--help"]).output().unwrap();
    assert!(o.status.success());
    let h = text(&o.stdout);
    for needle in ["--edge", "--pop-key", "--insecure-pop-list"] {
        assert!(h.contains(needle), "`run --help` lacks {needle}:\n{h}");
    }
}

#[test]
fn edge_without_pop_key_is_refused() {
    let d = tempdir("edge");
    let o = run(&["run", "--edge", "127.0.0.1:7844"], &d);
    assert!(!o.status.success());
    let e = text(&o.stderr);
    assert!(e.contains("--pop-key"), "{e}");
}

#[test]
fn open_says_when_overlobby_is_not_running() {
    let d = tempdir("open");
    let o = run(&["open", "--no-browser"], &d);
    assert!(!o.status.success());
    let err = text(&o.stderr);
    assert!(err.contains("Overlobby is not running"), "{err}");
    assert!(text(&o.stdout).is_empty());

    // Turned off in the settings file.
    std::fs::write(d.join("config.toml"), "[local_ui]\nenabled = false\n").unwrap();
    let o = run(&["open", "--no-browser"], &d);
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("enabled"), "{}", text(&o.stderr));
}
