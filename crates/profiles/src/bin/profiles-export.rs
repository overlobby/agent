//! Prints the game profile registry as JSON for the control plane.
//!
//! ```text
//! profiles-export              # the profiles built into this binary
//! profiles-export --dir PATH   # every *.toml in PATH instead
//! profiles-export --schema     # the JSON Schema of the output
//! ```

use std::io::Write;
use std::process::ExitCode;

use overlobby_profiles::{builtin, export, Registry};

const USAGE: &str = "usage: profiles-export [--dir PATH | --schema]";

fn run() -> Result<String, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => export::to_json(builtin()).map_err(|e| e.to_string()),
        ["--schema"] => Ok(export::JSON_SCHEMA.to_owned()),
        ["--dir", dir] => {
            let registry = Registry::load_dir(dir).map_err(|e| e.to_string())?;
            export::to_json(&registry).map_err(|e| e.to_string())
        }
        ["-h" | "--help"] => Ok(format!("{USAGE}\n")),
        _ => Err(USAGE.to_owned()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(out) => match std::io::stdout().lock().write_all(out.as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("profiles-export: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("profiles-export: {e}");
            ExitCode::FAILURE
        }
    }
}
