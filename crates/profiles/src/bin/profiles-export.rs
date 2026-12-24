//! Prints the game profiles built into this binary as JSON, for the control
//! plane.

use std::io::Write;
use std::process::ExitCode;

use overlobby_profiles::{builtin, export};

fn main() -> ExitCode {
    let out = export::to_json(builtin()).map_err(|e| e.to_string());
    match out.and_then(|json| std::io::stdout().lock().write_all(json.as_bytes()).map_err(|e| e.to_string())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("profiles-export: {e}");
            ExitCode::FAILURE
        }
    }
}
