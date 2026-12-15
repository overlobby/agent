//! The `overlobby` command. Everything lives in the library (src/lib.rs).

fn main() {
    std::process::exit(overlobby_agent::cli_main());
}
