//! The product's name wherever Windows keeps it. After the first public
//! release a change here strands installed copies. The other places are `crates/app/res/`, the program names in both
//! `Cargo.toml`s, and texts shown to people.

/// Folder under `%ProgramData%`, `%LOCALAPPDATA%` and `%ProgramFiles%`.
pub const FOLDER: &str = "overlobby";
/// The Windows service, and with it the account it runs as.
pub const SERVICE: &str = "overlobby";
pub const SERVICE_DISPLAY: &str = "Overlobby";
pub const SERVICE_DESCRIPTION: &str = "Keeps your game servers reachable for players.";
/// Boost routing's service.
pub const BOOST_SERVICE: &str = "overlobby-boost";
pub const BOOST_DISPLAY: &str = "Overlobby boost routing";
pub const BOOST_DESCRIPTION: &str = "Finds the fastest way to games hosted with Overlobby. Other traffic is not touched.";
/// Its network adapter.
pub const BOOST_ADAPTER: &str = "Overlobby boost routing";
/// Start of the status pipe's name.
pub const PIPE: &str = "overlobby";
/// The desktop app (crates/app).
pub const APP: &str = "overlobby-app.exe";
