//! Output helpers. JSON goes to stdout; human messages stay on stdout for normal
//! commands and errors go to stderr in `run()`.

use serde::Serialize;

pub fn json<T: Serialize>(value: &T) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub fn section(title: &str) {
    println!();
    println!("{title}");
}

pub fn kv(key: &str, value: impl std::fmt::Display) {
    println!("  {key:<18} {value}");
}
