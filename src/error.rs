//! Exit codes and error helpers shared by the CLI.

use std::fmt;

/// Documented process exit codes.
pub mod exit_code {
    pub const OK: u8 = 0;
    pub const ERROR: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const CANCELLED: u8 = 3;
    pub const STALE_PLAN: u8 = 4;
    pub const PARTIAL: u8 = 5;
    pub const LOCKED: u8 = 6;
    pub const PRECONDITION: u8 = 7;
}

/// An error that carries a documented exit code.
#[derive(Debug)]
pub struct ExitWith {
    pub code: u8,
    pub message: String,
}

impl fmt::Display for ExitWith {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ExitWith {}

/// Build an error with a specific exit code.
pub fn exit_with(code: u8, message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ExitWith {
        code,
        message: message.into(),
    })
}

/// Return the documented code for an error, defaulting to 1.
pub fn code_of(error: &anyhow::Error) -> u8 {
    error
        .downcast_ref::<ExitWith>()
        .map(|e| e.code)
        .unwrap_or(exit_code::ERROR)
}
