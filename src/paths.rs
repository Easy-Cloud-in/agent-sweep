//! Path helpers: placeholder expansion, containment, and display safety.

use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::env::Env;

#[derive(Debug, Error)]
pub enum PathError {
    #[error("path is empty")]
    Empty,
    #[error("path must be absolute: {0}")]
    NotAbsolute(String),
    #[error("path contains a wildcard; cleanup targets must be concrete: {0}")]
    Wildcard(String),
    #[error("unknown placeholder in path: {0}")]
    UnknownPlaceholder(String),
    #[error("unterminated placeholder in path: {0}")]
    UnterminatedPlaceholder(String),
    #[error("path contains '..': {0}")]
    ParentComponent(String),
}

const ALLOWED_PLACEHOLDERS: [&str; 5] = [
    "HOME",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
];

/// Structural validation for a path template without resolving it.
pub fn validate_template(input: &str) -> Result<(), PathError> {
    if input.trim().is_empty() {
        return Err(PathError::Empty);
    }
    if contains_glob(input) {
        return Err(PathError::Wildcard(input.to_string()));
    }
    if input.split('/').any(|component| component == "..") {
        return Err(PathError::ParentComponent(input.to_string()));
    }
    let mut rest = input;
    while let Some(index) = rest.find("${") {
        let after = &rest[index + 2..];
        let Some(end) = after.find('}') else {
            return Err(PathError::UnterminatedPlaceholder(input.to_string()));
        };
        let name = &after[..end];
        if !ALLOWED_PLACEHOLDERS.contains(&name) {
            return Err(PathError::UnknownPlaceholder(name.to_string()));
        }
        rest = &after[end + 1..];
    }
    Ok(())
}

/// Expand `~` and the supported `${XDG_*}`/`${HOME}` placeholders.
pub fn expand_path(input: &str, env: &Env) -> Result<PathBuf, PathError> {
    if input.trim().is_empty() {
        return Err(PathError::Empty);
    }
    if contains_glob(input) {
        return Err(PathError::Wildcard(input.to_string()));
    }
    if input.split('/').any(|component| component == "..") {
        return Err(PathError::ParentComponent(input.to_string()));
    }

    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(index) = rest.find("${") {
        output.push_str(&rest[..index]);
        let after = &rest[index + 2..];
        let Some(end) = after.find('}') else {
            return Err(PathError::UnterminatedPlaceholder(input.to_string()));
        };
        let name = &after[..end];
        let value = match name {
            "HOME" => env.home.as_os_str().to_string_lossy().into_owned(),
            "XDG_CACHE_HOME" => env.cache_home.as_os_str().to_string_lossy().into_owned(),
            "XDG_CONFIG_HOME" => env.config_home.as_os_str().to_string_lossy().into_owned(),
            "XDG_DATA_HOME" => env.data_home.as_os_str().to_string_lossy().into_owned(),
            "XDG_STATE_HOME" => env.state_home.as_os_str().to_string_lossy().into_owned(),
            other => return Err(PathError::UnknownPlaceholder(other.to_string())),
        };
        output.push_str(&value);
        rest = &after[end + 1..];
    }
    output.push_str(rest);

    let expanded = if output == "~" {
        env.home.clone()
    } else if let Some(rest) = output.strip_prefix("~/") {
        env.home.join(rest)
    } else {
        PathBuf::from(&output)
    };

    if !expanded.is_absolute() {
        return Err(PathError::NotAbsolute(expanded.display().to_string()));
    }
    Ok(expanded)
}

pub fn contains_glob(input: &str) -> bool {
    input.contains('*') || input.contains('?') || input.contains('[') || input.contains(']')
}

/// True when `path` is strictly below `root`.
pub fn is_strictly_inside(path: &Path, root: &Path) -> bool {
    path != root && path.starts_with(root)
}

/// Return the path relative to a root, or `None` if equal/outside.
pub fn relative_inside<'a>(path: &'a Path, root: &Path) -> Option<&'a Path> {
    let relative = path.strip_prefix(root).ok()?;
    if relative.as_os_str().is_empty() {
        None
    } else {
        Some(relative)
    }
}

/// True when `path` is a symlink (does not follow it).
pub fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
}

/// True when `ancestor` is equal to or above `path`.
pub fn is_ancestor_or_equal(ancestor: &Path, path: &Path) -> bool {
    path.starts_with(ancestor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::OsString;

    fn env(home: &Path) -> Env {
        let mut vars = BTreeMap::new();
        vars.insert("HOME".to_string(), OsString::from(home));
        Env::from_vars(&vars, rustix::process::geteuid().as_raw()).unwrap()
    }

    #[test]
    fn expands_home_and_xdg() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            temp.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let env = env(temp.path());
        assert_eq!(
            expand_path("~/.cache/foo", &env).unwrap(),
            env.home.join(".cache/foo")
        );
        assert_eq!(
            expand_path("${XDG_CACHE_HOME}/foo", &env).unwrap(),
            env.cache_home.join("foo")
        );
        assert_eq!(
            expand_path("${XDG_STATE_HOME}/logs", &env).unwrap(),
            env.state_home.join("logs")
        );
    }

    #[test]
    fn rejects_wildcards_and_parent_components() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            temp.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let env = env(temp.path());
        assert!(matches!(
            expand_path("~/.cache/*", &env),
            Err(PathError::Wildcard(_))
        ));
        assert!(matches!(
            expand_path("~/.cache/../ssh", &env),
            Err(PathError::ParentComponent(_))
        ));
    }

    #[test]
    fn validates_templates_without_env() {
        assert!(validate_template("~/.cache/agent/thing").is_ok());
        assert!(validate_template("${XDG_CACHE_HOME}/agent").is_ok());
        assert!(matches!(
            validate_template("${UNKNOWN}/x"),
            Err(PathError::UnknownPlaceholder(_))
        ));
        assert!(matches!(
            validate_template("${HOME/x"),
            Err(PathError::UnterminatedPlaceholder(_))
        ));
        assert!(matches!(
            validate_template("~/.cache/*"),
            Err(PathError::Wildcard(_))
        ));
    }

    #[test]
    fn checks_containment() {
        let root = Path::new("/home/u/.cache");
        assert!(is_strictly_inside(Path::new("/home/u/.cache/cursor"), root));
        assert!(!is_strictly_inside(root, root));
        assert!(!is_strictly_inside(Path::new("/home/u/.cache2/x"), root));
        assert_eq!(
            relative_inside(Path::new("/home/u/.cache/cursor/x"), root),
            Some(Path::new("cursor/x"))
        );
    }
}
