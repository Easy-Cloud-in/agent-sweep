//! Environment, XDG base directories, and ownership preconditions.
//!
//! This module is intentionally independent of the process environment so it can
//! be unit-tested with a fake HOME and fake XDG variables.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum EnvError {
    #[error("HOME is not set")]
    HomeMissing,
    #[error("HOME must be an absolute path, got {0}")]
    HomeRelative(String),
    #[error("HOME does not exist: {0}")]
    HomeMissingPath(String),
    #[error("HOME is not a directory: {0}")]
    HomeNotDir(String),
    #[error("HOME resolves to the filesystem root, which is not allowed")]
    HomeIsRoot,
    #[error("HOME is owned by uid {owner}, not the current uid {uid}: {path}")]
    HomeWrongOwner { path: String, owner: u32, uid: u32 },
    #[error("XDG path must be absolute: {0}")]
    XdgRelative(String),
    #[error("XDG path contains '..': {0}")]
    XdgParent(String),
    #[error("cannot resolve {path}: {source}")]
    Canonicalize {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("base directory is not a directory: {0}")]
    BaseNotDir(String),
    #[error("base directory is owned by uid {owner}, not the current uid {uid}: {path}")]
    BaseWrongOwner { path: String, owner: u32, uid: u32 },
    #[error("base directory is group/world writable: {0}")]
    BaseWritable(String),
    #[error("base directory must not be the filesystem root")]
    BaseIsRoot,
    #[error("base directory must not be HOME: {0}")]
    BaseIsHome(String),
    #[error("base directory must not be an ancestor of HOME: {0}")]
    BaseAncestorOfHome(String),
    #[error("base directories overlap: {a} and {b}")]
    BaseOverlap { a: String, b: String },
}

/// Resolved, canonical user environment used by every command.
#[derive(Debug, Clone)]
pub struct Env {
    pub home: PathBuf,
    pub cache_home: PathBuf,
    pub config_home: PathBuf,
    pub data_home: PathBuf,
    pub state_home: PathBuf,
    pub uid: u32,
    pub hostname: String,
    pub warnings: Vec<String>,
}

impl Env {
    /// Resolve the real process environment.
    pub fn current() -> Result<Self, EnvError> {
        let vars: BTreeMap<String, OsString> = std::env::vars_os()
            .filter_map(|(key, value)| key.into_string().ok().map(|key| (key, value)))
            .collect();
        Self::from_vars(&vars, rustix::process::geteuid().as_raw())
    }

    /// Resolve from an explicit variable map. Used by tests and future fuzzing.
    pub fn from_vars(vars: &BTreeMap<String, OsString>, uid: u32) -> Result<Self, EnvError> {
        let mut warnings = Vec::new();

        let home_raw = vars.get("HOME").ok_or(EnvError::HomeMissing)?;
        let home_raw_path = PathBuf::from(home_raw);
        if !home_raw_path.is_absolute() {
            return Err(EnvError::HomeRelative(home_raw_path.display().to_string()));
        }
        if !home_raw_path.exists() {
            return Err(EnvError::HomeMissingPath(
                home_raw_path.display().to_string(),
            ));
        }
        if !home_raw_path.is_dir() {
            return Err(EnvError::HomeNotDir(home_raw_path.display().to_string()));
        }
        let home = canonicalize_allow_missing(&home_raw_path)?;
        if home == Path::new("/") {
            return Err(EnvError::HomeIsRoot);
        }
        let home_meta = fs::metadata(&home).map_err(|source| EnvError::Canonicalize {
            path: home.display().to_string(),
            source,
        })?;
        if home_meta.uid() != uid {
            return Err(EnvError::HomeWrongOwner {
                path: home.display().to_string(),
                owner: home_meta.uid(),
                uid,
            });
        }
        if home_meta.mode() & 0o002 != 0 {
            warnings.push(format!("HOME is world-writable: {}", home.display()));
        }

        let cache_home = resolve_xdg(vars, "XDG_CACHE_HOME", &home.join(".cache"), &mut warnings)?;
        let config_home = resolve_xdg(
            vars,
            "XDG_CONFIG_HOME",
            &home.join(".config"),
            &mut warnings,
        )?;
        let data_home = resolve_xdg(
            vars,
            "XDG_DATA_HOME",
            &home.join(".local/share"),
            &mut warnings,
        )?;
        let state_home = resolve_xdg(
            vars,
            "XDG_STATE_HOME",
            &home.join(".local/state"),
            &mut warnings,
        )?;

        let roots = [
            ("XDG_CACHE_HOME", &cache_home),
            ("XDG_CONFIG_HOME", &config_home),
            ("XDG_DATA_HOME", &data_home),
            ("XDG_STATE_HOME", &state_home),
        ];

        for (name, path) in roots {
            validate_base_root(name, path, &home, uid)?;
        }

        for i in 0..roots.len() {
            for j in (i + 1)..roots.len() {
                let (a_name, a) = roots[i];
                let (b_name, b) = roots[j];
                if a == b || a.starts_with(b) || b.starts_with(a) {
                    return Err(EnvError::BaseOverlap {
                        a: format!("{a_name}={}", a.display()),
                        b: format!("{b_name}={}", b.display()),
                    });
                }
            }
        }

        Ok(Self {
            home,
            cache_home,
            config_home,
            data_home,
            state_home,
            uid,
            hostname: read_hostname(),
            warnings,
        })
    }

    /// The four XDG base directories, in a stable order.
    pub fn base_roots(&self) -> [(&'static str, &Path); 4] {
        [
            ("cache", self.cache_home.as_path()),
            ("config", self.config_home.as_path()),
            ("data", self.data_home.as_path()),
            ("state", self.state_home.as_path()),
        ]
    }
}

fn resolve_xdg(
    vars: &BTreeMap<String, OsString>,
    key: &str,
    fallback: &Path,
    warnings: &mut Vec<String>,
) -> Result<PathBuf, EnvError> {
    let chosen = match vars.get(key) {
        Some(value) if !value.is_empty() => {
            let path = PathBuf::from(value);
            if !path.is_absolute() {
                warnings.push(format!(
                    "{key} is not absolute and was ignored: {}",
                    path.display()
                ));
                fallback.to_path_buf()
            } else {
                path
            }
        }
        _ => fallback.to_path_buf(),
    };

    if chosen
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(EnvError::XdgParent(chosen.display().to_string()));
    }
    canonicalize_allow_missing(&chosen)
}

fn validate_base_root(name: &str, path: &Path, home: &Path, uid: u32) -> Result<(), EnvError> {
    if path == Path::new("/") {
        return Err(EnvError::BaseIsRoot);
    }
    if path == home {
        return Err(EnvError::BaseIsHome(path.display().to_string()));
    }
    if home.starts_with(path) {
        return Err(EnvError::BaseAncestorOfHome(path.display().to_string()));
    }

    let existing = nearest_existing(path);
    let meta = fs::metadata(&existing).map_err(|source| EnvError::Canonicalize {
        path: existing.display().to_string(),
        source,
    })?;

    if existing == *path {
        if !meta.is_dir() {
            return Err(EnvError::BaseNotDir(path.display().to_string()));
        }
        if meta.uid() != uid {
            return Err(EnvError::BaseWrongOwner {
                path: path.display().to_string(),
                owner: meta.uid(),
                uid,
            });
        }
        if meta.mode() & 0o022 != 0 {
            return Err(EnvError::BaseWritable(format!("{name}={}", path.display())));
        }
    } else {
        // The base directory does not exist yet. Its nearest existing ancestor
        // must still be safe to create inside.
        if meta.uid() != uid {
            return Err(EnvError::BaseWrongOwner {
                path: existing.display().to_string(),
                owner: meta.uid(),
                uid,
            });
        }
        if meta.mode() & 0o022 != 0 {
            return Err(EnvError::BaseWritable(format!(
                "{name}={} (nearest existing ancestor {})",
                path.display(),
                existing.display()
            )));
        }
    }

    Ok(())
}

fn nearest_existing(path: &Path) -> PathBuf {
    let mut current = path.to_path_buf();
    loop {
        if current.exists() {
            return current;
        }
        match current.parent() {
            Some(parent) => current = parent.to_path_buf(),
            None => return PathBuf::from("/"),
        }
    }
}

/// Canonicalize a path that may not exist yet, by canonicalizing the nearest
/// existing ancestor and appending the remaining components.
pub fn canonicalize_allow_missing(path: &Path) -> Result<PathBuf, EnvError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(EnvError::XdgParent(path.display().to_string()));
    }

    if path.exists() {
        return fs::canonicalize(path).map_err(|source| EnvError::Canonicalize {
            path: path.display().to_string(),
            source,
        });
    }

    let mut existing = path.to_path_buf();
    let mut tail: Vec<OsString> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(ToOwned::to_owned) else {
            return Err(EnvError::Canonicalize {
                path: path.display().to_string(),
                source: io::Error::new(io::ErrorKind::InvalidInput, "no existing ancestor"),
            });
        };
        tail.push(name);
        existing = existing
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/"));
    }

    let mut resolved = fs::canonicalize(&existing).map_err(|source| EnvError::Canonicalize {
        path: existing.display().to_string(),
        source,
    })?;
    for component in tail.iter().rev() {
        resolved.push(component);
    }
    Ok(resolved)
}

fn read_hostname() -> String {
    if let Ok(value) = fs::read_to_string("/etc/hostname") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt;

    fn vars(home: &Path) -> BTreeMap<String, OsString> {
        let mut map = BTreeMap::new();
        map.insert("HOME".to_string(), home.as_os_str().to_owned());
        map
    }

    fn uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn private_tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn resolves_defaults() {
        let temp = private_tempdir();
        let env = Env::from_vars(&vars(temp.path()), uid()).unwrap();
        assert_eq!(env.home, fs::canonicalize(temp.path()).unwrap());
        assert_eq!(env.cache_home, env.home.join(".cache"));
        assert_eq!(env.config_home, env.home.join(".config"));
        assert_eq!(env.data_home, env.home.join(".local/share"));
        assert_eq!(env.state_home, env.home.join(".local/state"));
        assert!(env.warnings.is_empty());
    }

    #[test]
    fn ignores_relative_xdg_vars() {
        let temp = private_tempdir();
        let mut map = vars(temp.path());
        map.insert(
            "XDG_CACHE_HOME".to_string(),
            OsString::from("relative/cache"),
        );
        let env = Env::from_vars(&map, uid()).unwrap();
        assert_eq!(env.cache_home, env.home.join(".cache"));
        assert!(env.warnings.iter().any(|w| w.contains("XDG_CACHE_HOME")));
    }

    #[test]
    fn accepts_xdg_outside_home_when_owned() {
        let home = private_tempdir();
        let outside = private_tempdir();
        let mut map = vars(home.path());
        map.insert(
            "XDG_CACHE_HOME".to_string(),
            outside.path().as_os_str().to_owned(),
        );
        let env = Env::from_vars(&map, uid()).unwrap();
        assert_eq!(env.cache_home, fs::canonicalize(outside.path()).unwrap());
    }

    #[test]
    fn rejects_group_writable_base_root() {
        let home = private_tempdir();
        let cache = home.path().join("cache");
        fs::create_dir(&cache).unwrap();
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o770)).unwrap();
        let mut map = vars(home.path());
        map.insert("XDG_CACHE_HOME".to_string(), cache.as_os_str().to_owned());
        assert!(matches!(
            Env::from_vars(&map, uid()),
            Err(EnvError::BaseWritable(_))
        ));
    }

    #[test]
    fn rejects_missing_home() {
        let temp = private_tempdir();
        let mut map = vars(temp.path());
        map.insert(
            "HOME".to_string(),
            temp.path().join("missing").as_os_str().to_owned(),
        );
        assert!(matches!(
            Env::from_vars(&map, uid()),
            Err(EnvError::HomeMissingPath(_))
        ));
    }

    #[test]
    fn rejects_overlapping_roots() {
        let home = private_tempdir();
        let mut map = vars(home.path());
        map.insert(
            "XDG_CACHE_HOME".to_string(),
            home.path().join("same").as_os_str().to_owned(),
        );
        map.insert(
            "XDG_DATA_HOME".to_string(),
            home.path().join("same").as_os_str().to_owned(),
        );
        assert!(matches!(
            Env::from_vars(&map, uid()),
            Err(EnvError::BaseOverlap { .. })
        ));
    }
}
