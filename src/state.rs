//! Private state directory, advisory single-instance lock, and atomic writes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{Mode, OFlags};
use thiserror::Error;

use crate::env::Env;

pub const STATE_DIR_NAME: &str = "agent-sweep";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum StateError {
    #[error("state I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("refusing symlink in state path: {0}")]
    Symlink(String),
    #[error("state path is not a directory: {0}")]
    NotDir(String),
    #[error("state path {path} is owned by uid {owner}, expected {uid}")]
    WrongOwner { path: String, owner: u32, uid: u32 },
    #[error("another sweep instance holds the lock{detail}")]
    Locked { detail: String },
    #[error("invalid state-relative path: {0}")]
    BadRelativePath(String),
}

/// Our private directory under `XDG_STATE_HOME`.
#[derive(Debug, Clone)]
pub struct StateDir {
    pub root: PathBuf,
    pub uid: u32,
}

/// Held advisory lock. Releasing the file releases the lock.
#[derive(Debug)]
pub struct LockGuard {
    file: File,
    #[allow(dead_code)]
    path: PathBuf,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl StateDir {
    pub fn new(env: &Env) -> Self {
        Self {
            root: env.state_home.join(STATE_DIR_NAME),
            uid: env.uid,
        }
    }

    pub fn plans_dir(&self) -> PathBuf {
        self.root.join("plans")
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.root.join("reports")
    }

    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join("quarantine")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    pub fn audit_log(&self) -> PathBuf {
        self.logs_dir().join("audit.jsonl")
    }

    pub fn lock_path(&self) -> PathBuf {
        self.root.join("lock")
    }

    /// Create the private state directory if needed and verify it is safe.
    pub fn open_private(&self) -> Result<(), StateError> {
        ensure_base_dir(&self.root, self.uid)?;
        Ok(())
    }

    /// Ensure a private child directory exists under the state root.
    pub fn ensure_child(&self, name: &str) -> Result<PathBuf, StateError> {
        self.open_private()?;
        if name.contains('/') || name == "." || name == ".." {
            return Err(StateError::BadRelativePath(name.to_string()));
        }
        let path = self.root.join(name);
        ensure_private_dir(&path, self.uid)?;
        Ok(path)
    }

    /// Acquire the exclusive single-instance lock.
    pub fn lock(&self, command: &str) -> Result<LockGuard, StateError> {
        self.open_private()?;
        let path = self.lock_path();

        let fd = rustix::fs::open(
            &path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|errno| StateError::Io {
            path: path.display().to_string(),
            source: io::Error::from(errno),
        })?;
        let mut file = File::from(fd);

        let meta = file.metadata().map_err(|source| StateError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if meta.uid() != self.uid {
            return Err(StateError::WrongOwner {
                path: path.display().to_string(),
                owner: meta.uid(),
                uid: self.uid,
            });
        }
        // Keep the lock file private even if it pre-existed with broad modes.
        if meta.mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|source| StateError::Io {
                    path: path.display().to_string(),
                    source,
                })?;
        }

        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                let mut info = String::new();
                let _ = file.read_to_string(&mut info);
                let detail = info.trim();
                return Err(StateError::Locked {
                    detail: if detail.is_empty() {
                        String::new()
                    } else {
                        format!(" ({detail})")
                    },
                });
            }
            Err(std::fs::TryLockError::Error(source)) => {
                return Err(StateError::Io {
                    path: path.display().to_string(),
                    source,
                });
            }
        }

        // Record diagnostics only; the OS lock is authoritative.
        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = writeln!(
            file,
            "pid={} command={} started={}",
            std::process::id(),
            command,
            crate::util::now_rfc3339()
        );
        let _ = file.flush();

        Ok(LockGuard { file, path })
    }

    /// Write a file atomically under the state root.
    pub fn write_atomic(&self, relative: &Path, bytes: &[u8]) -> Result<PathBuf, StateError> {
        self.open_private()?;
        validate_relative(relative)?;

        let target = self.root.join(relative);
        let parent = target
            .parent()
            .ok_or_else(|| StateError::BadRelativePath(relative.display().to_string()))?;
        ensure_dir_chain(&self.root, parent, self.uid)?;

        let file_name = target
            .file_name()
            .ok_or_else(|| StateError::BadRelativePath(relative.display().to_string()))?
            .to_string_lossy()
            .into_owned();
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(".tmp-{}-{}-{}", std::process::id(), counter, file_name);
        let temp_path = parent.join(temp_name);

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&temp_path)
            .map_err(|source| StateError::Io {
                path: temp_path.display().to_string(),
                source,
            })?;

        let write_result = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);

        if let Err(source) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(StateError::Io {
                path: temp_path.display().to_string(),
                source,
            });
        }

        fs::rename(&temp_path, &target).map_err(|source| StateError::Io {
            path: target.display().to_string(),
            source,
        })?;
        // Best-effort durability of the directory entry.
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(target)
    }
}

/// Read a state file without following a final symlink.
pub fn read_nofollow(path: &Path) -> Result<String, StateError> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| StateError::Io {
        path: path.display().to_string(),
        source: io::Error::from(errno),
    })?;
    let mut file = File::from(fd);
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|source| StateError::Io {
            path: path.display().to_string(),
            source,
        })?;
    Ok(text)
}

fn validate_relative(relative: &Path) -> Result<(), StateError> {
    if relative.as_os_str().is_empty() || relative.is_absolute() {
        return Err(StateError::BadRelativePath(relative.display().to_string()));
    }
    for component in relative.components() {
        match component {
            Component::Normal(_) => {}
            _ => return Err(StateError::BadRelativePath(relative.display().to_string())),
        }
    }
    Ok(())
}

fn ensure_dir_chain(root: &Path, target: &Path, uid: u32) -> Result<(), StateError> {
    let relative = target
        .strip_prefix(root)
        .map_err(|_| StateError::BadRelativePath(target.display().to_string()))?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(StateError::BadRelativePath(target.display().to_string()));
        };
        current.push(name);
        ensure_private_dir(&current, uid)?;
    }
    Ok(())
}

/// Create a base directory if missing; never chmod an existing base root.
fn ensure_base_dir(path: &Path, uid: u32) -> Result<(), StateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StateError::Symlink(path.display().to_string()));
            }
            if !meta.is_dir() {
                return Err(StateError::NotDir(path.display().to_string()));
            }
            if meta.uid() != uid {
                return Err(StateError::WrongOwner {
                    path: path.display().to_string(),
                    owner: meta.uid(),
                    uid,
                });
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|source| StateError::Io {
                    path: parent.display().to_string(),
                    source,
                })?;
            }
            fs::create_dir(path).map_err(|source| StateError::Io {
                path: path.display().to_string(),
                source,
            })?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| {
                StateError::Io {
                    path: path.display().to_string(),
                    source,
                }
            })?;
        }
        Err(source) => {
            return Err(StateError::Io {
                path: path.display().to_string(),
                source,
            });
        }
    }
    Ok(())
}

/// Create a private directory (0700) under an already validated parent.
fn ensure_private_dir(path: &Path, uid: u32) -> Result<(), StateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StateError::Symlink(path.display().to_string()));
            }
            if !meta.is_dir() {
                return Err(StateError::NotDir(path.display().to_string()));
            }
            if meta.uid() != uid {
                return Err(StateError::WrongOwner {
                    path: path.display().to_string(),
                    owner: meta.uid(),
                    uid,
                });
            }
            if meta.mode() & 0o077 != 0 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| {
                    StateError::Io {
                        path: path.display().to_string(),
                        source,
                    }
                })?;
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(path).map_err(|source| StateError::Io {
                path: path.display().to_string(),
                source,
            })?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| {
                StateError::Io {
                    path: path.display().to_string(),
                    source,
                }
            })?;
        }
        Err(source) => {
            return Err(StateError::Io {
                path: path.display().to_string(),
                source,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::Env;
    use std::collections::BTreeMap;
    use std::ffi::OsString;

    fn fake_env() -> (tempfile::TempDir, Env) {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut vars = BTreeMap::new();
        vars.insert("HOME".to_string(), OsString::from(temp.path()));
        // Keep the state under the temp home so the real machine is untouched.
        let env = Env::from_vars(&vars, rustix::process::geteuid().as_raw()).unwrap();
        (temp, env)
    }

    #[test]
    fn creates_private_state_dir() {
        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        state.open_private().unwrap();
        let meta = fs::symlink_metadata(&state.root).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.mode() & 0o777, 0o700);
    }

    #[test]
    fn lock_is_exclusive() {
        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        let _guard = state.lock("test").unwrap();
        let second = state.lock("test");
        assert!(matches!(second, Err(StateError::Locked { .. })));
    }

    #[test]
    fn atomic_write_creates_private_file() {
        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        let path = state
            .write_atomic(Path::new("plans/test.json"), b"{\"ok\":true}\n")
            .unwrap();
        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(content, "{\"ok\":true}\n");
        let meta = fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
    }

    #[test]
    fn rejects_state_relative_traversal() {
        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        assert!(matches!(
            state.write_atomic(Path::new("../escape"), b"x"),
            Err(StateError::BadRelativePath(_))
        ));
        assert!(matches!(
            state.write_atomic(Path::new("/tmp/escape"), b"x"),
            Err(StateError::BadRelativePath(_))
        ));
    }

    #[test]
    fn refuses_symlinked_lock_file() {
        use std::os::unix::fs::symlink;

        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        state.open_private().unwrap();
        let target = state.root.join("target");
        fs::write(&target, b"x").unwrap();
        symlink(&target, state.lock_path()).unwrap();
        let result = state.lock("test");
        assert!(matches!(
            result,
            Err(StateError::Io { .. }) | Err(StateError::Symlink(_))
        ));
    }
}
