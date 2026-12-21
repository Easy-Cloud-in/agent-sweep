//! Minimal Linux `/proc` scanner.
//!
//! Linux-only by design for v1. We read `/proc` directly instead of pulling in a
//! large process-inspection dependency; this keeps the code auditable and gives
//! us open-fd/mmap checks that general-purpose crates usually do not expose.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InUseReason {
    Exe,
    Cwd,
    Fd,
    Map,
}

#[derive(Debug, Clone)]
pub struct ProcessUsing {
    pub pid: u32,
    pub reason: InUseReason,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Default)]
pub struct ProcessVisibility {
    pub process_dirs: usize,
    pub readable_exe: usize,
}

/// True if any same-user process executable matches one of the agent names.
pub fn agent_running(executables: &[String]) -> bool {
    if executables.is_empty() {
        return false;
    }
    let uid = rustix::process::geteuid().as_raw();
    for pid in process_ids() {
        let Ok(meta) = fs::metadata(format!("/proc/{pid}")) else {
            continue;
        };
        if meta.uid() != uid {
            continue;
        }
        let exe_name = fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .and_then(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            });
        if let Some(name) = exe_name
            && executables.iter().any(|candidate| candidate == &name)
        {
            return true;
        }
        if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
            let comm = comm.trim();
            if executables.iter().any(|candidate| candidate == comm) {
                return true;
            }
        }
    }
    false
}

/// Find same-user processes whose exe/cwd/open fd/mmap is equal to or inside
/// `target`. This is a best-effort check and never kills anything.
pub fn processes_using(target: &Path) -> Vec<ProcessUsing> {
    let uid = rustix::process::geteuid().as_raw();
    let mut found = Vec::new();

    for pid in process_ids() {
        let Ok(meta) = fs::metadata(format!("/proc/{pid}")) else {
            continue;
        };
        if meta.uid() != uid {
            continue;
        }

        for (reason, link) in [
            (InUseReason::Exe, format!("/proc/{pid}/exe")),
            (InUseReason::Cwd, format!("/proc/{pid}/cwd")),
        ] {
            if let Ok(path) = fs::read_link(&link)
                && is_equal_or_inside(&path, target)
            {
                found.push(ProcessUsing { pid, reason, path });
            }
        }

        if let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) {
            for entry in entries.flatten() {
                if let Ok(path) = fs::read_link(entry.path())
                    && is_equal_or_inside(&path, target)
                {
                    found.push(ProcessUsing {
                        pid,
                        reason: InUseReason::Fd,
                        path,
                    });
                    break;
                }
            }
        }

        if let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) {
            for line in maps.lines() {
                if let Some(path) = path_from_maps_line(line)
                    && is_equal_or_inside(&path, target)
                {
                    found.push(ProcessUsing {
                        pid,
                        reason: InUseReason::Map,
                        path,
                    });
                    break;
                }
            }
        }
    }

    found
}

/// Basic visibility check for `doctor` (hidepid/containers can limit this).
pub fn visibility() -> ProcessVisibility {
    let mut visibility = ProcessVisibility::default();
    for pid in process_ids() {
        visibility.process_dirs += 1;
        if fs::read_link(format!("/proc/{pid}/exe")).is_ok() {
            visibility.readable_exe += 1;
        }
    }
    visibility
}

fn process_ids() -> impl Iterator<Item = u32> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().to_string_lossy().parse::<u32>().ok())
}

fn is_equal_or_inside(path: &Path, target: &Path) -> bool {
    path == target || path.starts_with(target)
}

/// Extract a pathname from a `/proc/<pid>/maps` line. The pathname may contain
/// spaces; everything after the inode field is treated as the path.
fn path_from_maps_line(line: &str) -> Option<PathBuf> {
    // address perms offset dev inode [pathname]
    let mut fields = line.splitn(6, ' ');
    for _ in 0..5 {
        fields.next()?;
    }
    let rest = fields.next()?.trim();
    if rest.is_empty() || !rest.starts_with('/') {
        return None;
    }
    let cleaned = rest.strip_suffix(" (deleted)").unwrap_or(rest).trim();
    Some(PathBuf::from(cleaned))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn finds_process_with_cwd_inside_target() {
        let temp = tempfile::tempdir().unwrap();
        let mut child = Command::new("sleep")
            .arg("5")
            .current_dir(temp.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let found = processes_using(temp.path());
        let _ = child.kill();
        let _ = child.wait();

        assert!(
            found.iter().any(|p| p.reason == InUseReason::Cwd),
            "expected to find child cwd inside target: {found:?}"
        );
    }

    #[test]
    fn parses_maps_paths() {
        let line = "7f00-7f01 r--p 00000000 08:01 12345 /usr/lib/libc.so.6";
        assert_eq!(
            path_from_maps_line(line),
            Some(PathBuf::from("/usr/lib/libc.so.6"))
        );
        let deleted = "7f00-7f01 r--p 00000000 08:01 12345 /tmp/foo (deleted)";
        assert_eq!(
            path_from_maps_line(deleted),
            Some(PathBuf::from("/tmp/foo"))
        );
    }
}
