//! Read-only size scanning. Never follows symlinks and never deletes anything.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use walkdir::WalkDir;

#[derive(Debug, Clone, Default)]
pub struct SizeSummary {
    /// Sum of `st_size` values.
    pub apparent: u64,
    /// Sum of allocated blocks (`st_blocks * 512`).
    pub allocated: u64,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub errors: u64,
    pub first_error: Option<String>,
    pub newest_mtime: Option<SystemTime>,
}

impl SizeSummary {
    pub fn is_complete(&self) -> bool {
        self.errors == 0
    }
}

#[derive(Debug, Clone)]
pub struct EntrySize {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: SizeSummary,
}

/// Measure a tree without following symlinks or crossing into linked content.
pub fn size_of(root: &Path) -> SizeSummary {
    let mut summary = SizeSummary::default();
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();

    for entry in WalkDir::new(root).follow_links(false).into_iter() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                summary.errors += 1;
                if summary.first_error.is_none() {
                    summary.first_error = Some(error.to_string());
                }
                continue;
            }
        };

        let meta = match fs::symlink_metadata(entry.path()) {
            Ok(meta) => meta,
            Err(error) => {
                summary.errors += 1;
                if summary.first_error.is_none() {
                    summary.first_error = Some(format!("{}: {error}", entry.path().display()));
                }
                continue;
            }
        };

        if let Ok(modified) = meta.modified() {
            summary.newest_mtime = Some(match summary.newest_mtime {
                Some(current) if current >= modified => current,
                _ => modified,
            });
        }

        let file_type = meta.file_type();
        if file_type.is_symlink() {
            summary.symlinks += 1;
            summary.apparent = summary.apparent.saturating_add(meta.size());
            summary.allocated = summary
                .allocated
                .saturating_add(meta.blocks().saturating_mul(512));
            continue;
        }

        if file_type.is_dir() {
            summary.dirs += 1;
            summary.allocated = summary
                .allocated
                .saturating_add(meta.blocks().saturating_mul(512));
            continue;
        }

        // Count a hardlinked inode only once.
        if meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino())) {
            continue;
        }

        summary.files += 1;
        summary.apparent = summary.apparent.saturating_add(meta.size());
        summary.allocated = summary
            .allocated
            .saturating_add(meta.blocks().saturating_mul(512));
    }

    summary
}

/// Measure the immediate children of a directory, sorted largest first.
pub fn top_entries(root: &Path) -> Result<Vec<EntrySize>, std::io::Error> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        let is_dir = meta.is_dir();
        let size = if is_dir {
            size_of(&path)
        } else {
            SizeSummary {
                apparent: meta.size(),
                allocated: meta.blocks().saturating_mul(512),
                files: 1,
                ..Default::default()
            }
        };
        entries.push(EntrySize {
            name: entry.file_name().to_string_lossy().into_owned(),
            path,
            is_dir,
            size,
        });
    }
    entries.sort_by(|a, b| {
        b.size
            .allocated
            .cmp(&a.size.allocated)
            .then_with(|| b.size.apparent.cmp(&a.size.apparent))
    });
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn does_not_follow_symlinks() {
        let outside = tempfile::tempdir().unwrap();
        let inside = tempfile::tempdir().unwrap();
        let target = outside.path().join("big");
        fs::write(&target, vec![b'x'; 100_000]).unwrap();
        symlink(&target, inside.path().join("link")).unwrap();
        fs::write(inside.path().join("small"), b"hello").unwrap();

        let summary = size_of(inside.path());
        assert_eq!(summary.errors, 0);
        assert_eq!(summary.files, 1);
        assert_eq!(summary.symlinks, 1);
        assert!(
            summary.apparent < 10_000,
            "symlink target must not be counted: {summary:?}"
        );
    }

    #[test]
    fn counts_hardlinks_once() {
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("a");
        fs::write(&first, vec![b'x'; 4096]).unwrap();
        fs::hard_link(&first, temp.path().join("b")).unwrap();

        let summary = size_of(temp.path());
        assert_eq!(summary.files, 1);
        assert!(summary.apparent >= 4096);
        assert!(summary.apparent < 8192);
    }

    #[test]
    fn reports_incomplete_scan() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let blocked = temp.path().join("blocked");
        fs::create_dir(&blocked).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
        let summary = size_of(temp.path());
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(summary.errors > 0);
        assert!(!summary.is_complete());
    }
}
