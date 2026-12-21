//! `/proc/self/mountinfo` parser and mount-point checks.
//!
//! Cleanup candidates are rejected if the target itself is a mount point or
//! contains any mount point. The parser is intentionally small and testable
//! with synthetic mount tables.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum MountError {
    #[error("cannot read /proc/self/mountinfo: {0}")]
    Read(#[source] std::io::Error),
    #[error("malformed /proc/self/mountinfo line: {0}")]
    Malformed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_point: PathBuf,
    pub major: u32,
    pub minor: u32,
    pub fs_type: String,
}

#[derive(Debug, Clone, Default)]
pub struct MountTable {
    entries: Vec<MountEntry>,
}

impl MountTable {
    pub fn read() -> Result<Self, MountError> {
        let text = fs::read_to_string("/proc/self/mountinfo").map_err(MountError::Read)?;
        Self::from_text(&text)
    }

    pub fn from_text(text: &str) -> Result<Self, MountError> {
        let mut entries = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            entries.push(parse_line(line)?);
        }
        Ok(Self { entries })
    }

    #[cfg(test)]
    pub fn from_entries(entries: Vec<MountEntry>) -> Self {
        Self { entries }
    }

    pub fn entries(&self) -> &[MountEntry] {
        &self.entries
    }

    /// True when `path` is itself a mount point.
    pub fn is_mount_point(&self, path: &Path) -> bool {
        self.entries.iter().any(|entry| entry.mount_point == path)
    }

    /// True when any mount point is equal to or below `path`.
    pub fn contains_mount_at_or_below(&self, path: &Path) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.mount_point.starts_with(path))
    }

    /// Return the mount point equal to or below `path`, for diagnostics.
    pub fn offending_mount(&self, path: &Path) -> Option<&Path> {
        self.entries
            .iter()
            .find(|entry| entry.mount_point.starts_with(path))
            .map(|entry| entry.mount_point.as_path())
    }

    /// The mount point that is equal to or above `path`, if any.
    pub fn mount_containing(&self, path: &Path) -> Option<&Path> {
        self.entries
            .iter()
            .filter(|entry| path.starts_with(&entry.mount_point))
            .max_by_key(|entry| entry.mount_point.as_os_str().len())
            .map(|entry| entry.mount_point.as_path())
    }
}

fn parse_line(line: &str) -> Result<MountEntry, MountError> {
    // mount ID, parent ID, major:minor, root, mount point, mount options,
    // optional fields..., " - ", filesystem type, source, super options.
    let (left, right) = line
        .split_once(" - ")
        .ok_or_else(|| MountError::Malformed(line.to_string()))?;
    let fields: Vec<&str> = left.split_whitespace().collect();
    if fields.len() < 6 {
        return Err(MountError::Malformed(line.to_string()));
    }
    let (major, minor) = fields[2]
        .split_once(':')
        .ok_or_else(|| MountError::Malformed(line.to_string()))?;
    let major = major
        .parse::<u32>()
        .map_err(|_| MountError::Malformed(line.to_string()))?;
    let minor = minor
        .parse::<u32>()
        .map_err(|_| MountError::Malformed(line.to_string()))?;
    let fs_type = right
        .split_whitespace()
        .next()
        .ok_or_else(|| MountError::Malformed(line.to_string()))?
        .to_string();
    let mount_point = PathBuf::from(unescape_mountinfo_field(fields[4]));
    Ok(MountEntry {
        mount_point,
        major,
        minor,
        fs_type,
    })
}

/// Decode octal escapes such as `\040` (space), `\011` (tab), `\012`
/// (newline) and `\134` (backslash) used by `/proc` path fields.
pub fn unescape_mountinfo_field(field: &str) -> OsString {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 3 < bytes.len() {
            let digits = &bytes[index + 1..index + 4];
            if digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
                let value = (digits[0] - b'0') * 64 + (digits[1] - b'0') * 8 + (digits[2] - b'0');
                out.push(value);
                index += 4;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    OsString::from_vec(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
23 28 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
29 23 0:22 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:8 - cgroup2 cgroup2 rw
94 28 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
101 94 0:50 / /tmp/with\\040space rw,nosuid,nodev shared:30 - tmpfs tmpfs rw
102 94 8:1 /home /home/user/.cache/bind rw,relatime shared:1 - ext4 /dev/sda1 rw
";

    #[test]
    fn parses_mountinfo() {
        let table = MountTable::from_text(SAMPLE).unwrap();
        assert_eq!(table.entries().len(), 5);
        assert_eq!(
            table.entries()[3].mount_point,
            PathBuf::from("/tmp/with space")
        );
        assert_eq!(table.entries()[3].fs_type, "tmpfs");
        assert_eq!(table.entries()[2].major, 8);
        assert_eq!(table.entries()[2].minor, 1);
    }

    #[test]
    fn detects_mount_points_at_or_below_target() {
        let table = MountTable::from_text(SAMPLE).unwrap();
        assert!(table.is_mount_point(Path::new("/tmp/with space")));
        assert!(table.contains_mount_at_or_below(Path::new("/tmp")));
        assert!(table.contains_mount_at_or_below(Path::new("/home/user/.cache")));
        assert!(!table.contains_mount_at_or_below(Path::new("/home/user/.cache/agent")));
        assert_eq!(
            table.offending_mount(Path::new("/home/user/.cache")),
            Some(Path::new("/home/user/.cache/bind"))
        );
        assert_eq!(
            table.mount_containing(Path::new("/tmp/with space/x")),
            Some(Path::new("/tmp/with space"))
        );
    }

    #[test]
    fn unescapes_octal_sequences() {
        assert_eq!(
            unescape_mountinfo_field("/a\\040b\\011c\\012d\\134e"),
            OsString::from("/a b\tc\nd\\e")
        );
        assert_eq!(unescape_mountinfo_field("/plain"), OsString::from("/plain"));
    }

    #[test]
    fn rejects_malformed_lines() {
        assert!(matches!(
            MountTable::from_text("not a mountinfo line"),
            Err(MountError::Malformed(_))
        ));
        assert!(matches!(
            MountTable::from_text("1 2 nope / / rw - ext4 /dev/sda1 rw"),
            Err(MountError::Malformed(_))
        ));
    }
}
