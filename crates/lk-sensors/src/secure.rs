//! Files the root daemon writes, and the paths it is willing to trust.
//!
//! Leakky runs as root, so every path it writes or executes from is a
//! privilege boundary. If a directory on the way is writable by a normal
//! user, anything running as that user (the malware we're watching for)
//! could swap a file for a symlink and have root overwrite or chown
//! something else, or replace the binary/rules root runs next time.
//!
//! So: the daemon only uses paths whose every component is owned by root
//! and not writable by group/other ([`check_trusted`]), and writes files
//! without following symlinks ([`write_private`], [`create_private`]).

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Replace `path` with `data` atomically, readable by owner only (0600).
///
/// The bytes go to a fresh temp file in the same directory (`O_EXCL |
/// O_NOFOLLOW`, so a planted symlink makes this fail instead of writing
/// through it), then `rename` swaps it in. `rename` replaces a symlink at
/// `path` itself, never its target.
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(
        ".{}.tmp-{}-{nanos}",
        name.to_string_lossy(),
        std::process::id()
    ));
    let res = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Create `path` fresh (0600) for streaming writes. An existing file or
/// symlink there is removed first (`unlink` never follows symlinks), and the
/// open refuses symlinks.
pub fn create_private(path: &Path) -> io::Result<File> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Create `path` with permissions `mode` only if nothing has that name yet: a file, folder,
/// pipe or link there makes this fail and stays as it is.
pub fn create_only(path: &Path, mode: u32) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Names of `path`'s extended attributes; none if they can't be read.
/// Doesn't follow a link.
#[allow(unsafe_code)]
pub fn xattr_names(path: &Path) -> Vec<String> {
    use std::os::unix::ffi::OsStrExt;
    let Ok(p) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return vec![];
    };
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: `p` is NUL-terminated, and `buf` is as long as we say.
    let n = unsafe {
        libc::listxattr(
            p.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::XATTR_NOFOLLOW,
        )
    };
    buf.truncate(usize::try_from(n).unwrap_or(0));
    buf.split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// Open an ordinary file for reading. Refuses links, folders and devices,
/// and doesn't wait on a pipe.
pub fn open_regular(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(f)
}

/// `mkdir -p` with 0700 for the directories it creates, and tighten an
/// existing `dir` to 0700 when we own it.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let md = std::fs::symlink_metadata(dir)?;
    if md.uid() == crate::euid() && md.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Why `path` can't be trusted by a root process, or `Ok` if it can: it and
/// every directory above it must be owned by root and not writable by group
/// or other. (Group `admin` counts: an admin user's processes can write
/// admin-group directories without sudo.)
pub fn check_trusted(path: &Path) -> Result<(), String> {
    let full = std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut cur: Option<PathBuf> = Some(full.clone());
    while let Some(p) = cur {
        let md = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if md.uid() != 0 {
            return Err(format!(
                "{} is owned by {} (uid {}), not root",
                p.display(),
                user_name(md.uid()).unwrap_or_else(|| "another user".into()),
                md.uid()
            ));
        }
        if md.mode() & 0o022 != 0 {
            return Err(format!(
                "{} can be modified by users other than root (mode {:o})",
                p.display(),
                md.mode() & 0o7777
            ));
        }
        cur = p.parent().map(Path::to_owned);
    }
    Ok(())
}

fn user_name(uid: u32) -> Option<String> {
    let out = std::process::Command::new("/usr/bin/id")
        .args(["-un", &uid.to_string()])
        .output()
        .ok()?;
    let n = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!n.is_empty()).then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lg-sec-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn write_private_replaces_symlinks_instead_of_following_them() {
        let d = tmpdir("w");
        let victim = d.join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        let p = d.join("ui.token");
        std::os::unix::fs::symlink(&victim, &p).unwrap();
        write_private(&p, b"secret").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        let md = std::fs::symlink_metadata(&p).unwrap();
        assert!(md.file_type().is_file());
        assert_eq!(md.mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "secret");
        // and again over a regular file
        write_private(&p, b"two").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "two");
        let leftovers = std::fs::read_dir(&d).unwrap().count();
        assert_eq!(leftovers, 2, "no temp files left behind");
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn create_private_does_not_follow_symlinks() {
        let d = tmpdir("c");
        let victim = d.join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        let p = d.join("sample.ndjson");
        std::os::unix::fs::symlink(&victim, &p).unwrap();
        let mut f = create_private(&p).unwrap();
        f.write_all(b"x").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(std::fs::symlink_metadata(&p).unwrap().file_type().is_file());
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn trust_requires_root_owned_chain() {
        assert_eq!(check_trusted(Path::new("/usr/bin/true")), Ok(()));
        // our own temp dir is owned by us (tests don't run as root)
        let d = tmpdir("t");
        let err = check_trusted(&d).unwrap_err();
        assert!(
            err.contains("not root") || err.contains("modified"),
            "{err}"
        );
        std::fs::remove_dir_all(d).ok();
        // world-writable even though root-owned
        let err = check_trusted(Path::new("/private/tmp")).unwrap_err();
        assert!(err.contains("modified"), "{err}");
    }

    #[test]
    fn private_dir_is_0700() {
        let d = tmpdir("p").join("a/b");
        ensure_private_dir(&d).unwrap();
        let mode = std::fs::metadata(&d).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o700);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&d).unwrap();
        assert_eq!(std::fs::metadata(&d).unwrap().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(d.parent().unwrap().parent().unwrap()).ok();
    }
}
