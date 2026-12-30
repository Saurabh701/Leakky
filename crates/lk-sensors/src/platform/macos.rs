//! macOS side of [`crate::platform`].

use std::ffi::CStr;
use std::path::Path;

/// Are there sensors for this system, so that `leakky run` can watch it?
pub const CAN_MONITOR: bool = true;

/// Root-owned folder with the rules `install.sh` puts in place.
pub const RULES_DIR: &str = "/Library/Application Support/Leakky/rules";
/// Where launchd sends the background service's output.
pub const LOG: &str = "/Library/Logs/Leakky/leakky.log";
/// The folder people's home folders are in, with a slash at the end.
pub const HOMES: &str = "/Users/";
/// Accounts from this uid up belong to people; below are system accounts.
pub const FIRST_PERSON_UID: u32 = 501;

pub const LSOF: &str = "/usr/sbin/lsof";
/// Opens a link in the user's browser.
pub const OPEN: &str = "/usr/bin/open";

/// `SF_DATALESS`: the file's content lives in the cloud, not on disk.
pub fn is_dataless(p: &Path) -> bool {
    use std::os::macos::fs::MetadataExt;
    const SF_DATALESS: u32 = 0x4000_0000;
    std::fs::metadata(p).is_ok_and(|m| m.st_flags() & SF_DATALESS != 0)
}

/// uid of the person logged in at the screen (owner of /dev/console), if
/// it's a real user (at the login window it's root). With fast user
/// switching this follows whoever is at the screen.
pub fn console_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/dev/console")
        .ok()
        .map(|m| m.uid())
        .filter(|u| *u >= FIRST_PERSON_UID)
}

/// Names of `p`'s extended attributes into `buf`, not following a link.
/// Returns the length, or -1.
#[allow(unsafe_code)]
pub(crate) fn list_xattrs(p: &CStr, buf: &mut [u8]) -> isize {
    // SAFETY: `p` is NUL-terminated, and `buf` is as long as we say.
    unsafe {
        libc::listxattr(
            p.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::XATTR_NOFOLLOW,
        )
    }
}
