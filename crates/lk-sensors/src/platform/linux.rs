//! Linux side of [`crate::platform`].

use std::ffi::CStr;
use std::path::Path;

/// Root-owned folder with the installed rules.
pub const RULES_DIR: &str = "/etc/leakky/rules";
/// The background service's output.
pub const LOG: &str = "/var/log/leakky/leakky.log";
/// The folder people's home folders are in, with a slash at the end.
pub const HOMES: &str = "/home/";
/// Accounts from this uid up belong to people; below are system accounts.
pub const FIRST_PERSON_UID: u32 = 1000;

pub const LSOF: &str = "/usr/bin/lsof";
/// Opens a link in the user's browser.
pub const OPEN: &str = "/usr/bin/xdg-open";

/// Only macOS keeps files whose content is fetched when they're read.
pub fn is_dataless(_: &Path) -> bool {
    false
}

/// uid of the person logged in at the screen, if it's a real user (at the
/// login screen it's the display manager's account). A server has no screen,
/// so there it's who started Leakky with sudo.
pub fn console_uid() -> Option<u32> {
    std::fs::read_to_string("/run/systemd/seats/seat0")
        .ok()
        .and_then(|s| active_uid(&s))
        .or_else(|| person(&std::env::var("SUDO_UID").ok()?))
}

fn person(uid: &str) -> Option<u32> {
    // 65534 is `nobody`
    uid.parse()
        .ok()
        .filter(|u| *u >= FIRST_PERSON_UID && *u != 65534)
}

/// `ACTIVE_UID` in systemd-logind's description of a seat.
fn active_uid(seat: &str) -> Option<u32> {
    seat.lines()
        .find_map(|l| l.strip_prefix("ACTIVE_UID="))
        .and_then(person)
}

/// Names of `p`'s extended attributes into `buf`, not following a link.
/// Returns the length, or -1.
#[allow(unsafe_code)]
pub(crate) fn list_xattrs(p: &CStr, buf: &mut [u8]) -> isize {
    // SAFETY: `p` is NUL-terminated, and `buf` is as long as we say.
    unsafe { libc::llistxattr(p.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) }
}

#[cfg(test)]
mod tests {
    use super::active_uid;

    #[test]
    fn the_person_at_the_screen_comes_from_the_seat() {
        let seat = |uid: &str| {
            format!("# This is private data. Do not parse.\nIS_SEAT0=1\nACTIVE=2\nACTIVE_UID={uid}\nSESSIONS=2 c1\n")
        };
        assert_eq!(active_uid(&seat("1000")), Some(1000));
        assert_eq!(active_uid(&seat("120")), None, "the login screen");
        assert_eq!(active_uid(&seat("65534")), None, "nobody");
        assert_eq!(active_uid("IS_SEAT0=1\n"), None, "no one logged in");
    }
}
