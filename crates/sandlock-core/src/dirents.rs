// getdents answers the supervisor builds itself: the dirent64 encoder and
// the deterministic listing.

use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use crate::procfs::{canon_proc_namespace, net};
use crate::seccomp::notif::{dup_fd_from_pid, write_child_mem, NotifAction};
use crate::sys::structs::SeccompNotif;

pub(crate) const DT_DIR: u8 = 4;
pub(crate) const DT_REG: u8 = 8;
pub(crate) const DT_LNK: u8 = 10;

/// Build a single linux_dirent64 entry.
/// struct linux_dirent64 { u64 d_ino; s64 d_off; u16 d_reclen; u8 d_type; char d_name[]; }
/// d_reclen is 8-byte aligned.
///
/// Returns `None` if `name` exceeds the Linux NAME_MAX limit (255 bytes) —
/// such names can't appear in a real dirent stream, and accepting them would
/// produce a record whose `d_reclen` overflows the u16 field.
pub(crate) fn build_dirent64(d_ino: u64, d_off: i64, d_type: u8, name: &str) -> Option<Vec<u8>> {
    const NAME_MAX: usize = 255;
    let name_bytes = name.as_bytes();
    if name_bytes.len() > NAME_MAX {
        return None;
    }
    let reclen = ((19 + name_bytes.len() + 1) + 7) & !7; // +1 NUL, align to 8
    let mut buf = vec![0u8; reclen];
    buf[0..8].copy_from_slice(&d_ino.to_ne_bytes());
    buf[8..16].copy_from_slice(&d_off.to_ne_bytes());
    buf[16..18].copy_from_slice(&(reclen as u16).to_ne_bytes());
    buf[18] = d_type;
    buf[19..19 + name_bytes.len()].copy_from_slice(name_bytes);
    Some(buf)
}

/// Build a single linux_dirent entry, what the old getdents returns: the
/// name starts where dirent64 keeps d_type, and d_type is the last byte.
/// Both layouts round to the same record length.
pub(crate) fn build_legacy_dirent(
    d_ino: u64,
    d_off: i64,
    d_type: u8,
    name: &str,
) -> Option<Vec<u8>> {
    let mut record = build_dirent64(d_ino, d_off, d_type, name)?;
    record[18..].fill(0);
    record[18..18 + name.len()].copy_from_slice(name.as_bytes());
    *record.last_mut()? = d_type;
    Some(record)
}

/// Handle getdents64/getdents for deterministic directory listing.
pub(crate) async fn handle_sorted_getdents(notif: &SeccompNotif, notif_fd: RawFd) -> NotifAction {
    let child_fd = (notif.data.args[0] & 0xFFFF_FFFF) as i32;

    let dir_path = match std::fs::read_link(format!("/proc/{}/fd/{}", notif.pid, child_fd)) {
        Ok(t) => t,
        Err(_) => return NotifAction::Continue,
    };
    if net::lookup(&canon_proc_namespace(&dir_path.to_string_lossy())) != net::NetEntry::Outside {
        return NotifAction::Continue;
    }

    let Some(cursor) = Cursor::of(notif.pid, child_fd) else {
        return NotifAction::Continue;
    };
    let through_fd = PathBuf::from(format!("/proc/self/fd/{}", cursor.fd.as_raw_fd()));
    let dir = match std::fs::read_dir(&through_fd) {
        Ok(d) => d,
        Err(_) => return NotifAction::Continue,
    };
    let names = dir
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned());
    cursor.answer(notif, notif_fd, &dir_path, names, |name| {
        stat_dirent(&through_fd.join(name))
    })
}

/// The child's own directory description and its file position, which
/// holds the cookie of the last entry returned. Nothing is cached, and like
/// an htree cookie the position stays valid when entries are added or
/// removed between reads.
pub(crate) struct Cursor {
    fd: OwnedFd,
    pos: i64,
}

impl Cursor {
    pub(crate) fn of(pid: u32, child_fd: i32) -> Option<Self> {
        let fd = dup_fd_from_pid(pid, child_fd).ok()?;
        let pos = unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_CUR) };
        (pos >= 0).then_some(Self { fd, pos })
    }

    pub(crate) fn at_start(&self) -> bool {
        self.pos == 0
    }

    /// Whether an earlier answer from here left the position, as opposed to
    /// the kernel's own listing of the directory.
    pub(crate) fn is_ours(&self) -> bool {
        (COOKIE_BASE..COOKIE_BASE << 1).contains(&self.pos)
    }

    /// Answer one getdents with the entries of `names` past the position,
    /// in cookie order. `stat` gives the type and inode of a name, and is
    /// asked only for the entries that fit.
    pub(crate) fn answer(
        &self,
        notif: &SeccompNotif,
        notif_fd: RawFd,
        dir_path: &Path,
        names: impl Iterator<Item = String>,
        stat: impl Fn(&str) -> Option<(u8, u64)>,
    ) -> NotifAction {
        let buf_addr = notif.data.args[1];
        let buf_size = (notif.data.args[2] & 0xFFFF_FFFF) as usize;
        let pos = self.pos;
        let build = if Some(notif.data.nr as i64) == crate::arch::sys_getdents() {
            build_legacy_dirent
        } else {
            build_dirent64
        };

        let mut pending: Vec<(i64, String)> = [".", ".."]
            .into_iter()
            .map(str::to_string)
            .chain(names)
            .map(|name| (dirent_cookie(&name), name))
            .filter(|(cookie, _)| *cookie > pos)
            .collect();
        pending.sort();

        let mut result = Vec::new();
        let mut last = pos;
        let mut group_start = (0, pos);
        for (cookie, name) in &pending {
            let (d_type, d_ino) = match name.as_str() {
                "." => stat_dirent(dir_path),
                ".." => stat_dirent(dir_path.parent().unwrap_or(dir_path)),
                name => stat(name),
            }
            .unwrap_or((DT_REG, 0));
            let Some(entry) = build(d_ino, *cookie, d_type, name) else {
                continue;
            };
            if *cookie != last {
                group_start = (result.len(), last);
            }
            if result.len() + entry.len() > buf_size {
                // Entries sharing a cookie must land in one batch, or the
                // resume point would skip the rest of them.
                if *cookie == last {
                    (result, last) = (result[..group_start.0].to_vec(), group_start.1);
                }
                break;
            }
            result.extend_from_slice(&entry);
            last = *cookie;
        }
        if result.is_empty() {
            return if pending.is_empty() {
                NotifAction::ReturnValue(0)
            } else {
                NotifAction::Errno(libc::EINVAL)
            };
        }

        if unsafe { libc::lseek(self.fd.as_raw_fd(), last, libc::SEEK_SET) } != last {
            return NotifAction::Continue;
        }
        if write_child_mem(notif_fd, notif.id, notif.pid, buf_addr, &result).is_err() {
            unsafe { libc::lseek(self.fd.as_raw_fd(), pos, libc::SEEK_SET) };
            return NotifAction::Errno(libc::EFAULT);
        }
        NotifAction::ReturnValue(result.len() as i64)
    }
}

/// The dirent type and inode of `path` itself, not of what it links to.
pub(crate) fn stat_dirent(path: &Path) -> Option<(u8, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    let d_type = if meta.is_dir() {
        DT_DIR
    } else if meta.file_type().is_symlink() {
        DT_LNK
    } else {
        DT_REG
    };
    Some((d_type, meta.ino()))
}

/// Cookies sit in a band no filesystem's own directory offsets reach in
/// practice, so a position says whose listing left it. The top stays at 40
/// bits because filesystems cap directory lseek offsets (ext4 linear
/// directories at s_maxbytes).
const COOKIE_BASE: i64 = 1 << 39;

/// FNV-1a, for values that must stay the same across releases and hosts,
/// which std's hashers do not promise.
pub(crate) fn fnv1a(parts: &[&[u8]]) -> u64 {
    parts
        .iter()
        .flat_map(|part| part.iter())
        .fold(0xcbf2_9ce4_8422_2325, |h, b| {
            (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
        })
}

fn dirent_cookie(name: &str) -> i64 {
    const SPAN: u64 = (1 << 39) - 3;
    match name {
        "." => COOKIE_BASE + 1,
        ".." => COOKIE_BASE + 2,
        _ => COOKIE_BASE + 3 + (fnv1a(&[name.as_bytes()]) % SPAN) as i64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_dirent64() {
        let entry = build_dirent64(12345, 1, DT_DIR, "1234").unwrap();
        assert_eq!(entry.len(), 24); // 19 + 5 = 24, already aligned
        let d_ino = u64::from_ne_bytes(entry[0..8].try_into().unwrap());
        assert_eq!(d_ino, 12345);
        let d_reclen = u16::from_ne_bytes(entry[16..18].try_into().unwrap());
        assert_eq!(d_reclen, 24);
        assert_eq!(entry[18], DT_DIR);
        assert_eq!(&entry[19..23], b"1234");
        assert_eq!(entry[23], 0);
    }

    #[test]
    fn test_build_dirent64_alignment() {
        let entry = build_dirent64(1, 1, DT_REG, "ab").unwrap();
        // 19 + 3 = 22, padded to 24
        assert_eq!(entry.len(), 24);
    }

    #[test]
    fn test_build_dirent64_rejects_oversize_name() {
        let name = "x".repeat(256);
        assert!(build_dirent64(1, 1, DT_REG, &name).is_none());
    }

    #[test]
    fn test_build_legacy_dirent() {
        let entry = build_legacy_dirent(12345, 7, DT_DIR, "1234").unwrap();
        assert_eq!(entry.len(), 24);
        assert_eq!(u64::from_ne_bytes(entry[0..8].try_into().unwrap()), 12345);
        assert_eq!(i64::from_ne_bytes(entry[8..16].try_into().unwrap()), 7);
        assert_eq!(u16::from_ne_bytes(entry[16..18].try_into().unwrap()), 24);
        assert_eq!(&entry[18..23], b"1234\0");
        assert_eq!(entry[23], DT_DIR);
    }

    #[test]
    fn test_dirent_cookie_stays_in_its_band() {
        for name in [".", "..", "", "a", "file-00001"] {
            let cookie = dirent_cookie(name);
            assert!((COOKIE_BASE..COOKIE_BASE << 1).contains(&cookie));
        }
        assert!(dirent_cookie(".") < dirent_cookie(".."));
        assert!(dirent_cookie("..") < dirent_cookie("a"));
    }
}
