//! The sandbox's view of sysfs. Everything that decides what `/sys` shows
//! lives here, so the open, listing and metadata paths cannot disagree.

use std::path::Path;

pub(crate) const SYS: &str = "/sys";

/// True for `/sys` and everything beneath it.
pub(crate) fn is_sysfs_path(path: &Path) -> bool {
    path.starts_with(SYS)
}

/// A sysfs CPU list (`0` or `0-N`) naming the first `num_cpus` CPUs.
pub(crate) fn generate_cpu_list(num_cpus: u32) -> Vec<u8> {
    match num_cpus {
        0 | 1 => b"0\n".to_vec(),
        n => format!("0-{}\n", n - 1).into_bytes(),
    }
}

pub(crate) fn cpu_id(name: &str) -> Option<u32> {
    name.strip_prefix("cpu")?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_sysfs_path() {
        assert!(is_sysfs_path(Path::new("/sys")));
        assert!(is_sysfs_path(Path::new("/sys/")));
        assert!(is_sysfs_path(Path::new("/sys/class/net")));
        assert!(!is_sysfs_path(Path::new("/sysfoo")));
        assert!(!is_sysfs_path(Path::new("/proc/sys")));
    }

    #[test]
    fn test_generate_cpu_list() {
        assert_eq!(generate_cpu_list(1), b"0\n");
        assert_eq!(generate_cpu_list(4), b"0-3\n");
    }

    #[test]
    fn test_cpu_id() {
        assert_eq!(cpu_id("cpu12"), Some(12));
        assert_eq!(cpu_id("cpufreq"), None);
        assert_eq!(cpu_id("online"), None);
    }
}
