//! The sandbox's view of sysfs. Everything that decides what `/sys` shows
//! lives here, so the open, listing and metadata paths cannot disagree.

use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use crate::seccomp::notif::NotifAction;

pub(crate) const SYS: &str = "/sys";

const CPU_ROOT: &str = "/sys/devices/system/cpu";
const NODE_ROOT: &str = "/sys/devices/system/node";
const THP_ROOT: &str = "/sys/kernel/mm/transparent_hugepage";
const LO_ROOT: &str = "/sys/devices/virtual/net/lo";
const NET_CLASS: &str = "/sys/class/net";
const NVIDIA_MODULE: &str = "/sys/module/nvidia";

const PCI_DEVICES: &str = "/sys/bus/pci/devices";
const NVIDIA_GPUS: &str = "/proc/driver/nvidia/gpus";

/// What a GPU policy grants where nothing can serve a narrower view.
pub(crate) const UNSUPERVISED_GPU_GRANTS: &[&str] = &[PCI_DEVICES, NVIDIA_MODULE];

const HOST_ROOTS: &[&str] = &[CPU_ROOT, NODE_ROOT, THP_ROOT, LO_ROOT];

// glibc's sysconf(_SC_NPROCESSORS_ONLN/CONF) counts these, not the affinity
// mask, so `make -j$(getconf _NPROCESSORS_ONLN)` sees them.
const CPU_COUNT_FILES: &[&str] = &["online", "possible", "present"];

const CPU_LIST_FILES: &[&str] = &[
    "core_cpus_list",
    "thread_siblings_list",
    "core_siblings_list",
    "package_cpus_list",
    "die_cpus_list",
    "cluster_cpus_list",
    "shared_cpu_list",
];

const CPU_MASK_FILES: &[&str] = &[
    "core_cpus",
    "thread_siblings",
    "core_siblings",
    "package_cpus",
    "die_cpus",
    "cluster_cpus",
    "shared_cpu_map",
];

const CPU_SET_FILES: &[&str] = &["enabled", "isolated", "nohz_full", "housekeeping"];

// cpufreq names the CPUs sharing a policy, separated by spaces.
const CPU_ID_FILES: &[&str] = &["related_cpus", "affected_cpus"];

// The per-node memory files are left out: they would contradict the
// virtual /proc/meminfo.
const NODE_FILES: &[&str] = &[
    "online",
    "possible",
    "has_cpu",
    "has_memory",
    "has_normal_memory",
];

/// True for `/sys` and everything beneath it.
pub(crate) fn is_sysfs_path(path: &Path) -> bool {
    path.starts_with(SYS)
}

/// True for a grant the supervisor serves instead of Landlock. A rule on
/// sysfs would let any link or `..` walk reach what the view hides (issue #261).
pub(crate) fn is_supervised_sys_grant(path: &Path) -> bool {
    is_sysfs_path(path)
}

/// True for a directory that holds `/sys` without being it.
pub(crate) fn is_above_sysfs(path: &Path) -> bool {
    !is_sysfs_path(path) && Path::new(SYS).starts_with(path)
}

/// A sysfs CPU list (`0` or `0-N`) naming the first `num_cpus` CPUs.
pub(crate) fn generate_cpu_list(num_cpus: u32) -> Vec<u8> {
    match num_cpus {
        0 | 1 => b"0\n".to_vec(),
        n => format!("0-{}\n", n - 1).into_bytes(),
    }
}

fn cpu_id(name: &str) -> Option<u32> {
    numbered(name, "cpu")
}

fn numbered(name: &str, prefix: &str) -> Option<u32> {
    name.strip_prefix(prefix)?.parse().ok()
}

/// What a sysfs object is to the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SysEntry {
    /// Does not exist, by any name.
    Hidden,
    /// A directory on the way to something visible; its own files are hidden.
    Ancestor,
    /// The host's object, as it is.
    Host,
    Generated(SysFile),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SysFile {
    CpuList,
    Empty,
    Zero,
    ClampList,
    ClampMask,
    ClampIds,
}

/// The parts of sysfs one sandbox may see. Default-deny: a path no rule
/// names is hidden, so a kernel that grows a new tree leaks nothing.
#[derive(Debug, Clone, Default)]
pub(crate) struct SysView {
    num_cpus: Option<u32>,
    /// Real PCI directories of the selected GPUs; `None` without a GPU policy.
    gpu_roots: Option<Vec<PathBuf>>,
}

impl SysView {
    pub(crate) fn new(num_cpus: Option<u32>, gpu_roots: Option<Vec<PathBuf>>) -> Self {
        Self {
            // A zero count is served as one CPU everywhere else too.
            num_cpus: num_cpus.map(|n| n.max(1)),
            gpu_roots,
        }
    }

    fn gpu_roots(&self) -> impl Iterator<Item = &Path> {
        let module = self.gpu_roots.as_ref().map(|_| Path::new(NVIDIA_MODULE));
        self.gpu_roots
            .iter()
            .flatten()
            .map(PathBuf::as_path)
            .chain(module)
    }

    fn roots(&self) -> impl Iterator<Item = &Path> {
        HOST_ROOTS
            .iter()
            .map(|root| Path::new(*root))
            .chain(self.gpu_roots())
    }

    /// Directories that hold only links into the roots. No root lies beneath
    /// their real path, so the ancestor rule alone would hide them.
    fn link_dirs(&self) -> impl Iterator<Item = &Path> {
        let pci = self.gpu_roots.as_ref().map(|_| Path::new(PCI_DEVICES));
        std::iter::once(Path::new(NET_CLASS)).chain(pci)
    }

    /// Judge the real path of a pinned object. The string a task wrote says
    /// nothing: a link or a `..` walk gives the same object another name.
    pub(crate) fn classify(&self, real: &Path) -> SysEntry {
        if !is_sysfs_path(real) {
            return SysEntry::Hidden;
        }
        if self
            .roots()
            .any(|root| root != real && root.starts_with(real))
            || self.link_dirs().any(|dir| dir.starts_with(real))
        {
            return SysEntry::Ancestor;
        }
        let parts_under = |root: &str| {
            real.strip_prefix(root)
                .ok()?
                .iter()
                .map(|part| part.to_str())
                .collect::<Option<Vec<&str>>>()
        };
        if let Some(parts) = parts_under(CPU_ROOT) {
            return self.classify_cpu(&parts);
        }
        if let Some(parts) = parts_under(NODE_ROOT) {
            return self.classify_node(&parts);
        }
        if real.starts_with(THP_ROOT) {
            return SysEntry::Host;
        }
        if let Some(parts) = parts_under(LO_ROOT) {
            return match parts.as_slice() {
                // The synthetic /proc/net/dev reports no traffic either.
                ["statistics", _] => SysEntry::Generated(SysFile::Zero),
                _ => SysEntry::Host,
            };
        }
        for root in self.gpu_roots() {
            if let Ok(rest) = real.strip_prefix(root) {
                return if rest.iter().any(|part| part == "net") {
                    SysEntry::Hidden
                } else {
                    SysEntry::Host
                };
            }
        }
        SysEntry::Hidden
    }

    fn classify_cpu(&self, parts: &[&str]) -> SysEntry {
        let Some(num_cpus) = self.num_cpus else {
            return SysEntry::Host;
        };
        let id = match parts {
            ["cpufreq", policy, ..] => numbered(policy, "policy"),
            [cpu, ..] => cpu_id(cpu),
            [] => None,
        };
        if id.is_some_and(|id| id >= num_cpus) {
            return SysEntry::Hidden;
        }
        match parts {
            [name] if CPU_COUNT_FILES.contains(name) => SysEntry::Generated(SysFile::CpuList),
            ["offline"] => SysEntry::Generated(SysFile::Empty),
            [name] if CPU_SET_FILES.contains(name) => SysEntry::Generated(SysFile::ClampList),
            [.., name] if CPU_ID_FILES.contains(name) => SysEntry::Generated(SysFile::ClampIds),
            [.., name] if CPU_LIST_FILES.contains(name) => SysEntry::Generated(SysFile::ClampList),
            [.., name] if CPU_MASK_FILES.contains(name) => SysEntry::Generated(SysFile::ClampMask),
            _ => SysEntry::Host,
        }
    }

    fn classify_node(&self, parts: &[&str]) -> SysEntry {
        let clamped = |file| match self.num_cpus {
            Some(_) => SysEntry::Generated(file),
            None => SysEntry::Host,
        };
        match parts {
            [] => SysEntry::Host,
            [name] if NODE_FILES.contains(name) => SysEntry::Host,
            [node, rest @ ..] if numbered(node, "node").is_some() => match rest {
                [] | ["distance"] => SysEntry::Host,
                ["cpulist"] => clamped(SysFile::ClampList),
                ["cpumap"] => clamped(SysFile::ClampMask),
                _ => SysEntry::Hidden,
            },
            _ => SysEntry::Hidden,
        }
    }

    /// `classify`, with a link judged by what it leads to. `real` is walked
    /// again here, which is sound only because a sandbox cannot change sysfs.
    pub(crate) fn verdict(&self, real: &Path) -> SysEntry {
        let is_link = std::fs::symlink_metadata(real).is_ok_and(|meta| meta.is_symlink());
        if !is_link {
            return self.classify(real);
        }
        match std::fs::canonicalize(real) {
            Ok(target) => self.classify(&target),
            Err(_) => SysEntry::Hidden,
        }
    }

    /// Whether a listing of `dir` shows `name`: only what can be reached.
    pub(crate) fn lists(&self, dir: &Path, name: &str) -> bool {
        name == "." || name == ".." || self.verdict(&dir.join(name)) != SysEntry::Hidden
    }

    /// Whether a metadata call may see `real`. Landlock gates neither stat
    /// nor readlink, so without this a hidden object still shows it exists.
    pub(crate) fn stat_allowed(
        &self,
        real: &Path,
        mut grants: impl Iterator<Item = impl AsRef<Path>>,
    ) -> bool {
        // The mount point is in the mount table whatever the grants are.
        if real == Path::new(SYS) {
            return true;
        }
        self.verdict(real) != SysEntry::Hidden
            && (self.implicitly_granted(real)
                || grants.any(|grant| {
                    let grant = grant.as_ref();
                    real.starts_with(grant) || (is_sysfs_path(grant) && grant.starts_with(real))
                }))
    }

    /// Whether the host path the chroot resolver produced is hidden.
    pub(crate) fn hides_host_path(&self, host: &Path, follow: bool) -> bool {
        real_host_path(host, follow).is_some_and(|real| self.verdict(&real) == SysEntry::Hidden)
    }

    fn render(&self, file: SysFile, source: &Path) -> std::io::Result<Vec<u8>> {
        let num_cpus = self.num_cpus.unwrap_or(1);
        let host = || std::fs::read_to_string(source);
        Ok(match file {
            SysFile::CpuList => generate_cpu_list(num_cpus),
            SysFile::Empty => b"\n".to_vec(),
            SysFile::Zero => b"0\n".to_vec(),
            SysFile::ClampList => clamp_cpu_list(&host()?, num_cpus).into_bytes(),
            SysFile::ClampMask => clamp_cpu_mask(&host()?, num_cpus).into_bytes(),
            SysFile::ClampIds => clamp_cpu_ids(&host()?, num_cpus).into_bytes(),
        })
    }

    pub(crate) fn serves_gpu(&self) -> bool {
        self.gpu_roots.is_some()
    }

    /// A GPU policy grants its devices without a grant naming them.
    pub(crate) fn implicitly_granted(&self, real: &Path) -> bool {
        let pci = self.gpu_roots.as_ref().map(|_| Path::new(PCI_DEVICES));
        self.gpu_roots()
            .chain(pci)
            .any(|root| real.starts_with(root) || root.starts_with(real))
    }
}

fn device_minor(information: &str) -> Option<u32> {
    information
        .lines()
        .find_map(|line| line.strip_prefix("Device Minor:")?.trim().parse().ok())
}

/// Real PCI directories of the GPUs `devices` selects by /dev/nvidiaN index;
/// an empty selection means every GPU, as it does for the device nodes.
pub(crate) fn gpu_roots(devices: &[u32]) -> Vec<PathBuf> {
    let Ok(gpus) = std::fs::read_dir(NVIDIA_GPUS) else {
        return Vec::new();
    };
    gpus.flatten()
        .filter_map(|gpu| {
            let information = std::fs::read_to_string(gpu.path().join("information")).ok()?;
            let minor = device_minor(&information)?;
            if !devices.is_empty() && !devices.contains(&minor) {
                return None;
            }
            // The bus directory holds links; the device lives under /sys/devices.
            std::fs::canonicalize(Path::new(PCI_DEVICES).join(gpu.file_name())).ok()
        })
        .filter(|root| is_sysfs_path(root))
        .collect()
}

/// Answer an open that landed on sysfs, where the view has something to
/// say. `None` leaves the pinned host object to the caller.
pub(crate) fn serve_open(
    view: &SysView,
    probe: &OwnedFd,
    real: &Path,
    flags: u64,
) -> Option<NotifAction> {
    if !is_sysfs_path(real) {
        return None;
    }
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", probe.as_raw_fd()));
    serve(view, real, &pinned, flags)
}

/// The real path behind a host path that may still hold links, which is how
/// the chroot resolver hands a mounted sysfs over. `None` outside sysfs.
fn real_host_path(host: &Path, follow: bool) -> Option<PathBuf> {
    if !is_sysfs_path(host) {
        return None;
    }
    let real = if follow {
        std::fs::canonicalize(host).ok()?
    } else {
        std::fs::canonicalize(host.parent()?)
            .ok()?
            .join(host.file_name()?)
    };
    is_sysfs_path(&real).then_some(real)
}

/// `serve_open` for the chroot dispatcher, which resolves to a host path
/// instead of a pinned descriptor.
pub(crate) fn serve_host_open(view: &SysView, host: &Path, flags: u64) -> Option<NotifAction> {
    let real = real_host_path(host, flags as i32 & libc::O_NOFOLLOW == 0)?;
    if crate::procfs::proc_open_is_write(flags) {
        return Some(NotifAction::Errno(libc::EACCES));
    }
    serve(view, &real, &real, flags)
}

fn serve(view: &SysView, real: &Path, source: &Path, flags: u64) -> Option<NotifAction> {
    match view.verdict(real) {
        SysEntry::Hidden => Some(NotifAction::Errno(libc::ENOENT)),
        SysEntry::Ancestor | SysEntry::Host => None,
        // The host file fails a directory open with the right error.
        SysEntry::Generated(_) if flags as i32 & libc::O_DIRECTORY != 0 => None,
        // SECCOMP_ADDFD uses fget(), which rejects O_PATH descriptors, and a
        // readable memfd in place of one would not be the sysfs object.
        SysEntry::Generated(_) if flags as i32 & libc::O_PATH != 0 => {
            Some(NotifAction::Errno(libc::EOPNOTSUPP))
        }
        SysEntry::Generated(file) => Some(match view.render(file, source) {
            Ok(content) => NotifAction::inject_bytes_for_open(&content, flags),
            Err(e) => NotifAction::Errno(e.raw_os_error().unwrap_or(libc::EIO)),
        }),
    }
}

/// Drop from a kernel CPU list the CPUs the sandbox does not have.
pub(crate) fn clamp_cpu_list(host: &str, num_cpus: u32) -> String {
    use std::cmp::Ordering;
    let ranges: Vec<String> = host
        .trim()
        .split(',')
        .filter_map(|range| {
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            let first: u32 = first.trim().parse().ok()?;
            let last = last
                .trim()
                .parse::<u32>()
                .ok()?
                .min(num_cpus.checked_sub(1)?);
            match first.cmp(&last) {
                Ordering::Greater => None,
                Ordering::Equal => Some(first.to_string()),
                Ordering::Less => Some(format!("{first}-{last}")),
            }
        })
        .collect();
    ranges.join(",") + "\n"
}

/// Drop from space-separated CPU ids the CPUs the sandbox does not have.
pub(crate) fn clamp_cpu_ids(host: &str, num_cpus: u32) -> String {
    let ids: Vec<&str> = host
        .split_whitespace()
        .filter(|id| id.parse::<u32>().is_ok_and(|id| id < num_cpus))
        .collect();
    ids.join(" ") + "\n"
}

/// Clear from a kernel CPU mask the CPUs the sandbox does not have, keeping
/// the host's width and grouping.
pub(crate) fn clamp_cpu_mask(host: &str, num_cpus: u32) -> String {
    let mut digits = 0u32;
    let mut clamped: Vec<char> = host
        .trim_end()
        .chars()
        .rev()
        .map(|c| {
            let Some(value) = c.to_digit(16) else {
                return c;
            };
            let lowest = digits.saturating_mul(4);
            digits += 1;
            let keep = (0..4u32)
                .filter(|bit| lowest.saturating_add(*bit) < num_cpus)
                .fold(0, |mask, bit| mask | 1 << bit);
            char::from_digit(value & keep, 16).unwrap_or('0')
        })
        .collect();
    clamped.reverse();
    clamped.into_iter().collect::<String>() + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(num_cpus: Option<u32>) -> SysView {
        SysView::new(num_cpus, None)
    }

    #[test]
    fn classify_roots_and_ancestors() {
        let v = view(Some(2));
        for p in [
            "/sys",
            "/sys/devices",
            "/sys/devices/system",
            "/sys/class",
            "/sys/class/net",
            "/sys/kernel",
            "/sys/kernel/mm",
            "/sys/devices/virtual",
            "/sys/devices/virtual/net",
        ] {
            assert_eq!(v.classify(Path::new(p)), SysEntry::Ancestor, "{p}");
        }
        for p in [
            "/sys/devices/system/cpu",
            "/sys/devices/system/cpu/cpu1/topology/core_id",
            "/sys/devices/system/cpu/cpufreq/policy1/scaling_cur_freq",
            "/sys/devices/system/node/node0/distance",
            "/sys/kernel/mm/transparent_hugepage/enabled",
            "/sys/devices/virtual/net/lo/mtu",
        ] {
            assert_eq!(v.classify(Path::new(p)), SysEntry::Host, "{p}");
        }
    }

    #[test]
    fn classify_hidden() {
        let v = view(Some(2));
        for p in [
            "/sys/firmware",
            "/sys/kernel/security",
            "/sys/kernel/notes",
            "/sys/block",
            "/sys/fs/cgroup",
            "/sys/class/thermal",
            "/sys/devices/virtual/net/docker0",
            "/sys/devices/pci0000:00",
            "/sys/devices/pci0000:00/0000:00:02.1/0000:02:00.0/net/enp2s0",
            "/sys/devices/system/cpu/cpu2",
            "/sys/devices/system/cpu/cpufreq/policy2/scaling_cur_freq",
            "/sys/devices/system/node/node0/meminfo",
            "/sys/bus",
            "/sys/module",
            "/sysfoo",
            "/sys/devices/system/cpufoo",
            "/sys/class/network",
        ] {
            assert_eq!(v.classify(Path::new(p)), SysEntry::Hidden, "{p}");
        }
    }

    #[test]
    fn classify_generated() {
        let v = view(Some(2));
        let g = |p: &str| v.classify(Path::new(p));
        assert_eq!(
            g("/sys/devices/system/cpu/online"),
            SysEntry::Generated(SysFile::CpuList)
        );
        assert_eq!(
            g("/sys/devices/system/cpu/offline"),
            SysEntry::Generated(SysFile::Empty)
        );
        assert_eq!(
            g("/sys/devices/system/cpu/cpu0/topology/thread_siblings_list"),
            SysEntry::Generated(SysFile::ClampList)
        );
        assert_eq!(
            g("/sys/devices/system/cpu/cpu0/cache/index0/shared_cpu_map"),
            SysEntry::Generated(SysFile::ClampMask)
        );
        for p in [
            "/sys/devices/system/cpu/cpufreq/policy0/related_cpus",
            "/sys/devices/system/cpu/cpufreq/policy0/affected_cpus",
            "/sys/devices/system/cpu/cpu0/cpufreq/related_cpus",
        ] {
            assert_eq!(g(p), SysEntry::Generated(SysFile::ClampIds), "{p}");
        }
        for p in ["enabled", "isolated", "nohz_full", "housekeeping"] {
            assert_eq!(
                g(&format!("/sys/devices/system/cpu/{p}")),
                SysEntry::Generated(SysFile::ClampList),
                "{p}"
            );
        }
        assert_eq!(
            g("/sys/devices/system/node/node0/cpulist"),
            SysEntry::Generated(SysFile::ClampList)
        );
        assert_eq!(
            g("/sys/devices/virtual/net/lo/statistics/rx_bytes"),
            SysEntry::Generated(SysFile::Zero)
        );
    }

    #[test]
    fn classify_without_cpu_cap_passes_host_through() {
        let v = view(None);
        for p in [
            "/sys/devices/system/cpu/online",
            "/sys/devices/system/cpu/cpu63",
            "/sys/devices/system/node/node0/cpulist",
        ] {
            assert_eq!(v.classify(Path::new(p)), SysEntry::Host, "{p}");
        }
    }

    #[test]
    fn classify_cap_above_host_cpus() {
        let v = view(Some(4096));
        assert_eq!(
            v.classify(Path::new("/sys/devices/system/cpu/cpu63")),
            SysEntry::Host
        );
        assert_eq!(clamp_cpu_list("0-11\n", 4096), "0-11\n");
        assert_eq!(clamp_cpu_mask("fff\n", 4096), "fff\n");
    }

    #[test]
    fn classify_gpu_roots() {
        let root = PathBuf::from("/sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0");
        let v = SysView::new(None, Some(vec![root.clone()]));
        assert_eq!(v.classify(&root.join("vendor")), SysEntry::Host);
        assert_eq!(v.classify(&root.join("net/eth9")), SysEntry::Hidden);
        assert_eq!(
            v.classify(Path::new("/sys/devices/pci0000:00/0000:00:01.0")),
            SysEntry::Ancestor
        );
        assert_eq!(
            v.classify(Path::new("/sys/devices/pci0000:00/0000:00:01.0/vendor")),
            SysEntry::Hidden
        );
        assert_eq!(
            v.classify(Path::new("/sys/module/nvidia/version")),
            SysEntry::Host
        );
        assert_eq!(v.classify(Path::new("/sys/module")), SysEntry::Ancestor);
        for p in ["/sys/bus", "/sys/bus/pci", "/sys/bus/pci/devices"] {
            assert_eq!(v.classify(Path::new(p)), SysEntry::Ancestor, "{p}");
            assert!(v.implicitly_granted(Path::new(p)), "{p}");
        }
        assert_eq!(
            v.classify(Path::new("/sys/bus/pci/drivers")),
            SysEntry::Hidden
        );
        assert_eq!(
            view(None).classify(Path::new("/sys/bus/pci/devices")),
            SysEntry::Hidden
        );
        assert!(v.implicitly_granted(&root.join("vendor")));
        assert!(v.implicitly_granted(Path::new("/sys/devices")));
        assert!(!v.implicitly_granted(Path::new("/sys/devices/system/cpu")));
        assert!(!view(None).implicitly_granted(Path::new("/sys")));
    }

    #[test]
    fn test_device_minor() {
        assert_eq!(
            device_minor("Model: \t X\nDevice Minor: \t 3\nBus Location: \t 0000:01:00.0\n"),
            Some(3)
        );
        assert_eq!(device_minor("Model: X\n"), None);
    }

    #[test]
    fn gpu_roots_without_a_driver_is_empty() {
        if !Path::new(NVIDIA_GPUS).exists() {
            assert!(gpu_roots(&[0]).is_empty());
            assert!(gpu_roots(&[]).is_empty());
        }
    }

    #[test]
    fn clamp() {
        assert_eq!(clamp_cpu_list("0-11\n", 2), "0-1\n");
        assert_eq!(clamp_cpu_list("0,6\n", 2), "0\n");
        assert_eq!(clamp_cpu_list("4-7\n", 2), "\n");
        assert_eq!(clamp_cpu_list("0-3\n", 64), "0-3\n");
        assert_eq!(clamp_cpu_ids("0 1 6 7\n", 2), "0 1\n");
        assert_eq!(clamp_cpu_ids("4 5\n", 2), "\n");
        assert_eq!(clamp_cpu_ids("0 6\n", 64), "0 6\n");
        assert_eq!(clamp_cpu_mask("fff\n", 2), "003\n");
        assert_eq!(
            clamp_cpu_mask("00000000,00000fff\n", 2),
            "00000000,00000003\n"
        );
        assert_eq!(
            clamp_cpu_mask("ffffffff,ffffffff\n", 33),
            "00000001,ffffffff\n"
        );
        assert_eq!(clamp_cpu_mask("f\n", 64), "f\n");
    }

    #[test]
    fn test_is_sysfs_path() {
        assert!(is_sysfs_path(Path::new("/sys")));
        assert!(is_sysfs_path(Path::new("/sys/")));
        assert!(is_sysfs_path(Path::new("/sys/class/net")));
        assert!(!is_sysfs_path(Path::new("/sysfoo")));
        assert!(!is_sysfs_path(Path::new("/proc/sys")));
    }

    #[test]
    fn test_is_above_sysfs() {
        assert!(is_above_sysfs(Path::new("/")));
        assert!(!is_above_sysfs(Path::new("/sys")));
        assert!(!is_above_sysfs(Path::new("/sys/devices")));
        assert!(!is_above_sysfs(Path::new("/usr")));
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
