use sandlock_core::{Sandbox, SandboxBuilder};
use std::path::{Path, PathBuf};

fn base() -> SandboxBuilder {
    Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/sys")
}

async fn sh(policy: &Sandbox, script: &str) -> (bool, String) {
    let result = policy.clone().run(&["sh", "-c", script]).await.unwrap();
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    (result.success(), stdout.trim().to_string())
}

/// Real sysfs directory of a host interface other than loopback.
fn host_nic() -> Option<PathBuf> {
    std::fs::read_dir("/sys/class/net")
        .ok()?
        .flatten()
        .filter(|entry| entry.file_name() != "lo")
        .find_map(|entry| std::fs::canonicalize(entry.path()).ok())
}

#[tokio::test]
async fn hidden_trees_do_not_open() {
    let policy = base().build().unwrap();
    for path in [
        "/sys/firmware",
        "/sys/kernel/security",
        "/sys/kernel/notes",
        "/sys/block",
        "/sys/fs/cgroup",
    ] {
        let script = format!("cat {path} || ls {path}");
        let (ok, _) = sh(&policy, &script).await;
        assert!(!ok, "{path} must not open");
    }
}

#[tokio::test]
async fn host_nic_hidden_by_real_path() {
    let Some(nic) = host_nic() else { return };
    let policy = base().build().unwrap();
    let (ok, _) = sh(&policy, &format!("cat {}/address", nic.display())).await;
    assert!(!ok, "{} must not open", nic.display());
}

#[tokio::test]
async fn lo_readable_with_zero_statistics() {
    let policy = base().build().unwrap();
    let (ok, out) = sh(
        &policy,
        "cat /sys/class/net/lo/mtu /sys/class/net/lo/statistics/rx_bytes",
    )
    .await;
    assert!(ok, "lo must be readable, got: {out}");
    assert_eq!(out.lines().last(), Some("0"));
}

#[tokio::test]
async fn link_in_writable_dir_cannot_reach_hidden() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = base().fs_write(tmp.path()).build().unwrap();
    let dir = tmp.path().display();
    let (ok, _) = sh(
        &policy,
        &format!("ln -s /sys/firmware {dir}/l && ls {dir}/l/"),
    )
    .await;
    assert!(!ok);
    let (ok, _) = sh(
        &policy,
        &format!("ln -s /sys/devices/system/cpu {dir}/c && ls {dir}/c/"),
    )
    .await;
    assert!(ok, "a link to a visible tree still works");
}

#[tokio::test]
async fn sysfs_is_read_only_even_when_writable() {
    let policy = base().fs_write("/sys").build().unwrap();
    let (ok, _) = sh(
        &policy,
        "echo always > /sys/kernel/mm/transparent_hugepage/enabled",
    )
    .await;
    assert!(!ok);
    let (ok, _) = sh(&policy, "cat /sys/devices/system/cpu/online").await;
    assert!(ok, "a writable grant still reads");
}

#[tokio::test]
async fn cpu_cap_hides_and_clamps() {
    let policy = base().num_cpus(2).build().unwrap();
    let (ok, out) = sh(
        &policy,
        "cat /sys/devices/system/cpu/online /sys/devices/system/cpu/cpu0/topology/core_cpus_list",
    )
    .await;
    assert!(ok, "got: {out}");
    let mut lines = out.lines();
    assert_eq!(lines.next(), Some("0-1"));
    assert!(
        matches!(lines.next(), Some("0") | Some("0-1")),
        "got: {out}"
    );
    if Path::new("/sys/devices/system/cpu/cpu2").exists() {
        let (ok, _) = sh(&policy, "test -e /sys/devices/system/cpu/cpu2").await;
        assert!(!ok);
        let (ok, _) = sh(&policy, "ls /sys/devices/system/cpu/cpu2/").await;
        assert!(!ok);
    }
}

#[tokio::test]
async fn cpu_cap_clamps_cpufreq_policy_members() {
    let policy_dir = "/sys/devices/system/cpu/cpufreq/policy0";
    if !Path::new(policy_dir).join("related_cpus").is_file() {
        return;
    }
    let policy = base().num_cpus(2).build().unwrap();
    for file in ["related_cpus", "affected_cpus"] {
        let (ok, out) = sh(&policy, &format!("cat {policy_dir}/{file}")).await;
        assert!(ok, "{file}");
        for id in out.split_whitespace() {
            assert!(id.parse::<u32>().unwrap() < 2, "{file}: {out}");
        }
    }
}

#[tokio::test]
async fn generated_file_refuses_o_path() {
    let script = r#"
import errno, os
path = '/sys/devices/system/cpu/online'
try:
    os.open(path, os.O_PATH)
except OSError as e:
    assert e.errno == errno.EOPNOTSUPP, e
else:
    raise AssertionError('O_PATH open of a generated file')
with open(path) as f:
    assert f.read() == '0-1\n'
"#;
    let mut policy = base().num_cpus(2).build().unwrap();
    let result = policy.run(&["python3", "-c", script]).await.unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
}

#[tokio::test]
async fn narrow_grant_narrows_the_view() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/sys/devices/system/cpu")
        .build()
        .unwrap();
    let (ok, _) = sh(&policy, "cat /sys/devices/system/cpu/online").await;
    assert!(ok);
    let (ok, _) = sh(&policy, "cat /sys/kernel/mm/transparent_hugepage/enabled").await;
    assert!(!ok);
}

#[tokio::test]
async fn listings_show_only_the_view() {
    let policy = base().num_cpus(2).build().unwrap();
    for (dir, want) in [
        ("/sys/class/net", "lo"),
        ("/sys/class", "net"),
        ("/sys/devices/virtual", "net"),
        ("/sys/devices/virtual/net", "lo"),
    ] {
        let (ok, out) = sh(&policy, &format!("ls {dir}")).await;
        assert!(ok, "ls {dir}");
        assert_eq!(out, want, "ls {dir}");
    }
    let (ok, out) = sh(&policy, "ls /sys").await;
    assert!(ok);
    assert!(out.lines().any(|name| name == "devices"), "got: {out}");
    for name in out.lines() {
        assert!(["class", "devices", "kernel"].contains(&name), "{name}");
    }
    let (ok, out) = sh(&policy, "ls /sys/devices/system/cpu | grep -c '^cpu[0-9]'").await;
    assert!(ok);
    assert_eq!(out, "2");
}

/// A hidden or dangling link left in a listing would fail its stat here.
#[tokio::test]
async fn every_listed_entry_resolves() {
    let policy = base().build().unwrap();
    let script = concat!(
        "for d in /sys /sys/class /sys/devices /sys/devices/system/cpu/cpu0 ",
        "/sys/devices/virtual/net/lo; do ",
        "for e in $d/*; do [ -e $e ] || echo $e; done; done",
    );
    let (ok, out) = sh(&policy, script).await;
    assert!(ok);
    assert_eq!(out, "");
}

#[tokio::test]
async fn hidden_entries_do_not_exist() {
    let policy = base().build().unwrap();
    for path in ["/sys/firmware", "/sys/block", "/sys/class/thermal"] {
        let (ok, _) = sh(&policy, &format!("test -e {path} || test -L {path}")).await;
        assert!(!ok, "{path}");
    }
    if let Some(nic) = host_nic() {
        let name = nic.file_name().unwrap().to_str().unwrap().to_owned();
        let script = format!(
            "readlink /sys/class/net/{name} || test -e {}",
            nic.display()
        );
        let (ok, _) = sh(&policy, &script).await;
        assert!(!ok, "{name}");
    }
    let (ok, out) = sh(
        &policy,
        "readlink /sys/class/net/lo && test -d /sys/devices/system/cpu && test -d /sys",
    )
    .await;
    assert!(ok);
    assert_eq!(out, "../../devices/virtual/net/lo");
}

#[tokio::test]
async fn dirfd_walk_cannot_leave_the_view() {
    let script = concat!(
        "import os, sys\n",
        "d = os.open('/sys/devices/system/cpu', os.O_RDONLY | os.O_DIRECTORY)\n",
        "os.stat('online', dir_fd=d)\n",
        "for p in ['../../virtual/block', '../../../firmware', '../../../block']:\n",
        "    for call in (lambda: os.stat(p, dir_fd=d),\n",
        "                 lambda: os.close(os.open(p, os.O_RDONLY, dir_fd=d))):\n",
        "        try:\n",
        "            call()\n",
        "        except OSError:\n",
        "            continue\n",
        "        sys.exit(1)\n",
    );
    let policy = base().build().unwrap();
    let result = policy
        .clone()
        .run(&["python3", "-c", script])
        .await
        .unwrap();
    assert!(result.success());
}

#[tokio::test]
async fn writable_root_cannot_bypass_sysfs_through_magic_links() {
    if !Path::new("/sys/kernel/notes").is_file() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/proc/self/root/sys/kernel/notes", tmp.path().join("alias"))
        .unwrap();
    let script = r#"
import errno, os, sys
os.chdir('/sys')
paths = [
    '/proc/self/cwd/kernel/notes',
    '/proc/self/root/sys/kernel/notes',
    sys.argv[1],
]
for path in paths:
    try:
        with open(path, 'rb') as f:
            f.read(1)
    except OSError:
        pass
    else:
        raise AssertionError('hidden sysfs opened through ' + path)
r, w = os.pipe()
os.write(w, b'ok')
os.close(w)
with open('/proc/self/fd/%d' % r, 'rb') as f:
    assert f.read() == b'ok'
"#;
    let mut policy = base().fs_write("/").build().unwrap();
    let result = policy
        .run(&[
            "python3",
            "-c",
            script,
            tmp.path().join("alias").to_str().unwrap(),
        ])
        .await
        .unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
}
