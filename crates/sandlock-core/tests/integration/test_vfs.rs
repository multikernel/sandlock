//! Read-only virtual filesystem mounts (`vfs_mount` / `vfs_files`).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use sandlock_core::vfs::{MemVfs, Vfs, VfsAttr, VfsEntry, VfsKind, VfsNode};
use sandlock_core::{Sandbox, SandboxBuilder};

fn base() -> SandboxBuilder {
    Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
}

fn tree() -> MemVfs {
    MemVfs::new()
        .file("hello.txt", b"hello from the vfs\n".to_vec())
        .file("docs/readme.md", b"# readme\n".to_vec())
        .file("docs/deep/leaf", b"leaf\n".to_vec())
        .dir("empty")
        .symlink("latest", "docs/readme.md")
}

async fn run(sandbox: &Sandbox, cmd: &[&str]) -> (bool, String, String) {
    let result = sandbox.clone().run(cmd).await.unwrap();
    let out = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default()).into_owned();
    let err = String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default()).into_owned();
    (result.success(), out, err)
}

async fn python(sandbox: &Sandbox, script: &str) -> String {
    let (ok, out, err) = run(sandbox, &["python3", "-c", script]).await;
    assert!(ok, "script failed\nstdout: {out}\nstderr: {err}");
    out
}

#[tokio::test]
async fn files_read_and_directories_list() {
    let sandbox = base().vfs_mount("/s3", Arc::new(tree())).build().unwrap();
    let (ok, out, err) = run(&sandbox, &["cat", "/s3/hello.txt", "/s3/docs/deep/leaf"]).await;
    assert!(ok, "{err}");
    assert_eq!(out, "hello from the vfs\nleaf\n");

    let (ok, out, err) = run(&sandbox, &["ls", "-a", "/s3"]).await;
    assert!(ok, "{err}");
    assert_eq!(
        out.split_whitespace().collect::<Vec<_>>(),
        [".", "..", "docs", "empty", "hello.txt", "latest"]
    );
    let (ok, out, err) = run(&sandbox, &["ls", "/s3/docs", "/s3/empty"]).await;
    assert!(ok, "{err}");
    assert_eq!(out, "/s3/docs:\ndeep\nreadme.md\n\n/s3/empty:\n");
}

#[tokio::test]
async fn python_sees_a_consistent_namespace() {
    let sandbox = base().vfs_mount("/s3", Arc::new(tree())).build().unwrap();
    let out = python(
        &sandbox,
        r#"
import os, stat
for root, dirs, files in os.walk("/s3"):
    dirs.sort()
    print(root, sorted(dirs), sorted(files))
st = os.stat("/s3/hello.txt")
print(stat.S_ISREG(st.st_mode), oct(st.st_mode & 0o777), st.st_size)
st = os.stat("/s3/docs")
print(stat.S_ISDIR(st.st_mode), oct(st.st_mode & 0o777))
print(os.path.exists("/s3/nope"), os.path.isdir("/s3/empty"), os.path.isfile("/s3/hello.txt"))
print(os.access("/s3/hello.txt", os.R_OK), os.access("/s3/hello.txt", os.W_OK),
      os.access("/s3/hello.txt", os.X_OK), os.access("/s3/docs", os.X_OK))
with os.scandir("/s3") as it:
    print(sorted((e.name, e.is_dir(follow_symlinks=False), e.is_symlink()) for e in it))
"#,
    )
    .await;
    assert_eq!(
        out,
        "/s3 ['docs', 'empty'] ['hello.txt', 'latest']\n\
         /s3/docs ['deep'] ['readme.md']\n\
         /s3/docs/deep [] ['leaf']\n\
         /s3/empty [] []\n\
         True 0o444 19\n\
         True 0o555\n\
         False True True\n\
         True False False True\n\
         [('docs', True, False), ('empty', True, False), ('hello.txt', False, False), ('latest', False, True)]\n"
    );
}

#[tokio::test]
async fn writes_fail_read_only() {
    let sandbox = base().vfs_mount("/s3", Arc::new(tree())).build().unwrap();
    let out = python(
        &sandbox,
        r#"
import errno, os
def code(f):
    try:
        f()
        return "ok"
    except OSError as e:
        return errno.errorcode[e.errno]
print(code(lambda: open("/s3/hello.txt", "w")))
print(code(lambda: open("/s3/hello.txt", "a")))
print(code(lambda: open("/s3/new.txt", "w")))
print(code(lambda: os.open("/s3/hello.txt", os.O_CREAT | os.O_EXCL | os.O_WRONLY)))
print(code(lambda: open("/s3/missing.txt")))
print(code(lambda: open("/s3/docs")))
print(code(lambda: os.open("/s3/hello.txt", os.O_RDONLY | os.O_DIRECTORY)))
print(code(lambda: os.open("/s3/docs", os.O_WRONLY)))
"#,
    )
    .await;
    assert_eq!(
        out,
        "EROFS\nEROFS\nEROFS\nEEXIST\nENOENT\nEISDIR\nENOTDIR\nEISDIR\n"
    );
}

#[tokio::test]
async fn symlinks_are_described_not_followed() {
    let sandbox = base().vfs_mount("/s3", Arc::new(tree())).build().unwrap();
    let out = python(
        &sandbox,
        r#"
import errno, os, stat
print(os.readlink("/s3/latest"))
st = os.lstat("/s3/latest")
print(stat.S_ISLNK(st.st_mode), st.st_size)
for f in (lambda: open("/s3/latest"), lambda: os.stat("/s3/latest")):
    try:
        f()
    except OSError as e:
        print(errno.errorcode[e.errno])
try:
    os.readlink("/s3/hello.txt")
except OSError as e:
    print(errno.errorcode[e.errno])
"#,
    )
    .await;
    assert_eq!(out, "docs/readme.md\nTrue 14\nELOOP\nELOOP\nEINVAL\n");
}

#[tokio::test]
async fn directory_fds_resolve_relative_paths_and_hide_the_anchor() {
    let sandbox = base().vfs_mount("/s3", Arc::new(tree())).build().unwrap();
    let out = python(
        &sandbox,
        r#"
import os
fd = os.open("/s3/docs", os.O_RDONLY | os.O_DIRECTORY)
print(os.readlink(f"/proc/self/fd/{fd}"))
print(sorted(os.listdir(fd)))
print(os.stat("readme.md", dir_fd=fd).st_size)
print(os.read(os.open("deep/leaf", os.O_RDONLY, dir_fd=fd), 100))
print(os.read(os.open("../hello.txt", os.O_RDONLY, dir_fd=fd), 100))
"#,
    )
    .await;
    assert_eq!(
        out,
        "/s3/docs\n['deep', 'readme.md']\n9\nb'leaf\\n'\nb'hello from the vfs\\n'\n"
    );
}

/// `deterministic_dirs` answers every getdents from the real directory. Were
/// the VFS listing registered after it, the guest would list the empty anchor.
#[tokio::test]
async fn listing_survives_deterministic_dirs() {
    let sandbox = base()
        .deterministic_dirs(true)
        .vfs_mount("/s3", Arc::new(tree()))
        .build()
        .unwrap();
    let (ok, out, err) = run(&sandbox, &["ls", "/s3"]).await;
    assert!(ok, "{err}");
    assert_eq!(out, "docs\nempty\nhello.txt\nlatest\n");
}

#[tokio::test]
async fn large_listings_span_many_getdents_calls() {
    let vfs = (0..2000).fold(MemVfs::new(), |vfs, i| {
        vfs.file(format!("object-with-a-long-name-{i:05}"), Vec::new())
    });
    let sandbox = base().vfs_mount("/big", Arc::new(vfs)).build().unwrap();
    let (ok, out, err) = run(
        &sandbox,
        &["sh", "-c", "ls /big | wc -l; ls /big | tail -1"],
    )
    .await;
    assert!(ok, "{err}");
    assert_eq!(out, "2000\nobject-with-a-long-name-01999\n");
}

/// The stream position lives in the open file description, so a `dup`ed or
/// inherited fd continues where the other stopped, and rewinding restarts it.
#[tokio::test]
async fn listing_cursor_follows_the_open_file_description() {
    let vfs = (0..40).fold(MemVfs::new(), |vfs, i| {
        vfs.file(format!("f{i:02}"), Vec::new())
    });
    let sandbox = base().vfs_mount("/m", Arc::new(vfs)).build().unwrap();
    let out = python(
        &sandbox,
        r#"
import ctypes, os, struct
nr = {"x86_64": 217, "aarch64": 61, "riscv64": 61}[os.uname().machine]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
buf = ctypes.create_string_buffer(128)
def names(fd):
    n = libc.syscall(nr, fd, buf, len(buf))
    assert n >= 0, ctypes.get_errno()
    out, at = [], 0
    while at < n:
        reclen = struct.unpack_from("H", buf.raw, at + 16)[0]
        out.append(buf.raw[at + 19:at + reclen].split(b"\0")[0].decode())
        at += reclen
    return out
fd = os.open("/m", os.O_RDONLY | os.O_DIRECTORY)
seen = names(fd)
dup = os.dup(fd)
seen += names(dup)
pid = os.fork()
if pid == 0:
    rest = []
    while True:
        batch = names(fd)
        if not batch:
            break
        rest += batch
    os.write(1, (" ".join(rest) + "\n").encode())
    os._exit(0)
os.waitpid(pid, 0)
print(len(seen) + 0, seen[:3])
print(names(fd))
os.lseek(fd, 0, os.SEEK_SET)
print(names(fd)[:3])
"#,
    )
    .await;
    let lines: Vec<_> = out.lines().collect();
    assert_eq!(lines.len(), 4, "{out}");
    let child: Vec<_> = lines[0].split(' ').collect();
    let (count, head) = lines[1].split_once(' ').unwrap();
    let count: usize = count.parse().unwrap();
    assert_eq!(head, "['.', '..', 'f00']");
    assert_eq!(count + child.len(), 42, "{out}");
    assert_eq!(child.last(), Some(&"f39"));
    assert_eq!(lines[2], "[]");
    assert_eq!(lines[3], "['.', '..', 'f00']");
}

/// A mount answers before the kernel: nothing the host has at the mount point
/// reaches the guest, and no read grant is needed for it.
#[tokio::test]
async fn mount_shadows_the_host_without_a_grant() {
    let host = std::env::temp_dir().join(format!("sandlock-vfs-shadow-{}", std::process::id()));
    std::fs::create_dir_all(&host).unwrap();
    std::fs::write(host.join("host-secret"), b"host").unwrap();
    let sandbox = base()
        .fs_read(&host)
        .vfs_files(&host, [("only-vfs", b"vfs\n".to_vec())])
        .build()
        .unwrap();
    let dir = host.to_str().unwrap();
    let cmd = format!("ls {dir}; cat {dir}/only-vfs; cat {dir}/host-secret");
    let (ok, out, _) = run(&sandbox, &["sh", "-c", &cmd]).await;
    std::fs::remove_dir_all(&host).unwrap();
    assert!(!ok);
    assert_eq!(out, "only-vfs\nvfs\n");
}

struct Counting {
    lookups: Arc<AtomicUsize>,
}

struct Dynamic(PathBuf);

impl Vfs for Counting {
    fn lookup(&self, path: &Path) -> Option<Arc<dyn VfsNode>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        match path.to_str()? {
            "" | "n" => Some(Arc::new(Dynamic(path.to_path_buf()))),
            "panic" => panic!("implementation bug"),
            "fail" => Some(Arc::new(Dynamic(path.to_path_buf()))),
            _ => None,
        }
    }

    fn try_lookup(&self, path: &Path) -> io::Result<Option<Arc<dyn VfsNode>>> {
        if path == Path::new("offline") {
            return Err(io::Error::from_raw_os_error(libc::ENETDOWN));
        }
        Ok(self.lookup(path))
    }
}

impl VfsNode for Dynamic {
    fn attr(&self) -> VfsAttr {
        match self.0.to_str() {
            Some("") => VfsAttr::dir(),
            _ => VfsAttr::file(3).with_mode(0o400),
        }
    }
    fn read(&self) -> io::Result<Vec<u8>> {
        match self.0.to_str() {
            Some("fail") => Err(io::Error::from_raw_os_error(libc::EACCES)),
            _ => Ok(b"dyn".to_vec()),
        }
    }
    fn readdir(&self) -> io::Result<Vec<VfsEntry>> {
        Ok(vec![
            VfsEntry::new("n", VfsKind::File),
            VfsEntry::new("bad/name", VfsKind::File),
            VfsEntry::new("..", VfsKind::Dir),
        ])
    }
}

#[tokio::test]
async fn trait_implementations_are_served_and_contained() {
    let lookups = Arc::new(AtomicUsize::new(0));
    let sandbox = base()
        .vfs_mount(
            "/dyn",
            Arc::new(Counting {
                lookups: Arc::clone(&lookups),
            }),
        )
        .build()
        .unwrap();
    let out = python(
        &sandbox,
        r#"
import errno, os
print(open("/dyn/n").read(), oct(os.stat("/dyn/n").st_mode & 0o777))
print(os.listdir("/dyn"))
for path in ("/dyn/panic", "/dyn/fail", "/dyn/offline"):
    try:
        open(path)
    except OSError as e:
        print(errno.errorcode[e.errno])
try:
    os.stat("/dyn/offline")
except OSError as e:
    print(errno.errorcode[e.errno])
"#,
    )
    .await;
    assert_eq!(out, "dyn 0o400\n['n']\nEIO\nEACCES\nENETDOWN\nENETDOWN\n");
    assert!(lookups.load(Ordering::SeqCst) >= 5);
}

#[test]
fn mount_points_are_validated() {
    for bad in ["relative", "/", "/a/../b", "/trailing/"] {
        let err = Sandbox::builder()
            .vfs_files(bad, [("f", Vec::new())])
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("vfs mount"), "{bad}: {err}");
    }
    let err = Sandbox::builder()
        .vfs_files("/a", [("f", Vec::new())])
        .vfs_files("/a", [("g", Vec::new())])
        .build()
        .unwrap_err();
    assert!(err.to_string().contains("mounted twice"), "{err}");
    let err = Sandbox::builder()
        .no_supervisor(true)
        .vfs_files("/a", [("f", Vec::new())])
        .build()
        .unwrap_err();
    assert!(err.to_string().contains("no_supervisor"), "{err}");
}

/// Phase 2: /etc/hostname is a builtin VFS file. Its content is what the open
/// shim served, and every spelling of it agrees with `uname`.
#[tokio::test]
async fn hostname_is_a_builtin_vfs_file() {
    let sandbox = base().name("vfs-host-1").build().unwrap();
    let out = python(
        &sandbox,
        r#"
import errno, os
body = open("/etc/hostname").read()
print(repr(body), os.uname().nodename)
st = os.stat("/etc/hostname")
print(st.st_size == len(body.encode()), oct(st.st_mode & 0o777))
fd = os.open("/etc", os.O_RDONLY | os.O_DIRECTORY)
print(os.read(os.open("hostname", os.O_RDONLY, dir_fd=fd), 100))
print(open("/proc/self/root/etc/hostname").read() == body)
for flags in (os.O_WRONLY, os.O_RDONLY | os.O_DIRECTORY):
    try:
        os.open("/etc/hostname", flags)
    except OSError as e:
        print(errno.errorcode[e.errno])
"#,
    )
    .await;
    assert_eq!(
        out,
        "'vfs-host-1\\n' vfs-host-1\nTrue 0o444\nb'vfs-host-1\\n'\nTrue\nEROFS\nENOTDIR\n"
    );
}

/// `fs_deny` covers paths under a mount like any other path.
#[tokio::test]
async fn denied_paths_under_a_mount_stay_denied() {
    let sandbox = base()
        .fs_deny("/s3/docs")
        .vfs_mount("/s3", Arc::new(tree()))
        .build()
        .unwrap();
    let out = python(
        &sandbox,
        r#"
import errno, os
for f in (lambda: open("/s3/docs/readme.md"), lambda: os.stat("/s3/docs/readme.md"),
          lambda: os.listdir("/s3/docs")):
    try:
        f()
        print("ok")
    except OSError as e:
        print(errno.errorcode[e.errno])
print(open("/s3/hello.txt").read(), end="")
"#,
    )
    .await;
    assert_eq!(out, "EACCES\nEACCES\nEACCES\nhello from the vfs\n");
}
