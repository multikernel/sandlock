use sandlock_core::sandbox::BranchAction;
use sandlock_core::{Sandbox, SandboxBuilder};
use std::fs;
use std::path::PathBuf;

fn temp_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("sandlock-test-cow-{}-{}", name, std::process::id()));
    let _ = fs::create_dir_all(&dir);
    dir
}

/// Path to the static rootfs-helper binary (compiled by build.rs).
fn helper_binary() -> PathBuf {
    let helper = PathBuf::from(sandlock_fixtures::ROOTFS_HELPER);
    assert!(
        helper.is_file(),
        "rootfs-helper not found; build.rs should have compiled it"
    );
    helper
}

// ============================================================
// Seccomp-based COW tests (workdir set)
// ============================================================

/// Test that seccomp COW creates files in upper, committed on exit.
#[tokio::test]
async fn test_seccomp_cow_create_file() {
    let workdir = temp_dir("seccomp-create");
    fs::write(workdir.join("existing.txt"), "hello").unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&workdir)
        .workdir(&workdir) // workdir set → seccomp COW
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    let new_file = workdir.join("new.txt");
    let cmd = format!("touch {}", new_file.display());
    let result = policy.clone().run(&["sh", "-c", &cmd]).await;
    match result {
        Ok(r) => {
            assert!(
                r.success(),
                "touch should succeed, stderr: {}",
                r.stderr_str().unwrap_or("")
            );
            // After commit, new file should exist in workdir
            assert!(new_file.exists(), "new.txt should exist after commit");
        }
        Err(e) => eprintln!("Seccomp COW test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// Test that seccomp COW abort discards changes.
#[tokio::test]
async fn test_seccomp_cow_abort() {
    let workdir = temp_dir("seccomp-abort");
    fs::write(workdir.join("existing.txt"), "original").unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&workdir)
        .workdir(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let new_file = workdir.join("aborted.txt");
    let cmd = format!("touch {}", new_file.display());
    let result = policy.clone().run(&["sh", "-c", &cmd]).await;
    match result {
        Ok(_) => {
            // After abort, new file should NOT exist
            assert!(
                !new_file.exists(),
                "aborted.txt should not exist after abort"
            );
            // Original file should be unchanged
            let content = fs::read_to_string(workdir.join("existing.txt")).unwrap();
            assert_eq!(content, "original");
        }
        Err(e) => eprintln!("Seccomp COW test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// Test seccomp COW with relative paths (AT_FDCWD).
///
/// Regression test: resolve_at_path must truncate dirfd to i32 before
/// comparing with AT_FDCWD (-100). The kernel stores AT_FDCWD as
/// 0x00000000FFFFFF9C in the 64-bit seccomp_data.args field, not
/// 0xFFFFFFFFFFFFFF9C.
#[tokio::test]
async fn test_seccomp_cow_relative_path_abort() {
    let workdir = temp_dir("seccomp-relpath");
    fs::write(workdir.join("orig.txt"), "original\n").unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    // Use relative paths (triggers AT_FDCWD in openat) — the child's cwd is set via .cwd().
    let result = policy
        .clone()
        .run(&[
            "sh",
            "-c",
            "echo MUTATED >> orig.txt; echo leak > leaked.txt",
        ])
        .await;
    match result {
        Ok(r) => {
            assert!(r.success(), "sh should succeed");
            // With abort, original file must be unchanged
            let content = fs::read_to_string(workdir.join("orig.txt")).unwrap();
            assert_eq!(
                content, "original\n",
                "orig.txt should be unchanged after abort"
            );
            // New file must not exist
            assert!(
                !workdir.join("leaked.txt").exists(),
                "leaked.txt should not exist after abort"
            );
        }
        Err(e) => eprintln!("Seccomp COW test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// Test seccomp COW commit with relative paths (AT_FDCWD).
#[tokio::test]
async fn test_seccomp_cow_relative_path_commit() {
    let workdir = temp_dir("seccomp-relpath-commit");
    fs::write(workdir.join("orig.txt"), "original\n").unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    let result = policy
        .clone()
        .run(&[
            "sh",
            "-c",
            "echo APPENDED >> orig.txt; echo new > created.txt",
        ])
        .await;
    match result {
        Ok(r) => {
            assert!(r.success(), "sh should succeed");
            // With commit, changes should be merged back
            let content = fs::read_to_string(workdir.join("orig.txt")).unwrap();
            assert!(
                content.contains("APPENDED"),
                "orig.txt should have appended content after commit"
            );
            assert!(
                content.starts_with("original\n"),
                "orig.txt should preserve original content"
            );
            // New file should exist
            let new_content = fs::read_to_string(workdir.join("created.txt")).unwrap();
            assert_eq!(
                new_content.trim(),
                "new",
                "created.txt should exist after commit"
            );
        }
        Err(e) => eprintln!("Seccomp COW test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// Test that openat with O_DIRECTORY works for COW-created directories.
///
/// When a directory is created via COW (only in upper layer), openat with
/// O_DIRECTORY must resolve to the upper path.  Without this fix,
/// prepare_open skipped O_DIRECTORY opens and the kernel returned ENOENT.
#[tokio::test]
async fn test_seccomp_cow_open_directory() {
    let workdir = temp_dir("seccomp-opendir");
    let out_file = workdir.join("opendir_ok.txt");

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    // mkdir creates the dir in COW upper; python opens it with O_DIRECTORY.
    let script = format!(
        concat!(
            "mkdir -p subdir && python3 -c \"",
            "import os; ",
            "fd = os.open('subdir', os.O_RDONLY | os.O_DIRECTORY); ",
            "os.close(fd); ",
            "open('{}', 'w').write('ok')\"",
        ),
        out_file.display()
    );
    let result = policy.clone().run(&["sh", "-c", &script]).await;
    match result {
        Ok(r) => {
            assert!(
                r.success(),
                "script should succeed, stderr: {}",
                r.stderr_str().unwrap_or("")
            );
            let content = fs::read_to_string(&out_file).unwrap();
            assert_eq!(content, "ok");
        }
        Err(e) => eprintln!("Seccomp COW opendir test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// Creating a file in a directory midway through listing it must not return
/// the entries already read a second time; a fresh listing shows the file.
/// `first_write` runs before the listing starts.
async fn listing_survives_a_create_midway(name: &str, first_write: &str, deterministic: bool) {
    let workdir = temp_dir(name);
    let dir = workdir.join("big");
    fs::create_dir_all(&dir).unwrap();
    // Enough entries that one listing takes several getdents64 calls.
    for i in 0..5000 {
        fs::write(dir.join(format!("file-{i:05}")), "").unwrap();
    }

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .deterministic_dirs(deterministic)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import os\n",
            "{}\n",
            "it = os.scandir('big')\n",
            "names = [next(it).name for _ in range(10)]\n",
            "open('big/created-midway', 'w').close()\n",
            "names += [e.name for e in it]\n",
            "dups = len(names) - len(set(names))\n",
            "seen = sum(n.startswith('file-') for n in set(names))\n",
            "again = 'created-midway' in [e.name for e in os.scandir('big')]\n",
            "print('dups=%d seen=%d again=%s' % (dups, seen, again))\n",
        ),
        first_write
    );
    let result = policy.clone().run(&["python3", "-c", &script]).await;
    match result {
        Ok(r) => {
            assert!(
                r.success(),
                "script should succeed, stderr: {}",
                r.stderr_str().unwrap_or("")
            );
            assert_eq!(
                r.stdout_str().unwrap_or("").trim(),
                "dups=0 seen=5000 again=True"
            );
        }
        Err(e) => eprintln!("Seccomp COW midway listing test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// A merged listing keeps no state outside the directory's own position: a
/// partial read followed by a reopen starts over, and so does a rewind.
#[tokio::test]
async fn test_seccomp_cow_listing_restarts_on_reopen_and_rewind() {
    let workdir = temp_dir("seccomp-ls-restart");
    let dir = workdir.join("big");
    fs::create_dir_all(&dir).unwrap();
    for i in 0..5000 {
        fs::write(dir.join(format!("file-{i:05}")), "").unwrap();
    }

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let script = concat!(
        "import os\n",
        "open('big/created', 'w').close()\n",
        "it = os.scandir('big')\n",
        "next(it)\n",
        "it.close()\n",
        "reopened = len(os.listdir('big'))\n",
        "fd = os.open('big', os.O_RDONLY)\n",
        "first = sorted(os.listdir(fd))\n",
        "rewound = sorted(os.listdir(fd))\n",
        "print('reopened=%d first=%d same=%s' % (reopened, len(first), first == rewound))\n",
    );
    match policy.clone().run(&["python3", "-c", script]).await {
        Ok(r) => {
            assert!(
                r.success(),
                "script should succeed, stderr: {}",
                r.stderr_str().unwrap_or("")
            );
            assert_eq!(
                r.stdout_str().unwrap_or("").trim(),
                "reopened=5001 first=5001 same=True"
            );
        }
        Err(e) => eprintln!("Seccomp COW listing restart test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// The create is the first write of the run.
#[tokio::test]
async fn test_seccomp_cow_listing_survives_a_create_midway() {
    listing_survives_a_create_midway("seccomp-ls-midway", "pass", false).await;
}

/// A write elsewhere came first, so the listing starts from the kernel and
/// its directory changes only midway.
#[tokio::test]
async fn test_seccomp_cow_listing_survives_a_create_midway_after_a_write_elsewhere() {
    listing_survives_a_create_midway(
        "seccomp-ls-midway-elsewhere",
        "open('elsewhere', 'w').close()",
        false,
    )
    .await;
}

/// The sorted listing starts and the merge takes over at its cookie.
#[tokio::test]
async fn test_seccomp_cow_listing_survives_a_create_midway_when_sorted() {
    listing_survives_a_create_midway("seccomp-ls-midway-sorted", "pass", true).await;
}

/// An openat whose mode register is set without O_CREAT must still reach a
/// directory that exists only in the upper layer (issue #325). openat ignores
/// that mode; the openat2 serving the request rejected it.
#[tokio::test]
async fn test_seccomp_cow_openat_ignores_mode_without_creat() {
    let workdir = temp_dir("seccomp-openat-mode");
    let out_file = workdir.join("result.txt");

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import ctypes, os, platform\n",
            "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n",
            "nr = 257 if platform.machine() == 'x86_64' else 56\n",
            "os.mkdir('subdir')\n",
            "fd = libc.syscall(nr, -100, b'subdir', os.O_RDONLY | os.O_DIRECTORY, 0o755)\n",
            "err = ctypes.get_errno()\n",
            "open('{out}', 'w').write('ok' if fd >= 0 else f'errno={{err}}')\n",
        ),
        out = out_file.display()
    );
    let result = policy
        .clone()
        .run(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(
        result.success(),
        "stderr: {}",
        result.stderr_str().unwrap_or("")
    );
    assert_eq!(fs::read_to_string(&out_file).unwrap(), "ok");

    let _ = fs::remove_dir_all(&workdir);
}

/// An O_PATH open of an upper-only directory either gets a descriptor or, on
/// kernels whose SECCOMP_IOCTL_NOTIF_ADDFD refuses O_PATH sources, an honest
/// EOPNOTSUPP. It must never be the EACCES of a denial (issue #325).
#[tokio::test]
async fn test_seccomp_cow_o_path_open_of_created_dir() {
    let workdir = temp_dir("seccomp-o-path");
    let out_file = workdir.join("result.txt");

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import errno, os\n",
            "os.mkdir('subdir')\n",
            "try:\n",
            "    os.close(os.open('subdir', os.O_PATH | os.O_DIRECTORY))\n",
            "    res = 'ok'\n",
            "except OSError as e:\n",
            "    res = 'ok' if e.errno == errno.EOPNOTSUPP else f'errno={{e.errno}}'\n",
            "open('{out}', 'w').write(res)\n",
        ),
        out = out_file.display()
    );
    let result = policy
        .clone()
        .run(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(
        result.success(),
        "stderr: {}",
        result.stderr_str().unwrap_or("")
    );
    assert_eq!(fs::read_to_string(&out_file).unwrap(), "ok");

    let _ = fs::remove_dir_all(&workdir);
}

/// Test that chdir works for directories created inside COW.
///
/// When a directory is created via COW (only exists in the upper layer),
/// chdir must be intercepted and redirected to the upper path.  Without
/// this, the kernel returns ENOENT because it doesn't see the COW directory.
#[tokio::test]
async fn test_seccomp_cow_chdir_to_created_dir() {
    let workdir = temp_dir("seccomp-chdir");
    let out_file = workdir.join("chdir_ok.txt");

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    // Create a nested directory through a dirfd so the COW handler must map the
    // upper-layer fd target back to the logical workdir before mkdirat.
    // Use physical pwd so the assertion covers getcwd virtualization.
    let script = format!(
        concat!(
            "mkdir -p subdir && python3 -c \"",
            "import os; ",
            "fd = os.open('subdir', os.O_RDONLY | os.O_DIRECTORY); ",
            "os.mkdir('deep', dir_fd=fd); ",
            "os.close(fd)\" && ",
            "cd subdir/deep && pwd -P > {}"
        ),
        out_file.display()
    );
    let result = policy.clone().run(&["sh", "-c", &script]).await;
    match result {
        Ok(r) => {
            assert!(
                r.success(),
                "script should succeed, stderr: {}",
                r.stderr_str().unwrap_or("")
            );
            let content = fs::read_to_string(&out_file).unwrap();
            assert!(
                content.trim().ends_with("subdir/deep"),
                "pwd should end with subdir/deep, got: {}",
                content.trim()
            );
        }
        Err(e) => eprintln!("Seccomp COW chdir test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// Test that the raw open syscall ABI works correctly with COW.
///
/// Regression test: handle_cow_open always read args in openat() layout
/// (dirfd=args[0], path=args[1], flags=args[2]), but open() uses
/// (path=args[0], flags=args[1], mode=args[2]). This caused COW to miss
/// all legacy open() calls on x86_64, falling through to the kernel. ARM64
/// and riscv64 do not provide SYS_open, so they use the equivalent raw
/// openat ABI.
#[tokio::test]
async fn test_seccomp_cow_legacy_open_syscall() {
    let workdir = temp_dir("seccomp-legacy-open");
    let out_file =
        std::env::temp_dir().join(format!("sandlock-test-legacy-open-{}", std::process::id()));

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    // Use raw syscall ABI to create a file, then verify it's visible during
    // the run but discarded on abort. x86_64 uses legacy SYS_open; ARM64 and
    // riscv64 use the equivalent openat(AT_FDCWD, ...) ABI.
    let script = format!(
        concat!(
            "import ctypes, os, platform\n",
            "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n",
            "O_WRONLY = 1; O_CREAT = 64; O_TRUNC = 512\n",
            "path = b'{wd}/newfile.txt'\n",
            "if platform.machine() in ('aarch64', 'riscv64'):\n",
            "    fd = libc.syscall(56, -100, path, O_WRONLY | O_CREAT | O_TRUNC, 0o644)\n",
            "else:\n",
            "    fd = libc.syscall(2, path, O_WRONLY | O_CREAT | O_TRUNC, 0o644)\n",
            "err = ctypes.get_errno()\n",
            "if fd >= 0:\n",
            "    os.write(fd, b'created via raw open')\n",
            "    os.close(fd)\n",
            "    content = open('{wd}/newfile.txt').read()\n",
            "    open('{out}', 'w').write(content)\n",
            "else:\n",
            "    open('{out}', 'w').write(f'FAILED:errno={{err}}')\n",
        ),
        wd = workdir.display(),
        out = out_file.display()
    );

    let result = policy
        .clone()
        .run(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    let content = fs::read_to_string(&out_file).unwrap_or_default();
    assert_eq!(
        content, "created via raw open",
        "raw open ABI should work with COW"
    );
    // After abort, the file should not exist on the real filesystem
    assert!(
        !workdir.join("newfile.txt").exists(),
        "newfile.txt should not exist after abort"
    );

    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::remove_file(&out_file);
}

/// openat2 must land in the COW layer like open/openat.
///
/// Regression test: COW registered only openat and legacy open, so a raw
/// openat2(O_CREAT|O_TRUNC) under the workdir went straight to the kernel and
/// mutated the real directory, surviving an abort. openat2 also keeps flags
/// and mode in a struct open_how rather than in the syscall args.
#[tokio::test]
async fn test_seccomp_cow_openat2_syscall() {
    let workdir = temp_dir("seccomp-openat2");
    let out_file =
        std::env::temp_dir().join(format!("sandlock-test-openat2-{}", std::process::id()));

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    // SYS_openat2 = 437 on every supported arch; open_how = {flags, mode, resolve}.
    let script = format!(concat!(
        "import ctypes, os\n",
        "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n",
        "class OpenHow(ctypes.Structure):\n",
        "    _fields_ = [('flags', ctypes.c_uint64), ('mode', ctypes.c_uint64), ('resolve', ctypes.c_uint64)]\n",
        "O_WRONLY = 1; O_CREAT = 64; O_TRUNC = 512\n",
        "how = OpenHow(O_WRONLY | O_CREAT | O_TRUNC, 0o644, 0)\n",
        "fd = libc.syscall(437, -100, b'{wd}/newfile.txt', ctypes.byref(how), ctypes.sizeof(how))\n",
        "err = ctypes.get_errno()\n",
        "if fd >= 0:\n",
        "    os.write(fd, b'created via raw openat2')\n",
        "    os.close(fd)\n",
        "    content = open('{wd}/newfile.txt').read()\n",
        "    open('{out}', 'w').write(content)\n",
        "else:\n",
        "    open('{out}', 'w').write(f'FAILED:errno={{err}}')\n",
    ), wd = workdir.display(), out = out_file.display());

    let result = policy
        .clone()
        .run(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    let content = fs::read_to_string(&out_file).unwrap_or_default();
    assert_eq!(
        content, "created via raw openat2",
        "raw openat2 should work with COW"
    );
    assert!(
        !workdir.join("newfile.txt").exists(),
        "newfile.txt should not exist after abort"
    );

    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::remove_file(&out_file);
}

/// A path through one of the caller's own descriptors names a file the branch
/// owns, under a spelling that does not look like it, so the change belongs in
/// the branch and an abort takes it back.
#[tokio::test]
async fn test_seccomp_cow_change_through_a_descriptor_path_is_staged() {
    let workdir = temp_dir("seccomp-cow-descriptor-path");
    fs::write(workdir.join("victim.txt"), b"precious").unwrap();
    let out_file = std::env::temp_dir().join(format!(
        "sandlock-test-cow-descriptor-{}",
        std::process::id()
    ));

    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let script = format!(concat!(
        "import os\n",
        "dfd = os.open('{wd}', os.O_RDONLY | os.O_DIRECTORY)\n",
        "fd = os.open(f'/proc/self/fd/{{dfd}}/created.txt', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)\n",
        "os.write(fd, b'x'); os.close(fd)\n",
        // A doubled slash is one separator, so this names a file nested under
        // the descriptor, which does not exist.
        "try:\n",
        "    os.open(f'/proc/self/fd/{{dfd}}//{wd}/victim.txt', os.O_WRONLY)\n",
        "    nested = 'OPENED'\n",
        "except FileNotFoundError:\n",
        "    nested = 'ENOENT'\n",
        "os.unlink(f'/proc/self/fd/{{dfd}}/victim.txt')\n",
        // The directory exists only in the branch, so the file inside it has
        // to be resolved there too.
        "os.mkdir(f'/proc/self/fd/{{dfd}}/sub')\n",
        "fd = os.open(f'/proc/self/fd/{{dfd}}/sub/inner.txt', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)\n",
        "os.write(fd, b'z'); os.close(fd)\n",
        "res = [open('{wd}/created.txt').read(), str(os.path.exists('{wd}/victim.txt')), nested,\n",
        "       open('{wd}/sub/inner.txt').read()]\n",
        "open('{out}', 'w').write(','.join(res))\n",
    ), wd = workdir.display(), out = out_file.display());

    let result = policy.run(&["python3", "-c", &script]).await.unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    // Staged under the file's real name, so the sandbox reads it back there.
    assert_eq!(
        fs::read_to_string(&out_file).unwrap_or_default(),
        "x,False,ENOENT,z"
    );
    assert!(
        !workdir.join("created.txt").exists(),
        "the create escaped the branch"
    );
    assert_eq!(
        fs::read_to_string(workdir.join("victim.txt")).unwrap_or_default(),
        "precious",
        "the unlink escaped the branch",
    );

    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::remove_file(&out_file);
}

/// renameat must land in the COW layer like rename and renameat2.
///
/// Regression test: COW registered renameat2 and legacy rename but not
/// renameat, so a raw renameat under the workdir renamed the real file and
/// survived an abort. On aarch64 libc's rename() compiles to renameat, so
/// there every ordinary rename escaped the branch. riscv64 has no renameat,
/// so the test runs the same check through renameat2 with no flags.
#[tokio::test]
async fn test_seccomp_cow_renameat_syscall() {
    let workdir = temp_dir("seccomp-renameat");
    fs::write(workdir.join("orig.txt"), "keep").unwrap();
    let out_file =
        std::env::temp_dir().join(format!("sandlock-test-renameat-{}", std::process::id()));

    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    // renameat is 264 on x86_64 and 38 on aarch64; riscv64 only has renameat2 (276).
    let script = format!(
        concat!(
            "import ctypes, os, platform\n",
            "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n",
            "old = b'{wd}/orig.txt'; new = b'{wd}/moved.txt'\n",
            "m = platform.machine()\n",
            "if m == 'x86_64':\n",
            "    r = libc.syscall(264, -100, old, -100, new)\n",
            "elif m == 'aarch64':\n",
            "    r = libc.syscall(38, -100, old, -100, new)\n",
            "else:\n",
            "    r = libc.syscall(276, -100, old, -100, new, 0)\n",
            "err = ctypes.get_errno()\n",
            "if r == 0 and not os.path.exists(old) and open(new).read() == 'keep':\n",
            "    open('{out}', 'w').write('renamed')\n",
            "else:\n",
            "    open('{out}', 'w').write(f'FAILED:ret={{r}},errno={{err}}')\n",
        ),
        wd = workdir.display(),
        out = out_file.display()
    );

    let result = policy.run(&["python3", "-c", &script]).await.unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    let content = fs::read_to_string(&out_file).unwrap_or_default();
    assert_eq!(content, "renamed", "raw renameat should work with COW");
    assert!(
        workdir.join("orig.txt").exists(),
        "orig.txt should be back after abort"
    );
    assert!(
        !workdir.join("moved.txt").exists(),
        "moved.txt should not exist after abort"
    );

    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::remove_file(&out_file);
}

/// Legacy stat/lstat/access must honor whiteouts.
///
/// Regression test: handle_cow_stat parsed every syscall with the at-variant
/// layout (dirfd=args[0], path=args[1]), but the legacy x86_64 variants put
/// the path in args[0]. The handler read the statbuf pointer as the path,
/// never matched the workdir, and fell through to the kernel, so a
/// static-libc child emitting legacy stat could see whiteouted lower entries
/// that newfstatat already reported as ENOENT. On aarch64/riscv64 the
/// helper's legacy-* commands fall back to newfstatat, keeping the test as
/// an at-variant whiteout check there.
#[tokio::test]
async fn test_seccomp_cow_legacy_stat_honors_whiteout() {
    let workdir = temp_dir("seccomp-legacy-stat");
    fs::write(workdir.join("gone.txt"), "SECRET").unwrap();
    let helper = helper_binary();
    let helper_dir = helper.parent().unwrap().to_path_buf();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_read(&helper_dir)
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let script =
        "rm gone.txt ; legacy-stat gone.txt ; legacy-lstat gone.txt ; legacy-access gone.txt";
    let result = policy
        .clone()
        .run(&[helper.to_str().unwrap(), "sh", "-c", script])
        .await;
    match result {
        Ok(r) => {
            let out = r.stdout_str().unwrap_or("").to_string();
            println!("legacy_stat_whiteout: stdout={:?}", out);
            assert_eq!(
                out.matches("ERR 2").count(),
                3,
                "legacy stat/lstat/access of a whiteouted file must all be ENOENT: {:?}",
                out
            );
            assert!(
                !out.contains("OK"),
                "whiteouted entry leaked through a legacy stat variant: {:?}",
                out
            );
        }
        Err(e) => eprintln!("legacy stat whiteout test skipped: {}", e),
    }
    let _ = fs::remove_dir_all(&workdir);
}

/// Test that O_CREAT|O_EXCL succeeds after unlink in COW mode.
///
/// Regression test: after unlink marked a file as deleted, the subsequent
/// O_CREAT|O_EXCL open correctly identified the file as deleted and prepared
/// a COW copy, but the supervisor's open() still had O_EXCL in the flags.
/// Since the file was just copied to upper, the kernel's open() returned
/// EEXIST. The fix strips O_EXCL from the supervisor's open flags.
#[tokio::test]
async fn test_seccomp_cow_excl_after_unlink() {
    let workdir = temp_dir("seccomp-excl-unlink");
    let out_file =
        std::env::temp_dir().join(format!("sandlock-test-excl-unlink-{}", std::process::id()));
    fs::write(workdir.join("target.txt"), "original").unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    // Unlink the file, then recreate it with O_CREAT|O_EXCL via raw open ABI.
    let script = format!(
        concat!(
            "import ctypes, os, platform\n",
            "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n",
            "path = b'{wd}/target.txt'\n",
            "ret = libc.unlink(path)\n",
            "if ret != 0:\n",
            "    open('{out}', 'w').write(f'UNLINK_FAILED:{{ctypes.get_errno()}}')\n",
            "    raise SystemExit(1)\n",
            "O_WRONLY = 1; O_CREAT = 64; O_EXCL = 128\n",
            "if platform.machine() in ('aarch64', 'riscv64'):\n",
            "    fd = libc.syscall(56, -100, path, O_WRONLY | O_CREAT | O_EXCL, 0o644)\n",
            "else:\n",
            "    fd = libc.syscall(2, path, O_WRONLY | O_CREAT | O_EXCL, 0o644)\n",
            "err = ctypes.get_errno()\n",
            "if fd >= 0:\n",
            "    os.write(fd, b'recreated')\n",
            "    os.close(fd)\n",
            "    open('{out}', 'w').write('OK')\n",
            "else:\n",
            "    open('{out}', 'w').write(f'OPEN_FAILED:{{err}}')\n",
        ),
        wd = workdir.display(),
        out = out_file.display()
    );

    let result = policy
        .clone()
        .run(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    let content = fs::read_to_string(&out_file).unwrap_or_default();
    assert_eq!(
        content, "OK",
        "O_EXCL after unlink should succeed, got: {}",
        content
    );
    // After commit, the file should contain the new content
    let target = fs::read_to_string(workdir.join("target.txt")).unwrap_or_default();
    assert_eq!(
        target, "recreated",
        "target.txt should have new content after commit"
    );

    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::remove_file(&out_file);
}

/// Test that seccomp COW read isolation works (reads original before any writes).
#[tokio::test]
async fn test_seccomp_cow_read_existing() {
    let workdir = temp_dir("seccomp-read");
    fs::write(workdir.join("data.txt"), "hello world").unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&workdir)
        .workdir(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    let out_file = workdir.join("out.txt");
    let cmd = format!(
        "cat {} > {}",
        workdir.join("data.txt").display(),
        out_file.display()
    );
    let result = policy.clone().run(&["sh", "-c", &cmd]).await;
    match result {
        Ok(r) => {
            assert!(r.success(), "cat should succeed");
            let content = fs::read_to_string(&out_file).unwrap_or_default();
            assert_eq!(content.trim(), "hello world");
        }
        Err(e) => eprintln!("Seccomp COW test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// Regression test: a file deleted inside the COW workdir must read back as
/// ENOENT, not its pre-delete content. The read/open path returned
/// `Skip -> Continue` for a whiteout, so the kernel opened the untouched lower
/// file and leaked the original bytes — while stat/access already returned
/// ENOENT, so the two paths disagreed and a deletion was invisible to a reader.
#[tokio::test]
async fn test_seccomp_cow_read_deleted_file_is_enoent() {
    let workdir = temp_dir("seccomp-read-deleted");
    let out_file =
        std::env::temp_dir().join(format!("sandlock-test-read-deleted-{}", std::process::id()));
    fs::write(workdir.join("secret.txt"), "PREDELETE").unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    // Delete the file, then read it back with `dd`, which issues a bare
    // open(O_RDONLY) with no preceding path stat — unlike `cat FILE` or a shell
    // redirect, which stat first and would short-circuit on the (correct) stat
    // ENOENT without ever exercising the open path this fix targets. `dd`
    // succeeding means the open was honored and the untouched lower bytes leaked;
    // `dd` failing means the whiteout was honored (ENOENT). Both the copied bytes
    // and the marker land in /tmp (not the COW workdir), so they are real writes.
    let secret = workdir.join("secret.txt");
    let leak_file = std::env::temp_dir().join(format!(
        "sandlock-test-read-deleted-leak-{}",
        std::process::id()
    ));
    let cmd = format!(
        "rm -f {secret}; if dd if={secret} of={leak} status=none; then printf 'OPENED' > {marker}; else printf 'DENIED' > {marker}; fi",
        secret = secret.display(),
        leak = leak_file.display(),
        marker = out_file.display(),
    );

    let result = policy.clone().run(&["sh", "-c", &cmd]).await.unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    let marker = fs::read_to_string(&out_file).unwrap_or_default();
    let leaked = fs::read_to_string(&leak_file).unwrap_or_default();
    assert_eq!(
        marker, "DENIED",
        "open of a deleted COW file must be denied (ENOENT), not read lower content (leaked: {:?})",
        leaked
    );
    assert!(
        leaked.is_empty(),
        "no pre-delete bytes may leak through the read path, got: {:?}",
        leaked
    );

    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::remove_file(&out_file);
    let _ = fs::remove_file(&leak_file);
}

/// Regression test: statx on a COW-created file must succeed.
///
/// statx is what `ls`, `stat`, and most modern coreutils use. The COW
/// statx handler returned Continue when the file existed in the upper
/// layer, so the kernel re-ran statx against the un-redirected lower path
/// and returned ENOENT for files that live only in upper.
#[tokio::test]
async fn test_seccomp_cow_statx_created_file() {
    let workdir = temp_dir("seccomp-statx");
    let out_file = std::env::temp_dir().join(format!("sandlock-test-statx-{}", std::process::id()));

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    // Create a file that lives only in the COW upper layer, then statx it
    // via the raw syscall (the path coreutils `stat`/`ls` take).
    let script = format!(
        concat!(
            "import ctypes, os, platform\n",
            "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n",
            "libc.syscall.restype = ctypes.c_long\n",
            "open('created.txt', 'w').write('hi')\n",
            "buf = ctypes.create_string_buffer(256)\n",
            "AT_FDCWD = -100\n",
            "STATX_BASIC_STATS = 0x7ff\n",
            "nr = 291 if platform.machine() in ('aarch64', 'riscv64') else 332\n",
            "ret = libc.syscall(nr, AT_FDCWD, b'created.txt', 0, STATX_BASIC_STATS, buf)\n",
            "err = ctypes.get_errno()\n",
            "open('{out}', 'w').write('OK' if ret == 0 else f'FAIL:errno={{err}}')\n",
        ),
        out = out_file.display()
    );

    let result = policy
        .clone()
        .run(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    let content = fs::read_to_string(&out_file).unwrap_or_default();
    assert_eq!(
        content, "OK",
        "statx on COW-created file should succeed, got: {}",
        content
    );

    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::remove_file(&out_file);
}

/// Regression test: a binary created inside the COW workdir must
/// be executable. execve had no COW redirect, so the kernel resolved the
/// un-redirected lower path and returned ENOENT for binaries that live
/// only in the upper layer.
#[tokio::test]
async fn test_seccomp_cow_exec_created_file() {
    let workdir = temp_dir("seccomp-exec");
    let helper = helper_binary();
    let helper_dir = helper.parent().unwrap().to_path_buf();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_read(&helper_dir)
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    // Copy our own static rootfs-helper into the COW workdir (lands in
    // upper), then exec it. The helper (not a system binary like /bin/echo,
    // whose behavior varies across hosts: Ubuntu rust-coreutils ships a
    // multicall binary) is itself busybox-style: invoked as `./echo` it
    // dispatches on basename(argv[0]). That also catches the exec redirect
    // clobbering argv[0]: shells pass the same buffer as execve path and
    // argv[0], so rewriting the path to /proc/self/fd/N must relocate
    // argv[0], or the helper sees basename "N" and exits 127.
    let cmd = format!("cp {} echo && ./echo EXEC_OK", helper.display());
    let result = policy.clone().run(&["sh", "-c", &cmd]).await.unwrap();

    assert!(
        result.success(),
        "exec of COW-created binary should succeed (argv[0] preserved), exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    assert!(
        result.stdout_str().unwrap_or("").contains("EXEC_OK"),
        "exec'd binary should print EXEC_OK, stdout={:?}",
        result.stdout_str()
    );

    let _ = fs::remove_dir_all(&workdir);
}

/// Exec a COW-created binary with the path and argv strings tightly packed
/// in one buffer: the /proc/self/fd/N rewrite window covers argv[1] too, so
/// the supervisor must relocate every clobbered string, not only argv[0].
/// Shell-driven layouts happen to keep argv[1] out of the window; this
/// crafts the packed layout directly with execve(2) via ctypes.
#[tokio::test]
async fn test_seccomp_cow_exec_packed_argv_relocation() {
    let workdir = temp_dir("seccomp-exec-packed");
    let helper = helper_binary();
    let helper_dir = helper.parent().unwrap().to_path_buf();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_read(&helper_dir)
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import ctypes, shutil, os\n",
            "shutil.copy('{helper}', 'echo')\n",
            "os.chmod('echo', 0o755)\n",
            "libc = ctypes.CDLL(None, use_errno=True)\n",
            "buf = ctypes.create_string_buffer(b'./echo\\0EXEC_OK_PACKED\\0')\n",
            "base = ctypes.addressof(buf)\n",
            "argv = (ctypes.c_void_p * 3)(base, base + 7, None)\n",
            "envp = (ctypes.c_void_p * 1)(None)\n",
            "libc.execve(ctypes.c_void_p(base), argv, envp)\n",
            "raise SystemExit('execve failed errno=%d' % ctypes.get_errno())\n",
        ),
        helper = helper.display()
    );

    let result = policy
        .clone()
        .run(&["python3", "-c", &script])
        .await
        .unwrap();

    assert!(
        result.success(),
        "packed-argv exec should succeed, exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    assert!(
        result.stdout_str().unwrap_or("").contains("EXEC_OK_PACKED"),
        "argv[1] must survive the path rewrite, stdout={:?}",
        result.stdout_str()
    );

    let _ = fs::remove_dir_all(&workdir);
}

// ============================================================
// Branch disposition on an abandoned sandbox
// ============================================================

/// Number of branch subdirectories under a `fs_storage` dir.
fn branch_count(storage: &std::path::Path) -> usize {
    fs::read_dir(storage).map(|rd| rd.count()).unwrap_or(0)
}

/// `BranchAction::Keep` means "preserve the changes for later inspection", and a
/// sandbox that is abandoned without `wait()` IS the case worth inspecting.
///
/// A branch only reaches `Sandbox`'s own disposition after a completed `wait()`,
/// so on this path the branch's `Drop` backstop is what decides. It must honour
/// an explicit `Keep` — and must still reclaim under the default action, which
/// is the leak the backstop exists to close.
///
/// `Keep` is honoured from EITHER action. An abandoned run has no exit status,
/// so there is no choosing between `on_exit` and `on_error`: a caller who asked
/// to keep the changes in either case asked to keep them here.
#[tokio::test]
async fn test_abandoned_sandbox_honours_keep_and_still_reclaims_by_default() {
    let workdir = temp_dir("abandon-wd");
    let keep_store = temp_dir("abandon-keep-st");
    let on_error_store = temp_dir("abandon-onerror-st");
    let default_store = temp_dir("abandon-default-st");
    for d in [&keep_store, &on_error_store, &default_store] {
        let _ = fs::remove_dir_all(d);
        let _ = fs::create_dir_all(d);
    }

    let base = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir);

    {
        let mut sb = base
            .clone()
            .fs_storage(&keep_store)
            .on_exit(BranchAction::Keep)
            .build()
            .unwrap();
        sb.create(&["sh", "-c", "echo kept > k.txt"]).await.unwrap();
        sb.start().unwrap();
        // Dropped here, with no wait(): the caller walked away from the run.
    }
    {
        let mut sb = base
            .clone()
            .fs_storage(&on_error_store)
            .on_error(BranchAction::Keep)
            .build()
            .unwrap();
        sb.create(&["sh", "-c", "echo kept > k.txt"]).await.unwrap();
        sb.start().unwrap();
    }
    {
        let mut sb = base.clone().fs_storage(&default_store).build().unwrap();
        sb.create(&["sh", "-c", "echo gone > g.txt"]).await.unwrap();
        sb.start().unwrap();
    }

    // Dropping the sandbox does not itself drop the branch: the shared COW state
    // is also held by the aborted supervisor task, so the branch is dropped when
    // the runtime reaps it. Wait for the default store to empty — that reclaim IS
    // the proof that the branch drops have run, without which the Keep assertion
    // below would pass on a branch that simply had not been dropped yet.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while branch_count(&default_store) != 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        branch_count(&default_store),
        0,
        "an abandoned sandbox with the default action must still reclaim its upper",
    );
    assert_eq!(
        branch_count(&keep_store),
        1,
        "an abandoned sandbox configured on_exit(Keep) must still preserve its upper",
    );
    assert_eq!(
        branch_count(&on_error_store),
        1,
        "an abandoned sandbox configured on_error(Keep) must still preserve its upper",
    );

    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::remove_dir_all(&keep_store);
    let _ = fs::remove_dir_all(&on_error_store);
    let _ = fs::remove_dir_all(&default_store);
}

// ============================================================
// Branch disposition on a completed run
// ============================================================

/// Build a COW sandbox over `workdir` with the two dispositions under test.
fn disposition_sandbox(
    workdir: &std::path::Path,
    on_exit: BranchAction,
    on_error: BranchAction,
) -> Sandbox {
    Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(workdir)
        .workdir(workdir)
        .cwd(workdir)
        .on_exit(on_exit)
        .on_error(on_error)
        .build()
        .unwrap()
}

/// Run `script` in a fresh COW workdir under the two dispositions and report
/// the child's exit code together with whether its write reached the workdir.
async fn run_and_report_landing(
    tag: &str,
    script: &str,
    on_exit: BranchAction,
    on_error: BranchAction,
) -> (Option<i32>, bool) {
    let workdir = temp_dir(tag);
    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::create_dir_all(&workdir);

    let code = {
        let mut sb = disposition_sandbox(&workdir, on_exit, on_error);
        let result = sb.run(&["sh", "-c", script]).await.unwrap();
        result.code()
        // Dropped here: the disposition runs in `Sandbox`'s Drop.
    };
    let landed = workdir.join("f.txt").exists();
    let _ = fs::remove_dir_all(&workdir);
    (code, landed)
}

/// Which branch action a completed run applies is selected by the child's exit
/// status: `on_exit` for exit code 0, `on_error` for a non-zero one.
///
/// The two failing runs differ only in which way round the actions are wired,
/// so an implementation that always took `on_exit` and one that always took
/// `on_error` each contradict one of them; the succeeding run pins which of the
/// two names goes with which status.
#[tokio::test]
async fn test_branch_action_is_selected_by_the_child_exit_status() {
    let script_fail = "echo written > f.txt; exit 3";
    let script_ok = "echo written > f.txt";

    let (code, landed) = run_and_report_landing(
        "disp-fail-abort",
        script_fail,
        BranchAction::Commit,
        BranchAction::Abort,
    )
    .await;
    assert_eq!(
        code,
        Some(3),
        "the failing script must actually have failed"
    );
    assert!(
        !landed,
        "a non-zero exit must apply on_error (Abort), so the write must not reach the workdir",
    );

    let (code, landed) = run_and_report_landing(
        "disp-fail-commit",
        script_fail,
        BranchAction::Abort,
        BranchAction::Commit,
    )
    .await;
    assert_eq!(
        code,
        Some(3),
        "the failing script must actually have failed"
    );
    assert!(
        landed,
        "a non-zero exit must apply on_error (Commit), so the write must reach the workdir",
    );

    let (code, landed) = run_and_report_landing(
        "disp-ok-commit",
        script_ok,
        BranchAction::Commit,
        BranchAction::Abort,
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "the succeeding script must actually have succeeded"
    );
    assert!(
        landed,
        "exit code 0 must apply on_exit (Commit), so the write must reach the workdir",
    );

    let (code, landed) = run_and_report_landing(
        "disp-ok-abort",
        script_ok,
        BranchAction::Abort,
        BranchAction::Commit,
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "the succeeding script must actually have succeeded"
    );
    assert!(
        !landed,
        "exit code 0 must apply on_exit (Abort), so the write must not reach the workdir",
    );
}

/// A run kept with `BranchAction::Keep` leaves a marker that records the
/// deletions alongside the upper, so an out-of-band recovery restores the
/// change set instead of resurrecting the files the run deleted.
///
/// The deletion here is the child's own `rm`, so this covers the marker written
/// from the real supervisor path: the COW layer holds that deletion in RAM only
/// and nothing in the upper represents it, which is why copying the upper back
/// over the workdir is not by itself a recovery.
#[tokio::test]
async fn test_kept_branch_marker_records_the_runs_deletion_not_only_its_upper() {
    let workdir = temp_dir("keep-marker-wd");
    let storage = temp_dir("keep-marker-st");
    for d in [&workdir, &storage] {
        let _ = fs::remove_dir_all(d);
        let _ = fs::create_dir_all(d);
    }
    fs::write(workdir.join("victim.txt"), "ORIGINAL").unwrap();

    {
        let mut sb = Sandbox::builder()
            .fs_read("/usr")
            .fs_read("/lib")
            .fs_read_if_exists("/lib64")
            .fs_read("/bin")
            .fs_read("/etc")
            .fs_read("/proc")
            .fs_write(&workdir)
            .workdir(&workdir)
            .cwd(&workdir)
            .fs_storage(&storage)
            .on_exit(BranchAction::Keep)
            .build()
            .unwrap();
        let result = sb
            .run(&["sh", "-c", "rm victim.txt && echo NEW > added.txt"])
            .await
            .unwrap();
        assert!(
            result.success(),
            "the child must have deleted and written, exit={:?}, stderr={}",
            result.code(),
            result.stderr_str().unwrap_or(""),
        );
    }

    let preserved = sandlock_core::list_preserved(&storage);
    assert_eq!(
        preserved.len(),
        1,
        "the kept branch must be findable by a sweep"
    );
    let branch = &preserved[0];
    assert_eq!(branch.reason, sandlock_core::PreserveReason::Kept);
    assert_eq!(
        branch.workdir,
        workdir.canonicalize().unwrap(),
        "the marker must name the workdir the change set belongs to",
    );
    assert_eq!(
        branch.deleted,
        vec![PathBuf::from("victim.txt")],
        "the marker must record the file the run deleted",
    );
    assert_eq!(
        fs::read_to_string(branch.upper.join("added.txt")).unwrap(),
        "NEW\n",
        "the upper must hold the file the run added",
    );

    // Keep does not merge: the workdir still holds the pre-run state, so the
    // marker's deletion is the only record that the file was removed.
    assert_eq!(
        fs::read_to_string(workdir.join("victim.txt")).unwrap(),
        "ORIGINAL"
    );
    assert!(
        !workdir.join("added.txt").exists(),
        "Keep must not merge the upper"
    );

    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::remove_dir_all(&storage);
}

// ============================================================
// Merge failure, storage layout, and the syscall error contract
// ============================================================

/// Build a COW sandbox over `workdir` that reads enough of the host to run a
/// shell or python, and writes only inside the workdir.
fn cow_sandbox(workdir: &std::path::Path, on_exit: BranchAction) -> SandboxBuilder {
    Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(workdir)
        .workdir(workdir)
        .cwd(workdir)
        .on_exit(on_exit)
}

/// A merge that STARTS and then fails leaves the change set on disk under a
/// `MergeInterrupted` marker — the record that the workdir may have been touched
/// and must be reconciled, not merely re-committed. `Defer` is what lets the
/// obstruction be planted between the run and its commit, and it is also the
/// one path where the caller is told: `Sandbox::commit` returns the error.
///
/// The failure is planted so it lands INSIDE the merge, not at the lock: the
/// workdir stays intact (so the commit flock opens) but a symlink sits where the
/// staged file must be written, so the copy fails after the branch has already
/// entered `MergeInterrupted`. (A workdir that vanished before the lock is the
/// untouched `CommitDeferred` case, covered separately in `test_transaction`.)
#[tokio::test]
async fn test_failed_merge_on_the_drop_path_leaves_the_upper_recoverable() {
    let workdir = temp_dir("merge-fail-wd");
    let storage = temp_dir("merge-fail-st");
    for d in [&workdir, &storage] {
        let _ = fs::remove_dir_all(d);
        let _ = fs::create_dir_all(d);
    }

    {
        let mut sb = cow_sandbox(&workdir, BranchAction::Defer)
            .fs_storage(&storage)
            .build()
            .unwrap();
        let result = sb.run(&["sh", "-c", "echo NEW > added.txt"]).await.unwrap();
        assert!(
            result.success(),
            "the child must have written, exit={:?}, stderr={}",
            result.code(),
            result.stderr_str().unwrap_or(""),
        );
        // Obstruct the MERGE, not the lock: the workdir stays, so the commit
        // flock opens, but a symlink where the staged file must land makes the
        // copy fail — the merge has already marked the branch `MergeInterrupted`
        // by then. The child wrote `added.txt` into the upper (COW), so the base
        // path is free to plant here without the child having followed it.
        std::os::unix::fs::symlink("/dev/null", workdir.join("added.txt")).unwrap();
        assert!(
            sb.commit().is_err(),
            "the obstructed merge must report its failure"
        );
        assert!(
            !sb.pending(),
            "a failed commit disposes the branch by preserving it"
        );
    }

    let preserved = sandlock_core::list_preserved(&storage);
    assert_eq!(
        preserved.len(),
        1,
        "a merge that could not run must leave exactly one branch for a sweep, got {:?}",
        preserved,
    );
    let branch = &preserved[0];
    assert_eq!(
        branch.reason,
        sandlock_core::PreserveReason::MergeInterrupted,
        "the reason must say the workdir may have been touched, not that the caller kept the branch",
    );
    assert_eq!(
        fs::read_to_string(branch.upper.join("added.txt")).unwrap(),
        "NEW\n",
        "the unpublished change must still be readable from the preserved upper",
    );

    let _ = fs::remove_dir_all(&storage);
    let _ = fs::remove_dir_all(&workdir);
}

/// With no `fs_storage`, branch storage goes to a STABLE, per-user base (not
/// per-process), so one `list_preserved` sweep of that base spans multiple pids'
/// preserved work — the property a recovery sweep across process lifetimes needs.
///
/// The base name carries the uid, never the pid; `$XDG_RUNTIME_DIR/sandlock-cow`
/// when unprivileged, else a secure `$TMPDIR/sandlock-cow-<uid>`.
#[tokio::test]
async fn test_default_storage_base_is_per_user_and_spans_pids() {
    let workdir = temp_dir("default-base-wd");
    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::create_dir_all(&workdir);

    {
        let mut sb = cow_sandbox(&workdir, BranchAction::Keep).build().unwrap();
        let result = sb
            .run(&["sh", "-c", "echo x > default-base-marker.txt"])
            .await
            .unwrap();
        assert!(
            result.success(),
            "the child must have written, exit={:?}, stderr={}",
            result.code(),
            result.stderr_str().unwrap_or(""),
        );
    }

    // Resolve the base the run actually used by finding our marker under either
    // candidate default base (XDG when unprivileged, else per-uid $TMPDIR).
    let uid = unsafe { libc::getuid() };
    let euid = unsafe { libc::geteuid() };
    let mut candidates: Vec<PathBuf> = Vec::new();
    if euid != 0 {
        if let Some(x) = std::env::var_os("XDG_RUNTIME_DIR") {
            if !x.is_empty() {
                candidates.push(PathBuf::from(x).join("sandlock-cow"));
            }
        }
    }
    candidates.push(std::env::temp_dir().join(format!("sandlock-cow-{uid}")));

    let (base, ours) = candidates
        .iter()
        .find_map(|b| {
            let hit: Vec<_> = sandlock_core::list_preserved(b)
                .into_iter()
                .filter(|p| p.upper.join("default-base-marker.txt").exists())
                .collect();
            if hit.is_empty() {
                None
            } else {
                Some((b.clone(), hit))
            }
        })
        .expect("the kept branch must be under a stable per-user default base");
    assert_eq!(
        ours.len(),
        1,
        "exactly one kept branch under the default base"
    );

    // The base name carries the uid, never the pid.
    assert!(
        !base
            .to_string_lossy()
            .contains(&format!("sandlock-cow-{}", std::process::id())),
        "the default base must not embed the pid: {}",
        base.display(),
    );

    // Hand-write a second preserved branch under the SAME base carrying a
    // DIFFERENT pid, as a dead sibling process would leave behind. One sweep must
    // find both — the per-user base crosses pids.
    let sibling = base.join("sibling-branch-for-test");
    let _ = fs::remove_dir_all(&sibling);
    fs::create_dir_all(sibling.join("upper")).unwrap();
    let other_pid = std::process::id().wrapping_add(1);
    fs::write(
        sibling.join("PRESERVED"),
        format!(
            "reason=commit-deferred\nworkdir=/some/wd\nupper={}\npid={other_pid}\n",
            sibling.join("upper").display()
        ),
    )
    .unwrap();

    let swept: Vec<u32> = sandlock_core::list_preserved(&base)
        .into_iter()
        .map(|p| p.pid)
        .collect();
    assert!(
        swept.contains(&std::process::id()),
        "our own pid's kept branch must be swept from the per-user base",
    );
    assert!(
        swept.contains(&other_pid),
        "a sibling pid's branch must be swept from the SAME base — the base spans pids",
    );

    let _ = fs::remove_dir_all(&ours[0].branch_dir);
    let _ = fs::remove_dir_all(&sibling);
    let _ = fs::remove_dir_all(&workdir);
}

/// `O_CREAT|O_EXCL` reports EEXIST for a file that exists only in the workdir
/// as well as for one this run created in the upper, and still creates a file
/// whose name neither layer holds.
///
/// The existence check has to span both layers: against the upper alone a
/// lock-file idiom would silently clobber a pre-existing workdir file, and
/// against the workdir alone it would clobber one the same run had just made.
#[tokio::test]
async fn test_o_excl_sees_both_the_workdir_and_the_upper() {
    let workdir = temp_dir("excl-layers");
    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::create_dir_all(&workdir);
    fs::write(workdir.join("lower.txt"), "LOWER").unwrap();

    let script = concat!(
        "import os, errno\n",
        "def e(*a):\n",
        "    try:\n",
        "        os.close(os.open(*a)); return 'CREATED'\n",
        "    except OSError as ex: return errno.errorcode.get(ex.errno, str(ex.errno))\n",
        "flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY\n",
        "open('upper.txt', 'w').write('UPPER')\n",
        "print('lower', e('lower.txt', flags))\n",
        "print('upper', e('upper.txt', flags))\n",
        "print('fresh', e('fresh.txt', flags))\n",
    );

    let mut sb = cow_sandbox(&workdir, BranchAction::Abort).build().unwrap();
    let result = sb.run(&["python3", "-c", script]).await.unwrap();
    assert!(
        result.success(),
        "the probe must have run, exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or(""),
    );
    let out = result.stdout_str().unwrap_or("").to_string();
    assert!(
        out.contains("lower EEXIST"),
        "O_EXCL must see the workdir file, stdout={:?}",
        out
    );
    assert!(
        out.contains("upper EEXIST"),
        "O_EXCL must see the file this run created, stdout={:?}",
        out
    );
    assert!(
        out.contains("fresh CREATED"),
        "O_EXCL must still create a name neither layer holds, stdout={:?}",
        out,
    );

    // Abort: the pre-existing file must be untouched by the probe.
    drop(sb);
    assert_eq!(
        fs::read_to_string(workdir.join("lower.txt")).unwrap(),
        "LOWER"
    );

    let _ = fs::remove_dir_all(&workdir);
}

/// `unlink` on a directory reaches the child as EISDIR and `rmdir` on a regular
/// file as ENOTDIR, whether the path exists only in the workdir or was created
/// by this run in the upper.
///
/// The COW layer answers both from the merged view rather than letting the
/// kernel decide, so each layer is a separate arm of the type check and each
/// needs its own case.
#[tokio::test]
async fn test_unlink_type_mismatches_reach_the_child_as_eisdir_and_enotdir() {
    let workdir = temp_dir("unlink-errno");
    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::create_dir_all(&workdir);
    fs::create_dir_all(workdir.join("lower_dir")).unwrap();
    fs::write(workdir.join("lower_file.txt"), "x").unwrap();

    let script = concat!(
        "import os, errno\n",
        "def e(fn, *a):\n",
        "    try:\n",
        "        fn(*a); return 'OK'\n",
        "    except OSError as ex: return errno.errorcode.get(ex.errno, str(ex.errno))\n",
        "os.mkdir('upper_dir')\n",
        "open('upper_file.txt', 'w').write('x')\n",
        "print('unlink_lower_dir', e(os.unlink, 'lower_dir'))\n",
        "print('rmdir_lower_file', e(os.rmdir, 'lower_file.txt'))\n",
        "print('unlink_upper_dir', e(os.unlink, 'upper_dir'))\n",
        "print('rmdir_upper_file', e(os.rmdir, 'upper_file.txt'))\n",
    );

    let mut sb = cow_sandbox(&workdir, BranchAction::Abort).build().unwrap();
    let result = sb.run(&["python3", "-c", script]).await.unwrap();
    assert!(
        result.success(),
        "the probe must have run, exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or(""),
    );
    let out = result.stdout_str().unwrap_or("").to_string();
    for expected in [
        "unlink_lower_dir EISDIR",
        "rmdir_lower_file ENOTDIR",
        "unlink_upper_dir EISDIR",
        "rmdir_upper_file ENOTDIR",
    ] {
        assert!(
            out.contains(expected),
            "expected {:?} in stdout={:?}",
            expected,
            out
        );
    }

    // Abort: nothing the probe touched may reach the workdir.
    drop(sb);
    assert!(
        workdir.join("lower_dir").is_dir(),
        "a refused unlink must not have deleted the directory"
    );
    assert!(
        !workdir.join("upper_dir").exists(),
        "an aborted run must not publish its directory"
    );

    let _ = fs::remove_dir_all(&workdir);
}

// ============================================================
// Deletion-model regressions (issues #159/#160/#161)
// ============================================================

/// A directory the child removed stays removed after commit, including its
/// contents (issue #159: whiteouts cover the subtree).
#[tokio::test]
async fn test_cow_child_rm_r_directory_stays_deleted() {
    let workdir = temp_dir("seccomp-rm-r");
    fs::create_dir_all(workdir.join("d")).unwrap();
    fs::write(workdir.join("d/secret.txt"), "SECRET").unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&workdir)
        .workdir(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    let cmd = format!("rm -r {}/d", workdir.display());
    let result = policy.clone().run(&["sh", "-c", &cmd]).await;
    match result {
        Ok(r) => {
            assert!(
                r.success(),
                "rm -r should succeed, stderr: {}",
                r.stderr_str().unwrap_or("")
            );
            assert!(!workdir.join("d").exists(), "d should be gone after commit");
            assert!(!workdir.join("d/secret.txt").exists());
        }
        Err(e) => eprintln!("Seccomp COW test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// Renaming a directory preserves its contents through the commit
/// (issue #160: the rename is staged with a recursive copy-up).
#[tokio::test]
async fn test_cow_child_mv_directory_preserves_contents() {
    let workdir = temp_dir("seccomp-mv-dir");
    fs::create_dir_all(workdir.join("d")).unwrap();
    fs::write(workdir.join("d/inner.txt"), "PRECIOUS").unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&workdir)
        .workdir(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    let cmd = format!("mv {}/d {}/d2", workdir.display(), workdir.display());
    let result = policy.clone().run(&["sh", "-c", &cmd]).await;
    match result {
        Ok(r) => {
            assert!(
                r.success(),
                "mv should succeed, stderr: {}",
                r.stderr_str().unwrap_or("")
            );
            assert!(!workdir.join("d").exists(), "d should be gone after commit");
            assert_eq!(
                fs::read_to_string(workdir.join("d2/inner.txt")).unwrap(),
                "PRECIOUS",
                "d2/inner.txt must survive the rename"
            );
        }
        Err(e) => eprintln!("Seccomp COW test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// rmdir on a non-empty directory fails inside the sandbox and the contents
/// survive the commit (issue #161: ENOTEMPTY from the merged view).
#[tokio::test]
async fn test_cow_child_rmdir_nonempty_fails() {
    let workdir = temp_dir("seccomp-rmdir-nonempty");
    fs::create_dir_all(workdir.join("d")).unwrap();
    fs::write(workdir.join("d/inner.txt"), "DATA").unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&workdir)
        .workdir(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    let cmd = format!("rmdir {}/d", workdir.display());
    let result = policy.clone().run(&["sh", "-c", &cmd]).await;
    match result {
        Ok(r) => {
            assert!(!r.success(), "rmdir of a non-empty directory must fail");
            assert!(
                workdir.join("d/inner.txt").exists(),
                "contents must survive the failed rmdir and the commit"
            );
        }
        Err(e) => eprintln!("Seccomp COW test skipped: {}", e),
    }

    let _ = fs::remove_dir_all(&workdir);
}

/// A hard link cannot be half staged. With one name inside the workdir and the
/// other below it there is nothing for the branch to copy up, and letting the
/// child's own linkat run instead puts the name in the pristine workdir (or
/// hands out an alias for the lower inode that outlives the abort). Both
/// directions have to be refused, and the proof is the link count: neither
/// original may gain a second name.
#[tokio::test]
async fn test_seccomp_cow_hardlink_cannot_cross_the_workdir_boundary() {
    use std::os::unix::fs::MetadataExt;

    let workdir = temp_dir("seccomp-link-inside");
    let outside = temp_dir("seccomp-link-outside");
    for d in [&workdir, &outside] {
        let _ = fs::remove_dir_all(d);
        fs::create_dir_all(d).unwrap();
    }
    fs::write(workdir.join("inside.txt"), "INSIDE").unwrap();
    fs::write(outside.join("outside.txt"), "OUTSIDE").unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&workdir)
        .fs_write(&outside)
        .workdir(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let pull_in = format!(
        "ln {}/outside.txt {}/pulled-in.txt",
        outside.display(),
        workdir.display()
    );
    let result = policy.clone().run(&["sh", "-c", &pull_in]).await;
    let pulled = match result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Seccomp COW test skipped: {}", e);
            let _ = fs::remove_dir_all(&workdir);
            let _ = fs::remove_dir_all(&outside);
            return;
        }
    };
    assert!(
        !pulled.success(),
        "a hard link into the workdir should be refused, exit={:?} stderr={}",
        pulled.code(),
        pulled.stderr_str().unwrap_or("")
    );

    let push_out = format!(
        "ln {}/inside.txt {}/pushed-out.txt",
        workdir.display(),
        outside.display()
    );
    let pushed = policy
        .clone()
        .run(&["sh", "-c", &push_out])
        .await
        .expect("second run should launch once the first did");
    assert!(
        !pushed.success(),
        "a hard link out of the workdir should be refused, exit={:?} stderr={}",
        pushed.code(),
        pushed.stderr_str().unwrap_or("")
    );

    assert_eq!(
        fs::metadata(outside.join("outside.txt")).unwrap().nlink(),
        1,
        "the file outside the workdir gained a second name inside it"
    );
    assert_eq!(
        fs::metadata(workdir.join("inside.txt")).unwrap().nlink(),
        1,
        "the file the branch was staging over gained a second name outside it"
    );
    assert!(
        !workdir.join("pulled-in.txt").exists(),
        "the aborted branch left a name in the workdir"
    );
    assert!(
        !outside.join("pushed-out.txt").exists(),
        "the aborted branch left a name outside the workdir"
    );

    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::remove_dir_all(&outside);
}

// ============================================================
// fchmodat2
// ============================================================

/// glibc issues fchmodat2(2) whenever fchmodat is called with flags, which is
/// what `mkfifo -m`, `chmod -h`, and python's `follow_symlinks=False` do.
/// Left to the kernel it resolves against the real workdir: a branch-created
/// entry got ENOENT and a lower file was changed for real.
#[tokio::test]
async fn test_seccomp_cow_fchmodat2_is_virtualized() {
    use std::os::unix::fs::PermissionsExt;
    let workdir = temp_dir("seccomp-fchmodat2");
    let lower = workdir.join("lower.txt");
    fs::write(&lower, "x").unwrap();
    fs::set_permissions(&lower, fs::Permissions::from_mode(0o644)).unwrap();
    let _ = fs::remove_file(workdir.join("link"));
    std::os::unix::fs::symlink("lower.txt", workdir.join("link")).unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let script = concat!(
        "import ctypes, os\n",
        "libc = ctypes.CDLL(None, use_errno=True)\n",
        "libc.syscall.restype = ctypes.c_long\n",
        "def chmod2(path, mode, flags):\n",
        "    r = libc.syscall(452, -100, path.encode(), mode, flags)\n",
        "    return r if r == 0 else -ctypes.get_errno()\n",
        "mode = lambda p: oct(os.stat(p).st_mode & 0o777)\n",
        "os.mkfifo('made')\n",
        "print('made', chmod2('made', 0o640, 0x100), mode('made'))\n",
        "print('lower', chmod2('lower.txt', 0o600, 0), mode('lower.txt'))\n",
        "print('link', chmod2('link', 0o400, 0x100), mode('lower.txt'))\n",
    );
    let result = policy
        .clone()
        .run(&["python3", "-c", script])
        .await
        .unwrap();
    let stdout = result.stdout_str().unwrap_or("");
    assert!(
        result.success(),
        "exit={:?} stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    assert!(
        stdout.contains("made 0 0o640"),
        "branch-created FIFO: {stdout}"
    );
    assert!(
        stdout.contains("lower 0 0o600"),
        "lower file in the merged view: {stdout}"
    );
    // The kernel's own answer for AT_SYMLINK_NOFOLLOW on a symlink, and the
    // target must be left alone.
    assert!(
        stdout.contains("link -95 0o600"),
        "symlink with AT_SYMLINK_NOFOLLOW: {stdout}"
    );

    let real = fs::metadata(&lower).unwrap().permissions().mode() & 0o777;
    assert_eq!(real, 0o644, "the abort must leave the real file untouched");
    assert!(!workdir.join("made").exists());
    let _ = fs::remove_dir_all(&workdir);
}

/// A read is intercepted only for a path the branch actually owns; anything
/// else must reach the kernel, not the supervisor. /proc/self and a pipe
/// made in the child (not inherited, so the supervisor has no fd of the
/// same number pointing at it) make the unowned case observable, since
/// intercepted they'd answer for the supervisor instead of the caller.
#[tokio::test]
async fn test_seccomp_cow_read_intercept_follows_ownership() {
    let staged = std::env::temp_dir().join(format!("sandlock-proc-self-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staged);

    let script = format!(
        concat!(
            "import os, sys\n",
            "os.mkdir('{staged}')\n", // staged in upper, this one must be intercepted
            "dfd = os.open('/etc', os.O_RDONLY | os.O_DIRECTORY)\n",
            "exe = os.readlink('/proc/self/exe', dir_fd=dfd)\n",
            "r, w = os.pipe()\n",
            "own_pipe = os.stat('/proc/self/fd/%d' % r).st_ino == os.fstat(r).st_ino\n",
            "staged_ok = os.path.isdir('{staged}')\n",
            "sys.stdout.write(exe + '\\n' + str(own_pipe) + '\\n' + str(staged_ok))\n",
        ),
        staged = staged.display()
    );

    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write("/tmp")
        .workdir("/")
        .cwd("/tmp")
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let result = policy.run(&["python3", "-c", &script]).await.unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );

    let out = result.stdout_str().unwrap_or("").to_string();
    let mut lines = out.lines();
    let exe = lines.next().unwrap_or("");
    let own_pipe = lines.next().unwrap_or("");
    let staged_ok = lines.next().unwrap_or("");
    assert!(
        exe.contains("python"),
        "not intercepted: /proc/self/exe must name the child's interpreter, not the supervisor: {exe}"
    );
    assert_eq!(
        own_pipe, "True",
        "not intercepted: /proc/self/fd/N must resolve to the child's own fd, not the supervisor's"
    );
    assert_eq!(
        staged_ok, "True",
        "intercepted: the staged directory is owned by the branch and must still be visible"
    );

    let _ = fs::remove_dir_all(&staged);
}

/// readlink(path, buf, size) and readlinkat(dirfd, path, buf, size) do not
/// share an argument layout. Read as readlinkat, a legacy readlink has its
/// output buffer taken as the path, so the branch never recognises the call
/// and a symlink created during the run cannot be read back.
#[tokio::test]
async fn test_seccomp_cow_legacy_readlink_reads_its_own_arguments() {
    let workdir = temp_dir("seccomp-cow-legacy-readlink");

    let script = concat!(
        "import os, sys\n",
        "os.symlink('target', 'lnk')\n", // exists only in the upper layer
        "try:\n",
        "    sys.stdout.write(os.readlink('lnk'))\n",
        "except OSError as e:\n",
        "    sys.stdout.write('errno=%d' % e.errno)\n",
    );

    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let result = policy.run(&["python3", "-c", script]).await.unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    assert_eq!(
        result.stdout_str().unwrap_or("").trim(),
        "target",
        "a symlink created during the run must read back through legacy readlink"
    );

    let _ = fs::remove_dir_all(&workdir);
}

/// readlink(2) of an existing non-symlink under the workdir must fail with
/// EINVAL once the branch has staged changes — not ENOENT, which every
/// component walk treats as "this path does not exist" (the COW-side
/// sibling of issue #279's procfs bug, which #280 fixed). A whiteout and a
/// path no layer holds keep ENOENT.
#[tokio::test]
async fn test_seccomp_cow_readlink_returns_einval_for_non_symlinks() {
    let workdir = temp_dir("seccomp-cow-readlink-einval");
    // A lower-only directory the sandbox never stages: its EINVAL comes from
    // the kernel fall-through, unlike the staged entries.
    fs::create_dir(workdir.join("lower-dir")).unwrap();
    // A lower file the sandbox deletes: the whiteout must outlive the fix.
    fs::write(workdir.join("gone.txt"), "SECRET").unwrap();

    let script = concat!(
        "import os, sys\n",
        "def errno_of(p):\n",
        "    try:\n",
        "        os.readlink(p)\n",
        "        return 'success'\n",
        "    except OSError as e:\n",
        "        return e.errno\n",
        "open('staged.txt', 'w').close()\n", // first staged write: intercepts activate
        "os.mkdir('staged-dir')\n",
        "os.symlink('target', 'lnk')\n",
        "os.unlink('gone.txt')\n",
        "print('root=%d' % errno_of('.'))\n",
        "print('file=%d' % errno_of('staged.txt'))\n",
        "print('dir=%d' % errno_of('staged-dir'))\n",
        "print('lower=%d' % errno_of('lower-dir'))\n",
        "print('link=%s' % os.readlink('lnk'))\n",
        "print('deleted=%d' % errno_of('gone.txt'))\n",
        "print('gone=%d' % errno_of('never-existed'))\n",
    );

    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let result = policy.run(&["python3", "-c", script]).await.unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    let out = result.stdout_str().unwrap_or("");
    let einval = "22";
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        vec![
            format!("root={}", einval),
            format!("file={}", einval),
            format!("dir={}", einval),
            format!("lower={}", einval),
            "link=target".to_owned(),
            "deleted=2".to_owned(), // ENOENT: the whiteout must survive the fix
            "gone=2".to_owned(),    // never existed in any layer
        ],
        "readlink errno fidelity after staged writes"
    );

    let _ = fs::remove_dir_all(&workdir);
}

/// An O_PATH open of an entry that lives only in the upper layer must be
/// served. ADDFD refuses an O_PATH source descriptor, so the supervisor hands
/// over a read-only handle to the same entry instead, which grants nothing a
/// plain O_RDONLY would not under COW.
///
/// Callers do not reliably pass O_DIRECTORY even when opening a directory, so
/// the decision is made on what the entry is, not on the flags.
#[tokio::test]
async fn test_seccomp_cow_o_path_open_of_created_entries() {
    let workdir = temp_dir("seccomp-cow-o-path-kinds");

    let script = format!(
        concat!(
            "import os, sys, fcntl\n",
            "os.mkdir('{wd}/d')\n",
            "open('{wd}/f', 'w').write('x')\n",
            "open('{wd}/noperm', 'w').write('x')\n",
            "os.chmod('{wd}/noperm', 0)\n",
            "def probe_dir(p):\n",
            "    try:\n",
            "        fd = os.open(p, os.O_PATH)\n",
            "        os.close(fd)\n",
            "        return 'ok'\n",
            "    except OSError as e:\n",
            "        return 'errno=%d' % e.errno\n",
            "def probe_file(p):\n",
            "    try:\n",
            "        fd = os.open(p, os.O_PATH)\n",
            "    except OSError as e:\n",
            "        return 'errno=%d' % e.errno\n",
            "    try:\n",
            "        rdonly = (fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE) == os.O_RDONLY\n",
            "        return 'ok rdonly=%s data=%s' % (rdonly, os.read(fd, 1) == b'x')\n",
            "    finally:\n",
            "        os.close(fd)\n",
            // no O_DIRECTORY on the directory: that is what callers actually do
            "sys.stdout.write('dir=%s|file=%s|noperm=%s' % (\n",
            "    probe_dir('{wd}/d'), probe_file('{wd}/f'), probe_file('{wd}/noperm')))\n",
        ),
        wd = workdir.display()
    );

    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();
    let result = policy.run(&["python3", "-c", &script]).await.unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );

    let got = result.stdout_str().unwrap_or("").trim().to_string();
    let file_ok = "file=ok rdonly=True data=True";
    let noperm = if unsafe { libc::geteuid() } == 0 {
        // A root supervisor's reopen bypasses the permission bit too.
        "noperm=ok rdonly=True data=True".to_string()
    } else {
        format!("noperm=errno={}", libc::EOPNOTSUPP)
    };
    assert_eq!(
        got,
        format!("dir=ok|{file_ok}|{noperm}"),
        "O_PATH of an upper-layer entry: served with a real O_RDONLY fd, \
         not a bare O_PATH one"
    );

    let _ = fs::remove_dir_all(&workdir);
}

/// A dirfd with junk in its upper 32 bits must resolve like the kernel does.
///
/// The kernel reads openat's dirfd as an `int`, so 0x1_0000_0000 | fd means
/// fd. COW resolved it through `/proc/<pid>/fd/<untruncated>`, which does not
/// exist, so it fell back to the bare relative path and the write went to the
/// real directory, surviving an abort.
#[tokio::test]
async fn test_seccomp_cow_openat_dirfd_high_bits() {
    let workdir = temp_dir("seccomp-dirfd-hi");
    fs::create_dir_all(workdir.join("sub")).unwrap();
    let out_file =
        std::env::temp_dir().join(format!("sandlock-test-dirfd-hi-{}", std::process::id()));

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let script = format!(concat!(
        "import ctypes, os, platform\n",
        "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n",
        "libc.syscall.restype = ctypes.c_long\n",
        "nr = 257 if platform.machine() == 'x86_64' else 56\n",
        "dfd = os.open('{wd}/sub', os.O_RDONLY | os.O_DIRECTORY)\n",
        "O_WRONLY = 1; O_CREAT = 64\n",
        "res = []\n",
        "for name, d in (('plain', dfd), ('hi', dfd | (1 << 32))):\n",
        "    fd = libc.syscall(nr, ctypes.c_long(d), ('%s.txt' % name).encode(), O_WRONLY | O_CREAT, 0o644)\n",
        "    res.append('%s=%s' % (name, 'ok' if fd >= 0 else 'errno%d' % ctypes.get_errno()))\n",
        "open('{out}', 'w').write(' '.join(res))\n",
    ), wd = workdir.display(), out = out_file.display());

    let result = policy
        .clone()
        .run(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    let content = fs::read_to_string(&out_file).unwrap_or_default();
    // Both opens must succeed, or the checks below pass for a failed open.
    assert_eq!(content, "plain=ok hi=ok");
    assert!(
        !workdir.join("sub/plain.txt").exists(),
        "control: plain dirfd should be COWed"
    );
    assert!(
        !workdir.join("sub/hi.txt").exists(),
        "openat with high bits set in dirfd escaped COW and survived abort ({content})"
    );

    let _ = fs::remove_dir_all(&workdir);
    let _ = fs::remove_file(&out_file);
}

/// Once the branch has staged changes, a lookup through a staged entry must
/// end the way the merged view says: with the kernel's errno for an entry it
/// cannot walk, or at the entry a staged link leads to, and truncate(2) must
/// act on what the merged view holds. Left to the kernel, every one of these
/// resolved the pristine workdir, where the staged entries are missing, and
/// came back ENOENT (issue #376).
#[tokio::test]
async fn test_seccomp_cow_staged_entries_keep_the_kernel_errnos() {
    let workdir = temp_dir("seccomp-cow-staged-errnos");
    fs::write(workdir.join("nested.txt"), "nested").unwrap();
    fs::write(workdir.join("lower.txt"), "original").unwrap();
    std::os::unix::fs::symlink("lower.txt", workdir.join("lower-link")).unwrap();
    fs::create_dir(workdir.join("lowerdir")).unwrap();
    fs::write(workdir.join("lowerdir/file.txt"), "lowerfile").unwrap();
    std::os::unix::fs::symlink(workdir.join("lowerdir"), workdir.join("abs-lower")).unwrap();

    let script = concat!(
        "import ctypes, os\n",
        "libc = ctypes.CDLL(None, use_errno=True)\n",
        "def errno_of(f, *a):\n",
        "    try:\n",
        "        f(*a)\n",
        "        return 'ok'\n",
        "    except OSError as e:\n",
        "        return e.errno\n",
        "def c_errno(rc):\n",
        "    return 'ok' if rc == 0 else ctypes.get_errno()\n",
        "def access(p):\n",
        "    return c_errno(libc.access(p.encode(), os.R_OK))\n",
        "def statx(p):\n",
        "    buf = ctypes.create_string_buffer(256)\n",
        "    return c_errno(libc.statx(-100, p.encode(), 0, 0xfff, buf))\n",
        "with open('staged.txt', 'w') as f:\n", // first staged write: intercepts activate
        "    f.write('data')\n",
        "os.mkdir('staged-dir')\n",
        "with open('staged-dir/in.txt', 'w') as f:\n",
        "    f.write('in')\n",
        "with open('lowerdir/new.txt', 'w') as f:\n",
        "    f.write('new')\n",
        "os.symlink('staged.txt', 'staged-link')\n",
        "os.symlink('nested.txt', 'lower-target-link')\n",
        "os.symlink('staged-dir', 'dir-link')\n",
        "os.symlink('lowerdir', 'lower-dir-link')\n",
        "os.symlink('loop2', 'loop1')\n",
        "os.symlink('loop1', 'loop2')\n",
        "for p in ('staged.txt/x', 'staged-link/x', 'lower-target-link/x', 'loop1/x'):\n",
        "    print(p, 'stat', errno_of(os.stat, p))\n",
        "    print(p, 'lstat', errno_of(os.lstat, p))\n",
        "    print(p, 'statx', statx(p))\n",
        "    print(p, 'access', access(p))\n",
        "    print(p, 'open', errno_of(open, p))\n",
        "    print(p, 'readlink', errno_of(os.readlink, p))\n",
        "    print(p, 'truncate', errno_of(os.truncate, p, 0))\n",
        "for p in ('dir-link/in.txt', 'lower-dir-link/file.txt', 'abs-lower/new.txt'):\n",
        "    print(p, errno_of(os.stat, p), statx(p), access(p), open(p).read())\n",
        "print('truncate dir-link/in.txt', errno_of(os.truncate, 'dir-link/in.txt', 1), open('staged-dir/in.txt').read())\n",
        "print('truncate staged-dir', errno_of(os.truncate, 'staged-dir', 0))\n",
        "print('truncate loop1', errno_of(os.truncate, 'loop1', 0))\n",
        "print('truncate lower.txt/x', errno_of(os.truncate, 'lower.txt/x', 0))\n",
        "print('truncate staged-link', errno_of(os.truncate, 'staged-link', 2), open('staged.txt').read())\n",
        "print('truncate lower-target-link', errno_of(os.truncate, 'lower-target-link', 3), open('nested.txt').read())\n",
        "print('truncate lower-link', errno_of(os.truncate, 'lower-link', 4), open('lower.txt').read())\n",
    );

    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let result = policy.run(&["python3", "-c", script]).await.unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    let (enotdir, eloop, eisdir) = (libc::ENOTDIR, libc::ELOOP, libc::EISDIR);
    let mut expected = Vec::new();
    for (path, errno) in [
        ("staged.txt/x", enotdir),
        ("staged-link/x", enotdir),
        ("lower-target-link/x", enotdir),
        ("loop1/x", eloop),
    ] {
        for op in [
            "stat", "lstat", "statx", "access", "open", "readlink", "truncate",
        ] {
            expected.push(format!("{path} {op} {errno}"));
        }
    }
    expected.push("dir-link/in.txt ok ok ok in".to_owned());
    expected.push("lower-dir-link/file.txt ok ok ok lowerfile".to_owned());
    expected.push("abs-lower/new.txt ok ok ok new".to_owned());
    expected.push("truncate dir-link/in.txt ok i".to_owned());
    expected.push(format!("truncate staged-dir {eisdir}"));
    expected.push(format!("truncate loop1 {eloop}"));
    expected.push(format!("truncate lower.txt/x {enotdir}"));
    expected.push("truncate staged-link ok da".to_owned());
    expected.push("truncate lower-target-link ok nes".to_owned());
    expected.push("truncate lower-link ok orig".to_owned());
    assert_eq!(
        result
            .stdout_str()
            .unwrap_or("")
            .lines()
            .collect::<Vec<_>>(),
        expected,
        "errnos and truncate results after staged writes"
    );

    // Aborted: the truncates through links never reached the workdir.
    assert_eq!(
        fs::read_to_string(workdir.join("nested.txt")).unwrap(),
        "nested"
    );
    assert_eq!(
        fs::read_to_string(workdir.join("lower.txt")).unwrap(),
        "original"
    );
    assert!(!workdir.join("staged.txt").exists());
    assert!(!workdir.join("lowerdir/new.txt").exists());

    let _ = fs::remove_dir_all(&workdir);
}

/// A link the sandbox made exists only in the upper layer, so the host-side
/// deny check, which canonicalizes on the host, cannot follow it to the file
/// it names. Every syscall the deny list gates must still refuse a denied
/// file reached that way, through a staged link, a staged link in a lower
/// directory, and a relative name from a staged working directory, while a
/// link to an allowed file keeps working.
#[tokio::test]
async fn test_seccomp_cow_staged_links_respect_fs_deny() {
    use std::os::unix::fs::PermissionsExt;
    let workdir = temp_dir("seccomp-cow-staged-deny");
    fs::write(workdir.join("secret"), "#!/bin/sh\necho leaked\n").unwrap();
    fs::set_permissions(workdir.join("secret"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(workdir.join("public"), "#!/bin/sh\necho public\n").unwrap();
    fs::set_permissions(workdir.join("public"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir(workdir.join("d")).unwrap();

    let script = concat!(
        "import os, subprocess\n",
        "def errno_of(f, *a):\n",
        "    try:\n",
        "        r = f(*a)\n",
        "        return 'ok' if r is None else r\n",
        "    except OSError as e:\n",
        "        return e.errno\n",
        "    except Exception as e:\n",
        "        return type(e).__name__\n",
        "def read(p):\n",
        "    with open(p) as f:\n",
        "        return f.read().split()[-1]\n",
        "def run(p):\n",
        "    return subprocess.run([p], capture_output=True, text=True).stdout.strip()\n",
        "with open('staged.txt', 'w') as f:\n", // first staged write: intercepts activate
        "    f.write('data')\n",
        "os.symlink('secret', 'l')\n",
        "os.symlink('public', 'p')\n",
        "os.symlink('../secret', 'd/l')\n",
        "for p in ('l', 'd/l'):\n",
        "    print(p, 'open', errno_of(read, p))\n",
        "    print(p, 'exec', errno_of(run, './' + p))\n",
        "    print(p, 'truncate', errno_of(os.truncate, p, 0))\n",
        "print('p', errno_of(read, 'p'), errno_of(run, './p'))\n",
        // Only the upper holds it, so the cwd is the branch's. The name is
        // long enough for the chdir redirect to rewrite it in place.
        "os.mkdir('staged-working-directory')\n",
        "os.chdir('staged-working-directory')\n",
        "print('cwd ../l', errno_of(read, '../l'), errno_of(os.truncate, '../l', 0))\n",
    );

    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write(&workdir)
        .fs_write("/tmp")
        .fs_deny(workdir.join("secret"))
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    let result = policy.run(&["python3", "-c", script]).await.unwrap();
    assert!(
        result.success(),
        "exit={:?}, stderr={}",
        result.code(),
        result.stderr_str().unwrap_or("")
    );
    let eacces = libc::EACCES;
    let mut expected = Vec::new();
    for p in ["l", "d/l"] {
        for op in ["open", "exec", "truncate"] {
            expected.push(format!("{p} {op} {eacces}"));
        }
    }
    expected.push("p public public".to_owned());
    expected.push(format!("cwd ../l {eacces} {eacces}"));
    assert_eq!(
        result
            .stdout_str()
            .unwrap_or("")
            .lines()
            .collect::<Vec<_>>(),
        expected,
        "a denied file reached through staged links"
    );
    // Committed: no truncate through a link reached the denied file.
    assert_eq!(
        fs::read_to_string(workdir.join("secret")).unwrap(),
        "#!/bin/sh\necho leaked\n"
    );
    let _ = fs::remove_dir_all(&workdir);
}

/// The supervisor creates files for the program, but the mode and the umask
/// are the program's own, in the branch and after the commit.
#[tokio::test]
async fn test_cow_create_uses_the_callers_mode_and_umask() {
    use std::os::unix::fs::PermissionsExt;
    let workdir = temp_dir("create-mode");
    fs::write(workdir.join("old"), "x").unwrap();
    fs::set_permissions(workdir.join("old"), fs::Permissions::from_mode(0o640)).unwrap();
    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();
    let script = r#"
import os
def make(tag, umask, mode):
    os.umask(umask)
    os.close(os.open('file-' + tag, os.O_WRONLY | os.O_CREAT, mode))
    os.mkdir('dir-' + tag, mode)
    os.mkfifo('fifo-' + tag, mode)
make('private', 0o077, 0o777)
make('open', 0, 0o777)
os.mkdir('dir-readonly', 0o555)
os.close(os.open('old', os.O_WRONLY | os.O_CREAT, 0o777))
for name in sorted(os.listdir('.')):
    print(name, oct(os.stat(name).st_mode & 0o777))
"#;
    let result = policy.run(&["python3", "-c", script]).await.unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));

    let want = [
        ("dir-open", 0o777),
        ("dir-private", 0o700),
        ("dir-readonly", 0o555),
        ("fifo-open", 0o777),
        ("fifo-private", 0o700),
        ("file-open", 0o777),
        ("file-private", 0o700),
        ("old", 0o640),
    ];
    let seen: Vec<&str> = result.stdout_str().unwrap_or("").lines().collect();
    assert_eq!(seen, want.map(|(name, mode)| format!("{name} 0o{mode:o}")));
    for (name, mode) in want {
        let committed = fs::metadata(workdir.join(name)).unwrap();
        assert_eq!(committed.permissions().mode() & 0o777, mode, "{name}");
    }
    let _ = fs::remove_dir_all(&workdir);
}

/// Scripts use mkdir as a lock, so it has to fail when the name is taken in
/// either layer, and leave what is there alone.
#[tokio::test]
async fn test_cow_mkdir_refuses_an_existing_name() {
    let workdir = temp_dir("mkdir-exists");
    fs::create_dir(workdir.join("lower")).unwrap();
    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();
    let script =
        "mkdir new && ! mkdir new && ! mkdir lower && mkdir -p lower/a/b && test -d lower/a/b";
    let result = policy.run(&["sh", "-c", script]).await.unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
    let _ = fs::remove_dir_all(&workdir);
}

#[tokio::test]
async fn test_seccomp_cow_denied_ancestor_symlink_dotdot_and_proc_self_cwd() {
    let raw_workdir = temp_dir("denied-anc-cow");
    let workdir = std::fs::canonicalize(&raw_workdir).unwrap();
    let parent = workdir.join("parent");
    let secretdir = parent.join("secretdir");
    let secret = secretdir.join("s.txt");
    let xdir = workdir.join("x");
    let ddir = workdir.join("d");
    fs::create_dir_all(&secretdir).unwrap();
    fs::create_dir_all(&xdir).unwrap();
    fs::create_dir_all(&ddir).unwrap();
    fs::write(&secret, "TOP_SECRET").unwrap();
    std::os::unix::fs::symlink(&xdir, ddir.join("lower_l")).unwrap();

    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .fs_deny(&secretdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    // 1. Direct ancestor rename blocked.
    let r1 = policy
        .clone()
        .run(&["sh", "-c", "mv parent moved1 2>/dev/null"])
        .await
        .unwrap();
    assert!(!r1.success(), "COW ancestor rename must be blocked");

    // 2. Lower symlink + `..` traversal blocked.
    let r2 = policy
        .clone()
        .run(&["sh", "-c", "mv d/lower_l/../parent moved2 2>/dev/null"])
        .await
        .unwrap();
    assert!(!r2.success(), "COW d/lower_l/../parent must be blocked");

    // 3. `/proc/self/cwd/parent` blocked.
    let r3 = policy
        .clone()
        .run(&["sh", "-c", "mv /proc/self/cwd/parent moved3 2>/dev/null"])
        .await
        .unwrap();
    assert!(!r3.success(), "COW /proc/self/cwd/parent must be blocked");

    // 4. Upper-only directory + upper symlink + `..` climbing into `parent` blocked.
    let r4 = policy
        .run(&[
            "sh",
            "-c",
            "mkdir -p d_upper/sub && ln -s sub d_upper/u_link && mv d_upper/u_link/../../parent moved4 2>/dev/null",
        ])
        .await
        .unwrap();
    assert!(
        !r4.success(),
        "COW upper-only symlink + dotdot ancestor rename must be blocked"
    );

    assert!(parent.exists());
    assert!(!workdir.join("moved1").exists());
    assert!(!workdir.join("moved2").exists());
    assert!(!workdir.join("moved3").exists());
    assert!(!workdir.join("moved4").exists());
    assert_eq!(fs::read_to_string(&secret).unwrap(), "TOP_SECRET");
    let _ = fs::remove_dir_all(&workdir);
}

#[tokio::test]
async fn test_seccomp_cow_symlink_to_ancestor_allowed_and_exchange_blocked() {
    let raw_workdir = temp_dir("denied-sym-exch-cow");
    let workdir = std::fs::canonicalize(&raw_workdir).unwrap();
    let parent = workdir.join("parent");
    let secretdir = parent.join("secretdir");
    let secret = secretdir.join("s.txt");
    let ddir = workdir.join("d");
    let sib_a = workdir.join("sib_a");
    let sib_b = workdir.join("sib_b");
    fs::create_dir_all(&secretdir).unwrap();
    fs::create_dir_all(&ddir).unwrap();
    fs::create_dir_all(&sib_a).unwrap();
    fs::create_dir_all(&sib_b).unwrap();
    fs::write(&secret, "TOP_SECRET").unwrap();
    fs::write(sib_a.join("tag.txt"), "from_a").unwrap();
    fs::write(sib_b.join("tag.txt"), "from_b").unwrap();
    std::os::unix::fs::symlink(&parent, ddir.join("link_to_parent")).unwrap();

    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .fs_deny(&secretdir)
        .on_exit(BranchAction::Commit)
        .build()
        .unwrap();

    // 1. Symlink pointing to ancestor directory moves cleanly without chasing target.
    let r_sym = policy
        .clone()
        .run(&["sh", "-c", "mv d/link_to_parent d/link_moved"])
        .await
        .unwrap();
    assert!(
        r_sym.success(),
        "COW renaming symlink to ancestor must be allowed: {}",
        r_sym.stderr_str().unwrap_or("")
    );

    // 2. RENAME_EXCHANGE on ancestor fails in both directions.
    let nr = libc::SYS_renameat2;
    let r_fwd = policy
        .clone()
        .run(&[
            "python3",
            "-c",
            &format!(
                "import ctypes, sys; libc = ctypes.CDLL(None, use_errno=True);                  rc = libc.syscall({nr}, -100, b'parent', -100, b'sib_a', 2);                  sys.exit(0 if rc == 0 else 1)"
            ),
        ])
        .await
        .unwrap();
    assert!(
        !r_fwd.success(),
        "COW RENAME_EXCHANGE(ancestor, sibling) must fail"
    );

    let r_rev = policy
        .clone()
        .run(&[
            "python3",
            "-c",
            &format!(
                "import ctypes, sys; libc = ctypes.CDLL(None, use_errno=True);                  rc = libc.syscall({nr}, -100, b'sib_a', -100, b'parent', 2);                  sys.exit(0 if rc == 0 else 1)"
            ),
        ])
        .await
        .unwrap();
    assert!(
        !r_rev.success(),
        "COW RENAME_EXCHANGE(sibling, ancestor) must fail"
    );

    // 3. RENAME_EXCHANGE on siblings swaps contents and commits cleanly.
    let r_sib = policy
        .run(&[
            "python3",
            "-c",
            &format!(
                "import ctypes, sys; libc = ctypes.CDLL(None, use_errno=True);                  rc = libc.syscall({nr}, -100, b'sib_a', -100, b'sib_b', 2);                  sys.exit(0 if rc == 0 else 1)"
            ),
        ])
        .await
        .unwrap();
    assert!(
        r_sib.success(),
        "COW RENAME_EXCHANGE(sib_a, sib_b) should succeed: {}",
        r_sib.stderr_str().unwrap_or("")
    );

    assert!(!ddir.join("link_to_parent").exists());
    assert!(ddir
        .join("link_moved")
        .symlink_metadata()
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read_to_string(sib_a.join("tag.txt")).unwrap(), "from_b");
    assert_eq!(fs::read_to_string(sib_b.join("tag.txt")).unwrap(), "from_a");
    assert_eq!(fs::read_to_string(&secret).unwrap(), "TOP_SECRET");
    let _ = fs::remove_dir_all(&workdir);
}

#[tokio::test]
async fn test_cow_rename_without_write_grant() {
    let raw_workdir = temp_dir("cow-rename-no-write-grant");
    let workdir = std::fs::canonicalize(&raw_workdir).unwrap();
    let src = workdir.join("src.txt");
    let dst = workdir.join("dst.txt");
    let parent = workdir.join("parent");
    let secretdir = parent.join("secretdir");
    let secret = secretdir.join("s.txt");
    fs::create_dir_all(&secretdir).unwrap();
    fs::write(&src, "HELLO_COW").unwrap();
    fs::write(&secret, "TOP_SECRET").unwrap();

    // No fs_write() grant at all: chroot_readable is non-empty, yet in-branch
    // COW renames must still work while fs_deny paths remain blocked.
    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read(&workdir)
        .workdir(&workdir)
        .cwd(&workdir)
        .fs_deny(&secretdir)
        .on_exit(BranchAction::Abort)
        .build()
        .unwrap();

    let r_ok = policy
        .clone()
        .run(&[
            "sh",
            "-c",
            "mv src.txt dst.txt && cat dst.txt && test ! -e src.txt",
        ])
        .await
        .unwrap();
    assert!(
        r_ok.success(),
        "COW rename without fs_write grant must succeed: stderr={}",
        r_ok.stderr_str().unwrap_or("")
    );
    assert_eq!(r_ok.stdout_str().unwrap_or("").trim(), "HELLO_COW");
    assert!(src.exists(), "host src must stay intact under COW");
    assert!(!dst.exists(), "host dst must not be created under Abort");

    let r_deny = policy
        .run(&[
            "sh",
            "-c",
            "mv parent/secretdir/s.txt leaked.txt 2>/dev/null",
        ])
        .await
        .unwrap();
    assert!(
        !r_deny.success(),
        "COW rename of denied file without fs_write grant must still fail"
    );
    assert_eq!(fs::read_to_string(&secret).unwrap(), "TOP_SECRET");
    assert!(!workdir.join("leaked.txt").exists());
    let _ = fs::remove_dir_all(&workdir);
}
