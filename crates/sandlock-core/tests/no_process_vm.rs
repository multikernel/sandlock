//! The chroot, checkpoint and restore suites again, on a supervisor that has
//! no `process_vm_readv`/`process_vm_writev` and so reaches child memory
//! through `/proc/<pid>/mem`.

use sandlock_core::Sandbox;

#[path = "integration/test_chroot.rs"]
mod test_chroot;

#[cfg(feature = "checkpoint")]
#[path = "integration/test_checkpoint.rs"]
mod test_checkpoint;

#[cfg(feature = "checkpoint")]
#[path = "integration/test_restore.rs"]
mod test_restore;

const LOAD_SYSCALL_NR: u16 = 0x20;
const JUMP_IF_EQUAL: u16 = 0x15;
const RETURN: u16 = 0x06;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

// The supervisor caches its probe of process_vm_readv, and a seccomp filter
// covers only threads created after it, so the filter has to be in place
// before the test harness starts.
#[used]
#[link_section = ".init_array"]
static DENY_PROCESS_VM: unsafe extern "C" fn() = deny_process_vm;

unsafe extern "C" fn deny_process_vm() {
    let insn = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let mut filter = [
        insn(LOAD_SYSCALL_NR, 0, 0, 0),
        insn(JUMP_IF_EQUAL, 1, 0, libc::SYS_process_vm_readv as u32),
        insn(JUMP_IF_EQUAL, 0, 1, libc::SYS_process_vm_writev as u32),
        insn(RETURN, 0, 0, SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
        insn(RETURN, 0, 0, SECCOMP_RET_ALLOW),
    ];
    let prog = libc::sock_fprog {
        len: filter.len() as libc::c_ushort,
        filter: filter.as_mut_ptr(),
    };
    libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    libc::prctl(
        libc::PR_SET_SECCOMP,
        libc::SECCOMP_MODE_FILTER,
        &prog as *const libc::sock_fprog,
    );
}

/// Without this the rest of the file would pass on the ordinary path.
#[test]
fn process_vm_readv_is_enosys_here() {
    let value = 0u8;
    let mut out = 0u8;
    let local = libc::iovec {
        iov_base: &mut out as *mut u8 as *mut libc::c_void,
        iov_len: 1,
    };
    let remote = libc::iovec {
        iov_base: &value as *const u8 as *mut libc::c_void,
        iov_len: 1,
    };
    let n = unsafe { libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0) };
    assert_eq!(n, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ENOSYS)
    );
}

fn host_sandbox() -> Sandbox {
    Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/bin")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/etc")
        .build()
        .unwrap()
}

#[tokio::test]
async fn dynamically_linked_command_starts() {
    let result = host_sandbox().run(&["true"]).await.unwrap();
    assert!(
        result.success(),
        "stderr: {}",
        result.stderr_str().unwrap_or("")
    );
}

#[tokio::test]
async fn paths_are_read_and_stat_results_written() {
    let result = host_sandbox()
        .run(&["ls", "-l", "/etc/passwd"])
        .await
        .unwrap();
    assert!(
        result.success(),
        "stderr: {}",
        result.stderr_str().unwrap_or("")
    );
    assert!(result.stdout_str().unwrap_or("").contains("/etc/passwd"));

    let result = host_sandbox().run(&["cat", "/etc/passwd"]).await.unwrap();
    assert!(
        result.success(),
        "stderr: {}",
        result.stderr_str().unwrap_or("")
    );
    assert!(result.stdout_str().unwrap_or("").contains("root"));
}
