use super::*;
use crate::policy_fn::{PolicyFn, Verdict};
use crate::seccomp::syscall::syscall_name_to_nr;

fn features(policy: &Sandbox, sandbox_name: Option<&str>) -> SandboxFeatures {
    SandboxFeatures::from_sandbox(policy, sandbox_name, &[])
}

fn notified(policy: &Sandbox, sandbox_name: Option<&str>) -> Vec<u32> {
    FilterSpec::supervised(policy, &features(policy, sandbox_name), &[]).notify
}

#[test]
fn handler_syscalls_are_notified_once() {
    let policy = Sandbox::builder().build().unwrap();
    let extra = [libc::SYS_getpid as u32, libc::SYS_clone as u32];
    let spec = FilterSpec::supervised(&policy, &features(&policy, None), &extra);
    for nr in extra {
        assert_eq!(spec.notify.iter().filter(|&&n| n == nr).count(), 1);
    }
}

#[test]
fn deny_only_filters_notify_nothing() {
    let policy = Sandbox::builder().build().unwrap();
    let features = features(&policy, None);
    assert!(FilterSpec::deny_only(&policy, &features).notify.is_empty());
    assert!(FilterSpec::no_supervisor(&policy, &features)
        .notify
        .is_empty());
}

/// The netlink cookie is recognised by identity, so close() need not be
/// trapped for it; close is one of the hottest syscalls a program makes.
#[test]
fn close_is_not_a_notified_syscall() {
    let policy = Sandbox::builder().build().unwrap();
    assert!(!notified(&policy, None).contains(&(libc::SYS_close as u32)));
}

#[test]
fn test_policy_fn_network_events_skip_file_and_exec_traps() {
    let policy = Sandbox::builder()
        .policy_fn(PolicyFn::new(|_event, _ctx| Verdict::Allow).events(&[SyscallCategory::Network]))
        .build()
        .unwrap();
    let notified = notified(&policy, None);
    assert!(notified.contains(&(libc::SYS_connect as u32)));
    assert!(notified.contains(&(libc::SYS_sendmmsg as u32)));
    assert!(!notified.contains(&(libc::SYS_mkdirat as u32)));
    assert!(!notified.contains(&(libc::SYS_unlinkat as u32)));
    assert!(!notified.contains(&(libc::SYS_execve as u32)));
}

fn process_lifecycle_syscalls() -> Vec<u32> {
    [
        Some(libc::SYS_clone),
        Some(libc::SYS_exit),
        Some(libc::SYS_exit_group),
        arch::sys_vfork(),
        arch::sys_fork(),
    ]
    .into_iter()
    .flatten()
    .map(|nr| nr as u32)
    .collect()
}

#[test]
fn test_notif_syscalls_leave_fork_alone_by_default() {
    let policy = Sandbox::builder().build().unwrap();
    let nrs = notified(&policy, None);
    for nr in process_lifecycle_syscalls() {
        assert!(!nrs.contains(&nr), "syscall {nr} should not be notified");
    }
}

#[test]
fn test_notif_syscalls_have_fork_for_a_process_limit() {
    let policy = Sandbox::builder().max_processes(8).build().unwrap();
    let nrs = notified(&policy, None);
    for nr in process_lifecycle_syscalls() {
        assert!(nrs.contains(&nr), "syscall {nr} should be notified");
    }
}

/// Any policy_fn can lower the process limit at runtime, whatever events
/// it subscribes to.
#[test]
fn test_notif_syscalls_have_fork_for_any_policy_fn() {
    let policy = Sandbox::builder()
        .policy_fn(PolicyFn::new(|_event, _ctx| Verdict::Allow).events(&[SyscallCategory::Network]))
        .build()
        .unwrap();
    let nrs = notified(&policy, None);
    for nr in process_lifecycle_syscalls() {
        assert!(nrs.contains(&nr), "syscall {nr} should be notified");
    }
}

#[test]
fn test_notif_syscalls_have_fork_for_an_exec_handler() {
    let policy = Sandbox::builder().build().unwrap();
    let features = SandboxFeatures::from_sandbox(&policy, None, &[libc::SYS_execve]);
    let nrs = FilterSpec::supervised(&policy, &features, &[]).notify;
    for nr in process_lifecycle_syscalls() {
        assert!(nrs.contains(&nr), "syscall {nr} should be notified");
    }
}

#[test]
fn test_notif_syscalls_memory() {
    // shmget only appears in notif when SysV IPC is allowed:
    // otherwise it is on the kernel blocklist and notifying would
    // bypass the deny (notif JEQs precede deny JEQs in the BPF
    // layout).
    let policy = Sandbox::builder()
        .max_memory(crate::sandbox::ByteSize::mib(256))
        .extra_allow_syscalls(vec!["sysv_ipc".into()])
        .build()
        .unwrap();
    let nrs = notified(&policy, None);
    assert!(nrs.contains(&(libc::SYS_mmap as u32)));
    assert!(nrs.contains(&(libc::SYS_munmap as u32)));
    assert!(nrs.contains(&(libc::SYS_brk as u32)));
    assert!(nrs.contains(&(libc::SYS_mremap as u32)));
    assert!(nrs.contains(&(libc::SYS_shmget as u32)));
}

#[test]
fn test_notif_syscalls_memory_excludes_shmget_when_sysv_ipc_denied() {
    // With max_memory but allows_sysv_ipc()=false (the default),
    // shmget must NOT be in notif: if it were, the BPF filter
    // would route it to RET_USER_NOTIF before reaching the deny
    // JEQ, silently bypassing the kernel-level deny.
    let policy = Sandbox::builder()
        .max_memory(crate::sandbox::ByteSize::mib(256))
        .build()
        .unwrap();
    let nrs = notified(&policy, None);
    assert!(!nrs.contains(&(libc::SYS_shmget as u32)));
    // Other memory syscalls remain notified; they are not denied.
    assert!(nrs.contains(&(libc::SYS_mmap as u32)));
    assert!(nrs.contains(&(libc::SYS_brk as u32)));
}

#[test]
fn test_notif_syscalls_net() {
    let policy = Sandbox::builder()
        .net_allow("example.com:443")
        .build()
        .unwrap();
    let nrs = notified(&policy, None);
    assert!(nrs.contains(&(libc::SYS_connect as u32)));
    assert!(nrs.contains(&(libc::SYS_sendto as u32)));
    assert!(nrs.contains(&(libc::SYS_sendmsg as u32)));
    assert!(nrs.contains(&(libc::SYS_sendmmsg as u32)));
}

#[test]
fn test_notif_syscalls_net_deny() {
    // --net-deny is default-allow but still needs every connect/sendto
    // routed to the on-behalf path so the DenyList can refuse matches.
    let policy = Sandbox::builder().net_deny("10.0.0.0/8").build().unwrap();
    let nrs = notified(&policy, None);
    assert!(nrs.contains(&(libc::SYS_connect as u32)));
    assert!(nrs.contains(&(libc::SYS_sendto as u32)));
}

#[test]
fn test_notif_syscalls_sandbox_name_enables_hostname_virtualization() {
    let policy = Sandbox::builder().build().unwrap();
    let nrs = notified(&policy, Some("api.local"));
    assert!(nrs.contains(&(libc::SYS_uname as u32)));
    assert!(nrs.contains(&(libc::SYS_openat as u32)));
}

#[test]
fn test_notif_syscalls_virtualize_sysinfo() {
    let policy = Sandbox::builder().build().unwrap();
    assert!(notified(&policy, None).contains(&(libc::SYS_sysinfo as u32)));
}

#[test]
fn test_notif_syscalls_skip_denied_sysinfo() {
    let policy = Sandbox::builder()
        .extra_deny_syscalls(vec!["sysinfo".into()])
        .build()
        .unwrap();
    assert!(!notified(&policy, None).contains(&(libc::SYS_sysinfo as u32)));
}

/// SYS_faccessat2 (439) must be in the notification filter for both
/// chroot and COW modes; glibc 2.33+ uses it instead of faccessat.
#[test]
fn test_notif_syscalls_faccessat2() {
    // Chroot mode
    let policy = Sandbox::builder().chroot("/tmp").build().unwrap();
    let nrs = notified(&policy, None);
    assert!(nrs.contains(&(libc::SYS_faccessat as u32)));
    assert!(
        nrs.contains(&(arch::SYS_FACCESSAT2 as u32)),
        "chroot notif filter must include SYS_faccessat2 (439)"
    );
}

#[cfg(feature = "cow")]
#[test]
fn test_notif_syscalls_faccessat2_cow() {
    let policy = Sandbox::builder().workdir("/tmp").build().unwrap();
    let nrs = notified(&policy, None);
    assert!(nrs.contains(&(libc::SYS_faccessat as u32)));
    assert!(
        nrs.contains(&(arch::SYS_FACCESSAT2 as u32)),
        "COW notif filter must include SYS_faccessat2 (439)"
    );
}

#[test]
fn test_blocklist_syscall_numbers_default() {
    let policy = Sandbox::builder().build().unwrap();
    let nrs = blocklist(&policy);
    // Should contain mount, ptrace, etc.
    assert!(nrs.contains(&(libc::SYS_mount as u32)));
    assert!(nrs.contains(&(libc::SYS_ptrace as u32)));
    assert!(nrs.contains(&(libc::SYS_bpf as u32)));
    // SysV IPC denied by default (no IPC namespace in sandlock)
    assert!(nrs.contains(&(libc::SYS_shmget as u32)));
    assert!(nrs.contains(&(libc::SYS_shmat as u32)));
    assert!(nrs.contains(&(libc::SYS_msgget as u32)));
    assert!(nrs.contains(&(libc::SYS_semget as u32)));
    // nfsservctl has no libc constant, so it is skipped
    assert!(!nrs.is_empty());
}

#[test]
fn test_blocklist_syscall_numbers_custom() {
    let policy = Sandbox::builder()
        .extra_deny_syscalls(vec!["mount".into(), "ptrace".into()])
        .build()
        .unwrap();
    let nrs = blocklist(&policy);
    // User-supplied blocklist still gets SysV IPC appended
    // (allows_sysv_ipc() defaults to false).
    assert!(nrs.contains(&(libc::SYS_mount as u32)));
    assert!(nrs.contains(&(libc::SYS_ptrace as u32)));
    assert!(nrs.contains(&(libc::SYS_shmget as u32)));
}

#[test]
fn test_blocklist_syscall_numbers_custom_with_sysv_ipc_allowed() {
    let policy = Sandbox::builder()
        .extra_deny_syscalls(vec!["mount".into(), "ptrace".into()])
        .extra_allow_syscalls(vec!["sysv_ipc".into()])
        .build()
        .unwrap();
    let nrs = blocklist(&policy);
    // Default blocklist plus user extras: no SysV IPC append.
    assert!(nrs.contains(&(libc::SYS_mount as u32)));
    assert!(nrs.contains(&(libc::SYS_ptrace as u32)));
    assert!(nrs.contains(&(libc::SYS_bpf as u32)));
    assert!(!nrs.contains(&(libc::SYS_shmget as u32)));
}

#[test]
fn test_blocklist_syscall_numbers_default_with_sysv_ipc_allowed() {
    let policy = Sandbox::builder()
        .extra_allow_syscalls(vec!["sysv_ipc".into()])
        .build()
        .unwrap();
    let nrs = blocklist(&policy);
    // Default blocklist still present, but SysV IPC is permitted.
    assert!(nrs.contains(&(libc::SYS_mount as u32)));
    assert!(!nrs.contains(&(libc::SYS_shmget as u32)));
    assert!(!nrs.contains(&(libc::SYS_msgget as u32)));
    assert!(!nrs.contains(&(libc::SYS_semget as u32)));
}

// The expansion tests below inject the group deny after build(): with
// allow "sysv_ipc" set, the !allows_sysv_ipc() fallback in
// resolve_blocklist is skipped, so the members can appear only through
// group expansion of the deny entry. Going through build() instead
// would either trip the allow/deny conflict check or (deny-only) let
// the fallback add the members and mask a broken expansion.
#[test]
fn test_blocklist_syscall_numbers_expands_deny_group() {
    let mut policy = Sandbox::builder()
        .extra_allow_syscalls(vec!["sysv_ipc".into()])
        .build()
        .unwrap();
    policy.extra_deny_syscalls = vec!["sysv_ipc".into()];
    let nrs = blocklist(&policy);
    assert!(nrs.contains(&(libc::SYS_shmget as u32)));
    assert!(nrs.contains(&(libc::SYS_msgget as u32)));
    assert!(nrs.contains(&(libc::SYS_semget as u32)));
    assert!(nrs.contains(&(libc::SYS_semtimedop as u32)));
}

#[test]
fn test_no_supervisor_blocklist_expands_deny_group() {
    let mut policy = Sandbox::builder()
        .extra_allow_syscalls(vec!["sysv_ipc".into()])
        .build()
        .unwrap();
    policy.extra_deny_syscalls = vec!["sysv_ipc".into()];
    let nrs = FilterSpec::no_supervisor(&policy, &features(&policy, None)).deny;
    assert!(nrs.contains(&(libc::SYS_shmget as u32)));
    assert!(nrs.contains(&(libc::SYS_msgctl as u32)));
}

#[test]
fn test_no_supervisor_blocklist_includes_sysv_ipc_by_default() {
    let policy = Sandbox::builder().build().unwrap();
    let nrs = FilterSpec::no_supervisor(&policy, &features(&policy, None)).deny;
    assert!(nrs.contains(&(libc::SYS_shmget as u32)));
    assert!(nrs.contains(&(libc::SYS_msgget as u32)));
    assert!(nrs.contains(&(libc::SYS_semget as u32)));
}

#[test]
fn test_no_supervisor_blocklist_excludes_sysv_ipc_when_allowed() {
    let policy = Sandbox::builder()
        .extra_allow_syscalls(vec!["sysv_ipc".into()])
        .build()
        .unwrap();
    let nrs = FilterSpec::no_supervisor(&policy, &features(&policy, None)).deny;
    assert!(!nrs.contains(&(libc::SYS_shmget as u32)));
    assert!(!nrs.contains(&(libc::SYS_msgget as u32)));
    assert!(!nrs.contains(&(libc::SYS_semget as u32)));
}

#[test]
fn test_no_supervisor_blocklist_denies_namespaces() {
    let policy = Sandbox::builder().build().unwrap();
    let nrs = FilterSpec::no_supervisor(&policy, &features(&policy, None)).deny;
    assert!(nrs.contains(&(libc::SYS_unshare as u32)));
    assert!(nrs.contains(&(libc::SYS_setns as u32)));
}

#[test]
fn test_arg_filters_has_clone_ioctl_prctl_socket() {
    use crate::sys::structs::{BPF_JEQ, BPF_JMP, BPF_JSET, BPF_K};
    let policy = Sandbox::builder().build().unwrap();
    let filters = arg_block(&features(&policy, None));
    // Should contain JEQ for clone syscall nr
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == libc::SYS_clone as u32));
    // Should contain JSET for CLONE_NS_FLAGS
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JSET | BPF_K) && f.k == CLONE_NS_FLAGS as u32));
    // Should contain JEQ for ioctl syscall nr
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == libc::SYS_ioctl as u32));
    // Should contain JEQ for TIOCSTI, TIOCLINUX, and SIOCGIF*/SIOCETHTOOL
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == TIOCSTI as u32));
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == TIOCLINUX as u32));
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == SIOCGIFCONF as u32));
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == SIOCETHTOOL as u32));
    // Should contain JEQ for prctl syscall nr
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == libc::SYS_prctl as u32));
    // Should contain JEQ for PR_SET_DUMPABLE
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == PR_SET_DUMPABLE));
}

#[test]
fn test_arg_filters_mprotect_traps_only_with_memory_limit() {
    use crate::sys::structs::{
        BPF_ABS, BPF_JEQ, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_W, OFFSET_ARGS2_LO,
    };
    // SYS_mprotect collides with AF_INET6 on x86_64, so the test looks for
    // the nr check followed by the prot load rather than the bare constant.
    let has_mprotect = |filters: &[crate::sys::structs::SockFilter]| {
        filters.windows(2).any(|w| {
            w[0].code == (BPF_JMP | BPF_JEQ | BPF_K)
                && w[0].k == libc::SYS_mprotect as u32
                && w[1].code == (BPF_LD | BPF_W | BPF_ABS)
                && w[1].k == OFFSET_ARGS2_LO
        })
    };
    let unlimited = Sandbox::builder().build().unwrap();
    assert!(!has_mprotect(&arg_block(&features(&unlimited, None))));

    let limited = Sandbox::builder()
        .max_memory(crate::sandbox::ByteSize::mib(256))
        .build()
        .unwrap();
    let filters = arg_block(&features(&limited, None));
    assert!(has_mprotect(&filters));
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JSET | BPF_K) && f.k == libc::PROT_WRITE as u32));
}

#[test]
fn test_arg_filters_raw_sockets() {
    use crate::sys::structs::{BPF_ALU, BPF_AND, BPF_JEQ, BPF_JMP, BPF_K};
    // Raw sockets are blocked by default: no `icmp-raw://*` rule.
    let policy = Sandbox::builder().build().unwrap();
    let filters = arg_block(&features(&policy, None));
    // Should have AF_INET check
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == AF_INET));
    // Should have AF_INET6 check
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == AF_INET6));
    // Should have ALU AND SOCK_TYPE_MASK
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_ALU | BPF_AND | BPF_K) && f.k == SOCK_TYPE_MASK));
    // Should have JEQ SOCK_RAW
    assert!(filters
        .iter()
        .any(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == SOCK_RAW));
}

#[test]
fn test_arg_filters_udp_denied_by_default() {
    // SOCK_DGRAM creation is denied when no net rule exists: nothing traps
    // sends, so socket() is the only enforcement point.
    let policy = Sandbox::builder().build().unwrap();
    assert_eq!(count_jeq_2(&arg_block(&features(&policy, None))), 2);
}

/// AF_INET and SOCK_DGRAM share the constant 2, so presence of the
/// SOCK_DGRAM JEQ is observed as the JEQ-with-k==2 count: the AF_INET
/// domain check contributes one in every socket filter, the type check
/// contributes the second only when SOCK_DGRAM is in the blocked set.
fn count_jeq_2(filters: &[crate::sys::structs::SockFilter]) -> usize {
    use crate::sys::structs::{BPF_JEQ, BPF_JMP, BPF_K};
    filters
        .iter()
        .filter(|f| f.code == (BPF_JMP | BPF_JEQ | BPF_K) && f.k == 2)
        .count()
}

#[test]
fn test_arg_filters_udp_creatable_with_tcp_only_rules() {
    // Any net rule moves UDP enforcement to send time: the on-behalf
    // handlers deny destinations for rule-less protocols, so socket()
    // must succeed (glibc getaddrinfo probes create UDP sockets).
    let policy = Sandbox::builder().net_allow("1.1.1.1:443").build().unwrap();
    assert_eq!(count_jeq_2(&arg_block(&features(&policy, None))), 1);
}

#[test]
fn test_arg_filters_udp_creatable_with_net_deny() {
    let policy = Sandbox::builder().net_deny("10.0.0.0/8").build().unwrap();
    assert_eq!(count_jeq_2(&arg_block(&features(&policy, None))), 1);
}

#[test]
fn test_syscall_name_to_nr_covers_defaults() {
    // Every name in DEFAULT_BLOCKLIST_SYSCALLS should resolve unless the
    // running architecture does not expose that syscall.
    // `nfsservctl` now resolves: the syscalls crate carries it (kernel
    // returns ENOSYS, but the ABI number exists), so it is enforced in the
    // blocklist rather than silently dropped. `ioperm`/`iopl` are x86-only.
    let expected_unresolved: &[&str] = &[
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        "ioperm",
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        "iopl",
    ];
    let mut skipped = 0;
    for name in DEFAULT_BLOCKLIST_SYSCALLS {
        match syscall_name_to_nr(name) {
            Some(_) => {}
            None => {
                assert!(
                    expected_unresolved.contains(name),
                    "unexpected unresolved syscall: {}",
                    name
                );
                skipped += 1;
            }
        }
    }
    assert_eq!(skipped, expected_unresolved.len());
}
