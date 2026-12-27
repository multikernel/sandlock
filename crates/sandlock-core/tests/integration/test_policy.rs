use sandlock_core::sandbox::{BranchAction, ByteSize, Sandbox};

#[test]
fn test_default_policy() {
    let policy = Sandbox::builder().build().unwrap();
    assert_eq!(policy.max_processes, None);
    assert!(policy.extra_deny_syscalls.is_empty());
    // UDP, ICMP, and raw ICMP are denied by default — there are no rules
    // for those protocols in `net_allow`, which is what the BPF filter
    // gates on now (no separate booleans).
    assert!(policy.net_allow.is_empty());
    assert!(policy.user.is_none());
    assert!(policy.fs_writable.is_empty());
    assert!(policy.fs_readable.is_empty());
}

#[test]
fn test_builder_fs_paths() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_write("/tmp")
        .build()
        .unwrap();
    assert_eq!(policy.fs_readable.len(), 2);
    assert_eq!(policy.fs_writable.len(), 1);
}

#[test]
fn test_builder_network() {
    let policy = Sandbox::builder()
        .net_allow_bind_port(8080)
        .net_allow("api.example.com:443,80")
        .build()
        .unwrap();
    assert_eq!(
        policy.net_allow_bind,
        sandlock_core::BindPorts::Ports(vec![8080])
    );
    // A scheme-less spec expands to a TCP rule plus a UDP rule.
    assert_eq!(policy.net_allow.len(), 2);
    for rule in &policy.net_allow {
        assert!(
            matches!(&rule.target, sandlock_core::sandbox::NetTarget::Host(h) if h == "api.example.com")
        );
        assert_eq!(rule.ports, vec![443, 80]);
    }
}

#[test]
fn test_net_allow_parse_grammar() {
    use sandlock_core::sandbox::NetRule;
    assert!(NetRule::parse_allow("foo.com:443").is_ok());
    assert!(NetRule::parse_allow("foo.com:22,443").is_ok());
    assert!(NetRule::parse_allow(":8080").is_ok());
    assert!(NetRule::parse_allow("*:8080").is_ok());
    assert!(NetRule::parse_allow("foo.com").is_ok()); // no port -> all ports
    assert!(NetRule::parse_allow("foo.com")
        .unwrap()
        .iter()
        .all(|r| r.all_ports));
    assert!(NetRule::parse_allow("*").is_ok()); // any host, all ports
    assert!(NetRule::parse_allow("").is_err()); // empty rule
    assert!(NetRule::parse_allow("foo.com:abc").is_err()); // bad port
    assert!(NetRule::parse_allow("foo.com:0").is_err()); // port 0 reserved
    assert!(NetRule::parse_allow("foo.com:").is_err()); // empty port list
}

#[test]
fn test_builder_resource_limits() {
    let policy = Sandbox::builder()
        .max_memory(ByteSize::mib(512))
        .max_processes(20)
        .max_cpu(50)
        .build()
        .unwrap();
    assert_eq!(policy.max_memory.unwrap().0, 512 * 1024 * 1024);
    assert_eq!(policy.max_processes, Some(20));
    assert_eq!(policy.max_cpu.unwrap(), 50);
}

#[test]
fn test_unknown_syscall_is_rejected() {
    let result = Sandbox::builder()
        .extra_deny_syscalls(vec!["definitely_not_a_syscall".into()])
        .build();
    assert!(result.is_err());
}

#[test]
fn test_invalid_cpu_percent() {
    assert!(Sandbox::builder().max_cpu(0).build().is_err());
    assert!(Sandbox::builder().max_cpu(101).build().is_err());
}

#[test]
fn test_bytesize_parsing() {
    assert_eq!(ByteSize::parse("512M").unwrap().0, 512 * 1024 * 1024);
    assert_eq!(ByteSize::parse("1G").unwrap().0, 1024 * 1024 * 1024);
    assert_eq!(ByteSize::parse("100K").unwrap().0, 100 * 1024);
    assert_eq!(ByteSize::parse("1024").unwrap().0, 1024);
}

#[test]
fn test_bytesize_parse_case_insensitive() {
    assert_eq!(ByteSize::parse("512m").unwrap().0, 512 * 1024 * 1024);
    assert_eq!(ByteSize::parse("1g").unwrap().0, 1024 * 1024 * 1024);
    assert_eq!(ByteSize::parse("100k").unwrap().0, 100 * 1024);
}

#[test]
fn test_bytesize_parse_invalid() {
    assert!(ByteSize::parse("not_a_size").is_err());
    assert!(ByteSize::parse("").is_err());
    assert!(ByteSize::parse("M").is_err());
}

#[test]
fn test_bytesize_that_does_not_fit_is_an_error_not_a_ceiling_of_zero() {
    // The digits parse and the suffix is known, so the value reaches the
    // multiply. In a release build that multiply wrapped, and every one of
    // these came back as a byte count the caller never asked for: 17179869184G
    // is exactly 2^64 bytes, which wrapped to 0 and installed a ceiling of
    // nothing. A memory ceiling of zero is not inert, the guest is SIGKILLed on
    // its first allocation, and nothing anywhere named the setting.
    for spec in ["17179869184G", "17592186044416M", "18014398509481984K"] {
        let err = ByteSize::parse(spec).expect_err(&format!("{spec} must not parse"));
        let msg = err.to_string();
        assert!(
            msg.contains("out of range") && msg.contains(spec),
            "{spec} must be refused by name and by reason, got {msg:?}"
        );
    }

    // The largest value each suffix can carry still parses, so the check
    // refuses what does not fit rather than trimming the usable range.
    assert_eq!(
        ByteSize::parse("17179869183G").unwrap().0,
        17179869183 * 1024 * 1024 * 1024
    );
    assert_eq!(ByteSize::parse("18446744073709551615").unwrap().0, u64::MAX);
}

#[test]
fn test_clean_env() {
    let p = Sandbox::builder().build().unwrap();
    assert!(!p.clean_env, "clean_env should default to false");

    let p = Sandbox::builder().clean_env(true).build().unwrap();
    assert!(p.clean_env);
}

#[test]
fn test_env_var() {
    let p = Sandbox::builder()
        .env_var("FOO", "bar")
        .env_var("BAZ", "qux")
        .build()
        .unwrap();
    assert_eq!(p.env.len(), 2);
}

#[test]
fn test_udp_default_denied() {
    // Opt in via `.net_allow("udp://*:*")` (or a scoped UDP rule).
    let p = Sandbox::builder().build().unwrap();
    use sandlock_core::sandbox::Protocol;
    assert!(!p.net_allow.iter().any(|r| r.protocol == Protocol::Udp));
}

#[test]
fn test_icmp_default_denied() {
    // Opt in via `.net_allow("icmp://*")` (kernel ping socket).
    // Raw ICMP is unconditionally denied — sandlock does not expose it.
    let p = Sandbox::builder().build().unwrap();
    use sandlock_core::sandbox::Protocol;
    assert!(!p.net_allow.iter().any(|r| r.protocol == Protocol::Icmp));
}

#[test]
#[cfg(feature = "cow")]
fn test_branch_action_defaults() {
    let p = Sandbox::builder().workdir("/tmp").build().unwrap();
    assert_eq!(p.on_exit, BranchAction::Commit);
    assert_eq!(p.on_error, BranchAction::Commit);
}

#[test]
fn test_port_remap_flag() {
    let p = Sandbox::builder().port_remap(true).build().unwrap();
    assert!(p.port_remap);
}

#[test]
fn test_fs_deny() {
    let p = Sandbox::builder()
        .fs_deny("/proc/kcore")
        .fs_deny("/sys/firmware")
        .build()
        .unwrap();
    assert_eq!(p.fs_denied.len(), 2);
}

#[test]
fn test_cpu_cores_default_none() {
    let p = Sandbox::builder().build().unwrap();
    assert!(p.cpu_cores.is_none());
}

#[test]
fn test_cpu_cores_builder() {
    let p = Sandbox::builder().cpu_cores(vec![0, 2, 3]).build().unwrap();
    assert_eq!(p.cpu_cores, Some(vec![0, 2, 3]));
}

#[test]
fn test_cpu_cores_rejects_id_past_cpuset() {
    // cpu_set_t holds CPU_SETSIZE bits. An id at that limit used to be
    // accepted here and then abort the child in CPU_SET.
    let err = Sandbox::builder()
        .cpu_cores(vec![libc::CPU_SETSIZE as u32])
        .build()
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("cpu_cores"),
        "expected a cpu_cores error, got {msg}"
    );
}
