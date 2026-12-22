#[path = "integration/test_policy.rs"]
mod test_policy;

#[path = "integration/test_sandbox.rs"]
mod test_sandbox;

#[path = "integration/test_determinism.rs"]
mod test_determinism;

#[cfg(feature = "cow")]
#[path = "integration/test_cow.rs"]
mod test_cow;

#[cfg(feature = "checkpoint")]
#[path = "integration/test_checkpoint.rs"]
mod test_checkpoint;

#[path = "integration/test_procfs.rs"]
mod test_procfs;

#[path = "integration/test_proc_net.rs"]
mod test_proc_net;

#[path = "integration/test_sysfs.rs"]
mod test_sysfs;

#[path = "integration/test_port_remap.rs"]
mod test_port_remap;

#[path = "integration/test_resource.rs"]
mod test_resource;

#[path = "integration/test_seccomp_enforce.rs"]
mod test_seccomp_enforce;

#[path = "integration/test_landlock.rs"]
mod test_landlock;

#[path = "integration/test_pipeline.rs"]
mod test_pipeline;

#[cfg(feature = "cow")]
#[path = "integration/test_transaction.rs"]
mod test_transaction;

#[path = "integration/test_network.rs"]
mod test_network;

#[path = "integration/test_netlink_virt.rs"]
mod test_netlink_virt;

#[path = "integration/test_policy_fn.rs"]
mod test_policy_fn;

#[path = "integration/test_fork.rs"]
mod test_fork;

#[path = "integration/test_user_mapping.rs"]
mod test_user_mapping;

#[path = "integration/test_chroot.rs"]
mod test_chroot;

#[cfg(feature = "cow")]
#[path = "integration/test_branch_action.rs"]
mod test_branch_action;

#[cfg(feature = "http")]
#[path = "integration/test_http_acl.rs"]
mod test_http_acl;

#[path = "integration/test_handlers.rs"]
mod test_handlers;

#[path = "integration/test_control.rs"]
mod test_control;

#[path = "integration/test_protection.rs"]
mod test_protection;

#[cfg(feature = "http")]
#[path = "integration/test_http_inject_ca.rs"]
mod test_http_inject_ca;

#[cfg(feature = "http")]
#[path = "integration/test_http_strict_tls.rs"]
mod test_http_strict_tls;

#[cfg(feature = "checkpoint")]
#[path = "integration/test_restore.rs"]
mod test_restore;

#[path = "integration/test_popen.rs"]
mod test_popen;

#[path = "integration/test_tty.rs"]
mod test_tty;

#[path = "integration/test_process_groups.rs"]
mod test_process_groups;

#[path = "integration/test_vfs.rs"]
mod test_vfs;
