// Deterministic random handler — intercepts getrandom() syscall and reads
// from /dev/urandom or /dev/random, returning seeded PRNG bytes instead of
// kernel-provided random bytes.
//
// Continue safety (issue #27): every `Continue` here is a fallback when
// the supervisor cannot provide deterministic bytes (memfd_create failed,
// write_child_mem failed). Falling through means the child gets real
// kernel entropy instead of our seeded stream — a determinism failure,
// not a security failure. No access-control decision is being made on
// user-memory contents, so the seccomp_unotify TOCTOU class doesn't apply.

use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::HashMap;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};

use crate::chroot::dispatch::ChrootCtx;
use crate::dirents::fnv1a;
use crate::seccomp::ctx::SupervisorCtx;
use crate::seccomp::notif::{write_child_mem, NotifAction};
use crate::seccomp::state::ProcessIndex;
use crate::sys::structs::SeccompNotif;
use crate::sys::syscall;

/// Lineage of a process with no tracked ancestor.
const ROOT: u64 = 0;

/// One program's own random bytes. A single stream for the whole sandbox
/// would hand bytes out in scheduling order, which differs between two runs
/// of the same parallel build.
pub(crate) struct ProcessStream {
    argv: Vec<u8>,
    rng: ChaCha8Rng,
}

/// Picks a process's random bytes from its command line, its directory and
/// the commands that launched it. Pids and start order would not do: they
/// change from one run of a parallel build to the next.
pub(crate) struct RandomStreams {
    seed: u64,
    /// How many streams each command has opened, so that running it twice
    /// does not repeat its random bytes.
    repeats: HashMap<u64, u64>,
}

impl RandomStreams {
    pub(crate) fn new(seed: u64) -> Self {
        Self {
            seed,
            repeats: HashMap::new(),
        }
    }

    fn open(&mut self, lineage: u64, argv: Vec<u8>, cwd: &Path) -> ProcessStream {
        let command = fnv1a(&[
            &extend_lineage(lineage, &argv).to_le_bytes(),
            cwd.as_os_str().as_bytes(),
        ]);
        let repeat = self.repeats.entry(command).or_default();
        let id = fnv1a(&[&command.to_le_bytes(), &repeat.to_le_bytes()]);
        *repeat += 1;

        let mut rng = ChaCha8Rng::seed_from_u64(self.seed);
        rng.set_stream(id);
        ProcessStream { argv, rng }
    }

    /// Run `f` on the stream of the program `pid` is running, or return
    /// `None` when the process is not tracked.
    pub(crate) async fn with_rng<T>(
        &mut self,
        ctx: &SupervisorCtx,
        pid: i32,
        f: impl FnOnce(&mut ChaCha8Rng) -> T,
    ) -> Option<T> {
        let state = ctx.processes.addr_space_state(pid)?;
        let argv = read_argv(pid);
        // An exec keeps the pid but starts another program.
        let is_open = state
            .lock()
            .await
            .random
            .as_ref()
            .is_some_and(|stream| stream.argv == argv);
        if !is_open {
            let cwd = sandbox_cwd(ctx, pid).await;
            let stream = self.open(lineage(&ctx.processes, pid), argv, &cwd);
            state.lock().await.random = Some(stream);
        }

        let mut state = state.lock().await;
        let stream = state.random.as_mut()?;
        Some(f(&mut stream.rng))
    }
}

fn extend_lineage(lineage: u64, argv: &[u8]) -> u64 {
    fnv1a(&[&lineage.to_le_bytes(), argv])
}

/// The commands that launched `pid`. Ancestors count neither repeats nor
/// directories: a parent numbered by arrival would pass that order on to its
/// jobs, and a shell may change directory while its jobs run.
fn lineage(processes: &ProcessIndex, pid: i32) -> u64 {
    let mut commands: Vec<Vec<u8>> = std::iter::successors(processes.tracked_parent(pid), |&p| {
        processes.tracked_parent(p)
    })
    .map(read_argv)
    .collect();
    // A fork is tracked only from its first notified syscall, so whether it
    // shows up beside its parent is a matter of timing.
    commands.dedup();
    commands
        .iter()
        .fold(ROOT, |lineage, argv| extend_lineage(lineage, argv))
}

/// The directory `pid` believes it is in. The kernel's answer may name a COW
/// upper directory, whose path is new on every run, or the chroot's location
/// on the host.
async fn sandbox_cwd(ctx: &SupervisorCtx, pid: i32) -> PathBuf {
    if ctx.policy.chroot_root.is_some() {
        return ChrootCtx::new(&ctx.policy, &ctx.processes)
            .virtual_cwd(pid)
            .unwrap_or_default();
    }
    let cwd = std::fs::read_link(format!("/proc/{pid}/cwd")).unwrap_or_default();
    #[cfg(feature = "cow")]
    if let Some(cow) = ctx.cow.lock().await.branch.as_ref() {
        if let Ok(rel) = cwd.strip_prefix(cow.upper_dir()) {
            return cow.workdir().join(rel);
        }
    }
    cwd
}

fn read_argv(pid: i32) -> Vec<u8> {
    std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default()
}

/// Maximum bytes to fill in a single getrandom() interception.
/// 1 MiB covers all practical use cases (OpenSSL init, key generation, etc.).
const MAX_GETRANDOM_BYTES: usize = 1 << 20; // 1 MiB

/// Handle getrandom(buf, buflen, flags) — write seeded random bytes to child.
pub(crate) fn handle_getrandom(
    notif: &SeccompNotif,
    rng: &mut ChaCha8Rng,
    notif_fd: RawFd,
) -> NotifAction {
    let buf_addr = notif.data.args[0];
    let buf_len = notif.data.args[1] as usize;

    let len = buf_len.min(MAX_GETRANDOM_BYTES);
    let mut buf = vec![0u8; len];
    rng.fill_bytes(&mut buf);

    // Write deterministic bytes to child's buffer
    match write_child_mem(notif_fd, notif.id, notif.pid, buf_addr, &buf) {
        Ok(()) => NotifAction::ReturnValue(len as i64),
        Err(_) => NotifAction::Continue, // fallback to real getrandom
    }
}

/// Pre-fill size for memfd injected in place of /dev/urandom or /dev/random.
/// 1 MiB is generous — most programs read ≤256 bytes for seeding.
const RANDOM_MEMFD_SIZE: usize = 1 << 20; // 1 MiB

pub(crate) fn is_random_device(open: &crate::seccomp::notif::OpenRequest) -> bool {
    matches!(open.target_str(), Some("/dev/urandom" | "/dev/random"))
}

/// Answer an open of a random device with a memfd of seeded bytes.
pub(crate) fn handle_random_open(
    open: &crate::seccomp::notif::OpenRequest,
    rng: &mut ChaCha8Rng,
) -> NotifAction {
    // Create a memfd filled with deterministic PRNG bytes.
    let memfd = match syscall::memfd_create(
        "sandlock-random",
        (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as u32,
    ) {
        Ok(fd) => fd,
        Err(_) => return NotifAction::Continue,
    };

    let raw = memfd.as_raw_fd();
    {
        let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
        let mut buf = vec![0u8; RANDOM_MEMFD_SIZE];
        rng.fill_bytes(&mut buf);
        if file.write_all(&buf).is_err() || file.seek(SeekFrom::Start(0)).is_err() {
            std::mem::forget(file);
            return NotifAction::Continue;
        }
        std::mem::forget(file);
    }

    // Seal the memfd — the child gets a fd to the same RW description and
    // could otherwise overwrite the deterministic stream. Best-effort.
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
    unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, seals) };

    // Move the OwnedFd into InjectFdSend — send_response will close it after the ioctl.
    NotifAction::InjectFdSend {
        srcfd: memfd,
        newfd_flags: crate::seccomp::notif::open_newfd_flags(open.args.flags),
    }
}

#[cfg(test)]
mod tests {
    use super::{extend_lineage, RandomStreams, ROOT};
    use rand::{RngCore, SeedableRng};
    use rand_chacha::ChaCha8Rng;
    use std::path::Path;

    #[test]
    fn test_rng_is_deterministic() {
        let mut rng1 = ChaCha8Rng::seed_from_u64(42);
        let mut rng2 = ChaCha8Rng::seed_from_u64(42);

        let mut buf1 = [0u8; 32];
        let mut buf2 = [0u8; 32];
        rng1.fill_bytes(&mut buf1);
        rng2.fill_bytes(&mut buf2);

        assert_eq!(buf1, buf2);
    }

    fn first_bytes(streams: &mut RandomStreams, lineage: u64, argv: &str, cwd: &str) -> u64 {
        streams
            .open(lineage, argv.into(), Path::new(cwd))
            .rng
            .next_u64()
    }

    #[test]
    fn streams_do_not_depend_on_start_order() {
        let mut forward = RandomStreams::new(42);
        let mut backward = RandomStreams::new(42);
        let a = first_bytes(&mut forward, ROOT, "make all", "/a");
        let b = first_bytes(&mut forward, ROOT, "make all", "/b");
        let c = first_bytes(&mut forward, ROOT, "make doc", "/b");
        assert_eq!(c, first_bytes(&mut backward, ROOT, "make doc", "/b"));
        assert_eq!(b, first_bytes(&mut backward, ROOT, "make all", "/b"));
        assert_eq!(a, first_bytes(&mut backward, ROOT, "make all", "/a"));
        assert_ne!(a, b);
        assert_ne!(b, c);
    }

    #[test]
    fn same_command_gets_new_bytes_per_run_and_parent() {
        let mut streams = RandomStreams::new(42);
        let recipe = extend_lineage(ROOT, b"sh recipe");
        let first = first_bytes(&mut streams, ROOT, "mktemp", "/");
        let second = first_bytes(&mut streams, ROOT, "mktemp", "/");
        let nested = first_bytes(&mut streams, recipe, "mktemp", "/");
        assert_ne!(first, second);
        assert_ne!(first, nested);
        assert_ne!(second, nested);
    }
}
