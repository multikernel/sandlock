// Time offset handler — calculates virtual time offset and handles absolute
// timer syscalls for time virtualization support.

use std::time::{Duration, SystemTime};

use crate::seccomp::notif::{id_valid, read_child_mem, write_child_mem, Deferred, NotifAction};
use crate::sys::structs::SeccompNotif;
use std::os::unix::io::RawFd;

const TIMER_ABSTIME: u64 = 1;
const NANOS_PER_SEC: i64 = 1_000_000_000;

/// How often a sleep the supervisor waits out for the child looks for a
/// signal that ends it early, or a child that is gone.
const SLEEP_CHECK: Duration = Duration::from_millis(20);

/// The clocks the vDSO stubs shift. An absolute deadline the child computed
/// from one of them carries the offset; every other clock reads real time.
fn is_shifted_clock(clockid: i64) -> bool {
    clockid == libc::CLOCK_REALTIME as i64 || clockid == libc::CLOCK_REALTIME_COARSE as i64
}

/// Calculate the time offset in seconds.
/// offset = desired_start_time - current_real_time
/// So that: virtual_time = real_time + offset
pub(crate) fn calculate_time_offset(time_start: SystemTime) -> i64 {
    epoch_secs(time_start) - epoch_secs(SystemTime::now())
}

/// Whole seconds since the epoch, floored, so an instant before 1970 keeps
/// its sign instead of collapsing onto the epoch.
fn epoch_secs(t: SystemTime) -> i64 {
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => {
            let d = e.duration();
            -(d.as_secs() as i64) - i64::from(d.subsec_nanos() > 0)
        }
    }
}

/// Handle clock_nanosleep/timerfd_settime/timer_settime with TIMER_ABSTIME.
///
/// An absolute deadline on CLOCK_REALTIME was computed from the vDSO-shifted
/// wall clock (offset added), so the offset is taken out and the real
/// deadline is what counts. clock_nanosleep is answered by the supervisor
/// sleeping until then; for the timers the kernel receives the real deadline
/// in the caller's itimerspec. The monotonic and CPU-time clocks are never
/// shifted, so their deadlines pass through untouched.
///
/// Continue safety (issue #27): every `Continue` in this function is safe.
/// This handler does virtual-time correctness, not access control — it never
/// denies a syscall based on user memory, so the seccomp_unotify TOCTOU
/// re-read does not apply. A racing thread could rewrite the timespec
/// between our adjustment and the kernel's read, but the only effect is
/// that virtual-time bookkeeping is bypassed for that one call. No
/// security boundary depends on the value we read or wrote.
pub(crate) fn handle_timer(notif: &SeccompNotif, time_offset: i64, notif_fd: RawFd) -> NotifAction {
    if time_offset == 0 {
        return NotifAction::Continue;
    }

    let nr = notif.data.nr as i64;
    let flags = notif.data.args[1];

    if flags & TIMER_ABSTIME == 0 {
        return NotifAction::Continue;
    }

    if nr == libc::SYS_clock_nanosleep as i64 {
        // The only shifted clock that can be slept on: the kernel refuses
        // CLOCK_REALTIME_COARSE here with EOPNOTSUPP.
        if notif.data.args[0] as i32 != libc::CLOCK_REALTIME {
            return NotifAction::Continue;
        }
        // timespec is directly at args[2]
        let ts_addr = notif.data.args[2];
        if ts_addr == 0 {
            return NotifAction::Continue;
        }
        // Rewriting the deadline in place would leave the real one in the
        // caller's timespec, and a caller that reuses it (a periodic loop, a
        // retry after EINTR) would have it un-shifted a second time. So the
        // timespec is only read, and the supervisor sleeps until the real
        // deadline. One that can't be read or isn't valid goes to the kernel,
        // which fails it as it would without time_start.
        return match read_timespec(notif_fd, notif.id, notif.pid, ts_addr) {
            Some((sec, nsec)) if sec >= 0 && (0..NANOS_PER_SEC).contains(&nsec) => {
                let deadline = (i128::from(sec) - i128::from(time_offset))
                    * i128::from(NANOS_PER_SEC)
                    + i128::from(nsec);
                sleep_until(deadline, notif_fd, notif.id, notif.pid)
            }
            _ => NotifAction::Continue,
        };
    } else {
        // timerfd_settime or timer_settime: the clock was fixed when the timer
        // was created, so look it up; it_value is at offset 16 in itimerspec.
        let clockid = if nr == libc::SYS_timerfd_settime {
            timerfd_clock(notif.pid, notif.data.args[0] as i32)
        } else {
            posix_timer_clock(notif.pid, notif.data.args[0] as i32)
        };
        if !clockid.is_some_and(is_shifted_clock) {
            return NotifAction::Continue;
        }
        let itimerspec_addr = notif.data.args[2];
        if itimerspec_addr == 0 {
            return NotifAction::Continue;
        }
        adjust_tv_sec(
            notif_fd,
            notif.id,
            notif.pid,
            itimerspec_addr + 16,
            time_offset,
        );
    }

    NotifAction::Continue
}

/// Answer a clock_nanosleep once the wall clock reaches `deadline`, in
/// nanoseconds since the epoch. The deadline is checked against the wall clock
/// again on every wakeup, so the sleep follows the clock if it is set, like
/// the kernel's. As there, a signal the thread doesn't block ends the sleep
/// with EINTR: with WAIT_KILLABLE_RECV the kernel would not deliver it before
/// the notification is answered.
fn sleep_until(deadline: i128, notif_fd: RawFd, id: u64, tid: u32) -> NotifAction {
    NotifAction::Defer(Deferred::patient(async move {
        loop {
            let left = deadline - now_nanos();
            if left <= 0 {
                return NotifAction::ReturnValue(0);
            }
            // A killed child leaves nobody to answer.
            if id_valid(notif_fd, id).is_err() || signal_pending(tid) {
                return NotifAction::Errno(libc::EINTR);
            }
            let nap = left.min(SLEEP_CHECK.as_nanos() as i128);
            tokio::time::sleep(Duration::from_nanos(nap as u64)).await;
        }
    }))
}

fn now_nanos() -> i128 {
    match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

/// Whether thread `tid` has a signal pending that it doesn't block.
fn signal_pending(tid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{tid}/status"))
        .is_ok_and(|status| unblocked_signal_pending(&status))
}

/// From a /proc/<tid>/status: a signal pending for the thread or its process
/// that the thread doesn't block.
fn unblocked_signal_pending(status: &str) -> bool {
    let mask = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
            .unwrap_or(0)
    };
    (mask("SigPnd:") | mask("ShdPnd:")) & !mask("SigBlk:") != 0
}

/// The clock of timerfd `fd`, from the `clockid:` line of its fdinfo.
fn timerfd_clock(pid: u32, fd: i32) -> Option<i64> {
    let info = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")).ok()?;
    info.lines()
        .find_map(|line| line.strip_prefix("clockid:"))
        .and_then(|v| v.trim().parse().ok())
}

/// The clock of POSIX timer `id`, from the `ClockID:` line that follows its
/// `ID:` line in /proc/<pid>/timers.
fn posix_timer_clock(pid: u32, id: i32) -> Option<i64> {
    let timers = std::fs::read_to_string(format!("/proc/{pid}/timers")).ok()?;
    parse_timer_clock(&timers, id)
}

fn parse_timer_clock(timers: &str, id: i32) -> Option<i64> {
    let mut lines = timers.lines();
    lines.find(|line| line.strip_prefix("ID:").map(str::trim) == Some(&id.to_string()))?;
    lines
        .take_while(|line| !line.starts_with("ID:"))
        .find_map(|line| line.strip_prefix("ClockID:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Read a timespec (tv_sec, tv_nsec) from child memory at `addr`.
fn read_timespec(notif_fd: RawFd, notif_id: u64, pid: u32, addr: u64) -> Option<(i64, i64)> {
    let bytes = read_child_mem(notif_fd, notif_id, pid, addr, 16).ok()?;
    if bytes.len() != 16 {
        return None;
    }
    let sec = i64::from_ne_bytes(bytes[..8].try_into().unwrap());
    let nsec = i64::from_ne_bytes(bytes[8..].try_into().unwrap());
    Some((sec, nsec))
}

/// Read tv_sec from child memory at `addr`, subtract `offset`, write back.
fn adjust_tv_sec(notif_fd: RawFd, notif_id: u64, pid: u32, addr: u64, offset: i64) {
    let bytes = match read_child_mem(notif_fd, notif_id, pid, addr, 8) {
        Ok(b) if b.len() == 8 => b,
        _ => return,
    };
    let tv_sec = i64::from_ne_bytes(bytes[..8].try_into().unwrap());
    let adjusted = tv_sec - offset;
    let _ = write_child_mem(notif_fd, notif_id, pid, addr, &adjusted.to_ne_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    #[test]
    fn test_calculate_time_offset_past() {
        // A time in the past should give a negative offset.
        let past = SystemTime::now() - Duration::from_secs(3600);
        let offset = calculate_time_offset(past);
        assert!(
            offset < 0,
            "past time should give negative offset, got {}",
            offset
        );
    }

    #[test]
    fn test_calculate_time_offset_future() {
        // A time in the future should give a positive offset.
        let future = SystemTime::now() + Duration::from_secs(3600);
        let offset = calculate_time_offset(future);
        assert!(
            offset > 0,
            "future time should give positive offset, got {}",
            offset
        );
    }

    #[test]
    fn test_calculate_time_offset_now() {
        // A time close to now should give an offset near zero.
        let now = SystemTime::now();
        let offset = calculate_time_offset(now);
        assert!(
            offset.abs() <= 2,
            "offset for 'now' should be near zero, got {}",
            offset
        );
    }

    #[test]
    fn test_calculate_time_offset_before_epoch() {
        let moon = SystemTime::UNIX_EPOCH - Duration::from_secs(14_182_980);
        let expected = -14_182_980 - epoch_secs(SystemTime::now());
        assert!((calculate_time_offset(moon) - expected).abs() <= 2);
    }

    #[test]
    fn test_epoch_secs_floors_before_epoch() {
        let t = SystemTime::UNIX_EPOCH - Duration::from_millis(1500);
        assert_eq!(epoch_secs(t), -2);
    }

    #[test]
    fn test_parse_timer_clock() {
        let timers = "ID: 0\nsignal: 14/0000000000000000\nnotify: signal/pid.7\nClockID: 1\n\
                      ID: 1\nsignal: 14/0000000000000000\nnotify: signal/pid.7\nClockID: -6\n\
                      ID: 10\nsignal: 14/0000000000000000\nnotify: signal/pid.7\nClockID: 0\n";
        assert_eq!(parse_timer_clock(timers, 0), Some(1));
        assert_eq!(parse_timer_clock(timers, 1), Some(-6));
        assert_eq!(parse_timer_clock(timers, 10), Some(0));
        assert_eq!(parse_timer_clock(timers, 2), None);
    }

    #[test]
    fn test_unblocked_signal_pending() {
        let status = |pnd: &str, shd: &str, blk: &str| {
            format!(
                "Name:\tpython3\nSigQ:\t0/63432\nSigPnd:\t{pnd}\nShdPnd:\t{shd}\n\
                 SigBlk:\t{blk}\nSigIgn:\t0000000001001000\nSigCgt:\t0000000180000202\n"
            )
        };
        let none = "0000000000000000";
        // SIGUSR1 is bit 9 (1 << (10 - 1)), SIGALRM bit 13.
        let usr1 = "0000000000000200";
        let alrm = "0000000000002000";
        assert!(!unblocked_signal_pending(&status(none, none, none)));
        assert!(unblocked_signal_pending(&status(usr1, none, none)));
        assert!(unblocked_signal_pending(&status(none, usr1, alrm)));
        assert!(!unblocked_signal_pending(&status(alrm, none, alrm)));
        assert!(!unblocked_signal_pending(&status(none, alrm, alrm)));
        assert!(!unblocked_signal_pending(""));
    }

    #[test]
    fn test_only_wall_clocks_are_shifted() {
        assert!(is_shifted_clock(libc::CLOCK_REALTIME as i64));
        assert!(is_shifted_clock(libc::CLOCK_REALTIME_COARSE as i64));
        for clock in [
            libc::CLOCK_MONOTONIC,
            libc::CLOCK_MONOTONIC_RAW,
            libc::CLOCK_BOOTTIME,
            libc::CLOCK_PROCESS_CPUTIME_ID,
            libc::CLOCK_TAI,
        ] {
            assert!(!is_shifted_clock(clock as i64), "clock {clock}");
        }
    }

    #[test]
    fn test_adjust_arithmetic() {
        // Realtime clock: vDSO adds offset, so absolute deadline is shifted.
        // Un-shifting: adjusted = original - offset
        let offset: i64 = -3600; // 1 hour in past
        let shifted_deadline: i64 = 1700000000;
        let adjusted = shifted_deadline - offset;
        assert_eq!(adjusted, 1700003600);
    }
}
