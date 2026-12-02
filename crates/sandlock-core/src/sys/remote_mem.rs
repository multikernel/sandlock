//! Reads and writes of another process's memory.
//!
//! Kernels built without CONFIG_CROSS_MEMORY_ATTACH have no
//! `process_vm_readv`/`process_vm_writev`, so on those every transfer goes
//! through `/proc/<pid>/mem` instead.

use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::OnceLock;

/// Read up to `buf.len()` bytes at `addr`, returning how many arrived.
pub(crate) fn read(pid: i32, addr: u64, buf: &mut [u8]) -> io::Result<usize> {
    if has_process_vm() {
        vm_read(pid, addr, buf)
    } else {
        proc_read(pid, addr, buf)
    }
}

/// Write up to `data.len()` bytes at `addr`, returning how many landed.
///
/// On a kernel without `process_vm_writev` the write also lands on a
/// read-only page, where the syscall would have failed with `EFAULT`.
pub(crate) fn write(pid: i32, addr: u64, data: &[u8]) -> io::Result<usize> {
    if has_process_vm() {
        vm_write(pid, addr, data)
    } else {
        proc_write(pid, addr, data)
    }
}

fn has_process_vm() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        let probe = 0u8;
        let mut out = [0u8; 1];
        let own_pid = std::process::id() as i32;
        match vm_read(own_pid, &probe as *const u8 as u64, &mut out) {
            Err(e) => e.raw_os_error() != Some(libc::ENOSYS),
            Ok(_) => true,
        }
    })
}

fn vm_read(pid: i32, addr: u64, buf: &mut [u8]) -> io::Result<usize> {
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let n = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

fn vm_write(pid: i32, addr: u64, data: &[u8]) -> io::Result<usize> {
    let local = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: data.len(),
    };
    let n = unsafe { libc::process_vm_writev(pid, &local, 1, &remote, 1, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

fn proc_read(pid: i32, addr: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mem = OpenOptions::new()
        .read(true)
        .open(format!("/proc/{pid}/mem"))?;
    mem.read_at(buf, addr).map_err(unmapped_as_efault)
}

fn proc_write(pid: i32, addr: u64, data: &[u8]) -> io::Result<usize> {
    let mem = OpenOptions::new()
        .write(true)
        .open(format!("/proc/{pid}/mem"))?;
    mem.write_at(data, addr).map_err(unmapped_as_efault)
}

/// The mem file reports an unmapped address as `EIO`; callers expect the
/// `EFAULT` that `process_vm_readv`/`process_vm_writev` give for it.
fn unmapped_as_efault(e: io::Error) -> io::Error {
    if e.raw_os_error() == Some(libc::EIO) {
        io::Error::from_raw_os_error(libc::EFAULT)
    } else {
        e
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own_pid() -> i32 {
        std::process::id() as i32
    }

    #[test]
    fn process_vm_is_detected_on_this_kernel() {
        let value = 7u8;
        let mut out = [0u8; 1];
        let direct = vm_read(own_pid(), &value as *const u8 as u64, &mut out);
        assert_eq!(has_process_vm(), direct.is_ok());
    }

    #[test]
    fn proc_read_matches_memory() {
        let value: u64 = 0xDEADBEEF_CAFEBABE;
        let mut out = [0u8; 8];
        let n = proc_read(own_pid(), &value as *const u64 as u64, &mut out).unwrap();
        assert_eq!(n, 8);
        assert_eq!(u64::from_ne_bytes(out), value);
    }

    #[test]
    fn proc_write_lands_in_memory() {
        let mut value: u64 = 0;
        let payload = 0x1234567890ABCDEFu64.to_ne_bytes();
        let n = proc_write(own_pid(), &mut value as *mut u64 as u64, &payload).unwrap();
        assert_eq!(n, 8);
        assert_eq!(
            unsafe { std::ptr::read_volatile(&value) },
            0x1234567890ABCDEF
        );
    }

    #[test]
    fn proc_read_of_unmapped_address_is_efault() {
        let mut out = [0u8; 8];
        let err = proc_read(own_pid(), 0, &mut out).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EFAULT));
    }
}
