//! C ABI bindings for sandlock-core.
//!
//! This crate exposes sandlock functionality through a C-compatible interface
//! using opaque handle patterns.  Each `*mut` / `*const` pointer returned by
//! these functions must be freed with its corresponding `_free` function.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::ptr;
use std::time::Duration;

use sandlock_core::pipeline::Stage;
use sandlock_core::sandbox::{BranchAction, SandboxBuilder};
use sandlock_core::{ExitStatus, Protection, RunResult, Sandbox, StdioMode};

pub mod handler;
pub mod logging;
pub mod notif_repr;
mod runtime;

use runtime::{block_on_runtime, build_live_runtime, build_runtime, with_runtime};

// ----------------------------------------------------------------
// Opaque wrapper types
// ----------------------------------------------------------------

/// Opaque handle wrapping a [`Sandbox`].
#[repr(C)]
pub struct sandlock_sandbox_t {
    _private: Sandbox,
}

impl sandlock_sandbox_t {
    /// Crate-private accessor used by `handler.rs` to reach the inner
    /// `Sandbox` when wiring `sandlock_run_with_handlers`. Public-API
    /// callers still go through the opaque-pointer functions in this
    /// module.
    pub(crate) fn inner(&self) -> &Sandbox {
        &self._private
    }
}

impl sandlock_result_t {
    /// Crate-private constructor used by `handler.rs` to wrap a
    /// freshly-produced [`RunResult`] in the opaque public type.
    pub(crate) fn from_run_result(rr: RunResult) -> Self {
        Self { _private: rr }
    }
}

/// Opaque handle wrapping a [`RunResult`].
#[repr(C)]
pub struct sandlock_result_t {
    _private: RunResult,
}

/// Opaque handle wrapping a [`Pipeline`].
#[allow(non_camel_case_types)]
pub struct sandlock_pipeline_t {
    stages: Vec<(Sandbox, Vec<String>)>,
}

// ----------------------------------------------------------------
// Sandbox Builder — filesystem
// ----------------------------------------------------------------

#[no_mangle]
pub extern "C" fn sandlock_sandbox_builder_new() -> *mut SandboxBuilder {
    Box::into_raw(Box::new(Sandbox::builder()))
}

/// # Safety
/// `b` and `path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_fs_read(
    b: *mut SandboxBuilder,
    path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() {
        return b;
    }
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.fs_read(path)))
}

/// # Safety
/// `b` and `path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_fs_write(
    b: *mut SandboxBuilder,
    path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() {
        return b;
    }
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.fs_write(path)))
}

/// # Safety
/// `b` and `path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_fs_deny(
    b: *mut SandboxBuilder,
    path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() {
        return b;
    }
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.fs_deny(path)))
}

/// # Safety
/// `b` and `path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_fs_storage(
    b: *mut SandboxBuilder,
    path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() {
        return b;
    }
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.fs_storage(path)))
}

/// # Safety
/// `b` must be a valid pointer. `devices` must point to `len` u32 values (or be null when len == 0).
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_gpu_devices(
    b: *mut SandboxBuilder,
    devices: *const u32,
    len: u32,
) -> *mut SandboxBuilder {
    if b.is_null() || (len > 0 && devices.is_null()) {
        return b;
    }
    let slice = if len > 0 {
        std::slice::from_raw_parts(devices, len as usize)
    } else {
        &[]
    };
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.gpu_devices(slice.to_vec())))
}

/// # Safety
/// `b` and `path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_workdir(
    b: *mut SandboxBuilder,
    path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() {
        return b;
    }
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.workdir(path)))
}

/// # Safety
/// `b` and `path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_cwd(
    b: *mut SandboxBuilder,
    path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() {
        return b;
    }
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.cwd(path)))
}

/// # Safety
/// `b` and `path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_chroot(
    b: *mut SandboxBuilder,
    path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() {
        return b;
    }
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.chroot(path)))
}

/// Run inside an image, as JSON from `sandlock_image_pull`. Its Env and
/// WorkingDir only fill what other setters leave unset.
///
/// Malformed JSON frees the builder and returns NULL, so the build fails
/// rather than the sandbox quietly running without the image's rootfs.
///
/// # Safety
/// `b` and `image_json` must be valid pointers.
#[cfg(feature = "image")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_image(
    b: *mut SandboxBuilder,
    image_json: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    let image = (!image_json.is_null())
        .then(|| {
            serde_json::from_slice::<sandlock_core::image::Image>(
                CStr::from_ptr(image_json).to_bytes(),
            )
            .ok()
        })
        .flatten();
    match image {
        Some(image) => Box::into_raw(Box::new(builder.image(&image))),
        None => ptr::null_mut(),
    }
}

/// Validate one mount pair coming in over the C ABI.
///
/// Returns `None` (meaning "add no mount") for anything that is not a pair
/// of non-empty UTF-8 strings. The usual `to_str().unwrap_or("")` degradation
/// is unsafe here specifically: an empty virtual path is a prefix of *every*
/// guest path, so `ChrootCtx::is_mounted` would match the whole tree and
/// short-circuit both `can_read` and `can_write` to true, voiding the read
/// and write allowlists. Core's `parse_mount_spec` enforces the same
/// non-empty rule for `--fs-mount` specs.
///
/// # Safety
/// Both pointers must be non-null and point at valid NUL-terminated strings.
unsafe fn mount_pair<'a>(
    virtual_path: *const c_char,
    host_path: *const c_char,
) -> Option<(&'a str, &'a str)> {
    let vp = CStr::from_ptr(virtual_path).to_str().ok()?;
    let hp = CStr::from_ptr(host_path).to_str().ok()?;
    if vp.is_empty() || hp.is_empty() {
        return None;
    }
    Some((vp, hp))
}

/// Add a filesystem mount mapping (virtual_path -> host_path).
///
/// Both paths must be non-empty UTF-8; anything else is ignored and adds no
/// mount (an empty virtual path would match every guest path).
///
/// # Safety
/// `b`, `virtual_path`, and `host_path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_fs_mount(
    b: *mut SandboxBuilder,
    virtual_path: *const c_char,
    host_path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || virtual_path.is_null() || host_path.is_null() {
        return b;
    }
    let Some((vp, hp)) = mount_pair(virtual_path, host_path) else {
        return b;
    };
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.fs_mount(vp, hp)))
}

/// Add a read-only filesystem mount mapping (virtual_path -> host_path).
///
/// Same mapping as [`sandlock_sandbox_builder_fs_mount`], but a write that
/// resolves to a path under `virtual_path` is denied with `EACCES` (reads,
/// exec and directory listing still go through), and that denial wins over any
/// broader writable rule such as a read-write rootfs granting `/`.
///
/// The marking is enforced per resolved path, not per inode: a guest that also
/// holds a writable mount on the same host filesystem can hard-link a file out
/// of the read-only mount and then write through the alias. Treat this as a
/// mount-shaped access rule, not as an immutability guarantee for the host
/// files behind it.
///
/// Mount mappings (and therefore this read-only marking) are only enforced
/// when [`sandlock_sandbox_builder_chroot`] is also set; without a chroot this
/// call has no effect on the guest's filesystem view.
///
/// Both paths must be non-empty UTF-8; anything else is ignored and adds no
/// mount (an empty virtual path would match every guest path).
///
/// # Safety
/// `b`, `virtual_path`, and `host_path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_fs_mount_ro(
    b: *mut SandboxBuilder,
    virtual_path: *const c_char,
    host_path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || virtual_path.is_null() || host_path.is_null() {
        return b;
    }
    let Some((vp, hp)) = mount_pair(virtual_path, host_path) else {
        return b;
    };
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.fs_mount_ro(vp, hp)))
}

/// Set the COW branch action on successful exit.
/// `action`: 0 = Commit, 1 = Abort, 2 = Keep, 3 = Defer. Any other value
/// frees the builder and returns null, so the eventual build fails rather
/// than guessing an action that may write into the workdir.
///
/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_on_exit(
    b: *mut SandboxBuilder,
    action: u8,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    match try_branch_action_from_raw(action) {
        Some(action) => Box::into_raw(Box::new(builder.on_exit(action))),
        None => ptr::null_mut(),
    }
}

/// Set the COW branch action on error exit.
/// `action`: 0 = Commit, 1 = Abort, 2 = Keep, 3 = Defer. Any other value
/// frees the builder and returns null, so the eventual build fails rather
/// than guessing an action that may write into the workdir.
///
/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_on_error(
    b: *mut SandboxBuilder,
    action: u8,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    match try_branch_action_from_raw(action) {
        Some(action) => Box::into_raw(Box::new(builder.on_error(action))),
        None => ptr::null_mut(),
    }
}

fn try_branch_action_from_raw(raw: u8) -> Option<BranchAction> {
    match raw {
        0 => Some(BranchAction::Commit),
        1 => Some(BranchAction::Abort),
        2 => Some(BranchAction::Keep),
        3 => Some(BranchAction::Defer),
        _ => None,
    }
}

// ----------------------------------------------------------------
// Sandbox Builder — resource limits
// ----------------------------------------------------------------

/// `size` uses the CLI and profile grammar, e.g. "512M". A value that does not
/// parse fails the build with the reason; a null `size` returns null.
///
/// # Safety
/// `b` must be a valid builder pointer; `size` a NUL-terminated string or null.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_max_memory(
    b: *mut SandboxBuilder,
    size: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    if size.is_null() {
        return ptr::null_mut();
    }
    let size = CStr::from_ptr(size).to_string_lossy();
    Box::into_raw(Box::new(builder.max_memory_spec(&size)))
}

/// `size` uses the CLI and profile grammar, e.g. "10G". A value that does not
/// parse fails the build with the reason; a null `size` returns null.
///
/// # Safety
/// `b` must be a valid builder pointer; `size` a NUL-terminated string or null.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_max_disk(
    b: *mut SandboxBuilder,
    size: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    if size.is_null() {
        return ptr::null_mut();
    }
    let size = CStr::from_ptr(size).to_string_lossy();
    Box::into_raw(Box::new(builder.max_disk_spec(&size)))
}

/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_max_processes(
    b: *mut SandboxBuilder,
    n: u32,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.max_processes(n)))
}

/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_max_cpu(
    b: *mut SandboxBuilder,
    pct: u8,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.max_cpu(pct)))
}

/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_num_cpus(
    b: *mut SandboxBuilder,
    n: u32,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.num_cpus(n)))
}

/// # Safety
/// `b` must be a valid builder pointer.  `cores` must point to `len` u32 values.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_cpu_cores(
    b: *mut SandboxBuilder,
    cores: *const u32,
    len: u32,
) -> *mut SandboxBuilder {
    if b.is_null() || (len > 0 && cores.is_null()) {
        return b;
    }
    let slice = if len > 0 {
        std::slice::from_raw_parts(cores, len as usize)
    } else {
        &[]
    };
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.cpu_cores(slice.to_vec())))
}

// ----------------------------------------------------------------
// Sandbox Builder — network
// ----------------------------------------------------------------

/// Append a `--net-allow` endpoint rule. `spec` is `host:port[,port,...]`,
/// `:port`, or `*:port`. Spec is validated when the policy is built;
/// invalid specs surface as a build error.
///
/// # Safety
/// `b` and `spec` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_net_allow(
    b: *mut SandboxBuilder,
    spec: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || spec.is_null() {
        return b;
    }
    let spec = CStr::from_ptr(spec).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.net_allow(spec)))
}

/// # Safety
/// `b` and `spec` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_net_deny(
    b: *mut SandboxBuilder,
    spec: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || spec.is_null() {
        return b;
    }
    let spec = CStr::from_ptr(spec).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.net_deny(spec)))
}

/// Append a `--net-allow-bind` port spec: a comma-separated list of single
/// ports / inclusive `lo-hi` ranges, or the `"*"` wildcard to allow binding
/// any TCP port. Spec is validated when the policy is built; invalid specs
/// (including `"*"` mixed with port lists) surface as a build error.
///
/// # Safety
/// `b` and `spec` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_net_allow_bind(
    b: *mut SandboxBuilder,
    spec: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || spec.is_null() {
        return b;
    }
    let spec = CStr::from_ptr(spec).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.net_allow_bind(spec)))
}

/// Append a `--net-deny-bind` port spec: a comma-separated list of single
/// ports / inclusive `lo-hi` ranges. The `"*"` wildcard is not accepted on
/// the deny side. Spec is validated when the policy is built; invalid specs
/// surface as a build error.
///
/// # Safety
/// `b` and `spec` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_net_deny_bind(
    b: *mut SandboxBuilder,
    spec: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || spec.is_null() {
        return b;
    }
    let spec = CStr::from_ptr(spec).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.net_deny_bind(spec)))
}

/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_port_remap(
    b: *mut SandboxBuilder,
    v: bool,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.port_remap(v)))
}

// Protocol gating (UDP, kernel ping socket) is expressed via
// `net_allow` rule schemes (`udp://`, `icmp://`) rather than separate
// FFI booleans. There is no `allow_udp` / `allow_icmp` setter.
// Sandlock does not expose raw ICMP — SOCK_RAW is unconditionally
// denied at the seccomp layer.

/// Run the sandboxed process as `uid`/`gid` via a single-entry user namespace
/// map (no host privilege required).
///
/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_user(
    b: *mut SandboxBuilder,
    uid: u32,
    gid: u32,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.user(uid, gid)))
}

// ----------------------------------------------------------------
// Sandbox Builder — HTTP ACL
// ----------------------------------------------------------------

/// # Safety
/// `b` and `rule` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_http_allow(
    b: *mut SandboxBuilder,
    rule: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || rule.is_null() {
        return b;
    }
    let rule = CStr::from_ptr(rule).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.http_allow(rule)))
}

/// # Safety
/// `b` and `rule` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_http_deny(
    b: *mut SandboxBuilder,
    rule: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || rule.is_null() {
        return b;
    }
    let rule = CStr::from_ptr(rule).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.http_deny(rule)))
}

/// # Safety
/// `b` must be a valid pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_http_port(
    b: *mut SandboxBuilder,
    port: u16,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.http_port(port)))
}

/// # Safety
/// `b` and `path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_http_ca(
    b: *mut SandboxBuilder,
    path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() {
        return b;
    }
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.http_ca(path)))
}

/// # Safety
/// `b` and `path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_http_key(
    b: *mut SandboxBuilder,
    path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() {
        return b;
    }
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.http_key(path)))
}

/// # Safety
/// `b` and `path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_http_inject_ca(
    b: *mut SandboxBuilder,
    path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() {
        return b;
    }
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.http_inject_ca(path)))
}

/// # Safety
/// `b` and `path` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_http_ca_out(
    b: *mut SandboxBuilder,
    path: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() {
        return b;
    }
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.http_ca_out(path)))
}

// ----------------------------------------------------------------
// Sandbox Builder — isolation & determinism
// ----------------------------------------------------------------

/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_random_seed(
    b: *mut SandboxBuilder,
    seed: u64,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.random_seed(seed)))
}

/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_clean_env(
    b: *mut SandboxBuilder,
    v: bool,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.clean_env(v)))
}

/// # Safety
/// `b`, `key`, and `value` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_env_var(
    b: *mut SandboxBuilder,
    key: *const c_char,
    value: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || key.is_null() || value.is_null() {
        return b;
    }
    let key = CStr::from_ptr(key).to_str().unwrap_or("");
    let value = CStr::from_ptr(value).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.env_var(key, value)))
}

/// An unknown `field` or an oversized `value` fails the build.
///
/// # Safety
/// `b`, `field`, and `value` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_uname(
    b: *mut SandboxBuilder,
    field: *const c_char,
    value: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || field.is_null() || value.is_null() {
        return b;
    }
    let field = CStr::from_ptr(field).to_str().unwrap_or("");
    let value = CStr::from_ptr(value).to_str().unwrap_or("");
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.uname(field, value)))
}

/// `timestamp` is RFC 3339 with an offset, e.g. "2000-01-01T00:00:00Z". A value
/// that does not parse fails the build with the reason; null returns null.
///
/// # Safety
/// `b` must be a valid builder pointer; `timestamp` a NUL-terminated string
/// or null.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_time_start(
    b: *mut SandboxBuilder,
    timestamp: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    if timestamp.is_null() {
        return ptr::null_mut();
    }
    let timestamp = CStr::from_ptr(timestamp).to_string_lossy();
    Box::into_raw(Box::new(builder.time_start_spec(&timestamp)))
}

/// Stop the wall clock at `timestamp`, RFC 3339 with an offset. Exclusive
/// with `sandlock_sandbox_builder_time_start`. A value that does not parse
/// fails the build with the reason; null returns null.
///
/// # Safety
/// `b` must be a valid builder pointer; `timestamp` a NUL-terminated string
/// or null.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_time_freeze(
    b: *mut SandboxBuilder,
    timestamp: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    if timestamp.is_null() {
        return ptr::null_mut();
    }
    let timestamp = CStr::from_ptr(timestamp).to_string_lossy();
    Box::into_raw(Box::new(builder.time_freeze_spec(&timestamp)))
}

/// # Safety
/// `b` must be a valid builder pointer. `names` is a comma-separated NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_extra_deny_syscalls(
    b: *mut SandboxBuilder,
    names: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || names.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    let s = CStr::from_ptr(names).to_str().unwrap_or("");
    let calls: Vec<String> = s
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    Box::into_raw(Box::new(builder.extra_deny_syscalls(calls)))
}

/// # Safety
/// `b` must be a valid builder pointer. `names` is a comma-separated NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_extra_allow_syscalls(
    b: *mut SandboxBuilder,
    names: *const c_char,
) -> *mut SandboxBuilder {
    if b.is_null() || names.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    let s = CStr::from_ptr(names).to_str().unwrap_or("");
    let names: Vec<String> = s
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    Box::into_raw(Box::new(builder.extra_allow_syscalls(names)))
}

/// Resolve a syscall name (e.g. `"openat"`) to its kernel syscall
/// number for the host architecture.
///
/// Intended for filling a `sandlock_handler_registration_t`'s
/// `syscall_nr` without hard-coding architecture-specific numbers.
///
/// Returns the syscall number on success, or `-1` if `name` is NULL,
/// is not valid UTF-8, or names a syscall sandlock does not know. The
/// resolvable set covers the syscalls sandlock filters or supervises;
/// syscalls outside that set (e.g. `getpid`) return `-1` and must be
/// registered by raw number.
///
/// # Safety
/// `name` must be NULL or a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn sandlock_syscall_nr(name: *const c_char) -> i64 {
    if name.is_null() {
        return -1;
    }
    let name = match CStr::from_ptr(name).to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };
    match sandlock_core::seccomp::syscall::syscall_name_to_nr(name) {
        Some(nr) => i64::from(nr),
        None => -1,
    }
}

/// Set this instance's registration for discovery and control by name.
/// Defaults to true; false skips the name claim and control socket.
/// This setting is not serialized as policy.
///
/// # Safety
/// `b` must be a valid builder pointer or NULL.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_registration(
    b: *mut SandboxBuilder,
    enabled: bool,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.registration(enabled)))
}

/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_max_open_files(
    b: *mut SandboxBuilder,
    n: c_uint,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.max_open_files(n)))
}

/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_no_randomize_memory(
    b: *mut SandboxBuilder,
    v: bool,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.no_randomize_memory(v)))
}

/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_no_huge_pages(
    b: *mut SandboxBuilder,
    v: bool,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.no_huge_pages(v)))
}

/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_no_coredump(
    b: *mut SandboxBuilder,
    v: bool,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.no_coredump(v)))
}

/// # Safety
/// `b` must be a valid builder pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_deterministic_dirs(
    b: *mut SandboxBuilder,
    v: bool,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.deterministic_dirs(v)))
}

// ----------------------------------------------------------------
// Sandbox Builder — Landlock protections
// ----------------------------------------------------------------

/// C ABI discriminants mirroring [`sandlock_core::Protection`].
///
/// The Rust entry-points below accept the discriminant as a `u32`
/// (rather than a `#[repr(C)]` enum) so that an out-of-range value
/// from a C or Python caller is rejected at the boundary instead of
/// reaching a Rust `match` over an enum and producing undefined
/// behaviour.
///
/// New protections are appended at higher values; old discriminants
/// are never reused.
const PROT_FS_REFER: u32 = 0;
const PROT_FS_TRUNCATE: u32 = 1;
const PROT_NET_TCP: u32 = 2;
const PROT_FS_IOCTL_DEV: u32 = 3;
const PROT_SIGNAL_SCOPE: u32 = 4;
const PROT_ABSTRACT_UNIX_SOCKET_SCOPE: u32 = 5;

/// Convert a raw discriminant into a `Protection`, returning `None`
/// for values not in the known range. Centralises the validation that
/// guards every C-ABI entry-point.
fn try_protection_from_raw(raw: u32) -> Option<Protection> {
    match raw {
        PROT_FS_REFER => Some(Protection::FsRefer),
        PROT_FS_TRUNCATE => Some(Protection::FsTruncate),
        PROT_NET_TCP => Some(Protection::NetTcp),
        PROT_FS_IOCTL_DEV => Some(Protection::FsIoctlDev),
        PROT_SIGNAL_SCOPE => Some(Protection::SignalScope),
        PROT_ABSTRACT_UNIX_SOCKET_SCOPE => Some(Protection::AbstractUnixSocketScope),
        _ => None,
    }
}

/// Per-protection minimum Landlock ABI version required by the host
/// kernel for this protection to be available.
///
/// Returns `0` for any `protection` value that is not a known
/// discriminant — `0` is below every real `min_abi()` (which start at
/// `2`), so callers can use it as an "unknown protection" sentinel
/// without colliding with a valid version number.
#[no_mangle]
pub extern "C" fn sandlock_protection_min_abi(protection: u32) -> u32 {
    match try_protection_from_raw(protection) {
        Some(p) => p.min_abi(),
        None => 0,
    }
}

/// Mark `protection` as degradable on the builder: enforced when the
/// host kernel supports it, silently skipped otherwise.
///
/// Returns the (possibly relocated) builder pointer, mirroring the
/// move-semantics convention used by every other
/// `sandlock_sandbox_builder_*` setter. A null `b` is returned
/// unchanged. An unknown `protection` discriminant is treated as a
/// no-op: the builder is returned untouched.
///
/// # Safety
/// `b` must be a valid builder pointer returned by
/// `sandlock_sandbox_builder_new` (or a previous builder setter) and
/// not freed.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_allow_degraded(
    b: *mut SandboxBuilder,
    protection: u32,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let p = match try_protection_from_raw(protection) {
        Some(p) => p,
        None => return b,
    };
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.allow_degraded(p)))
}

/// Mark `protection` as disabled on the builder: never enforced, even
/// on a host kernel that supports it.
///
/// Returns the (possibly relocated) builder pointer, mirroring the
/// move-semantics convention used by every other
/// `sandlock_sandbox_builder_*` setter. A null `b` is returned
/// unchanged. An unknown `protection` discriminant is treated as a
/// no-op: the builder is returned untouched.
///
/// # Safety
/// `b` must be a valid builder pointer returned by
/// `sandlock_sandbox_builder_new` (or a previous builder setter) and
/// not freed.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_disable(
    b: *mut SandboxBuilder,
    protection: u32,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let p = match try_protection_from_raw(protection) {
        Some(p) => p,
        None => return b,
    };
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.disable(p)))
}

// ----------------------------------------------------------------
// Sandbox Builder — build & free
// ----------------------------------------------------------------

/// Consume the builder and produce a policy.
/// On success, `*err` is 0 and a non-null policy pointer is returned.
/// On failure, `*err` is -1, null is returned, and `*err_msg` (if
/// non-null) is set to a heap-allocated C string describing the
/// error. The caller must release that string with
/// [`sandlock_string_free`]. Pass `null` for `err_msg` to discard.
///
/// # Safety
/// `b` must be a valid builder pointer. `err` and `err_msg` may both
/// be null. When `err_msg` is non-null, it must point to writable
/// storage for one `*mut c_char`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_build(
    b: *mut SandboxBuilder,
    err: *mut c_int,
    err_msg: *mut *mut c_char,
) -> *mut sandlock_sandbox_t {
    if !err_msg.is_null() {
        *err_msg = ptr::null_mut();
    }
    if b.is_null() {
        // Null-builder is a programmer error in the binding layer,
        // not a policy-validation failure. We surface the err code
        // but deliberately leave err_msg null — there is no
        // user-actionable message and inventing one here would
        // require a hard-coded literal living in the wrong layer.
        if !err.is_null() {
            *err = -1;
        }
        return ptr::null_mut();
    }
    let builder = *Box::from_raw(b);
    match builder.build() {
        Ok(policy) => {
            if !err.is_null() {
                *err = 0;
            }
            Box::into_raw(Box::new(sandlock_sandbox_t { _private: policy }))
        }
        Err(e) => {
            if !err.is_null() {
                *err = -1;
            }
            if !err_msg.is_null() {
                // CString::new fails only on embedded NULs; thiserror
                // Display impls don't produce NULs in this codebase,
                // so on the impossible failure we leave err_msg null
                // rather than substituting an invented string.
                if let Ok(c) = CString::new(format!("{}", e)) {
                    *err_msg = c.into_raw();
                }
            }
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `p` must be null or a valid pointer from `sandlock_sandbox_build`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_free(p: *mut sandlock_sandbox_t) {
    if !p.is_null() {
        drop(Box::from_raw(p));
    }
}

// ----------------------------------------------------------------
// Confine current process
// ----------------------------------------------------------------

/// Confine the calling process with Landlock filesystem rules.
/// This is irreversible. Returns 0 on success, -1 on error.
///
/// # Safety
/// `policy` must be a valid policy pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_confine(policy: *const sandlock_sandbox_t) -> c_int {
    if policy.is_null() {
        return -1;
    }
    let policy = &(*policy)._private;
    let confinement = match sandlock_core::sandbox::Confinement::try_from(policy) {
        Ok(c) => c,
        Err(_) => return -1,
    };
    match sandlock_core::confine(&confinement) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

// ----------------------------------------------------------------
// Run
// ----------------------------------------------------------------

/// Run a command with captured stdout/stderr. Returns a result handle.
///
/// # Safety
/// `policy` must be a valid policy pointer. `name` may be NULL to
/// auto-generate a sandbox name, or a valid NUL-terminated string.
/// `argv` must point to `argc` C strings.
#[no_mangle]
pub unsafe extern "C" fn sandlock_run(
    policy: *const sandlock_sandbox_t,
    name: *const c_char,
    argv: *const *const c_char,
    argc: c_uint,
) -> *mut sandlock_result_t {
    if policy.is_null() || argv.is_null() {
        return ptr::null_mut();
    }
    let policy = &(*policy)._private;
    let name = match optional_name(name) {
        Ok(name) => name,
        Err(_) => return ptr::null_mut(),
    };
    let args = read_argv(argv, argc);
    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

    let mut sb = match name {
        Some(ref n) => policy.clone().with_name(n.clone()),
        None => policy.clone(),
    };
    match with_runtime(|rt| rt.block_on(sb.run(&arg_refs))) {
        Some(Ok(result)) => Box::into_raw(Box::new(sandlock_result_t { _private: result })),
        _ => ptr::null_mut(),
    }
}

// ----------------------------------------------------------------
// Sandbox handle (create / start / wait — for pause/resume via PID)
// ----------------------------------------------------------------

/// Opaque handle for a live sandbox.
///
/// Owns both the Sandbox and a small Tokio runtime that drives its
/// supervisor. Live handles need a runtime whose spawned tasks keep
/// progressing after `sandlock_start` returns.
#[allow(non_camel_case_types)]
pub struct sandlock_handle_t {
    sandbox: Sandbox,
    runtime: tokio::runtime::Runtime,
    // Beside the Sandbox so signals need no access to it during a wait.
    controller: Option<sandlock_core::Controller>,
}

/// Shared entry-point prologue for the create/popen family: validate the
/// pointers, parse the optional name and argv, build the requested runtime,
/// and apply the name to a cloned policy. Returns the owned
/// `(Sandbox, Runtime, args)` triple, or `None` on any invalid input or
/// runtime-build failure (callers map `None` to a null handle).
///
/// The tail stays with each caller: `sandlock_create*` drive `sb.create()`,
/// `sandlock_popen` drives `sb.popen()` + fd hand-off. Factoring the prologue
/// here keeps null/name/argv/runtime handling from drifting between them.
///
/// # Safety
/// `policy` must be a valid policy pointer. `name` may be NULL to
/// auto-generate a sandbox name, or a valid NUL-terminated string.
/// `argv` must point to `argc` C strings.
unsafe fn prepare(
    policy: *const sandlock_sandbox_t,
    name: *const c_char,
    argv: *const *const c_char,
    argc: c_uint,
    build_rt: fn() -> Option<tokio::runtime::Runtime>,
) -> Option<(Sandbox, tokio::runtime::Runtime, Vec<String>)> {
    if policy.is_null() || argv.is_null() {
        return None;
    }
    let policy = &(*policy)._private;
    let name = optional_name(name).ok()?;
    let args = read_argv(argv, argc);
    let rt = build_rt()?;
    let sb = match name {
        Some(ref n) => policy.clone().with_name(n.clone()),
        None => policy.clone(),
    };
    Some((sb, rt, args))
}

/// Fork the child and install policy; the child is parked between policy
/// install and execve. Returns a live handle. Call `sandlock_start` to
/// release the child to execve.
///
/// # Safety
/// `policy` must be a valid policy pointer. `name` may be NULL to
/// auto-generate a sandbox name, or a valid NUL-terminated string.
/// `argv` must point to `argc` C strings.
unsafe fn sandlock_create_with_runtime(
    policy: *const sandlock_sandbox_t,
    name: *const c_char,
    argv: *const *const c_char,
    argc: c_uint,
    build_rt: fn() -> Option<tokio::runtime::Runtime>,
) -> *mut sandlock_handle_t {
    let (mut sb, rt, args) = match prepare(policy, name, argv, argc, build_rt) {
        Some(t) => t,
        None => return ptr::null_mut(),
    };
    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

    if !matches!(block_on_runtime(&rt, sb.create(&arg_refs)), Some(Ok(()))) {
        return ptr::null_mut();
    }

    Box::into_raw(Box::new(sandlock_handle_t {
        controller: sb.controller().ok(),
        sandbox: sb,
        runtime: rt,
    }))
}

#[no_mangle]
pub unsafe extern "C" fn sandlock_create(
    policy: *const sandlock_sandbox_t,
    name: *const c_char,
    argv: *const *const c_char,
    argc: c_uint,
) -> *mut sandlock_handle_t {
    sandlock_create_with_runtime(policy, name, argv, argc, build_live_runtime)
}

/// Create a sandbox handle for immediate start+wait use on the calling
/// FFI thread. Unlike `sandlock_create`, this uses the thread-local
/// `current_thread` runtime and does not create Tokio worker threads.
///
/// This is intended for blocking one-shot wrappers that call
/// `sandlock_start` and `sandlock_handle_wait*` immediately from the
/// same thread. Long-lived handles should use `sandlock_create` so the
/// supervisor keeps progressing between FFI calls.
///
/// # Safety
/// Same constraints as `sandlock_create`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_create_for_run(
    policy: *const sandlock_sandbox_t,
    name: *const c_char,
    argv: *const *const c_char,
    argc: c_uint,
) -> *mut sandlock_handle_t {
    sandlock_create_with_runtime(policy, name, argv, argc, build_runtime)
}

/// Map a raw `StdioMode` discriminant (0=inherit, 1=piped, 2=null) to the enum.
/// Returns `None` for any other value so callers can reject it loudly.
fn stdio_mode_from_raw(v: u32) -> Option<StdioMode> {
    match v {
        0 => Some(StdioMode::Inherit),
        1 => Some(StdioMode::Piped),
        2 => Some(StdioMode::Null),
        _ => None,
    }
}

/// Write `fd` through `out` if non-null; otherwise close it (a piped stream
/// whose fd the caller did not ask for must not leak).
unsafe fn write_or_close_fd(out: *mut c_int, fd: c_int) {
    if out.is_null() {
        if fd >= 0 {
            libc::close(fd);
        }
    } else {
        *out = fd;
    }
}

/// Spawn a confined process with per-stream stdio wiring and return a live
/// handle (the streaming counterpart of `sandlock_create` + `sandlock_start`).
///
/// `stdin_mode`/`stdout_mode`/`stderr_mode` are `StdioMode` discriminants
/// (0=inherit, 1=piped, 2=null). For each stream set to *piped*, the matching
/// `out_*_fd` receives an owned fd the caller must `close()`; for inherit/null
/// it receives -1. Pass null for an `out_*_fd` to discard that fd (it is closed
/// rather than leaked). Returns null on error (unknown mode, build/fork
/// failure) with every `out_*_fd` left -1.
///
/// The handle uses a multi-threaded runtime so the seccomp supervisor keeps
/// pumping while the caller does blocking IO on the returned fds. Wait for the
/// process with `sandlock_handle_wait`, terminate with `sandlock_handle_kill`,
/// and release with `sandlock_handle_free`.
///
/// Deadlock warning: a piped fd is yours once returned — `close()` a piped
/// `out_stdin_fd` *before* `sandlock_handle_wait`, or a child that reads to EOF
/// (e.g. `cat`) never exits and the wait blocks forever. Likewise drain a piped
/// `out_stdout_fd`/`out_stderr_fd` before waiting: a child that fills the pipe
/// buffer blocks on write and never reaches exit.
///
/// # Safety
/// As `sandlock_create`; `out_*_fd` must each be null or a valid `*mut c_int`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_popen(
    policy: *const sandlock_sandbox_t,
    name: *const c_char,
    argv: *const *const c_char,
    argc: c_uint,
    stdin_mode: u32,
    stdout_mode: u32,
    stderr_mode: u32,
    out_stdin_fd: *mut c_int,
    out_stdout_fd: *mut c_int,
    out_stderr_fd: *mut c_int,
) -> *mut sandlock_handle_t {
    use std::os::fd::IntoRawFd;

    if !out_stdin_fd.is_null() {
        *out_stdin_fd = -1;
    }
    if !out_stdout_fd.is_null() {
        *out_stdout_fd = -1;
    }
    if !out_stderr_fd.is_null() {
        *out_stderr_fd = -1;
    }

    let (stdin, stdout, stderr) = match (
        stdio_mode_from_raw(stdin_mode),
        stdio_mode_from_raw(stdout_mode),
        stdio_mode_from_raw(stderr_mode),
    ) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => {
            // Fail loud, not into an indistinguishable NULL: name the offending
            // discriminant(s) so the binding author sees why the handle is null.
            log::error!(
                "sandlock_popen rejected an unknown StdioMode \
                 (stdin={stdin_mode}, stdout={stdout_mode}, stderr={stderr_mode}); \
                 valid values are 0=inherit, 1=piped, 2=null"
            );
            return ptr::null_mut();
        }
    };
    // Shared prologue (null/name/argv/runtime) via `prepare`; popen keeps its own
    // `sb.popen()` + fd-handoff tail. build_live_runtime: the multi-threaded
    // runtime keeps the seccomp supervisor pumping during the caller's blocking IO.
    let (mut sb, rt, args) = match prepare(policy, name, argv, argc, build_live_runtime) {
        Some(t) => t,
        None => return ptr::null_mut(),
    };
    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

    // popen returns a Process borrowing `sb`; take the owned fds and let it drop
    // so `sb` can move into the handle. The process keeps running (owned by `sb`).
    // Return OwnedFds (not raw ints) from the future: on the Err/None branch
    // below they drop-close themselves instead of leaking a dangling raw fd.
    let owned = block_on_runtime(&rt, async {
        let mut proc = sb.popen(&arg_refs, stdin, stdout, stderr).await?;
        Ok::<_, sandlock_core::SandlockError>((
            proc.take_stdin(),
            proc.take_stdout(),
            proc.take_stderr(),
        ))
    });
    let (in_fd, out_fd, err_fd) = match owned {
        Some(Ok(t)) => t,
        _ => return ptr::null_mut(),
    };
    // Convert to raw only on the infallible side of the match.
    write_or_close_fd(out_stdin_fd, in_fd.map(|f| f.into_raw_fd()).unwrap_or(-1));
    write_or_close_fd(out_stdout_fd, out_fd.map(|f| f.into_raw_fd()).unwrap_or(-1));
    write_or_close_fd(out_stderr_fd, err_fd.map(|f| f.into_raw_fd()).unwrap_or(-1));

    Box::into_raw(Box::new(sandlock_handle_t {
        controller: sb.controller().ok(),
        sandbox: sb,
        runtime: rt,
    }))
}

/// Release a previously `sandlock_create`d child to execve. Returns 0 on
/// success, -1 on error.
///
/// # Safety
/// `h` must be a valid handle from `sandlock_create`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_start(h: *mut sandlock_handle_t) -> c_int {
    if h.is_null() {
        return -1;
    }
    let h = &mut *h;
    if h.sandbox.start().is_err() {
        return -1;
    }
    0
}

/// Get the child PID. Returns 0 if not available.
///
/// # Safety
/// `h` must be a valid handle from `sandlock_create`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_pid(h: *const sandlock_handle_t) -> i32 {
    if h.is_null() {
        return 0;
    }
    handle_controller(h).and_then(|c| c.pid()).unwrap_or(0)
}

/// Send SIGKILL to every process group of the session. Idempotent: a session
/// whose processes already exited is not an error. Returns 0 on success, -1
/// on error. Safe to call while another thread is blocked in
/// `sandlock_handle_wait`.
///
/// # Safety
/// `h` must be a valid handle from `sandlock_create` / `sandlock_popen`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_kill(h: *mut sandlock_handle_t) -> c_int {
    match handle_controller(h).map(|c| c.kill()) {
        Some(Ok(())) => 0,
        _ => -1,
    }
}

/// Send SIGSTOP to every process group of the session. Returns 0 on success,
/// -1 on error. Safe to call while another thread is blocked in
/// `sandlock_handle_wait`.
///
/// # Safety
/// `h` must be a valid handle from `sandlock_create` / `sandlock_popen`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_pause(h: *mut sandlock_handle_t) -> c_int {
    match handle_controller(h).map(|c| c.pause()) {
        Some(Ok(())) => 0,
        _ => -1,
    }
}

/// Send SIGCONT to every process group of the session. Returns 0 on success,
/// -1 on error. Safe to call while another thread is blocked in
/// `sandlock_handle_wait`.
///
/// # Safety
/// `h` must be a valid handle from `sandlock_create` / `sandlock_popen`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_resume(h: *mut sandlock_handle_t) -> c_int {
    match handle_controller(h).map(|c| c.resume()) {
        Some(Ok(())) => 0,
        _ => -1,
    }
}

/// Sorted ids of the session's process groups that still have members, as a
/// JSON array. Free with `sandlock_string_free`. Returns null on error. Safe
/// to call while another thread is blocked in `sandlock_handle_wait`.
///
/// # Safety
/// `h` must be a valid handle from `sandlock_create` / `sandlock_popen`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_process_groups(
    h: *const sandlock_handle_t,
) -> *mut c_char {
    match handle_controller(h).map(|c| c.process_groups()) {
        Some(Ok(groups)) => CString::new(serde_json::to_string(&groups).unwrap_or_default())
            .map(CString::into_raw)
            .unwrap_or(ptr::null_mut()),
        _ => ptr::null_mut(),
    }
}

unsafe fn handle_controller<'a>(
    h: *const sandlock_handle_t,
) -> Option<&'a sandlock_core::Controller> {
    if h.is_null() {
        None
    } else {
        (*h).controller.as_ref()
    }
}

/// Wait for the main process; background jobs stay supervised. Returns 0 and
/// a status-only result in `*status`, 1 if `timeout_ms` (0 waits forever)
/// elapsed first and the session is untouched, or -1 on error.
///
/// For a `sandlock_popen` handle, close a piped `out_stdin_fd` and drain any
/// piped `out_stdout_fd`/`out_stderr_fd` while waiting, or a child that reads
/// to EOF or fills a pipe buffer never exits.
///
/// # Safety
/// `h` must be a valid handle, `status` a valid pointer, and no other call on
/// `h` except kill, pause, resume and process_groups may run concurrently.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_wait(
    h: *mut sandlock_handle_t,
    timeout_ms: u64,
    status: *mut *mut sandlock_result_t,
) -> c_int {
    handle_wait(h, timeout_ms, status, false)
}

/// Like `sandlock_handle_wait`, but also waits until every background job
/// has exited, so a following `sandlock_handle_shutdown` has nothing to kill.
///
/// # Safety
/// As for `sandlock_handle_wait`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_join(
    h: *mut sandlock_handle_t,
    timeout_ms: u64,
    status: *mut *mut sandlock_result_t,
) -> c_int {
    handle_wait(h, timeout_ms, status, true)
}

unsafe fn handle_wait(
    h: *mut sandlock_handle_t,
    timeout_ms: u64,
    status: *mut *mut sandlock_result_t,
    join: bool,
) -> c_int {
    if h.is_null() || status.is_null() {
        return -1;
    }
    *status = ptr::null_mut();
    let sandbox = &mut (*h).sandbox;
    let outcome = block_on_runtime(&(*h).runtime, async {
        let done = async {
            if join {
                sandbox.join().await
            } else {
                sandbox.wait().await
            }
        };
        if timeout_ms == 0 {
            done.await.map(Some)
        } else {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), done).await {
                Ok(r) => r.map(Some),
                Err(_) => Ok(None),
            }
        }
    });
    match outcome {
        Some(Ok(Some(exit_status))) => {
            *status = Box::into_raw(Box::new(sandlock_result_t {
                _private: RunResult {
                    exit_status,
                    stdout: None,
                    stderr: None,
                    changes: Vec::new(),
                },
            }));
            0
        }
        Some(Ok(None)) => 1,
        _ => -1,
    }
}

/// Kill what is left of the session, wait until it has no process, and return
/// main's status with the captured output and filesystem changes. Returns
/// null on error.
///
/// # Safety
/// `h` must be a valid handle, and no other call on `h` may run concurrently.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_shutdown(
    h: *mut sandlock_handle_t,
) -> *mut sandlock_result_t {
    if h.is_null() {
        return ptr::null_mut();
    }
    let h = &mut *h;
    match block_on_runtime(&h.runtime, h.sandbox.shutdown()) {
        Some(Ok(result)) => Box::into_raw(Box::new(sandlock_result_t { _private: result })),
        _ => ptr::null_mut(),
    }
}

/// Get virtual-to-real port mappings per protocol as a JSON string
/// (e.g. `{"tcp":{"80":9001},"udp":{"53":9002}}`).
/// Returns a C string that must be freed with `sandlock_string_free`.
/// Returns null if port_remap is not active or no ports are mapped.
///
/// # Safety
/// `h` must be a valid handle from `sandlock_create`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_port_mappings(h: *const sandlock_handle_t) -> *mut c_char {
    if h.is_null() {
        return ptr::null_mut();
    }
    let h = &*h;
    let map = match block_on_runtime(&h.runtime, h.sandbox.port_mappings()) {
        Some(map) => map,
        None => return ptr::null_mut(),
    };
    if map.is_empty() {
        return ptr::null_mut();
    }
    let json = serde_json::to_string(&map).unwrap_or_default();
    match CString::new(json) {
        Ok(cs) => cs.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Free a sandbox handle. Kills the process if still running.
///
/// # Safety
/// `h` must be null or a valid handle from `sandlock_create` / `sandlock_popen`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_free(h: *mut sandlock_handle_t) {
    if !h.is_null() {
        let mut handle = *Box::from_raw(h);
        let _ = handle.sandbox.kill();
    }
}

/// Whether a `Defer` run has exited and is waiting for `sandlock_handle_commit`
/// or `sandlock_handle_abort`. Freeing a pending handle preserves the branch.
///
/// # Safety
/// `h` must be a valid handle pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_pending(h: *const sandlock_handle_t) -> c_int {
    if h.is_null() {
        return 0;
    }
    (*h).sandbox.pending() as c_int
}

/// The pending branch's upper directory, laid out like the workdir. Caller
/// must free with `sandlock_string_free`; NULL when nothing is pending.
///
/// # Safety
/// `h` must be a valid handle pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_upper_dir(h: *const sandlock_handle_t) -> *mut c_char {
    if h.is_null() {
        return ptr::null_mut();
    }
    match (*h).sandbox.upper_dir() {
        Some(p) => CString::new(p.to_string_lossy().as_bytes())
            .map(|s| s.into_raw())
            .unwrap_or(ptr::null_mut()),
        None => ptr::null_mut(),
    }
}

/// Merge the pending branch into the workdir. Blocks up to 5s on a contended
/// workdir. Returns 0 on success, -1 when nothing is pending or the merge
/// failed (a failed merge preserves the branch on disk).
///
/// # Safety
/// `h` must be a valid handle pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_commit(h: *mut sandlock_handle_t) -> c_int {
    if h.is_null() {
        return -1;
    }
    match (*h).sandbox.commit() {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// Discard the pending branch. Returns 0 on success, -1 when nothing is pending.
///
/// # Safety
/// `h` must be a valid handle pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_abort(h: *mut sandlock_handle_t) -> c_int {
    if h.is_null() {
        return -1;
    }
    match (*h).sandbox.abort() {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// Run a command with inherited stdio (interactive). Returns exit code.
///
/// # Safety
/// `policy` must be a valid policy pointer. `name` may be NULL to
/// auto-generate a sandbox name, or a valid NUL-terminated string.
/// `argv` must point to `argc` C strings.
#[no_mangle]
pub unsafe extern "C" fn sandlock_run_interactive(
    policy: *const sandlock_sandbox_t,
    name: *const c_char,
    argv: *const *const c_char,
    argc: c_uint,
) -> c_int {
    if policy.is_null() || argv.is_null() {
        return -1;
    }
    let policy = &(*policy)._private;
    let name = match optional_name(name) {
        Ok(name) => name,
        Err(_) => return -1,
    };
    let args = read_argv(argv, argc);
    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

    let mut sb = match name {
        Some(ref n) => policy.clone().with_name(n.clone()),
        None => policy.clone(),
    };
    match with_runtime(|rt| rt.block_on(sb.run_interactive(&arg_refs))) {
        Some(Ok(result)) => result.code().unwrap_or(-1),
        _ => -1,
    }
}

// ----------------------------------------------------------------
// Result accessors
// ----------------------------------------------------------------

/// Why a sandboxed process terminated. `EXITED` carries an exit code
/// (`sandlock_result_exit_code`); `SIGNALED` carries the signal number
/// (`sandlock_result_signal`). Linux bottoms both a timeout and an OOM kill out
/// in `SIGKILL`, so there is no distinct OOM reason: a timeout sandlock enforced
/// is `TIMEOUT`, any other kill is `KILLED`.
// `#[repr(u32)]` (not `#[repr(C)]`) pins the discriminant to a `uint32_t`,
// matching the sibling FFI enums and the Go (`uint32`) / Python (`c_uint`)
// bindings; a bare C enum's width is implementation-defined (`-fshort-enums`).
#[allow(non_camel_case_types)]
#[repr(u32)]
pub enum sandlock_exit_reason_t {
    /// Exited normally with a code (`sandlock_result_exit_code`).
    Exited = 0,
    /// Terminated by a signal (`sandlock_result_signal`).
    Signaled = 1,
    /// Killed with no recoverable signal number.
    Killed = 2,
    /// A run exceeded its timeout and was killed.
    Timeout = 3,
}

fn exit_reason(status: &ExitStatus) -> sandlock_exit_reason_t {
    match status {
        ExitStatus::Code(_) => sandlock_exit_reason_t::Exited,
        ExitStatus::Signal(_) => sandlock_exit_reason_t::Signaled,
        ExitStatus::Killed => sandlock_exit_reason_t::Killed,
        ExitStatus::Timeout => sandlock_exit_reason_t::Timeout,
    }
}

fn exit_signal(status: &ExitStatus) -> c_int {
    match status {
        ExitStatus::Signal(n) => *n,
        _ => -1,
    }
}

/// # Safety
/// `r` must be null or a valid result pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_exit_code(r: *const sandlock_result_t) -> c_int {
    if r.is_null() {
        return -1;
    }
    (*r)._private.code().unwrap_or(-1)
}

/// Terminating reason (normal exit / signal / kill / timeout). Pair with
/// `sandlock_result_exit_code` (for `EXITED`) and `sandlock_result_signal`
/// (for `SIGNALED`). Returns `KILLED` for a null result.
///
/// # Safety
/// `r` must be null or a valid result pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_reason(
    r: *const sandlock_result_t,
) -> sandlock_exit_reason_t {
    if r.is_null() {
        return sandlock_exit_reason_t::Killed;
    }
    exit_reason(&(*r)._private.exit_status)
}

/// Signal number for a `SIGNALED` result, or `-1` for any other reason
/// (including a null result).
///
/// # Safety
/// `r` must be null or a valid result pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_signal(r: *const sandlock_result_t) -> c_int {
    if r.is_null() {
        return -1;
    }
    exit_signal(&(*r)._private.exit_status)
}

/// # Safety
/// `r` must be null or a valid result pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_success(r: *const sandlock_result_t) -> bool {
    if r.is_null() {
        return false;
    }
    (*r)._private.success()
}

/// Get captured stdout. Returns a malloc'd NUL-terminated string.
/// Caller must free with `sandlock_string_free`. Returns null if no capture.
///
/// # Safety
/// `r` must be null or a valid result pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_stdout(r: *const sandlock_result_t) -> *mut c_char {
    if r.is_null() {
        return ptr::null_mut();
    }
    match (*r)._private.stdout.as_ref() {
        Some(bytes) => {
            let s = String::from_utf8_lossy(bytes);
            match CString::new(s.as_ref()) {
                Ok(cs) => cs.into_raw(),
                Err(_) => ptr::null_mut(),
            }
        }
        None => ptr::null_mut(),
    }
}

/// Get captured stderr. Same semantics as `sandlock_result_stdout`.
///
/// # Safety
/// `r` must be null or a valid result pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_stderr(r: *const sandlock_result_t) -> *mut c_char {
    if r.is_null() {
        return ptr::null_mut();
    }
    match (*r)._private.stderr.as_ref() {
        Some(bytes) => {
            let s = String::from_utf8_lossy(bytes);
            match CString::new(s.as_ref()) {
                Ok(cs) => cs.into_raw(),
                Err(_) => ptr::null_mut(),
            }
        }
        None => ptr::null_mut(),
    }
}

/// Get captured stdout as raw bytes. Writes length to `*len`.
/// Returns pointer to internal buffer (valid until result is freed). Null if no capture.
///
/// # Safety
/// `r` must be a valid result pointer. `len` must be a valid pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_stdout_bytes(
    r: *const sandlock_result_t,
    len: *mut usize,
) -> *const u8 {
    if r.is_null() || len.is_null() {
        return ptr::null();
    }
    match (*r)._private.stdout.as_ref() {
        Some(bytes) => {
            *len = bytes.len();
            bytes.as_ptr()
        }
        None => {
            *len = 0;
            ptr::null()
        }
    }
}

/// Get captured stderr as raw bytes.
///
/// # Safety
/// `r` must be a valid result pointer. `len` must be a valid pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_stderr_bytes(
    r: *const sandlock_result_t,
    len: *mut usize,
) -> *const u8 {
    if r.is_null() || len.is_null() {
        return ptr::null();
    }
    match (*r)._private.stderr.as_ref() {
        Some(bytes) => {
            *len = bytes.len();
            bytes.as_ptr()
        }
        None => {
            *len = 0;
            ptr::null()
        }
    }
}

/// Number of filesystem changes the run made to its COW branch.
///
/// # Safety
/// `r` must be a valid result pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_changes_len(r: *const sandlock_result_t) -> usize {
    if r.is_null() {
        return 0;
    }
    (*r)._private.changes.len()
}

/// Workdir-relative path of the i-th change. Caller must free with
/// `sandlock_string_free`; NULL out of range.
///
/// # Safety
/// `r` must be a valid result pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_change_path(
    r: *const sandlock_result_t,
    i: usize,
) -> *mut c_char {
    if r.is_null() {
        return ptr::null_mut();
    }
    let changes = &(*r)._private.changes;
    match changes.get(i) {
        Some(c) => CString::new(c.path.to_string_lossy().as_bytes())
            .map(|s| s.into_raw())
            .unwrap_or(ptr::null_mut()),
        None => ptr::null_mut(),
    }
}

/// What one side of a change is (`sandlock_entry_t.kind`).
#[allow(non_camel_case_types)]
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum sandlock_entry_kind_t {
    File = 0,
    Dir = 1,
    Symlink = 2,
    /// A fifo, socket, or device node: no bytes, only a mode.
    Other = 3,
}

/// `side` of `sandlock_result_change_entry` and `sandlock_result_change_target`:
/// the workdir entry when the run first touched the path.
pub const SANDLOCK_CHANGE_BEFORE: c_int = 0;
/// The branch entry when the change set was read.
pub const SANDLOCK_CHANGE_AFTER: c_int = 1;

/// One side of a change, as plain data so every binding can hold it on
/// the stack. `digest` is SHA-256 and only meaningful when `has_digest`
/// is 1 (files).
#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy)]
pub struct sandlock_entry_t {
    pub kind: sandlock_entry_kind_t,
    pub mode: u32,
    pub size: u64,
    pub has_digest: u8,
    pub digest: [u8; 32],
}

unsafe fn change_side<'a>(
    r: *const sandlock_result_t,
    i: usize,
    side: c_int,
) -> Option<&'a Option<sandlock_core::Entry>> {
    if r.is_null() {
        return None;
    }
    let changes = &(*r)._private.changes;
    let change = changes.get(i)?;
    match side {
        SANDLOCK_CHANGE_BEFORE => Some(&change.before),
        SANDLOCK_CHANGE_AFTER => Some(&change.after),
        _ => None,
    }
}

/// Fill `out` with one side of the i-th change, `SANDLOCK_CHANGE_BEFORE` or
/// `SANDLOCK_CHANGE_AFTER`. Returns 0 when filled, 1 when that side is
/// absent (`out` untouched), -1 when `i` or `side` is out of range.
///
/// # Safety
/// `r` must be a valid result pointer and `out` a valid, writable pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_change_entry(
    r: *const sandlock_result_t,
    i: usize,
    side: c_int,
    out: *mut sandlock_entry_t,
) -> c_int {
    use sandlock_core::EntryKind;
    let Some(entry) = change_side(r, i, side) else {
        return -1;
    };
    let Some(e) = entry else { return 1 };
    if out.is_null() {
        return -1;
    }
    *out = sandlock_entry_t {
        kind: match e.kind {
            EntryKind::File => sandlock_entry_kind_t::File,
            EntryKind::Dir => sandlock_entry_kind_t::Dir,
            EntryKind::Symlink => sandlock_entry_kind_t::Symlink,
            EntryKind::Other => sandlock_entry_kind_t::Other,
        },
        mode: e.mode,
        size: e.size,
        has_digest: e.digest.is_some() as u8,
        digest: e.digest.unwrap_or([0; 32]),
    };
    0
}

/// Symlink target of one side of the i-th change; NULL when that side is
/// absent or not a symlink. Caller must free with `sandlock_string_free`.
///
/// # Safety
/// `r` must be a valid result pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_change_target(
    r: *const sandlock_result_t,
    i: usize,
    side: c_int,
) -> *mut c_char {
    let target = change_side(r, i, side)
        .and_then(|e| e.as_ref())
        .and_then(|e| e.target.as_deref());
    match target {
        Some(t) => CString::new(t)
            .map(|s| s.into_raw())
            .unwrap_or(ptr::null_mut()),
        None => ptr::null_mut(),
    }
}

/// # Safety
/// `r` must be null or a valid pointer from `sandlock_run`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_result_free(r: *mut sandlock_result_t) {
    if !r.is_null() {
        drop(Box::from_raw(r));
    }
}

/// Free a string returned by `sandlock_result_stdout` or `sandlock_result_stderr`.
///
/// # Safety
/// `s` must be null or a pointer from a `sandlock_result_std*` function.
#[no_mangle]
pub unsafe extern "C" fn sandlock_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

// ----------------------------------------------------------------
// Pipeline
// ----------------------------------------------------------------

/// Create a new empty pipeline.
#[no_mangle]
pub extern "C" fn sandlock_pipeline_new() -> *mut sandlock_pipeline_t {
    Box::into_raw(Box::new(sandlock_pipeline_t { stages: Vec::new() }))
}

/// Add a stage to the pipeline. The policy is cloned; the caller retains ownership.
///
/// # Safety
/// `pipe` must be a valid pipeline pointer. `policy` must be a valid policy pointer.
/// `argv` must point to `argc` C strings.
#[no_mangle]
pub unsafe extern "C" fn sandlock_pipeline_add_stage(
    pipe: *mut sandlock_pipeline_t,
    policy: *const sandlock_sandbox_t,
    argv: *const *const c_char,
    argc: c_uint,
) {
    if pipe.is_null() || policy.is_null() || argv.is_null() {
        return;
    }
    let policy = (*policy)._private.clone();
    let args = read_argv(argv, argc);
    (*pipe).stages.push((policy, args));
}

/// Run the pipeline. Returns a result handle (last stage's output).
/// `timeout_ms` is the total timeout in milliseconds (0 = no timeout).
///
/// # Safety
/// `pipe` is consumed and freed by this call. Do not use it after.
#[no_mangle]
pub unsafe extern "C" fn sandlock_pipeline_run(
    pipe: *mut sandlock_pipeline_t,
    timeout_ms: u64,
) -> *mut sandlock_result_t {
    if pipe.is_null() {
        return ptr::null_mut();
    }
    let pipe = *Box::from_raw(pipe);

    if pipe.stages.len() < 2 {
        return ptr::null_mut();
    }

    let mut stages: Vec<Stage> = pipe
        .stages
        .into_iter()
        .map(|(policy, args)| {
            let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            Stage::new(&policy, &arg_refs)
        })
        .collect();

    // Build pipeline using BitOr
    let first = stages.remove(0);
    let second = stages.remove(0);
    let mut pipeline = first | second;
    for stage in stages {
        pipeline = pipeline | stage;
    }

    let timeout = if timeout_ms > 0 {
        Some(Duration::from_millis(timeout_ms))
    } else {
        None
    };

    match with_runtime(|rt| rt.block_on(pipeline.run(timeout))) {
        Some(Ok(result)) => Box::into_raw(Box::new(sandlock_result_t { _private: result })),
        _ => ptr::null_mut(),
    }
}

/// Free a pipeline without running it.
///
/// # Safety
/// `pipe` must be null or a valid pipeline pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_pipeline_free(pipe: *mut sandlock_pipeline_t) {
    if !pipe.is_null() {
        drop(Box::from_raw(pipe));
    }
}

// ----------------------------------------------------------------
// Gather (fan-in)
// ----------------------------------------------------------------

#[allow(non_camel_case_types)]
pub struct sandlock_gather_t {
    sources: Vec<(String, sandlock_core::Sandbox, Vec<String>)>,
    consumer: Option<(sandlock_core::Sandbox, Vec<String>)>,
}

/// Create a new empty gather.
#[no_mangle]
pub extern "C" fn sandlock_gather_new() -> *mut sandlock_gather_t {
    Box::into_raw(Box::new(sandlock_gather_t {
        sources: Vec::new(),
        consumer: None,
    }))
}

/// Add a named source to the gather.
///
/// # Safety
/// All pointers must be valid. `name` must be a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn sandlock_gather_add_source(
    g: *mut sandlock_gather_t,
    name: *const c_char,
    policy: *const sandlock_sandbox_t,
    argv: *const *const c_char,
    argc: c_uint,
) {
    if g.is_null() || name.is_null() || policy.is_null() || argv.is_null() {
        return;
    }
    let name = CStr::from_ptr(name).to_str().unwrap_or("").to_string();
    let policy = (*policy)._private.clone();
    let args = read_argv(argv, argc);
    (*g).sources.push((name, policy, args));
}

/// Set the consumer stage for the gather.
///
/// # Safety
/// All pointers must be valid.
#[no_mangle]
pub unsafe extern "C" fn sandlock_gather_set_consumer(
    g: *mut sandlock_gather_t,
    policy: *const sandlock_sandbox_t,
    argv: *const *const c_char,
    argc: c_uint,
) {
    if g.is_null() || policy.is_null() || argv.is_null() {
        return;
    }
    let policy = (*policy)._private.clone();
    let args = read_argv(argv, argc);
    (*g).consumer = Some((policy, args));
}

/// Run the gather. Consumes the gather handle.
///
/// # Safety
/// `g` must be a valid gather pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_gather_run(
    g: *mut sandlock_gather_t,
    timeout_ms: u64,
) -> *mut sandlock_result_t {
    if g.is_null() {
        return ptr::null_mut();
    }
    let g = *Box::from_raw(g);

    let (consumer_policy, consumer_args) = match g.consumer {
        Some(c) => c,
        None => return ptr::null_mut(),
    };

    let mut gather = sandlock_core::Gather::new();
    for (name, policy, args) in g.sources {
        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        gather = gather.source(&name, sandlock_core::Stage::new(&policy, &arg_refs));
    }
    let consumer_refs: Vec<&str> = consumer_args.iter().map(|s| s.as_str()).collect();
    gather = gather.consumer(sandlock_core::Stage::new(&consumer_policy, &consumer_refs));

    let timeout = if timeout_ms > 0 {
        Some(Duration::from_millis(timeout_ms))
    } else {
        None
    };

    match with_runtime(|rt| rt.block_on(gather.run(timeout))) {
        Some(Ok(result)) => Box::into_raw(Box::new(sandlock_result_t { _private: result })),
        _ => ptr::null_mut(),
    }
}

/// Free a gather without running it.
///
/// # Safety
/// `g` must be null or a valid gather pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_gather_free(g: *mut sandlock_gather_t) {
    if !g.is_null() {
        drop(Box::from_raw(g));
    }
}

// ----------------------------------------------------------------
// Sandbox callback (policy_fn)
// ----------------------------------------------------------------

/// C-compatible syscall event passed to the policy callback.
///
/// Path strings are intentionally absent (issue #27); use static Landlock
/// rules for path-based access control. argv is exposed for execve only;
/// the exec continues only if argv re-reads the same under a freeze.
#[repr(C)]
pub struct sandlock_event_t {
    pub syscall: *const c_char,
    /// Category: 0=Filesystem, 1=Network, 2=Process, 3=Exec
    pub category: u8,
    pub pid: u32,
    pub parent_pid: u32,     // 0 if unknown
    pub host: *const c_char, // NULL if not applicable
    pub port: u16,
    pub denied: bool,
    pub argv: *const *const c_char, // NULL-terminated array, or NULL
    pub argc: u32,
}

/// C-compatible policy context handle.
#[allow(non_camel_case_types)]
pub struct sandlock_ctx_t {
    ctx: *mut sandlock_core::policy_fn::PolicyContext,
}

/// C callback type for policy_fn.
/// Return value: 0 = allow, -1 = deny (EPERM), -2 = audit (allow + flag),
/// positive = deny with that errno (e.g. 13 = EACCES). Any other value fails
/// closed (deny); do not return `-errno`, which is reserved and not allowed.
#[allow(non_camel_case_types)]
pub type sandlock_policy_fn_t = unsafe extern "C" fn(
    event: *const sandlock_event_t,
    ctx: *mut sandlock_ctx_t,
    user_data: *mut c_void,
) -> i32;

/// C destructor type for policy_fn user data.
///
/// Called when the native policy callback is dropped. This may be later than a
/// single run when the policy has been cloned; it fires once for the final
/// callback reference.
#[allow(non_camel_case_types)]
pub type sandlock_policy_ud_drop_t = unsafe extern "C" fn(user_data: *mut c_void);

/// A held syscall's pending verdict, owned by the C caller.
#[allow(non_camel_case_types)]
pub struct sandlock_approval_t {
    approval: Option<sandlock_core::policy_fn::Approval>,
}

/// C callback type for a deferred policy_fn.
/// `approval` is NULL for observation-only events. Otherwise the callee owns
/// it and must pass it to exactly one of `sandlock_approval_resolve` or
/// `sandlock_approval_free`, from any thread, now or later.
#[allow(non_camel_case_types)]
pub type sandlock_policy_deferred_fn_t = unsafe extern "C" fn(
    event: *const sandlock_event_t,
    ctx: *mut sandlock_ctx_t,
    approval: *mut sandlock_approval_t,
    user_data: *mut c_void,
);

struct PolicyCallbackState<F> {
    cb: F,
    user_data: *mut c_void,
    user_data_drop: Option<sandlock_policy_ud_drop_t>,
}

// SAFETY: `user_data` is opaque to Rust. The FFI caller promises it remains
// valid for the callback lifetime and is safe to access from sandlock's
// policy-fn worker thread. The function pointers are immutable.
unsafe impl<F> Send for PolicyCallbackState<F> {}
unsafe impl<F> Sync for PolicyCallbackState<F> {}

impl PolicyCallbackState<sandlock_policy_fn_t> {
    unsafe fn call(&self, event: *const sandlock_event_t, ctx: *mut sandlock_ctx_t) -> i32 {
        (self.cb)(event, ctx, self.user_data)
    }
}

impl PolicyCallbackState<sandlock_policy_deferred_fn_t> {
    unsafe fn call(
        &self,
        event: *const sandlock_event_t,
        ctx: *mut sandlock_ctx_t,
        approval: *mut sandlock_approval_t,
    ) {
        (self.cb)(event, ctx, approval, self.user_data)
    }
}

impl<F> Drop for PolicyCallbackState<F> {
    fn drop(&mut self) {
        if let Some(drop_fn) = self.user_data_drop {
            unsafe { drop_fn(self.user_data) };
        }
    }
}

/// Translate a C policy callback's return value into a core `Verdict`.
///
/// `0` allows, `-1` denies (EPERM), `-2` audits, and any positive value denies
/// with that errno. Every other value fails closed (`Deny`): a negative other
/// than -1/-2 is reserved and a likely `-errno` mistake by a caller used to
/// kernel convention, so denying keeps a typo'd verdict from silently disabling
/// the policy.
fn policy_ret_to_verdict(ret: i32) -> sandlock_core::policy_fn::Verdict {
    use sandlock_core::policy_fn::Verdict;
    match ret {
        0 => Verdict::Allow,
        -1 => Verdict::Deny,
        -2 => Verdict::Audit,
        errno if errno > 0 => Verdict::DenyWith(errno),
        _ => Verdict::Deny,
    }
}

/// Present `event` to C for the duration of `f`.
fn with_c_event<R>(
    event: &sandlock_core::policy_fn::SyscallEvent,
    f: impl FnOnce(&sandlock_event_t) -> R,
) -> R {
    let syscall_c = CString::new(event.syscall.as_str()).unwrap_or_default();
    let host_c = event
        .host
        .map(|ip| CString::new(ip.to_string()).unwrap_or_default());

    // Convert argv to C string array. CStrings live until `f` returns.
    let argv_c: Vec<CString> = event
        .argv
        .as_ref()
        .map(|args| {
            args.iter()
                .filter_map(|s| CString::new(s.as_str()).ok())
                .collect()
        })
        .unwrap_or_default();
    let argv_ptrs: Vec<*const c_char> = argv_c.iter().map(|c| c.as_ptr()).collect();
    let argc = argv_ptrs.len() as u32;

    let category = match event.category {
        sandlock_core::policy_fn::SyscallCategory::Filesystem => 0u8,
        sandlock_core::policy_fn::SyscallCategory::Network => 1,
        sandlock_core::policy_fn::SyscallCategory::Process => 2,
        sandlock_core::policy_fn::SyscallCategory::Exec => 3,
    };

    let c_event = sandlock_event_t {
        syscall: syscall_c.as_ptr(),
        category,
        pid: event.pid,
        parent_pid: event.parent_pid.unwrap_or(0),
        host: host_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
        port: event.port.unwrap_or(0),
        denied: event.denied,
        argv: if argv_ptrs.is_empty() {
            ptr::null()
        } else {
            argv_ptrs.as_ptr()
        },
        argc,
    };

    f(&c_event)
}

/// `events` bit for filesystem syscall events of a policy callback.
pub const SANDLOCK_EVENT_FILESYSTEM: u32 = 1 << 0;
/// `events` bit for network syscall events of a policy callback.
pub const SANDLOCK_EVENT_NETWORK: u32 = 1 << 1;
/// `events` bit for process creation events of a policy callback.
pub const SANDLOCK_EVENT_PROCESS: u32 = 1 << 2;
/// `events` bit for execve/execveat events of a policy callback.
pub const SANDLOCK_EVENT_EXEC: u32 = 1 << 3;
/// Every policy callback event category.
pub const SANDLOCK_EVENT_ALL: u32 = SANDLOCK_EVENT_FILESYSTEM
    | SANDLOCK_EVENT_NETWORK
    | SANDLOCK_EVENT_PROCESS
    | SANDLOCK_EVENT_EXEC;

fn event_categories(events: u32) -> Vec<sandlock_core::policy_fn::SyscallCategory> {
    use sandlock_core::policy_fn::SyscallCategory;
    [
        (SANDLOCK_EVENT_FILESYSTEM, SyscallCategory::Filesystem),
        (SANDLOCK_EVENT_NETWORK, SyscallCategory::Network),
        (SANDLOCK_EVENT_PROCESS, SyscallCategory::Process),
        (SANDLOCK_EVENT_EXEC, SyscallCategory::Exec),
    ]
    .into_iter()
    .filter(|&(bit, _)| events & bit != 0)
    .map(|(_, category)| category)
    .collect()
}

/// Set a policy callback and its held verdict timeout in milliseconds.
/// Negative disables the timeout; zero denies immediately. Pass 5000 for
/// the SDK default. `events` is a mask of `SANDLOCK_EVENT_*` bits selecting
/// the categories delivered to the callback.
///
/// # Safety
/// `b` must be a valid builder pointer. `cb` must be a valid function pointer
/// that remains valid for the lifetime of the sandbox callback.
/// `user_data` is opaque to Rust and is passed back to every callback
/// invocation. It must remain valid and be safe to access from the policy-fn
/// worker thread until `user_data_drop` is invoked. `user_data_drop = None` is
/// legal when no cleanup is needed; if provided, it must not unwind.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_policy_fn(
    b: *mut SandboxBuilder,
    cb: sandlock_policy_fn_t,
    verdict_timeout_ms: i64,
    events: u32,
    user_data: *mut c_void,
    user_data_drop: Option<unsafe extern "C" fn(user_data: *mut c_void)>,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    let state = PolicyCallbackState {
        cb,
        user_data,
        user_data_drop,
    };

    let cb_fn = move |event: sandlock_core::policy_fn::SyscallEvent,
                      ctx: &mut sandlock_core::policy_fn::PolicyContext| {
        let ret = with_c_event(&event, |c_event| {
            let mut c_ctx = sandlock_ctx_t { ctx: ctx as *mut _ };
            unsafe { state.call(c_event, &mut c_ctx) }
        });
        policy_ret_to_verdict(ret)
    };

    let timeout = if verdict_timeout_ms < 0 {
        None
    } else {
        Some(std::time::Duration::from_millis(verdict_timeout_ms as u64))
    };
    let policy_fn = sandlock_core::PolicyFn::new(cb_fn)
        .verdict_timeout(timeout)
        .events(&event_categories(events));
    Box::into_raw(Box::new(builder.policy_fn(policy_fn)))
}

/// Set a deferred policy callback, which may keep each held syscall's
/// approval and resolve it after returning. The timeout, `events`, and
/// `user_data` contract are those of `sandlock_sandbox_builder_policy_fn`.
///
/// # Safety
/// As for `sandlock_sandbox_builder_policy_fn`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_policy_fn_deferred(
    b: *mut SandboxBuilder,
    cb: sandlock_policy_deferred_fn_t,
    verdict_timeout_ms: i64,
    events: u32,
    user_data: *mut c_void,
    user_data_drop: Option<unsafe extern "C" fn(user_data: *mut c_void)>,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let builder = *Box::from_raw(b);
    let state = PolicyCallbackState {
        cb,
        user_data,
        user_data_drop,
    };
    let cb_fn = move |event: sandlock_core::policy_fn::SyscallEvent,
                      ctx: &mut sandlock_core::policy_fn::PolicyContext,
                      approval: Option<sandlock_core::policy_fn::Approval>| {
        let approval = approval.map_or(ptr::null_mut(), |approval| {
            Box::into_raw(Box::new(sandlock_approval_t {
                approval: Some(approval),
            }))
        });
        with_c_event(&event, |c_event| {
            let mut c_ctx = sandlock_ctx_t { ctx: ctx as *mut _ };
            unsafe { state.call(c_event, &mut c_ctx, approval) }
        });
    };
    let timeout = if verdict_timeout_ms < 0 {
        None
    } else {
        Some(std::time::Duration::from_millis(verdict_timeout_ms as u64))
    };
    let policy_fn = sandlock_core::PolicyFn::deferred(cb_fn)
        .verdict_timeout(timeout)
        .events(&event_categories(events));
    Box::into_raw(Box::new(builder.policy_fn(policy_fn)))
}

/// Set the rules approvals may open beyond `net_allow`, replacing any set
/// earlier. Must follow `sandlock_sandbox_builder_policy_fn` or its deferred
/// variant; without a policy callback it has no effect. Specs are validated
/// when the policy is built.
///
/// # Safety
/// `b` must be a valid builder pointer. `specs` must point to `count` valid
/// C strings.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_approvable_net_allow(
    b: *mut SandboxBuilder,
    specs: *const *const c_char,
    count: u32,
) -> *mut SandboxBuilder {
    if b.is_null() {
        return b;
    }
    let mut builder = *Box::from_raw(b);
    if let (Some(pf), Ok(p)) = (
        builder.policy_fn.take(),
        net_allow_permissions(specs, count),
    ) {
        builder.policy_fn = Some(pf.approvable(p));
    }
    Box::into_raw(Box::new(builder))
}

/// Resolve and free an approval with a grant: widen the live rules to `specs`
/// (`net_allow` syntax, no hostnames) within the approvable rules, then allow.
/// Returns 0, or `-EPERM` when a spec is outside the approvable rules and
/// `-EINVAL` for a malformed spec; on failure the syscall is denied.
///
/// # Safety
/// `approval` must be null or an approval not yet resolved or freed. `specs`
/// must point to `count` valid C strings.
#[no_mangle]
pub unsafe extern "C" fn sandlock_approval_grant_net_allow(
    approval: *mut sandlock_approval_t,
    specs: *const *const c_char,
    count: u32,
) -> c_int {
    if approval.is_null() {
        return -libc::EINVAL;
    }
    let Some(a) = Box::from_raw(approval).approval else {
        return -libc::EINVAL;
    };
    let p = match net_allow_permissions(specs, count) {
        Ok(p) => p,
        Err(e) => {
            a.deny();
            return e;
        }
    };
    match a.resolve(sandlock_core::policy_fn::Verdict::Grant(p)) {
        Ok(()) => 0,
        Err(e) => policy_fn_errno(&e),
    }
}

/// Resolve and free an approval. `verdict` uses the policy callback's return
/// encoding.
///
/// # Safety
/// `approval` must be null or an approval not yet resolved or freed.
#[no_mangle]
pub unsafe extern "C" fn sandlock_approval_resolve(
    approval: *mut sandlock_approval_t,
    verdict: i32,
) {
    if !approval.is_null() {
        if let Some(a) = Box::from_raw(approval).approval {
            let _ = a.resolve(policy_ret_to_verdict(verdict));
        }
    }
}

/// Whether shutdown or the verdict timeout already decided the syscall, so
/// resolving no longer matters.
///
/// # Safety
/// `approval` must be null or a live approval.
#[no_mangle]
pub unsafe extern "C" fn sandlock_approval_is_cancelled(
    approval: *const sandlock_approval_t,
) -> bool {
    approval.is_null()
        || (*approval)
            .approval
            .as_ref()
            .map_or(true, |a| a.is_cancelled())
}

/// Free an approval without resolving it, which denies the syscall.
///
/// # Safety
/// `approval` must be null or an approval not yet resolved or freed.
#[no_mangle]
pub unsafe extern "C" fn sandlock_approval_free(approval: *mut sandlock_approval_t) {
    if !approval.is_null() {
        drop(Box::from_raw(approval));
    }
}

/// Whether sandbox shutdown has cancelled the callback. Approval loops must
/// check this between bounded waits and return promptly when true.
///
/// # Safety
/// `ctx` must be a valid context pointer from inside a policy callback.
#[no_mangle]
pub unsafe extern "C" fn sandlock_ctx_is_cancelled(ctx: *const sandlock_ctx_t) -> bool {
    ctx.is_null() || (*(*ctx).ctx).is_cancelled()
}

/// Collect `count` C strings as the `net_allow` of a `Permissions`; `count`
/// zero names no destination.
unsafe fn net_allow_permissions(
    specs: *const *const c_char,
    count: u32,
) -> Result<sandlock_core::policy_fn::Permissions, i32> {
    let mut p = sandlock_core::policy_fn::Permissions::new().net_allow_none();
    if count > 0 && specs.is_null() {
        return Err(-libc::EINVAL);
    }
    for i in 0..count as usize {
        let spec = *specs.add(i);
        if spec.is_null() {
            return Err(-libc::EINVAL);
        }
        let spec = CStr::from_ptr(spec).to_str().map_err(|_| -libc::EINVAL)?;
        p = p.net_allow(spec);
    }
    Ok(p)
}

fn policy_fn_errno(e: &sandlock_core::policy_fn::PolicyFnError) -> i32 {
    match e {
        sandlock_core::policy_fn::PolicyFnError::NotApprovable(_) => -libc::EPERM,
        _ => -libc::EINVAL,
    }
}

/// Permanently narrow live and approvable network rules to `specs`, in
/// `net_allow` syntax without hostnames. Returns 0 or `-EINVAL`.
///
/// # Safety
/// `ctx` must be a valid context pointer from inside a policy callback.
/// `specs` must point to `count` valid C strings.
#[no_mangle]
pub unsafe extern "C" fn sandlock_ctx_restrict_net_allow(
    ctx: *mut sandlock_ctx_t,
    specs: *const *const c_char,
    count: u32,
) -> c_int {
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    let ctx = &mut *(*ctx).ctx;
    match net_allow_permissions(specs, count)
        .and_then(|p| ctx.restrict(&p).map_err(|e| policy_fn_errno(&e)))
    {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Restrict max memory. Permanent.
///
/// # Safety
/// `ctx` must be a valid context pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_ctx_restrict_max_memory(ctx: *mut sandlock_ctx_t, bytes: u64) {
    if ctx.is_null() {
        return;
    }
    let ctx = &mut *(*ctx).ctx;
    ctx.restrict_max_memory(bytes);
}

/// Restrict max processes. Permanent.
///
/// # Safety
/// `ctx` must be a valid context pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_ctx_restrict_max_processes(ctx: *mut sandlock_ctx_t, n: u32) {
    if ctx.is_null() {
        return;
    }
    let ctx = &mut *(*ctx).ctx;
    ctx.restrict_max_processes(n);
}

/// Narrow one process's network to `specs` on top of the live rules.
/// Returns 0 or `-EINVAL`.
///
/// # Safety
/// `ctx` must be a valid context pointer from inside a policy callback.
/// `specs` must point to `count` valid C strings.
#[no_mangle]
pub unsafe extern "C" fn sandlock_ctx_restrict_pid_net_allow(
    ctx: *mut sandlock_ctx_t,
    pid: u32,
    specs: *const *const c_char,
    count: u32,
) -> c_int {
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    let ctx = &*(*ctx).ctx;
    match net_allow_permissions(specs, count)
        .and_then(|p| ctx.restrict_pid(pid, &p).map_err(|e| policy_fn_errno(&e)))
    {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Deny access to a path dynamically (checked on openat). Returns 0, or -1
/// when filesystem events are not subscribed or an argument is invalid.
///
/// # Safety
/// `ctx` must be a valid context pointer. `path` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn sandlock_ctx_deny_path(
    ctx: *mut sandlock_ctx_t,
    path: *const c_char,
) -> c_int {
    if ctx.is_null() || path.is_null() {
        return -1;
    }
    let ctx = &*(*ctx).ctx;
    let Ok(path) = CStr::from_ptr(path).to_str() else {
        return -1;
    };
    match ctx.deny_path(path) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// Remove a previously denied path.
///
/// # Safety
/// `ctx` must be a valid context pointer. `path` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn sandlock_ctx_allow_path(ctx: *mut sandlock_ctx_t, path: *const c_char) {
    if ctx.is_null() || path.is_null() {
        return;
    }
    let ctx = &*(*ctx).ctx;
    let path = CStr::from_ptr(path).to_str().unwrap_or("");
    ctx.allow_path(path);
}

// ----------------------------------------------------------------
// COW Fork
// ----------------------------------------------------------------

/// C callback types for fork init and work functions.
#[allow(non_camel_case_types)]
pub type sandlock_init_fn_t = unsafe extern "C" fn();
#[allow(non_camel_case_types)]
pub type sandlock_work_fn_t = unsafe extern "C" fn(clone_id: u32);

/// Create a sandbox with init/work functions for COW forking.
///
/// # Safety
/// `policy` must be valid. `name` may be NULL to auto-generate a sandbox
/// name, or a valid NUL-terminated string. `init_fn` and `work_fn` must
/// be valid function pointers.
#[no_mangle]
pub unsafe extern "C" fn sandlock_new_with_fns(
    policy: *const sandlock_sandbox_t,
    name: *const c_char,
    init_fn: sandlock_init_fn_t,
    work_fn: sandlock_work_fn_t,
) -> *mut Sandbox {
    if policy.is_null() {
        return ptr::null_mut();
    }
    let policy = &(*policy)._private;
    let name = match optional_name(name) {
        Ok(name) => name,
        Err(_) => return ptr::null_mut(),
    };

    let init = move || unsafe { init_fn() };
    let work = move |id: u32| unsafe { work_fn(id) };

    let sb = match name {
        Some(ref n) => policy.clone().with_name(n.clone()),
        None => policy.clone(),
    };
    let sb = sb.with_init_fn(init).with_work_fn(work);
    Box::into_raw(Box::new(sb))
}

/// Opaque handle for fork result (holds clone handles with pipes).
#[allow(non_camel_case_types)]
pub struct sandlock_fork_result_t {
    clones: Vec<Sandbox>,
}

/// Fork N COW clones. Returns a fork result handle (NULL on error).
///
/// # Safety
/// `sb` must be a valid sandbox pointer from `sandlock_new_with_fns`.
#[no_mangle]
pub unsafe extern "C" fn sandlock_fork(sb: *mut Sandbox, n: u32) -> *mut sandlock_fork_result_t {
    if sb.is_null() {
        return ptr::null_mut();
    }
    let sb = &mut *sb;

    match with_runtime(|rt| rt.block_on(sb.fork(n))) {
        Some(Ok(clones)) => Box::into_raw(Box::new(sandlock_fork_result_t { clones })),
        _ => ptr::null_mut(),
    }
}

/// Get the number of clones.
#[no_mangle]
pub unsafe extern "C" fn sandlock_fork_result_count(r: *const sandlock_fork_result_t) -> u32 {
    if r.is_null() {
        return 0;
    }
    (*r).clones.len() as u32
}

/// Get a clone's PID.
#[no_mangle]
pub unsafe extern "C" fn sandlock_fork_result_pid(
    r: *const sandlock_fork_result_t,
    index: u32,
) -> i32 {
    if r.is_null() {
        return 0;
    }
    (&(*r).clones)
        .get(index as usize)
        .and_then(|c| c.pid())
        .unwrap_or(0)
}

/// Reduce: read all clone stdout pipes, feed to reducer stdin, return result.
///
/// # Safety
/// `fork_result` is consumed. `policy` and `argv` must be valid. `name`
/// may be NULL to auto-generate a sandbox name, or a valid
/// NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn sandlock_reduce(
    fork_result: *mut sandlock_fork_result_t,
    policy: *const sandlock_sandbox_t,
    name: *const c_char,
    argv: *const *const c_char,
    argc: c_uint,
) -> *mut sandlock_result_t {
    if fork_result.is_null() || policy.is_null() || argv.is_null() {
        return ptr::null_mut();
    }
    let mut fr = *Box::from_raw(fork_result);
    let policy = &(*policy)._private;
    let name = match optional_name(name) {
        Ok(name) => name,
        Err(_) => return ptr::null_mut(),
    };
    let args = read_argv(argv, argc);
    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

    let reducer = match name {
        Some(ref n) => policy.clone().with_name(n.clone()),
        None => policy.clone(),
    };

    match with_runtime(|rt| rt.block_on(reducer.reduce(&arg_refs, &mut fr.clones.as_mut_slice()))) {
        Some(Ok(result)) => Box::into_raw(Box::new(sandlock_result_t { _private: result })),
        _ => ptr::null_mut(),
    }
}

/// Free a fork result without reducing.
#[no_mangle]
pub unsafe extern "C" fn sandlock_fork_result_free(r: *mut sandlock_fork_result_t) {
    if !r.is_null() {
        drop(Box::from_raw(r));
    }
}

/// Wait for the sandbox template to exit. Returns exit code.
///
/// # Safety
/// `sb` must be a valid sandbox pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_wait(sb: *mut Sandbox) -> c_int {
    if sb.is_null() {
        return -1;
    }
    let sb = &mut *sb;

    match with_runtime(|rt| rt.block_on(sb.wait())) {
        Some(Ok(ExitStatus::Code(code))) => code,
        Some(Ok(_)) => -1,
        _ => -1,
    }
}

/// Free a Sandbox handle created by `sandlock_new_with_fns`.
///
/// # Safety
/// `sb` must be null or a valid Sandbox pointer.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_fns_free(sb: *mut Sandbox) {
    if !sb.is_null() {
        drop(Box::from_raw(sb));
    }
}

// ----------------------------------------------------------------
// Checkpoint
// ----------------------------------------------------------------

/// Opaque handle wrapping a [`Checkpoint`].
#[cfg(feature = "checkpoint")]
#[allow(non_camel_case_types)]
pub struct sandlock_checkpoint_t {
    _private: sandlock_core::Checkpoint,
}

/// Capture a checkpoint from a live sandbox handle.
/// The sandbox is frozen (SIGSTOP + fork-hold), state is captured via ptrace,
/// then thawed. Returns NULL on error.
///
/// # Safety
/// `h` must be a valid handle from `sandlock_create`.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_checkpoint(
    h: *mut sandlock_handle_t,
) -> *mut sandlock_checkpoint_t {
    if h.is_null() {
        return ptr::null_mut();
    }
    let h = &mut *h;
    match block_on_runtime(&h.runtime, h.sandbox.checkpoint()) {
        Some(Ok(cp)) => Box::into_raw(Box::new(sandlock_checkpoint_t { _private: cp })),
        _ => ptr::null_mut(),
    }
}

/// Save a checkpoint to a directory (human-readable JSON + binary layout).
/// Returns 0 on success, -1 on error.
///
/// # Safety
/// `cp` must be a valid checkpoint pointer. `dir` must be a valid C string path.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_checkpoint_save(
    cp: *const sandlock_checkpoint_t,
    dir: *const c_char,
) -> c_int {
    if cp.is_null() || dir.is_null() {
        return -1;
    }
    let dir = CStr::from_ptr(dir).to_str().unwrap_or("");
    match (*cp)._private.save(std::path::Path::new(dir)) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// Pull and unpack a container image named with skopeo's transport syntax
/// (`docker://<ref>`, `docker-daemon:<ref>`, `oci:<dir>[:tag]` or
/// `oci-archive:<file>[:tag]`), returning it as JSON
/// `{"rootfs": ..., "config": {"entrypoint", "cmd", "env", "working_dir"}}`
/// for `sandlock_sandbox_builder_image`. `cache_dir` may be NULL for the
/// default cache. Returns NULL on error with `*err_msg` set; free either
/// string with `sandlock_string_free`.
///
/// # Safety
/// `reference` must be a valid C string; `cache_dir` a valid C string or
/// NULL; `err_msg` a valid pointer or NULL.
#[cfg(feature = "image")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_image_pull(
    reference: *const c_char,
    cache_dir: *const c_char,
    err_msg: *mut *mut c_char,
) -> *mut c_char {
    if !err_msg.is_null() {
        *err_msg = ptr::null_mut();
    }
    let fail = |msg: String| {
        if !err_msg.is_null() {
            *err_msg = CString::new(msg)
                .map(CString::into_raw)
                .unwrap_or(ptr::null_mut());
        }
        ptr::null_mut()
    };
    let Some(reference) = (!reference.is_null())
        .then(|| CStr::from_ptr(reference).to_str().ok())
        .flatten()
    else {
        return fail("image reference must be a UTF-8 string".into());
    };
    let cache_dir = (!cache_dir.is_null())
        .then(|| {
            CStr::from_ptr(cache_dir)
                .to_str()
                .ok()
                .map(std::path::PathBuf::from)
        })
        .flatten();
    let pulled =
        with_runtime(|rt| rt.block_on(sandlock_core::image::pull(reference, cache_dir.as_deref())));
    match pulled {
        Some(Ok(image)) => match serde_json::to_string(&image) {
            Ok(json) => CString::new(json)
                .map(CString::into_raw)
                .unwrap_or(ptr::null_mut()),
            Err(e) => fail(e.to_string()),
        },
        Some(Err(e)) => fail(e.to_string()),
        None => fail("could not start an async runtime".into()),
    }
}

/// Parse a TOML profile with the core parser, the one the CLI uses, and
/// return it as JSON keyed by `Sandbox` field names: `${HOME}` expanded,
/// mount specs split into `fs_mount` and `fs_mount_ro` objects, and every
/// value already validated. Returns NULL on error with `*err_msg` set; free
/// either string with `sandlock_string_free`.
///
/// # Safety
/// `toml` must be a valid C string; `err_msg` a valid pointer or NULL.
#[no_mangle]
pub unsafe extern "C" fn sandlock_profile_resolve(
    toml: *const c_char,
    err_msg: *mut *mut c_char,
) -> *mut c_char {
    if !err_msg.is_null() {
        *err_msg = ptr::null_mut();
    }
    let fail = |msg: String| {
        if !err_msg.is_null() {
            *err_msg = CString::new(msg)
                .map(CString::into_raw)
                .unwrap_or(ptr::null_mut());
        }
        ptr::null_mut()
    };
    let Some(toml) = (!toml.is_null())
        .then(|| CStr::from_ptr(toml).to_str().ok())
        .flatten()
    else {
        return fail("profile must be a UTF-8 string".into());
    };
    let resolved = match sandlock_core::profile::resolve_profile(toml) {
        Ok(r) => r,
        Err(e) => return fail(e.to_string()),
    };
    match serde_json::to_string(&resolved) {
        Ok(json) => CString::new(json)
            .map(CString::into_raw)
            .unwrap_or(ptr::null_mut()),
        Err(e) => fail(e.to_string()),
    }
}

/// The directory named profiles are loaded from, as the CLI resolves it.
/// Returns NULL when no usable home directory exists, with `*err_msg` set;
/// free either string with `sandlock_string_free`.
///
/// # Safety
/// `err_msg` must be a valid pointer or NULL.
#[no_mangle]
pub unsafe extern "C" fn sandlock_profile_dir(err_msg: *mut *mut c_char) -> *mut c_char {
    if !err_msg.is_null() {
        *err_msg = ptr::null_mut();
    }
    match sandlock_core::profile::profile_dir() {
        Ok(dir) => CString::new(dir.into_os_string().into_encoded_bytes())
            .map(CString::into_raw)
            .unwrap_or(ptr::null_mut()),
        Err(e) => {
            if !err_msg.is_null() {
                *err_msg = CString::new(e.to_string())
                    .map(CString::into_raw)
                    .unwrap_or(ptr::null_mut());
            }
            ptr::null_mut()
        }
    }
}

/// Load a checkpoint from a directory.
/// Returns NULL on error.
///
/// # Safety
/// `dir` must be a valid C string path to a checkpoint directory.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_checkpoint_load(
    dir: *const c_char,
) -> *mut sandlock_checkpoint_t {
    if dir.is_null() {
        return ptr::null_mut();
    }
    let dir = CStr::from_ptr(dir).to_str().unwrap_or("");
    match sandlock_core::Checkpoint::load(std::path::Path::new(dir)) {
        Ok(cp) => Box::into_raw(Box::new(sandlock_checkpoint_t { _private: cp })),
        Err(_) => ptr::null_mut(),
    }
}

/// Set the checkpoint name.
///
/// # Safety
/// `cp` must be a valid checkpoint pointer. `name` must be a valid C string.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_checkpoint_set_name(
    cp: *mut sandlock_checkpoint_t,
    name: *const c_char,
) {
    if cp.is_null() || name.is_null() {
        return;
    }
    (*cp)._private.name = CStr::from_ptr(name).to_str().unwrap_or("").to_string();
}

/// Get the checkpoint name. Returns a malloc'd C string; free with `sandlock_string_free`.
///
/// # Safety
/// `cp` must be a valid checkpoint pointer.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_checkpoint_name(cp: *const sandlock_checkpoint_t) -> *mut c_char {
    if cp.is_null() {
        return ptr::null_mut();
    }
    match CString::new((*cp)._private.name.as_str()) {
        Ok(cs) => cs.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Set optional app-level state bytes on the checkpoint.
///
/// # Safety
/// `cp` must be valid. `data` must point to `len` bytes, or be NULL to clear.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_checkpoint_set_app_state(
    cp: *mut sandlock_checkpoint_t,
    data: *const u8,
    len: usize,
) {
    if cp.is_null() {
        return;
    }
    if data.is_null() || len == 0 {
        (*cp)._private.app_state = None;
    } else {
        (*cp)._private.app_state = Some(std::slice::from_raw_parts(data, len).to_vec());
    }
}

/// Get app-level state bytes. Returns pointer to internal buffer (valid until
/// checkpoint is freed). Writes length to `*len`. Returns NULL if no app state.
///
/// # Safety
/// `cp` must be a valid checkpoint pointer. `len` must be a valid pointer.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_checkpoint_app_state(
    cp: *const sandlock_checkpoint_t,
    len: *mut usize,
) -> *const u8 {
    if cp.is_null() || len.is_null() {
        return ptr::null();
    }
    match (*cp)._private.app_state.as_ref() {
        Some(data) => {
            *len = data.len();
            data.as_ptr()
        }
        None => {
            *len = 0;
            ptr::null()
        }
    }
}

/// Free a checkpoint handle.
///
/// # Safety
/// `cp` must be null or a valid checkpoint pointer.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_checkpoint_free(cp: *mut sandlock_checkpoint_t) {
    if !cp.is_null() {
        drop(Box::from_raw(cp));
    }
}

/// Restore a checkpoint into a fresh, fully-sandboxed process.
///
/// Builds a new sandbox from `policy` (with the optional `name`, as in
/// `sandlock_create`) and injects the checkpoint image over a parked child,
/// which resumes at the saved program counter under the full confinement.
/// Returns a live handle: the process is already running, so do NOT call
/// `sandlock_start` on it; manage it with `sandlock_handle_kill` /
/// `sandlock_handle_wait` / `sandlock_handle_free` as usual. Returns NULL on
/// error (any half-built child is reaped before returning).
///
/// Fds that could not be transparently restored (sockets, pipes, memfds,
/// pseudo-filesystem paths) are recorded on the handle; enumerate them with
/// `sandlock_handle_restore_skipped_len` / `_fd` / `_path`.
///
/// x86_64 restore engine only. The image is rebuilt by an `execve`'d restore
/// stub in a fresh, already-confined process, and the kernel vDSO is relocated
/// onto the checkpoint-recorded base, so ordinary libc programs resume; see
/// `Sandbox::restore_interactive` in sandlock-core.
///
/// # Safety
/// `policy` must be a valid policy pointer and `cp` a valid checkpoint
/// pointer. `name` may be NULL to auto-generate a sandbox name, or a valid
/// NUL-terminated string.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_restore_interactive(
    policy: *const sandlock_sandbox_t,
    name: *const c_char,
    cp: *const sandlock_checkpoint_t,
) -> *mut sandlock_handle_t {
    if policy.is_null() || cp.is_null() {
        return ptr::null_mut();
    }
    let policy = &(*policy)._private;
    let name = match optional_name(name) {
        Ok(n) => n,
        Err(_) => return ptr::null_mut(),
    };
    // Live (multi-threaded) runtime: the restored process is a long-lived
    // handle whose seccomp supervisor must keep pumping between FFI calls.
    let rt = match build_live_runtime() {
        Some(rt) => rt,
        None => return ptr::null_mut(),
    };
    let mut sb = match name {
        Some(ref n) => policy.clone().with_name(n.clone()),
        None => policy.clone(),
    };
    // Core returns a Process borrowing `sb`; it carries nothing the handle
    // does not, so let it drop and move `sb` into the handle (the process
    // keeps running; the Sandbox owns it). Skipped fds live on the Sandbox.
    let cp_ref = &(*cp)._private;
    let restored = matches!(
        block_on_runtime(&rt, async {
            sb.restore_interactive(cp_ref).await.map(|_| ())
        }),
        Some(Ok(()))
    );
    if !restored {
        // Dropping `sb` reaps any half-built child left by a failed restore.
        return ptr::null_mut();
    }
    Box::into_raw(Box::new(sandlock_handle_t {
        controller: sb.controller().ok(),
        sandbox: sb,
        runtime: rt,
    }))
}

/// Number of fds the restore that produced this handle could not
/// transparently recreate. 0 for a NULL handle or a handle not produced by
/// `sandlock_restore_interactive`.
///
/// # Safety
/// `h` must be null or a valid handle.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_restore_skipped_len(h: *const sandlock_handle_t) -> usize {
    if h.is_null() {
        return 0;
    }
    (*h).sandbox.restore_skipped().len()
}

/// The fd number of the i-th skipped entry (its fd in the checkpointed
/// process). Returns -1 if `h` is NULL or `i` is out of range.
///
/// # Safety
/// `h` must be null or a valid handle.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_restore_skipped_fd(
    h: *const sandlock_handle_t,
    i: usize,
) -> c_int {
    if h.is_null() {
        return -1;
    }
    match (*h).sandbox.restore_skipped().get(i) {
        Some(f) => f.fd,
        None => -1,
    }
}

/// The resource path of the i-th skipped entry (e.g. `pipe:[12345]`).
/// Returns a malloc'd C string to free with `sandlock_string_free`, or NULL
/// if `h` is NULL or `i` is out of range.
///
/// # Safety
/// `h` must be null or a valid handle.
#[cfg(feature = "checkpoint")]
#[no_mangle]
pub unsafe extern "C" fn sandlock_handle_restore_skipped_path(
    h: *const sandlock_handle_t,
    i: usize,
) -> *mut c_char {
    if h.is_null() {
        return ptr::null_mut();
    }
    match (*h).sandbox.restore_skipped().get(i) {
        Some(f) => match CString::new(f.path.as_str()) {
            Ok(cs) => cs.into_raw(),
            Err(_) => ptr::null_mut(),
        },
        None => ptr::null_mut(),
    }
}

// ----------------------------------------------------------------
// Platform query
// ----------------------------------------------------------------

/// Query the Landlock ABI version supported by the running kernel.
/// Returns the ABI version (>= 1), or -1 if Landlock is unavailable.
#[no_mangle]
pub extern "C" fn sandlock_landlock_abi_version() -> c_int {
    match sandlock_core::landlock_abi_version() {
        Ok(v) => v as c_int,
        Err(_) => -1,
    }
}

/// Return the minimum Landlock ABI version required by this build of sandlock.
#[no_mangle]
pub extern "C" fn sandlock_min_landlock_abi() -> c_int {
    sandlock_core::MIN_LANDLOCK_ABI as c_int
}

// ----------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------

unsafe fn optional_name(name: *const c_char) -> Result<Option<String>, std::str::Utf8Error> {
    if name.is_null() {
        Ok(None)
    } else {
        CStr::from_ptr(name).to_str().map(|s| Some(s.to_string()))
    }
}

unsafe fn read_argv(argv: *const *const c_char, argc: c_uint) -> Vec<String> {
    let mut args = Vec::new();
    for i in 0..argc as usize {
        let arg = CStr::from_ptr(*argv.add(i))
            .to_str()
            .unwrap_or("")
            .to_string();
        args.push(arg);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::policy_ret_to_verdict;
    use sandlock_core::policy_fn::Verdict;

    use super::{
        exit_reason, exit_signal, sandlock_exit_reason_t, sandlock_result_reason,
        sandlock_result_signal,
    };
    use sandlock_core::ExitStatus;

    #[test]
    fn exit_reason_maps_every_exit_status() {
        assert!(matches!(
            exit_reason(&ExitStatus::Code(0)),
            sandlock_exit_reason_t::Exited
        ));
        assert!(matches!(
            exit_reason(&ExitStatus::Signal(15)),
            sandlock_exit_reason_t::Signaled
        ));
        // SIGKILL folds into Killed in core, so KILLED is a distinct reason with
        // no recoverable signal — the "systemd-style minus oom-kill" boundary.
        assert!(matches!(
            exit_reason(&ExitStatus::Killed),
            sandlock_exit_reason_t::Killed
        ));
        assert!(matches!(
            exit_reason(&ExitStatus::Timeout),
            sandlock_exit_reason_t::Timeout
        ));
        assert_eq!(exit_signal(&ExitStatus::Signal(15)), 15);
        for s in [ExitStatus::Code(7), ExitStatus::Killed, ExitStatus::Timeout] {
            assert_eq!(exit_signal(&s), -1, "only Signal(n) yields a number");
        }
    }

    #[test]
    fn null_result_reason_is_killed_and_signal_minus_one() {
        unsafe {
            assert!(matches!(
                sandlock_result_reason(std::ptr::null()),
                sandlock_exit_reason_t::Killed
            ));
            assert_eq!(sandlock_result_signal(std::ptr::null()), -1);
        }
    }

    #[test]
    fn policy_ret_maps_documented_values() {
        assert_eq!(policy_ret_to_verdict(0), Verdict::Allow);
        assert_eq!(policy_ret_to_verdict(-1), Verdict::Deny);
        assert_eq!(policy_ret_to_verdict(-2), Verdict::Audit);
        assert_eq!(policy_ret_to_verdict(13), Verdict::DenyWith(13));
    }

    #[test]
    fn policy_ret_unrecognized_values_fail_closed() {
        // A negative other than -1/-2 is the classic `-errno` mistake; it must
        // deny, not silently allow.
        assert_eq!(policy_ret_to_verdict(-13), Verdict::Deny);
        assert_eq!(policy_ret_to_verdict(-3), Verdict::Deny);
        assert_eq!(policy_ret_to_verdict(i32::MIN), Verdict::Deny);
    }
}
