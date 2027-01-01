//! Materialize a container image into a cached rootfs for sandboxing.
//!
//! References follow skopeo's transport syntax (containers-transports(5)),
//! and like skopeo require the transport:
//!
//! - `docker://<ref>`: a registry, Docker Hub by default
//! - `docker-daemon:<ref>` or `docker-daemon:sha256:<id>`: an image in the
//!   local Docker daemon, fetched through its image-save API (Docker 25+)
//! - `oci:<dir>[:<tag>]`: an OCI image layout directory
//! - `oci-archive:<file>[:<tag>]`: a tar of an OCI image layout
//!
//! Every blob is checked against its digest, layers are applied without
//! privileges (see [`layer`]), and each image is unpacked once into
//! `$XDG_CACHE_HOME/sandlock/images/<config digest>/`. The config digest
//! is Docker's image id and names the content whatever the source or layer
//! compression, so one image is cached once.
//!
//! Pulling from a registry requires the `http` feature and network access.
//!
//! ```no_run
//! use sandlock_core::image;
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let image = image::pull("docker://python:3.12", None).await?;
//! let cmd = image.config.default_cmd();
//! # Ok(())
//! # }
//! ```

use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{SandboxRuntimeError, SandlockError};

#[cfg(feature = "http")]
mod docker;
mod layer;
mod oci;
#[cfg(feature = "http")]
mod registry;

/// An unpacked image: its root filesystem and how it expects to be run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Image {
    pub rootfs: PathBuf,
    pub config: ImageConfig,
}

/// Metadata for one unpacked image in the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedImage {
    pub digest: String,
    pub size: u64,
    pub unpacked: std::time::SystemTime,
}

/// The run settings an image carries in its config blob.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ImageConfig {
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub working_dir: Option<String>,
}

impl ImageConfig {
    /// Entrypoint followed by Cmd, or `/bin/sh` when the image sets neither.
    pub fn default_cmd(&self) -> Vec<String> {
        let combined: Vec<String> = self.entrypoint.iter().chain(&self.cmd).cloned().collect();
        if combined.is_empty() {
            vec!["/bin/sh".into()]
        } else {
            combined
        }
    }
}

/// Summary of what [`prune`] removed and skipped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneResult {
    pub removed_images: Vec<String>,
    pub skipped_images: Vec<String>,
    pub removed_temp: usize,
    pub removed_blobs: usize,
}

pub(crate) struct ImageLock {
    _lock: OwnedFd,
}

enum TryLock {
    Locked(OwnedFd),
    Busy,
    Gone,
}

pub(super) struct LockedTemp {
    pub path: PathBuf,
    _lock: Option<OwnedFd>,
}

/// List unpacked images in the cache, newest first.
pub fn list(cache_dir: Option<&Path>) -> Result<Vec<CachedImage>, SandlockError> {
    Cache::new(cache_dir).list()
}

/// Remove the cached image matching `prefix` (a 1..=64 char lowercase hex
/// digest or unique prefix). Returns the full removed digest.
pub fn remove(prefix: &str, cache_dir: Option<&Path>) -> Result<String, SandlockError> {
    Cache::new(cache_dir).remove(prefix)
}

/// Remove unused cached images, unlocked temp entries, and unreferenced
/// manifest/index blobs. Images held by a running sandbox or active pull are
/// skipped.
pub fn prune(cache_dir: Option<&Path>) -> Result<PruneResult, SandlockError> {
    Cache::new(cache_dir).prune()
}

pub(crate) fn lock_image_shared(image_dir: &Path) -> Result<ImageLock, SandlockError> {
    let missing = || {
        SandboxRuntimeError::Child(format!(
            "image at {} is no longer in the cache; pull the image again",
            image_dir.display()
        ))
        .into()
    };

    let Some(fd) = open_for_lock(image_dir, true).map_err(SandboxRuntimeError::Io)? else {
        return Err(missing());
    };
    flock_retry_eintr(&fd, libc::LOCK_SH).map_err(SandboxRuntimeError::Io)?;

    let stat = fstat(&fd).map_err(SandboxRuntimeError::Io)?;
    let meta = match fs::symlink_metadata(image_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(missing()),
        Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
    };
    if stat_id(&stat) != meta_id(&meta) {
        return Err(missing());
    }
    let config_ok = match fs::symlink_metadata(image_dir.join(CONFIG_FILE)) {
        Ok(m) => m.file_type().is_file(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
    };
    let rootfs_ok = match fs::symlink_metadata(image_dir.join("rootfs")) {
        Ok(m) => m.file_type().is_dir(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
    };
    if !config_ok || !rootfs_ok {
        return Err(missing());
    }
    Ok(ImageLock { _lock: fd })
}

fn flock_retry_eintr(fd: &OwnedFd, op: libc::c_int) -> io::Result<()> {
    loop {
        let rc = unsafe { libc::flock(fd.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn is_unsupported_flock_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EBADF) | Some(libc::ENOLCK) | Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)
    )
}

fn stat_id(stat: &libc::stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

fn meta_id(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn fstat(fd: &OwnedFd) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

fn open_for_lock(path: &Path, is_dir: bool) -> io::Result<Option<OwnedFd>> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    if is_dir {
        flags |= libc::O_DIRECTORY;
    }
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOENT) | Some(libc::ENOTDIR) | Some(libc::ELOOP)
        ) {
            return Ok(None);
        }
        return Err(err);
    }
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn try_lock_exclusive(path: &Path, is_dir: bool) -> io::Result<TryLock> {
    let Some(fd) = open_for_lock(path, is_dir)? else {
        return Ok(TryLock::Gone);
    };
    let stat = fstat(&fd)?;
    let mode_ok = if is_dir {
        stat.st_mode & libc::S_IFMT == libc::S_IFDIR
    } else {
        stat.st_mode & libc::S_IFMT == libc::S_IFREG
    };
    if !mode_ok {
        return Ok(TryLock::Gone);
    }
    if let Err(err) = flock_retry_eintr(&fd, libc::LOCK_EX | libc::LOCK_NB) {
        if err.kind() == io::ErrorKind::WouldBlock {
            return Ok(TryLock::Busy);
        }
        return Err(err);
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(TryLock::Gone),
        Err(e) => return Err(e),
    };
    if stat_id(&stat) != meta_id(&meta) {
        return Ok(TryLock::Gone);
    }
    Ok(TryLock::Locked(fd))
}

pub(super) fn create_locked_temp_dir(
    dir: &Path,
    suffix: &str,
) -> Result<LockedTemp, SandlockError> {
    fs::create_dir_all(dir).map_err(SandboxRuntimeError::Io)?;
    loop {
        let path = dir.join(format!(".tmp-{}{suffix}", uuid::Uuid::new_v4()));
        match fs::create_dir(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
        }
        match try_lock_exclusive(&path, true) {
            Ok(TryLock::Locked(fd)) => {
                return Ok(LockedTemp {
                    path,
                    _lock: Some(fd),
                });
            }
            Ok(TryLock::Busy | TryLock::Gone) => continue,
            Err(e) if is_unsupported_flock_error(&e) => {
                return Ok(LockedTemp { path, _lock: None });
            }
            Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
        }
    }
}

#[cfg(feature = "http")]
pub(super) fn create_locked_temp_file(
    dir: &Path,
    suffix: &str,
) -> Result<LockedTemp, SandlockError> {
    fs::create_dir_all(dir).map_err(SandboxRuntimeError::Io)?;
    loop {
        let path = dir.join(format!(".tmp-{}{suffix}", uuid::Uuid::new_v4()));
        let file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
        };
        let fd: OwnedFd = file.into();
        if let Err(err) = flock_retry_eintr(&fd, libc::LOCK_EX | libc::LOCK_NB) {
            if err.kind() == io::ErrorKind::WouldBlock {
                continue;
            }
            if is_unsupported_flock_error(&err) {
                return Ok(LockedTemp { path, _lock: None });
            }
            return Err(SandboxRuntimeError::Io(err).into());
        }
        let stat = fstat(&fd).map_err(SandboxRuntimeError::Io)?;
        let same = match fs::symlink_metadata(&path) {
            Ok(m) => stat_id(&stat) == meta_id(&m),
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
        };
        if !same {
            continue;
        }
        return Ok(LockedTemp {
            path,
            _lock: Some(fd),
        });
    }
}

pub(super) fn remove_dir_all_chmod(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
        Err(e) => return Err(e),
    }
    chmod_dirs_writable(path);
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn chmod_dirs_writable(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let mode = meta.mode() & 0o7777;
        if mode & 0o700 != 0o700 {
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(mode | 0o700));
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            if fs::symlink_metadata(&child).is_ok_and(|m| m.file_type().is_dir()) {
                stack.push(child);
            }
        }
    }
}

fn remove_locked_dir(cache_dir: &Path, entry: &Path, _lock: &OwnedFd) -> io::Result<bool> {
    let trash = cache_dir.join(format!(".tmp-rm-{}", uuid::Uuid::new_v4()));
    match fs::rename(entry, &trash) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    remove_dir_all_chmod(&trash)?;
    Ok(true)
}

/// Resolve `reference` to an unpacked image, unpacking it on first use.
pub async fn pull(reference: &str, cache_dir: Option<&Path>) -> Result<Image, SandlockError> {
    let cache = Cache::new(cache_dir);
    match Source::parse(reference)? {
        #[cfg(feature = "http")]
        Source::Registry(name) => registry::pull(&cache, &name).await,
        #[cfg(feature = "http")]
        Source::DockerDaemon(name) => docker::pull(&cache, &name).await,
        #[cfg(not(feature = "http"))]
        Source::Registry(_) | Source::DockerDaemon(_) => {
            Err(crate::error::SandboxError::FeatureDisabled {
                what: format!("image reference {reference:?}"),
                feature: "http",
            }
            .into())
        }
        Source::OciDir { path, tag } => {
            blocking(move || {
                let blobs = oci::LayoutDir::open(&path)?;
                from_layout(&cache, &blobs, tag.as_deref())
            })
            .await
        }
        Source::OciArchive { path, tag } => {
            blocking(move || {
                let blobs = oci::LayoutArchive::open(&path)?;
                from_layout(&cache, &blobs, tag.as_deref())
            })
            .await
        }
    }
}

#[derive(Debug, PartialEq)]
enum Source {
    OciDir { path: PathBuf, tag: Option<String> },
    OciArchive { path: PathBuf, tag: Option<String> },
    Registry(String),
    DockerDaemon(String),
}

impl Source {
    fn parse(reference: &str) -> Result<Source, SandlockError> {
        if let Some(rest) = reference.strip_prefix("oci:") {
            let (path, tag) = split_tag(rest);
            Ok(Source::OciDir { path, tag })
        } else if let Some(rest) = reference.strip_prefix("oci-archive:") {
            let (path, tag) = split_tag(rest);
            Ok(Source::OciArchive { path, tag })
        } else if let Some(name) = reference
            .strip_prefix("docker-daemon:")
            .filter(|n| !n.is_empty())
        {
            Ok(Source::DockerDaemon(name.to_string()))
        } else if let Some(name) = reference
            .strip_prefix("docker://")
            .filter(|n| !n.is_empty())
        {
            Ok(Source::Registry(name.to_string()))
        } else {
            Err(SandboxRuntimeError::Child(format!(
                "image reference {reference:?} needs a transport, as with skopeo: \
                 docker://{reference} for a registry, docker-daemon:{reference} for \
                 the local Docker daemon, oci:<dir> or oci-archive:<file>"
            ))
            .into())
        }
    }
}

/// `path[:tag]`, where a trailing `:x` only counts as a tag if `x` could
/// not be part of a path.
fn split_tag(rest: &str) -> (PathBuf, Option<String>) {
    match rest.rsplit_once(':') {
        Some((path, tag)) if !tag.is_empty() && !tag.contains('/') => {
            (path.into(), Some(tag.to_string()))
        }
        _ => (rest.into(), None),
    }
}

fn from_layout(
    cache: &Cache,
    blobs: &dyn oci::Blobs,
    tag: Option<&str>,
) -> Result<Image, SandlockError> {
    let manifest = oci::resolve(blobs, tag)?;
    cache.get_or_build(oci::digest_hex(&manifest.config.digest)?, |rootfs| {
        unpack(blobs, &manifest, rootfs)
    })
}

fn unpack(
    blobs: &dyn oci::Blobs,
    manifest: &oci::Manifest,
    rootfs: &Path,
) -> Result<ImageConfig, SandlockError> {
    oci::unpack(blobs, manifest, rootfs)?;
    let mut config = oci::config(blobs, manifest)?;
    if let Some(dir) = config.working_dir.take() {
        config.working_dir = Some(resolve_working_dir(rootfs, &dir)?);
    }
    Ok(config)
}

/// Create WorkingDir if missing, as Docker does, and pin it to its
/// symlink-free path inside the rootfs: the child chdirs to a host path
/// joined from it, so a symlink in the image could otherwise start the
/// sandbox outside its rootfs.
fn resolve_working_dir(rootfs: &Path, dir: &str) -> Result<String, SandlockError> {
    use crate::sys::fs::{mkdirp_in_root, openat2_in_root};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let fail = |e: io::Error| SandboxRuntimeError::Child(format!("image: WorkingDir {dir}: {e}"));
    mkdirp_in_root(rootfs, dir, 0o755).map_err(|e| fail(io::Error::from_raw_os_error(e)))?;
    let fd = openat2_in_root(
        rootfs,
        dir,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    )
    .map_err(|e| fail(io::Error::from_raw_os_error(e)))?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let real = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).map_err(fail)?;
    let root = fs::canonicalize(rootfs).map_err(fail)?;
    let inside = real
        .strip_prefix(&root)
        .map_err(|_| fail(io::Error::other("resolves outside the rootfs")))?;
    Ok(format!("/{}", inside.display()))
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, SandlockError> + Send + 'static,
) -> Result<T, SandlockError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| SandboxRuntimeError::Child(format!("image task failed: {e}")))?
}

/// Unpacked images keyed by content digest. An entry is built in a private
/// temp dir and renamed into place, so a visible entry is always complete
/// and concurrent first uses of one image cannot corrupt each other.
#[derive(Clone)]
struct Cache {
    dir: PathBuf,
}

const CONFIG_FILE: &str = "config.json";

impl Cache {
    fn new(dir: Option<&Path>) -> Self {
        let dir = dir.map(PathBuf::from).unwrap_or_else(|| {
            let base = std::env::var_os("XDG_CACHE_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
                    PathBuf::from(home).join(".cache")
                });
            base.join("sandlock/images")
        });
        Cache { dir }
    }

    fn lookup(&self, key: &str) -> Option<Image> {
        let entry = self.dir.join(key);
        let config = fs::read(entry.join(CONFIG_FILE)).ok()?;
        let config = serde_json::from_slice(&config).ok()?;
        Some(Image {
            rootfs: entry.join("rootfs"),
            config,
        })
    }

    fn list(&self) -> Result<Vec<CachedImage>, SandlockError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
        };

        let mut images = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if !is_hex_digest(name) {
                continue;
            }
            match entry.file_type() {
                Ok(ft) if ft.is_dir() => {}
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            }
            let entry_path = entry.path();
            let meta = match fs::symlink_metadata(entry_path.join(CONFIG_FILE)) {
                Ok(meta) if meta.file_type().is_file() => meta,
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            };
            match fs::symlink_metadata(entry_path.join("rootfs")) {
                Ok(rootfs_meta) if rootfs_meta.file_type().is_dir() => {}
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            }
            let unpacked = meta.modified().map_err(SandboxRuntimeError::Io)?;
            let size = dir_size(&entry_path).map_err(SandboxRuntimeError::Io)?;
            images.push(CachedImage {
                digest: name.to_string(),
                size,
                unpacked,
            });
        }

        images.sort_by(|a, b| {
            b.unpacked
                .cmp(&a.unpacked)
                .then_with(|| a.digest.cmp(&b.digest))
        });
        Ok(images)
    }

    fn remove(&self, prefix: &str) -> Result<String, SandlockError> {
        if prefix.is_empty()
            || prefix.len() > 64
            || !prefix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(SandboxRuntimeError::Child(format!(
                "invalid image digest prefix {prefix:?}: expected 1 to 64 lowercase hex characters"
            ))
            .into());
        }

        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(SandboxRuntimeError::Child(format!(
                    "no cached image matches {prefix:?}"
                ))
                .into());
            }
            Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
        };

        let mut matches = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if !is_hex_digest(name) || !name.starts_with(prefix) {
                continue;
            }
            match entry.file_type() {
                Ok(ft) if ft.is_dir() => matches.push(name.to_string()),
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            }
        }

        let digest = match matches.len() {
            0 => {
                return Err(SandboxRuntimeError::Child(format!(
                    "no cached image matches {prefix:?}"
                ))
                .into());
            }
            1 => matches.pop().unwrap(),
            n => {
                return Err(SandboxRuntimeError::Child(format!(
                    "image digest prefix {prefix:?} is ambiguous ({n} matches)"
                ))
                .into());
            }
        };

        let entry_path = self.dir.join(&digest);
        match try_lock_exclusive(&entry_path, true) {
            Ok(TryLock::Locked(lock)) => {
                let removed = remove_locked_dir(&self.dir, &entry_path, &lock)
                    .map_err(SandboxRuntimeError::Io)?;
                if !removed {
                    return Err(SandboxRuntimeError::Child(format!(
                        "no cached image matches {prefix:?}"
                    ))
                    .into());
                }
                Ok(digest)
            }
            Ok(TryLock::Busy) => {
                Err(SandboxRuntimeError::Child(format!("image {} is in use", &digest[..12])).into())
            }
            Ok(TryLock::Gone) => Err(SandboxRuntimeError::Child(format!(
                "no cached image matches {prefix:?}"
            ))
            .into()),
            Err(e) => Err(SandboxRuntimeError::Child(format!(
                "cannot lock image {} for removal: {e}",
                &digest[..12]
            ))
            .into()),
        }
    }

    fn prune(&self) -> Result<PruneResult, SandlockError> {
        let mut result = PruneResult::default();
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(result),
            Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
        };

        let mut kept_digests = HashSet::new();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            };
            let path = entry.path();
            if is_hex_digest(name) && ft.is_dir() {
                match try_lock_exclusive(&path, true) {
                    Ok(TryLock::Locked(lock)) => {
                        if remove_locked_dir(&self.dir, &path, &lock)
                            .map_err(SandboxRuntimeError::Io)?
                        {
                            result.removed_images.push(name.to_string());
                        }
                    }
                    Ok(TryLock::Busy) => {
                        result.skipped_images.push(name.to_string());
                        kept_digests.insert(name.to_string());
                    }
                    Ok(TryLock::Gone) => {}
                    Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
                }
            } else if name.starts_with(".tmp-") {
                let is_dir = if ft.is_dir() {
                    true
                } else if ft.is_file() {
                    false
                } else {
                    continue;
                };
                match try_lock_exclusive(&path, is_dir) {
                    Ok(TryLock::Locked(_lock)) => {
                        let removed = if is_dir {
                            remove_dir_all_chmod(&path).map_err(SandboxRuntimeError::Io)?;
                            true
                        } else {
                            unlink_if_exists(&path).map_err(SandboxRuntimeError::Io)?
                        };
                        if removed {
                            result.removed_temp += 1;
                        }
                    }
                    Ok(TryLock::Busy | TryLock::Gone) => {}
                    Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
                }
            }
        }

        self.prune_blobs(&kept_digests, &mut result)?;
        result.removed_images.sort();
        result.skipped_images.sort();
        Ok(result)
    }

    fn prune_blobs(
        &self,
        kept_digests: &HashSet<String>,
        result: &mut PruneResult,
    ) -> Result<(), SandlockError> {
        let blobs_dir = self.dir.join("blobs/sha256");
        match fs::symlink_metadata(&blobs_dir) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
        }
        let entries = match fs::read_dir(&blobs_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
        };

        let mut blob_files: Vec<(String, PathBuf)> = Vec::new();
        let mut kept_blobs: HashSet<String> = HashSet::new();
        let mut indexes: Vec<(String, Vec<String>)> = Vec::new();

        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            };
            if !ft.is_file() {
                continue;
            }
            let path = entry.path();
            if name.starts_with(".tmp-") {
                match try_lock_exclusive(&path, false) {
                    Ok(TryLock::Locked(_lock)) => {
                        if unlink_if_exists(&path).map_err(SandboxRuntimeError::Io)? {
                            result.removed_temp += 1;
                        }
                    }
                    Ok(TryLock::Busy | TryLock::Gone) => {}
                    Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
                }
            } else if is_hex_digest(name) {
                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) if m.file_type().is_file() => m,
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
                };
                if meta.len() <= oci::MAX_JSON_BLOB {
                    if let Ok(bytes) = fs::read(&path) {
                        match oci::parse_node(&bytes, name) {
                            Ok(oci::Parsed::Manifest(manifest)) => {
                                if oci::digest_hex(&manifest.config.digest)
                                    .is_ok_and(|hex| kept_digests.contains(hex))
                                {
                                    kept_blobs.insert(name.to_string());
                                }
                            }
                            Ok(oci::Parsed::Index(descs)) => {
                                let children = descs
                                    .iter()
                                    .filter_map(|d| oci::digest_hex(&d.digest).ok())
                                    .map(String::from)
                                    .collect();
                                indexes.push((name.to_string(), children));
                            }
                            Err(_) => {}
                        }
                    }
                }
                blob_files.push((name.to_string(), path));
            }
        }

        loop {
            let mut changed = false;
            for (name, children) in &indexes {
                if !kept_blobs.contains(name) && children.iter().any(|c| kept_blobs.contains(c)) {
                    kept_blobs.insert(name.clone());
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        for (name, path) in blob_files {
            if !kept_blobs.contains(&name)
                && unlink_if_exists(&path).map_err(SandboxRuntimeError::Io)?
            {
                result.removed_blobs += 1;
            }
        }
        Ok(())
    }

    fn get_or_build(
        &self,
        key: &str,
        build: impl FnOnce(&Path) -> Result<ImageConfig, SandlockError>,
    ) -> Result<Image, SandlockError> {
        if let Some(image) = self.lookup(key) {
            return Ok(image);
        }
        let tmp = create_locked_temp_dir(&self.dir, "")?;
        let result = self.build_into(&tmp.path, key, build);
        if result.is_err() {
            let _ = remove_dir_all_chmod(&tmp.path);
        }
        result
    }

    fn build_into(
        &self,
        tmp: &Path,
        key: &str,
        build: impl FnOnce(&Path) -> Result<ImageConfig, SandlockError>,
    ) -> Result<Image, SandlockError> {
        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(&rootfs).map_err(SandboxRuntimeError::Io)?;
        let config = build(&rootfs)?;
        let json =
            serde_json::to_vec(&config).map_err(|e| SandboxRuntimeError::Child(e.to_string()))?;
        fs::write(tmp.join(CONFIG_FILE), json).map_err(SandboxRuntimeError::Io)?;

        let entry = self.dir.join(key);
        // Only an entry without a config can be stale: complete ones are
        // renamed into place whole.
        if entry.exists() && self.lookup(key).is_none() {
            if let Ok(TryLock::Locked(lock)) = try_lock_exclusive(&entry, true) {
                if self.lookup(key).is_none() {
                    let _ = remove_locked_dir(&self.dir, &entry, &lock);
                }
            }
        }
        match fs::rename(tmp, &entry) {
            Ok(()) => {}
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTEMPTY) | Some(libc::EEXIST)) => {
                let _ = remove_dir_all_chmod(tmp);
            }
            Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
        }
        self.lookup(key).ok_or_else(|| {
            SandboxRuntimeError::Io(io::Error::other(format!(
                "image cache entry {key} vanished"
            )))
            .into()
        })
    }
}

fn unlink_if_exists(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn is_hex_digest(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn dir_size(path: &Path) -> io::Result<u64> {
    let mut total = 0u64;
    let mut seen = HashSet::new();
    let mut stack = vec![path.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let entry_path = entry.path();
            let meta = match fs::symlink_metadata(&entry_path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                stack.push(entry_path);
            } else if ft.is_file() {
                if meta.nlink() > 1 && !seen.insert((meta.dev(), meta.ino())) {
                    continue;
                }
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oci::tests::{tar_of, TestLayout};

    #[cfg(not(feature = "http"))]
    #[tokio::test]
    async fn network_transports_need_the_http_feature() {
        for reference in ["docker://alpine", "docker-daemon:alpine"] {
            let err = pull(reference, Some(Path::new("/nonexistent")))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("\"http\" feature"), "{err}");
        }
    }

    #[test]
    fn default_cmd_combines_entrypoint_and_cmd() {
        let cfg = ImageConfig {
            entrypoint: vec!["/bin/sh".into(), "-c".into()],
            cmd: vec!["echo hi".into()],
            ..Default::default()
        };
        assert_eq!(cfg.default_cmd(), vec!["/bin/sh", "-c", "echo hi"]);
    }

    #[test]
    fn default_cmd_falls_back_to_bin_sh() {
        assert_eq!(ImageConfig::default().default_cmd(), vec!["/bin/sh"]);
    }

    #[test]
    fn parses_transports() {
        let dir = |p: &str, t: Option<&str>| Source::OciDir {
            path: p.into(),
            tag: t.map(String::from),
        };
        assert_eq!(
            Source::parse("oci:/srv/img").unwrap(),
            dir("/srv/img", None)
        );
        assert_eq!(
            Source::parse("oci:/srv/img:v1").unwrap(),
            dir("/srv/img", Some("v1"))
        );
        assert_eq!(Source::parse("oci:rel/img").unwrap(), dir("rel/img", None));
        assert_eq!(
            Source::parse("oci-archive:/tmp/x.tar:latest").unwrap(),
            Source::OciArchive {
                path: "/tmp/x.tar".into(),
                tag: Some("latest".into())
            }
        );
        assert_eq!(
            Source::parse("docker-daemon:python:3.12").unwrap(),
            Source::DockerDaemon("python:3.12".into())
        );
        assert_eq!(
            Source::parse("docker-daemon:sha256:abc").unwrap(),
            Source::DockerDaemon("sha256:abc".into())
        );
        assert_eq!(
            Source::parse("docker://ghcr.io/a/b").unwrap(),
            Source::Registry("ghcr.io/a/b".into())
        );
        let err = Source::parse("python:3.12").unwrap_err().to_string();
        assert!(
            err.contains("docker://python:3.12") && err.contains("docker-daemon:python:3.12"),
            "{err}"
        );
        assert!(Source::parse("docker-daemon:").is_err());
        assert!(Source::parse("docker://").is_err());
    }

    fn one_layer_layout(file: &str) -> TestLayout {
        let layout = TestLayout::new();
        let img = layout.image(
            &[(
                "application/vnd.oci.image.layer.v1.tar",
                tar_of(&[(file, b"x")]),
            )],
            serde_json::json!({"config": {"Cmd": ["run"]}}),
        );
        layout.index(vec![img]);
        layout
    }

    #[tokio::test]
    async fn pull_unpacks_once_then_hits_cache() {
        let layout = one_layer_layout("hello");
        let cache = tempfile::tempdir().unwrap();
        let reference = format!("oci:{}", layout.path().display());

        let first = pull(&reference, Some(cache.path())).await.unwrap();
        assert!(first.rootfs.join("hello").is_file());
        assert_eq!(first.config.cmd, vec!["run"]);

        // Only the index and manifest are consulted on a hit.
        let index: serde_json::Value =
            serde_json::from_slice(&fs::read(layout.path().join("index.json")).unwrap()).unwrap();
        let manifest = index["manifests"][0]["digest"]
            .as_str()
            .unwrap()
            .trim_start_matches("sha256:")
            .to_string();
        for blob in fs::read_dir(layout.path().join("blobs/sha256")).unwrap() {
            let blob = blob.unwrap();
            if blob.file_name() != manifest.as_str() {
                fs::remove_file(blob.path()).unwrap();
            }
        }
        let second = pull(&reference, Some(cache.path())).await.unwrap();
        assert_eq!(second.rootfs, first.rootfs);
        assert_eq!(second.config, first.config);
        let entries: Vec<_> = fs::read_dir(cache.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1, "no temp dirs left behind: {entries:?}");
    }

    #[test]
    fn builder_image_only_fills_unset_env_and_cwd() {
        let image = Image {
            rootfs: "/cache/img/rootfs".into(),
            config: ImageConfig {
                env: vec![
                    "PATH=/usr/local/bin:/usr/bin".into(),
                    "LANG=C.UTF-8".into(),
                    "NOEQUALS".into(),
                ],
                working_dir: Some("/srv".into()),
                ..Default::default()
            },
        };
        let b = crate::SandboxBuilder::default()
            .env_var("LANG", "en_US.UTF-8")
            .image(&image);
        assert_eq!(b.env["PATH"], "/usr/local/bin:/usr/bin");
        assert_eq!(b.env["LANG"], "en_US.UTF-8");
        assert!(!b.env.contains_key("NOEQUALS"));
        assert_eq!(b.cwd.as_deref(), Some(Path::new("/srv")));
        assert_eq!(b.chroot.as_deref(), Some(image.rootfs.as_path()));
        assert_eq!(b.workdir.as_deref(), Some(image.rootfs.as_path()));

        let b = crate::SandboxBuilder::default()
            .image(&image)
            .cwd("/tmp")
            .env_var("PATH", "/bin");
        assert_eq!(b.cwd.as_deref(), Some(Path::new("/tmp")));
        assert_eq!(b.env["PATH"], "/bin");
    }

    #[test]
    fn image_writes_are_always_discarded() {
        use crate::sandbox::BranchAction;
        let rootfs = tempfile::tempdir().unwrap();
        let image = Image {
            rootfs: rootfs.path().to_path_buf(),
            config: ImageConfig::default(),
        };
        let build = |b: crate::SandboxBuilder| b.build();

        let sb = build(crate::SandboxBuilder::default().image(&image)).unwrap();
        assert_eq!(sb.on_exit, BranchAction::Abort);
        assert_eq!(sb.on_error, BranchAction::Abort);
        assert_eq!(sb.workdir.as_deref(), Some(rootfs.path()));

        let explicit = crate::SandboxBuilder::default()
            .on_exit(BranchAction::Abort)
            .image(&image);
        assert!(build(explicit).is_ok());

        let other = tempfile::tempdir().unwrap();
        let err = build(
            crate::SandboxBuilder::default()
                .workdir(other.path())
                .image(&image),
        )
        .unwrap_err();
        assert!(err.to_string().contains("copy-on-write root"), "{err}");

        for action in [BranchAction::Commit, BranchAction::Keep] {
            let err = build(
                crate::SandboxBuilder::default()
                    .image(&image)
                    .on_exit(action.clone()),
            )
            .unwrap_err();
            assert!(err.to_string().contains("on_exit must be abort"), "{err}");
            let err = build(
                crate::SandboxBuilder::default()
                    .on_error(action)
                    .image(&image),
            )
            .unwrap_err();
            assert!(err.to_string().contains("on_error must be abort"), "{err}");
        }
    }

    #[test]
    fn working_dir_is_created_and_pinned_inside_rootfs() {
        let outside = tempfile::tempdir().unwrap();
        let rootfs = tempfile::tempdir().unwrap();
        let r = rootfs.path();
        fs::create_dir_all(r.join("usr/src")).unwrap();
        std::os::unix::fs::symlink("/usr/src", r.join("app")).unwrap();
        std::os::unix::fs::symlink("../../../../../../..", r.join("up")).unwrap();
        std::os::unix::fs::symlink(outside.path(), r.join("out")).unwrap();

        assert_eq!(resolve_working_dir(r, "/work/dir").unwrap(), "/work/dir");
        assert!(r.join("work/dir").is_dir());
        assert_eq!(
            resolve_working_dir(r, "/app/proj").unwrap(),
            "/usr/src/proj"
        );
        assert_eq!(resolve_working_dir(r, "/up").unwrap(), "/");
        let _ = resolve_working_dir(r, "/out/x");
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    #[test]
    fn stale_entry_without_config_is_rebuilt() {
        let cache = tempfile::tempdir().unwrap();
        let cache = Cache::new(Some(cache.path()));
        fs::create_dir_all(cache.dir.join("k/rootfs/old")).unwrap();

        let image = cache
            .get_or_build("k", |rootfs| {
                fs::write(rootfs.join("new"), b"").unwrap();
                Ok(ImageConfig::default())
            })
            .unwrap();
        assert!(image.rootfs.join("new").exists());
        assert!(!image.rootfs.join("old").exists());
    }

    #[test]
    fn losing_a_build_race_keeps_the_winner() {
        let cache = tempfile::tempdir().unwrap();
        let cache = Cache::new(Some(cache.path()));
        let image = cache
            .get_or_build("k", |rootfs| {
                // Another process finishes the same image mid-build.
                cache
                    .get_or_build("k", |r| {
                        fs::write(r.join("winner"), b"").unwrap();
                        Ok(ImageConfig::default())
                    })
                    .unwrap();
                fs::write(rootfs.join("loser"), b"").unwrap();
                Ok(ImageConfig::default())
            })
            .unwrap();
        assert!(image.rootfs.join("winner").exists());
        assert!(!image.rootfs.join("loser").exists());
        assert_eq!(fs::read_dir(&cache.dir).unwrap().count(), 1);
    }

    #[test]
    fn failed_build_leaves_nothing_behind() {
        let cache = tempfile::tempdir().unwrap();
        let cache = Cache::new(Some(cache.path()));
        let res = cache.get_or_build("k", |_| {
            Err(SandboxRuntimeError::Child("boom".into()).into())
        });
        assert!(res.is_err());
        assert_eq!(fs::read_dir(&cache.dir).unwrap().count(), 0);
    }

    fn write_cached_image(
        cache_dir: &Path,
        digest: &str,
        config_bytes: &[u8],
        mtime: std::time::SystemTime,
    ) -> PathBuf {
        let dir = cache_dir.join(digest);
        fs::create_dir_all(dir.join("rootfs")).unwrap();
        let cfg_path = dir.join(CONFIG_FILE);
        fs::write(&cfg_path, config_bytes).unwrap();
        fs::File::options()
            .write(true)
            .open(&cfg_path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        dir
    }

    #[test]
    fn list_missing_or_empty_cache_returns_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist");
        assert!(list(Some(&missing)).unwrap().is_empty());
        assert!(list(Some(tmp.path())).unwrap().is_empty());
    }

    #[test]
    fn list_ignores_non_image_entries_and_sorts_newest_first() {
        let tmp = tempfile::tempdir().unwrap();
        let older_digest = "a".repeat(64);
        let newer_digest = "b".repeat(64);
        let incomplete_digest = "c".repeat(64);
        let base_time = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        let older_time = base_time;
        let newer_time = base_time + std::time::Duration::from_secs(60);

        let older_dir = write_cached_image(tmp.path(), &older_digest, b"{}", older_time);
        fs::write(older_dir.join("rootfs/file.bin"), vec![0u8; 10]).unwrap();

        let newer_dir = write_cached_image(tmp.path(), &newer_digest, b"{}", newer_time);
        fs::write(newer_dir.join("rootfs/big.bin"), vec![0u8; 25]).unwrap();

        fs::create_dir_all(tmp.path().join("blobs/sha256")).unwrap();
        fs::write(tmp.path().join("blobs/sha256/abc"), b"blob").unwrap();
        fs::create_dir_all(tmp.path().join(".tmp-123/rootfs")).unwrap();
        fs::create_dir_all(tmp.path().join(&incomplete_digest).join("rootfs")).unwrap();

        let images = list(Some(tmp.path())).unwrap();
        assert_eq!(images.len(), 2);

        assert_eq!(images[0].digest, newer_digest);
        assert_eq!(images[0].size, 2 + 25);
        assert_eq!(images[0].unpacked, newer_time);

        assert_eq!(images[1].digest, older_digest);
        assert_eq!(images[1].size, 2 + 10);
        assert_eq!(images[1].unpacked, older_time);
    }

    #[test]
    fn list_does_not_follow_symlinks_and_deduplicates_hard_links() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        fs::create_dir_all(&cache_dir).unwrap();

        let external = tmp.path().join("external.bin");
        fs::write(&external, vec![0u8; 4096]).unwrap();

        let digest = "d".repeat(64);
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(2000);
        let img_dir = write_cached_image(&cache_dir, &digest, b"{}", mtime);
        let rootfs = img_dir.join("rootfs");

        let original = rootfs.join("original.bin");
        fs::write(&original, vec![0u8; 100]).unwrap();
        fs::hard_link(&original, rootfs.join("hardlink.bin")).unwrap();

        std::os::unix::fs::symlink(&external, rootfs.join("ext-link")).unwrap();
        std::os::unix::fs::symlink("loop-b", rootfs.join("loop-a")).unwrap();
        std::os::unix::fs::symlink("loop-a", rootfs.join("loop-b")).unwrap();
        std::os::unix::fs::symlink(".", rootfs.join("self-dir")).unwrap();

        let images = list(Some(&cache_dir)).unwrap();
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].digest, digest);
        assert_eq!(images[0].size, 2 + 100);
    }

    #[test]
    fn list_skips_missing_rootfs_and_symlinked_config() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        fs::create_dir_all(&cache_dir).unwrap();

        let valid = "1".repeat(64);
        let no_rootfs = "2".repeat(64);
        let file_rootfs = "3".repeat(64);
        let symlink_config = "4".repeat(64);
        let loop_config = "5".repeat(64);
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(3000);

        write_cached_image(&cache_dir, &valid, b"{}", mtime);

        fs::create_dir_all(cache_dir.join(&no_rootfs)).unwrap();
        fs::write(cache_dir.join(&no_rootfs).join(CONFIG_FILE), b"{}").unwrap();

        fs::create_dir_all(cache_dir.join(&file_rootfs)).unwrap();
        fs::write(cache_dir.join(&file_rootfs).join(CONFIG_FILE), b"{}").unwrap();
        fs::write(cache_dir.join(&file_rootfs).join("rootfs"), b"not a dir").unwrap();

        let external = tmp.path().join("external.json");
        fs::write(&external, b"{}").unwrap();
        fs::create_dir_all(cache_dir.join(&symlink_config).join("rootfs")).unwrap();
        std::os::unix::fs::symlink(&external, cache_dir.join(&symlink_config).join(CONFIG_FILE))
            .unwrap();

        fs::create_dir_all(cache_dir.join(&loop_config).join("rootfs")).unwrap();
        std::os::unix::fs::symlink(CONFIG_FILE, cache_dir.join(&loop_config).join(CONFIG_FILE))
            .unwrap();

        let images = list(Some(&cache_dir)).unwrap();
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].digest, valid);
    }

    #[test]
    fn list_errors_on_unreadable_subdirectories() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let digest = "6".repeat(64);
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(4000);
        let img_dir = write_cached_image(tmp.path(), &digest, b"{}", mtime);
        let secret = img_dir.join("rootfs/secret");
        fs::create_dir_all(&secret).unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();

        let res = list(Some(tmp.path()));
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o700)).unwrap();

        match res.unwrap_err() {
            SandlockError::Runtime(SandboxRuntimeError::Io(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            }
            other => panic!("expected PermissionDenied IO error, got {other:?}"),
        }
    }

    #[test]
    fn remove_by_full_digest_and_unique_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let d1 = format!("a1{}", "0".repeat(62));
        let d2 = format!("b2{}", "0".repeat(62));
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        write_cached_image(tmp.path(), &d1, b"{}", mtime);
        write_cached_image(tmp.path(), &d2, b"{}", mtime);

        assert_eq!(remove(&d1, Some(tmp.path())).unwrap(), d1);
        assert!(!tmp.path().join(&d1).exists());
        assert!(tmp.path().join(&d2).exists());

        assert_eq!(remove("b2", Some(tmp.path())).unwrap(), d2);
        assert!(!tmp.path().join(&d2).exists());
    }

    #[test]
    fn remove_rejects_invalid_unknown_and_ambiguous_prefixes() {
        let tmp = tempfile::tempdir().unwrap();
        let d1 = format!("ab1{}", "0".repeat(61));
        let d2 = format!("ab2{}", "0".repeat(61));
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        write_cached_image(tmp.path(), &d1, b"{}", mtime);
        write_cached_image(tmp.path(), &d2, b"{}", mtime);

        for bad in ["", "../foo", "AB", "g0", &"a".repeat(65)] {
            assert!(
                remove(bad, Some(tmp.path())).is_err(),
                "expected err for {bad:?}"
            );
        }
        assert!(remove("ff", Some(tmp.path()))
            .unwrap_err()
            .to_string()
            .contains("no cached image"));
        assert!(remove("ab", Some(tmp.path()))
            .unwrap_err()
            .to_string()
            .contains("ambiguous"));
        assert!(tmp.path().join(&d1).exists());
        assert!(tmp.path().join(&d2).exists());
    }

    #[test]
    fn remove_refuses_locked_image_then_succeeds_after_unlock() {
        let tmp = tempfile::tempdir().unwrap();
        let d = "e".repeat(64);
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        let dir = write_cached_image(tmp.path(), &d, b"{}", mtime);

        let lock = lock_image_shared(&dir).unwrap();
        let err = remove(&d[..12], Some(tmp.path())).unwrap_err().to_string();
        assert!(err.contains("in use"), "{err}");
        assert!(dir.exists());

        drop(lock);
        assert_eq!(remove(&d[..12], Some(tmp.path())).unwrap(), d);
        assert!(!dir.exists());
    }

    #[test]
    fn remove_handles_readonly_subdirectories() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let d = "f".repeat(64);
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        let dir = write_cached_image(tmp.path(), &d, b"{}", mtime);
        let ro_555 = dir.join("rootfs/ro555");
        let ro_500 = ro_555.join("ro500");
        fs::create_dir_all(&ro_500).unwrap();
        fs::write(ro_500.join("file"), b"data").unwrap();
        fs::set_permissions(&ro_500, fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(&ro_555, fs::Permissions::from_mode(0o555)).unwrap();

        assert_eq!(remove(&d, Some(tmp.path())).unwrap(), d);
        assert!(!dir.exists());
    }

    #[test]
    fn prune_removes_unused_and_unlocked_temp_and_skips_locked() {
        let tmp = tempfile::tempdir().unwrap();
        let unused = "1".repeat(64);
        let in_use = "2".repeat(64);
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        write_cached_image(tmp.path(), &unused, b"{}", mtime);
        let in_use_dir = write_cached_image(tmp.path(), &in_use, b"{}", mtime);

        let unlocked_dir = tmp.path().join(".tmp-unlocked");
        let unlocked_blobs = tmp.path().join(".tmp-old-blobs");
        let unlocked_tar = tmp.path().join(".tmp-old.tar");
        let blobs_dir = tmp.path().join("blobs/sha256");
        let unlocked_blob_tmp = blobs_dir.join(".tmp-blob");
        fs::create_dir_all(&unlocked_dir).unwrap();
        fs::create_dir_all(&unlocked_blobs).unwrap();
        fs::write(&unlocked_tar, b"tar").unwrap();
        fs::create_dir_all(&blobs_dir).unwrap();
        fs::write(&unlocked_blob_tmp, b"tmp").unwrap();

        let locked_dir = create_locked_temp_dir(tmp.path(), "-blobs").unwrap();
        let locked_blob_tmp = blobs_dir.join(".tmp-locked");
        fs::write(&locked_blob_tmp, b"busy").unwrap();
        let locked_blob_fd = match try_lock_exclusive(&locked_blob_tmp, false).unwrap() {
            TryLock::Locked(fd) => fd,
            _ => panic!("expected lock"),
        };

        let image_lock = lock_image_shared(&in_use_dir).unwrap();
        let res = prune(Some(tmp.path())).unwrap();
        assert_eq!(res.removed_images, vec![unused.clone()]);
        assert_eq!(res.skipped_images, vec![in_use.clone()]);
        assert_eq!(res.removed_temp, 4);
        assert_eq!(res.removed_blobs, 0);

        assert!(!tmp.path().join(&unused).exists());
        assert!(in_use_dir.exists());
        assert!(!unlocked_dir.exists());
        assert!(!unlocked_blobs.exists());
        assert!(!unlocked_tar.exists());
        assert!(!unlocked_blob_tmp.exists());
        assert!(locked_dir.path.exists());
        assert!(locked_blob_tmp.exists());

        drop(locked_blob_fd);
        drop(locked_dir);
        drop(image_lock);
    }

    #[test]
    fn prune_keeps_referenced_manifests_and_indexes() {
        let tmp = tempfile::tempdir().unwrap();
        let kept = "a".repeat(64);
        let gone = "b".repeat(64);
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        let kept_dir = write_cached_image(tmp.path(), &kept, b"{}", mtime);
        write_cached_image(tmp.path(), &gone, b"{}", mtime);

        let blobs_dir = tmp.path().join("blobs/sha256");
        fs::create_dir_all(&blobs_dir).unwrap();
        let write_blob = |bytes: &[u8]| {
            let hex = oci::tests::sha256_hex(bytes);
            fs::write(blobs_dir.join(&hex), bytes).unwrap();
            hex
        };

        let kept_manifest = write_blob(
            serde_json::json!({
                "schemaVersion": 2,
                "config": {"digest": format!("sha256:{kept}"), "size": 2},
                "layers": []
            })
            .to_string()
            .as_bytes(),
        );
        let gone_manifest = write_blob(
            serde_json::json!({
                "schemaVersion": 2,
                "config": {"digest": format!("sha256:{gone}"), "size": 2},
                "layers": []
            })
            .to_string()
            .as_bytes(),
        );
        let nested_kept_index = write_blob(
            serde_json::json!({
                "schemaVersion": 2,
                "manifests": [{"digest": format!("sha256:{kept_manifest}"), "size": 10}]
            })
            .to_string()
            .as_bytes(),
        );
        let top_kept_index = write_blob(
            serde_json::json!({
                "schemaVersion": 2,
                "manifests": [{"digest": format!("sha256:{nested_kept_index}"), "size": 10}]
            })
            .to_string()
            .as_bytes(),
        );
        let gone_index = write_blob(
            serde_json::json!({
                "schemaVersion": 2,
                "manifests": [{"digest": format!("sha256:{gone_manifest}"), "size": 10}]
            })
            .to_string()
            .as_bytes(),
        );
        let garbage = write_blob(b"not json");

        let lock = lock_image_shared(&kept_dir).unwrap();
        let res = prune(Some(tmp.path())).unwrap();
        assert_eq!(res.removed_images, vec![gone]);
        assert_eq!(res.skipped_images, vec![kept]);
        assert_eq!(res.removed_blobs, 3);

        assert!(blobs_dir.join(&kept_manifest).exists());
        assert!(blobs_dir.join(&nested_kept_index).exists());
        assert!(blobs_dir.join(&top_kept_index).exists());
        assert!(!blobs_dir.join(&gone_manifest).exists());
        assert!(!blobs_dir.join(&gone_index).exists());
        assert!(!blobs_dir.join(&garbage).exists());

        drop(lock);
    }

    #[test]
    fn lock_image_shared_waits_for_exclusive_lock_and_errors_if_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let d1 = "3".repeat(64);
        let d2 = "4".repeat(64);
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        let dir1 = write_cached_image(tmp.path(), &d1, b"{}", mtime);
        let dir2 = write_cached_image(tmp.path(), &d2, b"{}", mtime);

        let lock_ex = match try_lock_exclusive(&dir1, true).unwrap() {
            TryLock::Locked(fd) => fd,
            _ => panic!("expected exclusive lock"),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let wait_dir = dir1.clone();
        let waiter = std::thread::spawn(move || {
            let lock = lock_image_shared(&wait_dir);
            tx.send(lock.is_ok()).unwrap();
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(100))
                .is_err(),
            "lock_image_shared should block while LOCK_EX is held"
        );
        drop(lock_ex);
        assert!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap());
        waiter.join().unwrap();

        let lock_ex = match try_lock_exclusive(&dir2, true).unwrap() {
            TryLock::Locked(fd) => fd,
            _ => panic!("expected exclusive lock"),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let wait_dir = dir2.clone();
        let waiter = std::thread::spawn(move || {
            let res = lock_image_shared(&wait_dir);
            tx.send(res.err().map(|e| e.to_string())).unwrap();
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(100))
                .is_err(),
            "lock_image_shared should block while LOCK_EX is held"
        );
        remove_locked_dir(tmp.path(), &dir2, &lock_ex).unwrap();
        drop(lock_ex);
        let err = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .expect("expected error after removal");
        assert!(err.contains("pull the image again"), "{err}");
        waiter.join().unwrap();
    }

    #[test]
    fn build_into_locks_stale_entry_before_replacing() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::new(Some(tmp.path()));
        let key = "5".repeat(64);
        let stale = cache.dir.join(&key);
        fs::create_dir_all(stale.join("rootfs/old")).unwrap();

        let lock_ex = match try_lock_exclusive(&stale, true).unwrap() {
            TryLock::Locked(fd) => fd,
            _ => panic!("expected exclusive lock"),
        };
        let locked_tmp = create_locked_temp_dir(&cache.dir, "").unwrap();
        let res = cache.build_into(&locked_tmp.path, &key, |rootfs| {
            fs::write(rootfs.join("new"), b"").unwrap();
            Ok(ImageConfig::default())
        });
        assert!(
            res.is_err(),
            "build_into must not overwrite a locked stale entry"
        );
        assert!(stale.join("rootfs/old").exists());
        drop(lock_ex);

        let image = cache
            .get_or_build(&key, |rootfs| {
                fs::write(rootfs.join("new"), b"").unwrap();
                Ok(ImageConfig::default())
            })
            .unwrap();
        assert!(image.rootfs.join("new").exists());
        assert!(!image.rootfs.join("old").exists());
    }
}
