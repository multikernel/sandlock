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

use std::fs;
use std::io;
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
    /// Total size in bytes, or `None` when part of the image is unreadable.
    pub size: Option<u64>,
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

/// List unpacked images in the cache, newest first.
pub fn list(cache_dir: Option<&Path>) -> Result<Vec<CachedImage>, SandlockError> {
    Cache::new(cache_dir).list()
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
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    let dir_meta = match fs::symlink_metadata(&entry_path) {
                        Ok(m) => m,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
                    };
                    images.push(CachedImage {
                        digest: name.to_string(),
                        size: None,
                        unpacked: dir_meta.modified().map_err(SandboxRuntimeError::Io)?,
                    });
                    continue;
                }
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            };
            match fs::symlink_metadata(entry_path.join("rootfs")) {
                Ok(rootfs_meta) if rootfs_meta.file_type().is_dir() => {}
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            }
            let unpacked = meta.modified().map_err(SandboxRuntimeError::Io)?;
            let size = match dir_size(&entry_path) {
                Ok(bytes) => Some(bytes),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => None,
                Err(e) => return Err(SandboxRuntimeError::Io(e).into()),
            };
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

    fn temp_path(&self, suffix: &str) -> Result<PathBuf, SandlockError> {
        fs::create_dir_all(&self.dir).map_err(SandboxRuntimeError::Io)?;
        Ok(self
            .dir
            .join(format!(".tmp-{}{suffix}", uuid::Uuid::new_v4())))
    }

    fn get_or_build(
        &self,
        key: &str,
        build: impl FnOnce(&Path) -> Result<ImageConfig, SandlockError>,
    ) -> Result<Image, SandlockError> {
        if let Some(image) = self.lookup(key) {
            return Ok(image);
        }
        let tmp = self.temp_path("")?;
        let result = self.build_into(&tmp, key, build);
        if result.is_err() {
            let _ = fs::remove_dir_all(&tmp);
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
            let _ = fs::remove_dir_all(&entry);
        }
        match fs::rename(tmp, &entry) {
            Ok(()) => {}
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTEMPTY) | Some(libc::EEXIST)) => {
                let _ = fs::remove_dir_all(tmp);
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

fn is_hex_digest(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn dir_size(path: &Path) -> io::Result<u64> {
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt;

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
        assert_eq!(images[0].size, Some(2 + 25));
        assert_eq!(images[0].unpacked, newer_time);

        assert_eq!(images[1].digest, older_digest);
        assert_eq!(images[1].size, Some(2 + 10));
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
        assert_eq!(images[0].size, Some(2 + 100));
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
    fn list_reports_unknown_size_for_unreadable_images() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let readable_digest = "6".repeat(64);
        let unreadable_subdir_digest = "7".repeat(64);
        let unreadable_dir_digest = "8".repeat(64);
        let base_time = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(4000);

        let readable_dir = write_cached_image(tmp.path(), &readable_digest, b"{}", base_time);
        fs::write(readable_dir.join("rootfs/ok.bin"), vec![0u8; 10]).unwrap();

        let sub_dir = write_cached_image(tmp.path(), &unreadable_subdir_digest, b"{}", base_time);
        let secret = sub_dir.join("rootfs/secret");
        fs::create_dir_all(&secret).unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();

        let locked_dir = write_cached_image(tmp.path(), &unreadable_dir_digest, b"{}", base_time);
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();

        let res = list(Some(tmp.path()));
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let images = res.unwrap();
        assert_eq!(images.len(), 3);

        let by_digest = |d: &str| images.iter().find(|img| img.digest == d).unwrap();
        assert_eq!(by_digest(&readable_digest).size, Some(2 + 10));
        assert_eq!(by_digest(&unreadable_subdir_digest).size, None);
        assert_eq!(by_digest(&unreadable_subdir_digest).unpacked, base_time);
        assert_eq!(by_digest(&unreadable_dir_digest).size, None);
    }
}
