//! Read-only virtual filesystem layer.
//!
//! A [`Vfs`] mounted at a guest path answers `open`, `stat`, `access`,
//! `readlink` and `getdents` for everything under that path. Nothing is
//! mounted in the kernel: the supervisor answers each syscall itself, before
//! the kernel would run it, so Landlock is never consulted and a mount needs
//! no read grant.
//!
//! A node hands out bytes, never file descriptors. A file's bytes reach the
//! guest in a sealed memfd; a directory reaches it as an fd on an empty
//! *anchor* directory the supervisor keeps in a private tree mirroring the
//! guest namespace:
//!
//! ```text
//! guest  /s3/docs
//! anchor <anchor root>/s3/docs
//! ```
//!
//! The mirror is verbatim under the root, so mapping an anchor back to the
//! guest path is string arithmetic. Identity is the anchor's path, so it
//! survives `dup` and `fork`, and the listing cursor is the anchor fd's own
//! file offset, which the kernel shares the same way. Were the layer ever to
//! miss a `getdents`, the guest would read the anchor's real contents, which
//! are empty.
//!
//! Every node call runs on a native thread, off the notification loop, so a
//! network-backed implementation cannot stall the supervisor.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::io::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================
// Public interface
// ============================================================

/// What a node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VfsKind {
    File,
    Dir,
    Symlink,
}

/// A node's metadata, as `stat` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfsAttr {
    pub kind: VfsKind,
    /// Byte length of a file, or of a symlink's target. Ignored for a
    /// directory.
    pub size: u64,
    /// Permission bits (`0o7777`). Write bits are cleared: the layer is
    /// read-only whatever the node claims.
    pub mode: u32,
    pub mtime: SystemTime,
    /// Inode number. `None` derives a stable one from the guest path.
    pub ino: Option<u64>,
}

impl VfsAttr {
    /// A regular file of `size` bytes, mode `0444`.
    pub fn file(size: u64) -> Self {
        Self {
            kind: VfsKind::File,
            size,
            mode: 0o444,
            mtime: UNIX_EPOCH,
            ino: None,
        }
    }

    /// A directory, mode `0555`.
    pub fn dir() -> Self {
        Self {
            kind: VfsKind::Dir,
            size: 0,
            mode: 0o555,
            mtime: UNIX_EPOCH,
            ino: None,
        }
    }

    /// A symlink whose target is `target_len` bytes long, mode `0777`.
    pub fn symlink(target_len: u64) -> Self {
        Self {
            kind: VfsKind::Symlink,
            size: target_len,
            mode: 0o777,
            mtime: UNIX_EPOCH,
            ino: None,
        }
    }

    pub fn with_mode(mut self, mode: u32) -> Self {
        self.mode = mode & 0o7777;
        self
    }

    pub fn with_mtime(mut self, mtime: SystemTime) -> Self {
        self.mtime = mtime;
        self
    }

    pub fn with_ino(mut self, ino: u64) -> Self {
        self.ino = Some(ino);
        self
    }
}

/// One name in a directory listing. `.` and `..` are added by the layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfsEntry {
    pub name: OsString,
    pub kind: VfsKind,
}

impl VfsEntry {
    pub fn new(name: impl Into<OsString>, kind: VfsKind) -> Self {
        Self {
            name: name.into(),
            kind,
        }
    }
}

/// A read-only namespace mounted at a guest path.
pub trait Vfs: Send + Sync + 'static {
    /// Resolve a path relative to the mount point. `None` is `ENOENT`.
    ///
    /// The path is lexically normalized and never absolute; the mount root
    /// itself arrives as an empty path. It is never resolved through a
    /// symlink node: what a path through one means is the implementation's
    /// choice.
    fn lookup(&self, path: &Path) -> Option<Arc<dyn VfsNode>>;

    /// [`Self::lookup`], able to fail with something other than `ENOENT`,
    /// as a backend that cannot be reached should. The layer calls this one;
    /// the default never fails.
    fn try_lookup(&self, path: &Path) -> io::Result<Option<Arc<dyn VfsNode>>> {
        Ok(self.lookup(path))
    }
}

/// One file, directory or symlink of a [`Vfs`].
///
/// Each call may block; the supervisor makes it on a worker thread.
pub trait VfsNode: Send + Sync + 'static {
    fn attr(&self) -> VfsAttr;

    /// A file's whole content.
    fn read(&self) -> io::Result<Vec<u8>> {
        Err(io::Error::from_raw_os_error(libc::EISDIR))
    }

    /// A directory's entries, without `.` and `..`.
    fn readdir(&self) -> io::Result<Vec<VfsEntry>> {
        Err(io::Error::from_raw_os_error(libc::ENOTDIR))
    }

    /// A symlink's target.
    fn readlink(&self) -> io::Result<PathBuf> {
        Err(io::Error::from_raw_os_error(libc::EINVAL))
    }
}

/// A [`Vfs`] mounted at an absolute guest path.
#[derive(Clone)]
pub struct VfsMount {
    pub path: PathBuf,
    pub vfs: Arc<dyn Vfs>,
}

impl std::fmt::Debug for VfsMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VfsMount")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Check a mount point: absolute, UTF-8, already normalized, and not `/`.
pub(crate) fn validate_mount_path(path: &Path) -> Result<(), String> {
    let shown = path.display();
    if path.to_str().is_none() {
        return Err(format!("vfs mount {shown}: path is not UTF-8"));
    }
    if !path.is_absolute() {
        return Err(format!("vfs mount {shown}: path must be absolute"));
    }
    if path == Path::new("/") {
        return Err("vfs mount: cannot mount over /".into());
    }
    // `Path::components` drops a "." and repeated "/", so judge the bytes.
    let normal = path.as_os_str().as_bytes()[1..]
        .split(|&b| b == b'/')
        .all(|part| !part.is_empty() && part != b"." && part != b"..");
    if !normal {
        return Err(format!(
            "vfs mount {shown}: path must be normalized (no '.', '..', '//' or trailing '/')"
        ));
    }
    Ok(())
}

// ============================================================
// MemVfs: a static, in-memory tree
// ============================================================

#[derive(Clone)]
enum MemNode {
    File(Arc<[u8]>),
    Dir,
    Symlink(PathBuf),
}

/// An in-memory [`Vfs`]: files, directories and symlinks fixed when built.
///
/// Parent directories are created implicitly:
///
/// ```
/// use sandlock_core::vfs::MemVfs;
/// let vfs = MemVfs::new()
///     .file("hello.txt", b"hi\n".to_vec())
///     .file("docs/readme.md", b"# readme\n".to_vec())
///     .symlink("latest", "docs/readme.md");
/// ```
#[derive(Clone)]
pub struct MemVfs {
    nodes: Arc<BTreeMap<PathBuf, MemNode>>,
    mtime: SystemTime,
}

impl Default for MemVfs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemVfs {
    /// An empty tree: just the mount root.
    pub fn new() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(PathBuf::new(), MemNode::Dir);
        Self {
            nodes: Arc::new(nodes),
            mtime: SystemTime::now(),
        }
    }

    /// A tree of files, keyed by path relative to the mount point.
    pub fn from_files<P, B>(files: impl IntoIterator<Item = (P, B)>) -> Self
    where
        P: AsRef<Path>,
        B: Into<Vec<u8>>,
    {
        files
            .into_iter()
            .fold(Self::new(), |vfs, (path, body)| vfs.file(path, body))
    }

    /// Add a file. Panics on a path with `..`, which names nothing here.
    pub fn file(self, path: impl AsRef<Path>, contents: impl Into<Vec<u8>>) -> Self {
        let contents: Vec<u8> = contents.into();
        self.insert(path.as_ref(), MemNode::File(contents.into()))
    }

    /// Add an empty directory.
    pub fn dir(self, path: impl AsRef<Path>) -> Self {
        self.insert(path.as_ref(), MemNode::Dir)
    }

    /// Add a symlink. The target is stored as given and never resolved.
    pub fn symlink(self, path: impl AsRef<Path>, target: impl Into<PathBuf>) -> Self {
        self.insert(path.as_ref(), MemNode::Symlink(target.into()))
    }

    fn insert(mut self, path: &Path, node: MemNode) -> Self {
        let key = relative_key(path)
            .unwrap_or_else(|| panic!("MemVfs path {} contains '..'", path.display()));
        let nodes = Arc::make_mut(&mut self.nodes);
        let mut parent = key.parent();
        while let Some(dir) = parent {
            nodes.insert(dir.to_path_buf(), MemNode::Dir);
            parent = dir.parent();
        }
        nodes.insert(key, node);
        self
    }
}

/// `path` as a key: leading `/` and `.` dropped, `..` refused.
fn relative_key(path: &Path) -> Option<PathBuf> {
    let mut key = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => key.push(name),
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(key)
}

struct MemVfsNode {
    nodes: Arc<BTreeMap<PathBuf, MemNode>>,
    path: PathBuf,
    node: MemNode,
    mtime: SystemTime,
}

impl Vfs for MemVfs {
    fn lookup(&self, path: &Path) -> Option<Arc<dyn VfsNode>> {
        let path = relative_key(path)?;
        let node = self.nodes.get(&path)?.clone();
        Some(Arc::new(MemVfsNode {
            nodes: Arc::clone(&self.nodes),
            path,
            node,
            mtime: self.mtime,
        }))
    }
}

impl VfsNode for MemVfsNode {
    fn attr(&self) -> VfsAttr {
        match &self.node {
            MemNode::File(body) => VfsAttr::file(body.len() as u64),
            MemNode::Dir => VfsAttr::dir(),
            MemNode::Symlink(target) => VfsAttr::symlink(target.as_os_str().len() as u64),
        }
        .with_mtime(self.mtime)
    }

    fn read(&self) -> io::Result<Vec<u8>> {
        match &self.node {
            MemNode::File(body) => Ok(body.to_vec()),
            MemNode::Dir => Err(io::Error::from_raw_os_error(libc::EISDIR)),
            MemNode::Symlink(_) => Err(io::Error::from_raw_os_error(libc::ELOOP)),
        }
    }

    fn readdir(&self) -> io::Result<Vec<VfsEntry>> {
        if !matches!(self.node, MemNode::Dir) {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        Ok(self
            .nodes
            .range(self.path.clone()..)
            .skip(1)
            .take_while(|(path, _)| path.starts_with(&self.path))
            .filter(|(path, _)| path.parent() == Some(self.path.as_path()))
            .filter_map(|(path, node)| {
                let kind = match node {
                    MemNode::File(_) => VfsKind::File,
                    MemNode::Dir => VfsKind::Dir,
                    MemNode::Symlink(_) => VfsKind::Symlink,
                };
                Some(VfsEntry::new(path.file_name()?, kind))
            })
            .collect())
    }

    fn readlink(&self) -> io::Result<PathBuf> {
        match &self.node {
            MemNode::Symlink(target) => Ok(target.clone()),
            _ => Err(io::Error::from_raw_os_error(libc::EINVAL)),
        }
    }
}

// ============================================================
// ProcVfs: a builtin generated file
// ============================================================

/// A mount whose root is one read-only file of fixed content, for the
/// supervisor's own synthetic files (`/etc/hostname`). Not public: a user
/// mount's root is whatever its `lookup("")` returns.
pub(crate) struct ProcVfs {
    content: Arc<[u8]>,
    mtime: SystemTime,
}

impl ProcVfs {
    pub(crate) fn mount(path: &str, content: Vec<u8>) -> VfsMount {
        VfsMount {
            path: PathBuf::from(path),
            vfs: Arc::new(Self {
                content: content.into(),
                mtime: SystemTime::now(),
            }),
        }
    }
}

struct ProcFile {
    content: Arc<[u8]>,
    mtime: SystemTime,
}

impl Vfs for ProcVfs {
    fn lookup(&self, path: &Path) -> Option<Arc<dyn VfsNode>> {
        path.as_os_str().is_empty().then(|| {
            Arc::new(ProcFile {
                content: Arc::clone(&self.content),
                mtime: self.mtime,
            }) as Arc<dyn VfsNode>
        })
    }
}

impl VfsNode for ProcFile {
    fn attr(&self) -> VfsAttr {
        VfsAttr::file(self.content.len() as u64)
            .with_mode(0o444)
            .with_mtime(self.mtime)
    }

    fn read(&self) -> io::Result<Vec<u8>> {
        Ok(self.content.to_vec())
    }
}

// ============================================================
// Anchor tree
// ============================================================

/// Roots of every live anchor tree in this process. Any path under one maps
/// back to a guest path by dropping the root.
static ANCHOR_ROOTS: RwLock<Vec<PathBuf>> = RwLock::new(Vec::new());

/// The guest path an anchor stands for, when `host` is one.
///
/// Used wherever the supervisor turns a dirfd back into a path, so a lookup
/// relative to a VFS directory fd, or a `readlink` of `/proc/self/fd/N`, names
/// the guest path and never the supervisor's private tree.
pub(crate) fn host_to_guest(host: &Path) -> Option<PathBuf> {
    let roots = ANCHOR_ROOTS.read().unwrap_or_else(PoisonError::into_inner);
    roots
        .iter()
        .find_map(|root| anchor_rest(root, host))
        .map(|rest| Path::new("/").join(rest))
}

/// What follows `root` in `host`, when `host` lies strictly below it.
fn anchor_rest<'a>(root: &Path, host: &'a Path) -> Option<&'a Path> {
    host.strip_prefix(root)
        .ok()
        .filter(|rest| !rest.as_os_str().is_empty())
}

/// Where anchor trees go, best first: tmpfs where there is one, since a tree
/// is many empty directories that live as long as the sandbox.
fn anchor_bases() -> impl Iterator<Item = PathBuf> {
    [
        Some(PathBuf::from("/dev/shm")),
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        Some(std::env::temp_dir()),
    ]
    .into_iter()
    .flatten()
}

/// A private `0700` directory, removed with everything under it on drop.
struct AnchorTree {
    root: PathBuf,
}

impl AnchorTree {
    fn create() -> io::Result<Self> {
        let mut last = io::Error::from_raw_os_error(libc::ENOENT);
        for base in anchor_bases() {
            let template = base.join("sandlock-vfs-XXXXXX");
            let mut template = CString::new(template.as_os_str().as_bytes())
                .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?
                .into_bytes_with_nul();
            let made = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
            if made.is_null() {
                last = io::Error::last_os_error();
                continue;
            }
            template.pop();
            let root = PathBuf::from(OsStr::from_bytes(&template));
            ANCHOR_ROOTS
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .push(root.clone());
            return Ok(Self { root });
        }
        Err(last)
    }

    /// The anchor for `guest`, created on first use.
    fn anchor(&self, guest: &Path) -> io::Result<PathBuf> {
        let rest = guest.strip_prefix("/").unwrap_or(guest);
        let anchor = self.root.join(rest);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&anchor)?;
        Ok(anchor)
    }

    fn guest(&self, host: &Path) -> Option<PathBuf> {
        anchor_rest(&self.root, host).map(|rest| Path::new("/").join(rest))
    }
}

impl Drop for AnchorTree {
    fn drop(&mut self) {
        ANCHOR_ROOTS
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|root| root != &self.root);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

// ============================================================
// Supervisor state
// ============================================================

/// Listings kept so a stream read in several `getdents` calls sees one
/// snapshot. A read from offset 0 takes a fresh one.
const LISTING_CACHE_LIMIT: usize = 256;

/// The VFS mounts of one sandbox, as its supervisor serves them.
pub(crate) struct VfsState {
    /// Longest mount point first, so the innermost mount wins.
    mounts: Vec<VfsMount>,
    /// Made when a directory is first opened: a mount of plain files never
    /// needs one.
    anchors: Mutex<Option<Arc<AnchorTree>>>,
    /// `st_dev` for every node: the filesystem the anchors live on, so a
    /// directory's metadata and its fd's agree on the device.
    dev: u64,
    listings: Mutex<HashMap<PathBuf, Arc<Vec<VfsEntry>>>>,
    /// Orders a stream's offset read, record write and offset update.
    cursor: Mutex<()>,
    uid: u32,
    gid: u32,
}

impl VfsState {
    /// Earlier mounts win over later ones at the same mount point.
    pub(crate) fn new(mounts: &[VfsMount]) -> Self {
        use std::os::unix::fs::MetadataExt;
        let mut mounts = mounts.to_vec();
        mounts.sort_by_key(|m| std::cmp::Reverse(m.path.components().count()));
        let dev = anchor_bases()
            .find_map(|base| std::fs::metadata(base).ok())
            .map_or(0, |m| m.dev());
        Self {
            mounts,
            anchors: Mutex::new(None),
            dev,
            listings: Mutex::new(HashMap::new()),
            cursor: Mutex::new(()),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        }
    }

    /// The anchor for `guest`, creating the tree and the directory on first
    /// use.
    fn anchor(&self, guest: &Path) -> io::Result<PathBuf> {
        let tree = {
            let mut anchors = self.anchors.lock().unwrap_or_else(PoisonError::into_inner);
            match &*anchors {
                Some(tree) => Arc::clone(tree),
                None => Arc::clone(anchors.insert(Arc::new(AnchorTree::create()?))),
            }
        };
        tree.anchor(guest)
    }

    /// The guest path `host` stands for, when it is one of this state's
    /// anchors.
    fn anchor_guest(&self, host: &Path) -> Option<PathBuf> {
        let anchors = self.anchors.lock().unwrap_or_else(PoisonError::into_inner);
        anchors.as_ref()?.guest(host)
    }

    /// The mount covering `guest`, and the path below its mount point.
    fn resolve(&self, guest: &Path) -> Option<(Arc<dyn Vfs>, PathBuf)> {
        self.mounts.iter().find_map(|mount| {
            let rest = guest.strip_prefix(&mount.path).ok()?;
            Some((Arc::clone(&mount.vfs), rest.to_path_buf()))
        })
    }

    fn inode(&self, guest: &Path, attr: Option<&VfsAttr>) -> u64 {
        attr.and_then(|a| a.ino)
            .unwrap_or_else(|| path_inode(guest))
    }

    fn stat(&self, guest: &Path, attr: &VfsAttr) -> libc::stat {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let (format, nlink, size) = match attr.kind {
            VfsKind::File => (libc::S_IFREG, 1, attr.size),
            VfsKind::Dir => (libc::S_IFDIR, 2, 0),
            VfsKind::Symlink => (libc::S_IFLNK, 1, attr.size),
        };
        let mtime = attr.mtime.duration_since(UNIX_EPOCH).unwrap_or_default();
        st.st_dev = self.dev as _;
        st.st_ino = self.inode(guest, Some(attr)) as _;
        // Write bits are cleared: nothing here can be written. A symlink's
        // mode is always 0777, as the kernel reports it.
        st.st_mode = match attr.kind {
            VfsKind::Symlink => format | 0o777,
            _ => format | (attr.mode & 0o7777 & !0o222),
        };
        st.st_nlink = nlink as _;
        st.st_uid = self.uid;
        st.st_gid = self.gid;
        st.st_size = size as _;
        st.st_blksize = 4096 as _;
        st.st_blocks = size.div_ceil(512) as _;
        st.st_atime = mtime.as_secs() as _;
        st.st_atime_nsec = mtime.subsec_nanos() as _;
        st.st_mtime = st.st_atime;
        st.st_mtime_nsec = st.st_atime_nsec;
        st.st_ctime = st.st_atime;
        st.st_ctime_nsec = st.st_atime_nsec;
        st
    }

    fn statx(&self, guest: &Path, attr: &VfsAttr) -> libc::statx {
        let st = self.stat(guest, attr);
        let mut stx: libc::statx = unsafe { std::mem::zeroed() };
        stx.stx_mask = libc::STATX_BASIC_STATS;
        stx.stx_blksize = st.st_blksize as u32;
        stx.stx_nlink = st.st_nlink as u32;
        stx.stx_uid = st.st_uid;
        stx.stx_gid = st.st_gid;
        stx.stx_mode = st.st_mode as u16;
        stx.stx_ino = st.st_ino as u64;
        stx.stx_size = st.st_size as u64;
        stx.stx_blocks = st.st_blocks as u64;
        stx.stx_atime.tv_sec = st.st_atime as i64;
        stx.stx_atime.tv_nsec = st.st_atime_nsec as u32;
        stx.stx_mtime = stx.stx_atime;
        stx.stx_ctime = stx.stx_atime;
        let dev = st.st_dev as u64;
        stx.stx_dev_major = libc::major(dev as libc::dev_t) as u32;
        stx.stx_dev_minor = libc::minor(dev as libc::dev_t) as u32;
        stx
    }

    /// The listing of `guest`, fresh at the start of a stream.
    fn listing(
        &self,
        node: &dyn VfsNode,
        guest: &Path,
        fresh: bool,
    ) -> io::Result<Arc<Vec<VfsEntry>>> {
        let lock = || self.listings.lock().unwrap_or_else(PoisonError::into_inner);
        if !fresh {
            if let Some(listing) = lock().get(guest) {
                return Ok(Arc::clone(listing));
            }
        }
        let listing = Arc::new(
            node.readdir()?
                .into_iter()
                .filter(|e| valid_entry_name(&e.name))
                .collect::<Vec<_>>(),
        );
        let mut cache = lock();
        if cache.len() >= LISTING_CACHE_LIMIT && !cache.contains_key(guest) {
            cache.clear();
        }
        cache.insert(guest.to_path_buf(), Arc::clone(&listing));
        Ok(listing)
    }
}

/// A stable, nonzero inode for a guest path. `getdents` callers skip entries
/// with inode 0, so 0 is never produced.
fn path_inode(guest: &Path) -> u64 {
    // FNV-1a: stable across runs and processes, unlike `DefaultHasher`.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in guest.as_os_str().as_bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    // Clear the sign bit: some callers treat st_ino as signed.
    (hash & (u64::MAX >> 1)).max(1)
}

/// A name a directory entry can carry: one non-empty component.
fn valid_entry_name(name: &OsStr) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes != b"."
        && bytes != b".."
        && !bytes.contains(&b'/')
        && !bytes.contains(&0)
}

// ============================================================
// Dispatch handlers
// ============================================================

use crate::seccomp::notif::{
    dup_fd_from_pid, inject_open_result, named_content_memfd, openat2_at, write_child_mem,
    Deferred, NotifAction, OpenRequest,
};
use crate::sys::structs::SeccompNotif;

fn errno_of(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(libc::EIO)
}

/// Run a node call off the notification loop. A panicking implementation
/// fails the syscall with `EIO` rather than taking the supervisor down.
fn off_loop(work: impl FnOnce() -> NotifAction + Send + 'static) -> NotifAction {
    NotifAction::Defer(Deferred::native(move || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or_else(|_| {
            log::warn!("vfs: node implementation panicked; failing the syscall with EIO");
            NotifAction::Errno(libc::EIO)
        })
    }))
}

/// Whether `guest` is under an `fs_deny` path. Without a chroot the deny is
/// also checked before dispatch; under one it is the chroot handler's, which
/// runs after this layer, so the layer must apply it itself.
fn denied(policy: &crate::seccomp::notif::NotifPolicy, guest: &Path) -> bool {
    policy.chroot_denied.iter().any(|d| guest.starts_with(d))
}

/// Answer an open of a path under a mount.
pub(crate) fn handle_open(
    state: &Arc<VfsState>,
    open: &OpenRequest,
    policy: &crate::seccomp::notif::NotifPolicy,
) -> NotifAction {
    let Some(guest) = open.target.as_deref() else {
        return NotifAction::Continue;
    };
    let Some((vfs, rel)) = state.resolve(guest) else {
        return NotifAction::Continue;
    };
    if denied(policy, guest) {
        return NotifAction::Errno(libc::EACCES);
    }
    let state = Arc::clone(state);
    let guest = guest.to_path_buf();
    let flags = open.args.flags;
    let wants_dir = open.path.ends_with('/');
    off_loop(move || state.open(&*vfs, &rel, &guest, flags, wants_dir))
}

impl VfsState {
    fn open(
        &self,
        vfs: &dyn Vfs,
        rel: &Path,
        guest: &Path,
        flags: u64,
        wants_dir: bool,
    ) -> NotifAction {
        let f = flags as i32;
        let creates = f & libc::O_CREAT != 0 || f & libc::O_TMPFILE == libc::O_TMPFILE;
        let node = match vfs.try_lookup(rel) {
            Ok(Some(node)) => node,
            Ok(None) => {
                return NotifAction::Errno(if creates { libc::EROFS } else { libc::ENOENT })
            }
            Err(e) => return NotifAction::Errno(errno_of(&e)),
        };
        let attr = node.attr();
        if f & libc::O_CREAT != 0 && f & libc::O_EXCL != 0 {
            return NotifAction::Errno(libc::EEXIST);
        }
        let writes = f & libc::O_ACCMODE != libc::O_RDONLY || f & libc::O_TRUNC != 0;
        match attr.kind {
            // Following a link would mean resolving paths as the kernel does.
            VfsKind::Symlink => NotifAction::Errno(libc::ELOOP),
            VfsKind::Dir => {
                if f & libc::O_TMPFILE == libc::O_TMPFILE {
                    return NotifAction::Errno(libc::EROFS);
                }
                if writes {
                    return NotifAction::Errno(libc::EISDIR);
                }
                let anchor = match self.anchor(guest) {
                    Ok(anchor) => anchor,
                    Err(e) => return NotifAction::Errno(errno_of(&e)),
                };
                let Ok(anchor) = CString::new(anchor.as_os_str().as_bytes()) else {
                    return NotifAction::Errno(libc::EINVAL);
                };
                // SECCOMP_ADDFD refuses O_PATH descriptors, so an O_PATH open
                // receives an ordinary read-only one.
                let keep = libc::O_NONBLOCK | libc::O_NOATIME;
                let open_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | (f & keep);
                match openat2_at(libc::AT_FDCWD, &anchor, open_flags as u64, 0, 0) {
                    Ok(fd) => inject_open_result(fd.into_raw_fd(), flags),
                    Err(errno) => NotifAction::Errno(errno),
                }
            }
            VfsKind::File => {
                if f & libc::O_DIRECTORY != 0 || wants_dir {
                    return NotifAction::Errno(libc::ENOTDIR);
                }
                if writes || creates {
                    return NotifAction::Errno(libc::EROFS);
                }
                let content = match node.read() {
                    Ok(content) => content,
                    Err(e) => return NotifAction::Errno(errno_of(&e)),
                };
                serve_bytes(&content, flags)
            }
        }
    }
}

/// A sealed memfd of `content`, reopened read-only so the guest's descriptor
/// carries the access mode it asked for.
fn serve_bytes(content: &[u8], flags: u64) -> NotifAction {
    let memfd = match named_content_memfd(content, true, "sandlock-vfs") {
        Ok(fd) => fd,
        Err(e) => return NotifAction::Errno(errno_of(&e)),
    };
    let path = CString::new(format!("/proc/self/fd/{}", memfd.as_raw_fd())).unwrap();
    let keep = libc::O_NONBLOCK | libc::O_NOATIME;
    let open_flags = libc::O_RDONLY | libc::O_CLOEXEC | (flags as i32 & keep);
    match openat2_at(libc::AT_FDCWD, &path, open_flags as u64, 0, 0) {
        Ok(fd) => inject_open_result(fd.into_raw_fd(), flags),
        Err(errno) => NotifAction::Errno(errno),
    }
}

/// Answer `stat`, `statx`, `access` and `readlink` of a path under a mount.
pub(crate) fn handle_metadata(
    state: &Arc<VfsState>,
    notif: &SeccompNotif,
    ctx: &crate::seccomp::ctx::SupervisorCtx,
    notif_fd: RawFd,
) -> NotifAction {
    use crate::procfs::metadata::{Operation, Request};

    let Some(request) = Request::decode(notif) else {
        return NotifAction::Continue;
    };
    let Some(path) =
        crate::seccomp::notif::read_child_cstr(notif_fd, notif.id, notif.pid, request.path, 4096)
    else {
        return NotifAction::Continue;
    };
    // An fd's own metadata (fstat, AT_EMPTY_PATH) is the kernel's.
    if path.is_empty() {
        return NotifAction::Continue;
    }
    let Some(guest) = crate::procfs::resolve_to_normalized_absolute(
        notif.pid,
        request.dirfd,
        &path,
        ctx.policy.chroot_root.as_deref(),
        &ctx.policy.chroot_mounts,
        &ctx.processes,
    ) else {
        return NotifAction::Continue;
    };
    let Some((vfs, rel)) = state.resolve(&guest) else {
        return NotifAction::Continue;
    };
    if denied(&ctx.policy, &guest) {
        return NotifAction::Errno(libc::EACCES);
    }
    let wants_dir = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let follow = request.flags & libc::AT_SYMLINK_NOFOLLOW as u32 == 0 || wants_dir;
    let allowed = match request.operation {
        Operation::Stat => libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH | libc::AT_NO_AUTOMOUNT,
        Operation::Statx => {
            libc::AT_SYMLINK_NOFOLLOW
                | libc::AT_EMPTY_PATH
                | libc::AT_NO_AUTOMOUNT
                | AT_STATX_SYNC_TYPE
        }
        Operation::Access => libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH | libc::AT_EACCESS,
        Operation::Readlink => libc::AT_SYMLINK_NOFOLLOW,
    } as u32;
    if request.flags & !allowed != 0 {
        return NotifAction::Errno(libc::EINVAL);
    }
    let state = Arc::clone(state);
    let notif = *notif;
    off_loop(move || {
        let node = match vfs.try_lookup(&rel) {
            Ok(Some(node)) => node,
            Ok(None) => return NotifAction::Errno(libc::ENOENT),
            Err(e) => return NotifAction::Errno(errno_of(&e)),
        };
        let attr = node.attr();
        if wants_dir && attr.kind == VfsKind::File {
            return NotifAction::Errno(libc::ENOTDIR);
        }
        if follow
            && attr.kind == VfsKind::Symlink
            && !matches!(request.operation, Operation::Readlink)
        {
            return NotifAction::Errno(libc::ELOOP);
        }
        let write = |bytes: &[u8], output: u64| -> NotifAction {
            match write_child_mem(notif_fd, notif.id, notif.pid, output, bytes) {
                Ok(()) => NotifAction::ReturnValue(0),
                Err(_) => NotifAction::Errno(libc::EFAULT),
            }
        };
        match request.operation {
            Operation::Stat => write(as_bytes(&state.stat(&guest, &attr)), request.output),
            Operation::Statx => {
                if request.flags & AT_STATX_SYNC_TYPE as u32 == AT_STATX_SYNC_TYPE as u32
                    || request.mode & STATX_RESERVED != 0
                {
                    return NotifAction::Errno(libc::EINVAL);
                }
                write(as_bytes(&state.statx(&guest, &attr)), request.output)
            }
            Operation::Access => {
                if request.mode & !7 != 0 {
                    return NotifAction::Errno(libc::EINVAL);
                }
                if request.mode & libc::W_OK as u32 != 0 {
                    return NotifAction::Errno(libc::EROFS);
                }
                let needs = (request.mode & 7) << 6 | (request.mode & 7) << 3 | (request.mode & 7);
                if request.mode & (libc::R_OK | libc::X_OK) as u32 != 0 && attr.mode & needs == 0 {
                    return NotifAction::Errno(libc::EACCES);
                }
                NotifAction::ReturnValue(0)
            }
            Operation::Readlink => {
                if request.size == 0 || request.size > i32::MAX as u64 {
                    return NotifAction::Errno(libc::EINVAL);
                }
                if attr.kind != VfsKind::Symlink {
                    return NotifAction::Errno(libc::EINVAL);
                }
                let target = match node.readlink() {
                    Ok(target) => target,
                    Err(e) => return NotifAction::Errno(errno_of(&e)),
                };
                let target = target.as_os_str().as_bytes();
                let length = target.len().min(request.size as usize);
                match write_child_mem(
                    notif_fd,
                    notif.id,
                    notif.pid,
                    request.output,
                    &target[..length],
                ) {
                    Ok(()) => NotifAction::ReturnValue(length as i64),
                    Err(_) => NotifAction::Errno(libc::EFAULT),
                }
            }
        }
    })
}

/// `AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC`; both at once is invalid.
const AT_STATX_SYNC_TYPE: i32 = 0x6000;
/// `STATX__RESERVED`: a mask asking for it is invalid.
const STATX_RESERVED: u32 = 0x8000_0000;

fn as_bytes<T>(value: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts(value as *const T as *const u8, std::mem::size_of::<T>()) }
}

/// Answer `getdents`/`getdents64` on a VFS directory fd.
pub(crate) fn handle_getdents(
    state: &Arc<VfsState>,
    notif: &SeccompNotif,
    policy: &crate::seccomp::notif::NotifPolicy,
    notif_fd: RawFd,
) -> NotifAction {
    let Ok(fd) = dup_fd_from_pid(notif.pid, notif.data.args[0] as i32) else {
        return NotifAction::Continue;
    };
    let Ok(host) = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())) else {
        return NotifAction::Continue;
    };
    let Some(guest) = state.anchor_guest(&host) else {
        return NotifAction::Continue;
    };
    let Some((vfs, rel)) = state.resolve(&guest) else {
        return NotifAction::Errno(libc::ENOENT);
    };
    if denied(policy, &guest) {
        return NotifAction::Errno(libc::EACCES);
    }
    let state = Arc::clone(state);
    let notif = *notif;
    off_loop(move || state.getdents(&*vfs, &rel, &guest, fd, &notif, notif_fd))
}

impl VfsState {
    fn getdents(
        &self,
        vfs: &dyn Vfs,
        rel: &Path,
        guest: &Path,
        fd: OwnedFd,
        notif: &SeccompNotif,
        notif_fd: RawFd,
    ) -> NotifAction {
        let legacy = Some(notif.data.nr as i64) == crate::arch::sys_getdents();
        let count = (notif.data.args[2] as u32 as usize).min(1024 * 1024);
        let offset = unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_CUR) };
        if offset < 0 {
            return NotifAction::Errno(last_errno());
        }
        let node = match vfs.try_lookup(rel) {
            Ok(Some(node)) => node,
            Ok(None) => return NotifAction::Errno(libc::ENOENT),
            Err(e) => return NotifAction::Errno(errno_of(&e)),
        };
        if node.attr().kind != VfsKind::Dir {
            return NotifAction::Errno(libc::ENOTDIR);
        }
        let listing = match self.listing(&*node, guest, offset == 0) {
            Ok(listing) => listing,
            Err(e) => return NotifAction::Errno(errno_of(&e)),
        };
        let _cursor = self.cursor.lock().unwrap_or_else(PoisonError::into_inner);
        // Another reader of the same stream may have moved it meanwhile.
        let offset = unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_CUR) };
        if offset < 0 {
            return NotifAction::Errno(last_errno());
        }
        let (data, next) = match self.records(guest, &listing, offset as usize, count, legacy) {
            Ok(records) => records,
            Err(errno) => return NotifAction::Errno(errno),
        };
        if !data.is_empty()
            && write_child_mem(notif_fd, notif.id, notif.pid, notif.data.args[1], &data).is_err()
        {
            return NotifAction::Errno(libc::EFAULT);
        }
        if unsafe { libc::lseek(fd.as_raw_fd(), next as i64, libc::SEEK_SET) } < 0 {
            return NotifAction::Errno(last_errno());
        }
        NotifAction::ReturnValue(data.len() as i64)
    }

    /// Records from stream position `offset` that fit in `count` bytes, and
    /// the position after them. Position `i` is the i-th of `.`, `..`, then
    /// the listing; each record's `d_off` is the position after it.
    fn records(
        &self,
        guest: &Path,
        listing: &[VfsEntry],
        offset: usize,
        count: usize,
        legacy: bool,
    ) -> Result<(Vec<u8>, usize), i32> {
        use crate::dirents::{build_dirent64, build_legacy_dirent, DT_DIR, DT_LNK, DT_REG};
        let parent = guest.parent().unwrap_or(Path::new("/"));
        let dots = [
            (OsStr::new("."), VfsKind::Dir, path_inode(guest)),
            (OsStr::new(".."), VfsKind::Dir, path_inode(parent)),
        ];
        let entries = dots.into_iter().chain(
            listing
                .iter()
                .map(|e| (e.name.as_os_str(), e.kind, path_inode(&guest.join(&e.name)))),
        );
        let mut data = Vec::new();
        let mut next = offset;
        for (index, (name, kind, inode)) in entries.enumerate().skip(offset) {
            let d_type = match kind {
                VfsKind::File => DT_REG,
                VfsKind::Dir => DT_DIR,
                VfsKind::Symlink => DT_LNK,
            };
            // The record builders take UTF-8; a name that is not is skipped.
            let Some(name) = name.to_str() else {
                next = index + 1;
                continue;
            };
            let build = if legacy {
                build_legacy_dirent
            } else {
                build_dirent64
            };
            let record = build(inode, (index + 1) as i64, d_type, name).ok_or(libc::EIO)?;
            if data.len() + record.len() > count {
                if data.is_empty() {
                    return Err(libc::EINVAL);
                }
                break;
            }
            data.extend(record);
            next = index + 1;
        }
        Ok((data, next))
    }
}

fn last_errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// Syscalls the layer must see. All of them are already on the always-on
/// /proc list; naming them here keeps the layer correct should that change.
pub(crate) fn notif_syscalls() -> Vec<i64> {
    let mut nrs = vec![
        libc::SYS_openat,
        crate::arch::SYS_OPENAT2,
        libc::SYS_getdents64,
    ];
    nrs.extend(
        [crate::arch::sys_open(), crate::arch::sys_getdents()]
            .into_iter()
            .flatten(),
    );
    nrs.extend(crate::procfs::net_dispatch::metadata_syscalls());
    nrs
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn names(entries: &[VfsEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|e| e.name.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn mem_vfs_creates_parents_and_lists_children() {
        let vfs = MemVfs::new()
            .file("hello.txt", b"hi".to_vec())
            .file("docs/readme.md", b"# r".to_vec())
            .file("docs/deep/x", b"x".to_vec())
            .symlink("latest", "docs/readme.md");
        let root = vfs.lookup(Path::new("")).unwrap();
        assert_eq!(root.attr().kind, VfsKind::Dir);
        assert_eq!(
            names(&root.readdir().unwrap()),
            ["docs", "hello.txt", "latest"]
        );
        let docs = vfs.lookup(Path::new("docs")).unwrap();
        assert_eq!(names(&docs.readdir().unwrap()), ["deep", "readme.md"]);
        assert_eq!(
            vfs.lookup(Path::new("docs/readme.md"))
                .unwrap()
                .read()
                .unwrap(),
            b"# r"
        );
        let link = vfs.lookup(Path::new("latest")).unwrap();
        assert_eq!(link.attr().kind, VfsKind::Symlink);
        assert_eq!(link.attr().size, b"docs/readme.md".len() as u64);
        assert_eq!(link.readlink().unwrap(), Path::new("docs/readme.md"));
        assert!(vfs.lookup(Path::new("missing")).is_none());
        assert!(vfs.lookup(Path::new("../etc")).is_none());
    }

    #[test]
    fn mem_vfs_node_defaults_match_kind() {
        let vfs = MemVfs::new().file("f", b"".to_vec());
        let file = vfs.lookup(Path::new("f")).unwrap();
        assert_eq!(
            file.readdir().unwrap_err().raw_os_error(),
            Some(libc::ENOTDIR)
        );
        let dir = vfs.lookup(Path::new("")).unwrap();
        assert_eq!(dir.read().unwrap_err().raw_os_error(), Some(libc::EISDIR));
        assert_eq!(
            dir.readlink().unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
    }

    #[test]
    fn mount_paths_must_be_absolute_and_normalized() {
        assert!(validate_mount_path(Path::new("/s3")).is_ok());
        assert!(validate_mount_path(Path::new("/a/b")).is_ok());
        for bad in ["s3", "/", "/s3/", "/a/../b", "/a/./b", "/a//b"] {
            assert!(validate_mount_path(Path::new(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn anchors_map_back_to_guest_paths_only_below_the_root() {
        let tree = AnchorTree::create().unwrap();
        let anchor = tree.anchor(Path::new("/s3/docs")).unwrap();
        assert!(anchor.is_dir());
        assert_eq!(host_to_guest(&anchor).unwrap(), Path::new("/s3/docs"));
        assert_eq!(tree.guest(&anchor).unwrap(), Path::new("/s3/docs"));
        assert_eq!(host_to_guest(&tree.root), None);
        assert_eq!(host_to_guest(Path::new("/etc/passwd")), None);
        let root = tree.root.clone();
        drop(tree);
        assert!(!root.exists());
        assert_eq!(host_to_guest(&anchor), None);
    }

    #[test]
    fn innermost_mount_wins() {
        let outer: Arc<dyn Vfs> = Arc::new(MemVfs::new().file("a", b"outer".to_vec()));
        let inner: Arc<dyn Vfs> = Arc::new(MemVfs::new().file("a", b"inner".to_vec()));
        let state = VfsState::new(&[
            VfsMount {
                path: "/m".into(),
                vfs: outer,
            },
            VfsMount {
                path: "/m/n".into(),
                vfs: inner,
            },
        ]);
        let (vfs, rel) = state.resolve(Path::new("/m/n/a")).unwrap();
        assert_eq!(rel, Path::new("a"));
        assert_eq!(vfs.lookup(&rel).unwrap().read().unwrap(), b"inner");
        let (vfs, rel) = state.resolve(Path::new("/m/a")).unwrap();
        assert_eq!(vfs.lookup(&rel).unwrap().read().unwrap(), b"outer");
        assert!(state.resolve(Path::new("/mm/a")).is_none());
        let (_, rel) = state.resolve(Path::new("/m")).unwrap();
        assert_eq!(rel, Path::new(""));
    }

    #[test]
    fn records_resume_from_the_stream_position() {
        let state = VfsState::new(&[]);
        let listing: Vec<_> = (0..50)
            .map(|i| VfsEntry::new(format!("entry-{i:02}"), VfsKind::File))
            .collect();
        let guest = Path::new("/m");
        let mut offset = 0;
        let mut seen = Vec::new();
        loop {
            let (data, next) = state.records(guest, &listing, offset, 128, false).unwrap();
            if data.is_empty() {
                break;
            }
            let mut at = 0;
            while at < data.len() {
                let reclen = u16::from_ne_bytes([data[at + 16], data[at + 17]]) as usize;
                assert_eq!(reclen % 8, 0);
                let ino = u64::from_ne_bytes(data[at..at + 8].try_into().unwrap());
                assert_ne!(ino, 0);
                let name = &data[at + 19..at + reclen];
                let end = name.iter().position(|&b| b == 0).unwrap();
                seen.push(String::from_utf8(name[..end].to_vec()).unwrap());
                at += reclen;
            }
            offset = next;
        }
        assert_eq!(seen.len(), 52);
        assert_eq!(&seen[..2], [".", ".."]);
        assert_eq!(seen[2], "entry-00");
        assert_eq!(seen[51], "entry-49");
        assert_eq!(
            state.records(guest, &listing, 0, 8, false).unwrap_err(),
            libc::EINVAL
        );
    }

    /// The builtin /etc/hostname, served through the layer, is byte for
    /// byte what the open shim it replaced produced.
    #[test]
    fn proc_vfs_hostname_matches_the_shim_it_replaced() {
        let shim = |hostname: &str| format!("{}\n", hostname).into_bytes();
        for hostname in ["sandbox-1-0", "", "名前", "a.b-c"] {
            let mount = ProcVfs::mount("/etc/hostname", crate::procfs::hostname_content(hostname));
            let state = VfsState::new(&[mount]);
            let (vfs, rel) = state.resolve(Path::new("/etc/hostname")).unwrap();
            assert_eq!(rel, Path::new(""));
            let node = vfs.lookup(&rel).unwrap();
            assert_eq!(node.read().unwrap(), shim(hostname));
            assert_eq!(node.attr().kind, VfsKind::File);
            assert_eq!(node.attr().size, shim(hostname).len() as u64);
            assert!(vfs.lookup(Path::new("x")).is_none());
            assert!(state.resolve(Path::new("/etc/hostnames")).is_none());
            assert!(state.resolve(Path::new("/etc")).is_none());
        }
    }

    #[test]
    fn invalid_entry_names_are_dropped() {
        for bad in ["", ".", "..", "a/b"] {
            assert!(!valid_entry_name(OsStr::new(bad)), "{bad}");
        }
        assert!(valid_entry_name(OsStr::new("ok")));
    }

    #[test]
    fn stat_is_read_only_and_typed() {
        let state = VfsState::new(&[]);
        let st = state.stat(Path::new("/m/f"), &VfsAttr::file(1000).with_mode(0o644));
        assert_eq!(st.st_mode, libc::S_IFREG | 0o444);
        assert_eq!(st.st_size, 1000);
        assert_eq!(st.st_blocks, 2);
        assert_eq!(st.st_ino as u64, path_inode(Path::new("/m/f")));
        let st = state.stat(Path::new("/m"), &VfsAttr::dir());
        assert_eq!(st.st_mode, libc::S_IFDIR | 0o555);
        assert_eq!(st.st_nlink, 2);
        let stx = state.statx(Path::new("/m/l"), &VfsAttr::symlink(4).with_ino(7));
        assert_eq!(stx.stx_mode as u32, libc::S_IFLNK | 0o777);
        assert_eq!(stx.stx_ino, 7);
        assert_eq!(stx.stx_size, 4);
    }
}
