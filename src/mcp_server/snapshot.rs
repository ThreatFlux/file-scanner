//! Bind each cache entry and its digest to one private copy. An analyzer may
//! reopen the input many times. Rechecking the public name between reads cannot
//! detect a replacement that was restored in the meantime.

use super::state::FileIdentity;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{File, Metadata, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

// The blocking pool releases its permit before all readers release a copy.
// Reserve logical bytes for the full lifetime of each request, including
// both inputs of a comparison. Fail promptly instead of waiting for space
// that the same request may be holding.
const SNAPSHOT_LIMIT_ENV: &str = "FILE_SCANNER_SNAPSHOT_MAX_BYTES";
const DEFAULT_SNAPSHOT_LIMIT: u64 = 4_u64 << 30;
static LIVE_BYTES: AtomicU64 = AtomicU64::new(0);

fn snapshot_limit() -> Result<u64, String> {
    let Some(raw) = std::env::var_os(SNAPSHOT_LIMIT_ENV) else {
        return Ok(DEFAULT_SNAPSHOT_LIMIT);
    };
    raw.to_str()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|limit| *limit > 0)
        .ok_or_else(|| format!("{SNAPSHOT_LIMIT_ENV} must be a positive integer byte count."))
}

struct Reservation {
    counter: &'static AtomicU64,
    bytes: u64,
}

impl Reservation {
    fn acquire(counter: &'static AtomicU64, bytes: u64, limit: u64) -> Result<Self, String> {
        if bytes > limit {
            return Err(format!(
                "Private copy needs {bytes} bytes. The process limit is {limit}. \
                 Provision enough temporary space and raise {SNAPSHOT_LIMIT_ENV} before restarting."
            ));
        }
        let reserve = |used: u64| used.checked_add(bytes).filter(|next| *next <= limit);
        if let Err(used) = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, reserve) {
            return Err(format!(
                "Private copies need {bytes} more bytes with {used} reserved. The process limit is {limit}. \
                 Retry after other scans finish or configure {SNAPSHOT_LIMIT_ENV}."
            ));
        }
        Ok(Self { counter, bytes })
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// The authorized spelling and its original stat travel together to the worker.
pub(super) struct Admission {
    source: PathBuf,
    display: String,
    approved: FileIdentity,
    restricted: bool,
}

impl Admission {
    pub fn new(policy: &super::paths::PathPolicy, raw: &str) -> Result<Self, String> {
        let (source, stat) = policy.resolve_with_stat(raw, "File", super::paths::Expect::File)?;
        let display = source.to_str().unwrap_or(raw).to_owned();
        Ok(Self {
            source,
            display,
            approved: identity(&stat)?,
            restricted: !policy.roots().is_empty(),
        })
    }

    /// A bounded read needs no private copy. Keep the original admission across
    /// the worker queue and return the result only if the source is still current.
    pub fn read_checked<T>(
        self,
        read: impl FnOnce(File, u64) -> Result<T, String>,
    ) -> Result<(String, T), String> {
        let (file, stat, version) = open_source(&self)?;
        let result =
            read(file, stat.len()).map_err(|e| format!("Cannot read {}: {e}", self.display))?;
        version.verify(&self.source)?;
        Ok((self.display, result))
    }
}

// A blocking worker may outlive stdio's drain deadline. Keep the actual
// TempDir owners here so process exit can close them without scanning a
// shared directory or inferring ownership from a PID. None seals admission.
type Directories = BTreeMap<PathBuf, tempfile::TempDir>;
static LIVE_DIRS: Mutex<Option<Directories>> = Mutex::new(Some(BTreeMap::new()));

struct SnapshotDirectory(PathBuf);

impl SnapshotDirectory {
    fn create(name: &std::ffi::OsStr) -> io::Result<(Self, PathBuf, File)> {
        // Serialize creation and registration with shutdown. Copying the
        // contents and all analysis happen outside this critical section.
        let mut live = LIVE_DIRS.lock().unwrap_or_else(|e| e.into_inner());
        let dirs = live
            .as_mut()
            .ok_or_else(|| io::Error::other("scanner shutting down"))?;
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let prefix = format!("file-scanner-snapshot-{}-", std::process::id());
        builder.prefix(&prefix);
        let directory = match std::env::var_os("FILE_SCANNER_SNAPSHOT_DIR") {
            Some(dir) if Path::new(&dir).is_absolute() => builder.tempdir_in(dir)?,
            Some(_) => {
                return Err(io::Error::other(
                    "FILE_SCANNER_SNAPSHOT_DIR must be an absolute directory",
                ))
            }
            None => builder.tempdir()?,
        };
        let path = directory.path().to_owned();
        let data = path.join(name);
        let file = File::create_new(&data)?;
        dirs.insert(path.clone(), directory);
        Ok((Self(path), data, file))
    }
}

impl Drop for SnapshotDirectory {
    fn drop(&mut self) {
        // Keep the lock until deletion finishes so an exiting stdio server
        // cannot mistake an in-progress deletion for a completed one.
        let mut live = LIVE_DIRS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(directory) = live.as_mut().and_then(|dirs| dirs.remove(&self.0)) {
            close_directory(directory);
        }
    }
}

fn close_directory(directory: tempfile::TempDir) {
    if let Err(error) = directory.close() {
        eprintln!("file-scanner: could not remove private snapshot: {error}");
    }
}

/// Only for the stdio transport immediately before process::exit. A stalled
/// filesystem must not turn the bounded shutdown into an indefinite wait.
pub(crate) async fn cleanup_before_exit() {
    let cleanup = tokio::task::spawn_blocking(|| {
        let owned = LIVE_DIRS.lock().unwrap_or_else(|e| e.into_inner()).take();
        for directory in owned.unwrap_or_default().into_values() {
            close_directory(directory);
        }
    });
    if !matches!(
        tokio::time::timeout(std::time::Duration::from_secs(2), cleanup).await,
        Ok(Ok(()))
    ) {
        eprintln!("file-scanner: private snapshot cleanup did not finish, check temporary storage");
    }
}

pub(super) struct Snapshot {
    /// For output, metadata, policy checks and detached signature lookup.
    pub source: PathBuf,
    /// A usable UTF-8 spelling for follow-up calls, including symlink aliases.
    pub display: String,
    pub stat: Metadata,
    pub sha256: String,
    /// Only this path goes to readers of the sample bytes.
    pub data: PathBuf,
    _directory: SnapshotDirectory,
    // Fields drop in declaration order. Release capacity after cleanup.
    _reservation: Reservation,
}

impl Snapshot {
    pub fn capture(admitted: Admission) -> Result<Self, String> {
        let (file, stat, version) = open_source(&admitted)?;
        let reservation = Reservation::acquire(&LIVE_BYTES, stat.len(), snapshot_limit()?)?;
        let snapshot = Self::copy(admitted, file, stat, reservation)
            .map_err(|e| format!("Cannot create a private analysis copy: {e}"))?;
        version.verify(&snapshot.source)?;
        Ok(snapshot)
    }

    fn copy(
        admitted: Admission,
        file: File,
        stat: Metadata,
        reservation: Reservation,
    ) -> io::Result<Self> {
        let Admission {
            source, display, ..
        } = admitted;
        // Preserve the name because Java archives and some specialist formats
        // are identified in part by their extension.
        let name = source.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let (directory, data, mut output) = SnapshotDirectory::create(name)?;
        let sha256 = copy_digest(file, &mut output, stat.len())?;
        drop(output);
        Ok(Self {
            source,
            display,
            stat,
            sha256,
            data,
            _directory: directory,
            _reservation: reservation,
        })
    }

    pub fn verify_source(&self) -> Result<(), String> {
        identity(&self.stat)?.verify(&self.source)
    }
}

/// The CLI already hashed its input. Only attach a package report if a
/// private copy matches that digest, even when the reader reopens it.
pub(crate) fn with_cli_package<T>(
    path: &Path,
    expected_sha256: &str,
    analyze: impl FnOnce(&Path) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    // CLI paths are native OS paths. Never expand a tilde or use a lossy
    // display name to open the source.
    let admission = Admission {
        source: path.to_owned(),
        display: path.display().to_string(),
        approved: identity(&std::fs::metadata(path)?).map_err(anyhow::Error::msg)?,
        restricted: false,
    };
    let snapshot = Snapshot::capture(admission).map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        snapshot.sha256 == expected_sha256,
        "Package changed after hashing. Retry with a stable copy."
    );
    let result = analyze(&snapshot.data)?;
    snapshot.verify_source().map_err(anyhow::Error::msg)?;
    Ok(result)
}

fn identity(stat: &Metadata) -> Result<FileIdentity, String> {
    FileIdentity::from_metadata(stat)
        .ok_or_else(|| "Cannot identify the file. Retry with a stable copy.".into())
}

fn open_source(admitted: &Admission) -> Result<(File, Metadata, FileIdentity), String> {
    let path = &admitted.source;
    let read_error = |e: io::Error| format!("Cannot read {}: {e}", admitted.display);
    let file = if admitted.restricted {
        open_canonical(path)
    } else {
        open_regular(path)
    }
    .map_err(read_error)?;
    let stat = file.metadata().map_err(read_error)?;
    if !stat.is_file() {
        return Err("Analysis requires a regular file.".into());
    }
    let version = identity(&stat)?;
    if !admitted.approved.same_version(&version) {
        return Err("The admitted file changed before opening. Retry with a stable copy.".into());
    }
    version.verify(path)?;
    Ok((file, stat, version))
}

fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

// A canonical path has no symlink components. Walk from the filesystem
// root using the already-open parent, never following a replacement link.
#[cfg(unix)]
fn open_canonical(path: &Path) -> io::Result<File> {
    use rustix::fs::{open, openat, Mode, OFlags};
    use std::path::Component;
    let base = OFlags::CLOEXEC | OFlags::NOFOLLOW;
    // Search permission on the parent is enough to open a known name.
    // Keep NOFOLLOW at every step, even when the directory cannot be listed.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
    let dirs = base | OFlags::DIRECTORY | OFlags::PATH;
    #[cfg(target_os = "macos")]
    let dirs = base | OFlags::from_bits_retain(libc::O_SEARCH.cast_unsigned());
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos"
    )))]
    let dirs = base | OFlags::DIRECTORY | OFlags::RDONLY;
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let Some(Component::Normal(name)) = components.next_back() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let mut parent = open("/", dirs, Mode::empty())?;
    for component in components {
        let Component::Normal(dir) = component else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        parent = openat(&parent, dir, dirs, Mode::empty())?;
    }
    Ok(openat(
        parent,
        name,
        base | OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
    )?
    .into())
}

#[cfg(windows)]
fn open_canonical(path: &Path) -> io::Result<File> {
    let file = open_regular(path)?;
    // Check the final handle path without a second pathname lookup. Both
    // this call and std::fs::canonicalize use the extended Windows spelling.
    if winx::file::get_file_path(&file)? != path {
        return Err(io::Error::other(
            "The opened path differs from the authorized file.",
        ));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_canonical(_: &Path) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

fn copy_digest(file: File, output: &mut File, size: u64) -> io::Result<String> {
    // Read at most the admitted size plus one, even for a growing file.
    let mut input = file.take(size.saturating_add(1));
    let mut buf = vec![0u8; 128 * 1024];
    let mut hash = Sha256::new();
    let mut total = 0_u64;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if size == 0 {
            return Err(io::Error::other(
                "Input reported zero size but returned data. For a virtual file, copy its contents into a regular file before scanning. Otherwise retry with a stable copy.",
            ));
        }
        if n as u64 > size - total {
            return Err(io::Error::other(
                "The file grew during analysis. Retry with a stable copy.",
            ));
        }
        output.write_all(&buf[..n])?;
        hash.update(&buf[..n]);
        total += n as u64;
    }
    if total != size {
        return Err(io::Error::other(
            "The file changed during analysis. Retry with a stable copy.",
        ));
    }
    Ok(crate::hash::encode_hex(&hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "freebsd"))]
    fn review_safeguard_search_only_parent_allows_opening_a_known_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let file = root.join("known");
        std::fs::write(&file, b"fixture").unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o100)).unwrap();
        let listing = std::fs::read_dir(&root);
        let opened = open_canonical(&file);
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let Err(denied) = listing else {
            eprintln!(
                "SKIPPED search-only check: this account can bypass directory read permissions"
            );
            return;
        };
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(opened.unwrap().metadata().unwrap().len(), 7);
    }

    #[test]
    #[cfg(unix)]
    fn review_capture_rejects_file_and_parent_replacements_after_admission() {
        use crate::mcp_server::paths::PathPolicy;
        use std::os::unix::fs::symlink;
        for parent in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("allowed");
            let private = dir.path().join("other");
            std::fs::create_dir(&root).unwrap();
            std::fs::create_dir(&private).unwrap();
            let file = root.join("sample");
            let other = private.join("sample");
            std::fs::write(&file, b"first").unwrap();
            std::fs::write(&other, b"other").unwrap();
            let policy = PathPolicy::default().with_files(std::slice::from_ref(&file));
            let admitted = Admission::new(&policy, file.to_str().unwrap()).unwrap();
            if parent {
                std::fs::rename(&root, dir.path().join("saved")).unwrap();
                symlink(&private, &root).unwrap();
            } else {
                std::fs::remove_file(&file).unwrap();
                symlink(&other, &file).unwrap();
            }
            assert!(Snapshot::capture(admitted).is_err());
        }
    }

    #[test]
    fn review_snapshot_budget_bounds_concurrent_copies_and_releases_on_failure() {
        static TEST_BYTES: AtomicU64 = AtomicU64::new(0);
        let first = Reservation::acquire(&TEST_BYTES, 6, 10).unwrap();
        let second = Reservation::acquire(&TEST_BYTES, 4, 10).unwrap();
        assert!(Reservation::acquire(&TEST_BYTES, 1, 10).is_err());
        assert!(Reservation::acquire(&TEST_BYTES, u64::MAX, u64::MAX).is_err());
        drop(second);
        assert_eq!(TEST_BYTES.load(Ordering::Relaxed), 6);
        let fail = || -> Result<(), String> {
            let _guard = Reservation::acquire(&TEST_BYTES, 4, 10)?;
            Err("copy failed".into())
        };
        assert!(fail().is_err());
        assert_eq!(TEST_BYTES.load(Ordering::Relaxed), 6);
        drop(first);
        assert_eq!(TEST_BYTES.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn oversized_samples_need_more_space_even_without_other_scans() {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let error = Reservation::acquire(&COUNTER, 11, 10).err().unwrap();
        assert!(error.contains(SNAPSHOT_LIMIT_ENV) && !error.contains("Retry"));
        let _first = Reservation::acquire(&COUNTER, 9, 10).unwrap();
        let busy = Reservation::acquire(&COUNTER, 2, 10).err().unwrap();
        assert!(busy.contains("Retry"));
    }

    #[test]
    fn review_virtual_file_size_error_explains_how_to_capture_the_contents() {
        let mut source = tempfile::tempfile().unwrap();
        source.write_all(b"virtual file data").unwrap();
        std::io::Seek::rewind(&mut source).unwrap();
        let mut dest = tempfile::tempfile().unwrap();
        let error = copy_digest(source, &mut dest, 0).unwrap_err();
        assert!(error.to_string().contains("regular file"));
        assert_eq!(dest.metadata().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn review_snapshot_survives_replacement_and_restore_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.jar");
        let saved = dir.path().join("saved");
        std::fs::write(&path, b"original").unwrap();
        let copy =
            Snapshot::capture(Admission::new(&Default::default(), path.to_str().unwrap()).unwrap())
                .unwrap();
        let snapshot = copy.data.clone();
        assert_eq!(snapshot.file_name(), path.file_name());
        assert_eq!(
            copy.sha256,
            crate::hash::calculate_sha256_only(&path).await.unwrap()
        );
        std::fs::rename(&path, &saved).unwrap();
        std::fs::write(&path, b"changed").unwrap();
        assert!(copy.verify_source().is_err());
        let observed = std::fs::read(&snapshot).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(saved, &path).unwrap();
        assert_eq!(observed, b"original");
        drop(copy);
        assert!(!snapshot.exists());
    }
}
