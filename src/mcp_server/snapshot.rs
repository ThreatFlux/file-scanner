//! Bind each cache entry and its digest to one private copy. An analyzer may
//! reopen the input many times. Rechecking the public name between reads cannot
//! detect a replacement that was restored in the meantime.

use super::state::FileIdentity;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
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

pub(super) struct Snapshot {
    /// For output, metadata, policy checks and detached signature lookup.
    pub source: PathBuf,
    pub stat: Metadata,
    pub sha256: String,
    /// Only this path goes to readers of the sample bytes.
    pub data: PathBuf,
    _directory: tempfile::TempDir,
    // Fields drop in declaration order. Release capacity after cleanup.
    _reservation: Reservation,
}

impl Snapshot {
    pub fn capture(source: PathBuf) -> Result<Self, String> {
        let (file, stat, version) = open_source(&source)?;
        let reservation = Reservation::acquire(&LIVE_BYTES, stat.len(), snapshot_limit()?)?;
        let snapshot = Self::copy(source, file, stat, reservation)
            .map_err(|e| format!("Cannot create a private analysis copy: {e}"))?;
        version.verify(&snapshot.source)?;
        Ok(snapshot)
    }

    fn copy(
        source: PathBuf,
        file: File,
        stat: Metadata,
        reservation: Reservation,
    ) -> io::Result<Self> {
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let directory = builder.prefix("file-scanner-").tempdir()?;
        // Preserve the name because Java archives and some specialist formats
        // are identified in part by their extension.
        let name = source.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let data = directory.path().join(name);
        let mut output = File::create_new(&data)?;
        let sha256 = copy_digest(file, &mut output, stat.len())?;
        drop(output);
        Ok(Self {
            source,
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

fn identity(stat: &Metadata) -> Result<FileIdentity, String> {
    FileIdentity::from_metadata(stat)
        .ok_or_else(|| "Cannot identify the file. Retry with a stable copy.".into())
}

fn open_source(path: &Path) -> Result<(File, Metadata, FileIdentity), String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let read_error = |e: io::Error| format!("Cannot read {}: {e}", path.display());
    let file = options.open(path).map_err(read_error)?;
    let stat = file.metadata().map_err(read_error)?;
    if !stat.is_file() {
        return Err("Analysis requires a regular file.".into());
    }
    let version = identity(&stat)?;
    version.verify(path)?;
    Ok((file, stat, version))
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
        let copy = Snapshot::capture(path.clone()).unwrap();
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
