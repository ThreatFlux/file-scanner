//! Bind each cache entry and its digest to one private copy. An analyzer may
//! reopen the input many times. Rechecking the public name between reads cannot
//! detect a replacement that was restored in the meantime.

use super::state::FileIdentity;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub(super) struct Snapshot {
    /// For output, metadata, policy checks and detached signature lookup.
    pub source: PathBuf,
    pub stat: Metadata,
    pub sha256: String,
    /// Only this path goes to readers of the sample bytes.
    pub data: PathBuf,
    _directory: tempfile::TempDir,
}

impl Snapshot {
    pub fn capture(source: PathBuf) -> Result<Self, String> {
        let (file, stat, version) = open_source(&source)?;
        let snapshot = Self::copy(source, file, stat)
            .map_err(|e| format!("Cannot create a private analysis copy: {e}"))?;
        version.verify(&snapshot.source)?;
        Ok(snapshot)
    }

    fn copy(source: PathBuf, file: File, stat: Metadata) -> io::Result<Self> {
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
