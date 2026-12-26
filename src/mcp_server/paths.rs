//! Path handling shared by every tool: `~` expansion, allow-roots, file kinds.
//!
//! Errors name the problem and the fix, because the reader is a model that
//! can only correct its next call from the message.

use std::path::{Path, PathBuf};

pub use crate::signature::SideFile;

/// What a tool needs the path to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// A regular file.
    File,
    /// A regular file or a directory.
    FileOrDir,
}

/// The file-system scope of the server.
#[derive(Debug, Clone, Default)]
pub struct PathPolicy {
    /// Canonical directories every path must be under. Empty means no limit.
    allow_roots: Vec<PathBuf>,
    /// Directory grants come first, followed by exact file grants. Existing
    /// callers check roots().is_empty() to decide whether to filter caches.
    directory_count: usize,
    /// Home directory for `~`; the environment's when `None`.
    home: Option<PathBuf>,
}

// Preserve native bytes even when a UTF-8 grant resolves through a symlink.
fn normalize_grant(path: PathBuf) -> PathBuf {
    let expanded = path
        .strip_prefix("~")
        .ok()
        .and_then(|rest| expand_tilde("~").ok().map(|home| home.join(rest)))
        .unwrap_or(path);
    std::fs::canonicalize(&expanded).unwrap_or(expanded)
}

impl PathPolicy {
    /// A policy limited to `roots` (empty: unrestricted). Roots are canonicalized
    /// when they exist; a root that does not exist yet is kept as written.
    pub fn new(roots: impl IntoIterator<Item = PathBuf>) -> Self {
        let allow_roots: Vec<_> = roots.into_iter().map(normalize_grant).collect();
        Self {
            directory_count: allow_roots.len(),
            allow_roots,
            home: None,
        }
    }

    /// Use `home` for `~` instead of the environment's (tests).
    #[must_use]
    pub fn with_home(mut self, home: PathBuf) -> Self {
        self.home = Some(home);
        self
    }

    pub(crate) fn with_files(mut self, files: &[PathBuf]) -> Self {
        // Library callers may pass relative paths. A failed grant must remain
        // restrictive, so never drop the last entry on a resolution error.
        self.allow_roots
            .extend(files.iter().cloned().map(normalize_grant));
        self
    }

    /// All configured grants, including exact file paths.
    pub fn roots(&self) -> &[PathBuf] {
        &self.allow_roots
    }

    /// Resolve a path argument.
    ///
    /// `noun` is the word used in "does not exist" errors (`File` or `Path`).
    /// On success the returned path is ready to open: `~` is expanded and, when
    /// roots are configured, the path is canonical and inside a root.
    pub fn resolve(&self, raw: &str, noun: &str, expect: Expect) -> Result<PathBuf, String> {
        self.resolve_with_stat(raw, noun, expect)
            .map(|(path, _)| path)
    }

    /// Preserve the identity seen by the policy before any asynchronous wait.
    pub(super) fn resolve_with_stat(
        &self,
        raw: &str,
        noun: &str,
        expect: Expect,
    ) -> Result<(PathBuf, std::fs::Metadata), String> {
        if raw.trim().is_empty() {
            return Err(format!(
                "{noun} path is empty. Pass the absolute path of the {}.",
                if expect == Expect::File {
                    "file"
                } else {
                    "file or directory"
                }
            ));
        }
        let expanded = expand_tilde_with(raw, self.home.as_deref())?;
        self.resolve_expanded(expanded, raw, noun, expect)
    }

    /// A derived package target is already expanded and can contain bytes
    /// that cannot be represented in the original JSON request.
    pub(super) fn package_target(&self, path: &Path) -> Result<PathBuf, String> {
        self.resolve_expanded(
            path.to_owned(),
            &path.to_string_lossy(),
            "Package",
            Expect::FileOrDir,
        )
        .map(|(path, _)| path)
    }

    fn resolve_expanded(
        &self,
        expanded: PathBuf,
        raw: &str,
        noun: &str,
        expect: Expect,
    ) -> Result<(PathBuf, std::fs::Metadata), String> {
        let metadata = match std::fs::metadata(&expanded) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Outside the roots, say nothing about what exists: "not found"
                // versus "outside" would let a caller probe the file system.
                if !self.allow_roots.is_empty() && !self.could_be_inside_a_root(&expanded) {
                    return Err(self.outside_error(raw));
                }
                return Err(not_found(raw, &expanded, noun));
            }
            Err(error) => {
                return Err(format!(
                    "Cannot access {raw}: {error}. Check that the path is readable by the \
                     server process."
                ));
            }
        };

        let resolved = if self.allow_roots.is_empty() {
            expanded
        } else {
            let canonical = std::fs::canonicalize(&expanded).map_err(|error| {
                format!("Cannot resolve {raw}: {error}. Pass an absolute path to an existing item.")
            })?;
            if !self.is_inside_a_root(&canonical) {
                return Err(self.outside_error(raw));
            }
            canonical
        };

        check_kind(raw, &metadata, expect)?;
        Ok((resolved, metadata))
    }

    /// Check what a directory argument contains, before a tool reads it.
    ///
    /// [`Self::resolve`] vets only the path it is given. A directory can hold
    /// symlinks to files elsewhere and special files that block a reader, so
    /// the tools that read inside a directory call this too. Without following
    /// links it fails on: a FIFO, socket or device (always), and, when roots are
    /// set, a symlink whose target is outside every root. `recursive: false`
    /// looks at the direct members only. A file argument passes.
    pub fn check_tree(&self, dir: &Path, recursive: bool) -> Result<(), String> {
        self.check_tree_skipping(dir, recursive, &[])
    }

    /// [`Self::check_tree`] for a reader that never enters the subdirectories
    /// named in `skipped_dirs` (at any depth): those are left out of the check
    /// too, so a folder the reader ignores cannot fail it.
    pub fn check_tree_skipping(
        &self,
        dir: &Path,
        recursive: bool,
        skipped_dirs: &[&str],
    ) -> Result<(), String> {
        if !dir.is_dir() {
            return Ok(());
        }
        let mut walker = walkdir::WalkDir::new(dir)
            .follow_links(false)
            .max_open(10)
            .min_depth(1);
        if !recursive {
            walker = walker.max_depth(1);
        }
        let walker = walker.into_iter().filter_entry(|entry| {
            !(entry.file_type().is_dir()
                && skipped_dirs.contains(&entry.file_name().to_string_lossy().as_ref()))
        });
        for entry in walker {
            // A part of the tree that cannot be read is not vetted, so the
            // check fails rather than pass over it.
            let entry = entry.map_err(|error| {
                let shown = error.path().unwrap_or(dir);
                format!(
                    "Could not read {} while checking the directory: {error}",
                    shown.display()
                )
            })?;
            // Only links and special files need checking. Keep the public
            // policy API on std types and inspect the link itself.
            let kind = entry.file_type();
            if kind.is_file() || kind.is_dir() {
                continue;
            }
            let path = entry.path();
            let metadata = path
                .symlink_metadata()
                .map_err(|error| format!("Could not inspect {}: {error}", path.display()))?;
            self.check_entry(dir, path, metadata.file_type(), metadata.is_symlink())?;
        }
        Ok(())
    }

    /// Vet one entry found under `dir` by a walk that does not follow links
    /// (what [`Self::check_tree`] does for every entry). For a caller that
    /// walks lazily and stops early, so a huge tree is not read to the end
    /// before the work starts: call this on each entry before opening it.
    ///
    /// `file_type` is the entry's own type (not its target's) and `is_symlink`
    /// says whether the entry is a link. Fails on a FIFO, socket or device, and,
    /// when roots are set, on a symlink whose target is outside every root.
    pub fn check_entry(
        &self,
        dir: &Path,
        path: &Path,
        file_type: std::fs::FileType,
        is_symlink: bool,
    ) -> Result<(), String> {
        let shown = path.strip_prefix(dir).unwrap_or(path);
        if is_symlink {
            if self.allow_roots.is_empty() {
                return Ok(());
            }
            // A link that cannot be resolved cannot be read either.
            let Ok(target) = std::fs::canonicalize(path) else {
                return Ok(());
            };
            if !self.is_inside_a_root(&target) {
                return Err(format!(
                    "{} contains the symlink {}, which points outside the directories this \
                     server may read ({}). Remove the link, or start the server with \
                     --allow-root <dir> for its target.",
                    dir.display(),
                    shown.display(),
                    self.roots_text()
                ));
            }
            if let Ok(metadata) = std::fs::metadata(&target) {
                if let Some(kind) = special_kind(&metadata) {
                    return Err(special_in_tree(dir, shown, kind));
                }
            }
        } else if let Some(kind) = special_kind_of(file_type) {
            return Err(special_in_tree(dir, shown, kind));
        }
        Ok(())
    }

    /// Decide whether the server may read `candidate`, a file it derived from a
    /// path the client named (a detached signature beside it), not one the
    /// client named itself.
    ///
    /// Without roots every candidate that exists is used as written (links
    /// followed, as the command-line scanner does). With roots the candidate is
    /// resolved once, following every link, and used only when the result is
    /// inside a root; the caller must open that resolved path, not the link.
    /// A candidate that does not exist, or whose link cannot be resolved, is
    /// [`SideFile::Absent`]; one that is not a regular file (a named pipe,
    /// socket, device, directory) or is too large is [`SideFile::Unreadable`],
    /// with or without roots.
    pub fn side_file(&self, candidate: &Path) -> SideFile {
        if self.allow_roots.is_empty() {
            return crate::signature::classify_side_file(candidate);
        }
        match std::fs::canonicalize(candidate) {
            Ok(resolved) if self.is_inside_a_root(&resolved) => {
                crate::signature::classify_side_file(&resolved)
            }
            Ok(_) => SideFile::Refused,
            Err(_) => SideFile::Absent,
        }
    }

    pub(crate) fn is_inside_a_root(&self, canonical: &Path) -> bool {
        let (directories, files) = self.allow_roots.split_at(self.directory_count);
        directories.iter().any(|root| canonical.starts_with(root))
            || (files.iter().any(|file| canonical == file) && canonical.is_file())
    }

    /// Whether a path that does not exist could sit under a root: its nearest
    /// existing ancestor must canonicalize under one, and it must not use `..`.
    fn could_be_inside_a_root(&self, expanded: &Path) -> bool {
        use std::path::Component;
        let absolute = if expanded.is_relative() {
            match std::env::current_dir() {
                Ok(cwd) => cwd.join(expanded),
                Err(_) => return false,
            }
        } else {
            expanded.to_path_buf()
        };
        if absolute
            .components()
            .any(|part| matches!(part, Component::ParentDir))
        {
            return false;
        }
        absolute
            .ancestors()
            .find_map(|ancestor| std::fs::canonicalize(ancestor).ok())
            .is_some_and(|ancestor| self.is_inside_a_root(&ancestor))
    }

    fn roots_text(&self) -> String {
        self.allow_roots
            .iter()
            .map(|root| root.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn outside_error(&self, raw: &str) -> String {
        format!(
            "Path {raw} is outside the directories this server may read ({}). Pass a path under \
             one of them, or ask the operator to grant just this file with --allow-file <file> \
             or another directory with --allow-root <dir>.",
            self.roots_text()
        )
    }
}

fn special_in_tree(dir: &Path, shown: &Path, kind: &str) -> String {
    format!(
        "{} contains {}, which is {kind}; reading it could block forever. Remove it or pass a \
         directory without special files.",
        dir.display(),
        shown.display()
    )
}

#[cfg(unix)]
fn special_kind_of(file_type: std::fs::FileType) -> Option<&'static str> {
    use std::os::unix::fs::FileTypeExt;
    if file_type.is_fifo() {
        Some("a named pipe (FIFO)")
    } else if file_type.is_socket() {
        Some("a socket")
    } else if file_type.is_block_device() || file_type.is_char_device() {
        Some("a device file")
    } else {
        None
    }
}

#[cfg(not(unix))]
fn special_kind_of(_file_type: std::fs::FileType) -> Option<&'static str> {
    None
}

fn special_kind(metadata: &std::fs::Metadata) -> Option<&'static str> {
    special_kind_of(metadata.file_type())
}

fn not_found(raw: &str, expanded: &Path, noun: &str) -> String {
    let mut message = format!("{noun} does not exist: {raw}");
    if expanded.is_relative() {
        match std::env::current_dir() {
            Ok(cwd) => message.push_str(&format!(
                " (a relative path is resolved against the server's working directory {}; pass \
                 an absolute path)",
                cwd.display()
            )),
            Err(_) => message.push_str(" (pass an absolute path)"),
        }
    }
    message
}

fn check_kind(raw: &str, metadata: &std::fs::Metadata, expect: Expect) -> Result<(), String> {
    if let Some(kind) = special_kind(metadata) {
        return Err(format!(
            "{raw} is {kind}, which cannot be analyzed (reading it could block forever). \
             Pass a regular file."
        ));
    }
    if expect == Expect::File && metadata.is_dir() {
        return Err(format!(
            "{raw} is a directory, but this tool analyzes a single file. Pass the path of a \
             file inside it."
        ));
    }
    Ok(())
}

/// Expand a leading `~` or `~/` to the home directory.
pub fn expand_tilde(raw: &str) -> Result<PathBuf, String> {
    expand_tilde_with(raw, None)
}

/// [`expand_tilde`] with an explicit home directory.
fn expand_tilde_with(raw: &str, home: Option<&Path>) -> Result<PathBuf, String> {
    if raw == "~" || raw.starts_with("~/") {
        let home = home
            .map(Path::to_path_buf)
            .or_else(|| {
                std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(PathBuf::from)
            })
            .filter(|home| home.is_absolute())
            .ok_or_else(|| {
                format!("Cannot expand ~ in {raw}: the server has no home directory. Pass an absolute path.")
            })?;
        Ok(if raw == "~" {
            home
        } else {
            home.join(&raw[2..])
        })
    } else {
        Ok(PathBuf::from(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn missing_file_keeps_the_old_wording() {
        let policy = PathPolicy::default();
        let error = policy
            .resolve("/definitely/not/here.bin", "File", Expect::File)
            .unwrap_err();
        assert_eq!(error, "File does not exist: /definitely/not/here.bin");
        let error = policy
            .resolve("/definitely/not/here", "Path", Expect::FileOrDir)
            .unwrap_err();
        assert!(error.starts_with("Path does not exist: "));
    }

    #[test]
    fn relative_not_found_names_the_working_directory() {
        let error = PathPolicy::default()
            .resolve("no_such_relative_file", "File", Expect::File)
            .unwrap_err();
        assert!(error.contains("working directory"), "{error}");
        assert!(error.contains("absolute path"), "{error}");
    }

    #[test]
    fn directories_need_the_right_expectation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().to_string_lossy().to_string();
        let policy = PathPolicy::default();
        let error = policy.resolve(&path, "File", Expect::File).unwrap_err();
        assert!(error.contains("is a directory"), "{error}");
        assert!(policy.resolve(&path, "Path", Expect::FileOrDir).is_ok());
    }

    #[test]
    fn empty_path_is_rejected() {
        let error = PathPolicy::default()
            .resolve("  ", "File", Expect::File)
            .unwrap_err();
        assert!(error.contains("empty"));
    }

    #[cfg(unix)]
    #[test]
    fn fifos_are_rejected_instead_of_hanging() {
        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(status.success());
        let error = PathPolicy::default()
            .resolve(&fifo.to_string_lossy(), "File", Expect::File)
            .unwrap_err();
        assert!(error.contains("named pipe"), "{error}");
    }

    #[test]
    fn file_only_policy_resolves_relative_grants_and_stays_restricted() {
        let policy = PathPolicy::default().with_files(&[PathBuf::from("Cargo.toml")]);
        assert!(policy.resolve("Cargo.toml", "File", Expect::File).is_ok());
        assert!(policy.resolve("src/lib.rs", "File", Expect::File).is_err());
        let policy = PathPolicy::default().with_files(&[PathBuf::from("nonexistent-file")]);
        assert!(policy.resolve("Cargo.toml", "File", Expect::File).is_err());
    }

    #[test]
    fn allow_roots_confine_paths_including_symlink_escapes() {
        let root = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let inside_file = root.path().join("ok.bin");
        std::fs::write(&inside_file, b"x").unwrap();
        let outside_file = outside.path().join("secret.bin");
        std::fs::write(&outside_file, b"x").unwrap();
        let policy = PathPolicy::new([root.path().to_path_buf()]);

        let resolved = policy
            .resolve(&inside_file.to_string_lossy(), "File", Expect::File)
            .unwrap();
        assert!(resolved.ends_with("ok.bin"));

        let error = policy
            .resolve(&outside_file.to_string_lossy(), "File", Expect::File)
            .unwrap_err();
        assert!(error.contains("outside the directories"), "{error}");
        assert!(error.contains("--allow-root"), "{error}");

        #[cfg(unix)]
        {
            let link = root.path().join("link.bin");
            std::os::unix::fs::symlink(&outside_file, &link).unwrap();
            let error = policy
                .resolve(&link.to_string_lossy(), "File", Expect::File)
                .unwrap_err();
            assert!(error.contains("outside the directories"), "{error}");
        }

        // `..` cannot climb out either.
        let sneaky = format!("{}/../{}/secret.bin", root.path().display(), {
            outside.path().file_name().unwrap().to_string_lossy()
        });
        assert!(policy.resolve(&sneaky, "File", Expect::File).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn check_entry_vets_one_entry_the_way_check_tree_does() {
        let root = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("x"), b"x").unwrap();
        std::fs::write(root.path().join("f"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path().join("x"), root.path().join("l")).unwrap();
        let policy = PathPolicy::new([root.path().to_path_buf()]);
        let dir = root.path().canonicalize().unwrap();
        let check = |name: &str| {
            let path = dir.join(name);
            let meta = std::fs::symlink_metadata(&path).unwrap();
            policy.check_entry(&dir, &path, meta.file_type(), meta.file_type().is_symlink())
        };
        assert!(check("f").is_ok());
        assert!(check("l").unwrap_err().contains("points outside"));
        assert!(policy.check_tree(&dir, false).is_err());
    }

    #[cfg(unix)]
    fn mkfifo(path: &Path) {
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("mkfifo");
        assert!(status.success());
    }

    #[cfg(unix)]
    #[test]
    fn check_tree_rejects_symlinks_that_leave_the_roots() {
        let root = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"x").unwrap();
        std::fs::write(root.path().join("own.txt"), b"x").unwrap();
        let policy = PathPolicy::new([root.path().to_path_buf()]);
        let dir = root.path().canonicalize().unwrap();
        assert!(policy.check_tree(&dir, true).is_ok());

        // An in-root link is fine.
        std::os::unix::fs::symlink(dir.join("own.txt"), dir.join("inner")).unwrap();
        assert!(policy.check_tree(&dir, true).is_ok());

        let nested = dir.join("sub");
        std::fs::create_dir(&nested).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), nested.join("link")).unwrap();
        // Only the nested member is outside, so a shallow check passes and a deep one fails.
        assert!(policy.check_tree(&dir, false).is_ok());
        let error = policy.check_tree(&dir, true).unwrap_err();
        assert!(error.contains("sub/link"), "{error}");
        assert!(error.contains("outside the directories"), "{error}");
        assert!(error.contains("--allow-root"), "{error}");

        // Without roots a link is not an escape.
        assert!(PathPolicy::default().check_tree(&dir, true).is_ok());
        // A file argument has no members.
        assert!(policy.check_tree(&dir.join("own.txt"), true).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn check_tree_rejects_special_files_with_or_without_roots() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().canonicalize().unwrap();
        mkfifo(&path.join("package.json"));
        for policy in [
            PathPolicy::default(),
            PathPolicy::new([dir.path().to_path_buf()]),
        ] {
            let error = policy.check_tree(&path, true).unwrap_err();
            assert!(error.contains("package.json"), "{error}");
            assert!(error.contains("named pipe"), "{error}");
        }
        // A link to a FIFO that sits in another allowed root is caught too.
        let linked = TempDir::new().unwrap();
        let pipes = TempDir::new().unwrap();
        let linked_path = linked.path().canonicalize().unwrap();
        let pipes_path = pipes.path().canonicalize().unwrap();
        mkfifo(&pipes_path.join("pipe"));
        std::os::unix::fs::symlink(pipes_path.join("pipe"), linked_path.join("alias")).unwrap();
        let both = PathPolicy::new([linked_path.clone(), pipes_path]);
        let error = both.check_tree(&linked_path, true).unwrap_err();
        assert!(
            error.contains("alias") && error.contains("named pipe"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn check_tree_fails_on_a_folder_it_cannot_read() {
        use std::os::unix::fs::PermissionsExt;
        let root = TempDir::new().unwrap();
        let dir = root.path().canonicalize().unwrap();
        let locked = dir.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads the folder anyway, so there is nothing to test.
        let readable = std::fs::read_dir(&locked).is_ok();
        let result = PathPolicy::new([dir.clone()]).check_tree(&dir, true);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if readable {
            return;
        }
        let error = result.unwrap_err();
        assert!(error.contains("locked"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn check_tree_skipping_leaves_out_the_named_folders() {
        use std::os::unix::fs::PermissionsExt;
        let root = TempDir::new().unwrap();
        let dir = root.path().canonicalize().unwrap();
        std::fs::write(dir.join("package.json"), b"{}").unwrap();
        let ignored = dir.join("node_modules");
        std::fs::create_dir(&ignored).unwrap();
        mkfifo(&ignored.join("pipe"));
        let policy = PathPolicy::new([dir.clone()]);
        assert!(policy.check_tree(&dir, true).is_err());
        assert!(policy
            .check_tree_skipping(&dir, true, &["node_modules"])
            .is_ok());
        // An unreadable ignored folder does not fail the check either.
        std::fs::set_permissions(&ignored, std::fs::Permissions::from_mode(0o000)).unwrap();
        let result = policy.check_tree_skipping(&dir, true, &["node_modules"]);
        std::fs::set_permissions(&ignored, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn outside_the_roots_a_missing_path_looks_like_an_existing_one() {
        let root = TempDir::new().unwrap();
        let policy = PathPolicy::new([root.path().to_path_buf()]);
        let missing = policy
            .resolve("/etc/no-such-file-zz", "File", Expect::File)
            .unwrap_err();
        let present = policy
            .resolve("/etc/hosts", "File", Expect::File)
            .unwrap_err();
        assert!(missing.contains("outside the directories"), "{missing}");
        assert!(present.contains("outside the directories"), "{present}");
        assert!(!missing.contains("does not exist"), "{missing}");
        // `..` out of a root does not get a "not found" either.
        let climb = format!("{}/../nothing-here", root.path().display());
        assert!(policy
            .resolve(&climb, "File", Expect::File)
            .unwrap_err()
            .contains("outside the directories"));
        // Under a root, a missing file is reported as missing.
        let inside = root.path().join("absent.bin");
        let error = policy
            .resolve(&inside.to_string_lossy(), "File", Expect::File)
            .unwrap_err();
        assert!(error.contains("does not exist"), "{error}");
    }

    #[test]
    fn resolve_expands_tilde_and_still_applies_the_roots() {
        let home = TempDir::new().unwrap();
        std::fs::write(home.path().join("sample.bin"), b"x").unwrap();
        let home_path = home.path().canonicalize().unwrap();

        let open = PathPolicy::default().with_home(home_path.clone());
        let resolved = open.resolve("~/sample.bin", "File", Expect::File).unwrap();
        assert_eq!(resolved, home_path.join("sample.bin"));

        // With a root other than home, `~/...` is outside it, and so is `~/../..`.
        let elsewhere = TempDir::new().unwrap();
        let confined =
            PathPolicy::new([elsewhere.path().to_path_buf()]).with_home(home_path.clone());
        let error = confined
            .resolve("~/sample.bin", "File", Expect::File)
            .unwrap_err();
        assert!(error.contains("outside the directories"), "{error}");

        // With home as the root, `~/..` cannot climb out.
        let rooted = PathPolicy::new([home_path.clone()]).with_home(home_path);
        assert!(rooted.resolve("~/sample.bin", "File", Expect::File).is_ok());
        assert!(rooted
            .resolve("~/../sample.bin", "File", Expect::File)
            .is_err());
    }

    #[test]
    fn a_relative_tilde_without_home_is_an_error_that_names_the_fix() {
        let error = expand_tilde_with("~/x", Some(Path::new("relative-home"))).unwrap_err();
        assert!(error.contains("Pass an absolute path"), "{error}");
    }

    #[test]
    #[cfg(unix)]
    fn review_grants_preserve_native_symlink_targets() {
        use std::os::unix::{ffi::OsStrExt, fs::symlink};
        let dir = TempDir::new().unwrap();
        let file = dir.path().join(std::ffi::OsStr::from_bytes(b"native-\xff"));
        // Even a missing grant must not authorize its lossy UTF-8 spelling.
        // APFS rejects the raw filename, while Linux can test the symlink too.
        let other = dir.path().join("native-�");
        std::fs::write(&other, "other").unwrap();
        let policy = PathPolicy::default().with_files(std::slice::from_ref(&file));
        assert_eq!(policy.roots(), std::slice::from_ref(&file));
        assert!(policy
            .resolve(other.to_str().unwrap(), "File", Expect::File)
            .is_err());
        if let Err(error) = std::fs::write(&file, "sample") {
            assert_eq!(error.raw_os_error(), Some(libc::EILSEQ));
            return;
        }
        let link = dir.path().join("alias");
        symlink(&file, &link).unwrap();
        let canonical = file.canonicalize().unwrap();
        let policy = PathPolicy::default().with_files(std::slice::from_ref(&canonical));
        assert_eq!(
            policy
                .resolve(link.to_str().unwrap(), "File", Expect::File)
                .unwrap(),
            canonical
        );
        assert!(policy
            .resolve(other.to_str().unwrap(), "File", Expect::File)
            .is_err());
    }

    #[test]
    #[cfg(unix)]
    fn review_package_authorization_never_substitutes_a_lossy_directory() {
        use std::os::unix::ffi::OsStrExt;
        let dir = TempDir::new().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let native = base.join(std::ffi::OsStr::from_bytes(b"package-\xff"));
        let other = base.join("package-�");
        std::fs::create_dir(&other).unwrap();
        let policy = PathPolicy::new([other]);
        assert!(policy.package_target(&native).is_err());
        if let Err(error) = std::fs::create_dir(&native) {
            assert_eq!(error.raw_os_error(), Some(libc::EILSEQ));
            return;
        }
        let alias = base.join("alias");
        std::os::unix::fs::symlink(&native, &alias).unwrap();
        let policy = PathPolicy::new([alias.clone()]);
        let resolved = policy
            .resolve(alias.to_str().unwrap(), "Package", Expect::FileOrDir)
            .unwrap();
        assert_eq!(policy.package_target(&resolved).unwrap(), native);
    }

    #[test]
    fn tilde_is_expanded_from_home() {
        if let Some(home) = std::env::var_os("HOME") {
            let expanded = expand_tilde("~/x/y").unwrap();
            assert_eq!(expanded, PathBuf::from(home).join("x/y"));
        }
        assert_eq!(expand_tilde("~other/x").unwrap(), PathBuf::from("~other/x"));
    }

    #[cfg(unix)]
    #[test]
    fn side_file_follows_links_only_to_places_inside_the_roots() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let dir = root.path().canonicalize().unwrap();
        std::fs::write(outside.path().join("s"), b"x").unwrap();
        std::fs::write(dir.join("own"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path().join("s"), dir.join("out.sig")).unwrap();
        std::os::unix::fs::symlink(dir.join("own"), dir.join("in.sig")).unwrap();
        std::os::unix::fs::symlink(dir.join("nowhere"), dir.join("dangling.sig")).unwrap();

        let rooted = PathPolicy::new(vec![dir.clone()]);
        assert_eq!(rooted.side_file(&dir.join("out.sig")), SideFile::Refused);
        assert_eq!(
            rooted.side_file(&dir.join("in.sig")),
            SideFile::Use(dir.join("own"))
        );
        assert_eq!(
            rooted.side_file(&dir.join("dangling.sig")),
            SideFile::Absent
        );
        assert_eq!(rooted.side_file(&dir.join("none.sig")), SideFile::Absent);

        let open = PathPolicy::new(Vec::new());
        assert_eq!(
            open.side_file(&dir.join("out.sig")),
            SideFile::Use(dir.join("out.sig"))
        );
        assert_eq!(open.side_file(&dir.join("none.sig")), SideFile::Absent);
    }

    #[cfg(unix)]
    #[test]
    fn side_file_that_is_not_a_regular_file_is_unreadable_with_or_without_roots() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().canonicalize().unwrap();
        let pipe = dir.join("p.sig");
        assert!(std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success());
        std::fs::create_dir(dir.join("d.sig")).unwrap();
        std::os::unix::fs::symlink(&pipe, dir.join("l.sig")).unwrap();
        for policy in [
            PathPolicy::new(vec![dir.clone()]),
            PathPolicy::new(Vec::new()),
        ] {
            for (name, words) in [
                ("p.sig", "is a named pipe (FIFO)"),
                ("l.sig", "is a named pipe (FIFO)"),
                ("d.sig", "is a directory"),
            ] {
                assert_eq!(
                    policy.side_file(&dir.join(name)),
                    SideFile::Unreadable(words.to_string()),
                    "{name}"
                );
            }
        }
    }
}
